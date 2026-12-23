//! The thread that asks the system and feeds the `Monitor`.

use std::{
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        mpsc::{self, RecvTimeoutError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use vigia_protocol::Level;

use crate::{
    monitor::Monitor,
    system::{Coverage, EventSink, SystemSource, Verifier},
};

const BEAT: Duration = Duration::from_millis(500);
// How many beats between questions, for each thing.
const COUNTERS_EVERY: u64 = 2;
const STATS_EVERY: u64 = 4;
const SLOW_EVERY: u64 = 10;
/// With ETW, the process list only serves to correct missed notices.
const PROCESSES_EVERY: (u64, u64) = (20, 4);
const STATS_PER_TURN: usize = 500;

/// A time that does not jump even if the machine's clock is changed.
#[derive(Clone, Copy)]
pub(crate) struct Clock {
    start: Instant,
    epoch_ms: u64,
}

impl Clock {
    pub(crate) fn new() -> Self {
        let epoch = SystemTime::now().duration_since(UNIX_EPOCH);
        Self {
            start: Instant::now(),
            epoch_ms: epoch.unwrap_or_default().as_millis() as u64,
        }
    }

    pub(crate) fn now_ms(self) -> u64 {
        self.epoch_ms + self.start.elapsed().as_millis() as u64
    }
}

pub struct Runner {
    monitor: Arc<Mutex<Monitor>>,
    clock: Clock,
    stop: Option<mpsc::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Runner {
    pub fn start(source: Box<dyn SystemSource>) -> Self {
        let monitor = Arc::new(Mutex::new(Monitor::new(Coverage {
            level: Level::Basic,
            reason: None,
        })));
        let clock = Clock::new();
        let (stop, stopped) = mpsc::channel();
        let shared = monitor.clone();
        let thread = thread::spawn(move || run(source, &shared, clock, &stopped));
        Self {
            monitor,
            clock,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    pub fn ask<T>(&self, question: impl FnOnce(&Monitor, u64) -> T) -> T {
        question(&lock(&self.monitor), self.clock.now_ms())
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub(crate) fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

fn run(
    mut source: Box<dyn SystemSource>,
    monitor: &Arc<Mutex<Monitor>>,
    clock: Clock,
    stopped: &mpsc::Receiver<()>,
) {
    let sink: EventSink = {
        let monitor = monitor.clone();
        Arc::new(move |event| lock(&monitor).apply(event, clock.now_ms()))
    };
    // Before the first list, so as not to miss what starts in between.
    let coverage = source.start(sink);
    lock(monitor).set_coverage(coverage);
    let processes_every = match coverage.level {
        Level::Full => PROCESSES_EVERY.0,
        Level::Basic => PROCESSES_EVERY.1,
    };
    let signatures = spawn_verifier(source.verifier(), monitor);

    // No lock while asking. If something fails, what was known stands, except the speed.
    for beat in 0_u64.. {
        if beat % SLOW_EVERY == 0
            && let Ok(adapters) = source.adapters()
        {
            lock(monitor).set_adapters(&adapters);
        }
        if beat % COUNTERS_EVERY == 0 {
            let counters = source.counters().unwrap_or_default();
            lock(monitor).set_counters(counters, clock.now_ms());
        }
        let sockets = source.sockets();
        let strangers = matches!(&sockets, Ok(sockets) if lock(monitor).has_strangers(sockets));
        if (strangers || beat % processes_every == 0)
            && let Ok(processes) = source.processes()
        {
            lock(monitor).set_processes(processes, clock.now_ms());
        }
        if let Ok(sockets) = sockets {
            lock(monitor).set_sockets(&sockets, clock.now_ms());
        }
        if beat % SLOW_EVERY == 0
            && let Ok(services) = source.services()
        {
            lock(monitor).set_services(services);
        }
        if beat % STATS_EVERY == 0 && coverage.level == Level::Full {
            let targets = lock(monitor).stats_targets(STATS_PER_TURN);
            let stats = source.tcp_stats(&targets);
            lock(monitor).set_stats(&targets, stats);
        }

        let mut monitor = lock(monitor);
        monitor.set_lost_events(source.lost_events());
        monitor.tick(clock.now_ms());
        for path in monitor.take_pending_paths() {
            let _ = signatures.send(path);
        }
        drop(monitor);

        if stopped.recv_timeout(BEAT) != Err(RecvTimeoutError::Timeout) {
            break;
        }
    }
}

/// Checking a signature costs tenths of a second: it goes on its own thread.
fn spawn_verifier(verify: Verifier, monitor: &Arc<Mutex<Monitor>>) -> mpsc::Sender<String> {
    let (sender, paths) = mpsc::channel::<String>();
    let monitor = Arc::downgrade(monitor);
    thread::spawn(move || {
        for path in paths {
            let signature = verify(&path);
            let Some(monitor) = monitor.upgrade() else {
                break; // the engine no longer exists
            };
            lock(&monitor).set_signature(&path, signature);
        }
    });
    sender
}
