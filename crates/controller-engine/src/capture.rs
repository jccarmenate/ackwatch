//! The thread that captures packets. Only when asked: it keeps what the programs say.

use std::{
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use controller_dissect::dissect;
use controller_protocol::{CaptureCommand, Event};

use crate::{
    monitor::Monitor,
    packets::Packets,
    runner::{Runner, lock},
    source::SourceError,
    system::Probe,
};

/// How often what was read is delivered.
const BATCH: Duration = Duration::from_millis(50);
/// How often it is asked whose the new traffic is: some connections last very little.
const OWNERS_EVERY: Duration = Duration::from_millis(100);

#[derive(Default)]
pub struct Capture {
    packets: Arc<Mutex<Packets>>,
    adapter: Option<String>,
    /// What was lost in the previous ones.
    missed: u64,
    session: Option<(Arc<Session>, JoinHandle<()>)>,
}

#[derive(Default)]
struct Session {
    stop: AtomicBool,
    missed: AtomicU64,
    /// It ended, and why if it was not asked to.
    end: Mutex<Option<Option<String>>>,
}

impl Capture {
    pub fn packets(&self) -> MutexGuard<'_, Packets> {
        lock(&self.packets)
    }

    pub fn status(&self, runner: &Runner) -> Event {
        let mut status = self.packets().status();
        status.available = runner.probe.can_capture();
        status.adapter.clone_from(&self.adapter);
        status.adapters = runner.ask(|monitor, _| monitor.capture_adapters().to_vec());
        status.missed = self.missed;
        if let Some((session, _)) = &self.session {
            let end = lock(&session.end);
            status.running = end.is_none();
            status.problem = end.clone().flatten();
            status.missed += session.missed.load(Ordering::Relaxed);
        }
        Event::Capture(status)
    }

    pub fn command(&mut self, command: CaptureCommand, runner: &Runner) {
        match command {
            CaptureCommand::Start { adapter } => {
                self.stop();
                self.adapter = Some(adapter.clone());
                let session = Arc::<Session>::default();
                let (probe, monitor) = (runner.probe.clone(), runner.monitor.clone());
                let (packets, shared) = (self.packets.clone(), session.clone());
                let thread = thread::spawn(move || {
                    let end = listen(&adapter, &*probe, &monitor, &packets, &shared);
                    *lock(&shared.end) = Some(end.err());
                });
                self.session = Some((session, thread));
            }
            CaptureCommand::Stop => self.stop(),
            CaptureCommand::Clear => {
                self.packets().clear();
                self.missed = 0;
                if let Some((session, _)) = &self.session {
                    session.missed.store(0, Ordering::Relaxed);
                }
            }
        }
    }

    fn stop(&mut self) {
        if let Some((session, thread)) = self.session.take() {
            session.stop.store(true, Ordering::Relaxed);
            let _ = thread.join();
            self.missed += session.missed.load(Ordering::Relaxed);
        }
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.stop();
    }
}

fn listen(
    adapter: &str,
    probe: &dyn Probe,
    monitor: &Mutex<Monitor>,
    packets: &Mutex<Packets>,
    session: &Session,
) -> Result<(), String> {
    let mut source = probe.capture(adapter).map_err(|error| error.to_string())?;
    let link = source.link_type().into();
    let (mut asked, mut lost) = (None::<Instant>, 0);
    while !session.stop.load(Ordering::Relaxed) {
        // Read outside the lock, so the window does not have to wait.
        let mut batch = Vec::new();
        let until = Instant::now() + BATCH;
        let mut failed = None;
        while Instant::now() < until {
            match source.next_packet() {
                Ok(Some(raw)) => {
                    let read = dissect(link, &raw.data);
                    batch.push((raw, read));
                }
                Ok(None) => break,
                Err(SourceError::Io(error)) => failed = Some(error.to_string()),
                Err(_) => failed = Some(String::new()),
            }
            if failed.is_some() {
                break;
            }
        }
        let ours = lock(monitor).addresses().clone();
        let pending = {
            let mut packets = lock(packets);
            for (raw, read) in batch {
                packets.add(raw, link, read, &ours);
            }
            packets.pending()
        };
        let missed = source.missed();
        session
            .missed
            .fetch_add(missed.saturating_sub(lost), Ordering::Relaxed);
        lost = missed;
        if let Some(why) = failed {
            return Err(why);
        }
        if pending.is_empty() || asked.is_some_and(|at| at.elapsed() < OWNERS_EVERY) {
            continue;
        }
        asked = Some(Instant::now());
        let sockets = probe.sockets().unwrap_or_default();
        let found: Vec<_> = {
            let monitor = lock(monitor);
            let whose = |(flow, ends, pid): (u32, _, Option<u32>)| {
                let pid = pid.or_else(|| monitor.owner(ends, &sockets))?;
                Some((flow, pid, monitor.program(pid)))
            };
            pending.into_iter().filter_map(whose).collect()
        };
        let mut packets = lock(packets);
        for (flow, pid, program) in found {
            packets.belongs(flow, pid, program);
        }
    }
    Ok(())
}
