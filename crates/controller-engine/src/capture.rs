//! The thread that captures packets. Only when asked: it keeps what the programs say.

use std::{
    fs::File,
    io::{self, BufReader},
    path::Path,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use controller_dissect::dissect;
use controller_protocol::{CaptureCommand, CaptureFile, CaptureMeans, Event, Short};

use crate::{
    monitor::Monitor,
    packets::Packets,
    replay::PcapFileSource,
    runner::{Runner, lock},
    source::SourceError,
    system::Probe,
};

/// How often what was read is delivered.
const BATCH: Duration = Duration::from_millis(50);
/// Of a file, how many are delivered at once.
const PIECE: usize = 4096;
/// How often it is asked whose the new traffic is: some connections last very little.
const OWNERS_EVERY: Duration = Duration::from_millis(100);

#[derive(Default)]
pub struct Capture {
    packets: Arc<Mutex<Packets>>,
    adapter: Option<String>,
    /// What was lost in the previous ones.
    missed: u64,
    session: Option<(Arc<Session>, JoinHandle<()>)>,
    /// Where the packets come from, if not from here.
    file: Option<Arc<Mutex<CaptureFile>>>,
}

#[derive(Default)]
struct Session {
    stop: AtomicBool,
    missed: AtomicU64,
    /// It ended, and why if it was not asked to.
    end: Mutex<Option<Option<io::Error>>>,
}

impl Capture {
    pub fn packets(&self) -> MutexGuard<'_, Packets> {
        lock(&self.packets)
    }

    pub fn status(&self, runner: &Runner) -> Event {
        // First: once it has ended, the rest does not change.
        let ended = self.session.is_some() && !self.active();
        let mut status = self.packets().status();
        status.means = runner.probe.can_capture();
        status.adapter.clone_from(&self.adapter);
        status.adapters = runner.ask(|monitor, _| monitor.capture_adapters().to_vec());
        if status.means == CaptureMeans::Windows {
            // It does not see what goes from this machine to itself.
            status.adapters.retain(|adapter| adapter.name.is_some());
        }
        status.missed = self.missed;
        status.file = self.file.as_ref().map(|file| lock(file).clone().into());
        if let Some((session, _)) = &self.session {
            status.running = !ended;
            if let Some(Some(error)) = &*lock(&session.end) {
                status.problem = Some(error.to_string());
                status.bad_filter = error.kind() == io::ErrorKind::InvalidInput;
                status.busy = error.kind() == io::ErrorKind::ResourceBusy;
            }
            status.missed += session.missed.load(Ordering::Relaxed);
        }
        Event::Capture(status)
    }

    pub fn command(&mut self, command: CaptureCommand, runner: &Runner) -> Result<(), SourceError> {
        match command {
            CaptureCommand::Start { adapter, filter } => {
                self.stop();
                // Those of a file are of another moment, or of another computer.
                if self.file.is_some() {
                    self.clear();
                }
                self.packets().resume();
                self.adapter = Some(adapter.clone());
                let session = Arc::<Session>::default();
                let (probe, monitor) = (runner.probe.clone(), runner.monitor.clone());
                let (packets, shared) = (self.packets.clone(), session.clone());
                let thread = thread::spawn(move || {
                    let end = listen((&adapter, &filter), &*probe, &monitor, &packets, &shared);
                    *lock(&shared.end) = Some(end.err());
                });
                self.session = Some((session, thread));
            }
            CaptureCommand::Stop => self.stop(),
            CaptureCommand::Clear => self.clear(),
            CaptureCommand::Open { path } => {
                // Before losing anything, what can be known at once.
                let source = PcapFileSource::open(Path::new(&path))?;
                self.stop();
                self.clear();
                let file = Arc::new(Mutex::new(CaptureFile { path, short: None }));
                self.file = Some(file.clone());
                let session = Arc::<Session>::default();
                let (packets, shared) = (self.packets.clone(), session.clone());
                let thread = thread::spawn(move || {
                    let short = read(source, &packets, &shared);
                    lock(&file).short = short;
                    *lock(&shared.end) = Some(None);
                });
                self.session = Some((session, thread));
            }
        }
        Ok(())
    }

    fn clear(&mut self) {
        // The rest of a file is not wanted either.
        if self.file.take().is_some() {
            self.stop();
        }
        self.packets().clear();
        self.missed = 0;
        if let Some((session, _)) = &self.session {
            session.missed.store(0, Ordering::Relaxed);
        }
    }

    /// Writing over the file they came from would lose what is not here.
    pub fn would_lose(&self, path: &Path) -> bool {
        self.file.as_ref().is_some_and(|file| {
            let file = lock(file);
            let whole = |path: &Path| path.canonicalize().ok();
            let same = whole(path).is_some_and(|path| whole(Path::new(&file.path)) == Some(path));
            same && (file.short.is_some() || self.active())
        })
    }

    /// It is still capturing, or reading.
    fn active(&self) -> bool {
        let session = self.session.as_ref();
        session.is_some_and(|(session, _)| lock(&session.end).is_none())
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

/// Why not all of it was read.
fn read(
    mut source: PcapFileSource<BufReader<File>>,
    packets: &Mutex<Packets>,
    session: &Session,
) -> Option<Short> {
    loop {
        // Read outside the lock, as below.
        let mut piece = Vec::new();
        let mut end = None;
        while end.is_none() && piece.len() < PIECE {
            match source.next_saved() {
                Ok(Some(saved)) => {
                    let said = dissect(saved.link, &saved.raw.data);
                    piece.push((saved, said));
                }
                Ok(None) => end = Some(None),
                Err(_) => end = Some(Some(Short::Damaged)),
            }
        }
        let mut packets = lock(packets);
        for (saved, said) in piece {
            if !packets.restore(saved, said) {
                return Some(Short::Beginning);
            }
        }
        if let Some(end) = end {
            return end;
        }
        if session.stop.load(Ordering::Relaxed) {
            return Some(Short::Beginning);
        }
    }
}

fn listen(
    (adapter, filter): (&str, &str),
    probe: &dyn Probe,
    monitor: &Mutex<Monitor>,
    packets: &Mutex<Packets>,
    session: &Session,
) -> io::Result<()> {
    let mut source = probe.capture(adapter, filter)?;
    let (mut asked, mut lost) = (None::<Instant>, 0);
    while !session.stop.load(Ordering::Relaxed) {
        // Read outside the lock, so the window does not have to wait.
        let mut batch = Vec::new();
        let until = Instant::now() + BATCH;
        let mut failed = None;
        while Instant::now() < until {
            match source.next_packet() {
                Ok(Some(raw)) => {
                    let link = source.link_type().into();
                    let read = dissect(link, &raw.data);
                    batch.push((raw, link, read));
                }
                Ok(None) => break,
                Err(SourceError::Io(error)) => failed = Some(error),
                Err(_) => failed = Some(io::ErrorKind::InvalidData.into()),
            }
            if failed.is_some() {
                break;
            }
        }
        // Known before what comes after them is added.
        let missed = source.missed();
        let ours = lock(monitor).addresses().clone();
        let pending = {
            let mut packets = lock(packets);
            if missed > 0 {
                packets.fell_behind();
            }
            for (raw, link, read) in batch {
                packets.add(raw, link, read, &ours);
            }
            packets.pending()
        };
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
