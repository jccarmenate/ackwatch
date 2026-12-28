//! The thread that captures packets. Only when asked: it keeps what the programs say.

use std::{
    fs::File,
    io::{self, BufReader},
    path::Path,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{Receiver, RecvTimeoutError, channel},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use controller_dissect::dissect;
use controller_protocol::{
    CaptureCommand, CaptureDisk, CaptureFile, CaptureMeans, Event, Keep, Short,
};

use crate::{
    monitor::Monitor,
    packets::{self, Packets},
    parts::{self, Parts},
    replay::PcapFileSource,
    runner::{Runner, lock},
    source::{PacketSource, SourceError},
    system::Probe,
};

/// How often what was read is delivered.
const BATCH: Duration = Duration::from_millis(50);
/// Of a file, how many are delivered at once.
const PIECE: usize = 4096;
/// How often it is asked whose the new traffic is: some connections last very little.
const OWNERS_EVERY: Duration = Duration::from_millis(100);
/// How long the window waits for a disk. If it takes longer, it is told later.
const SOON: Duration = Duration::from_millis(300);

#[derive(Default)]
pub struct Capture {
    packets: Arc<Mutex<Packets>>,
    adapter: Option<String>,
    /// What was lost in the previous ones.
    missed: u64,
    session: Option<(Arc<Session>, JoinHandle<()>)>,
    /// Where the packets are too: they come from it, or a long capture has left them there.
    file: Arc<Mutex<Option<CaptureFile>>>,
    /// What the last one left on disk.
    disk: Option<CaptureDisk>,
    /// What comes of saving them, when it ends.
    saving: Option<Receiver<io::Result<u32>>>,
}

#[derive(Default)]
struct Session {
    /// Nothing else is captured. What is left may still be on its way to the disk.
    stop: AtomicBool,
    missed: AtomicU64,
    disk: Mutex<Option<CaptureDisk>>,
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
        status.file = lock(&self.file).clone().map(Box::new);
        status.disk = self.disk.clone().map(Box::new);
        if let Some((session, _)) = &self.session {
            status.running = !ended;
            status.stopping = self.stopping();
            if let Some(Some(error)) = &*lock(&session.end) {
                status.problem = Some(error.to_string());
                status.bad_filter = error.kind() == io::ErrorKind::InvalidInput;
                status.busy = error.kind() == io::ErrorKind::ResourceBusy;
            }
            status.missed += session.missed.load(Ordering::Relaxed);
            status.disk = lock(&session.disk).clone().map(Box::new);
            // When it ends, the rest is saved too.
            let disk = status.disk.as_ref();
            let kept = status.running && disk.is_some_and(|disk| disk.problem.is_none());
            status.unsaved &= !kept;
        }
        Event::Capture(status)
    }

    pub fn command(&mut self, command: CaptureCommand, runner: &Runner) -> Result<(), SourceError> {
        match command {
            CaptureCommand::Start {
                adapter,
                filter,
                keep,
            } => {
                self.stop();
                // Those of a file are of another moment, or of another computer.
                if lock(&self.file).is_some() {
                    self.clear();
                }
                self.disk = None;
                self.packets().resume();
                self.adapter = Some(adapter.clone());
                let session = Arc::<Session>::default();
                let (probe, monitor) = (runner.probe.clone(), runner.monitor.clone());
                let (packets, shared) = (self.packets.clone(), session.clone());
                let file = self.file.clone();
                let thread = thread::spawn(move || {
                    let mut disk = Disk {
                        parts: None,
                        packets: &packets,
                        status: &shared.disk,
                    };
                    let source = probe.capture(&adapter, &filter);
                    let end = source.and_then(|source| {
                        if let Some(keep) = keep {
                            disk.start(keep, &probe);
                        }
                        listen(source, &*probe, &monitor, &packets, &shared, &mut disk)
                    });
                    shared.stop.store(true, Ordering::Relaxed);
                    if let Some(last) = disk.end() {
                        *lock(&file) = Some(parts::file(last));
                    }
                    *lock(&shared.end) = Some(end.err());
                });
                self.session = Some((session, thread));
            }
            CaptureCommand::Stop => self.stop_soon(),
            CaptureCommand::Clear => self.clear(),
            CaptureCommand::Open { path } => {
                // Before losing anything, what can be known at once.
                let source = PcapFileSource::open(Path::new(&path))?;
                self.stop();
                self.clear();
                let file = self.file.clone();
                *lock(&file) = Some(parts::file(path));
                let session = Arc::<Session>::default();
                let (packets, shared) = (self.packets.clone(), session.clone());
                let thread = thread::spawn(move || {
                    let short = read(source, &packets, &shared);
                    if let Some(file) = &mut *lock(&file) {
                        file.short = short;
                    }
                    *lock(&shared.end) = Some(None);
                });
                self.session = Some((session, thread));
            }
        }
        Ok(())
    }

    /// How many there were. `None`: it goes on, and `saved` says when it ends.
    pub fn save(&mut self, path: String) -> Option<io::Result<u32>> {
        self.finish_saving();
        let (tell, saving) = channel();
        let (packets, all) = (self.packets.clone(), self.packets().all());
        thread::spawn(move || {
            let done = packets::save(Path::new(&path), &all);
            if done.is_ok() {
                lock(&packets).saved(&all);
            }
            let _ = tell.send(done.map(|()| all.len() as u32));
        });
        self.saving = Some(saving);
        self.saved(SOON)
    }

    /// What came of the last `save`, only once. `None`: it goes on.
    pub fn saved(&mut self, patience: Duration) -> Option<io::Result<u32>> {
        let Some(saving) = &self.saving else {
            return Some(Err(io::ErrorKind::NotFound.into()));
        };
        let done = match saving.recv_timeout(patience) {
            Err(RecvTimeoutError::Timeout) => return None,
            Err(RecvTimeoutError::Disconnected) => Err(io::ErrorKind::Other.into()),
            Ok(done) => done,
        };
        self.saving = None;
        Some(done)
    }

    fn finish_saving(&mut self) {
        if let Some(saving) = self.saving.take() {
            let _ = saving.recv();
        }
    }

    fn clear(&mut self) {
        // They are on their way to the disk, and it says so when it ends.
        if self.stopping() {
            self.stop();
        }
        // The rest of a file is not wanted either.
        let from_a_file = lock(&self.file).take().is_some();
        if from_a_file {
            self.stop();
        }
        self.disk = None;
        self.packets().clear();
        self.missed = 0;
        if let Some((session, _)) = &self.session {
            session.missed.store(0, Ordering::Relaxed);
        }
    }

    /// Writing over the file they came from would lose what is not here.
    pub fn would_lose(&self, path: &Path) -> bool {
        lock(&self.file).as_ref().is_some_and(|file| {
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

    fn stopping(&self) -> bool {
        let session = self.session.as_ref();
        self.active() && session.is_some_and(|(session, _)| session.stop.load(Ordering::Relaxed))
    }

    /// Without waiting for the disk more than a moment.
    fn stop_soon(&mut self) {
        let Some((session, thread)) = &self.session else {
            return;
        };
        session.stop.store(true, Ordering::Relaxed);
        let until = Instant::now() + SOON;
        while !thread.is_finished() {
            if Instant::now() >= until {
                return;
            }
            thread::sleep(Duration::from_millis(5));
        }
        self.stop();
    }

    fn stop(&mut self) {
        if let Some((session, thread)) = self.session.take() {
            session.stop.store(true, Ordering::Relaxed);
            let _ = thread.join();
            self.missed += session.missed.load(Ordering::Relaxed);
            self.disk = lock(&session.disk).take();
        }
    }
}

/// Where what no longer fits in memory goes, if it was asked to.
struct Disk<'a> {
    parts: Option<Parts>,
    packets: &'a Mutex<Packets>,
    status: &'a Mutex<Option<CaptureDisk>>,
}

impl Disk<'_> {
    fn start(&mut self, keep: Keep, probe: &Arc<dyn Probe>) {
        let room = lock(self.packets).room();
        let probe = probe.clone();
        let free = Box::new(move |folder: &Path| probe.free_space(folder));
        match Parts::new(keep.start, keep.most_bytes, room, free) {
            Ok(parts) => {
                *lock(self.status) = Some(parts.status());
                self.parts = Some(parts);
                lock(self.packets).keep_old(true);
            }
            Err(error) => self.fail(&error),
        }
    }

    /// Outside the lock of the packets: the disk may take its time.
    fn write(&mut self) {
        let Some(parts) = &mut self.parts else {
            return;
        };
        let old = lock(self.packets).take_old();
        match parts.add(&old) {
            Ok(()) => *lock(self.status) = Some(parts.status()),
            Err(error) => self.fail(&error),
        }
    }

    /// The last of the files. Outside the lock too.
    fn end(mut self) -> Option<String> {
        let parts = self.parts.as_mut()?;
        let (old, rest) = {
            let mut packets = lock(self.packets);
            let both = (packets.take_old(), packets.all());
            packets.keep_old(false);
            both
        };
        match parts.add(&old).and_then(|()| parts.end(&rest)) {
            Ok(last) => {
                lock(self.packets).saved(&rest);
                *lock(self.status) = Some(parts.status());
                Some(last?.to_string_lossy().into_owned())
            }
            Err(error) => {
                self.fail(&error);
                None
            }
        }
    }

    /// It goes on as if it had not been asked to.
    fn fail(&mut self, error: &io::Error) {
        let done = self.parts.take().map(|parts| parts.status());
        lock(self.packets).keep_old(false);
        *lock(self.status) = Some(CaptureDisk {
            problem: Some(error.to_string()),
            full: error.kind() == io::ErrorKind::StorageFull,
            ..done.unwrap_or_default()
        });
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.finish_saving();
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
    mut source: Box<dyn PacketSource>,
    probe: &dyn Probe,
    monitor: &Mutex<Monitor>,
    packets: &Mutex<Packets>,
    session: &Session,
    disk: &mut Disk,
) -> io::Result<()> {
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
        disk.write();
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
