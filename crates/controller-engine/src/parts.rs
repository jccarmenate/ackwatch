//! A long capture, on disk: what no longer fits in memory goes to files, each of which does when it
//! is opened.

use std::{
    fs::{self, File},
    io::{self, BufWriter, ErrorKind},
    path::{Path, PathBuf},
};

use controller_protocol::{CaptureDisk, CaptureFile};

use crate::packets::{Old, Packets, Writer};

/// What is always left free.
const RESERVE: u64 = 1 << 30;
const MARK: &str = "-part";
const ENDING: &str = ".pcapng";

/// How much is free in the disk of a folder.
pub type Free = Box<dyn Fn(&Path) -> io::Result<u64> + Send>;

pub struct Parts {
    /// The folder, and how their names begin.
    start: String,
    most: u64,
    /// How many packets and bytes fit in each one.
    room: (usize, usize),
    free: Free,
    /// Those that are over, the oldest first, and what they take.
    over: Vec<(PathBuf, u64)>,
    now: Part,
    number: u32,
    gone: bool,
}

struct Part {
    path: PathBuf,
    writer: Writer<BufWriter<File>>,
    packets: usize,
    bytes: usize,
}

impl Parts {
    pub fn new(start: String, most: u64, room: (usize, usize), free: Free) -> io::Result<Self> {
        let mut over = Vec::new();
        make_room(&mut over, &start, most, room.1, &free)?;
        Ok(Self {
            now: Part::new(&start, 1)?,
            start,
            most,
            room,
            free,
            over,
            number: 1,
            gone: false,
        })
    }

    pub fn add(&mut self, old: &[Old]) -> io::Result<()> {
        for packet in old {
            let bytes = self.now.bytes + packet.bytes();
            if self.now.packets >= self.room.0 || bytes > self.room.1 {
                self.next()?;
            }
            self.now.writer.add(packet)?;
            self.now.packets += 1;
            self.now.bytes += packet.bytes();
        }
        Ok(())
    }

    fn next(&mut self) -> io::Result<()> {
        self.now.writer.flush()?;
        let bytes = self.now.path.metadata()?.len();
        self.over.push((self.now.path.clone(), bytes));
        self.gone |= make_room(
            &mut self.over,
            &self.start,
            self.most,
            self.room.1,
            &self.free,
        )?;
        self.number += 1;
        self.now = Part::new(&self.start, self.number)?;
        Ok(())
    }

    /// What is still in memory is the last part. `None`: there was nothing.
    pub fn end(&mut self, packets: &Packets) -> io::Result<Option<PathBuf>> {
        if self.now.packets > 0 {
            self.next()?;
        }
        if packets.is_empty() {
            fs::remove_file(&self.now.path)?;
            return Ok(None);
        }
        packets.write(&mut self.now.writer)?;
        self.now.writer.flush()?;
        self.now.bytes = self.now.path.metadata()?.len() as usize;
        Ok(Some(self.now.path.clone()))
    }

    pub fn status(&self) -> CaptureDisk {
        let over: u64 = self.over.iter().map(|(_, bytes)| bytes).sum();
        CaptureDisk {
            bytes: over + self.now.bytes as u64,
            gone: self.gone,
            ..CaptureDisk::default()
        }
    }
}

impl Part {
    fn new(start: &str, number: u32) -> io::Result<Self> {
        let path = PathBuf::from(name(start, number));
        // What is there is somebody else's.
        let file = File::create_new(&path)?;
        Ok(Self {
            path,
            writer: Writer::new(BufWriter::with_capacity(1 << 20, file))?,
            packets: 0,
            bytes: 0,
        })
    }
}

/// Deletes the oldest ones until another one fits in `most`. Whether there were any.
fn make_room(
    over: &mut Vec<(PathBuf, u64)>,
    start: &str,
    most: u64,
    part: usize,
    free: &Free,
) -> io::Result<bool> {
    let folder = Path::new(start).parent().unwrap_or(Path::new("."));
    let (part, mut gone) = (part as u64, false);
    while over.iter().map(|(_, bytes)| bytes).sum::<u64>() + part > most {
        // Another program may have one open.
        let deleted = over.iter().position(|(path, _)| {
            let done = fs::remove_file(path);
            done.is_ok() || done.is_err_and(|error| error.kind() == ErrorKind::NotFound)
        });
        over.remove(deleted.ok_or(ErrorKind::StorageFull)?);
        gone = true;
    }
    match free(folder)? >= part + RESERVE {
        true => Ok(gone),
        false => Err(ErrorKind::StorageFull.into()),
    }
}

fn name(start: &str, number: u32) -> String {
    format!("{start}{MARK}{number:04}{ENDING}")
}

/// With the parts before and after it, if it is one and they are there.
pub fn file(path: String) -> CaptureFile {
    let part = path.strip_suffix(ENDING).and_then(|rest| {
        let (start, number) = rest.rsplit_once(MARK)?;
        Some((start, number.parse::<u32>().ok()?))
    });
    let beside = |other: Option<u32>| {
        let name = name(part?.0, other?);
        Path::new(&name).is_file().then_some(name)
    };
    CaptureFile {
        before: beside(part.and_then(|(_, number)| number.checked_sub(1))),
        after: beside(part.and_then(|(_, number)| number.checked_add(1))),
        path,
        short: None,
    }
}
