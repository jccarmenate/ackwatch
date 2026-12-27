//! Packets, through Npcap. It cannot be handed out with Net Controller: whoever wants it installs
//! it, and it is loaded the first time a capture starts.

use std::{
    ffi::{CStr, CString, c_char, c_int, c_uchar, c_void},
    io,
    path::PathBuf,
    ptr::{null, null_mut},
    sync::OnceLock,
};

use controller_engine::source::{LinkType, PacketSource, RawPacket, SourceError};
use windows::{
    Win32::System::{
        LibraryLoader::{GetProcAddress, LOAD_WITH_ALTERED_SEARCH_PATH, LoadLibraryExW},
        SystemInformation::GetSystemDirectoryW,
    },
    core::{HSTRING, PCSTR},
};

/// Whole packets, whatever their size.
const LONGEST: c_int = 262_144;
/// How long it waits for a packet, in milliseconds.
const WAIT: c_int = 50;
/// What fits while this program is busy.
const BUFFER: c_int = 16 << 20;
/// The size of the text where it leaves its errors.
const ERROR: usize = 256;

type Handle = *mut c_void;

/// `pcap_pkthdr`: in Windows, `long` has 32 bits.
#[repr(C)]
struct Header {
    seconds: i32,
    microseconds: i32,
    kept: u32,
    length: u32,
}

/// `pcap_stat`, the one of Windows.
#[repr(C)]
#[derive(Default)]
struct Stats {
    received: u32,
    dropped: u32,
    rest: [u32; 4],
}

/// `bpf_program`: a filter, once understood.
#[repr(C)]
struct Program {
    length: u32,
    steps: *mut c_void,
}

/// What is used of `wpcap.dll`.
struct Library {
    open: unsafe extern "C" fn(*const c_char, c_int, c_int, c_int, *mut c_char) -> Handle,
    buffer: unsafe extern "C" fn(Handle, c_int) -> c_int,
    link: unsafe extern "C" fn(Handle) -> c_int,
    next: unsafe extern "C" fn(Handle, *mut *const Header, *mut *const c_uchar) -> c_int,
    compile: unsafe extern "C" fn(Handle, *mut Program, *const c_char, c_int, u32) -> c_int,
    filter: unsafe extern "C" fn(Handle, *mut Program) -> c_int,
    free: unsafe extern "C" fn(*mut Program),
    stats: unsafe extern "C" fn(Handle, *mut Stats) -> c_int,
    error: unsafe extern "C" fn(Handle) -> *const c_char,
    close: unsafe extern "C" fn(Handle),
}

/// The name Npcap gives to an adapter. The one of the machine itself has its own.
pub fn device(guid: &str, loopback: bool) -> String {
    match loopback {
        true => r"\Device\NPF_Loopback".into(),
        false => format!(r"\Device\NPF_{guid}"),
    }
}

/// By its full path: searching for it could find another one with the same name.
fn path() -> PathBuf {
    let mut text = [0; 260];
    // SAFETY: it writes at most the size of the buffer.
    let length = unsafe { GetSystemDirectoryW(Some(&mut text)) } as usize;
    let system = String::from_utf16_lossy(text.get(..length).unwrap_or_default());
    PathBuf::from(system).join(r"Npcap\wpcap.dll")
}

pub fn installed() -> bool {
    path().exists()
}

/// Once loaded, it stays. If it is not there, it is looked for again the next time.
fn library() -> io::Result<&'static Library> {
    static LIBRARY: OnceLock<Library> = OnceLock::new();
    if let Some(library) = LIBRARY.get() {
        return Ok(library);
    }
    let path = HSTRING::from(path().as_path());
    // SAFETY: the path is absolute and from the system folder. This way it also finds
    // `Packet.dll`, which is next to it.
    let module = unsafe { LoadLibraryExW(&path, None, LOAD_WITH_ALTERED_SEARCH_PATH) }?;
    /// SAFETY: each name has in `pcap.h` the signature of the field it goes to.
    macro_rules! function {
        ($name:literal) => {{
            let found = unsafe { GetProcAddress(module, PCSTR($name.as_ptr().cast())) };
            let found = found.ok_or_else(|| io::Error::other("this Npcap is not known"))?;
            // The field says the type.
            #[allow(clippy::missing_transmute_annotations)]
            unsafe {
                std::mem::transmute(found)
            }
        }};
    }
    let library = Library {
        open: function!(c"pcap_open_live"),
        buffer: function!(c"pcap_setbuff"),
        link: function!(c"pcap_datalink"),
        next: function!(c"pcap_next_ex"),
        compile: function!(c"pcap_compile"),
        filter: function!(c"pcap_setfilter"),
        free: function!(c"pcap_freecode"),
        stats: function!(c"pcap_stats"),
        error: function!(c"pcap_geterr"),
        close: function!(c"pcap_close"),
    };
    Ok(LIBRARY.get_or_init(|| library))
}

pub struct Capture {
    library: &'static Library,
    /// Not null, and closed when this is dropped.
    handle: Handle,
}

impl Capture {
    /// `filter` is in the language of Npcap. If it is not understood, it fails with `InvalidInput`.
    pub fn open(device: &str, filter: &str) -> io::Result<Self> {
        let library = library()?;
        let device = CString::new(device)?;
        let mut why = [0; ERROR];
        // Only what is for this machine: listening to the rest is not promised to work.
        const EVERYTHING: c_int = 0;
        // SAFETY: both texts live during the call, and `why` has the size it asks for.
        let handle =
            unsafe { (library.open)(device.as_ptr(), LONGEST, EVERYTHING, WAIT, why.as_mut_ptr()) };
        if handle.is_null() {
            // SAFETY: it leaves there a text that ends in zero, and it started full of them.
            return Err(io::Error::other(unsafe { text(why.as_ptr()) }));
        }
        let capture = Self { library, handle };
        // With the usual one it works too, only that it fills up sooner.
        // SAFETY: the handle is open.
        unsafe { (library.buffer)(handle, BUFFER) };
        capture.only(filter)?;
        Ok(capture)
    }

    fn only(&self, filter: &str) -> io::Result<()> {
        if filter.trim().is_empty() {
            return Ok(());
        }
        let text = CString::new(filter)?;
        let mut program = Program {
            length: 0,
            steps: null_mut(),
        };
        const OPTIMIZE: c_int = 1;
        /// Only `ip broadcast` needs it: without it, that says so.
        const UNKNOWN_MASK: u32 = u32::MAX;
        let library = self.library;
        // SAFETY: the handle is open, the text ends in zero, and it only writes in `program`.
        let read = unsafe {
            (library.compile)(
                self.handle,
                &mut program,
                text.as_ptr(),
                OPTIMIZE,
                UNKNOWN_MASK,
            )
        };
        if read != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, self.why()));
        }
        // SAFETY: it was just compiled for this handle, which keeps its own copy.
        let set = unsafe { (library.filter)(self.handle, &mut program) };
        // SAFETY: it was compiled, and nobody uses it afterwards.
        unsafe { (library.free)(&mut program) };
        match set {
            0 => Ok(()),
            _ => Err(io::Error::other(self.why())),
        }
    }

    fn why(&self) -> String {
        // SAFETY: the handle is open and its text ends in zero.
        unsafe { text((self.library.error)(self.handle)) }
    }
}

impl PacketSource for Capture {
    fn link_type(&self) -> LinkType {
        // SAFETY: the handle is open.
        match unsafe { (self.library.link)(self.handle) } {
            1 => LinkType::Ethernet,
            // Its own number and the one of the files.
            12 | 101 => LinkType::RawIp,
            other => LinkType::Other(other as u32),
        }
    }

    fn next_packet(&mut self) -> Result<Option<RawPacket>, SourceError> {
        let (mut header, mut data) = (null(), null());
        // SAFETY: the handle is open, and it only writes both pointers.
        match unsafe { (self.library.next)(self.handle, &mut header, &mut data) } {
            1 => {}
            0 => return Ok(None),
            _ => return Err(SourceError::Io(io::Error::other(self.why()))),
        }
        // SAFETY: with a 1, both point to the packet until the next call, and `kept` is how
        // much of it there is.
        let (header, data) = unsafe {
            let header = &*header;
            (
                header,
                std::slice::from_raw_parts(data, header.kept as usize),
            )
        };
        let seconds = u64::from(header.seconds as u32);
        Ok(Some(RawPacket {
            ts_us: seconds * 1_000_000 + u64::from(header.microseconds as u32),
            orig_len: header.length,
            data: data.to_vec(),
        }))
    }

    fn missed(&self) -> u64 {
        let mut stats = Stats::default();
        // SAFETY: the handle is open, and it writes at most what `Stats` takes.
        let done = unsafe { (self.library.stats)(self.handle, &mut stats) };
        if done == 0 { stats.dropped.into() } else { 0 }
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        // SAFETY: it was open, and nobody uses it afterwards.
        unsafe { (self.library.close)(self.handle) }
    }
}

/// SAFETY: it points to a text that ends in zero.
unsafe fn text(text: *const c_char) -> String {
    let text = unsafe { CStr::from_ptr(text) };
    text.to_string_lossy().trim().into()
}

#[cfg(test)]
mod tests {
    use std::{
        net::UdpSocket,
        time::{Duration, Instant},
    };

    use super::*;

    #[test]
    fn what_is_not_there_says_why() {
        // On a machine without Npcap, like the one of the tests on GitHub, that is the reason.
        let Err(error) = Capture::open(&device("{nothing}", false), "") else {
            panic!("it opened an adapter that does not exist")
        };
        assert!(!error.to_string().is_empty());
        assert_eq!(library().is_ok(), installed());
    }

    /// Only where there is Npcap, and only what this test sends to itself.
    #[test]
    fn only_what_the_filter_lets_through() {
        if !installed() {
            return;
        }
        let itself = device("", true);
        let Err(error) = Capture::open(&itself, "port what") else {
            panic!("it took a filter that makes no sense")
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(!error.to_string().is_empty());

        let socket = || UdpSocket::bind("127.0.0.1:0").unwrap();
        let (from, wanted, other) = (socket(), socket(), socket());
        let port = wanted.local_addr().unwrap().port();
        let mut capture = Capture::open(&itself, &format!("udp dst port {port}")).unwrap();
        for _ in 0..20 {
            from.send_to(b"other", other.local_addr().unwrap()).unwrap();
            from.send_to(b"wanted", wanted.local_addr().unwrap())
                .unwrap();
        }
        let mut seen = 0;
        let until = Instant::now() + Duration::from_secs(5);
        while seen < 20 && Instant::now() < until {
            if let Some(packet) = capture.next_packet().unwrap() {
                assert!(packet.data.ends_with(b"wanted"));
                seen += 1;
            }
        }
        assert_eq!(seen, 20);
    }

    #[test]
    fn the_machine_itself_has_its_own_name() {
        assert_eq!(device("{A1}", false), r"\Device\NPF_{A1}");
        assert_eq!(device("{A1}", true), r"\Device\NPF_Loopback");
    }
}
