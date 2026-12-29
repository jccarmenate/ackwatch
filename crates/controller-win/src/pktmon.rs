//! Packets without Npcap: with `pktmon`, which comes with Windows, asks for administrator and only
//! takes one capture at a time on the whole machine. It is told to start and stop, and the packets
//! come through an ETW session of this program. `docs/spikes/S3-native-capture.md` has the format.

use std::{
    io,
    os::windows::{io::OwnedHandle, process::CommandExt},
    path::PathBuf,
    process::Command,
    sync::mpsc::{Receiver, sync_channel},
    time::Duration,
};

use controller_engine::source::{LinkType, PacketSource, RawPacket, SourceError};
use ferrisetw::{
    EventRecord,
    provider::Provider,
    schema_locator::SchemaLocator,
    trace::{TraceProperties, UserTrace, stop_trace_by_name},
};
use windows::{
    Win32::System::{Diagnostics::Etw::EVENT_RECORD, Threading::CREATE_NO_WINDOW},
    core::w,
};

use crate::{etw, folders, service};

const SESSION: &str = "net-controller-capture";
/// The one `pktmon` opens to write its file.
const LOGGER: &str = "PktMon";
const PROVIDER: &str = "4D4F80D9-C8BD-4D73-BB5B-19C90402C5AC";
/// A packet that goes through. The others are the ones Windows drops.
const PACKET: u16 = 160;
/// What each event says before the packet.
const HEAD: usize = 34;
/// How long it waits for a packet.
const WAIT: Duration = Duration::from_millis(50);
/// Those that wait to be read. With more, it is the session that holds them, and counts what it loses.
const WAITING: usize = 4096;

fn program() -> io::Result<PathBuf> {
    Ok(folders::system()?.join("pktmon.exe"))
}

pub fn installed() -> bool {
    program().is_ok_and(|program| program.exists())
}

/// What it says, in the language of Windows.
fn pktmon(arguments: &[&str]) -> io::Result<String> {
    let output = Command::new(program()?)
        .args(arguments)
        .creation_flags(CREATE_NO_WINDOW.0)
        .output()?;
    let text = [output.stdout, output.stderr].concat();
    let text = String::from_utf8_lossy(&text).trim().to_string();
    match output.status.success() {
        true => Ok(text),
        false => Err(io::Error::other(text)),
    }
}

/// Dropped in this order: first nothing else is captured, then the session waits for nobody, and
/// the last one is the place, so that another copy does not take the session for orphaned.
pub struct Capture {
    _driver: Driver,
    packets: Receiver<(LinkType, RawPacket)>,
    /// Of the last packet.
    link: LinkType,
    _trace: UserTrace,
    _only_one: OwnedHandle,
}

/// Leaves the one of Windows as it was.
struct Driver {
    started: bool,
    was_loaded: bool,
}

impl Drop for Driver {
    fn drop(&mut self) {
        if self.started {
            let _ = pktmon(&["stop"]);
        }
        if !self.was_loaded {
            let _ = pktmon(&["unload"]);
        }
    }
}

impl Capture {
    /// `device`: the name Npcap gives to the adapter. It fails with `ResourceBusy` if another
    /// program is capturing, which is left alone.
    pub fn open(device: &str, filter: &str) -> io::Result<Self> {
        if !filter.trim().is_empty() {
            let why = "capturing only a part needs Npcap";
            return Err(io::Error::new(io::ErrorKind::Unsupported, why));
        }
        if !etw::is_elevated() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let only_one = only_one().ok_or(io::ErrorKind::ResourceBusy)?;
        remove_orphan();
        if etw::lost(LOGGER).is_some() {
            return Err(io::ErrorKind::ResourceBusy.into());
        }
        let mut driver = Driver {
            started: false,
            was_loaded: service::runs(w!("PktMon")),
        };
        let guid = device.trim_start_matches(r"\Device\NPF_");
        let component = component(&pktmon(&["list", "--json"])?, guid);
        let component = component.ok_or(io::ErrorKind::NotFound)?;

        let (give, packets) = sync_channel(WAITING);
        let provider = Provider::by_guid(PROVIDER)
            .any(0x12)
            .add_callback(move |record: &EventRecord, _: &SchemaLocator| {
                if let Some(packet) = packet(record, component) {
                    let _ = give.send(packet); // it only fails while closing
                }
            })
            .build();
        let trace = UserTrace::new()
            .named(SESSION.into())
            .set_trace_properties(TraceProperties {
                buffer_size: 256,
                min_buffer: 64,
                max_buffer: 256,
                ..Default::default()
            })
            .enable(provider)
            .start_and_process()
            .map_err(|error| io::Error::other(format!("{error:?}")))?;

        let component = component.to_string();
        // To memory, the smallest there is: to a file it takes 704 MB.
        let said = pktmon(&[
            "start",
            "--capture",
            "--comp",
            &component,
            "--pkt-size",
            "0",
            "--flags",
            "0x12",
            "--log-mode",
            "memory",
            "--file-size",
            "1",
        ])?;
        // If somebody else had already started it, it says so without failing.
        if etw::lost(LOGGER).is_none() {
            return Err(io::Error::other(said));
        }
        driver.started = true;
        // Its own copy is not needed, and when stopping it would be left in a file.
        let _ = stop_trace_by_name(LOGGER);
        Ok(Self {
            _driver: driver,
            packets,
            link: LinkType::Ethernet,
            _trace: trace,
            _only_one: only_one,
        })
    }
}

impl PacketSource for Capture {
    fn link_type(&self) -> LinkType {
        self.link
    }

    /// shortcut: if somebody else runs `pktmon stop`, nothing more comes and it is not told. Only
    /// its translated text says it: look for it there if it happens to anyone.
    fn next_packet(&mut self) -> Result<Option<RawPacket>, SourceError> {
        match self.packets.recv_timeout(WAIT) {
            Ok((link, packet)) => {
                self.link = link;
                Ok(Some(packet))
            }
            Err(_) if etw::lost(SESSION).is_some() => Ok(None),
            Err(_) => Err(SourceError::Io(io::ErrorKind::BrokenPipe.into())),
        }
    }

    fn missed(&self) -> u64 {
        etw::lost(SESSION).unwrap_or(0)
    }
}

/// Turns off what a copy that died left capturing.
pub fn clean() {
    if etw::is_elevated()
        && let Some(_only_one) = only_one()
    {
        remove_orphan();
    }
}

fn only_one() -> Option<OwnedHandle> {
    etw::only_one(w!(r"Global\net-controller-capture"))
}

/// With the place in hand, a session with this name belongs to a copy that died.
fn remove_orphan() {
    if etw::lost(SESSION).is_none() {
        return;
    }
    // Ours is always closed: if there is one, somebody else started capturing later.
    if etw::lost(LOGGER).is_none() {
        let _ = pktmon(&["stop"]);
    }
    let _ = stop_trace_by_name(SESSION);
}

/// The number that `pktmon` gives to an adapter, from its list.
fn component(list: &str, guid: &str) -> Option<u16> {
    let groups: serde_json::Value = serde_json::from_str(list).ok()?;
    let mut components = groups
        .as_array()?
        .iter()
        .filter_map(|group| group["Components"].as_array())
        .flatten();
    let adapter = components.find(|component| {
        let properties = component["Properties"].as_array().into_iter().flatten();
        let mut values = properties.filter_map(|property| property["Value"].as_str());
        values.any(|value| value.eq_ignore_ascii_case(guid))
    })?;
    adapter["Id"].as_u64()?.try_into().ok()
}

fn packet(record: &EventRecord, component: u16) -> Option<(LinkType, RawPacket)> {
    if record.event_id() != PACKET {
        return None;
    }
    // SAFETY: `EventRecord` is `EVENT_RECORD` (`repr(transparent)`), and Windows says where what
    // it carries is, and how much there is, while the event is being told.
    let event = unsafe {
        let record = &*std::ptr::from_ref(record).cast::<EVENT_RECORD>();
        if record.UserData.is_null() {
            return None; // empty: any program can send one
        }
        std::slice::from_raw_parts(record.UserData.cast::<u8>(), record.UserDataLength.into())
    };
    let (link, orig_len, data) = read(event, component)?;
    // From tenths of a microsecond since 1601.
    let ts_us = (record.raw_timestamp() as u64 / 10).saturating_sub(11_644_473_600_000_000);
    let packet = RawPacket {
        ts_us,
        orig_len,
        data,
    };
    Some((link, packet))
}

/// `None` if it is from somewhere else, or is not something a program said.
fn read(event: &[u8], component: u16) -> Option<(LinkType, u32, Vec<u8>)> {
    let (head, data) = event.split_at_checked(HEAD)?;
    let number = |at: usize| u16::from_le_bytes([head[at], head[at + 1]]);
    if number(16) != component {
        return None;
    }
    let (whole, kept) = (u32::from(number(30)), usize::from(number(32)));
    let data = data.get(..kept)?;
    match number(14) {
        1 => Some((LinkType::Ethernet, whole, data.to_vec())),
        2 => {
            let ethernet = ethernet(data)?;
            let removed = (data.len() - ethernet.len()) as u32;
            Some((LinkType::Ethernet, whole.saturating_sub(removed), ethernet))
        }
        3 => Some((LinkType::RawIp, whole, data.to_vec())),
        _ => None,
    }
}

/// What Wi-Fi carries, as Npcap gives it. `None` if it is of the network itself, without data.
/// shortcut: several packets in one (A-MSDU) are left out: adapters give them already apart. Take
/// them apart here if one is seen that does not.
fn ethernet(data: &[u8]) -> Option<Vec<u8>> {
    const DATA: u8 = 2;
    /// What says that a type of Ethernet follows.
    const SNAP: [u8; 6] = [0xaa, 0xaa, 3, 0, 0, 0];
    let (kind, flags) = (*data.first()?, *data.get(1)?);
    if (kind >> 2) & 3 != DATA {
        return None;
    }
    let (to_network, from_network) = (flags & 1 != 0, flags & 2 != 0);
    let (to, from) = match (to_network, from_network) {
        (false, false) => (4, 10),
        (true, false) => (16, 10),
        (false, true) => (4, 16),
        (true, true) => (16, 24),
    };
    let mut head = 24;
    if to_network && from_network {
        head += 6; // the fourth address
    }
    if kind & 0x80 != 0 {
        head += 2; // its priority
        if flags & 0x80 != 0 {
            head += 4;
        }
    }
    let said = data.get(head..)?.strip_prefix(&SNAP)?;
    Some([data.get(to..to + 6)?, data.get(from..from + 6)?, said].concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TO: [u8; 6] = [1; 6];
    const FROM: [u8; 6] = [2; 6];
    const POINT: [u8; 6] = [3; 6];

    fn wifi(kind: u8, flags: u8, addresses: [[u8; 6]; 3], more: &[u8]) -> Vec<u8> {
        let [one, two, three] = addresses;
        let snap = [0xaa, 0xaa, 3, 0, 0, 0, 8, 0];
        [
            &[kind, flags, 0, 0][..],
            &one,
            &two,
            &three,
            &[0, 0],
            more,
            &snap,
            b"hello",
        ]
        .concat()
    }

    fn event(component: u16, kind: u16, whole: u16, data: &[u8]) -> Vec<u8> {
        let mut head = [0; HEAD];
        head[14..16].copy_from_slice(&kind.to_le_bytes());
        head[16..18].copy_from_slice(&component.to_le_bytes());
        head[30..32].copy_from_slice(&whole.to_le_bytes());
        head[32..34].copy_from_slice(&(data.len() as u16).to_le_bytes());
        [&head[..], data].concat()
    }

    #[test]
    fn wifi_is_given_as_ethernet() {
        let expected = [&TO[..], &FROM, &[8, 0], b"hello"].concat();
        let sent = wifi(0x08, 1, [POINT, FROM, TO], &[]);
        assert_eq!(ethernet(&sent), Some(expected.clone()));
        let received = wifi(0x88, 2, [TO, POINT, FROM], &[0; 2]);
        assert_eq!(ethernet(&received), Some(expected.clone()));
        let received = wifi(0x88, 0x82, [TO, POINT, FROM], &[0; 6]);
        assert_eq!(ethernet(&received), Some(expected.clone()));
        let between = wifi(0x08, 3, [POINT, POINT, TO], &FROM);
        assert_eq!(ethernet(&between), Some(expected.clone()));
        let direct = wifi(0x08, 0, [TO, FROM, POINT], &[]);
        assert_eq!(ethernet(&direct), Some(expected));
        // A beacon, one without data and all the cuts.
        assert_eq!(ethernet(&wifi(0x80, 0, [TO, FROM, POINT], &[])), None);
        assert_eq!(ethernet(&sent[..24]), None);
        for end in 0..32 {
            assert!(ethernet(&sent[..end]).is_none_or(|data| data.len() >= 12));
        }
    }

    #[test]
    fn only_the_packets_of_the_adapter() {
        let ip = event(10, 3, 2000, b"packet");
        let expected = (LinkType::RawIp, 2000, b"packet".to_vec());
        assert_eq!(read(&ip, 10), Some(expected));
        assert_eq!(read(&ip, 12), None);
        let sent = wifi(0x08, 1, [POINT, FROM, TO], &[]);
        let (link, whole, data) = read(&event(12, 2, 100, &sent), 12).unwrap();
        assert_eq!((link, data.len()), (LinkType::Ethernet, 19));
        assert_eq!(whole, 100 - 18);
        assert_eq!(read(&event(12, 9, 6, b"packet"), 12), None);
        for end in 0..ip.len() {
            assert_eq!(read(&ip[..end], 10), None);
        }
    }

    #[test]
    fn finds_the_adapter_in_the_list() {
        let list = r#"[{"Group":"a","Components":[
            {"Id":32,"Type":"Filter","Properties":[{"Name":"Miniport ifIndex","Value":3}]},
            {"Id":68,"Type":"Protocol"},
            {"Id":10,"Properties":[{"Name":"ifIndex","Value":3},{"Name":"ifGuid","Value":"{A1-B2}"}]}
        ]},{"Group":"b"}]"#;
        assert_eq!(component(list, "{a1-b2}"), Some(10));
        assert_eq!(component(list, "{A1}"), None);
        assert_eq!(component("Packet Monitor is not running.", "{A1}"), None);
    }

    #[test]
    fn says_why_it_cannot() {
        let kind = |filter| {
            Capture::open("nothing", filter)
                .err()
                .map(|error| error.kind())
        };
        assert_eq!(kind("port 80"), Some(io::ErrorKind::Unsupported));
        if !etw::is_elevated() {
            assert_eq!(kind(""), Some(io::ErrorKind::PermissionDenied));
        }
    }
}
