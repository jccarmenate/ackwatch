//! The ETW session: traffic per process, and processes starting and ending, as it happens.

use std::{
    net::{IpAddr, SocketAddr},
    os::windows::io::{FromRawHandle, OwnedHandle},
    sync::Arc,
};

use controller_engine::system::{EventSink, ProcessInfo, SourceEvent};
use controller_protocol::{BasicReason, Proto};
use ferrisetw::{
    EventRecord,
    parser::Parser,
    provider::{EventFilter, Provider},
    schema::Schema,
    schema_locator::SchemaLocator,
    trace::{TraceProperties, UserTrace, stop_trace_by_name},
};
use windows::{
    Win32::{
        Foundation::{
            ERROR_ALREADY_EXISTS, ERROR_WMI_INSTANCE_NOT_FOUND, GetLastError, HANDLE, NO_ERROR,
        },
        Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation},
        System::{
            Diagnostics::Etw::{
                CONTROLTRACE_HANDLE, ControlTraceW, EVENT_TRACE_CONTROL_QUERY,
                EVENT_TRACE_PROPERTIES,
            },
            Threading::{CreateMutexW, GetCurrentProcess, OpenProcessToken},
        },
    },
    core::{HSTRING, Owned, PCWSTR, w},
};

use crate::process;

const SESSION: &str = "net-controller-monitor";
const KERNEL_NETWORK: &str = "7DD42A49-5329-4832-8DFD-43D979153A88";
const KERNEL_PROCESS: &str = "22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716";
const DNS_CLIENT: &str = "1C95126E-7EEA-49A9-A3FE-A378B03DDB4D";
/// A name was resolved, successfully or not. The process that asked is the one that reports it.
const DNS_DONE: u16 = 3008;

/// Dropping it stops it. Fields are dropped in order: first the session and then the
/// mutex, so that another copy does not take it for orphaned while it closes.
pub struct EtwSession {
    _trace: UserTrace,
    _only_one: OwnedHandle,
}

impl EtwSession {
    pub fn start(sink: EventSink) -> Result<Self, BasicReason> {
        if !is_elevated() {
            return Err(BasicReason::NotElevated);
        }
        let only_one =
            only_one(w!(r"Global\net-controller-monitor")).ok_or(BasicReason::AlreadyRunning)?;
        // With the mutex in hand, a session with this name belongs to a copy that died.
        let _ = stop_trace_by_name(SESSION);

        let network_sink = sink.clone();
        let network = Provider::by_guid(KERNEL_NETWORK)
            .any(0x30) // IPv4 | IPv6
            .add_callback(move |record: &EventRecord, schemas: &SchemaLocator| {
                if let Some(event) = network_event(record, schemas) {
                    network_sink(event);
                }
            })
            .build();
        let names_sink = sink.clone();
        let names = Provider::by_guid(DNS_CLIENT)
            .add_filter(EventFilter::ByEventIds(vec![DNS_DONE]))
            .add_callback(move |record: &EventRecord, schemas: &SchemaLocator| {
                if let Some(event) = name_event(record, schemas) {
                    names_sink(event);
                }
            })
            .build();
        let processes = Provider::by_guid(KERNEL_PROCESS)
            .any(0x10) // processes, without threads or libraries
            .add_callback(move |record: &EventRecord, schemas: &SchemaLocator| {
                if let Some(event) = process_event(record, schemas) {
                    sink(event);
                }
            })
            .build();
        let trace = UserTrace::new()
            .named(SESSION.into())
            .set_trace_properties(TraceProperties {
                buffer_size: 64,
                min_buffer: 64,
                max_buffer: 256,
                ..Default::default()
            })
            .enable(network)
            .enable(names)
            .enable(processes)
            .start_and_process()
            .map_err(|_| BasicReason::EtwFailed)?;
        Ok(Self {
            _trace: trace,
            _only_one: only_one,
        })
    }

    /// Events that Windows could not deliver since the session was opened. `None`: something else
    /// stopped it.
    pub fn lost_events(&self) -> Option<u64> {
        lost(SESSION)
    }
}

/// What a session has lost. `None`: there is none with that name.
pub(crate) fn lost(session: &str) -> Option<u64> {
    // ferrisetw does not expose the counters: they are requested directly from Windows.
    #[repr(C)]
    #[derive(Default)]
    struct Query {
        properties: EVENT_TRACE_PROPERTIES,
        names: [[u16; 32]; 16], // room for the two names Windows writes
    }
    let mut query = Query::default();
    query.properties.Wnode.BufferSize = size_of::<Query>() as u32;
    query.properties.LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
    query.properties.LogFileNameOffset = query.properties.LoggerNameOffset + 512;
    // SAFETY: `query` is as large as its header says.
    let code = unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            &HSTRING::from(session),
            (&raw mut query).cast(),
            EVENT_TRACE_CONTROL_QUERY,
        )
    };
    match code {
        ERROR_WMI_INSTANCE_NOT_FOUND => None,
        NO_ERROR => Some(
            u64::from(query.properties.EventsLost)
                + u64::from(query.properties.RealTimeBuffersLost),
        ),
        _ => Some(0),
    }
}

pub fn is_elevated() -> bool {
    let mut token = HANDLE::default();
    let mut elevation = TOKEN_ELEVATION::default();
    let size = size_of::<TOKEN_ELEVATION>() as u32;
    let mut used = 0;
    // SAFETY: the token is closed when dropped and the destination is `size` large.
    let read = unsafe {
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).and_then(|()| {
            let token = Owned::new(token);
            let target = Some((&raw mut elevation).cast());
            GetTokenInformation(*token, TokenElevation, target, size, &mut used)
        })
    };
    read.is_ok() && elevation.TokenIsElevated != 0
}

/// Only one copy at a time can hold each session, on the whole machine. `None`: another has it.
pub(crate) fn only_one(name: PCWSTR) -> Option<OwnedHandle> {
    // SAFETY: the error is read before any other call, and the handle becomes ours.
    unsafe {
        let mutex = CreateMutexW(None, false, name);
        let exists = GetLastError() == ERROR_ALREADY_EXISTS;
        // If it cannot be opened, another user created it.
        let mutex = OwnedHandle::from_raw_handle(mutex.ok()?.0);
        (!exists).then_some(mutex)
    }
}

/// What its fields are, as Windows describes them. Any program can send a notice as if it were from
/// Windows: with a description of its own it could say anything, and some end this program.
fn schema(record: &EventRecord, schemas: &SchemaLocator) -> Option<Arc<Schema>> {
    let own = record.extended_data().iter().any(|item| item.is_tlg());
    (!own).then(|| schemas.event_schema(record).ok())?
}

fn network_event(record: &EventRecord, schemas: &SchemaLocator) -> Option<SourceEvent> {
    enum Kind {
        Open,
        Data { received: bool },
        Close,
    }
    let (proto, kind) = match record.event_id() {
        10 | 26 => (Proto::Tcp, Kind::Data { received: false }),
        11 | 27 => (Proto::Tcp, Kind::Data { received: true }),
        12 | 28 | 15 | 31 => (Proto::Tcp, Kind::Open),
        13 | 29 => (Proto::Tcp, Kind::Close),
        42 | 58 => (Proto::Udp, Kind::Data { received: false }),
        43 | 59 => (Proto::Udp, Kind::Data { received: true }),
        _ => return None,
    };
    let schema = schema(record, schemas)?;
    let parser = Parser::create(record, &schema);
    let addr = |ip: &str, port: &str| {
        let ip: IpAddr = parser.try_parse(ip).ok()?;
        // The library does not convert the port, which comes in network order.
        let port: u16 = parser.try_parse(port).ok()?;
        Some(SocketAddr::new(ip, u16::from_be(port)))
    };
    let (mut local, mut remote) = (addr("saddr", "sport")?, addr("daddr", "dport")?);
    let (received, bytes) = match kind {
        Kind::Close => return Some(SourceEvent::TcpClosed { local, remote }),
        Kind::Open => (false, 0),
        Kind::Data { received } => (received, parser.try_parse("size").ok()?),
    };
    // On receive, UDP gives the packet's source as `saddr`; TCP always gives the local end.
    if proto == Proto::Udp && received {
        std::mem::swap(&mut local, &mut remote);
    }
    Some(SourceEvent::Traffic {
        proto,
        local,
        remote,
        pid: parser.try_parse("PID").ok().filter(|pid| *pid != 0)?,
        received,
        bytes,
    })
}

fn name_event(record: &EventRecord, schemas: &SchemaLocator) -> Option<SourceEvent> {
    if record.event_id() != DNS_DONE {
        return None;
    }
    let schema = schema(record, schemas)?;
    let parser = Parser::create(record, &schema);
    let results: String = parser.try_parse("QueryResults").ok()?;
    let addresses = addresses(&results);
    (!addresses.is_empty()).then_some(SourceEvent::Resolved {
        pid: record.process_id(),
        name: parser.try_parse("QueryName").ok()?,
        addresses,
    })
}

/// From `type:  5 other.name;::ffff:93.184.216.34;`, the addresses.
fn addresses(results: &str) -> Vec<IpAddr> {
    let parts = results.split(';');
    parts.filter_map(|part| part.trim().parse().ok()).collect()
}

fn process_event(record: &EventRecord, schemas: &SchemaLocator) -> Option<SourceEvent> {
    let started = match record.event_id() {
        1 => true,
        2 => false,
        _ => return None,
    };
    let schema = schema(record, schemas)?;
    let parser = Parser::create(record, &schema);
    let pid = parser.try_parse("ProcessID").ok()?;
    let created: Vec<u8> = parser.try_parse("CreateTime").ok()?;
    let started_ms = process::unix_ms(u64::from_le_bytes(created.try_into().ok()?));
    if !started {
        return Some(SourceEvent::ProcessStopped { pid, started_ms });
    }
    // It arrives as `\Device\HarddiskVolume3\...`: good for the name, not for the path.
    let Ok(image) = parser.try_parse::<String>("ImageName") else {
        return process::describe(pid).map(SourceEvent::ProcessStarted);
    };
    let mut process = ProcessInfo {
        pid,
        started_ms,
        parent_pid: parser.try_parse("ParentProcessID").ok()?,
        name: image.rsplit('\\').next().unwrap_or(&image).into(),
        path: None,
        command_line: None,
        user: None,
    };
    process::enrich(&mut process);
    Some(SourceEvent::ProcessStarted(process))
}

#[cfg(test)]
mod tests {
    use std::{path::Path, sync::mpsc, time::Duration};

    use ferrisetw::FileTrace;
    use windows::{
        Win32::System::Diagnostics::Etw::{
            CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_DATA_DESCRIPTOR,
            EVENT_DATA_DESCRIPTOR_0, EVENT_DESCRIPTOR, EVENT_TRACE_CONTROL_STOP,
            EVENT_TRACE_FILE_MODE_SEQUENTIAL, EVENT_TRACE_PRIVATE_IN_PROC,
            EVENT_TRACE_PRIVATE_LOGGER_MODE, EnableTraceEx2, EventRegister, EventUnregister,
            EventWriteTransfer, REGHANDLE, StartTraceW, WNODE_FLAG_TRACED_GUID,
        },
        core::GUID,
    };

    use super::*;

    /// Writes, as any program can, a notice that says it is from the DNS client and brings its own
    /// description: one field, of that kind.
    fn forge(file: &Path, kind: u8, data: &[u8]) {
        #[repr(C)]
        #[derive(Default)]
        struct Properties {
            properties: EVENT_TRACE_PROPERTIES,
            names: [[[u16; 32]; 16]; 2],
        }
        let provider = GUID::try_from(DNS_CLIENT).unwrap();
        let mut asked = Properties::default();
        asked.properties.Wnode.BufferSize = size_of::<Properties>() as u32;
        asked.properties.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        asked.properties.Wnode.Guid = provider;
        asked.properties.LogFileMode = EVENT_TRACE_FILE_MODE_SEQUENTIAL
            | EVENT_TRACE_PRIVATE_LOGGER_MODE
            | EVENT_TRACE_PRIVATE_IN_PROC;
        let names = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        (
            asked.properties.LoggerNameOffset,
            asked.properties.LogFileNameOffset,
        ) = (names, names + 1024);
        for (to, unit) in asked.names[1]
            .as_flattened_mut()
            .iter_mut()
            .zip(HSTRING::from(file).iter())
        {
            *to = *unit;
        }
        let named = |rest: &[u8]| [&(rest.len() as u16 + 2).to_le_bytes()[..], rest].concat();
        let pieces = [
            (2, named(b"Forged\0")),
            (
                1,
                named(&[b"\0Notice\0QueryResults\0", &[kind][..]].concat()),
            ),
            (0, data.to_vec()),
        ];
        let pieces = pieces
            .each_ref()
            .map(|(what, bytes)| EVENT_DATA_DESCRIPTOR {
                Ptr: bytes.as_ptr() as u64,
                Size: bytes.len() as u32,
                Anonymous: EVENT_DATA_DESCRIPTOR_0 { Reserved: *what },
            });
        let event = EVENT_DESCRIPTOR {
            Id: DNS_DONE,
            Channel: 11, // the one of those that bring their description
            Level: 4,
            Keyword: 1,
            ..Default::default()
        };
        let (mut writer, mut session) = (REGHANDLE::default(), CONTROLTRACE_HANDLE::default());
        // SAFETY: every pointer is to something that lives until the end.
        unsafe {
            assert_eq!(EventRegister(&provider, None, None, &mut writer), 0);
            let name = HSTRING::from("ackwatch-forged");
            let done = StartTraceW(&mut session, &name, (&raw mut asked).cast());
            assert_eq!(done, NO_ERROR);
            let on = EVENT_CONTROL_CODE_ENABLE_PROVIDER.0;
            let done = EnableTraceEx2(session, &provider, on, 5, 0, 0, 0, None);
            assert_eq!(done, NO_ERROR);
            assert_eq!(
                EventWriteTransfer(writer, &event, None, None, Some(&pieces)),
                0
            );
            let asked = (&raw mut asked).cast();
            let _ = ControlTraceW(session, &name, asked, EVENT_TRACE_CONTROL_STOP);
            EventUnregister(writer);
        }
    }

    #[test]
    fn a_notice_that_describes_itself_is_not_believed() {
        // One that looks right, and one of a kind that ends whoever reads it.
        for (kind, data) in [
            (1, &b"1\0.\x001\0.\x001\0.\x001\0\0\0"[..]),
            (22, &[2, 0, 65, 0]),
        ] {
            let folder = tempfile::tempdir().unwrap();
            forge(&folder.path().join("notice.etl"), kind, data);
            // Windows adds something to its name.
            let mut files = std::fs::read_dir(folder.path()).unwrap();
            let file = files.next().unwrap().unwrap().path();
            let (said, heard) = mpsc::channel();
            let trace = FileTrace::new(file, move |record, schemas| {
                if record.event_id() == DNS_DONE {
                    let _ = said.send(name_event(record, schemas).is_some());
                }
            });
            let _trace = trace.start_and_process().unwrap();
            let believed = heard.recv_timeout(Duration::from_secs(10));
            assert_eq!(believed, Ok(false), "{kind}");
        }
    }

    #[test]
    fn only_the_addresses_of_an_answer() {
        let expected: [IpAddr; 2] = [
            "::ffff:93.184.216.34".parse().unwrap(),
            "2606:2800:21f::1".parse().unwrap(),
        ];
        let answer = "type:  5 cdn.example.net;::ffff:93.184.216.34;2606:2800:21f::1;";
        assert_eq!(addresses(answer), expected);
        assert!(addresses("").is_empty());
    }
}
