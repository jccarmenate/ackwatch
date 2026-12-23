//! La sesión ETW: tráfico por proceso y procesos que empiezan y acaban, en el momento.

use std::{
    net::{IpAddr, SocketAddr},
    os::windows::io::{FromRawHandle, OwnedHandle},
};

use ferrisetw::{
    EventRecord,
    parser::Parser,
    provider::Provider,
    schema_locator::SchemaLocator,
    trace::{TraceProperties, UserTrace, stop_trace_by_name},
};
use vigia_engine::system::{EventSink, ProcessInfo, SourceEvent};
use vigia_protocol::{BasicReason, Proto};
use windows::{
    Win32::{
        Foundation::{ERROR_ALREADY_EXISTS, GetLastError, HANDLE},
        Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation},
        System::{
            Diagnostics::Etw::{
                CONTROLTRACE_HANDLE, ControlTraceW, EVENT_TRACE_CONTROL_QUERY,
                EVENT_TRACE_PROPERTIES,
            },
            Threading::{CreateMutexW, GetCurrentProcess, OpenProcessToken},
        },
    },
    core::{HSTRING, Owned, w},
};

use crate::process;

const SESSION: &str = "vigia-monitor";
const KERNEL_NETWORK: &str = "7DD42A49-5329-4832-8DFD-43D979153A88";
const KERNEL_PROCESS: &str = "22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716";

/// Al soltarla se detiene. Los campos se sueltan en orden: primero la sesión y después el
/// mutex, para que otra Vigía no la dé por huérfana mientras se cierra.
pub struct EtwSession {
    _trace: UserTrace,
    _only_one: OwnedHandle,
}

impl EtwSession {
    pub fn start(sink: EventSink) -> Result<Self, BasicReason> {
        if !is_elevated() {
            return Err(BasicReason::NotElevated);
        }
        let only_one = lock_session()?;
        // Con el mutex en la mano, una sesión con este nombre es de una Vigía que murió.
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
        let processes = Provider::by_guid(KERNEL_PROCESS)
            .any(0x10) // procesos, sin hilos ni bibliotecas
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
            .enable(processes)
            .start_and_process()
            .map_err(|_| BasicReason::EtwFailed)?;
        Ok(Self {
            _trace: trace,
            _only_one: only_one,
        })
    }

    /// Eventos que Windows no pudo entregar desde que se abrió la sesión.
    pub fn lost_events(&self) -> u64 {
        // ferrisetw no expone los contadores: se piden directamente a Windows.
        #[repr(C)]
        #[derive(Default)]
        struct Query {
            properties: EVENT_TRACE_PROPERTIES,
            names: [[u16; 32]; 16], // sitio para los dos nombres que escribe Windows
        }
        let mut query = Query::default();
        query.properties.Wnode.BufferSize = size_of::<Query>() as u32;
        query.properties.LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        query.properties.LogFileNameOffset = query.properties.LoggerNameOffset + 512;
        // SAFETY: `query` mide lo que dice su cabecera.
        let code = unsafe {
            ControlTraceW(
                CONTROLTRACE_HANDLE::default(),
                &HSTRING::from(SESSION),
                (&raw mut query).cast(),
                EVENT_TRACE_CONTROL_QUERY,
            )
        };
        if code.is_err() {
            return 0;
        }
        u64::from(query.properties.EventsLost) + u64::from(query.properties.RealTimeBuffersLost)
    }
}

pub fn is_elevated() -> bool {
    let mut token = HANDLE::default();
    let mut elevation = TOKEN_ELEVATION::default();
    let size = size_of::<TOKEN_ELEVATION>() as u32;
    let mut used = 0;
    // SAFETY: el token se cierra al soltarlo y el destino mide `size`.
    let read = unsafe {
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).and_then(|()| {
            let token = Owned::new(token);
            let target = Some((&raw mut elevation).cast());
            GetTokenInformation(*token, TokenElevation, target, size, &mut used)
        })
    };
    read.is_ok() && elevation.TokenIsElevated != 0
}

/// Solo una Vigía a la vez puede tener la sesión, en todo el equipo.
fn lock_session() -> Result<OwnedHandle, BasicReason> {
    // SAFETY: se lee el error antes de cualquier otra llamada y el handle pasa a ser nuestro.
    unsafe {
        let mutex = CreateMutexW(None, false, w!(r"Global\vigia-monitor"));
        let exists = GetLastError() == ERROR_ALREADY_EXISTS;
        // Si no se deja abrir, es que lo creó otro usuario.
        let mutex = OwnedHandle::from_raw_handle(mutex.map_err(|_| BasicReason::AlreadyRunning)?.0);
        if exists {
            return Err(BasicReason::AlreadyRunning);
        }
        Ok(mutex)
    }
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
    let schema = schemas.event_schema(record).ok()?;
    let parser = Parser::create(record, &schema);
    let addr = |ip: &str, port: &str| {
        let ip: IpAddr = parser.try_parse(ip).ok()?;
        // La librería no convierte el puerto, que viene en orden de red.
        let port: u16 = parser.try_parse(port).ok()?;
        Some(SocketAddr::new(ip, u16::from_be(port)))
    };
    let (mut local, mut remote) = (addr("saddr", "sport")?, addr("daddr", "dport")?);
    let (received, bytes) = match kind {
        Kind::Close => return Some(SourceEvent::TcpClosed { local, remote }),
        Kind::Open => (false, 0),
        Kind::Data { received } => (received, parser.try_parse("size").ok()?),
    };
    // Al recibir, UDP da el origen del paquete como `saddr`; TCP da siempre el extremo local.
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

fn process_event(record: &EventRecord, schemas: &SchemaLocator) -> Option<SourceEvent> {
    let started = match record.event_id() {
        1 => true,
        2 => false,
        _ => return None,
    };
    let schema = schemas.event_schema(record).ok()?;
    let parser = Parser::create(record, &schema);
    let pid = parser.try_parse("ProcessID").ok()?;
    let created: Vec<u8> = parser.try_parse("CreateTime").ok()?;
    let started_ms = process::unix_ms(u64::from_le_bytes(created.try_into().ok()?));
    if !started {
        return Some(SourceEvent::ProcessStopped { pid, started_ms });
    }
    // Llega como `\Device\HarddiskVolume3\...`: sirve para el nombre, no para la ruta.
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
