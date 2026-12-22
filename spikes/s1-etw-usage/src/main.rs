//! S1: bytes de red por proceso con ETW. Necesita terminal de administrador.

use std::{
    collections::HashMap,
    error::Error,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use ferrisetw::{
    EventRecord,
    parser::Parser,
    provider::Provider,
    schema_locator::SchemaLocator,
    trace::{TraceProperties, UserTrace, stop_trace_by_name},
};
use windows::{
    Win32::{
        Foundation::CloseHandle,
        System::{
            Diagnostics::Etw::{
                CONTROLTRACE_HANDLE, ControlTraceW, EVENT_TRACE_CONTROL_QUERY,
                EVENT_TRACE_PROPERTIES,
            },
            SystemInformation::GetSystemTimePreciseAsFileTime,
            Threading::{
                OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
                QueryFullProcessImageNameW,
            },
        },
    },
    core::{HSTRING, PWSTR},
};

const SESSION: &str = "vigia-s1";
const KERNEL_NETWORK: &str = "7DD42A49-5329-4832-8DFD-43D979153A88";

#[derive(Default)]
struct Usage {
    name: String,
    rx: u64,
    tx: u64,
    tcp_rx: u64,
    udp_rx: u64,
    /// Valores en el informe anterior, para calcular la velocidad.
    last: (u64, u64),
}

#[derive(Default)]
struct Stats {
    by_pid: HashMap<u32, Usage>,
    /// (pid, proto, local, remoto) → (recibido, enviado)
    by_conn: HashMap<(u32, &'static str, SocketAddr, SocketAddr), (u64, u64)>,
    events: u64,
    parse_errors: u64,
    latency_ms: Vec<u32>,
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let seconds: u64 = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => 120,
        ["--seconds", n] => n.parse()?,
        _ => return Err("uso: s1-etw-usage [--seconds N]".into()),
    };

    let stats = Arc::new(Mutex::new(Stats::default()));
    let sink = stats.clone();
    let provider = Provider::by_guid(KERNEL_NETWORK)
        .any(0x30) // IPv4 | IPv6
        .add_callback(move |record: &EventRecord, schemas: &SchemaLocator| {
            on_event(&mut sink.lock().unwrap(), record, schemas);
        })
        .build();

    // Una ejecución anterior que muriera a medias deja la sesión abierta.
    let _ = stop_trace_by_name(SESSION);
    let trace = UserTrace::new()
        .named(SESSION.into())
        .set_trace_properties(TraceProperties {
            buffer_size: 64,
            min_buffer: 64,
            max_buffer: 256,
            ..Default::default()
        })
        .enable(provider)
        .start_and_process()
        .map_err(|e| {
            format!("no se pudo abrir la sesión ETW (¿terminal de administrador?): {e:?}")
        })?;
    println!("READY");

    let start = Instant::now();
    for t in 1..=seconds {
        std::thread::sleep(
            (start + Duration::from_secs(t)).saturating_duration_since(Instant::now()),
        );
        print_tick(t, &mut stats.lock().unwrap());
    }

    let lost = lost_events();
    trace
        .stop()
        .map_err(|e| format!("al cerrar la sesión: {e:?}"))?;
    print_totals(&mut stats.lock().unwrap(), &lost);
    Ok(())
}

fn on_event(stats: &mut Stats, record: &EventRecord, schemas: &SchemaLocator) {
    let (proto, received) = match record.event_id() {
        10 | 26 => ("tcp", false),
        11 | 27 => ("tcp", true),
        42 | 58 => ("udp", false),
        43 | 59 => ("udp", true),
        _ => return,
    };
    stats.events += 1;
    let latency = (now_filetime() - record.raw_timestamp()) / 10_000;
    stats
        .latency_ms
        .push(latency.clamp(0, u32::MAX.into()) as u32);

    let Some((pid, size, local, remote)) = parse(record, schemas) else {
        stats.parse_errors += 1;
        return;
    };
    let size = u64::from(size);
    let usage = stats.by_pid.entry(pid).or_insert_with(|| Usage {
        name: process_name(pid),
        ..Default::default()
    });
    let conn = stats
        .by_conn
        .entry((pid, proto, local, remote))
        .or_default();
    if received {
        usage.rx += size;
        conn.0 += size;
        match proto {
            "tcp" => usage.tcp_rx += size,
            _ => usage.udp_rx += size,
        }
    } else {
        usage.tx += size;
        conn.1 += size;
    }
}

/// Se toma `saddr` como local y `daddr` como remoto también al recibir. Si no fuera
/// así, cada conexión saldría en dos líneas CONN con los extremos cambiados.
fn parse(
    record: &EventRecord,
    schemas: &SchemaLocator,
) -> Option<(u32, u32, SocketAddr, SocketAddr)> {
    let schema = schemas.event_schema(record).ok()?;
    let parser = Parser::create(record, &schema);
    let addr = |ip: &str, port: &str| {
        let ip: IpAddr = parser.try_parse(ip).ok()?;
        // La librería no convierte el puerto, que viene en orden de red.
        let port: u16 = parser.try_parse(port).ok()?;
        Some(SocketAddr::new(ip, u16::from_be(port)))
    };
    Some((
        parser.try_parse("PID").ok()?,
        parser.try_parse("size").ok()?,
        addr("saddr", "sport")?,
        addr("daddr", "dport")?,
    ))
}

fn print_tick(t: u64, stats: &mut Stats) {
    let mut rows: Vec<_> = stats
        .by_pid
        .iter_mut()
        .map(|(pid, u)| {
            let (rx, tx) = (u.rx - u.last.0, u.tx - u.last.1);
            u.last = (u.rx, u.tx);
            (
                rx + tx,
                format!("t={t} pid={pid} name={} rx_Bps={rx} tx_Bps={tx}", u.name),
            )
        })
        .filter(|(total, _)| *total > 0)
        .collect();
    rows.sort_by_key(|(total, _)| std::cmp::Reverse(*total));
    for (_, line) in rows.iter().take(10) {
        println!("{line}");
    }
}

fn print_totals(stats: &mut Stats, lost: &str) {
    for (pid, u) in &stats.by_pid {
        println!(
            "TOTAL pid={pid} name={} rx_bytes={} tx_bytes={} tcp_rx={} udp_rx={}",
            u.name, u.rx, u.tx, u.tcp_rx, u.udp_rx
        );
    }
    for ((pid, proto, local, remote), (rx, tx)) in &stats.by_conn {
        println!("CONN pid={pid} proto={proto} local={local} remote={remote} rx={rx} tx={tx}");
    }
    stats.latency_ms.sort_unstable();
    let percentile = |p: usize| {
        let index = stats.latency_ms.len().saturating_sub(1) * p / 100;
        stats.latency_ms.get(index).copied().unwrap_or_default()
    };
    println!(
        "EVENTS total={} parse_errors={} {lost} latency_ms_p50={} latency_ms_p99={}",
        stats.events,
        stats.parse_errors,
        percentile(50),
        percentile(99)
    );
}

fn now_filetime() -> i64 {
    let now = unsafe { GetSystemTimePreciseAsFileTime() };
    (i64::from(now.dwHighDateTime) << 32) | i64::from(now.dwLowDateTime)
}

fn process_name(pid: u32) -> String {
    let path = unsafe {
        let Ok(process) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return "?".into();
        };
        let mut buffer = [0u16; 1024];
        let mut len = buffer.len() as u32;
        let result = QueryFullProcessImageNameW(
            process,
            PROCESS_NAME_WIN32,
            PWSTR(buffer.as_mut_ptr()),
            &mut len,
        );
        let _ = CloseHandle(process);
        if result.is_err() {
            return "?".into();
        }
        String::from_utf16_lossy(&buffer[..len as usize])
    };
    path.rsplit('\\').next().unwrap_or(&path).to_owned()
}

/// ferrisetw no expone los contadores de la sesión; se piden directamente a Windows.
fn lost_events() -> String {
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
    let code = unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            &HSTRING::from(SESSION),
            (&raw mut query).cast(),
            EVENT_TRACE_CONTROL_QUERY,
        )
    };
    if code.is_err() {
        return format!("lost=no_disponible({})", code.0);
    }
    format!(
        "lost={} lost_buffers={}",
        query.properties.EventsLost, query.properties.RealTimeBuffersLost
    )
}
