//! S3: ¿sirve pktmon en tiempo real para capturar paquetes sin Npcap?
//! Escribe un pcap por componente, borde, tipo y dirección: así se ve qué contiene cada
//! punto de la pila antes de decidir con cuál quedarse.

use std::{
    collections::{BTreeMap, HashMap},
    error::Error,
    fs::File,
    io::{BufWriter, Write},
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
    thread::sleep,
    time::{Duration, Instant},
};

use ferrisetw::{
    EventRecord,
    provider::Provider,
    schema_locator::SchemaLocator,
    trace::{TraceProperties, UserTrace, stop_trace_by_name},
};
use windows::{
    Win32::{
        Foundation::FILETIME,
        System::{
            Diagnostics::Etw::{
                CONTROLTRACE_HANDLE, ControlTraceW, EVENT_RECORD, EVENT_TRACE_CONTROL_QUERY,
                EVENT_TRACE_PROPERTIES,
            },
            Threading::{GetCurrentProcess, GetProcessTimes},
        },
        UI::Shell::IsUserAnAdmin,
    },
    core::HSTRING,
};

const SESSION: &str = "vigia-s3";
const PKTMON: &str = "4D4F80D9-C8BD-4D73-BB5B-19C90402C5AC";

fn main() -> Result<(), Box<dyn Error>> {
    if !unsafe { IsUserAnAdmin() }.as_bool() {
        eprintln!("Requiere terminal de administrador");
        std::process::exit(2);
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [seconds, dir] = &args[..] else {
        return Err("uso: s3-pktmon SEGUNDOS CARPETA".into());
    };
    let dir = PathBuf::from(dir);
    // El proceso elevado no puede redirigir su salida: escribe él mismo el informe.
    let mut log = File::create(dir.join("informe.txt"))?;
    let result = run(seconds.parse()?, &dir, &mut log);
    if let Err(error) = &result {
        writeln!(log, "ERROR {error}")?;
    }
    writeln!(log, "{}\nEND", pktmon(&["status"])?.1)?;
    result
}

fn run(seconds: u64, dir: &Path, log: &mut File) -> Result<(), Box<dyn Error>> {
    let (_, status) = pktmon(&["status"])?;
    writeln!(log, "{status}")?;
    // No se toca una captura que no es nuestra.
    if !status.contains("not running") {
        return Err("ya hay una captura de pktmon en marcha".into());
    }
    writeln!(
        log,
        "{}\n{}",
        pktmon(&["filter", "list"])?.1,
        pktmon(&["comp", "list"])?.1
    )?;

    for keywords in [0x12, 0x1F] {
        let sink = Arc::new(Mutex::new(Sink {
            dir: dir.into(),
            ..Default::default()
        }));
        let trace = start_session(keywords, sink.clone())?;
        let etl = dir.join("pktmon.etl");
        let start_args = [
            "start",
            "--capture",
            "--comp",
            "nics",
            "--pkt-size",
            "0",
            "--flags",
            "0x12",
            "--file-name",
            etl.to_str().ok_or("ruta no válida")?,
            "--file-size",
            "16",
        ];
        let (ok, text) = pktmon(&start_args)?;
        writeln!(log, "START keywords={keywords:#x} ok={ok}\n{text}")?;
        if !ok {
            return Err("pktmon start ha fallado".into());
        }
        let guard = StopPktmon;
        sleep(Duration::from_secs(4));
        if sink.lock().unwrap().captures.is_empty() {
            writeln!(
                log,
                "SIN PAQUETES keywords={keywords:#x} eventos={:?}",
                sink.lock().unwrap().events
            )?;
            drop(guard);
            trace.stop().map_err(|e| format!("{e:?}"))?;
            continue;
        }

        writeln!(log, "READY")?;
        let started = Instant::now();
        sleep(Duration::from_secs(seconds));
        let cpu = cpu_seconds()?;
        writeln!(
            log,
            "CPU_S={cpu:.2} in {:.0} s",
            started.elapsed().as_secs_f64()
        )?;

        // ¿Qué pasa si otro programa intenta capturar a la vez?
        let before = sink.lock().unwrap().payload_events;
        let (ok, text) = pktmon(&start_args)?;
        sleep(Duration::from_secs(3));
        let after = sink.lock().unwrap().payload_events;
        writeln!(
            log,
            "SECOND_START ok={ok} events_before={before} events_after={after}\n{text}"
        )?;

        drop(guard);
        sleep(Duration::from_secs(1)); // últimos búferes
        let lost = lost_events();
        trace
            .stop()
            .map_err(|e| format!("al cerrar la sesión: {e:?}"))?;
        return sink.lock().unwrap().finish(log, &lost);
    }
    Err("ninguna combinación entrega paquetes".into())
}

/// Detiene la captura al salir por cualquier camino, también con un pánico.
// shortcut: no cubre que maten el proceso, un producto debería limpiarla al volver a arrancar.
struct StopPktmon;

impl Drop for StopPktmon {
    fn drop(&mut self) {
        let _ = pktmon(&["stop"]);
    }
}

fn pktmon(args: &[&str]) -> Result<(bool, String), Box<dyn Error>> {
    let output = Command::new(r"C:\Windows\System32\pktmon.exe")
        .args(args)
        .output()?;
    let text = String::from_utf8_lossy(&output.stdout) + String::from_utf8_lossy(&output.stderr);
    Ok((
        output.status.success(),
        format!("> pktmon {}\n{}", args.join(" "), text.trim()),
    ))
}

fn start_session(keywords: u64, sink: Arc<Mutex<Sink>>) -> Result<UserTrace, Box<dyn Error>> {
    let provider = Provider::by_guid(PKTMON)
        .any(keywords)
        .level(0xFF)
        .add_callback(move |record: &EventRecord, _: &SchemaLocator| {
            sink.lock().unwrap().on_event(record)
        })
        .build();
    let _ = stop_trace_by_name(SESSION);
    UserTrace::new()
        .named(SESSION.into())
        .set_trace_properties(TraceProperties {
            buffer_size: 256, // KB: tiene que caber un paquete de 64 KB
            min_buffer: 64,
            max_buffer: 256,
            ..Default::default()
        })
        .enable(provider)
        .start_and_process()
        .map_err(|e| format!("no se pudo abrir ETW: {e:?}").into())
}

/// Dónde se vio un paquete.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Point {
    component: u16,
    edge: u16,
    kind: u16,
    direction: u16,
}

struct Capture {
    file: BufWriter<File>,
    packets: u64,
    bytes: u64,
}

#[derive(Default)]
struct Sink {
    dir: PathBuf,
    captures: HashMap<Point, Capture>,
    /// Eventos por identificador, para saber cuáles aparecen.
    events: BTreeMap<u16, u64>,
    payload_events: u64,
    truncated: u64,
    malformed: u64,
    dropped: u64,
    error: Option<std::io::Error>,
}

impl Sink {
    fn on_event(&mut self, record: &EventRecord) {
        let id = record.event_id();
        *self.events.entry(id).or_default() += 1;
        if !matches!(id, 160 | 170 | 240) {
            return;
        }
        self.payload_events += 1;
        // Se leen los bytes directamente: pedir cada campo a Windows costaría varias
        // llamadas por paquete. EventRecord es transparente sobre EVENT_RECORD.
        let data = unsafe {
            let raw = &*std::ptr::from_ref(record).cast::<EVENT_RECORD>();
            std::slice::from_raw_parts(raw.UserData.cast::<u8>(), raw.UserDataLength.into())
        };
        let Some((header, payload)) = data.split_at_checked(34) else {
            self.malformed += 1;
            return;
        };
        let u16_at = |at: usize| u16::from_le_bytes([header[at], header[at + 1]]);
        let (original, logged) = (u16_at(30), u16_at(32));
        let Some(payload) = payload.get(..logged.into()) else {
            self.malformed += 1;
            return;
        };
        self.truncated += u64::from(logged < original);
        self.dropped += u64::from(header[22..26] != [0; 4]);
        let point = Point {
            direction: u16_at(12),
            kind: u16_at(14),
            component: u16_at(16),
            edge: u16_at(18),
        };
        if let Err(error) = self.write(point, record.raw_timestamp(), payload, original) {
            self.error.get_or_insert(error);
        }
    }

    fn write(
        &mut self,
        point: Point,
        filetime: i64,
        payload: &[u8],
        original: u16,
    ) -> std::io::Result<()> {
        let capture = match self.captures.entry(point) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                let Point {
                    component,
                    edge,
                    kind,
                    direction,
                } = point;
                let name = format!("c{component}-e{edge}-t{kind}-d{direction}.pcap");
                let mut file =
                    BufWriter::with_capacity(1 << 20, File::create(self.dir.join(name))?);
                // 1 = Ethernet, 105 = 802.11, 101 = IP sin cabecera de enlace.
                let link: u32 = match kind {
                    1 => 1,
                    2 => 105,
                    _ => 101,
                };
                file.write_all(&0xa1b2_c3d4_u32.to_le_bytes())?;
                file.write_all(&[2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0])?;
                file.write_all(&262_144_u32.to_le_bytes())?;
                file.write_all(&link.to_le_bytes())?;
                entry.insert(Capture {
                    file,
                    packets: 0,
                    bytes: 0,
                })
            }
        };
        let micros = filetime / 10 - 11_644_473_600_000_000; // de 1601 a 1970
        for field in [
            (micros / 1_000_000) as u32,
            (micros % 1_000_000) as u32,
            payload.len() as u32,
            original.into(),
        ] {
            capture.file.write_all(&field.to_le_bytes())?;
        }
        capture.file.write_all(payload)?;
        capture.packets += 1;
        capture.bytes += u64::from(original);
        Ok(())
    }

    fn finish(&mut self, log: &mut File, lost: &str) -> Result<(), Box<dyn Error>> {
        if let Some(error) = self.error.take() {
            return Err(error.into());
        }
        writeln!(log, "EVENTS by_id={:?} {lost}", self.events)?;
        let written: u64 = self.captures.values().map(|c| c.packets).sum();
        writeln!(
            log,
            "PACKETS written={written} truncated={} malformed={} with_drop_reason={}",
            self.truncated, self.malformed, self.dropped
        )?;
        let mut points: Vec<_> = self.captures.iter_mut().collect();
        points.sort_by_key(|(point, _)| **point);
        for (
            Point {
                component,
                edge,
                kind,
                direction,
            },
            capture,
        ) in points
        {
            capture.file.flush()?;
            writeln!(
                log,
                "POINT component={component} edge={edge} type={kind} dir={direction} packets={} bytes={}",
                capture.packets, capture.bytes
            )?;
        }
        Ok(())
    }
}

fn cpu_seconds() -> windows::core::Result<f64> {
    let [mut created, mut exited, mut kernel, mut user] = [FILETIME::default(); 4];
    unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )?
    };
    let seconds = |t: FILETIME| {
        ((u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime)) as f64 / 1e7
    };
    Ok(seconds(kernel) + seconds(user))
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
