//! S4: ¿aguanta Tauri una tabla de un millón de filas alimentada en vivo?
//! uso: s4-ui-volume ventana|empuje|elevacion <informe.json>
#![windows_subsystem = "windows"]

use std::{
    net::Ipv4Addr,
    sync::{Arc, RwLock},
    thread,
    time::{Duration, Instant},
};

use serde::Serialize;
use tauri::{Manager, State, ipc::Channel};
use windows::Win32::{
    Foundation::HANDLE,
    Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation},
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

const TOTAL: u64 = 1_000_000;
const PER_SECOND: u64 = 20_000;

/// Un tercer argumento acelera la alimentación, para diagnosticar sin esperar 50 s.
fn per_second() -> u64 {
    std::env::args()
        .nth(3)
        .and_then(|n| n.parse().ok())
        .unwrap_or(PER_SECOND)
}

/// Lo que el motor guarda de cada paquete. El texto se genera al pedir la fila: con
/// cadenas serían cientos de MB solo en Rust.
struct Packet {
    ts_us: u64,
    src: u32,
    dst: u32,
    src_port: u16,
    dst_port: u16,
    len: u16,
    process: u8,
    udp: bool,
}

#[derive(Serialize)]
struct Row {
    no: u64,
    ts_us: u64,
    src: String,
    dst: String,
    proto: String,
    len: u32,
    pid: u32,
    proc: String,
    info: String,
}

type Packets = Arc<RwLock<Vec<Packet>>>;

const PROCESSES: [(u32, &str); 5] = [
    (4120, "chrome.exe"),
    (988, "svchost.exe"),
    (15_604, "Discord.exe"),
    (7312, "steam.exe"),
    (4, "System"),
];

fn fake_packet(no: u64) -> Packet {
    let noise = no.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    Packet {
        ts_us: no * 1_000_000 / PER_SECOND,
        src: 0xC0A8_0114,
        dst: (noise >> 32) as u32 | 0x0100_0000,
        src_port: 49_152 + (noise >> 20) as u16 % 16_000,
        dst_port: 443,
        len: 60 + (noise >> 40) as u16 % 1400,
        process: (noise >> 56) as u8 % PROCESSES.len() as u8,
        udp: noise & 0x700 == 0,
    }
}

fn row(no: u64, p: &Packet) -> Row {
    let (pid, name) = PROCESSES[usize::from(p.process)];
    Row {
        no,
        ts_us: p.ts_us,
        src: format!("{}:{}", Ipv4Addr::from(p.src), p.src_port),
        dst: format!("{}:{}", Ipv4Addr::from(p.dst), p.dst_port),
        proto: if p.udp { "QUIC" } else { "TCP" }.into(),
        len: p.len.into(),
        pid,
        proc: name.into(),
        info: format!(
            "{} → {} [ACK] Seq={} Win=1026 Len={}",
            p.src_port,
            p.dst_port,
            no * 1448 % 0xFFFF_FFFF,
            p.len
        ),
    }
}

/// Genera los paquetes a ritmo constante y llama a `emit` tras cada tanda.
fn generate(tick: Duration, mut emit: impl FnMut(u64, u64) -> bool + Send + 'static) {
    thread::spawn(move || {
        let (start, rate) = (Instant::now(), per_second() as f64);
        let mut done = 0;
        while done < TOTAL {
            thread::sleep(tick);
            let due = ((start.elapsed().as_secs_f64() * rate) as u64).min(TOTAL);
            if !emit(done, due) {
                return; // la ventana se ha cerrado
            }
            done = due;
        }
    });
}

#[tauri::command]
fn start_feed(on_total: Channel<u64>, packets: State<'_, Packets>) {
    let packets = packets.inner().clone();
    let mut announced = Instant::now();
    generate(Duration::from_millis(50), move |from, to| {
        packets.write().unwrap().extend((from..to).map(fake_packet));
        if to < TOTAL && announced.elapsed() < Duration::from_millis(250) {
            return true;
        }
        announced = Instant::now();
        on_total.send(to).is_ok()
    });
}

#[tauri::command(async)]
fn get_rows(start: u64, count: u32, packets: State<'_, Packets>) -> Vec<Row> {
    let packets = packets.read().unwrap();
    (start..)
        .zip(packets.iter().skip(start as usize))
        .take(count as usize)
        .map(|(no, p)| row(no, p))
        .collect()
}

#[tauri::command]
fn start_push(on_batch: Channel<Vec<Row>>) {
    generate(Duration::from_millis(50), move |from, to| {
        on_batch
            .send((from..to).map(|no| row(no, &fake_packet(no))).collect())
            .is_ok()
    });
}

#[tauri::command]
fn is_elevated() -> Result<bool, String> {
    let mut elevation = TOKEN_ELEVATION::default();
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)
            .map_err(|e| e.to_string())?;
        let token = windows::core::Owned::new(token);
        let size = size_of::<TOKEN_ELEVATION>() as u32;
        GetTokenInformation(
            *token,
            TokenElevation,
            Some((&raw mut elevation).cast()),
            size,
            &mut 0,
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(elevation.TokenIsElevated != 0)
}

#[tauri::command]
fn mode() -> String {
    std::env::args().nth(1).unwrap_or_else(|| "ventana".into())
}

#[tauri::command]
fn save_report(report: serde_json::Value) -> Result<(), String> {
    let path = std::env::args().nth(2).ok_or("falta la ruta del informe")?;
    std::fs::write(path, format!("{report:#}")).map_err(|e| e.to_string())
}

fn main() {
    tauri::Builder::default()
        .manage(Packets::default())
        .invoke_handler(tauri::generate_handler![
            start_feed,
            get_rows,
            start_push,
            mode,
            is_elevated,
            save_report
        ])
        .setup(|app| {
            if std::env::args().nth(4).as_deref() == Some("max") {
                app.get_webview_window("main")
                    .ok_or("sin ventana")?
                    .maximize()?;
            }
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("no se pudo iniciar la aplicación");
}
