//! Herramienta de desarrollo: el motor sin interfaz.

use std::{
    io::{self, BufRead, Write},
    process::ExitCode,
};

use vigia_engine::Engine;
use vigia_protocol::{Command, ErrorCode, Event};

fn main() -> io::Result<ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["summary", path] => summary(path),
        ["pipe"] => pipe(),
        _ => {
            eprintln!("uso: vigia-cli summary <ruta> | vigia-cli pipe");
            Ok(ExitCode::from(2))
        }
    }
}

fn summary(path: &str) -> io::Result<ExitCode> {
    let mut exit = ExitCode::SUCCESS;
    for event in Engine::new().handle(Command::OpenCapture { path: path.into() }) {
        match event {
            Event::CaptureSummary {
                packets,
                bytes,
                first_ts_us,
                last_ts_us,
            } => {
                let (first, last) = (seconds(first_ts_us), seconds(last_ts_us));
                println!("packets={packets} bytes={bytes} first={first} last={last}");
            }
            Event::Error { code, message } => {
                let code = serde_json::to_value(code)?;
                eprintln!("error: {}: {message}", code.as_str().unwrap_or_default());
                exit = ExitCode::FAILURE;
            }
            Event::Welcome { .. } => {}
        }
    }
    Ok(exit)
}

fn seconds(ts_us: Option<u64>) -> String {
    ts_us.map_or("-".into(), |ts| {
        format!("{}.{:06}", ts / 1_000_000, ts % 1_000_000)
    })
}

/// Un comando JSON por línea en la entrada, un evento JSON por línea en la salida.
fn pipe() -> io::Result<ExitCode> {
    let mut engine = Engine::new();
    let mut stdout = io::stdout().lock();
    // Por bytes y no por texto: una línea que no sea UTF-8 no debe cerrar el canal.
    for line in io::stdin().lock().split(b'\n') {
        let events = match serde_json::from_slice(&line?) {
            Ok(cmd) => engine.handle(cmd),
            Err(error) => vec![Event::Error {
                code: ErrorCode::BadRequest,
                message: error.to_string(),
            }],
        };
        for event in events {
            writeln!(stdout, "{}", serde_json::to_string(&event)?)?;
        }
    }
    Ok(ExitCode::SUCCESS)
}
