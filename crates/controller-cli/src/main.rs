//! Development tool: the engine without the interface.

use std::{
    io::{self, BufRead, Write},
    process::ExitCode,
    time::Duration,
};

use controller_engine::Engine;
use controller_protocol::{
    CaptureAdapter, CaptureCommand, Command, ErrorCode, Event, ProcessRow, Query, View,
};
use controller_win::WindowsSource;

const USAGE: &str = "usage:
  controller-cli summary <path>
  controller-cli pipe
  controller-cli monitor [--seconds N] [--json]
  controller-cli capture <seconds> <path.pcapng> [adapter | loopback]";

fn main() -> io::Result<ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["summary", path] => summary(path),
        ["pipe"] => pipe(),
        ["monitor", ref options @ ..] => match monitor_options(options) {
            Some((seconds, json)) => monitor(seconds, json),
            None => usage(),
        },
        ["capture", seconds, path, ref rest @ ..] if rest.len() < 2 => match seconds.parse() {
            Ok(seconds) => capture(seconds, path, rest.first().copied()),
            Err(_) => usage(),
        },
        _ => usage(),
    }
}

fn usage() -> io::Result<ExitCode> {
    eprintln!("{USAGE}");
    Ok(ExitCode::from(2))
}

fn monitor_options(options: &[&str]) -> Option<(u64, bool)> {
    match options {
        [] => Some((u64::MAX, false)),
        ["--json", rest @ ..] => Some((monitor_options(rest)?.0, true)),
        ["--seconds", n, rest @ ..] => Some((n.parse().ok()?, monitor_options(rest)?.1)),
        _ => None,
    }
}

/// Every second, the status and the 10 processes with the most traffic. With `--json`, the events
/// as they are, connections included.
fn monitor(seconds: u64, json: bool) -> io::Result<ExitCode> {
    let mut engine = Engine::with_monitor(Box::new(WindowsSource::new()));
    let mut stdout = io::stdout().lock();
    let query = |view| {
        Command::Query(Query {
            view,
            filter: String::new(),
            sort: None,
            process: None,
            active: false,
            reach: None,
            past: None,
            traffic: None,
            spanish: false,
            offset: 0,
            limit: 500,
        })
    };
    for _ in 0..seconds {
        std::thread::sleep(Duration::from_secs(1));
        let mut events = engine.handle(Command::MonitorStatus);
        events.extend(engine.handle(query(View::Processes)));
        if json {
            events.extend(engine.handle(query(View::Connections)));
        }
        for event in events {
            match event {
                event if json => writeln!(stdout, "{}", serde_json::to_string(&event)?)?,
                Event::ProcessRows { mut rows, .. } => {
                    let rate =
                        |row: &ProcessRow| row.down_rate.unwrap_or(0) + row.up_rate.unwrap_or(0);
                    rows.sort_by_key(|row| std::cmp::Reverse(rate(row)));
                    for row in rows.iter().take(10) {
                        let (down, up) = (known(row.down_rate), known(row.up_rate));
                        writeln!(
                            stdout,
                            "  {:>6} {:<32} ↓{down} ↑{up}",
                            row.key.pid, row.name
                        )?;
                    }
                }
                event => writeln!(stdout, "{event:?}")?,
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Captures from the named adapter or, without a name, from the one that leads to the Internet,
/// and saves it.
fn capture(seconds: u64, path: &str, name: Option<&str>) -> io::Result<ExitCode> {
    let mut engine = Engine::with_monitor(Box::new(WindowsSource::new()));
    std::thread::sleep(Duration::from_secs(1)); // the adapters and the programs
    let mut status = |command| match engine.handle(command).pop() {
        Some(Event::Capture(status)) => status,
        other => panic!("{other:?}"),
    };
    let mut adapters = status(Command::CaptureStatus).adapters.into_iter();
    let wanted = |adapter: &CaptureAdapter| match name {
        Some("loopback") => adapter.name.is_none(),
        Some(name) => adapter.name.as_deref() == Some(name),
        None => adapter.default_route,
    };
    let Some(adapter) = adapters.find(wanted) else {
        eprintln!("error: there is no such adapter");
        return Ok(ExitCode::FAILURE);
    };
    println!("{adapter:?}");
    let adapter = adapter.id;
    status(Command::Capture(CaptureCommand::Start { adapter }));
    std::thread::sleep(Duration::from_secs(seconds));
    println!("{:?}", status(Command::CaptureStatus));
    status(Command::Capture(CaptureCommand::Stop));
    println!(
        "{:?}",
        engine.handle(Command::SaveCapture { path: path.into() })
    );
    Ok(ExitCode::SUCCESS)
}

fn known(rate: Option<u64>) -> String {
    rate.map_or("—".into(), |rate| format!("{rate} B/s"))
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
            _ => {}
        }
    }
    Ok(exit)
}

fn seconds(ts_us: Option<u64>) -> String {
    ts_us.map_or("-".into(), |ts| {
        format!("{}.{:06}", ts / 1_000_000, ts % 1_000_000)
    })
}

/// One JSON command per input line, one JSON event per output line.
fn pipe() -> io::Result<ExitCode> {
    let mut engine = Engine::new();
    let mut stdout = io::stdout().lock();
    // By bytes and not by text: a line that is not UTF-8 must not close the channel.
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
