//! The ETW session against the real Windows. With administrator and one at a time:
//! `cargo test -p controller-win --test etw_live -- --ignored --test-threads=1`

use std::{
    collections::HashSet,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    process::Command,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use controller_engine::system::{EventSink, SourceEvent};
use controller_protocol::BasicReason;
use controller_win::{etw::EtwSession, tcp_stats};

type Events = Arc<Mutex<Vec<SourceEvent>>>;

fn recorder() -> (Events, EventSink) {
    let events = Events::default();
    let target = events.clone();
    (
        events,
        Arc::new(move |event| target.lock().unwrap().push(event)),
    )
}

/// Waits up to 5 s for the condition to hold.
fn wait(events: &Events, condition: impl Fn(&[SourceEvent]) -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if condition(&events.lock().unwrap()) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

/// Downloads `size` bytes from itself and returns the ends seen by the downloader.
fn download(size: usize) -> (std::net::SocketAddr, std::net::SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.write_all(&vec![7; size]).unwrap();
    });
    let mut client = TcpStream::connect(address).unwrap();
    let local = client.local_addr().unwrap();
    let mut received = Vec::new();
    client.read_to_end(&mut received).unwrap();
    server.join().unwrap();
    assert_eq!(received.len(), size);
    (local, address)
}

fn received(events: &[SourceEvent], ends: (std::net::SocketAddr, std::net::SocketAddr)) -> u64 {
    let me = std::process::id();
    let bytes = |event: &SourceEvent| match *event {
        SourceEvent::Traffic {
            local,
            remote,
            pid,
            received: true,
            bytes,
            ..
        } if pid == me && (local, remote) == ends => u64::from(bytes),
        _ => 0,
    };
    events.iter().map(bytes).sum()
}

fn is_elevated() -> bool {
    let groups = Command::new("whoami")
        .args(["/groups", "/fo", "csv"])
        .output();
    // High integrity level.
    String::from_utf8_lossy(&groups.unwrap().stdout).contains("S-1-16-12288")
}

#[test]
fn not_elevated_is_reported() {
    if !is_elevated() {
        let error = EtwSession::start(recorder().1).err();
        assert_eq!(error, Some(BasicReason::NotElevated));
    }
}

#[test]
#[ignore = "admin"]
fn download_is_attributed() {
    const SIZE: usize = 1 << 20;
    let (events, sink) = recorder();
    let session = EtwSession::start(sink).unwrap();
    let ends = download(SIZE);
    assert!(wait(&events, |events| received(events, ends) >= SIZE as u64));
    let closed = |event: &SourceEvent| matches!(event, SourceEvent::TcpClosed { local, remote } if (*local, *remote) == ends);
    assert!(wait(&events, |events| events.iter().any(closed)));
    let total = received(&events.lock().unwrap(), ends);
    assert!(total <= (SIZE + SIZE / 20) as u64, "{total}");
    assert_eq!(session.lost_events(), Some(0));
}

#[test]
#[ignore = "admin"]
fn short_process_has_a_name() {
    let (events, sink) = recorder();
    let _session = EtwSession::start(sink).unwrap();
    let mut pids = HashSet::new();
    for _ in 0..20 {
        let mut child = Command::new("cmd").args(["/c", "exit"]).spawn().unwrap();
        pids.insert(child.id());
        child.wait().unwrap();
    }
    let started = |events: &[SourceEvent]| -> HashSet<(u32, u64)> {
        let key = |event: &SourceEvent| match event {
            SourceEvent::ProcessStarted(p) if pids.contains(&p.pid) => {
                assert_eq!(p.name, "cmd.exe");
                assert_eq!(p.parent_pid, std::process::id());
                Some((p.pid, p.started_ms))
            }
            _ => None,
        };
        events.iter().filter_map(key).collect()
    };
    let stopped = |events: &[SourceEvent]| -> HashSet<(u32, u64)> {
        let key = |event: &SourceEvent| match *event {
            SourceEvent::ProcessStopped { pid, started_ms } if pids.contains(&pid) => {
                Some((pid, started_ms))
            }
            _ => None,
        };
        events.iter().filter_map(key).collect()
    };
    wait(&events, |events| stopped(events).len() >= 20);
    let events = events.lock().unwrap();
    assert_eq!(started(&events).len(), 20);
    assert_eq!(started(&events), stopped(&events));
}

/// If the event's start did not match the list's, each process would appear twice.
#[test]
#[ignore = "admin"]
fn events_and_list_agree_on_the_key() {
    let (events, sink) = recorder();
    let _session = EtwSession::start(sink).unwrap();
    let mut child = Command::new("cmd")
        .args(["/c", "pause"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let pid = child.id();
    let find = |events: &[SourceEvent]| {
        events.iter().find_map(|event| match event {
            SourceEvent::ProcessStarted(process) if process.pid == pid => Some(process.clone()),
            _ => None,
        })
    };
    assert!(wait(&events, |events| find(events).is_some()));
    let from_event = find(&events.lock().unwrap());
    let from_list = controller_win::process::describe(pid);
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(from_list.as_ref().unwrap().path.is_some());
    assert_eq!(from_event, from_list);
}

#[test]
#[ignore = "admin"]
fn second_session_does_not_steal() {
    let (events, sink) = recorder();
    let _session = EtwSession::start(sink).unwrap();
    let second = EtwSession::start(recorder().1).err();
    assert_eq!(second, Some(BasicReason::AlreadyRunning));
    let ends = download(100_000);
    assert!(wait(&events, |events| received(events, ends) >= 100_000));
}

fn logman(args: &[&str]) -> bool {
    let output = Command::new("logman").args(args).output().unwrap();
    output.status.success()
}

#[test]
#[ignore = "admin"]
fn orphan_session_is_recovered() {
    let provider = "{7DD42A49-5329-4832-8DFD-43D979153A88}";
    assert!(logman(&[
        "create",
        "trace",
        "net-controller-monitor",
        "-ets",
        "-p",
        provider
    ]));
    let (events, sink) = recorder();
    let _session = EtwSession::start(sink).unwrap();
    let ends = download(100_000);
    assert!(wait(&events, |events| received(events, ends) >= 100_000));
}

#[test]
#[ignore = "admin"]
fn drop_stops_the_session() {
    let session = EtwSession::start(recorder().1).unwrap();
    assert!(logman(&["query", "net-controller-monitor", "-ets"]));
    drop(session);
    assert!(!logman(&["query", "net-controller-monitor", "-ets"]));
}

#[test]
#[ignore = "admin"]
fn a_session_stopped_by_others_is_noticed_and_can_be_started_again() {
    let session = EtwSession::start(recorder().1).unwrap();
    assert_eq!(session.lost_events(), Some(0));
    assert!(logman(&["stop", "net-controller-monitor", "-ets"]));
    assert_eq!(session.lost_events(), None);
    drop(session);
    let (events, sink) = recorder();
    let _session = EtwSession::start(sink).unwrap();
    let ends = download(100_000);
    assert!(wait(&events, |events| received(events, ends) >= 100_000));
}

/// With the Internet connections other programs already have open.
#[test]
#[ignore = "admin"]
fn open_connections_have_rtt() {
    let established = |s: &controller_engine::system::Socket| {
        s.state == Some(controller_protocol::TcpState::Established) && !s.local.ip().is_loopback()
    };
    let sockets = controller_win::tables::sockets().unwrap().into_iter();
    let flows: Vec<_> = sockets
        .filter(established)
        .filter_map(|s| Some((s.local, s.remote?)))
        .collect();
    // The first read turns on the measurement.
    tcp_stats::read(&flows);
    std::thread::sleep(Duration::from_secs(5));
    let start = Instant::now();
    let stats = tcp_stats::read(&flows);
    let time = start.elapsed();
    let rtts: Vec<_> = stats.iter().flatten().filter_map(|s| s.rtt_us).collect();
    println!(
        "{} connections, {} read in {time:?}, RTT {rtts:?}",
        flows.len(),
        stats.iter().flatten().count()
    );
    assert!(!rtts.is_empty());
    assert!(rtts.iter().all(|rtt| (100..5_000_000).contains(rtt)));
}

#[test]
#[ignore = "requires administrator and Internet"]
fn a_name_is_told_with_the_process_that_asked() {
    let (events, sink) = recorder();
    let _session = EtwSession::start(sink).unwrap();
    let address = std::net::ToSocketAddrs::to_socket_addrs("example.com:443");
    let address = address.unwrap().next().unwrap().ip();
    let mine = |event: &SourceEvent| {
        matches!(event, SourceEvent::Resolved { pid, name, addresses }
            if *pid == std::process::id()
                && name == "example.com"
                && addresses.iter().any(|known| known.to_canonical() == address))
    };
    assert!(wait(&events, |events| events.iter().any(mine)));
}
