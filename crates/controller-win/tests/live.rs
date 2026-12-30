//! Against the real Windows. They pass with and without administrator.

use std::{
    collections::HashSet,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
    path::Path,
    process::{Command as Child, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use controller_engine::{
    Engine,
    inbound::Waiting,
    parts,
    replay::PcapFileSource,
    system::{Adapter, Probe, Socket},
};
use controller_protocol::{
    CaptureCommand, CaptureStatus, Command, Event, Keep, ProcessKey, Proto, Signature,
    SignatureStatus, TcpState,
};
use controller_win::{
    WindowsSource, adapters, desktop, dns, etw, inbound,
    probe::WindowsProbe,
    process::{self, NotEnded},
    proxies, services, signature, single, tables,
};

fn mine() -> Vec<Socket> {
    let mut sockets = tables::sockets().unwrap();
    sockets.retain(|socket| socket.pid == Some(std::process::id()));
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    for socket in &mut sockets {
        // Windows says when each TCP one opened, and it was during these tests.
        let age = socket
            .opened_ms
            .take()
            .map(|ms| now.as_millis() as u64 - ms);
        assert_eq!(age.is_some(), socket.proto == Proto::Tcp, "{socket:?}");
        assert!(age.unwrap_or(0) < 60_000, "{age:?}");
    }
    sockets
}

fn assert_sees_listener_and_connection(address: &str) {
    let listener = TcpListener::bind(address).unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let sockets = mine();
    let waiting = Socket {
        proto: Proto::Tcp,
        local: listener.local_addr().unwrap(),
        remote: None,
        state: Some(TcpState::Listen),
        pid: Some(std::process::id()),
        opened_ms: None,
    };
    assert!(sockets.contains(&waiting), "{sockets:?}");
    let connected = Socket {
        local: client.local_addr().unwrap(),
        remote: client.peer_addr().ok(),
        state: Some(TcpState::Established),
        ..waiting
    };
    assert!(sockets.contains(&connected), "{sockets:?}");
}

#[test]
fn a_connection_is_only_cut_by_an_administrator() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let mut server = listener.accept().unwrap().0;
    server
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let (SocketAddr::V4(local), SocketAddr::V4(remote)) =
        (client.local_addr().unwrap(), client.peer_addr().unwrap())
    else {
        panic!("it is IPv4")
    };
    let done = WindowsProbe.close(local, remote);
    println!("{done:?}");
    assert_eq!(done.is_ok(), etw::is_elevated());
    let alive = client.write_all(b"x").is_ok() && server.read_exact(&mut [0]).is_ok();
    assert_eq!(alive, done.is_err());
}

#[test]
fn sees_its_own_listener_and_connection() {
    assert_sees_listener_and_connection("127.0.0.1:0");
}

#[test]
fn sees_ipv6() {
    assert_sees_listener_and_connection("[::1]:0");
}

#[test]
fn sees_its_own_udp_socket() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let expected = Socket {
        proto: Proto::Udp,
        local: socket.local_addr().unwrap(),
        remote: None,
        state: None,
        pid: Some(std::process::id()),
        opened_ms: None,
    };
    assert!(mine().contains(&expected));
}

#[test]
fn remembers_the_names_it_resolved() {
    // No network needed: a name nobody has is remembered only if it has an address.
    let start = std::time::Instant::now();
    let names = dns::remembered().unwrap();
    println!("{} names in {:?}", names.len(), start.elapsed());
    assert!(names.values().all(|name| !name.is_empty()));
}

#[test]
fn adapters_include_the_loopback_address() {
    let adapters = adapters::adapters().unwrap();
    let local = |adapter: &&Adapter| adapter.addresses.iter().any(|a| a.is_loopback());
    assert!(!adapters.iter().find(local).unwrap().tunnel);
    assert!(adapters.iter().all(|adapter| !adapter.name.is_empty()));
    // Without a network there is no way out; with one, only one.
    assert!(
        adapters
            .iter()
            .filter(|adapter| adapter.default_route)
            .count()
            <= 1
    );
}

#[test]
fn a_port_can_be_tried() {
    let taken = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let probe = WindowsProbe;
    assert!(probe.listen(Proto::Udp, port).is_err());
    drop(taken);
    probe.listen(Proto::Udp, port).unwrap();
}

#[test]
fn every_windows_reserves_web_addresses() {
    let urls = WindowsProbe.reserved_urls();
    assert!(urls.iter().any(|url| url.starts_with("http")), "{urls:?}");
}

#[test]
fn the_firewall_and_the_hosts_file_are_read() {
    let inbound = inbound::read().unwrap();
    assert!(inbound.rules.len() > 10, "{inbound:?}");
    dns::hosts().unwrap();
}

/// Who can reach each port, how long it takes to know, and the DNS servers set by hand.
#[test]
#[ignore = "to look at"]
fn prints_what_the_firewall_lets_in() {
    let start = Instant::now();
    let mut inbound = inbound::read().unwrap();
    println!("{} rules in {:?}", inbound.rules.len(), start.elapsed());
    println!("{:?}, managed: {}", inbound.profiles, inbound.managed);
    let services = services::by_pid().unwrap();
    let mut processes = process::list().unwrap();
    processes.iter_mut().for_each(process::enrich);
    let of = |pid| processes.iter().find(|process| Some(process.pid) == pid);
    let mut sockets = tables::sockets().unwrap();
    sockets.retain(|socket| socket.remote.is_none() && !socket.local.ip().is_loopback());
    sockets.sort_by_key(|socket| (socket.proto == Proto::Udp, socket.local.port()));
    for on in [false, true] {
        // As it is, and as it would be turned on.
        for profile in &mut inbound.profiles {
            profile.on |= on;
        }
        println!("--- on: {on}");
        for socket in &sockets {
            let Some(process) = of(socket.pid) else {
                continue;
            };
            let exposure = inbound.exposure(&Waiting {
                proto: socket.proto,
                port: socket.local.port(),
                name: &process.name,
                path: process.path.as_deref(),
                services: services.get(&process.pid).map_or(&[], |all| all),
            });
            let (proto, port) = (socket.proto, socket.local.port());
            println!("{proto:?} {port:5} {exposure:?} {}", process.name);
        }
    }
    for adapter in adapters::adapters().unwrap() {
        println!("{} by hand: {:?}", adapter.description, adapter.own_dns);
    }
    println!("{} bytes of hosts", dns::hosts().unwrap().len());
}

#[test]
fn asks_windows_for_a_proxy() {
    // This machine's own never goes through a proxy.
    let proxies = WindowsProbe.proxies_for("http://localhost/").unwrap();
    assert!(proxies.is_empty(), "{proxies:?}");
    assert!(WindowsProbe.proxies_for("what?").is_err());
}

/// What there is, to look at it.
#[test]
#[ignore = "to look at"]
fn prints_the_network() {
    println!("{:#?}", adapters::adapters().unwrap());
    println!("{:#?}", proxies::settings(None));
    println!("{:#?}", WindowsProbe.reserved_urls());
    println!("{:?}", WindowsProbe.proxies_for("https://example.com/"));
    let mut engine = Engine::with_monitor(Box::new(WindowsSource::new()));
    std::thread::sleep(Duration::from_secs(2));
    for port in [135, 5357, 27_339, 50_010, 3_000] {
        println!("{:?}", engine.handle(Command::PortCheck { port }));
    }
    engine.handle(Command::FindProxies);
    let start = Instant::now();
    loop {
        let Event::Network(status) = engine.handle(Command::Network).remove(0) else {
            panic!("no network");
        };
        let scan = status.scan.unwrap();
        if scan.done {
            println!("{:#?} in {:?}", scan.found, start.elapsed());
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(60));
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn a_second_copy_opens_the_first() {
    let name = format!("controller-test-{}", std::process::id());
    let first = single::claim(&name).unwrap().unwrap();
    let (tell, asked) = std::sync::mpsc::channel();
    first.on_open(move || tell.send(()).unwrap());
    let soon = std::time::Duration::from_millis(200);
    assert!(asked.recv_timeout(soon).is_err());
    for _ in 0..2 {
        assert!(single::claim(&name).unwrap().is_none());
        asked.recv_timeout(soon * 5).unwrap();
    }
    assert!(!first.replaced());
    // Only an administrator can ask it to end, as those of GitHub are.
    let (tell, asked) = std::sync::mpsc::channel();
    first.on_leave(move || tell.send(()).unwrap());
    std::thread::spawn(move || single::leave(&name));
    assert_eq!(asked.recv_timeout(soon * 5).is_ok(), etw::is_elevated());
}

#[test]
fn the_work_area_is_a_screen() {
    let [left, top, right, bottom] = desktop::work_area().unwrap();
    assert!(right - left >= 640 && bottom - top >= 400);
}

/// While it runs, 3 MB must be downloaded, and nothing larger.
#[test]
#[ignore = "while downloading"]
fn counters_grow_with_a_download() {
    let total = || -> u64 {
        let counters = adapters::counters().unwrap();
        counters.values().map(|(down, _)| down).sum()
    };
    let before = total();
    std::thread::sleep(std::time::Duration::from_secs(20));
    let grown = total() - before;
    // Only once even with a VPN.
    assert!((3_000_000..5_500_000).contains(&grown), "{grown}");

    let start = std::time::Instant::now();
    (0..20).for_each(|_| assert!(total() > 0));
    println!("counters(): {:?}, {grown} bytes", start.elapsed() / 20);
}

/// How much reading the tables costs: it is done twice a second.
#[test]
#[ignore = "release"]
fn sockets_cost() {
    let start = std::time::Instant::now();
    for _ in 0..100 {
        tables::sockets().unwrap();
    }
    let rows = tables::sockets().unwrap().len();
    println!(
        "sockets(): {:?} on average, {rows} rows",
        start.elapsed() / 100
    );
    let tunnels = adapters::adapters()
        .unwrap()
        .into_iter()
        .filter(|a| a.tunnel)
        .count();
    println!("active tunnels: {tunnels}");
}

#[test]
fn describes_itself() {
    let me = process::describe(std::process::id()).unwrap();
    let exe = std::env::current_exe().unwrap();
    assert_eq!(me.path.as_deref(), exe.to_str());
    assert_eq!(Some(me.name.as_str()), exe.file_name().unwrap().to_str());
    assert!(me.command_line.unwrap().contains(&me.name));
    assert!(
        me.user
            .unwrap()
            .contains(&std::env::var("USERNAME").unwrap())
    );
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let age = now.as_millis() as u64 - me.started_ms;
    assert!(age < 10 * 60 * 1_000, "{age} ms");
}

#[test]
fn only_the_process_that_was_meant_is_ended() {
    let mut child = Child::new("cmd.exe")
        .stdin(Stdio::piped()) // it waits for orders
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let key = |pid| ProcessKey {
        pid,
        started_ms: process::describe(pid).unwrap().started_ms,
    };
    let its = key(child.id());
    let before = ProcessKey {
        started_ms: its.started_ms - 1,
        ..its
    };
    assert!(matches!(process::end(before), Err(NotEnded::Gone)));
    assert!(child.try_wait().unwrap().is_none(), "it had the same PID");
    process::end(its).unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(1));
    // It is over, but its PID is still taken while `child` lives.
    assert!(matches!(process::end(its), Err(NotEnded::Gone)));
    let me = key(std::process::id());
    assert!(matches!(process::end(me), Err(NotEnded::Own)));
    assert!(matches!(process::end(key(4)), Err(NotEnded::Needed)));
}

#[test]
fn a_missing_process_has_no_description() {
    assert_eq!(process::describe(u32::MAX), None);
}

#[test]
fn system_process_is_listed() {
    let all = process::all().unwrap();
    assert!(all.iter().any(|p| p.pid == 4 && p.name == "System"));
}

#[test]
fn unreadable_processes_are_kept() {
    let all = process::all().unwrap();
    for process in &all {
        assert!(!process.name.is_empty(), "{process:?}");
        assert!(
            process.started_ms > 0 || [0, 4].contains(&process.pid),
            "{process:?}"
        );
    }
    // Not even an administrator can read the path of these.
    assert!(all.iter().any(|p| p.path.is_none()));
    println!(
        "{} processes, {} without a path",
        all.len(),
        all.iter().filter(|p| p.path.is_none()).count()
    );
}

#[test]
fn services_have_owners() {
    let services = services::by_pid().unwrap();
    let alive: HashSet<_> = process::all().unwrap().into_iter().map(|p| p.pid).collect();
    assert!(!services.is_empty());
    let strangers = services.keys().filter(|pid| !alive.contains(pid)).count();
    assert!(strangers <= 2, "{strangers}");
}

fn assert_signed_by_microsoft(path: &str) {
    let signature = signature::verify(path);
    assert_eq!(signature.status, SignatureStatus::Valid, "{path}");
    assert!(signature.signer.unwrap().contains("Microsoft"));
}

/// It does not carry the signature inside: it is in a Windows catalog.
#[test]
fn catalog_signature_is_valid() {
    assert_signed_by_microsoft(r"C:\Windows\System32\cmd.exe");
}

#[test]
fn embedded_signature_is_valid() {
    assert_signed_by_microsoft(r"C:\Windows\System32\curl.exe");
}

fn verify_copy(from: &std::path::Path, change: impl FnOnce(&mut Vec<u8>)) -> Signature {
    let folder = tempfile::tempdir().unwrap();
    let copy = folder.path().join("copy.exe");
    let mut bytes = std::fs::read(from).unwrap();
    change(&mut bytes);
    std::fs::write(&copy, bytes).unwrap();
    signature::verify(copy.to_str().unwrap())
}

#[test]
fn unsigned_file() {
    let signature = verify_copy(&std::env::current_exe().unwrap(), |_| {});
    assert_eq!(signature.status, SignatureStatus::Unsigned);
}

#[test]
fn tampered_file_is_not_valid() {
    let curl = std::path::Path::new(r"C:\Windows\System32\curl.exe");
    let signature = verify_copy(curl, |bytes| bytes[0x2000] ^= 1);
    assert_eq!(signature.status, SignatureStatus::Invalid);
    assert_eq!(signature.signer, None);
}

#[test]
fn missing_file_is_unknown() {
    let signature = signature::verify(r"C:\does\not\exist.exe");
    assert_eq!(signature.status, SignatureStatus::Unknown);
}

#[test]
#[ignore = "release"]
fn identity_cost() {
    let time = |name: &str, times: u32, work: &dyn Fn()| {
        let start = std::time::Instant::now();
        (0..times).for_each(|_| work());
        println!("{name}: {:?} on average", start.elapsed() / times);
    };
    time("process::all()", 20, &|| drop(process::all().unwrap()));
    time("services::by_pid()", 20, &|| {
        drop(services::by_pid().unwrap())
    });
    time("verify(cmd.exe)", 1, &|| {
        drop(signature::verify(r"C:\Windows\System32\cmd.exe"))
    });
    time("verify(curl.exe)", 1, &|| {
        drop(signature::verify(r"C:\Windows\System32\curl.exe"))
    });
}

/// Store applications carry the signature in a catalog inside their package.
#[test]
fn store_apps_are_signed() {
    let mut paths: Vec<_> = process::all()
        .unwrap()
        .into_iter()
        .filter_map(|p| p.path)
        .collect();
    paths.retain(|path| path.contains(r"\Program Files\WindowsApps\"));
    for path in &paths {
        let signature = signature::verify(path);
        assert_eq!(signature.status, SignatureStatus::Valid, "{path}");
        // The Store signs some with an identifier instead of a name: it says nothing.
        let signer = signature.signer.unwrap_or_default();
        assert_ne!(signer.matches('-').count(), 4, "{path}: {signer}");
    }
    println!("{} Store applications", paths.len());
}

#[test]
fn list_separator_is_the_one_in_the_control_panel() {
    let query = r"HKCU\Control Panel\International";
    let out = std::process::Command::new("reg")
        .args(["query", query, "/v", "sList"])
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&out.stdout).into_owned();
    let expected = out.trim().chars().last().unwrap();
    assert_eq!(controller_win::list_separator(), expected, "{out}");
}

#[test]
fn only_addresses_of_others_have_a_route_of_their_own() {
    let adapters = adapters::adapters().unwrap();
    let mine: Vec<_> = adapters.iter().flat_map(|one| &one.addresses).collect();
    for adapter in &adapters {
        println!(
            "{} (tunnel: {}): {:?}",
            adapter.name, adapter.tunnel, adapter.host_routes
        );
        let routes = &adapter.host_routes;
        assert!(routes.iter().all(|to| !mine.contains(&to)));
    }
}

/// At 100 Mbit/s, or as many as `MBITS` says, for long enough not to fit in memory. Needs Npcap.
#[test]
#[ignore = "takes 40 seconds and half a GB of disk"]
fn a_long_capture_loses_nothing() {
    const SIZE: usize = 1_400;
    let mbits = std::env::var("MBITS").map_or(100, |mbits| mbits.parse().unwrap());
    let dir = tempfile::tempdir().unwrap();
    let mut engine = Engine::with_monitor(Box::new(WindowsSource::new()));
    std::thread::sleep(Duration::from_secs(1)); // the adapters
    let mut status = |command| -> CaptureStatus {
        match engine.handle(command).pop() {
            Some(Event::Capture(status)) => status,
            other => panic!("{other:?}"),
        }
    };
    let listener = UdpSocket::bind("127.0.0.1:0").unwrap();
    let to = listener.local_addr().unwrap();
    let mut adapters = status(Command::CaptureStatus).adapters.into_iter();
    let itself = adapters.find(|adapter| adapter.name.is_none());
    status(Command::Capture(CaptureCommand::Start {
        adapter: itself.expect("without Npcap it is not seen").id,
        filter: format!("udp dst port {}", to.port()),
        keep: Some(Keep {
            start: dir.path().join("a").to_string_lossy().into_owned(),
            most_bytes: 20 << 30,
        }),
    }));
    std::thread::sleep(Duration::from_secs(1));

    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (start, mut sent) = (Instant::now(), 0_u32);
    let mut data = [7; SIZE];
    while start.elapsed() < Duration::from_secs(40) {
        let due = start.elapsed().as_secs_f64() * f64::from(mbits) * 1e6 / 8.0 / SIZE as f64;
        while f64::from(sent) < due {
            data[..4].copy_from_slice(&sent.to_be_bytes());
            sender.send_to(&data, to).unwrap();
            sent += 1;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_secs(1));
    let during = status(Command::CaptureStatus);
    let stopping = Instant::now();
    let mut after = status(Command::Capture(CaptureCommand::Stop));
    let stopping = stopping.elapsed();
    while after.running {
        std::thread::sleep(Duration::from_millis(20));
        after = status(Command::CaptureStatus);
    }
    let size = after.disk.unwrap().bytes;

    let mut seen = vec![0_u8; sent as usize];
    let (mut path, mut files) = (after.file.map(|file| file.path), 0);
    while let Some(one) = path {
        let mut part = PcapFileSource::open(Path::new(&one)).unwrap();
        while let Some(saved) = part.next_saved().unwrap() {
            let at = saved.raw.data.len() - SIZE;
            let number = saved.raw.data[at..at + 4].try_into().unwrap();
            seen[u32::from_be_bytes(number) as usize] += 1;
        }
        files += 1;
        path = parts::file(one).before;
    }
    println!(
        "{sent} packets at {mbits} Mbit/s, {} missed, {} in memory, {files} files with {} MB, stopped in {stopping:?}",
        during.missed,
        during.packets,
        size >> 20,
    );
    assert!(files > 1 && during.discarded > 0, "it fitted in memory");
    let times: HashSet<_> = seen.iter().copied().collect();
    assert_eq!(
        times,
        HashSet::from([1]),
        "how many times each one is there"
    );
}
