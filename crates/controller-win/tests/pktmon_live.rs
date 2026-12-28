//! Capturing with what Windows brings, against Npcap. With administrator, Npcap and one at a time:
//! `cargo test -p controller-win --test pktmon_live -- --ignored --nocapture --test-threads=1`

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, UdpSocket},
    path::Path,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::channel,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use controller_engine::{source::PacketSource, system::Adapter};
use controller_win::{adapters, npcap, pktmon};

const MARK: &[u8] = b"net-controller";
const ROUNDS: usize = 10;

type Packets = Vec<(u64, Vec<u8>)>;

/// Every packet that comes until it is told to stop, with its time, and how many were lost.
fn listen(mut source: impl PacketSource, stop: &AtomicBool) -> (Packets, u64) {
    let mut packets = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        if let Some(packet) = source.next_packet().unwrap() {
            let mut data = packet.data;
            // Npcap writes the priority as a tag of a network without number.
            if data
                .get(12..16)
                .is_some_and(|tag| tag[..2] == [0x81, 0] && tag[2] & 15 == 0 && tag[3] == 0)
            {
                data.drain(12..16);
            }
            packets.push((packet.ts_us, data));
        }
    }
    (packets, source.missed())
}

/// Numbered, a bit under 40 Mbit/s. With Node if `NODE` says where it is: the firewall of this
/// machine may not let a program that was just compiled out.
fn send(to: Ipv4Addr, count: u32) {
    const SEND: &str = "const [to, count, mark] = process.argv.slice(1), s = require('dgram').createSocket('udp4');
        let n = 0; const t = setInterval(() => { for (let i = 0; i < 64 && n < count; i++) {
        const b = Buffer.alloc(1200); b.write(mark); b.writeUInt32LE(n++, mark.length); s.send(b, 9, to); }
        if (n >= count) { clearInterval(t); setTimeout(() => s.close(), 100); } }, 2);";
    if let Some(node) = std::env::var_os("NODE") {
        let mark = String::from_utf8_lossy(MARK);
        let mut node = Command::new(node);
        node.args(["-e", SEND, &to.to_string(), &count.to_string(), &mark]);
        assert!(node.status().unwrap().success());
        return;
    }
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    for number in 0..count {
        let mut data = vec![0; 1200];
        data[..MARK.len()].copy_from_slice(MARK);
        data[MARK.len()..][..4].copy_from_slice(&number.to_le_bytes());
        socket.send_to(&data, (to, 9)).unwrap();
        if number % 8 == 0 {
            thread::sleep(Duration::from_millis(2));
        }
    }
}

fn is_ours((_, packet): &&(u64, Vec<u8>)) -> bool {
    packet.windows(MARK.len()).any(|part| part == MARK)
}

/// Those of the first that are not in the others.
fn absent<'a>(some: &'a Packets, others: &'a Packets) -> Vec<&'a (u64, Vec<u8>)> {
    let mut there = HashMap::<_, i32>::new();
    for (_, packet) in others {
        *there.entry(packet).or_default() += 1;
    }
    let mut gone: Vec<_> = some.iter().collect();
    gone.retain(|(_, packet)| {
        let left = there.entry(packet).or_default();
        *left -= 1;
        *left < 0
    });
    gone
}

/// The sessions there are, and whether the driver is loaded.
fn left() -> (Vec<&'static str>, bool) {
    let said = |program: &str, arguments: &[&str]| {
        let output = Command::new(program).args(arguments).output().unwrap();
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    let sessions = said("logman", &["query", "-ets"]);
    let ours = ["net-controller-capture", "PktMon"];
    let ours = ours.into_iter().filter(|name| {
        let mut lines = sessions.lines();
        lines.any(|line| line.split_whitespace().next() == Some(name))
    });
    let driver = said("sc.exe", &["query", "PktMon"]).contains("RUNNING");
    (ours.collect(), driver)
}

/// Where the packets to an address go out.
fn through(to: Ipv4Addr) -> Adapter {
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    socket.connect((to, 9)).unwrap();
    let from: IpAddr = socket.local_addr().unwrap().ip();
    let mut all = adapters::adapters().unwrap().into_iter();
    all.find(|adapter| adapter.addresses.contains(&from))
        .unwrap()
}

fn router() -> Ipv4Addr {
    let all = adapters::adapters().unwrap();
    let mut gateways = all.iter().flat_map(|adapter| &adapter.gateways);
    let router = gateways.find_map(|gateway| match gateway {
        IpAddr::V4(gateway) if gateway.is_private() => Some(*gateway),
        _ => None,
    });
    router.expect("a router")
}

fn compare(to: Ipv4Addr, sending: u32) {
    let adapter = through(to);
    println!("through {}", adapter.name);
    let before = left();
    let mut lost = 0;
    for round in 1..=ROUNDS {
        let stop = Arc::new(AtomicBool::new(false));
        let start = Instant::now();
        let native = pktmon::Capture::open(&adapter.id, "").unwrap();
        let opened = start.elapsed();
        let (stopped, id) = (stop.clone(), adapter.id.clone());
        let (ready, link) = channel();
        let known = thread::spawn(move || {
            let known = npcap::Capture::open(&id, "").unwrap();
            ready.send(known.link_type()).unwrap();
            listen(known, &stopped)
        });
        let link = link.recv().unwrap();
        let stopped = stop.clone();
        let native = thread::spawn(move || listen(native, &stopped));
        send(to, sending);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let sent = now.as_micros() as u64;
        thread::sleep(Duration::from_millis(1300)); // what an event may take to come
        stop.store(true, Ordering::Relaxed);
        let start = Instant::now();
        let (native, missed) = native.join().unwrap();
        let closed = start.elapsed();
        let (known, _) = known.join().unwrap();
        let count = |packets: &Packets| packets.iter().filter(is_ours).count();
        // What came at the very end may not have arrived yet.
        let gone = absent(&known, &native);
        let gone = gone.into_iter().filter(|(at, _)| *at < sent);
        let (ours, rest): (Vec<_>, Vec<_>) = gone.partition(is_ours);
        println!(
            "{round}: native {} (missed {missed}), Npcap {} ({link:?}), not in native {}; the rest: \
             Npcap {}, not in native {}; opened in {opened:.0?}, closed in {closed:.0?}",
            count(&native),
            count(&known),
            ours.len(),
            known.iter().filter(|(at, _)| *at < sent).count() - count(&known),
            rest.len(),
        );
        assert!(
            count(&known) >= sending as usize * 9 / 10,
            "they did not go out"
        );
        lost += ours.len();
    }
    assert_eq!(left(), before);
    assert!(!Path::new("PktMon.etl").exists());
    assert_eq!(lost, 0);
}

#[test]
#[ignore = "admin, and sends packets to the router"]
fn sees_the_same_as_npcap() {
    compare(router(), 4000);
}

/// Through the VPN, if there is one. 192.0.2.1 is of nobody.
#[test]
#[ignore = "admin, and sends packets out"]
fn sees_the_same_on_the_way_out() {
    compare(Ipv4Addr::new(192, 0, 2, 1), 500);
}

#[test]
#[ignore = "admin"]
fn what_a_dead_copy_left_is_turned_off() {
    const DIE: &str = "NET_CONTROLLER_DIE";
    let adapter = through(router()).id;
    if std::env::var_os(DIE).is_some() {
        let _capture = pktmon::Capture::open(&adapter, "").unwrap();
        std::process::abort();
    }
    let before = left();
    let name = "what_a_dead_copy_left_is_turned_off";
    let mut again = Command::new(std::env::current_exe().unwrap());
    again.args([name, "--exact", "--ignored"]).env(DIE, "1");
    assert!(!again.output().unwrap().status.success());
    assert_eq!(left().0, ["net-controller-capture"]);
    pktmon::clean();
    assert_eq!(left().0, before.0);
    // It can start again, also without cleaning first.
    assert!(!again.output().unwrap().status.success());
    drop(pktmon::Capture::open(&adapter, "").unwrap());
    assert_eq!(left().0, before.0);
    let _ = Command::new("pktmon").arg("unload").output();
}

#[test]
#[ignore = "admin"]
fn the_capture_of_another_is_left_alone() {
    let adapter = through(router()).id;
    let pktmon = |arguments: &[&str]| Command::new("pktmon").args(arguments).output().unwrap();
    let start = "start --capture --comp nics --log-mode memory --file-size 1";
    pktmon(&start.split(' ').collect::<Vec<_>>());
    assert_eq!(left().0, ["PktMon"]);
    let error = pktmon::Capture::open(&adapter, "").err().unwrap();
    pktmon::clean();
    let after = left().0;
    let folder = std::env::temp_dir();
    let mut stop = Command::new("pktmon");
    stop.arg("stop").current_dir(&folder).output().unwrap(); // it leaves its file there
    let _ = std::fs::remove_file(folder.join("PktMon.etl"));
    pktmon(&["unload"]);
    assert_eq!(error.kind(), io::ErrorKind::ResourceBusy);
    assert_eq!(after, ["PktMon"]);
    assert_eq!(left().0, Vec::<&str>::new());
}
