use std::{
    io::{Read, Write},
    net::{TcpListener, ToSocketAddrs},
    process::Command,
    sync::mpsc,
    time::Duration,
};

use controller_engine::firewall::Attempt;
use controller_protocol::{Decision, Proto};

use super::*;

#[test]
fn only_a_file_that_is_surely_gone_is_gone() {
    let own = std::env::current_exe().unwrap();
    assert_eq!(presence(own.to_str().unwrap()), Presence::Exists);
    assert_eq!(presence(r"C:\does\not\exist.exe"), Presence::Gone);
    let free = (b'D'..=b'Z')
        .map(|letter| format!(r"{}:\", char::from(letter)))
        .find(|root| !Path::new(root).exists());
    let missing = format!("{}usb.exe", free.unwrap());
    assert_eq!(presence(&missing), Presence::Unknown);
    assert_eq!(presence(r"\\no-existe\x\a.exe"), Presence::Unknown);
    assert_eq!(presence("System"), Presence::Unknown);
}

/// A program allowed in the other firewalls of the machine where it is tested.
const CURL: &str = r"C:\Program Files\Git\mingw64\bin\curl.exe";
const OUTSIDE: &str = "http://www.msftconnecttest.com/connecttest.txt";

fn trial(only: Option<&str>) -> WindowsWall {
    let own = u128::from(std::process::id());
    WindowsWall {
        // Different from the real ones, which may be in place.
        keys: Keys {
            provider: GUID::from_u128((0xe1 << 64) + own),
            sublayer: GUID::from_u128((0xe2 << 64) + own),
        },
        trial: Some(Trial {
            engine: Engine::open(true).unwrap(),
            only: only.map(PathBuf::from),
        }),
        told: Told::default(),
        watch: None,
    }
}

fn curl(url: &str) -> bool {
    let mut curl = Command::new(CURL);
    curl.args([
        "-s",
        "-o",
        "NUL",
        "--connect-timeout",
        "5",
        "--max-time",
        "8",
        url,
    ]);
    curl.status().unwrap().success()
}

fn rules(decision: Option<Decision>) -> Rules {
    let mut rules = Rules {
        on: true,
        ..Rules::default()
    };
    if let Some(decision) = decision {
        rules.decide(CURL, decision, None);
    }
    rules
}

#[test]
#[ignore = "needs administrator and network"]
fn live_blocks_tells_and_allows() {
    let mut wall = trial(Some(CURL));
    assert!(curl(OUTSIDE), "without filters it must connect");
    let (tell, told) = mpsc::channel();
    let tell = Mutex::new(tell);
    let sink = move |attempt| drop(tell.lock().unwrap().send(attempt));
    wall.watch(Arc::new(sink)).unwrap();

    wall.apply(&rules(None)).unwrap();
    assert!(!curl(OUTSIDE), "without permission it does not connect");
    let attempt: Attempt = told.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(attempt.path, CURL);
    assert_eq!((attempt.proto, attempt.inbound), (Some(Proto::Tcp), false));
    assert_eq!(attempt.remote.port(), 80);
    let mut real = "www.msftconnecttest.com:80".to_socket_addrs().unwrap();
    assert!(real.any(|address| address == attempt.remote), "{attempt:?}");

    // What stays inside the machine is not touched.
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    let answer = std::thread::spawn(move || {
        let (mut client, _) = server.accept().unwrap();
        let _ = client.read(&mut [0; 1024]);
        let _ = client.write_all(b"HTTP/1.0 204 ok\r\n\r\n");
    });
    assert!(curl(&format!("http://127.0.0.1:{port}/")));
    answer.join().unwrap();

    std::thread::sleep(Duration::from_secs(1)); // the reports arrive late
    while told.try_recv().is_ok() {}
    wall.apply(&rules(Some(Decision::Allow))).unwrap();
    assert!(curl(OUTSIDE), "with permission it connects");
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(
        told.try_recv().ok(),
        None,
        "what is allowed is not reported"
    );

    wall.apply(&rules(Some(Decision::Block))).unwrap();
    assert!(!curl(OUTSIDE), "blocked, it does not connect");
    assert!(told.recv_timeout(Duration::from_secs(2)).is_ok());

    wall.watch = None;
    let engine = Engine::open(false).unwrap();
    assert!(!engine.own(wall.keys).unwrap().is_empty());
    wall.remove().unwrap();
    assert!(engine.own(wall.keys).unwrap().is_empty());
    assert!(curl(OUTSIDE), "once removed, everything comes back");
}

/// A quota runs out in the middle of a download: it has to stop, not only the next one.
#[test]
#[ignore = "needs administrator and network; it downloads a few MB"]
fn live_blocking_stops_what_was_already_downloading() {
    const LONG: &str = "https://speed.cloudflare.com/__down?bytes=50000000";
    let mut wall = trial(Some(CURL));
    wall.apply(&rules(Some(Decision::Allow))).unwrap();
    let file = std::env::temp_dir().join(format!("net-controller-{}", std::process::id()));
    let mut download = Command::new(CURL);
    download.arg("-o").arg(&file);
    download.args(["-s", "--limit-rate", "500k", "--max-time", "60"]);
    // Without data for 5 seconds, it gives up.
    download.args(["--speed-limit", "1", "--speed-time", "5", LONG]);
    let mut download = download.spawn().unwrap();
    let received = || std::fs::metadata(&file).map_or(0, |file| file.len());
    let mut waits = 0;
    while received() < 1_000_000 && waits < 200 {
        std::thread::sleep(Duration::from_millis(100));
        waits += 1;
    }
    let before = received();
    wall.apply(&rules(Some(Decision::Block))).unwrap();
    std::thread::sleep(Duration::from_secs(10));
    let ended = download.try_wait().unwrap();
    let _ = download.kill();
    let _ = download.wait();
    wall.remove().unwrap();
    let after = received();
    println!("received {before} bytes before blocking and {after} in the end");
    let _ = std::fs::remove_file(&file);
    assert!(before >= 1_000_000, "it was not downloading");
    // What was already on its way. In 10 seconds it would have been 5 MB.
    assert!(after < before + 1_500_000, "it went on");
    let code = ended.map(|status| status.code());
    assert!(ended.is_some_and(|status| !status.success()), "{code:?}");
}

#[test]
#[ignore = "needs administrator and network; for a few seconds only what was already open connects"]
fn live_everything_is_blocked_but_what_is_allowed() {
    // What is open stays connected: whoever tests does not lose their game or their VPN.
    let open = Command::new("powershell")
        .args(["-NoProfile", "-Command"])
        .arg("[Console]::OutputEncoding=[Text.Encoding]::UTF8; (Get-Process).Path | sort -Unique")
        .output()
        .unwrap();
    let open = String::from_utf8(open.stdout).unwrap();
    let rules = |decision| {
        let mut rules = rules(decision);
        for path in open.lines().filter(|path| *path != CURL) {
            rules.decide(path, Decision::Allow, None);
        }
        rules
    };
    assert!(open.lines().count() > 10, "{open}");
    let mut wall = trial(None);
    let (tell, told) = mpsc::channel();
    let tell = Mutex::new(tell);
    let sink = move |attempt| drop(tell.lock().unwrap().send(attempt));
    wall.watch(Arc::new(sink)).unwrap();
    wall.apply(&rules(None)).unwrap();
    let blocked = !curl(OUTSIDE);
    wall.apply(&rules(Some(Decision::Allow))).unwrap();
    // Without what Windows remembers, the name really has to be asked for.
    let forgotten = Command::new("ipconfig").arg("/flushdns").output().unwrap();
    let allowed = curl(OUTSIDE);
    wall.remove().unwrap();
    let after = curl(OUTSIDE);
    // The first report arrives once its filters have already changed, and it must not be lost.
    std::thread::sleep(Duration::from_secs(2));
    wall.watch = None;
    let mut told: Vec<Attempt> = told.try_iter().collect();
    told.sort_by(|a, b| a.path.cmp(&b.path));
    told.dedup_by(|a, b| a.path == b.path);
    let paths: Vec<_> = told.iter().map(|attempt| &attempt.path).collect();
    println!("tried to connect: {paths:#?}");
    assert!(forgotten.status.success());
    assert!(blocked, "without permission it does not connect");
    assert!(told.iter().any(|attempt| attempt.path == CURL));
    assert!(allowed, "with permission it connects, and names work");
    assert!(after, "once removed, everything comes back");
}

#[test]
#[ignore = "needs administrator"]
fn live_a_bad_filter_changes_nothing() {
    let mut wall = trial(Some(CURL));
    wall.apply(&rules(None)).unwrap();
    let engine = &wall.trial.as_ref().unwrap().engine;
    let before = engine.own(wall.keys).unwrap();
    let before_told = wall.told.lock().unwrap().clone();
    let mut filters = filters::all(&rules(None), Some(Path::new(CURL))).unwrap();
    filters.last_mut().unwrap().weight = 200; // Windows accepts up to 15
    let failed = engine.transaction(|| engine.replace(wall.keys, &filters, false, &wall.told));
    assert!(failed.is_err());
    assert_eq!(engine.own(wall.keys).unwrap(), before);
    // And it is still known which ones remain.
    let told = wall.told.lock().unwrap();
    assert!(before_told.is_subset(&told));
}

/// The real filters, which last and apply to everyone, without actually putting them in place.
#[test]
#[ignore = "needs administrator"]
fn live_windows_accepts_every_lasting_filter() {
    let mut wall = trial(None);
    wall.trial = None;
    let mut rules = rules(Some(Decision::Block));
    for (id, _) in windows_rules::DEFAULTS {
        rules.windows.insert(id.into(), true);
    }
    let filters = filters::all(&rules, None).unwrap();
    let engine = Engine::open(false).unwrap();
    let tried = engine.transaction(|| {
        engine.replace(wall.keys, &filters, true, &wall.told)?;
        let own = engine.own(wall.keys)?.len();
        Err::<(), _>(io::Error::other(format!("{own} accepted")))
    });
    let expected = format!("{} accepted", filters.len());
    assert_eq!(tried.unwrap_err().to_string(), expected);
    assert!(engine.own(wall.keys).unwrap().is_empty());
}

#[test]
#[ignore = "needs administrator; say in CONTROLLER_SIMPLEWALL whether it is on: yes or no"]
fn live_simplewall_is_noticed() {
    let expected = std::env::var("CONTROLLER_SIMPLEWALL").unwrap() == "yes";
    let names = Engine::open(false).unwrap().providers().unwrap();
    assert_eq!(simplewall(), expected, "{names:?}");
}

#[test]
#[ignore = "needs administrator; adds and removes a task and the program folder"]
fn live_the_task_is_made_and_removed() {
    let folder = install::folder().unwrap();
    assert!(!folder.exists(), "already installed: it is left alone");
    let task = "Net Controller test";
    let made = install::enable(task).and_then(|()| install::save(&rules(None)));
    let read = install::load();
    let acl = Command::new("icacls").arg(&folder).output().unwrap();
    let removed = install::disable(task).and_then(|()| install::disable(task));
    std::fs::remove_dir_all(&folder).unwrap();
    made.unwrap();
    removed.unwrap();
    assert_eq!(read.unwrap(), rules(None));
    // Users (S-1-5-32-545) can only read and execute.
    let acl = String::from_utf8_lossy(&acl.stdout);
    let users = acl
        .lines()
        .filter(|line| line.contains(r"\Usuarios:") || line.contains(r"\Users:"));
    let users: Vec<_> = users.collect();
    assert!(!users.is_empty(), "{acl}");
    assert!(
        users
            .iter()
            .all(|line| line.contains("(RX)") || line.contains("(GR,GE)")),
        "{acl}"
    );
}
