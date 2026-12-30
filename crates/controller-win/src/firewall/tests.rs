use std::{
    io::{Read, Write},
    net::{TcpListener, ToSocketAddrs},
    process::Command,
    sync::mpsc,
    time::Duration,
};

use controller_engine::{
    firewall::Attempt,
    rule::{Order, range},
};
use controller_protocol::{Decision, Proto};

use super::*;
use crate::service;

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
    connects(Path::new(CURL), url)
}

fn connects(curl: &Path, url: &str) -> bool {
    let mut curl = Command::new(curl);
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

/// Each way of saying what a rule applies to, with one that fits and one that does not.
#[test]
#[ignore = "needs administrator and network"]
fn live_own_rules_decide_in_order() {
    let mut wall = trial(Some(CURL));
    let any = Order {
        rank: 0,
        name: "Test".into(),
        decision: Decision::Block,
        inbound: None,
        proto: None,
        programs: None,
        remote: None,
        remote_ports: None,
        local: None,
        local_ports: None,
        adapters: None,
        users: None,
    };
    let mut connects = |decision, orders: Vec<Order>| {
        let mut rules = rules(Some(decision));
        rules.orders = orders;
        wall.apply(&rules).unwrap();
        curl(OUTSIDE)
    };
    let text = |program: &str, args: &[&str]| {
        let output = Command::new(program).args(args).output().unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        let lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
        lines.map(String::from).collect::<Vec<_>>()
    };
    let script =
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8; (Get-NetIPInterface).InterfaceAlias";
    let adapters = text("powershell", &["-NoProfile", "-Command", script]);
    let me = text("whoami", &[]);
    let ranges = |texts: &[&str]| Some(texts.iter().map(|text| range(text).unwrap()).collect());
    let all = ["0.0.0.0/0", "::/0"];
    type Edit<'a> = Box<dyn Fn(&mut Order, bool) + 'a>;
    let cases: [(&str, Edit); 8] = [
        (
            "direction",
            Box::new(|order, fits| order.inbound = Some(!fits)),
        ),
        (
            "protocol",
            Box::new(|order, fits| {
                order.proto = Some(if fits { Proto::Tcp } else { Proto::Udp });
            }),
        ),
        (
            "program",
            Box::new(|order, fits| {
                let other = r"C:\Windows\System32\curl.exe";
                order.programs = Some(vec![if fits { CURL } else { other }.into()]);
            }),
        ),
        (
            "destination",
            Box::new(|order, fits| {
                order.remote = ranges(if fits {
                    &all
                } else {
                    &["192.0.2.0/24", "2001:db8::/32"]
                });
            }),
        ),
        (
            "remote port",
            Box::new(|order, fits| {
                order.remote_ports = Some(vec![if fits { (79, 81) } else { (443, 443) }]);
            }),
        ),
        (
            "own port",
            Box::new(|order, fits| {
                order.local_ports = Some(vec![if fits { (1024, 65535) } else { (1, 1023) }]);
            }),
        ),
        (
            "own address",
            Box::new(|order, fits| {
                order.local = ranges(if fits {
                    &all
                } else {
                    &["192.0.2.1", "2001:db8::1"]
                });
            }),
        ),
        (
            "account",
            Box::new(|order, fits| {
                let other = vec![r"NT SERVICE\Dnscache".to_string()];
                order.users = Some(if fits { me.clone() } else { other });
            }),
        ),
    ];
    let mut wrong = Vec::new();
    for (name, edit) in &cases {
        for fits in [true, false] {
            let mut order = any.clone();
            edit(&mut order, fits);
            if connects(Decision::Allow, vec![order]) == fits {
                wrong.push((*name, fits));
            }
        }
    }
    // Twice the same, which Windows might not like.
    let through = Order {
        adapters: Some([adapters.clone(), adapters].concat()),
        ..any.clone()
    };
    if connects(Decision::Allow, vec![through]) {
        wrong.push(("adapter", true));
    }
    // It opens what is blocked, and the first one wins.
    let web = Order {
        decision: Decision::Allow,
        remote_ports: Some(vec![(80, 80)]),
        ..any.clone()
    };
    if !connects(Decision::Block, vec![web.clone()]) {
        wrong.push(("allows what is blocked", true));
    }
    let after = |order: &Order| Order {
        rank: 1,
        ..order.clone()
    };
    if !connects(Decision::Allow, vec![web.clone(), after(&any)]) {
        wrong.push(("the first allows", true));
    }
    if connects(Decision::Allow, vec![any.clone(), after(&web)]) {
        wrong.push(("the first blocks", true));
    }
    // As many addresses as are ever kept.
    let many = (0..4_096_u32).map(|n| std::net::IpAddr::V4((0xc000_0200 + n).into()));
    let many = Order {
        remote: Some(many.map(|ip| (ip, ip)).collect()),
        ..any
    };
    let start = std::time::Instant::now();
    if !connects(Decision::Allow, vec![many]) {
        wrong.push(("many addresses", false));
    }
    println!("4096 addresses and a connection: {:?}", start.elapsed());
    wall.remove().unwrap();
    assert_eq!(wrong, []);
    assert!(curl(OUTSIDE), "once removed, everything comes back");
}

/// A quota runs out in the middle of a download: it has to stop, not only the next one.
#[test]
#[ignore = "needs administrator and network; it downloads a few MB"]
fn live_blocking_stops_what_was_already_downloading() {
    const LONG: &str = "https://speed.cloudflare.com/__down?bytes=50000000";
    let mut wall = trial(Some(CURL));
    wall.apply(&rules(Some(Decision::Allow))).unwrap();
    let file = std::env::temp_dir().join(format!("ackwatch-{}", std::process::id()));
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

/// The ones that last, only for `curl.exe`: with nobody holding them, as after closing.
#[test]
#[ignore = "needs administrator and network"]
fn live_filters_stay_after_closing_and_can_be_removed() {
    let mut wall = trial(None);
    wall.trial = None; // its keys, but the filters of a real one
    let filters = filters::all(&rules(None), Some(Path::new(CURL))).unwrap();
    let before = curl(OUTSIDE);
    let engine = Engine::open(false).unwrap();
    let put = engine.transaction(|| engine.replace(wall.keys, &filters, true, &wall.told));
    drop(engine);
    // Nothing is checked until they are removed: they would stay on this machine.
    let blocked = !curl(OUTSIDE);
    let own = Engine::open(false).and_then(|engine| engine.own(wall.keys));
    let removed = wall.remove();
    let left = Engine::open(false).and_then(|engine| engine.own(wall.keys));
    let after = curl(OUTSIDE);
    put.unwrap();
    removed.unwrap();
    assert!(before, "without filters it must connect");
    assert!(blocked, "it still blocks with nobody holding them");
    assert_eq!(own.unwrap().len(), filters.len());
    assert!(left.unwrap().is_empty());
    assert!(after, "once removed, everything comes back");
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
    // Those of startup have to be found too, or they could not be removed.
    assert!(filters.iter().any(|filter| filter.boot));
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
    let task = "Ackwatch test";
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

/// Never on a computer in use: it installs everything and then removes it for real.
#[test]
#[ignore = "only on a computer to throw away; say in CONTROLLER_REMOVE where ackwatch.exe is"]
fn live_nothing_is_left_of_what_was_installed() {
    let real = std::env::var_os("CONTROLLER_REMOVE").expect("where ackwatch.exe is");
    let bases = [folders::program_files, folders::roaming, folders::local].map(|base| base());
    let bases = bases.map(Result::unwrap);
    for base in &bases {
        for name in ["Ackwatch", folders::BEFORE] {
            let there = base.join(name);
            assert!(!there.exists(), "{} is left alone", there.display());
        }
    }
    assert!(!install::exists(install::TASK) && service::process().unwrap().is_none());
    let [installed, roaming, local] = bases.map(|base| base.join("Ackwatch"));
    let program = installed.join("ackwatch.exe");
    let old = install::aside(&program);

    // What the firewall, the service and the window leave. The firewall is off in what is saved, or
    // the service would cut the network of this computer.
    let off = Rules {
        on: false,
        ..rules(Some(Decision::Block))
    };
    let task = || install::exists(install::TASK);
    let shortcuts = folders::shared().unwrap();
    let shortcuts = shortcuts.map(|folder| folder.join("Ackwatch.lnk"));
    let there = |file: &std::path::PathBuf| file.exists();
    assert!(setup::opens().is_none() && !shortcuts.iter().any(there));
    let least = setup::Choice {
        opens: false,
        desktop: false,
    };
    assert_eq!(setup::install(least).unwrap(), program);
    assert!(!task() && setup::opens() == Some(false));
    assert!(shortcuts[0].exists() && !shortcuts[1].exists());
    // This one as whoever downloads it: the program installs itself and opens the installed one.
    let chosen = setup::Choice {
        opens: true,
        desktop: true,
    };
    let arguments = chosen.arguments();
    let done = Command::new(&real).args(arguments.split(' ')).status();
    assert!(done.unwrap().success());
    let kill = ["/F", "/IM", "ackwatch.exe"];
    let killed = Command::new("taskkill").args(kill).output();
    println!("{killed:?}"); // there may be no screen for its window
    let start = std::time::Instant::now();
    while std::fs::File::options().write(true).open(&program).is_err() {
        assert!(start.elapsed() < Duration::from_secs(30), "it does not end");
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(task() && setup::opens() == Some(true) && shortcuts.iter().all(there));
    let installed_one = setup::elsewhere().unwrap();
    assert_eq!(installed_one.version, env!("CARGO_PKG_VERSION"));
    assert!(installed_one.program == program && !installed_one.older);
    // It opens without the firewall if that was asked for, and with it even if it was not.
    turn_off().unwrap();
    assert!(task());
    setup::open_at_sign_in(false).unwrap();
    assert!(!task());
    install::enable(install::TASK).unwrap();
    install::save(&rules(None)).unwrap();
    setup::open_at_sign_in(false).unwrap();
    assert!(task(), "the firewall needs it");
    setup::open_at_sign_in(true).unwrap();
    std::fs::copy(real, &program).unwrap();
    install::save(&off).unwrap();
    std::fs::create_dir_all(roaming.join("data")).unwrap();
    std::fs::write(roaming.join("data").join("app.ron"), "()").unwrap();
    crate::desktop::keep_error("none").unwrap();
    let account = crate::security::account().unwrap();
    let order = format!(r#""{}" {} {account}"#, program.display(), service::ARGUMENT);
    for arguments in [
        &["create", "Ackwatch", "binPath=", &order, "start=", "auto"][..],
        &["start", "Ackwatch"],
    ] {
        let done = Command::new("sc.exe").args(arguments).output().unwrap();
        assert!(done.status.success(), "{done:?}");
    }
    let start = std::time::Instant::now();
    while crate::pipe::Client::open(service::PIPE, service::process().unwrap().unwrap()).is_err() {
        assert!(start.elapsed() < Duration::from_secs(30), "the service");
        std::thread::sleep(Duration::from_millis(200));
    }
    std::thread::sleep(Duration::from_secs(5)); // it removes the filters there were on starting
    // The one of Windows: the one of Git is not where it is here.
    let own = folders::system().unwrap().join("curl.exe");
    let curl = |url| connects(&own, url);
    let filters = filters::all(&rules(None), Some(&own)).unwrap();
    let (keys, told) = (WindowsWall::new().keys, Told::default());
    let engine = Engine::open(false).unwrap();
    assert!(curl(OUTSIDE), "without filters it must connect");
    let put = engine.transaction(|| engine.replace(keys, &filters, true, &told));
    put.unwrap();
    assert!(!curl(OUTSIDE), "it blocks");
    assert!(engine.own(keys).unwrap().len() == filters.len());

    let left = crate::remove::remove(false).unwrap();
    assert!(curl(OUTSIDE), "everything comes back");
    assert!(engine.own(keys).unwrap().is_empty());
    let providers = engine.providers().unwrap();
    assert!(!providers.contains(&NAME.to_string()), "{providers:?}");
    assert!(service::process().unwrap().is_none());
    assert!(!task() && setup::opens().is_none() && !shortcuts.iter().any(there));
    let entry = r"HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\Ackwatch";
    let entry = Command::new("reg").args(["query", entry]).output().unwrap();
    assert!(!entry.status.success(), "{entry:?}");
    assert!(!program.exists() && !old.exists());
    assert!(!left.restart);
    assert_eq!(left.program, std::env::current_exe().ok());
    assert!(
        installed.join("decisiones.json").exists(),
        "what was saved stays"
    );
    assert!(roaming.exists() && local.exists());

    // Now with its copy open, as when Windows opened it, and also what was saved.
    let ping = folders::system().unwrap().join("ping.exe");
    std::fs::copy(ping, &program).unwrap();
    let mut open = Command::new(&program);
    let mut open = open.args(["-n", "60", "127.0.0.1"]).spawn().unwrap();
    let left = crate::remove::remove(true);
    let inside = std::fs::read_dir(&installed).unwrap().flatten();
    let inside: Vec<_> = inside.map(|entry| entry.path()).collect();
    let waiting = Command::new("reg")
        .args([
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager",
        ])
        .args(["/v", "PendingFileRenameOperations"])
        .output()
        .unwrap();
    open.kill().unwrap();
    open.wait().unwrap();
    std::fs::remove_dir_all(&installed).unwrap();
    assert!(left.unwrap().restart);
    assert_eq!(inside, [old]);
    assert!(!roaming.exists() && !local.exists());
    let waiting = String::from_utf8_lossy(&waiting.stdout);
    assert!(waiting.contains(r"\Ackwatch\ackwatch.viejo"), "{waiting}");
}
