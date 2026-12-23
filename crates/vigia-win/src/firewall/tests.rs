use std::{
    io::{Read, Write},
    net::{TcpListener, ToSocketAddrs},
    process::Command,
    sync::mpsc,
    time::Duration,
};

use vigia_engine::firewall::Attempt;
use vigia_protocol::{Decision, Proto};

use super::*;

#[test]
fn only_a_file_that_is_surely_gone_is_gone() {
    let own = std::env::current_exe().unwrap();
    assert_eq!(presence(own.to_str().unwrap()), Presence::Exists);
    assert_eq!(presence(r"C:\no\existe.exe"), Presence::Gone);
    let free = (b'D'..=b'Z')
        .map(|letter| format!(r"{}:\", char::from(letter)))
        .find(|root| !Path::new(root).exists());
    let missing = format!("{}usb.exe", free.unwrap());
    assert_eq!(presence(&missing), Presence::Unknown);
    assert_eq!(presence(r"\\no-existe\x\a.exe"), Presence::Unknown);
    assert_eq!(presence("System"), Presence::Unknown);
}

/// Un programa con permiso en los demás cortafuegos del equipo donde se prueba.
const CURL: &str = r"C:\Program Files\Git\mingw64\bin\curl.exe";
const OUTSIDE: &str = "http://www.msftconnecttest.com/connecttest.txt";

fn trial(only: Option<&str>) -> WindowsWall {
    let own = u128::from(std::process::id());
    WindowsWall {
        // Distintas de las buenas, que pueden estar puestas.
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
#[ignore = "necesita administrador y red"]
fn live_blocks_tells_and_allows() {
    let mut wall = trial(Some(CURL));
    assert!(curl(OUTSIDE), "sin filtros tiene que conectar");
    let (tell, told) = mpsc::channel();
    let tell = Mutex::new(tell);
    let sink = move |attempt| drop(tell.lock().unwrap().send(attempt));
    wall.watch(Arc::new(sink)).unwrap();

    wall.apply(&rules(None)).unwrap();
    assert!(!curl(OUTSIDE), "sin permiso no conecta");
    let attempt: Attempt = told.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(attempt.path, CURL);
    assert_eq!((attempt.proto, attempt.inbound), (Some(Proto::Tcp), false));
    assert_eq!(attempt.remote.port(), 80);
    let mut real = "www.msftconnecttest.com:80".to_socket_addrs().unwrap();
    assert!(real.any(|address| address == attempt.remote), "{attempt:?}");

    // Lo de dentro del equipo no se toca.
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    let answer = std::thread::spawn(move || {
        let (mut client, _) = server.accept().unwrap();
        let _ = client.read(&mut [0; 1024]);
        let _ = client.write_all(b"HTTP/1.0 204 ok\r\n\r\n");
    });
    assert!(curl(&format!("http://127.0.0.1:{port}/")));
    answer.join().unwrap();

    std::thread::sleep(Duration::from_secs(1)); // los avisos llegan con retraso
    while told.try_recv().is_ok() {}
    wall.apply(&rules(Some(Decision::Allow))).unwrap();
    assert!(curl(OUTSIDE), "con permiso conecta");
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(told.try_recv().ok(), None, "lo permitido no se cuenta");

    wall.apply(&rules(Some(Decision::Block))).unwrap();
    assert!(!curl(OUTSIDE), "bloqueado no conecta");
    assert!(told.recv_timeout(Duration::from_secs(2)).is_ok());

    wall.watch = None;
    let engine = Engine::open(false).unwrap();
    assert!(!engine.own(wall.keys).unwrap().is_empty());
    wall.remove().unwrap();
    assert!(engine.own(wall.keys).unwrap().is_empty());
    assert!(curl(OUTSIDE), "al quitarlos todo vuelve");
}

#[test]
#[ignore = "necesita administrador y red; unos segundos solo se conecta lo que ya estaba abierto"]
fn live_everything_is_blocked_but_what_is_allowed() {
    // Lo que está abierto sigue conectado: quien prueba no pierde su partida ni su VPN.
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
    // Sin lo que Windows recuerda, el nombre se tiene que preguntar de verdad.
    let forgotten = Command::new("ipconfig").arg("/flushdns").output().unwrap();
    let allowed = curl(OUTSIDE);
    wall.remove().unwrap();
    let after = curl(OUTSIDE);
    // El primer aviso llega cuando sus filtros ya se han cambiado, y no se puede perder.
    std::thread::sleep(Duration::from_secs(2));
    wall.watch = None;
    let mut told: Vec<Attempt> = told.try_iter().collect();
    told.sort_by(|a, b| a.path.cmp(&b.path));
    told.dedup_by(|a, b| a.path == b.path);
    let paths: Vec<_> = told.iter().map(|attempt| &attempt.path).collect();
    println!("quisieron conectarse: {paths:#?}");
    assert!(forgotten.status.success());
    assert!(blocked, "sin permiso no conecta");
    assert!(told.iter().any(|attempt| attempt.path == CURL));
    assert!(allowed, "con permiso conecta, y los nombres funcionan");
    assert!(after, "al quitarlos todo vuelve");
}

#[test]
#[ignore = "necesita administrador"]
fn live_a_bad_filter_changes_nothing() {
    let mut wall = trial(Some(CURL));
    wall.apply(&rules(None)).unwrap();
    let engine = &wall.trial.as_ref().unwrap().engine;
    let before = engine.own(wall.keys).unwrap();
    let before_told = wall.told.lock().unwrap().clone();
    let mut filters = filters::all(&rules(None), Some(Path::new(CURL))).unwrap();
    filters.last_mut().unwrap().weight = 200; // Windows admite hasta 15
    let failed = engine.transaction(|| engine.replace(wall.keys, &filters, false, &wall.told));
    assert!(failed.is_err());
    assert_eq!(engine.own(wall.keys).unwrap(), before);
    // Y se sigue sabiendo cuáles son los que quedan.
    let told = wall.told.lock().unwrap();
    assert!(before_told.is_subset(&told));
}

/// Los filtros de verdad, que duran y valen para todos, sin llegar a ponerlos.
#[test]
#[ignore = "necesita administrador"]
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
        Err::<(), _>(io::Error::other(format!("{own} aceptados")))
    });
    let expected = format!("{} aceptados", filters.len());
    assert_eq!(tried.unwrap_err().to_string(), expected);
    assert!(engine.own(wall.keys).unwrap().is_empty());
}

#[test]
#[ignore = "necesita administrador; di en VIGIA_SIMPLEWALL si está puesto"]
fn live_simplewall_is_noticed() {
    let expected = std::env::var("VIGIA_SIMPLEWALL").unwrap() == "si";
    let names = Engine::open(false).unwrap().providers().unwrap();
    assert_eq!(simplewall(), expected, "{names:?}");
}

#[test]
#[ignore = "necesita administrador; deja y quita una tarea y la carpeta del programa"]
fn live_the_task_is_made_and_removed() {
    let folder = install::folder().unwrap();
    assert!(!folder.exists(), "ya está instalada: no se toca");
    let task = "Vigía de prueba";
    let made = install::enable(task).and_then(|()| install::save(&rules(None)));
    let read = install::load();
    let acl = Command::new("icacls").arg(&folder).output().unwrap();
    let removed = install::disable(task).and_then(|()| install::disable(task));
    std::fs::remove_dir_all(&folder).unwrap();
    made.unwrap();
    removed.unwrap();
    assert_eq!(read.unwrap(), rules(None));
    // Los usuarios (S-1-5-32-545) solo pueden leer y ejecutar.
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
