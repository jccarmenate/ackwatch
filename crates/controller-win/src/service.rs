//! The Windows service: the engine, counting with every window closed. The window talks to it through
//! the pipe, and here it is decided what each one may ask for.

use std::{
    ffi::c_void,
    io,
    sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, mpsc},
    thread,
    time::{Duration, Instant},
};

use controller_engine::Engine;
use controller_protocol::{Command, ErrorCode, Event, View};
use windows::{
    Win32::{
        Foundation::{ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_NOT_ACTIVE, NO_ERROR},
        System::{
            Services::*,
            Threading::{OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject},
        },
    },
    core::{HSTRING, Owned, PCWSTR, PWSTR, w},
};

use crate::{WindowsSource, firewall::WindowsWall, folders, install, pipe, security};

/// What this program is started with to be the service. Then comes the account that turned it on.
pub const ARGUMENT: &str = "--service";
/// The one it has always had: that is how a service of before is known to be of another version.
pub const PIPE: &str = "net-controller";
const NAME: PCWSTR = w!("Ackwatch");
/// Until 0.3.6.
const BEFORE: PCWSTR = w!("NetController");
/// Clients at once.
const PLACES: u32 = 8;
const PATIENCE: Duration = Duration::from_secs(30);

/// Whether it may be asked for. Without administrator it can only look, because any program of that
/// user can connect too. What nobody may ask for, the window does with an engine of its own.
fn may(administrator: bool, command: &Command) -> bool {
    match command {
        Command::Hello { .. }
        | Command::MonitorStatus
        | Command::ProcessDetail { .. }
        | Command::PortCheck { .. }
        | Command::Places
        // What is downloaded, and from where, is always the same.
        | Command::UpdatePlaces
        | Command::FirewallStatus
        | Command::QuotaStatus => true,
        Command::Query(query) | Command::ExportCsv { query, .. } => match query.view {
            View::Processes | View::Connections | View::Ports | View::Usage | View::Firewall => {
                true
            }
            View::History | View::Alerts => administrator,
            View::Packets | View::Network => false,
        },
        Command::Firewall(_)
        | Command::SetQuota { .. }
        | Command::QuotaSeen { .. }
        | Command::Ignore { .. }
        | Command::KeepHistory { .. }
        | Command::ClearHistory
        // Another program could turn it off so as not to be told about.
        | Command::KeepListed { .. }
        | Command::AlertStatus
        | Command::Alerts(_)
        | Command::CloseConnection { .. } => administrator,
        // They open files or packets from the network, or are different for each user.
        Command::CaptureStatus
        | Command::Capture(_)
        | Command::Packet { .. }
        | Command::Timeline(_)
        | Command::Next { .. }
        | Command::Conversation { .. }
        | Command::SaveCapture { .. }
        | Command::CaptureSaved
        | Command::Network
        | Command::ProxyFor { .. }
        | Command::FindProxies
        | Command::CheckNetwork
        | Command::Trace { .. }
        | Command::StopTrace
        | Command::FindWifi => false,
    }
}

/// What the service does for nobody.
pub fn leaves_out(command: &Command) -> bool {
    !may(true, command)
}

fn answer(engine: &mut Engine, administrator: bool, command: Command) -> Vec<Event> {
    if !may(administrator, &command) {
        return vec![Event::Error {
            code: ErrorCode::Refused,
            message: "administrator is needed".into(),
        }];
    }
    let mut events = engine.handle(command);
    if !administrator {
        events.iter_mut().for_each(trim);
    }
    events
}

/// Without what only an administrator should see, or could do something about.
fn trim(event: &mut Event) {
    match event {
        // It may carry passwords.
        Event::ProcessDetail { command_line, .. } => *command_line = None,
        Event::Firewall(status) => status.available = false,
        Event::QuotaStatus { notice, .. } => *notice = None,
        _ => {}
    }
}

fn lock(engine: &Mutex<Engine>) -> MutexGuard<'_, Engine> {
    engine.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Returns when Windows stops it. It fails if it was not Windows that started this program.
pub fn run() -> io::Result<()> {
    let mut name = HSTRING::from("Ackwatch").to_vec();
    name.push(0);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(name.as_mut_ptr()),
            lpServiceProc: Some(started),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: the table and the name live until it returns.
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr())? };
    Ok(())
}

static STOP: OnceLock<mpsc::Sender<()>> = OnceLock::new();

unsafe extern "system" fn started(_: u32, _: *mut PWSTR) {
    // Half working it would go unnoticed. If it ends, Windows starts it again.
    std::panic::set_hook(Box::new(|_| std::process::abort()));
    if serve().is_err() {
        std::process::exit(1);
    }
}

unsafe extern "system" fn control(order: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    if matches!(order, SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN)
        && let Some(stop) = STOP.get()
    {
        let _ = stop.send(());
    }
    NO_ERROR.0
}

/// Whether this process is the service, which runs as the system.
pub fn is_this() -> bool {
    STOP.get().is_some()
}

fn serve() -> io::Result<()> {
    let (stop, stopped) = mpsc::channel();
    let _ = STOP.set(stop);
    // SAFETY: `control` is valid for the whole process.
    let handle = unsafe { RegisterServiceCtrlHandlerExW(NAME, Some(control), None)? };
    let report = |state| {
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: match state {
                SERVICE_RUNNING => SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
                _ => 0,
            },
            dwWaitHint: PATIENCE.as_millis() as u32,
            ..Default::default()
        };
        // SAFETY: the handle is not closed, and `status` lives during the call.
        unsafe { SetServiceStatus(handle, &status) }
    };
    report(SERVICE_START_PENDING)?;
    let account = std::env::args().nth(2).unwrap_or_default();
    let engine = Arc::new(Mutex::new(Engine::new()));
    let asked = engine.clone();
    // Before measuring or blocking: if someone else has the name, nothing is done.
    pipe::serve(
        PIPE,
        &rules(&account),
        PLACES,
        move |administrator, command| answer(&mut lock(&asked), administrator, command),
    )?;
    *lock(&engine) = Engine::with_monitor(Box::new(WindowsSource::of_account(account)))
        .with_firewall(Box::new(WindowsWall::new()));
    report(SERVICE_RUNNING)?;
    while stopped.recv_timeout(Duration::from_secs(1)) == Err(mpsc::RecvTimeoutError::Timeout) {
        // Asking is what keeps the quotas.
        lock(&engine).handle(Command::QuotaStatus);
    }
    report(SERVICE_STOP_PENDING)?;
    *lock(&engine) = Engine::new(); // the other one saves when it ends
    Ok(report(SERVICE_STOPPED)?)
}

/// The system and the administrators. The account that turned it on can also read and write, but not
/// create another pipe with this name.
fn rules(account: &str) -> String {
    format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;{account})")
}

/// Its process, or 0 if it is stopped. `None`: it is not installed.
pub fn process() -> io::Result<Option<u32>> {
    let Some(service) = open(SERVICE_QUERY_STATUS)? else {
        return Ok(None);
    };
    Ok(Some(status(&service)?.dwProcessId))
}

/// Installs it, or updates it if it was already there, with this same program, and starts it. If it
/// cannot be started, it is not left installed.
pub fn turn_on() -> io::Result<()> {
    if let Some(service) = open(SERVICE_ALL_ACCESS)? {
        let copied = stop(&service).and_then(|()| install::copy());
        // Without the new one, the one there was goes on counting.
        let started = start(&service);
        return copied.and(started);
    }
    let program = install::copy()?;
    let service = create(&program.to_string_lossy())?;
    let done = configure(&service).and_then(|()| start(&service));
    if done.is_err() {
        // SAFETY: the handle is open.
        let _ = unsafe { DeleteService(*service) };
    }
    done
}

/// What was counted stays.
pub fn turn_off() -> io::Result<()> {
    let Some(service) = open(SERVICE_ALL_ACCESS)? else {
        return Ok(());
    };
    stop(&service)?;
    // SAFETY: the handle is open.
    unsafe { DeleteService(*service)? };
    Ok(())
}

/// Takes over what is installed under the earlier name: the folder of Program Files and what opens
/// from it. What cannot be moved goes on where it was, and the next time it is tried again.
pub fn move_from_before() -> io::Result<()> {
    let base = folders::program_files()?;
    if !folders::own(&base).ends_with(folders::BEFORE) {
        return Ok(());
    }
    let (serves, opens) = (process()?.is_some(), install::exists(folders::BEFORE));
    // They hold the folder.
    if serves {
        turn_off()?;
    }
    let moved = folders::move_from_before(&base);
    let old = install::folder()?.join("net-controller.exe");
    let _ = std::fs::remove_file(install::aside(&old));
    let _ = std::fs::remove_file(old);
    let started = if serves { turn_on() } else { Ok(()) };
    if opens {
        install::enable(install::TASK)?;
        install::disable(folders::BEFORE)?;
    }
    moved.and(started)
}

/// Does something with the service stopped, if it was running.
pub fn paused(work: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    let running = process().ok().flatten().is_some_and(|process| process != 0);
    if !running {
        return work();
    }
    let service = open(SERVICE_ALL_ACCESS)?;
    let stopped = service.as_ref().map_or(Ok(()), stop);
    let done = work();
    let started = service.as_ref().map_or(Ok(()), start);
    stopped.and(done).and(started)
}

type Service = Owned<SC_HANDLE>;

fn manager(access: u32) -> io::Result<Service> {
    // SAFETY: the handle is ours and is closed when dropped.
    Ok(unsafe { Owned::new(OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), access)?) })
}

fn open(access: u32) -> io::Result<Option<Service>> {
    match find(NAME, access)? {
        // Another program may have a service called the same.
        None if program(BEFORE)?.is_some_and(|path| path.contains(folders::PROGRAM_BEFORE)) => {
            find(BEFORE, access)
        }
        there => Ok(there),
    }
}

/// What a service opens, in lower case. `None`: it is not installed.
fn program(name: PCWSTR) -> io::Result<Option<String>> {
    let Some(service) = find(name, SERVICE_QUERY_CONFIG)? else {
        return Ok(None);
    };
    let mut room = [0u64; 1024]; // the most Windows gives, aligned
    let config = room.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    let mut needed = 0;
    // SAFETY: Windows does not write more than it is told there is, and the text is inside `room`.
    unsafe {
        QueryServiceConfigW(
            *service,
            Some(config),
            size_of_val(&room) as u32,
            &mut needed,
        )?;
        let path = String::from_utf16_lossy((*config).lpBinaryPathName.as_wide());
        Ok(Some(path.to_lowercase()))
    }
}

/// Whether a service, or a driver, is running.
pub(crate) fn runs(name: PCWSTR) -> bool {
    let service = find(name, SERVICE_QUERY_STATUS).ok().flatten();
    let status = service.and_then(|service| status(&service).ok());
    status.is_some_and(|status| status.dwCurrentState != SERVICE_STOPPED)
}

fn find(name: PCWSTR, access: u32) -> io::Result<Option<Service>> {
    let manager = manager(SC_MANAGER_CONNECT)?;
    // SAFETY: the same.
    match unsafe { OpenServiceW(*manager, name, access) } {
        Ok(service) => Ok(Some(unsafe { Owned::new(service) })),
        Err(error) if error.code() == ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn create(program: &str) -> io::Result<Service> {
    let manager = manager(SC_MANAGER_CREATE_SERVICE)?;
    let account = security::account()?;
    let command = HSTRING::from(format!("\"{program}\" {ARGUMENT} {account}"));
    let none = PCWSTR::null();
    // SAFETY: the texts live during the call and the handle is ours. Without an account, SYSTEM.
    unsafe {
        Ok(Owned::new(CreateServiceW(
            *manager,
            NAME,
            w!("Ackwatch"),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            &command,
            none,
            None,
            none,
            none,
            none,
        )?))
    }
}

fn configure(service: &Service) -> io::Result<()> {
    let mut text = HSTRING::from(
        "Counts what each program uses while the Ackwatch window is closed. It is removed from the \
         settings of Ackwatch.",
    )
    .to_vec();
    text.push(0);
    let about = SERVICE_DESCRIPTIONW {
        lpDescription: PWSTR(text.as_mut_ptr()),
    };
    let mut again = SC_ACTION {
        Type: SC_ACTION_RESTART,
        Delay: 5_000,
    };
    // The last action is repeated as many times as needed.
    let failure = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 24 * 60 * 60,
        cActions: 1,
        lpsaActions: &mut again,
        ..Default::default()
    };
    // SAFETY: each structure is the one of its kind, and lives during the call with what it points to.
    unsafe {
        let about = Some((&raw const about).cast());
        ChangeServiceConfig2W(**service, SERVICE_CONFIG_DESCRIPTION, about)?;
        let failure = Some((&raw const failure).cast());
        ChangeServiceConfig2W(**service, SERVICE_CONFIG_FAILURE_ACTIONS, failure)?;
    }
    Ok(())
}

fn start(service: &Service) -> io::Result<()> {
    // SAFETY: the handle is open.
    unsafe { StartServiceW(**service, None)? };
    wait(service, SERVICE_RUNNING)
}

fn stop(service: &Service) -> io::Result<()> {
    // It says it has stopped before its program closes, and until then the file cannot be deleted.
    let process = status(service)?.dwProcessId;
    // SAFETY: the handle is ours and is closed when dropped.
    let process =
        unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, process).map(|own| Owned::new(own)) };
    let mut status = SERVICE_STATUS::default();
    // SAFETY: the handle is open and `status` lives during the call.
    match unsafe { ControlService(**service, SERVICE_CONTROL_STOP, &mut status) } {
        Err(error) if error.code() == ERROR_SERVICE_NOT_ACTIVE.to_hresult() => Ok(()),
        told => {
            told?;
            wait(service, SERVICE_STOPPED)?;
            if let Ok(process) = process {
                // SAFETY: the handle is open.
                unsafe { WaitForSingleObject(*process, PATIENCE.as_millis() as u32) };
            }
            Ok(())
        }
    }
}

fn wait(service: &Service, state: SERVICE_STATUS_CURRENT_STATE) -> io::Result<()> {
    let start = Instant::now();
    loop {
        let now = status(service)?.dwCurrentState;
        if now == state {
            return Ok(());
        }
        if now == SERVICE_STOPPED {
            return Err(io::Error::other("the service has ended"));
        }
        if start.elapsed() > PATIENCE {
            return Err(io::ErrorKind::TimedOut.into());
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn status(service: &Service) -> io::Result<SERVICE_STATUS_PROCESS> {
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0;
    // SAFETY: `status` seen as bytes, as large as Windows needs it to be.
    unsafe {
        let bytes = std::slice::from_raw_parts_mut(
            (&raw mut status).cast::<u8>(),
            size_of::<SERVICE_STATUS_PROCESS>(),
        );
        QueryServiceStatusEx(**service, SC_STATUS_PROCESS_INFO, Some(bytes), &mut needed)?;
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_service_opens_is_known_without_administrator() {
        let dns = program(w!("Dnscache")).unwrap().unwrap();
        assert!(dns.contains("svchost.exe"), "{dns}");
        assert_eq!(
            program(w!("Ackwatch does not have this one")).unwrap(),
            None
        );
    }

    fn canonical(which: &str) -> serde_json::Value {
        let text = include_str!("../../controller-protocol/tests/fixtures/messages.json");
        serde_json::from_str::<serde_json::Value>(text).unwrap()[which].take()
    }

    /// Every order there is, each with the name it has in the protocol.
    fn refused(administrator: bool) -> Vec<String> {
        let mut refused = Vec::new();
        for order in canonical("commands").as_array().unwrap() {
            let command = serde_json::from_value(order.clone()).unwrap();
            if !may(administrator, &command) {
                let name = order["cmd"].as_str().unwrap();
                refused.push(match order["view"].as_str() {
                    Some(view) => format!("{name} {view}"),
                    None => name.into(),
                });
            }
        }
        refused.sort();
        refused.dedup();
        refused
    }

    #[test]
    fn nobody_opens_files_or_packets_as_the_system() {
        let nobody = [
            "capture",
            "capture_saved",
            "capture_status",
            "check_network",
            "conversation",
            "find_proxies",
            "find_wifi",
            "network",
            "next",
            "packet",
            "proxy_for",
            "query packets",
            "save_capture",
            "stop_trace",
            "timeline packets",
            "trace",
        ];
        assert_eq!(refused(true), nobody);
    }

    #[test]
    fn without_administrator_it_can_only_look() {
        let own: Vec<_> = refused(false)
            .into_iter()
            .filter(|order| !refused(true).contains(order))
            .collect();
        let administrator = [
            "alert_status",
            "alerts",
            "clear_history",
            "close_connection",
            "firewall",
            "ignore",
            "keep_history",
            "keep_listed",
            "query alerts",
            "query history",
            "quota_seen",
            "set_quota",
        ];
        assert_eq!(own, administrator);
        let events = answer(&mut Engine::new(), false, Command::ClearHistory);
        assert!(matches!(
            events[..],
            [Event::Error {
                code: ErrorCode::Refused,
                ..
            }]
        ));
    }

    #[test]
    fn without_administrator_the_passwords_are_not_told() {
        let mut events: Vec<Event> = serde_json::from_value(canonical("events")).unwrap();
        events.iter_mut().for_each(trim);
        let mut seen = 0;
        for event in &events {
            seen += match event {
                Event::ProcessDetail { command_line, .. } => u32::from(command_line.is_none()),
                Event::Firewall(status) => u32::from(!status.available),
                Event::QuotaStatus { notice, .. } => u32::from(notice.is_none()),
                _ => continue,
            };
        }
        assert!(seen >= 3, "{seen}");
    }
}
