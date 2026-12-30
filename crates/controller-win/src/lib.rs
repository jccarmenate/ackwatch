//! Everything that touches Windows. Implements the source traits of `controller-engine`.

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use controller_engine::{
    inbound::Inbound,
    journal::Archive,
    places::Maps,
    system::{
        Adapter, Counters, Coverage, EventSink, Probe, ProcessInfo, Socket, SystemSource, TcpStats,
        Verifier,
    },
    usage::Usage,
};
use controller_protocol::{BasicReason, Level, ProxySetting};

pub mod adapters;
mod archive;
pub mod certificate;
pub mod clock;
pub mod desktop;
pub mod dns;
pub mod elevation;
pub mod etw;
pub mod firewall;
pub mod folders;
pub mod icons;
pub mod inbound;
pub mod install;
pub mod npcap;
pub mod pipe;
pub mod pktmon;
mod places;
pub mod probe;
pub mod process;
pub mod proxies;
pub mod remove;
mod security;
pub mod servers;
pub mod service;
pub mod services;
pub mod setup;
pub mod signature;
pub mod simplewall;
pub mod single;
pub mod tables;
pub mod tcp_stats;
pub mod update;
mod way;
mod web;
mod wifi;

use etw::EtwSession;
use windows::Win32::{
    Globalization::{GetLocaleInfoEx, GetUserDefaultUILanguage, LOCALE_SLIST},
    System::{
        LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories},
        Threading::{
            PROCESS_MITIGATION_POLICY, ProcessExtensionPointDisablePolicy,
            ProcessRedirectionTrustPolicy, SetProcessMitigationPolicy,
        },
    },
};

/// A library left next to the program, or in the folder it is opened from, would run with its
/// permissions. Those loaded before this are asked for in the `build.rs` of the app.
pub fn only_system_libraries() {
    // SAFETY: it only changes where they are looked for by name. Since Windows 8 it cannot fail.
    let _ = unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };
}

/// Some programs ask Windows to put a library of theirs in all the others. That of MSI Afterburner
/// writes its numbers inside whatever draws with OpenGL, and so on top of the overlay. It is for
/// good, and has to be before there is any window.
pub fn no_libraries_of_others() {
    enforce(ProcessExtensionPointDisablePolicy); // `DisableExtensionPoints`
}

/// The settings and the last error are in folders of the user, where any program could put a
/// redirection to a protected one: with the permissions of administrator it would be written there.
/// From then on nothing is written or read through one, unless an administrator put it: programs
/// are named with `folders::real`. It is of the whole process, for good.
pub fn only_trusted_folders() {
    enforce(ProcessRedirectionTrustPolicy); // `EnforceRedirectionTrust`
}

/// Turns on the first thing that each policy has.
fn enforce(policy: PROCESS_MITIGATION_POLICY) {
    let first = 1u32;
    let from = (&raw const first).cast();
    // SAFETY: Windows reads the four bytes. One that is too old for this refuses, and goes on as is.
    let _ = unsafe { SetProcessMitigationPolicy(policy, from, size_of_val(&first)) };
}

/// The list separator of the user's region, the one Excel expects in a CSV.
pub fn list_separator() -> char {
    let mut text = [0; 8];
    // SAFETY: it writes at most the size of the buffer.
    let len = unsafe { GetLocaleInfoEx(None, LOCALE_SLIST, Some(&mut text)) };
    let first = text.first().filter(|_| len > 1);
    first
        .and_then(|unit| char::from_u32((*unit).into()))
        .unwrap_or(',')
}

/// Whether Windows is in Spanish, from any country.
pub fn speaks_spanish() -> bool {
    // SAFETY: it receives nothing. The low 10 bits are the language and the rest, the country.
    unsafe { GetUserDefaultUILanguage() & 0x3ff == 0x0a }
}

/// This machine.
#[derive(Default)]
pub struct WindowsSource {
    /// It neither measures nor keeps anything: the service does.
    only_looks: bool,
    /// Whose proxies are told. `None`: those of whoever runs it.
    account: Option<String>,
    etw: Option<EtwSession>,
    /// What was already read about each process, by PID and start: it does not change, and reading it is costly.
    known: HashMap<(u32, u64), ProcessInfo>,
}

impl WindowsSource {
    pub fn new() -> Self {
        Self::default()
    }

    /// For the service, which runs as the system: with the proxies of who turned it on.
    pub fn of_account(account: String) -> Self {
        Self {
            account: Some(account),
            ..Self::default()
        }
    }

    /// For what the service does not do: packets and the network as the user has it.
    pub fn only_looking() -> Self {
        Self {
            only_looks: true,
            ..Self::default()
        }
    }
}

impl SystemSource for WindowsSource {
    fn start(&mut self, sink: EventSink) -> Coverage {
        self.etw = None; // one that has ended still holds the place
        let session = match self.only_looks {
            true => Err(BasicReason::AlreadyRunning),
            false => EtwSession::start(sink),
        };
        match session {
            Ok(session) => {
                self.etw = Some(session);
                Coverage {
                    level: Level::Full,
                    reason: None,
                }
            }
            Err(reason) => Coverage {
                level: Level::Basic,
                reason: Some(reason),
            },
        }
    }

    fn processes(&mut self) -> io::Result<Vec<ProcessInfo>> {
        let mut processes = process::list()?;
        let mut known = HashMap::with_capacity(processes.len());
        for process in &mut processes {
            let key = (process.pid, process.started_ms);
            match self.known.remove(&key) {
                Some(info) => *process = info,
                None => process::enrich(process),
            }
            if process.path.is_some() {
                known.insert(key, process.clone());
            }
        }
        self.known = known;
        Ok(processes)
    }

    fn sockets(&mut self) -> io::Result<Vec<Socket>> {
        tables::sockets()
    }

    fn adapters(&mut self) -> io::Result<Vec<Adapter>> {
        adapters::adapters()
    }

    fn proxies(&mut self) -> io::Result<Vec<ProxySetting>> {
        proxies::settings(self.account.as_deref())
    }

    fn inbound(&mut self) -> io::Result<Inbound> {
        inbound::read()
    }

    fn hosts(&mut self) -> io::Result<String> {
        dns::hosts()
    }

    fn counters(&mut self) -> io::Result<Counters> {
        adapters::counters()
    }

    fn services(&mut self) -> io::Result<HashMap<u32, Vec<String>>> {
        services::by_pid()
    }

    fn names(&mut self) -> io::Result<HashMap<IpAddr, String>> {
        dns::remembered()
    }

    fn tcp_stats(&mut self, flows: &[(SocketAddr, SocketAddr)]) -> Vec<Option<TcpStats>> {
        tcp_stats::read(flows)
    }

    fn lost_events(&self) -> Option<u64> {
        self.etw.as_ref().map_or(Some(0), EtwSession::lost_events)
    }

    fn day(&self) -> u32 {
        clock::day()
    }

    fn hour(&self) -> u8 {
        (clock::moment().1 / 60) as u8
    }

    fn archive(&self) -> Arc<dyn Archive> {
        let folder = install::folder().ok().filter(|_| !self.only_looks);
        Arc::new(archive::Folder(folder.map(|folder| folder.join("history"))))
    }

    fn load_usage(&self) -> io::Result<Usage> {
        // What cannot be read is not written either.
        match self.only_looks {
            true => Err(io::ErrorKind::PermissionDenied.into()),
            false => install::load_usage(),
        }
    }

    fn save_usage(&self, usage: &Usage) -> io::Result<()> {
        install::save_usage(usage)
    }

    fn verifier(&self) -> Verifier {
        Arc::new(signature::verify)
    }

    fn probe(&self) -> Arc<dyn Probe> {
        Arc::new(probe::WindowsProbe)
    }

    fn maps(&self) -> Option<Arc<dyn Maps>> {
        Some(Arc::new(places::Lists::new(self.only_looks)))
    }
}

#[cfg(test)]
mod tests {
    use std::{env, fs, path::Path, process::Command};

    use crate::firewall::filters::app_id;

    #[test]
    fn a_folder_that_another_program_redirects_is_not_written() {
        const PLAY: &str = "CONTROLLER_REDIRECTED";
        if let Some(play) = env::var_os(PLAY) {
            super::only_trusted_folders();
            let [link, to] = ["link", "protected"].map(|name| Path::new(&play).join(name));
            fs::write(to.join("a.txt"), "").unwrap();
            // Those that an administrator puts are to be trusted.
            let written = fs::write(link.join("b.txt"), "").is_ok();
            assert_eq!(written, crate::etw::is_elevated());
            // A rule may name a program that way, as Scoop does with its own.
            let [own, real] = [link, to].map(|folder| app_id(&folder.join("prog.exe")).unwrap());
            assert_eq!(own, real);
            let [there, round] = ["link", "round"].map(|name| Path::new(&play).join(name));
            let real = crate::folders::real(&there.join("prog.exe"));
            assert_eq!(real, Path::new(&play).join("protected").join("prog.exe"));
            crate::folders::real(&round.join("prog.exe")); // it ends
            return;
        }
        let play = tempfile::tempdir().unwrap();
        let (link, to) = (play.path().join("link"), play.path().join("protected"));
        fs::create_dir(&to).unwrap();
        fs::write(to.join("prog.exe"), "").unwrap();
        let round = play.path().join("round");
        for (link, to) in [(&link, &to), (&round, &round)] {
            let mut junction = Command::new("cmd");
            junction.args(["/c", "mklink", "/J"]).args([link, to]);
            assert!(junction.output().unwrap().status.success());
        }
        // It is of the whole process and cannot be undone: in another one.
        let mut again = Command::new(env::current_exe().unwrap());
        again.arg("a_folder_that_another_program_redirects_is_not_written");
        assert!(again.env(PLAY, play.path()).status().unwrap().success());
    }
}
