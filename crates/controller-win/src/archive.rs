//! The history on disk, a file for each day, and the alerts next to it. Only administrators can open it: it says where every
//! user of the machine has connected.

use std::{
    collections::BTreeSet,
    ffi::OsStr,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use controller_engine::{
    alerts::Alerts,
    disk::replace,
    journal::{Archive, Day},
};
use serde::Serialize;
use windows::{
    Win32::{Foundation::ERROR_ALREADY_EXISTS, Storage::FileSystem::CreateDirectoryW},
    core::HSTRING,
};

use crate::{install::read, security};

const ALERTS: &str = "alerts.json";
/// Saved, set aside for being damaged, and half written.
const ENDINGS: [&str; 3] = ["json", "dañado", "nuevo"];

/// `None`: Windows does not say where it goes.
pub struct Folder(pub Option<PathBuf>);

impl Archive for Folder {
    fn days(&self) -> io::Result<Vec<u32>> {
        let files = match fs::read_dir(self.path()?) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            files => files?,
        };
        let day = |file: io::Result<fs::DirEntry>| {
            let path = file.ok()?.path();
            let known = ENDINGS.map(OsStr::new).contains(&path.extension()?);
            path.file_stem().filter(|_| known)?.to_str()?.parse().ok()
        };
        let days: BTreeSet<u32> = files.filter_map(day).collect();
        Ok(days.into_iter().collect())
    }

    fn load(&self, day: u32) -> io::Result<Day> {
        read(&self.file(day)?)
    }

    fn save(&self, day: u32, rows: &Day) -> io::Result<()> {
        self.write(self.file(day)?, rows)
    }

    fn remove(&self, day: u32) -> io::Result<()> {
        let file = self.file(day)?;
        ENDINGS
            .iter()
            .try_for_each(|ending| gone(&file.with_extension(ending)))
    }

    fn clear(&self) -> io::Result<()> {
        for day in self.days()? {
            self.remove(day)?;
        }
        gone(&self.path()?.join(ALERTS).with_extension("dañado"))
    }

    fn load_alerts(&self) -> io::Result<Alerts> {
        read(&self.path()?.join(ALERTS))
    }

    fn save_alerts(&self, alerts: &Alerts) -> io::Result<()> {
        self.write(self.path()?.join(ALERTS), alerts)
    }
}

impl Folder {
    fn path(&self) -> io::Result<&Path> {
        self.0.as_deref().ok_or(io::ErrorKind::NotFound.into())
    }

    fn write(&self, file: PathBuf, value: &impl Serialize) -> io::Result<()> {
        if let Some(above) = self.path()?.parent() {
            fs::create_dir_all(above)?;
        }
        create_private(self.path()?)?;
        let text = serde_json::to_vec(value)?;
        replace(&file, |new| new.write_all(&text))
    }

    fn file(&self, day: u32) -> io::Result<PathBuf> {
        Ok(self.path()?.join(format!("{day}.json")))
    }
}

pub(crate) fn gone(file: &Path) -> io::Result<()> {
    match fs::remove_file(file) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        removed => removed,
    }
}

/// For the system and the administrators, and nobody else. What is put in it inherits that.
fn create_private(folder: &Path) -> io::Result<()> {
    let path = HSTRING::from(folder);
    let made = security::with("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", |security| {
        // SAFETY: the path and the permissions live during the call.
        unsafe { CreateDirectoryW(&path, Some(security)) }
    })?;
    match made {
        Err(error) if error.code() == ERROR_ALREADY_EXISTS.to_hresult() => Ok(()),
        made => Ok(made?),
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, net::*, process::Command as Run, sync::Arc, time::*};

    use controller_engine::{
        Engine,
        journal::{Route, Sum},
        system::*,
        usage::Usage,
    };
    use controller_protocol::{
        By, Command, Event, HistoryRow, Past, Proto, ProxySetting, Query, View,
    };

    use super::*;
    use crate::WindowsSource;

    fn rows() -> Day {
        let route = Route {
            name: "chrome.exe".into(),
            host: "example.com".into(),
            port: 443,
            inbound: false,
            proto: Proto::Tcp,
            country: Some(*b"DE"),
        };
        let mut day = Day::default();
        day.add(
            15,
            route,
            Sum {
                down: 5,
                up: 1,
                connections: 1,
            },
        );
        day
    }

    #[test]
    fn a_day_is_saved_read_and_removed() {
        let folder = tempfile::tempdir().unwrap();
        let archive = Folder(Some(folder.path().into()));
        assert_eq!(archive.load(100).unwrap(), Day::default());
        archive.save(100, &rows()).unwrap();
        fs::write(folder.path().join("note.txt"), "").unwrap();
        let mut alerts = Alerts::default();
        assert_eq!(archive.load_alerts().unwrap(), alerts);
        alerts.start(["chrome.exe".into()].into_iter(), 1);
        archive.save_alerts(&alerts).unwrap();
        assert_eq!(archive.load_alerts().unwrap(), alerts);
        assert_eq!(archive.days().unwrap(), [100]);
        assert_eq!(archive.load(100).unwrap(), rows());
        archive.remove(100).unwrap();
        assert!(archive.days().unwrap().is_empty());
        // Neither is there a folder the first time.
        let none = Folder(Some(folder.path().join("none")));
        assert!(none.days().unwrap().is_empty());
    }

    /// It says where every user connected, like the rest.
    #[test]
    fn what_is_damaged_or_half_written_is_removed_too() {
        let folder = tempfile::tempdir().unwrap();
        let archive = Folder(Some(folder.path().into()));
        let stay = ["alerts.json", "note.txt"];
        let go = [
            "100.dañado",
            "101.nuevo",
            "102.dañado",
            "102.json",
            "alerts.dañado",
        ];
        for name in stay.iter().chain(&go) {
            fs::write(folder.path().join(name), "").unwrap();
        }
        assert_eq!(archive.days().unwrap(), [100, 101, 102]);
        archive.remove(102).unwrap();
        assert_eq!(archive.days().unwrap(), [100, 101]);
        archive.clear().unwrap();
        let left = fs::read_dir(folder.path()).unwrap();
        let mut left: Vec<_> = left.map(|file| file.unwrap().file_name()).collect();
        left.sort();
        assert_eq!(left, stay);
    }

    #[test]
    fn only_administrators_can_open_the_folder() {
        let folder = tempfile::tempdir().unwrap();
        let private = folder.path().join("history");
        create_private(&private).unwrap();
        create_private(&private).unwrap(); // it was already there
        let who = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "(Get-Acl -LiteralPath $env:FOLDER).Sddl",
            ])
            .env("FOLDER", &private)
            // The one of PowerShell 7 leaves this one without Get-Acl.
            .env_remove("PSModulePath")
            .output()
            .unwrap();
        let who = String::from_utf8_lossy(&who.stdout);
        let who = who.trim();
        let (_, access) = who.split_once("D:").unwrap_or_else(|| panic!("{who}"));
        assert!(access.starts_with('P'), "{who}"); // it inherits nothing
        let mut allowed: Vec<_> = access.split('(').skip(1).collect();
        allowed.sort();
        assert_eq!(allowed, ["A;OICI;FA;;;BA)", "A;OICI;FA;;;SY)"], "{who}");
        let groups = Run::new("whoami").arg("/groups").output().unwrap();
        // High integrity level.
        let elevated = String::from_utf8_lossy(&groups.stdout).contains("S-1-16-12288");
        assert_eq!(fs::read_dir(&private).is_ok(), elevated);
    }

    /// This machine, with the history somewhere else.
    struct Here(WindowsSource, PathBuf);

    impl SystemSource for Here {
        fn start(&mut self, sink: EventSink) -> Coverage {
            self.0.start(sink)
        }
        fn processes(&mut self) -> io::Result<Vec<ProcessInfo>> {
            self.0.processes()
        }
        fn sockets(&mut self) -> io::Result<Vec<Socket>> {
            self.0.sockets()
        }
        fn adapters(&mut self) -> io::Result<Vec<Adapter>> {
            self.0.adapters()
        }
        fn proxies(&mut self) -> io::Result<Vec<ProxySetting>> {
            self.0.proxies()
        }
        fn counters(&mut self) -> io::Result<Counters> {
            self.0.counters()
        }
        fn services(&mut self) -> io::Result<HashMap<u32, Vec<String>>> {
            self.0.services()
        }
        fn names(&mut self) -> io::Result<HashMap<IpAddr, String>> {
            self.0.names()
        }
        fn tcp_stats(&mut self, flows: &[(SocketAddr, SocketAddr)]) -> Vec<Option<TcpStats>> {
            self.0.tcp_stats(flows)
        }
        fn lost_events(&self) -> Option<u64> {
            self.0.lost_events()
        }
        fn day(&self) -> u32 {
            self.0.day()
        }
        fn hour(&self) -> u8 {
            self.0.hour()
        }
        fn load_usage(&self) -> io::Result<Usage> {
            Ok(Usage::default())
        }
        fn save_usage(&self, _: &Usage) -> io::Result<()> {
            Ok(())
        }
        fn archive(&self) -> Arc<dyn Archive> {
            Arc::new(Folder(Some(self.1.clone())))
        }
        fn verifier(&self) -> Verifier {
            self.0.verifier()
        }
        fn probe(&self) -> Arc<dyn Probe> {
            self.0.probe()
        }
    }

    #[test]
    #[ignore = "needs administrator and network"]
    fn a_download_stays_in_the_history() {
        let folder = tempfile::tempdir().unwrap();
        let private = folder.path().join("history");
        let open = || Engine::with_monitor(Box::new(Here(WindowsSource::new(), private.clone())));
        let find = |engine: &mut Engine| -> Vec<HistoryRow> {
            let query = Command::Query(Query {
                view: View::History,
                filter: "curl.exe example.com".into(),
                sort: None,
                process: None,
                active: false,
                reach: None,
                past: Some(Past {
                    days: 1,
                    back: 0,
                    by: By::Connection,
                }),
                traffic: None,
                severity: None,
                marks: vec![],
                spanish: false,
                offset: 0,
                limit: 10,
            });
            let limit = Instant::now() + Duration::from_secs(20);
            loop {
                let rows = match engine.handle(query.clone()).into_iter().next() {
                    Some(Event::HistoryRows { rows, .. }) => rows,
                    other => panic!("{other:?}"),
                };
                if !rows.is_empty() || Instant::now() > limit {
                    return rows;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        };
        let mut engine = open();
        std::thread::sleep(Duration::from_secs(3));
        let page = Run::new(r"C:\Program Files\Git\mingw64\bin\curl.exe")
            .args(["-s", "https://example.com"])
            .output();
        let size = page.unwrap().stdout.len() as u64;
        assert!(size > 0, "no network");
        let live = find(&mut engine);
        println!("{live:?}");
        assert_eq!(live.len(), 1);
        assert_eq!((live[0].port, live[0].inbound), (Some(443), false));
        assert!(live[0].down_bytes >= size);
        drop(engine);
        let days = Folder(Some(private.clone())).days().unwrap();
        assert!(!days.is_empty());
        // Closed and open again, it comes from the disk.
        assert_eq!(find(&mut open())[0].host, live[0].host);
    }
}
