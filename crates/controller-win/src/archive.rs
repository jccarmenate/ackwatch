//! The history on disk, a file for each day. Only administrators can open it: it says where every
//! user of the machine has connected.

use std::{
    ffi::OsStr,
    fs, io,
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
};

use controller_engine::journal::{Archive, Day};
use windows::{
    Win32::{
        Foundation::{ERROR_ALREADY_EXISTS, HLOCAL, LocalFree},
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::CreateDirectoryW,
    },
    core::{PCWSTR, w},
};

use crate::install::{read, replace};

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
            let known = path.extension() == Some(OsStr::new("json"));
            path.file_stem().filter(|_| known)?.to_str()?.parse().ok()
        };
        Ok(files.filter_map(day).collect())
    }

    fn load(&self, day: u32) -> io::Result<Day> {
        read(&self.file(day)?)
    }

    fn save(&self, day: u32, rows: &Day) -> io::Result<()> {
        if let Some(above) = self.path()?.parent() {
            fs::create_dir_all(above)?;
        }
        create_private(self.path()?)?;
        let text = serde_json::to_vec(rows)?;
        replace(&self.file(day)?, |new| fs::write(new, text))
    }

    fn remove(&self, day: u32) -> io::Result<()> {
        fs::remove_file(self.file(day)?)
    }
}

impl Folder {
    fn path(&self) -> io::Result<&Path> {
        self.0.as_deref().ok_or(io::ErrorKind::NotFound.into())
    }

    fn file(&self, day: u32) -> io::Result<PathBuf> {
        Ok(self.path()?.join(format!("{day}.json")))
    }
}

/// For the system and the administrators, and nobody else. What is put in it inherits that.
fn create_private(folder: &Path) -> io::Result<()> {
    let path: Vec<_> = folder.as_os_str().encode_wide().chain([0]).collect();
    let mut who = PSECURITY_DESCRIPTOR::default();
    // SAFETY: the text and the path end in zero, and the descriptor outlives its use.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
            SDDL_REVISION_1,
            &mut who,
            None,
        )?;
        let security = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: who.0,
            bInheritHandle: false.into(),
        };
        let made = CreateDirectoryW(PCWSTR(path.as_ptr()), Some(&security));
        LocalFree(Some(HLOCAL(who.0)));
        match made {
            Err(error) if error.code() == ERROR_ALREADY_EXISTS.to_hresult() => Ok(()),
            made => Ok(made?),
        }
    }
}

#[cfg(test)]
mod tests {
    use controller_engine::journal::{Route, Sum};
    use controller_protocol::Proto;

    use super::*;

    fn rows() -> Day {
        let route = Route {
            name: "chrome.exe".into(),
            host: "example.com".into(),
            port: 443,
            inbound: false,
            proto: Proto::Tcp,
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
        assert_eq!(archive.days().unwrap(), [100]);
        assert_eq!(archive.load(100).unwrap(), rows());
        archive.remove(100).unwrap();
        assert!(archive.days().unwrap().is_empty());
        // Neither is there a folder the first time.
        let none = Folder(Some(folder.path().join("none")));
        assert!(none.days().unwrap().is_empty());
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
            .output()
            .unwrap();
        let who = String::from_utf8_lossy(&who.stdout);
        let who = who.trim();
        let (_, access) = who.split_once("D:").unwrap_or_else(|| panic!("{who}"));
        assert!(access.starts_with('P'), "{who}"); // it inherits nothing
        let mut allowed: Vec<_> = access.split('(').skip(1).collect();
        allowed.sort();
        assert_eq!(allowed, ["A;OICI;FA;;;BA)", "A;OICI;FA;;;SY)"], "{who}");
    }
}
