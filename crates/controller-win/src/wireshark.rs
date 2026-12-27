//! Giving what was captured to Wireshark, if it is here. It reads files: a copy is left for it, with
//! the contents of the packets, for as short as possible.

use std::{
    fs, io,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;

use crate::{desktop, folders, proxies};

const PATH: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Wireshark.exe";

pub fn installed() -> bool {
    proxies::text(HKEY_LOCAL_MACHINE, PATH, "").is_some_and(|path| Path::new(&path).exists())
}

/// Where to leave the next copy. Those before it may still be open.
pub fn next() -> io::Result<PathBuf> {
    let folder = folder()?;
    fs::create_dir_all(&folder)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let now = now.unwrap_or_default().as_millis();
    Ok(folder.join(format!("capture-{now}.pcapng")))
}

/// With the program that Windows has for captures, and without the permissions this one may have.
pub fn open(copy: &Path) -> io::Result<()> {
    desktop::open_site(&copy.to_string_lossy())
}

/// Deletes the copies. The one that Wireshark has open stays until the next time.
pub fn clean() {
    if let Ok(folder) = folder() {
        clean_in(&folder);
    }
}

fn folder() -> io::Result<PathBuf> {
    Ok(folders::local()?.join(r"Net Controller\Wireshark"))
}

fn clean_in(folder: &Path) {
    for file in fs::read_dir(folder).into_iter().flatten().flatten() {
        if file.file_name().to_string_lossy().starts_with("capture-") {
            let _ = fs::remove_file(file.path());
        }
    }
    let _ = fs::remove_dir(folder); // only if nothing is left
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_its_own_copies_are_deleted() {
        let folder = std::env::temp_dir().join(format!("net-controller-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        for name in ["capture-1.pcapng", "capture-2.pcapng", "notes.txt"] {
            fs::write(folder.join(name), "x").unwrap();
        }
        clean_in(&folder);
        let left: Vec<_> = fs::read_dir(&folder).unwrap().flatten().collect();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].file_name(), "notes.txt");
        fs::remove_file(folder.join("notes.txt")).unwrap();
        clean_in(&folder);
        assert!(!folder.exists());
    }
}
