//! Windows folders, asked from the system: anyone can change the environment variables.

use std::{
    ffi::OsString,
    fs, io,
    os::windows::ffi::OsStringExt,
    path::{Path, PathBuf},
};

use windows::{
    Win32::{
        System::Com::CoTaskMemFree,
        UI::Shell::{
            FOLDERID_LocalAppData, FOLDERID_ProgramFiles, FOLDERID_RoamingAppData, FOLDERID_System,
            FOLDERID_Windows, KF_FLAG_DEFAULT, SHGetKnownFolderPath,
        },
    },
    core::GUID,
};

pub fn windows() -> io::Result<PathBuf> {
    known(&FOLDERID_Windows)
}

pub fn system() -> io::Result<PathBuf> {
    known(&FOLDERID_System)
}

pub fn program_files() -> io::Result<PathBuf> {
    known(&FOLDERID_ProgramFiles)
}

/// Of whoever runs this.
pub fn local() -> io::Result<PathBuf> {
    known(&FOLDERID_LocalAppData)
}

/// The same.
pub fn roaming() -> io::Result<PathBuf> {
    known(&FOLDERID_RoamingAppData)
}

/// Where it is once the redirections are followed, also those that `only_trusted_folders` does not
/// let through. Only to name or read a program: never to write.
pub fn real(path: &Path) -> PathBuf {
    let mut path = path.to_path_buf();
    // No more than Windows follows: they may go round in circles.
    for _ in 0..63 {
        // From the outermost: the inner ones are only reached through it.
        let mut above: Vec<_> = path.ancestors().collect();
        above.reverse();
        let link = above
            .into_iter()
            .find_map(|link| Some((link, fs::read_link(link).ok()?)));
        let Some((link, to)) = link else { break };
        let mut next = link.with_file_name(to);
        next.extend(path.strip_prefix(link).into_iter().flatten());
        path = next;
    }
    path
}

/// Deletes the copies with packets that the versions from 0.2.35 to 0.2.39 left for another program.
/// One that is still open stays until the next time.
pub fn delete_old_copies() {
    if let Ok(local) = local() {
        delete_copies_in(&local.join(r"Net Controller\Wireshark"));
    }
}

fn delete_copies_in(folder: &Path) {
    for file in fs::read_dir(folder).into_iter().flatten().flatten() {
        if file.file_name().to_string_lossy().starts_with("capture-") {
            let _ = fs::remove_file(file.path());
        }
    }
    let _ = fs::remove_dir(folder); // only if nothing is left
}

fn known(id: &GUID) -> io::Result<PathBuf> {
    // SAFETY: Windows returns a zero-terminated string, which is copied before freeing it.
    unsafe {
        let text = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None)?;
        let path = OsString::from_wide(text.as_wide());
        CoTaskMemFree(Some(text.as_ptr().cast()));
        Ok(path.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_its_own_copies_are_deleted() {
        let play = tempfile::tempdir().unwrap();
        let folder = play.path().join("copies");
        fs::create_dir(&folder).unwrap();
        for name in ["capture-1.pcapng", "capture-2.pcapng", "notes.txt"] {
            fs::write(folder.join(name), "x").unwrap();
        }
        delete_copies_in(&folder);
        let left: Vec<_> = fs::read_dir(&folder).unwrap().flatten().collect();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].file_name(), "notes.txt");
        fs::remove_file(folder.join("notes.txt")).unwrap();
        delete_copies_in(&folder);
        assert!(!folder.exists());
    }
}
