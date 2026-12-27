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
            FOLDERID_LocalAppData, FOLDERID_ProgramFiles, FOLDERID_System, FOLDERID_Windows,
            KF_FLAG_DEFAULT, SHGetKnownFolderPath,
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

fn known(id: &GUID) -> io::Result<PathBuf> {
    // SAFETY: Windows returns a zero-terminated string, which is copied before freeing it.
    unsafe {
        let text = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None)?;
        let path = OsString::from_wide(text.as_wide());
        CoTaskMemFree(Some(text.as_ptr().cast()));
        Ok(path.into())
    }
}
