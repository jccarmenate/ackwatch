//! Windows folders, asked from the system: anyone can change the environment variables.

use std::{ffi::OsString, io, os::windows::ffi::OsStringExt, path::PathBuf};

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

fn known(id: &GUID) -> io::Result<PathBuf> {
    // SAFETY: Windows returns a zero-terminated string, which is copied before freeing it.
    unsafe {
        let text = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None)?;
        let path = OsString::from_wide(text.as_wide());
        CoTaskMemFree(Some(text.as_ptr().cast()));
        Ok(path.into())
    }
}
