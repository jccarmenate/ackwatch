//! Carpetas de Windows, preguntadas al sistema: las variables de entorno las cambia cualquiera.

use std::{ffi::OsString, io, os::windows::ffi::OsStringExt, path::PathBuf};

use windows::{
    Win32::{
        System::Com::CoTaskMemFree,
        UI::Shell::{
            FOLDERID_ProgramFiles, FOLDERID_System, KF_FLAG_DEFAULT, SHGetKnownFolderPath,
        },
    },
    core::GUID,
};

pub fn system() -> io::Result<PathBuf> {
    known(&FOLDERID_System)
}

pub fn program_files() -> io::Result<PathBuf> {
    known(&FOLDERID_ProgramFiles)
}

fn known(id: &GUID) -> io::Result<PathBuf> {
    // SAFETY: Windows devuelve una cadena terminada en cero, que se copia antes de soltarla.
    unsafe {
        let text = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None)?;
        let path = OsString::from_wide(text.as_wide());
        CoTaskMemFree(Some(text.as_ptr().cast()));
        Ok(path.into())
    }
}
