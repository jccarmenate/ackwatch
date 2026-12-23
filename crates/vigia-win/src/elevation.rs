//! Volver a abrir este programa como administrador.

use std::io;

use windows::{
    Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL},
    core::{HSTRING, PCWSTR, w},
};

/// Da error si se cancela el aviso de Windows.
pub fn relaunch(argument: &str) -> io::Result<()> {
    let program = HSTRING::from(std::env::current_exe()?.as_path());
    let argument = HSTRING::from(argument);
    let none = PCWSTR::null();
    // SAFETY: las cadenas viven durante la llamada.
    let result =
        unsafe { ShellExecuteW(None, w!("runas"), &program, &argument, none, SW_SHOWNORMAL) };
    // Por herencia de Windows de 16 bits, un valor de 32 o menos es un error.
    if result.0 as usize > 32 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
