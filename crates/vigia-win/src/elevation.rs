//! Opening this program again as administrator.

use std::io;

use windows::{
    Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL},
    core::{HSTRING, PCWSTR, w},
};

/// It fails if the Windows prompt is cancelled.
pub fn relaunch(argument: &str) -> io::Result<()> {
    let program = HSTRING::from(std::env::current_exe()?.as_path());
    let argument = HSTRING::from(argument);
    let none = PCWSTR::null();
    // SAFETY: the strings live during the call.
    let result =
        unsafe { ShellExecuteW(None, w!("runas"), &program, &argument, none, SW_SHOWNORMAL) };
    // A 16-bit Windows legacy: a value of 32 or less is an error.
    if result.0 as usize > 32 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
