//! What the small windows need from the desktop.

use std::{io, os::windows::process::CommandExt, path::PathBuf, process::Command};

use windows::{
    Win32::{
        Foundation::{HWND, LPARAM, RECT},
        System::{Diagnostics::Debug::MessageBeep, Threading::GetCurrentThreadId},
        UI::{
            Input::KeyboardAndMouse::GetDoubleClickTime,
            Shell::{
                QUNS_BUSY, QUNS_PRESENTATION_MODE, QUNS_RUNNING_D3D_FULL_SCREEN,
                SHQueryUserNotificationState,
            },
            WindowsAndMessaging::{
                EnumThreadWindows, GWL_EXSTYLE, GWL_STYLE, GetWindowLongPtrW, GetWindowTextW,
                MB_ICONINFORMATION, SPI_GETWORKAREA, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS,
                SetWindowLongPtrW, SystemParametersInfoW, WS_CAPTION, WS_EX_APPWINDOW,
                WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_SYSMENU,
            },
        },
    },
    core::BOOL,
};

/// Left, top, right and bottom of the main screen without the taskbar, in pixels.
pub fn work_area() -> Option<[i32; 4]> {
    let mut area = RECT::default();
    let none = SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0);
    // SAFETY: Windows writes a `RECT`.
    unsafe { SystemParametersInfoW(SPI_GETWORKAREA, 0, Some((&raw mut area).cast()), none) }
        .ok()?;
    Some([area.left, area.top, area.right, area.bottom])
}

/// The most seconds between the two clicks of a double click, as set in Windows.
pub fn double_click_time() -> f64 {
    // SAFETY: it takes nothing and always answers.
    f64::from(unsafe { GetDoubleClickTime() }) / 1_000.0
}

/// Whether a game, a movie or a presentation is in full screen.
pub fn fullscreen() -> bool {
    // SAFETY: it only writes the result.
    let state = unsafe { SHQueryUserNotificationState() };
    let busy = [
        QUNS_BUSY,
        QUNS_RUNNING_D3D_FULL_SCREEN,
        QUNS_PRESENTATION_MODE,
    ];
    state.is_ok_and(|state| busy.contains(&state))
}

/// Opens the file's folder with it selected.
pub fn show_in_folder(path: &str) -> io::Result<()> {
    // It does not understand the usual quoting. A path cannot contain quotes.
    let argument = format!("/select,\"{path}\"");
    explorer().raw_arg(argument).spawn().map(drop)
}

/// In the browser, and without the permissions this program may have.
pub fn open_site(address: &str) -> io::Result<()> {
    explorer().arg(address).spawn().map(drop)
}

/// By its full path: looking it up could find another one with the same name.
fn explorer() -> Command {
    let windows = std::env::var_os("WINDIR").unwrap_or_else(|| r"C:\Windows".into());
    Command::new(PathBuf::from(windows).join("explorer.exe"))
}

/// The notification sound the user has set.
pub fn chime() {
    // SAFETY: it receives no pointer.
    let _ = unsafe { MessageBeep(MB_ICONINFORMATION) };
}

/// Out of the taskbar and Alt+Tab, without taking anyone's focus and without the close button of a
/// hidden title bar, which would show through: this thread's window with that title. It has to be
/// repeated: the windowing library restores its own styles.
pub fn keep_in_background(title: &str) {
    let title = LPARAM((&raw const title) as isize);
    // SAFETY: `title` lives during the call, and `each` receives it as what it is.
    let _ = unsafe { EnumThreadWindows(GetCurrentThreadId(), Some(each), title) };
}

unsafe extern "system" fn each(window: HWND, title: LPARAM) -> BOOL {
    // SAFETY: `keep_in_background` passes it.
    let title = unsafe { *(title.0 as *const &str) };
    let mut text = [0; 64];
    // SAFETY: Windows writes at most what fits; the window belongs to this thread.
    unsafe {
        let length = GetWindowTextW(window, &mut text) as usize;
        if String::from_utf16_lossy(&text[..length]) == title {
            let style = GetWindowLongPtrW(window, GWL_EXSTYLE);
            let wanted = (style | (WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE).0 as isize)
                & !(WS_EX_APPWINDOW.0 as isize);
            if style != wanted {
                SetWindowLongPtrW(window, GWL_EXSTYLE, wanted);
            }
            let style = GetWindowLongPtrW(window, GWL_STYLE);
            let wanted = style & !((WS_CAPTION | WS_SYSMENU).0 as isize);
            if style != wanted {
                SetWindowLongPtrW(window, GWL_STYLE, wanted);
            }
        }
    }
    true.into()
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_double_click_is_in_seconds() {
        // Windows does not allow more than five.
        let time = super::double_click_time();
        assert!(time > 0.0 && time <= 5.0, "{time}");
    }
}
