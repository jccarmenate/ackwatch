//! What the small windows need from the desktop.

use std::{fs, io, os::windows::process::CommandExt, process::Command};

use windows::{
    Win32::{
        Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM},
        Graphics::Gdi::{
            ClientToScreen, GetMonitorInfoW, MONITOR_DEFAULTTONULL, MONITORINFO, MonitorFromPoint,
        },
        Media::Audio::{PlaySoundW, SND_ASYNC, SND_FILENAME, SND_NODEFAULT},
        System::{Diagnostics::Debug::MessageBeep, Threading::GetCurrentThreadId},
        UI::{
            Input::KeyboardAndMouse::GetDoubleClickTime,
            Shell::{
                DefSubclassProc, QUNS_BUSY, QUNS_PRESENTATION_MODE, QUNS_RUNNING_D3D_FULL_SCREEN,
                SHQueryUserNotificationState, SetWindowSubclass,
            },
            WindowsAndMessaging::{
                EnumThreadWindows, EnumWindows, GWL_EXSTYLE, GWL_STYLE, GetWindowLongPtrW,
                GetWindowRect, GetWindowTextW, HWND_NOTOPMOST, HWND_TOPMOST, IsWindowVisible,
                MB_ICONINFORMATION, SPI_GETWORKAREA, SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE,
                SWP_NOSIZE, SWP_NOZORDER, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, SetWindowLongPtrW,
                SetWindowPos, SystemParametersInfoW, WM_NCCALCSIZE, WS_CAPTION, WS_EX_APPWINDOW,
                WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_SYSMENU,
            },
        },
    },
    core::{BOOL, HSTRING},
};

use crate::folders;

/// Keeps the last error, and only that one, where whoever has it can look for it.
pub fn keep_error(text: &str) -> io::Result<()> {
    let folder = folders::own(&folders::local()?);
    fs::create_dir_all(&folder)?;
    fs::write(folder.join("error.txt"), text)
}

/// Left, top, right and bottom of the main screen without the taskbar, in pixels.
pub fn work_area() -> Option<[i32; 4]> {
    let mut area = RECT::default();
    let none = SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0);
    // SAFETY: Windows writes a `RECT`.
    unsafe { SystemParametersInfoW(SPI_GETWORKAREA, 0, Some((&raw mut area).cast()), none) }
        .ok()?;
    Some([area.left, area.top, area.right, area.bottom])
}

/// The same, of the screen this point is on, if there is one.
pub fn work_area_at([x, y]: [i32; 2]) -> Option<[i32; 4]> {
    let mut info = MONITORINFO {
        cbSize: size_of::<MONITORINFO>() as u32,
        ..MONITORINFO::default()
    };
    // SAFETY: it only looks at the point; Windows writes a `MONITORINFO` of the size it is told.
    unsafe {
        let screen = MonitorFromPoint(POINT { x, y }, MONITOR_DEFAULTTONULL);
        GetMonitorInfoW(screen, &raw mut info).as_bool()
    }
    .then_some(info.rcWork)
    .map(|area| [area.left, area.top, area.right, area.bottom])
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
    explorer()?.raw_arg(argument).spawn().map(drop)
}

/// In the browser, and without the permissions this program may have.
pub fn open_site(address: &str) -> io::Result<()> {
    explorer()?.arg(address).spawn().map(drop)
}

/// By its full path: looking it up could find another one with the same name.
fn explorer() -> io::Result<Command> {
    Ok(Command::new(folders::windows()?.join("explorer.exe")))
}

/// The notification sound the user has set.
pub fn chime() {
    // SAFETY: it receives no pointer.
    let _ = unsafe { MessageBeep(MB_ICONINFORMATION) };
}

/// One of the sounds that come with Windows, without waiting for it to end. Whether it is there.
pub fn play(file: &str) -> bool {
    let Ok(path) = folders::windows().map(|folder| folder.join("Media").join(file)) else {
        return false;
    };
    let how = SND_FILENAME | SND_ASYNC | SND_NODEFAULT;
    // SAFETY: the path lasts until it returns.
    path.is_file() && unsafe { PlaySoundW(&HSTRING::from(path.as_path()), None, how) }.as_bool()
}

/// Whatever `play` started and has not ended yet.
pub fn hush() {
    // SAFETY: it receives no pointer.
    let _ = unsafe { PlaySoundW(None, None, SND_ASYNC) };
}

/// Out of the taskbar and Alt+Tab, without taking anyone's focus, unless it can be `grabbed`:
/// Windows does not show how a window without focus moves until it is let go. And without the
/// close button of a hidden title bar nor a border, which would show through: this thread's window
/// with that title. It has to be repeated: the windowing library restores its own styles, and
/// something else may leave it below the other windows.
pub fn keep_in_background(title: &str, grabbed: bool) {
    let window = (title, grabbed);
    let title = LPARAM((&raw const window) as isize);
    // SAFETY: `window` lives during the call, and `each` receives it as what it is.
    let _ = unsafe { EnumThreadWindows(GetCurrentThreadId(), Some(each), title) };
}

/// Whether a window that is not always on top is over this one.
fn fallen(window: HWND) -> bool {
    let mut search = (window, false);
    let found = LPARAM((&raw mut search) as isize);
    // From the top down. Windows advises against going one by one: the order may change halfway.
    // SAFETY: `search` lives during the call, and `above` receives it as what it is.
    let _ = unsafe { EnumWindows(Some(above), found) };
    search.1
}

unsafe extern "system" fn above(window: HWND, search: LPARAM) -> BOOL {
    // SAFETY: `fallen` passes it, and a window that is gone only makes them fail.
    unsafe {
        let (until, found) = &mut *(search.0 as *mut (HWND, bool));
        let style = GetWindowLongPtrW(window, GWL_EXSTYLE);
        *found = window != *until
            && IsWindowVisible(window).as_bool()
            && style & WS_EX_TOPMOST.0 as isize == 0;
        (window != *until && !*found).into()
    }
}

unsafe extern "system" fn each(window: HWND, title: LPARAM) -> BOOL {
    // SAFETY: `keep_in_background` passes it.
    let (title, grabbed) = unsafe { *(title.0 as *const (&str, bool)) };
    let mut text = [0; 64];
    // SAFETY: Windows writes at most what fits; the window belongs to this thread.
    unsafe {
        let length = GetWindowTextW(window, &mut text) as usize;
        if String::from_utf16_lossy(&text[..length]) == title {
            let style = GetWindowLongPtrW(window, GWL_EXSTYLE);
            let (yes, no) = match grabbed {
                true => (WS_EX_TOOLWINDOW, WS_EX_APPWINDOW | WS_EX_NOACTIVATE),
                false => (WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, WS_EX_APPWINDOW),
            };
            let wanted = (style | yes.0 as isize) & !(no.0 as isize);
            if style != wanted {
                SetWindowLongPtrW(window, GWL_EXSTYLE, wanted);
            }
            let style = GetWindowLongPtrW(window, GWL_STYLE);
            let wanted = style & !((WS_CAPTION | WS_SYSMENU).0 as isize);
            if style != wanted {
                SetWindowLongPtrW(window, GWL_STYLE, wanted);
            }
            let (mut whole, mut inside) = (RECT::default(), POINT::default());
            let _ = GetWindowRect(window, &raw mut whole);
            let _ = ClientToScreen(window, &raw mut inside);
            if (whole.left, whole.top) != (inside.x, inside.y)
                && SetWindowSubclass(window, Some(borderless), 0, 0).as_bool()
            {
                let only_frame = SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE;
                let only_frame = only_frame | SWP_NOZORDER | SWP_NOACTIVATE;
                let _ = SetWindowPos(window, None, 0, 0, 0, 0, only_frame);
            }
            if fallen(window) {
                // It may still be marked as on top: only by taking that away first is it sure to move.
                for place in [HWND_NOTOPMOST, HWND_TOPMOST] {
                    let only_order = SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE;
                    let _ = SetWindowPos(window, Some(place), 0, 0, 0, 0, only_order);
                }
            }
        }
    }
    true.into()
}

/// All of the window is for its content. The windowing library leaves Windows one pixel on top,
/// for the shadow, and Windows paints a line there.
unsafe extern "system" fn borderless(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    _: usize,
    _: usize,
) -> LRESULT {
    if message == WM_NCCALCSIZE && wparam.0 != 0 {
        return LRESULT(0);
    }
    // SAFETY: the same that Windows has just passed.
    unsafe { DefSubclassProc(window, message, wparam, lparam) }
}

#[cfg(test)]
mod tests {
    use windows::{
        Win32::{
            Foundation::RECT,
            Media::Audio::{PlaySoundW, SND_ASYNC, SND_FILENAME, SND_NODEFAULT, SND_NOSTOP},
            UI::WindowsAndMessaging::{
                CreateWindowExW, DestroyWindow, GetClientRect, GetWindowRect, HWND_BOTTOM,
                SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SetWindowPos, WINDOW_EX_STYLE,
                WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP, WS_THICKFRAME,
                WS_VISIBLE,
            },
        },
        core::{HSTRING, w},
    };

    /// Any program can change it for the user, and this one may be running as administrator.
    #[test]
    fn the_environment_does_not_choose_the_explorer() {
        const FAKE: &str = r"C:\fake";
        if std::env::var_os("WINDIR").is_some_and(|folder| folder == FAKE) {
            let explorer = super::explorer().unwrap();
            let real = crate::folders::system().unwrap();
            let real = real.with_file_name("explorer.exe");
            assert_eq!(explorer.get_program(), real);
            return;
        }
        // The environment is of the whole process: in another one.
        let mut again = std::process::Command::new(std::env::current_exe().unwrap());
        again.arg("the_environment_does_not_choose_the_explorer");
        assert!(again.env("WINDIR", FAKE).status().unwrap().success());
    }

    #[test]
    fn nothing_of_the_window_is_left_to_windows() {
        let (title, style) = (w!("no border"), WS_POPUP | WS_THICKFRAME);
        let (mut whole, mut inside) = (RECT::default(), RECT::default());
        // SAFETY: a hidden window of this thread, which is destroyed here.
        unsafe {
            let none = WINDOW_EX_STYLE(0);
            let window = CreateWindowExW(
                none,
                w!("STATIC"),
                title,
                style,
                10,
                10,
                200,
                100,
                None,
                None,
                None,
                None,
            )
            .unwrap();
            super::keep_in_background("no border", false);
            GetWindowRect(window, &mut whole).unwrap();
            GetClientRect(window, &mut inside).unwrap();
            DestroyWindow(window).unwrap();
        }
        assert_eq!((inside.right, inside.bottom), (200, 100));
        assert_eq!(
            (whole.right - whole.left, whole.bottom - whole.top),
            (200, 100)
        );
    }

    #[test]
    fn what_fell_below_the_others_goes_back_on_top() {
        let quiet = WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE;
        // SAFETY: two windows of this thread, out of every screen, which are destroyed here.
        unsafe {
            let window = |title, how| {
                let style = WS_POPUP | WS_VISIBLE;
                let [x, y] = [-9_000; 2];
                CreateWindowExW(
                    how,
                    w!("STATIC"),
                    title,
                    style,
                    x,
                    y,
                    9,
                    9,
                    None,
                    None,
                    None,
                    None,
                )
                .unwrap()
            };
            let other = window(w!("any other"), quiet);
            let small = window(w!("falls"), quiet | WS_EX_TOPMOST);
            let only_order = SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE;
            SetWindowPos(small, Some(HWND_BOTTOM), 0, 0, 0, 0, only_order).unwrap();
            assert!(super::fallen(small));
            // Another window that is changing places at that very moment may seem to be over it.
            let back = (0..50).any(|_| {
                super::keep_in_background("falls", false);
                !super::fallen(small)
            });
            DestroyWindow(small).unwrap();
            DestroyWindow(other).unwrap();
            assert!(back);
        }
    }

    #[test]
    fn a_point_out_of_every_screen_has_none() {
        let main = super::work_area().unwrap();
        assert_eq!(super::work_area_at([main[0], main[1]]), Some(main));
        assert_eq!(super::work_area_at([-90_000, 90_000]), None);
    }

    #[test]
    fn the_double_click_is_in_seconds() {
        // Windows does not allow more than five.
        let time = super::double_click_time();
        assert!(time > 0.0 && time <= 5.0, "{time}");
    }

    #[test]
    #[ignore = "it is heard"]
    fn live_a_sound_of_windows_plays() {
        assert!(super::play("ding.wav"));
        assert!(!super::play("there is none like this.wav"));
        // It plays only while the program is open.
        std::thread::sleep(std::time::Duration::from_secs(1));
        // Windows does not start another one over it if it is asked not to.
        let free = || {
            let ding = crate::folders::windows().unwrap().join(r"Media\ding.wav");
            let how = SND_FILENAME | SND_ASYNC | SND_NODEFAULT | SND_NOSTOP;
            // SAFETY: the path lasts until it returns.
            unsafe { PlaySoundW(&HSTRING::from(ding.as_path()), None, how) }.as_bool()
        };
        assert!(super::play("Alarm01.wav"));
        std::thread::sleep(std::time::Duration::from_millis(500));
        assert!(!free(), "it lasts more than five seconds");
        super::hush();
        std::thread::sleep(std::time::Duration::from_millis(200)); // it stops a moment later
        assert!(free());
    }
}
