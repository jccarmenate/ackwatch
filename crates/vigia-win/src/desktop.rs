//! Lo que la ventana flotante necesita del escritorio.

use windows::{
    Win32::{
        Foundation::{HWND, LPARAM, RECT},
        System::Threading::GetCurrentThreadId,
        UI::WindowsAndMessaging::{
            EnumThreadWindows, GWL_EXSTYLE, GetWindowLongPtrW, GetWindowTextW, SPI_GETWORKAREA,
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, SetWindowLongPtrW, SystemParametersInfoW,
            WS_EX_APPWINDOW, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
        },
    },
    core::BOOL,
};

/// Izquierda, arriba, derecha y abajo de la pantalla principal sin la barra de tareas, en píxeles.
pub fn work_area() -> Option<[i32; 4]> {
    let mut area = RECT::default();
    let none = SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0);
    // SAFETY: Windows escribe un `RECT`.
    unsafe { SystemParametersInfoW(SPI_GETWORKAREA, 0, Some((&raw mut area).cast()), none) }
        .ok()?;
    Some([area.left, area.top, area.right, area.bottom])
}

/// Fuera de la barra de tareas y de Alt+Tab, y sin quitar el foco a nadie: la ventana de este
/// hilo que se titula así. Hay que repetirlo: la biblioteca de ventanas repone sus estilos.
pub fn keep_in_background(title: &str) {
    let title = LPARAM((&raw const title) as isize);
    // SAFETY: `title` vive durante la llamada, y `each` lo recibe como lo que es.
    let _ = unsafe { EnumThreadWindows(GetCurrentThreadId(), Some(each), title) };
}

unsafe extern "system" fn each(window: HWND, title: LPARAM) -> BOOL {
    // SAFETY: lo pasa `keep_in_background`.
    let title = unsafe { *(title.0 as *const &str) };
    let mut text = [0; 64];
    // SAFETY: Windows escribe como mucho lo que cabe; la ventana es de este hilo.
    unsafe {
        let length = GetWindowTextW(window, &mut text) as usize;
        if String::from_utf16_lossy(&text[..length]) == title {
            let style = GetWindowLongPtrW(window, GWL_EXSTYLE);
            let wanted = (style | (WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE).0 as isize)
                & !(WS_EX_APPWINDOW.0 as isize);
            if style != wanted {
                SetWindowLongPtrW(window, GWL_EXSTYLE, wanted);
            }
        }
    }
    true.into()
}
