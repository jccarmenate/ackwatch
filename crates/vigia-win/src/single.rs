//! Una sola copia en marcha por sesión: la segunda pide a la primera que se abra y se va.

use std::{io, thread};

use windows::{
    Win32::{
        Foundation::{
            CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HLOCAL,
            LocalFree, WAIT_OBJECT_0,
        },
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        },
        System::Threading::{
            CreateEventW, EVENT_MODIFY_STATE, INFINITE, OpenEventW, SetEvent, WaitForSingleObject,
        },
        UI::{
            Shell::IsUserAnAdmin,
            WindowsAndMessaging::{ASFW_ANY, AllowSetForegroundWindow},
        },
    },
    core::{HSTRING, PCWSTR, w},
};

/// Esta es la copia que manda.
pub struct Claim {
    event: HANDLE,
    /// Con administrador no hay quien la sustituya.
    elevated: bool,
    name: String,
}

// SAFETY: un evento se puede usar desde cualquier hilo.
unsafe impl Send for Claim {}

/// `None` si ya hay otra, a la que se ha pedido que se abra. Una copia con administrador no se
/// aparta ante una sin él, que no puede medir: es la otra la que debe irse (`replaced`).
pub fn claim(name: &str) -> io::Result<Option<Claim>> {
    // SAFETY: no recibe nada.
    let elevated = unsafe { IsUserAnAdmin() }.as_bool();
    let own = event_name(name, elevated);
    if ask_to_open(&event_name(name, true)) || ask_to_open(&own) {
        return Ok(None);
    }
    // Si la otra se ha adelantado justo ahora, ya se abre ella sola.
    let event = match create(&own) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => return Ok(None),
        event => event?,
    };
    Ok(Some(Claim {
        event,
        elevated,
        name: name.into(),
    }))
}

impl Claim {
    /// Avisa cada vez que alguien vuelve a abrir el programa.
    pub fn on_open(&self, tell: impl Fn() + Send + 'static) {
        let event = self.event.0 as usize;
        thread::spawn(move || {
            // SAFETY: el evento no se cierra hasta que acaba el proceso.
            while unsafe { WaitForSingleObject(HANDLE(event as _), INFINITE) } == WAIT_OBJECT_0 {
                tell();
            }
        });
    }

    /// Ha arrancado una copia con administrador: esta sobra.
    pub fn replaced(&self) -> bool {
        !self.elevated && open(&event_name(&self.name, true)).is_some_and(close)
    }
}

fn event_name(name: &str, elevated: bool) -> HSTRING {
    let level = if elevated { "administrador" } else { "normal" };
    HSTRING::from(format!(r"Local\{name}-{level}"))
}

fn create(name: &HSTRING) -> io::Result<HANDLE> {
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // Quien ha iniciado sesión puede señalarlo aunque lo cree una copia con administrador.
    let rules = w!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x100002;;;IU)S:(ML;;NW;;;ME)");
    // SAFETY: Windows reserva el descriptor, que se libera al final.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            rules,
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )?;
        let security = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: false.into(),
        };
        let event = CreateEventW(Some(&security), false, false, name);
        let code = GetLastError();
        LocalFree(Some(HLOCAL(descriptor.0)));
        // Sin permiso también existe: es la forma en que lo dice a quien no lo creó.
        if code == ERROR_ALREADY_EXISTS || code == ERROR_ACCESS_DENIED {
            let _ = event.is_ok_and(close);
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        Ok(event?)
    }
}

fn open(name: &HSTRING) -> Option<HANDLE> {
    // SAFETY: el nombre vive durante la llamada.
    unsafe { OpenEventW(EVENT_MODIFY_STATE, false, PCWSTR(name.as_ptr())) }.ok()
}

fn close(event: HANDLE) -> bool {
    // SAFETY: lo ha abierto `open` y nadie más lo usa.
    unsafe { CloseHandle(event) }.is_ok()
}

fn ask_to_open(name: &HSTRING) -> bool {
    let Some(event) = open(name) else {
        return false;
    };
    // SAFETY: `event` está abierto. La otra copia necesita permiso para ponerse delante.
    unsafe {
        let _ = AllowSetForegroundWindow(ASFW_ANY);
        let _ = SetEvent(event);
    }
    close(event)
}
