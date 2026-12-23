//! A single running copy per session: the second asks the first to open and leaves.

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

/// This is the copy in charge.
pub struct Claim {
    event: HANDLE,
    /// With administrator, nobody can replace it.
    elevated: bool,
    name: String,
}

// SAFETY: an event can be used from any thread.
unsafe impl Send for Claim {}

/// `None` if there is already another, which has been asked to open. A copy with administrator does
/// not step aside for one without, which cannot measure: the other one must leave (`replaced`).
pub fn claim(name: &str) -> io::Result<Option<Claim>> {
    // SAFETY: it receives nothing.
    let elevated = unsafe { IsUserAnAdmin() }.as_bool();
    let own = event_name(name, elevated);
    if ask_to_open(&event_name(name, true)) || ask_to_open(&own) {
        return Ok(None);
    }
    // If the other one got ahead just now, it opens by itself.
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
    /// Reports each time someone opens the program again.
    pub fn on_open(&self, tell: impl Fn() + Send + 'static) {
        let event = self.event.0 as usize;
        thread::spawn(move || {
            // SAFETY: the event is not closed until the process ends.
            while unsafe { WaitForSingleObject(HANDLE(event as _), INFINITE) } == WAIT_OBJECT_0 {
                tell();
            }
        });
    }

    /// A copy with administrator has started: this one is not needed.
    pub fn replaced(&self) -> bool {
        !self.elevated && open(&event_name(&self.name, true)).is_some_and(close)
    }
}

fn event_name(name: &str, elevated: bool) -> HSTRING {
    let level = if elevated { "administrator" } else { "normal" };
    HSTRING::from(format!(r"Local\{name}-{level}"))
}

fn create(name: &HSTRING) -> io::Result<HANDLE> {
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // Whoever is signed in can signal it even if a copy with administrator creates it.
    let rules = w!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x100002;;;IU)S:(ML;;NW;;;ME)");
    // SAFETY: Windows allocates the descriptor, which is freed at the end.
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
        // Without permission it also exists: that is how it tells those who did not create it.
        if code == ERROR_ALREADY_EXISTS || code == ERROR_ACCESS_DENIED {
            let _ = event.is_ok_and(close);
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        Ok(event?)
    }
}

fn open(name: &HSTRING) -> Option<HANDLE> {
    // SAFETY: the name lives during the call.
    unsafe { OpenEventW(EVENT_MODIFY_STATE, false, PCWSTR(name.as_ptr())) }.ok()
}

fn close(event: HANDLE) -> bool {
    // SAFETY: `open` opened it and nobody else uses it.
    unsafe { CloseHandle(event) }.is_ok()
}

fn ask_to_open(name: &HSTRING) -> bool {
    let Some(event) = open(name) else {
        return false;
    };
    // SAFETY: `event` is open. The other copy needs permission to come to the front.
    unsafe {
        let _ = AllowSetForegroundWindow(ASFW_ANY);
        let _ = SetEvent(event);
    }
    close(event)
}
