//! A single running copy per session: the second asks the first to open and leaves.

use std::{io, thread, time::Duration};

use windows::{
    Win32::{
        Foundation::{
            CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, GetLastError, HANDLE,
            WAIT_OBJECT_0,
        },
        System::Threading::{
            CreateEventW, EVENT_MODIFY_STATE, INFINITE, OpenEventW, SetEvent, WaitForSingleObject,
        },
        UI::{
            Shell::IsUserAnAdmin,
            WindowsAndMessaging::{ASFW_ANY, AllowSetForegroundWindow},
        },
    },
    core::{HSTRING, PCWSTR},
};

use crate::security;

/// This is the copy in charge.
pub struct Claim {
    event: HANDLE,
    /// For another to ask this one to end.
    leave: Option<HANDLE>,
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
    let event = match create(&own, ANYONE_HERE) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => return Ok(None),
        event => event?,
    };
    Ok(Some(Claim {
        event,
        leave: create(&leave_name(name, elevated), ONLY_ADMINISTRATORS).ok(),
        elevated,
        name: name.into(),
    }))
}

impl Claim {
    /// Reports each time someone opens the program again.
    pub fn on_open(&self, tell: impl Fn() + Send + 'static) {
        listen(self.event, tell);
    }

    /// Reports each time it is asked to end (`leave`).
    pub fn on_leave(&self, tell: impl Fn() + Send + 'static) {
        if let Some(event) = self.leave {
            listen(event, tell);
        }
    }

    /// A copy with administrator has started: this one is not needed.
    pub fn replaced(&self) -> bool {
        !self.elevated && open(&event_name(&self.name, true)).is_some_and(close)
    }
}

/// Asks the copies that are open to end, as administrator, and waits until they have.
pub fn leave(name: &str) -> io::Result<()> {
    for elevated in [true, false] {
        signal(&leave_name(name, elevated));
    }
    let names = [true, false].map(|elevated| event_name(name, elevated));
    for _ in 0..150 {
        if !names.iter().any(|name| open(name).is_some_and(close)) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(io::ErrorKind::TimedOut.into())
}

fn listen(event: HANDLE, tell: impl Fn() + Send + 'static) {
    let event = event.0 as usize;
    thread::spawn(move || {
        // SAFETY: the event is not closed until the process ends.
        while unsafe { WaitForSingleObject(HANDLE(event as _), INFINITE) } == WAIT_OBJECT_0 {
            tell();
        }
    });
}

fn leave_name(name: &str, elevated: bool) -> HSTRING {
    event_name(&format!("{name}-leave"), elevated)
}

fn event_name(name: &str, elevated: bool) -> HSTRING {
    let level = if elevated { "administrator" } else { "normal" };
    HSTRING::from(format!(r"Local\{name}-{level}"))
}

/// Whoever is signed in can signal it even if a copy with administrator creates it.
const ANYONE_HERE: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x100002;;;IU)S:(ML;;NW;;;ME)";
/// Ending the program that watches the network is not for anyone.
const ONLY_ADMINISTRATORS: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)";

fn create(name: &HSTRING, rules: &str) -> io::Result<HANDLE> {
    security::with(rules, |security| {
        // SAFETY: the error is read before any other call.
        let (event, code) = unsafe {
            (
                CreateEventW(Some(security), false, false, name),
                GetLastError(),
            )
        };
        // Without permission it also exists: that is how it tells those who did not create it.
        if code == ERROR_ALREADY_EXISTS || code == ERROR_ACCESS_DENIED {
            let _ = event.is_ok_and(close);
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        Ok(event?)
    })?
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
    if !open(name).is_some_and(close) {
        return false;
    }
    // SAFETY: it only takes a number. The other copy needs permission to come to the front.
    let _ = unsafe { AllowSetForegroundWindow(ASFW_ANY) };
    signal(name)
}

fn signal(name: &HSTRING) -> bool {
    let Some(event) = open(name) else {
        return false;
    };
    // SAFETY: `event` is open.
    let _ = unsafe { SetEvent(event) };
    close(event)
}
