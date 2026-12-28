//! Which processes there are and who each one is.

use std::{
    collections::HashMap,
    ffi::c_void,
    io,
    sync::{LazyLock, Mutex, PoisonError},
};

use controller_engine::system::ProcessInfo;
use controller_protocol::ProcessKey;
use windows::{
    Wdk::System::{
        SystemInformation::{NtQuerySystemInformation, SYSTEM_INFORMATION_CLASS},
        Threading::{NtQueryInformationProcess, PROCESSINFOCLASS},
    },
    Win32::{
        Foundation::{
            ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, FILETIME, HANDLE,
            STATUS_INFO_LENGTH_MISMATCH, STILL_ACTIVE, UNICODE_STRING,
        },
        Security::{
            GetLengthSid, GetTokenInformation, LookupAccountSidW, PSID, SID_NAME_USE, TOKEN_QUERY,
            TOKEN_USER, TokenUser,
        },
        System::{
            Threading::{
                GetExitCodeProcess, GetProcessTimes, IsProcessCritical, OpenProcess,
                OpenProcessToken, PROCESS_ACCESS_RIGHTS, PROCESS_NAME_WIN32,
                PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, QueryFullProcessImageNameW,
                TerminateProcess,
            },
            WindowsProgramming::SYSTEM_PROCESS_INFORMATION,
        },
    },
    core::{BOOL, Owned, PWSTR},
};

use crate::{folders, service};

const SYSTEM_PROCESSES: SYSTEM_INFORMATION_CLASS = SYSTEM_INFORMATION_CLASS(5);
const COMMAND_LINE: PROCESSINFOCLASS = PROCESSINFOCLASS(60);

/// All the processes. Those that cannot be opened come without path, user or command line.
pub fn all() -> io::Result<Vec<ProcessInfo>> {
    let mut processes = list()?;
    processes.iter_mut().for_each(enrich);
    Ok(processes)
}

pub fn describe(pid: u32) -> Option<ProcessInfo> {
    let mut process = list()
        .ok()?
        .into_iter()
        .find(|process| process.pid == pid)?;
    enrich(&mut process);
    Some(process)
}

/// Adds path, command line and user, if Windows allows it.
pub fn enrich(process: &mut ProcessInfo) {
    // SAFETY: the handle is ours and is closed when dropped.
    let handle = unsafe {
        match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, process.pid) {
            Ok(handle) => Owned::new(handle),
            Err(_) => return,
        }
    };
    // The PID may already belong to another process.
    if started_ms(*handle) != Some(process.started_ms) {
        return;
    }
    process.path = path(*handle);
    process.command_line = command_line(*handle);
    process.user = user(*handle);
}

/// Why a process has not been ended.
#[derive(Debug)]
pub enum NotEnded {
    /// It is not running any more, even if another one has its PID.
    Gone,
    /// Without it Windows would stop, or close the session.
    Needed,
    /// It is this program, or its service.
    Own,
    Denied,
    Other(io::Error),
}

impl From<windows::core::Error> for NotEnded {
    fn from(error: windows::core::Error) -> Self {
        match error {
            error if error.code() == ERROR_ACCESS_DENIED.to_hresult() => Self::Denied,
            // There is nobody with that PID.
            error if error.code() == ERROR_INVALID_PARAMETER.to_hresult() => Self::Gone,
            error => Self::Other(error.into()),
        }
    }
}

/// Ends it, and only it: not those it started. What it had not saved is lost.
pub fn end(process: ProcessKey) -> Result<(), NotEnded> {
    let process = endable(process)?;
    // SAFETY: the handle is open, and with that permission.
    Ok(unsafe { TerminateProcess(*process, 1) }?)
}

/// With permission to end it, once it is known that it can be.
fn endable(process: ProcessKey) -> Result<Owned<HANDLE>, NotEnded> {
    let ProcessKey {
        pid,
        started_ms: at,
    } = process;
    // The idle one and System.
    if pid <= 4 {
        return Err(NotEnded::Needed);
    }
    if pid == std::process::id() || service::process().is_ok_and(|own| own == Some(pid)) {
        return Err(NotEnded::Own);
    }
    // SAFETY: the handle is ours and is closed when dropped.
    let open = |access: PROCESS_ACCESS_RIGHTS| unsafe {
        OpenProcess(access, false, pid).map(|handle| Owned::new(handle))
    };
    // While it is open, its PID cannot go to another process.
    let seen = open(PROCESS_QUERY_LIMITED_INFORMATION)?;
    let (mut code, mut critical) = (0, BOOL::default());
    // SAFETY: the handle is open and both destinations exist.
    unsafe {
        GetExitCodeProcess(*seen, &mut code)?;
        IsProcessCritical(*seen, &mut critical)?;
    }
    if started_ms(*seen) != Some(at) || code != STILL_ACTIVE.0 as u32 {
        return Err(NotEnded::Gone);
    }
    if critical.as_bool() || path(*seen).is_some_and(|path| needed(&path)) {
        return Err(NotEnded::Needed);
    }
    Ok(open(PROCESS_TERMINATE)?)
}

/// Those Windows does not say are critical, even though it restarts or closes the session without them.
fn needed(path: &str) -> bool {
    // By their whole path: something harmful may use their name.
    folders::system().is_ok_and(|system| {
        let is = |name| system.join(name).as_os_str().eq_ignore_ascii_case(path);
        is("lsass.exe") || is("winlogon.exe")
    })
}

/// Name, parent and start of all of them: Windows gives this without permissions.
pub fn list() -> io::Result<Vec<ProcessInfo>> {
    // As u64 so that it is aligned like the structure.
    let mut buffer = vec![0_u64; 64 * 1024];
    for _ in 0..5 {
        let size = (buffer.len() * 8) as u32;
        let mut needed = 0;
        // SAFETY: the buffer is `size` bytes long.
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESSES,
                buffer.as_mut_ptr().cast(),
                size,
                &mut needed,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            buffer.resize(needed as usize / 8 + 8 * 1024, 0);
            continue;
        }
        status.ok()?;
        return Ok(read_list(&buffer));
    }
    Err(io::Error::other("the process list keeps growing"))
}

fn read_list(buffer: &[u64]) -> Vec<ProcessInfo> {
    let mut processes = Vec::new();
    let mut offset = 0;
    while offset + size_of::<SYSTEM_PROCESS_INFORMATION>() <= size_of_val(buffer) {
        // SAFETY: the entry fits in the buffer, and the names point inside it.
        let (entry, name) = unsafe {
            let entry = buffer.as_ptr().byte_add(offset);
            let entry = entry.cast::<SYSTEM_PROCESS_INFORMATION>().read_unaligned();
            (entry, text(&entry.ImageName))
        };
        // `CreateTime`, which the documentation leaves among the reserved fields.
        let created = i64::from_le_bytes(std::array::from_fn(|n| entry.Reserved1[24 + n]));
        processes.push(ProcessInfo {
            pid: entry.UniqueProcessId.0 as u32,
            started_ms: unix_ms(created as u64),
            parent_pid: entry.Reserved2 as u32,
            name: if name.is_empty() { "Idle".into() } else { name },
            path: None,
            command_line: None,
            user: None,
        });
        if entry.NextEntryOffset == 0 {
            break;
        }
        offset += entry.NextEntryOffset as usize;
    }
    processes
}

/// From hundreds of nanoseconds since 1601 to milliseconds since 1970. 0 is still 0.
pub(crate) fn unix_ms(filetime: u64) -> u64 {
    (filetime / 10_000).saturating_sub(11_644_473_600_000)
}

/// SAFETY: `string` comes from Windows and its text is still in memory.
unsafe fn text(string: &UNICODE_STRING) -> String {
    if string.Buffer.is_null() {
        return String::new();
    }
    let units = string.Length as usize / 2;
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(string.Buffer.0, units) })
}

fn started_ms(process: HANDLE) -> Option<u64> {
    let mut times = [FILETIME::default(); 4];
    let [created, exited, kernel, user] = &mut times;
    // SAFETY: the handle is open and the four destinations exist.
    unsafe { GetProcessTimes(process, created, exited, kernel, user) }.ok()?;
    let created = u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime);
    Some(unix_ms(created))
}

fn path(process: HANDLE) -> Option<String> {
    let mut buffer = vec![0_u16; 32 * 1024];
    let mut len = buffer.len() as u32;
    let start = PWSTR(buffer.as_mut_ptr());
    // SAFETY: the buffer has `len` characters.
    unsafe { QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, start, &mut len) }.ok()?;
    Some(String::from_utf16_lossy(&buffer[..len as usize]))
}

fn command_line(process: HANDLE) -> Option<String> {
    // The header and the longest text a UNICODE_STRING allows.
    let mut buffer = vec![0_u64; 8 * 1024 + 8];
    let size = (buffer.len() * 8) as u32;
    let mut used = 0;
    // SAFETY: the buffer is `size` bytes long; if it succeeds, it starts with a UNICODE_STRING that
    // points inside itself.
    unsafe {
        NtQueryInformationProcess(
            process,
            COMMAND_LINE,
            buffer.as_mut_ptr().cast(),
            size,
            &mut used,
        )
        .ok()
        .ok()?;
        Some(text(&*buffer.as_ptr().cast::<UNICODE_STRING>()))
    }
}

fn user(process: HANDLE) -> Option<String> {
    let mut token = HANDLE::default();
    let mut buffer = [0_u64; 32]; // TOKEN_USER and the longest SID take 84 bytes
    let mut used = 0;
    // SAFETY: the token is closed when dropped; the SID points inside `buffer`, which is still alive.
    unsafe {
        OpenProcessToken(process, TOKEN_QUERY, &mut token).ok()?;
        let token = Owned::new(token);
        let target: *mut c_void = buffer.as_mut_ptr().cast();
        let size = size_of_val(&buffer) as u32;
        GetTokenInformation(*token, TokenUser, Some(target), size, &mut used).ok()?;
        account((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid)
    }
}

/// `MACHINE\user`. Asking is slow and there are few users: it is remembered.
///
/// SAFETY: `sid` is valid.
unsafe fn account(sid: PSID) -> Option<String> {
    static KNOWN: LazyLock<Mutex<HashMap<Vec<u8>, Option<String>>>> = LazyLock::new(Mutex::default);
    let key = unsafe { std::slice::from_raw_parts(sid.0.cast::<u8>(), GetLengthSid(sid) as usize) };
    let mut known = KNOWN.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(account) = known.get(key) {
        return account.clone();
    }
    let (mut name, mut domain) = ([0_u16; 256], [0_u16; 256]);
    let (mut name_len, mut domain_len) = (256, 256);
    let mut kind = SID_NAME_USE::default();
    let found = unsafe {
        LookupAccountSidW(
            None,
            sid,
            Some(PWSTR(name.as_mut_ptr())),
            &mut name_len,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut domain_len,
            &mut kind,
        )
    };
    let text = |units: &[u16], len: u32| String::from_utf16_lossy(&units[..len as usize]);
    let account = found
        .is_ok()
        .then(|| format!(r"{}\{}", text(&domain, domain_len), text(&name, name_len)));
    known.insert(key.to_vec(), account.clone());
    account
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn those_windows_cannot_do_without_are_known_by_their_path() {
        assert!(needed(r"C:\Windows\System32\lsass.exe"));
        assert!(needed(r"C:\WINDOWS\system32\winlogon.exe"));
        assert!(!needed(r"C:\Users\Public\lsass.exe"));
        assert!(!needed(r"C:\Windows\System32\notlsass.exe"));
        assert!(!needed(r"C:\Windows\System32\cmd.exe"));
    }

    #[test]
    #[ignore = "to look at: with administrator it says more"]
    fn says_what_could_be_ended_without_ending_it() {
        let mut found = HashMap::<_, Vec<_>>::new();
        for process in list().unwrap() {
            let key = ProcessKey {
                pid: process.pid,
                started_ms: process.started_ms,
            };
            let why = match endable(key) {
                Ok(_) => "yes".into(),
                Err(why) => format!("{why:?}"),
            };
            found.entry(why).or_default().push(process.name);
        }
        for (why, mut names) in found {
            let count = names.len();
            names.sort();
            names.dedup();
            println!("{why}: {count}: {}", names.join(", "));
        }
    }
}
