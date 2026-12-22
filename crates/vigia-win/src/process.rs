//! Qué procesos hay y quién es cada uno.

use std::{
    collections::HashMap,
    ffi::c_void,
    io,
    sync::{LazyLock, Mutex, PoisonError},
};

use vigia_engine::system::ProcessInfo;
use windows::{
    Wdk::System::{
        SystemInformation::{NtQuerySystemInformation, SYSTEM_INFORMATION_CLASS},
        Threading::{NtQueryInformationProcess, PROCESSINFOCLASS},
    },
    Win32::{
        Foundation::{FILETIME, HANDLE, STATUS_INFO_LENGTH_MISMATCH, UNICODE_STRING},
        Security::{
            GetLengthSid, GetTokenInformation, LookupAccountSidW, PSID, SID_NAME_USE, TOKEN_QUERY,
            TOKEN_USER, TokenUser,
        },
        System::{
            Threading::{
                GetProcessTimes, OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32,
                PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
            },
            WindowsProgramming::SYSTEM_PROCESS_INFORMATION,
        },
    },
    core::{Owned, PWSTR},
};

const SYSTEM_PROCESSES: SYSTEM_INFORMATION_CLASS = SYSTEM_INFORMATION_CLASS(5);
const COMMAND_LINE: PROCESSINFOCLASS = PROCESSINFOCLASS(60);

/// Todos los procesos. Los que no se dejan abrir salen sin ruta, ni usuario, ni línea de comandos.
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

/// Añade ruta, línea de comandos y usuario, si Windows deja.
pub fn enrich(process: &mut ProcessInfo) {
    // SAFETY: el handle es nuestro y se cierra al soltarlo.
    let handle = unsafe {
        match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, process.pid) {
            Ok(handle) => Owned::new(handle),
            Err(_) => return,
        }
    };
    // El PID ya puede ser de otro proceso.
    if started_ms(*handle) != Some(process.started_ms) {
        return;
    }
    process.path = path(*handle);
    process.command_line = command_line(*handle);
    process.user = user(*handle);
}

/// Nombre, padre e inicio de todos: esto lo da Windows sin permisos.
pub fn list() -> io::Result<Vec<ProcessInfo>> {
    // De u64 para que esté alineado como la estructura.
    let mut buffer = vec![0_u64; 64 * 1024];
    for _ in 0..5 {
        let size = (buffer.len() * 8) as u32;
        let mut needed = 0;
        // SAFETY: el búfer mide `size` bytes.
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
    Err(io::Error::other("la lista de procesos no deja de crecer"))
}

fn read_list(buffer: &[u64]) -> Vec<ProcessInfo> {
    let mut processes = Vec::new();
    let mut offset = 0;
    while offset + size_of::<SYSTEM_PROCESS_INFORMATION>() <= size_of_val(buffer) {
        // SAFETY: la entrada cabe en el búfer, y los nombres apuntan dentro de él.
        let (entry, name) = unsafe {
            let entry = buffer.as_ptr().byte_add(offset);
            let entry = entry.cast::<SYSTEM_PROCESS_INFORMATION>().read_unaligned();
            (entry, text(&entry.ImageName))
        };
        // `CreateTime`, que la documentación deja dentro de lo reservado.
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

/// De centenas de nanosegundos desde 1601 a milisegundos desde 1970. El 0 sigue siendo 0.
pub(crate) fn unix_ms(filetime: u64) -> u64 {
    (filetime / 10_000).saturating_sub(11_644_473_600_000)
}

/// SAFETY: `string` es de Windows y su texto sigue en memoria.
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
    // SAFETY: el handle está abierto y los cuatro destinos existen.
    unsafe { GetProcessTimes(process, created, exited, kernel, user) }.ok()?;
    let created = u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime);
    Some(unix_ms(created))
}

fn path(process: HANDLE) -> Option<String> {
    let mut buffer = vec![0_u16; 32 * 1024];
    let mut len = buffer.len() as u32;
    let start = PWSTR(buffer.as_mut_ptr());
    // SAFETY: el búfer tiene `len` caracteres.
    unsafe { QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, start, &mut len) }.ok()?;
    Some(String::from_utf16_lossy(&buffer[..len as usize]))
}

fn command_line(process: HANDLE) -> Option<String> {
    // La cabecera y el texto más largo que admite un UNICODE_STRING.
    let mut buffer = vec![0_u64; 8 * 1024 + 8];
    let size = (buffer.len() * 8) as u32;
    let mut used = 0;
    // SAFETY: el búfer mide `size` bytes; si va bien, empieza por un UNICODE_STRING que
    // apunta a su propio interior.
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
    let mut buffer = [0_u64; 32]; // TOKEN_USER y el SID más largo ocupan 84 bytes
    let mut used = 0;
    // SAFETY: el token se cierra al soltarlo; el SID apunta dentro de `buffer`, que sigue vivo.
    unsafe {
        OpenProcessToken(process, TOKEN_QUERY, &mut token).ok()?;
        let token = Owned::new(token);
        let target: *mut c_void = buffer.as_mut_ptr().cast();
        let size = size_of_val(&buffer) as u32;
        GetTokenInformation(*token, TokenUser, Some(target), size, &mut used).ok()?;
        account((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid)
    }
}

/// `EQUIPO\usuario`. Preguntarlo es lento y los usuarios son pocos: se recuerda.
///
/// SAFETY: `sid` es válido.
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
