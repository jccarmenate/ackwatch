//! Los servicios en marcha: es lo que distingue un `svchost.exe` de otro.

use std::{collections::HashMap, io};

use windows::{
    Win32::{
        Foundation::ERROR_MORE_DATA,
        System::Services::{
            ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW,
            SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_WIN32,
        },
    },
    core::{Owned, PCWSTR},
};

/// Nombres visibles de los servicios de cada proceso, en orden alfabético.
pub fn by_pid() -> io::Result<HashMap<u32, Vec<String>>> {
    // SAFETY: el handle es nuestro y se cierra al soltarlo.
    let manager = unsafe {
        Owned::new(OpenSCManagerW(
            PCWSTR::null(),
            PCWSTR::null(),
            SC_MANAGER_ENUMERATE_SERVICE,
        )?)
    };
    let mut services = HashMap::<u32, Vec<String>>::new();
    // 256 KB es lo máximo que admite cada llamada. De u64 por la alineación.
    let mut buffer = vec![0_u64; 32 * 1024];
    let mut resume = 0;
    loop {
        let (mut needed, mut count) = (0, 0);
        // SAFETY: `buffer` visto como bytes, y `count` filas escritas por Windows al principio;
        // sus textos apuntan dentro del mismo búfer.
        let (result, rows) = unsafe {
            let bytes =
                std::slice::from_raw_parts_mut(buffer.as_mut_ptr().cast::<u8>(), buffer.len() * 8);
            let result = EnumServicesStatusExW(
                *manager,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                Some(bytes),
                &mut needed,
                &mut count,
                Some(&mut resume),
                PCWSTR::null(),
            );
            let first = buffer.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>();
            (result, std::slice::from_raw_parts(first, count as usize))
        };
        let more = matches!(&result, Err(error) if error.code() == ERROR_MORE_DATA.to_hresult());
        if !more || rows.is_empty() {
            result?;
        }
        for row in rows {
            let pid = row.ServiceStatusProcess.dwProcessId;
            // SAFETY: el nombre está en `buffer`, terminado en cero.
            let name = unsafe { row.lpDisplayName.to_string() }.unwrap_or_default();
            if pid != 0 && !name.is_empty() {
                services.entry(pid).or_default().push(name);
            }
        }
        if !more {
            break;
        }
    }
    services.values_mut().for_each(|names| names.sort());
    Ok(services)
}
