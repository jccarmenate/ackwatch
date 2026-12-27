//! The names Windows remembers having resolved, which does not go out to the network. And, when the
//! user asks, those that its servers know.

use std::{
    collections::HashMap,
    ffi::c_void,
    fs::File,
    io::{self, Read},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::PathBuf,
};

use crate::proxies::text;

use windows::{
    Win32::{
        NetworkManagement::Dns::{
            DNS_QUERY_BYPASS_CACHE, DNS_QUERY_CACHE_ONLY, DNS_QUERY_OPTIONS, DNS_QUERY_STANDARD,
            DNS_RECORDA, DNS_TYPE, DNS_TYPE_A, DNS_TYPE_AAAA, DNS_TYPE_PTR, DnsFree, DnsFreeFlat,
            DnsFreeRecordList, DnsQuery_W,
        },
        System::{
            LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
            Registry::HKEY_LOCAL_MACHINE,
        },
    },
    core::{BOOL, HSTRING, PWSTR, s, w},
};

#[repr(C)]
struct CacheEntry {
    next: *mut CacheEntry,
    name: PWSTR,
    kind: u16,
    length: u16,
    flags: u32,
}

type CacheTable = unsafe extern "system" fn(*mut *mut CacheEntry) -> BOOL;

/// A name for each remembered address. If several share it, any of them.
pub fn remembered() -> io::Result<HashMap<IpAddr, String>> {
    let mut names = HashMap::new();
    for (name, kind) in questions()? {
        for address in addresses(&name, kind, DNS_QUERY_CACHE_ONLY) {
            names.entry(address).or_insert_with(|| name.clone());
        }
    }
    Ok(names)
}

/// What `ipconfig /displaydns` asks. It is not documented: it is looked up when used, so that
/// Net Controller still opens on a Windows without it.
fn questions() -> io::Result<Vec<(String, DNS_TYPE)>> {
    // SAFETY: only from the system folder, and with the signature `ipconfig` uses. The list and
    // its texts are Windows': they are copied and freed one by one, without touching them again.
    unsafe {
        let library = LoadLibraryExW(w!("dnsapi.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32)?;
        let read = GetProcAddress(library, s!("DnsGetCacheDataTable"))
            .ok_or_else(|| io::Error::other("this Windows does not list its names"))?;
        let read: CacheTable = std::mem::transmute(read);
        let mut next = std::ptr::null_mut();
        // An empty memory also answers `false`.
        let _ = read(&mut next);
        let mut found = Vec::new();
        while let Some(entry) = next.as_ref() {
            let kind = DNS_TYPE(entry.kind);
            if !entry.name.is_null() {
                if kind == DNS_TYPE_A || kind == DNS_TYPE_AAAA {
                    found.push((String::from_utf16_lossy(entry.name.as_wide()), kind));
                }
                DnsFree(Some(entry.name.as_ptr().cast()), DnsFreeFlat);
            }
            let read = next.cast::<c_void>();
            next = entry.next;
            DnsFree(Some(read), DnsFreeFlat);
        }
        Ok(found)
    }
}

/// What the servers answer now, without what is remembered.
pub fn ask(name: &str) -> Vec<IpAddr> {
    addresses(name, DNS_TYPE_A, DNS_QUERY_BYPASS_CACHE)
}

/// The name its owner gives to an address.
pub fn name_of(address: Ipv4Addr) -> Option<String> {
    let [a, b, c, d] = address.octets();
    let name = HSTRING::from(format!("{d}.{c}.{b}.{a}.in-addr.arpa"));
    let mut list: *mut DNS_RECORDA = std::ptr::null_mut();
    // SAFETY: as in `addresses`. Asked with wide letters, the texts are wide.
    unsafe {
        let _ = DnsQuery_W(
            &name,
            DNS_TYPE_PTR,
            DNS_QUERY_STANDARD,
            None,
            &mut list,
            None,
        );
        let mut next = list;
        let mut found = None;
        while let Some(record) = next.as_ref() {
            next = record.pNext;
            if DNS_TYPE(record.wType) == DNS_TYPE_PTR && !record.Data.PTR.pNameHost.is_null() {
                let name = PWSTR(record.Data.PTR.pNameHost.0.cast());
                found = Some(String::from_utf16_lossy(name.as_wide()));
                break;
            }
        }
        DnsFree(Some(list.cast()), DnsFreeRecordList);
        found
    }
}

/// The `hosts` file, wherever Windows has been told that it is. Without one, nothing.
pub fn hosts() -> io::Result<String> {
    const MOST: u64 = 16 << 20;
    let key = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";
    let folder = text(HKEY_LOCAL_MACHINE, key, "DataBasePath").ok_or(io::ErrorKind::NotFound)?;
    let file = match File::open(PathBuf::from(folder).join("hosts")) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(String::new()),
        file => file?,
    };
    let mut bytes = Vec::new();
    // Half a file would look like one that has lost names.
    if file.take(MOST + 1).read_to_end(&mut bytes)? as u64 > MOST {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn addresses(name: &str, kind: DNS_TYPE, options: DNS_QUERY_OPTIONS) -> Vec<IpAddr> {
    let mut list: *mut DNS_RECORDA = std::ptr::null_mut();
    let mut found = Vec::new();
    // SAFETY: the list Windows leaves is only read before freeing it, and the type of each
    // record says which part of the union it filled in.
    unsafe {
        let _ = DnsQuery_W(&HSTRING::from(name), kind, options, None, &mut list, None);
        let mut next = list;
        while let Some(record) = next.as_ref() {
            next = record.pNext;
            match DNS_TYPE(record.wType) {
                DNS_TYPE_A => {
                    let bytes = record.Data.A.IpAddress.to_ne_bytes();
                    found.push(Ipv4Addr::from(bytes).into());
                }
                DNS_TYPE_AAAA => {
                    let ip: IpAddr = Ipv6Addr::from(record.Data.AAAA.Ip6Address.IP6Byte).into();
                    found.push(ip.to_canonical());
                }
                _ => {}
            }
        }
        if !list.is_null() {
            DnsFree(Some(list.cast()), DnsFreeRecordList);
        }
    }
    found
}
