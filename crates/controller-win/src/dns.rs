//! The names Windows remembers having resolved. Nothing here goes out to the network.

use std::{
    collections::HashMap,
    ffi::c_void,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use windows::{
    Win32::{
        NetworkManagement::Dns::{
            DNS_QUERY_CACHE_ONLY, DNS_RECORDA, DNS_TYPE, DNS_TYPE_A, DNS_TYPE_AAAA, DnsFree,
            DnsFreeFlat, DnsFreeRecordList, DnsQuery_W,
        },
        System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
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
        for address in addresses(&name, kind) {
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

fn addresses(name: &str, kind: DNS_TYPE) -> Vec<IpAddr> {
    let mut list: *mut DNS_RECORDA = std::ptr::null_mut();
    let mut found = Vec::new();
    // SAFETY: the list Windows leaves is only read before freeing it, and the type of each
    // record says which part of the union it filled in.
    unsafe {
        let options = DNS_QUERY_CACHE_ONLY;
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
