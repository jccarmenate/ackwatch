//! Active network adapters and which ones are tunnels.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use vigia_engine::system::{Adapter, Counters};
use windows::Win32::{
    Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR},
    NetworkManagement::{
        IpHelper::{
            FreeMibTable, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
            GetAdaptersAddresses, GetIfTable2, IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2,
        },
        Ndis::IfOperStatusUp,
    },
    Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
    },
};

pub fn adapters() -> io::Result<Vec<Adapter>> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    // As u64 so that it is aligned like the structure.
    let mut buffer = vec![0_u64; 4 * 1024];
    for _ in 0..5 {
        let mut size = (buffer.len() * 8) as u32;
        let first = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: `first` points to `size` aligned bytes.
        let code = unsafe {
            GetAdaptersAddresses(AF_UNSPEC.0.into(), flags, None, Some(first), &mut size)
        };
        if code == ERROR_BUFFER_OVERFLOW.0 {
            buffer.resize(size as usize / 8 + 1024, 0);
            continue;
        }
        if code != NO_ERROR.0 {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        // SAFETY: Windows wrote the list into `buffer`, which is still alive.
        return Ok(unsafe { read(first) });
    }
    Err(io::Error::other("the adapter list keeps growing"))
}

pub fn counters() -> io::Result<Counters> {
    const HARDWARE: u8 = 1; // first bit of the flags
    let mut table = std::ptr::null_mut();
    // SAFETY: Windows allocates the table and leaves it in `table`.
    unsafe { GetIfTable2(&mut table) }.ok()?;
    // SAFETY: `Table` has `NumEntries` rows until the table is freed.
    let counters = unsafe {
        let count = (*table).NumEntries as usize;
        let rows =
            std::slice::from_raw_parts((&raw const (*table).Table).cast::<MIB_IF_ROW2>(), count);
        let physical =
            |row: &&MIB_IF_ROW2| row.InterfaceAndOperStatusFlags._bitfield & HARDWARE != 0;
        rows.iter()
            .filter(physical)
            .map(|row| (row.InterfaceLuid.Value, (row.InOctets, row.OutOctets)))
            .collect::<Counters>()
    };
    // SAFETY: it is the one Windows allocated and it is no longer used.
    unsafe { FreeMibTable(table.cast()) };
    if counters.is_empty() {
        return Err(io::Error::other("there are no physical adapters"));
    }
    Ok(counters)
}

/// SAFETY: `next` is null or the start of a list written by `GetAdaptersAddresses`.
unsafe fn read(mut next: *const IP_ADAPTER_ADDRESSES_LH) -> Vec<Adapter> {
    let mut adapters = Vec::new();
    while let Some(adapter) = unsafe { next.as_ref() } {
        next = adapter.Next;
        if adapter.OperStatus != IfOperStatusUp {
            continue;
        }
        let mut addresses = Vec::new();
        let mut unicast = adapter.FirstUnicastAddress.cast_const();
        while let Some(entry) = unsafe { unicast.as_ref() } {
            unicast = entry.Next;
            addresses.extend(unsafe { ip(&entry.Address) });
        }
        let description = unsafe { adapter.Description.to_string() }.unwrap_or_default();
        adapters.push(Adapter {
            addresses,
            tunnel: is_tunnel(adapter.IfType, &description),
        });
    }
    adapters
}

/// SAFETY: the address comes from Windows and its family says which structure it is.
unsafe fn ip(address: &SOCKET_ADDRESS) -> Option<IpAddr> {
    let sockaddr = address.lpSockaddr;
    match unsafe { sockaddr.as_ref() }?.sa_family {
        AF_INET => {
            let v4 = unsafe { sockaddr.cast::<SOCKADDR_IN>().read_unaligned() };
            Some(Ipv4Addr::from(unsafe { v4.sin_addr.S_un.S_addr }.to_ne_bytes()).into())
        }
        AF_INET6 => {
            let v6 = unsafe { sockaddr.cast::<SOCKADDR_IN6>().read_unaligned() };
            Some(Ipv6Addr::from(unsafe { v6.sin6_addr.u.Byte }).into())
        }
        _ => None,
    }
}

/// PPP, proprietary virtual (WireGuard, ExpressVPN...) and tunnel. OpenVPN announces itself as
/// Ethernet and can only be told apart by its description.
fn is_tunnel(if_type: u32, description: &str) -> bool {
    matches!(if_type, 23 | 53 | 131) || description.starts_with("TAP-")
}

#[cfg(test)]
mod tests {
    use super::is_tunnel;

    #[test]
    fn tunnels_are_told_apart() {
        for (if_type, description, tunnel) in [
            (53, "ExpressVPN TUN Driver", true),
            (53, "WireGuard Tunnel", true),
            (23, "WAN Miniport (L2TP)", true),
            (131, "Teredo Tunneling Pseudo-Interface", true),
            // OpenVPN announces itself as Ethernet.
            (6, "TAP-Windows Adapter V9", true),
            (6, "Intel(R) Ethernet Connection", false),
            // With an external switch, the real traffic leaves through here.
            (6, "Hyper-V Virtual Ethernet Adapter", false),
            (71, "Intel(R) Wi-Fi 6E AX211 160MHz", false),
            (24, "Software Loopback Interface 1", false),
        ] {
            assert_eq!(is_tunnel(if_type, description), tunnel, "{description}");
        }
    }
}
