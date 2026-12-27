//! Active network adapters and which ones are tunnels.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use crate::{npcap, proxies::text, wifi};
use controller_engine::system::{Adapter, Counters};
use windows::{
    Win32::{
        Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR},
        NetworkManagement::{
            IpHelper::{
                FreeMibTable, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST,
                GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, GetBestInterfaceEx, GetIfTable2,
                GetIpForwardTable2, IF_TYPE_IEEE80211, IF_TYPE_SOFTWARE_LOOPBACK,
                IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2, MIB_IPFORWARD_ROW2,
            },
            Ndis::IfOperStatusUp,
        },
        Networking::WinSock::{
            AF_INET, AF_INET6, AF_UNSPEC, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0,
            MIB_IPPROTO_ICMP, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET, SOCKET_ADDRESS,
        },
        System::Registry::HKEY_LOCAL_MACHINE,
    },
    core::GUID,
};

pub fn adapters() -> io::Result<Vec<Adapter>> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_INCLUDE_GATEWAYS;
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
    let way_out = way_out();
    let routes = host_routes().unwrap_or_default();
    let cards = counters().ok();
    let mut air = None;
    let mut adapters = Vec::new();
    while let Some(adapter) = unsafe { next.as_ref() } {
        next = adapter.Next;
        if adapter.OperStatus != IfOperStatusUp {
            continue;
        }
        /// All three lists have the same shape and different types.
        macro_rules! ips {
            ($first:expr) => {{
                let mut found = Vec::new();
                let mut next = $first.cast_const();
                while let Some(entry) = unsafe { next.as_ref() } {
                    next = entry.Next;
                    found.extend(unsafe { ip(&entry.Address) });
                }
                found
            }};
        }
        let description = unsafe { adapter.Description.to_string() }.unwrap_or_default();
        let mut dns = ips!(adapter.FirstDnsServerAddress);
        dns.retain(|address| !is_filler(*address));
        // SAFETY: Windows fills in the whole union.
        let index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
        // SAFETY: it is a string that ends in zero, in the same buffer.
        let guid = unsafe { adapter.AdapterName.to_string() }.unwrap_or_default();
        let wifi = (adapter.IfType == IF_TYPE_IEEE80211).then(|| {
            let id = GUID::try_from(guid.trim_matches(['{', '}'])).ok()?;
            let air = air.get_or_insert_with(wifi::connections).iter();
            air.clone()
                .find(|(card, _)| *card == id)
                .map(|(_, wifi)| wifi.clone())
        });
        // SAFETY: Windows fills in the whole union.
        let luid = unsafe { adapter.Luid.Value };
        adapters.push(Adapter {
            id: npcap::device(&guid, adapter.IfType == IF_TYPE_SOFTWARE_LOOPBACK),
            name: unsafe { adapter.FriendlyName.to_string() }.unwrap_or_default(),
            addresses: ips!(adapter.FirstUnicastAddress),
            gateways: ips!(adapter.FirstGatewayAddress),
            dns,
            own_dns: own_dns(&guid),
            tunnel: is_tunnel(adapter.IfType, &description),
            physical: cards.as_ref().is_none_or(|cards| cards.contains_key(&luid)),
            wifi: wifi.flatten(),
            host_routes: routes
                .iter()
                .filter(|(of, _)| *of == luid)
                .map(|(_, address)| *address)
                .collect(),
            default_route: way_out.is_some_and(|way| way == index || way == adapter.Ipv6IfIndex),
            description,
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

/// The routes to a single address that go through a gateway, with the adapter of each one.
fn host_routes() -> io::Result<Vec<(u64, IpAddr)>> {
    let mut table = std::ptr::null_mut();
    // SAFETY: Windows allocates the table and leaves it in `table`.
    unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) }.ok()?;
    // SAFETY: `Table` has `NumEntries` rows until the table is freed.
    let routes = unsafe {
        let count = (*table).NumEntries as usize;
        let first = (&raw const (*table).Table).cast::<MIB_IPFORWARD_ROW2>();
        let rows = std::slice::from_raw_parts(first, count).iter();
        rows.filter_map(|row| {
            let to = inet(&row.DestinationPrefix.Prefix)?;
            let whole = if to.is_ipv4() { 32 } else { 128 };
            // Those of the router's advice are not put there by a VPN.
            let set = row.Protocol != MIB_IPPROTO_ICMP
                && inet(&row.NextHop).is_some_and(|hop| !hop.is_unspecified());
            let alone = row.DestinationPrefix.PrefixLength == whole;
            (alone && set).then_some((row.InterfaceLuid.Value, to))
        })
        .collect()
    };
    // SAFETY: it is the one Windows allocated and it is no longer used.
    unsafe { FreeMibTable(table.cast()) };
    Ok(routes)
}

fn inet(address: &SOCKADDR_INET) -> Option<IpAddr> {
    let address = SOCKET_ADDRESS {
        lpSockaddr: (&raw const *address).cast_mut().cast(),
        iSockaddrLength: size_of::<SOCKADDR_INET>() as i32,
    };
    // SAFETY: it is alive and as large as either family needs.
    unsafe { ip(&address) }
}

/// The adapter through which one reaches an address on the Internet. It only looks at the routes:
/// nothing is sent.
fn way_out() -> Option<u32> {
    let mut index = 0;
    let v4 = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_addr: IN_ADDR {
            S_un: IN_ADDR_0 {
                S_addr: u32::from_ne_bytes([1, 1, 1, 1]),
            },
        },
        ..Default::default()
    };
    // SAFETY: the address lives during the call and its family says how large it is.
    if unsafe { GetBestInterfaceEx((&raw const v4).cast(), &mut index) } == NO_ERROR.0 {
        return Some(index);
    }
    let v6 = SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        sin6_addr: IN6_ADDR {
            u: IN6_ADDR_0 {
                Byte: Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111).octets(),
            },
        },
        ..Default::default()
    };
    // SAFETY: same as above.
    let code = unsafe { GetBestInterfaceEx((&raw const v6).cast(), &mut index) };
    (code == NO_ERROR.0).then_some(index)
}

/// Windows lists `fec0:0:0:ffff::1` and the like when there is no DNS over IPv6.
fn is_filler(address: IpAddr) -> bool {
    matches!(address, IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 == 0xfec0)
}

/// The DNS servers that somebody set for it by hand. Those the network gave are kept elsewhere.
fn own_dns(guid: &str) -> Vec<IpAddr> {
    let mut found = Vec::new();
    for family in ["Tcpip", "Tcpip6"] {
        let key =
            format!(r"SYSTEM\CurrentControlSet\Services\{family}\Parameters\Interfaces\{guid}");
        // The second one is of a single Wi-Fi network.
        for name in ["NameServer", "ProfileNameServer"] {
            found.extend(servers(
                &text(HKEY_LOCAL_MACHINE, &key, name).unwrap_or_default(),
            ));
        }
    }
    found
}

fn servers(list: &str) -> Vec<IpAddr> {
    let all = list.split([',', ' ']);
    all.filter_map(|server| server.parse().ok()).collect()
}

/// PPP, proprietary virtual (WireGuard, ExpressVPN...) and tunnel. OpenVPN announces itself as
/// Ethernet and can only be told apart by its description.
fn is_tunnel(if_type: u32, description: &str) -> bool {
    matches!(if_type, 23 | 53 | 131) || description.starts_with("TAP-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn servers_are_separated_by_commas_or_spaces() {
        let two: [IpAddr; 2] = ["9.9.9.9", "2620:fe::fe"].map(|ip| ip.parse().unwrap());
        assert_eq!(servers("9.9.9.9,2620:fe::fe"), two);
        assert_eq!(servers("9.9.9.9 , 2620:fe::fe"), two);
        assert!(servers("").is_empty());
    }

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
