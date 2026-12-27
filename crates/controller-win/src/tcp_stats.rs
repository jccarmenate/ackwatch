//! Round-trip time and retransmissions of each TCP connection, and closing it. Requires
//! administrator.

use std::{
    io,
    net::{SocketAddr, SocketAddrV4, SocketAddrV6},
};

use controller_engine::system::TcpStats;
use windows::Win32::{
    Foundation::{ERROR_MR_MID_NOT_FOUND, NO_ERROR},
    NetworkManagement::IpHelper::{
        GetPerTcp6ConnectionEStats, GetPerTcpConnectionEStats, MIB_TCP_STATE,
        MIB_TCP_STATE_DELETE_TCB, MIB_TCP_STATE_ESTAB, MIB_TCP6ROW, MIB_TCPROW_LH, MIB_TCPROW_LH_0,
        SetPerTcp6ConnectionEStats, SetPerTcpConnectionEStats, SetTcpEntry, TCP_ESTATS_PATH_ROD_v0,
        TcpConnectionEstatsPath,
    },
    Networking::WinSock::{IN6_ADDR, IN6_ADDR_0},
};

/// `None` if the connection no longer exists or has just started being measured.
pub fn read(flows: &[(SocketAddr, SocketAddr)]) -> Vec<Option<TcpStats>> {
    let read = |ends: &(SocketAddr, SocketAddr)| match *ends {
        (SocketAddr::V4(local), SocketAddr::V4(remote)) => read_v4(local, remote),
        (SocketAddr::V6(local), SocketAddr::V6(remote)) => read_v6(local, remote),
        _ => None,
    };
    flows.iter().map(read).collect()
}

/// Its program sees it broken. There is nothing like it for IPv6.
pub fn close(local: SocketAddrV4, remote: SocketAddrV4) -> io::Result<()> {
    let row = row(local, remote, MIB_TCP_STATE_DELETE_TCB);
    // SAFETY: the row lives during the call.
    match unsafe { SetTcpEntry(&row) } {
        error if error == NO_ERROR.0 => Ok(()),
        // What it says to whoever is not an administrator.
        error if error == ERROR_MR_MID_NOT_FOUND.0 => Err(io::ErrorKind::PermissionDenied.into()),
        error => Err(io::Error::from_raw_os_error(error as i32)),
    }
}

fn row(local: SocketAddrV4, remote: SocketAddrV4, state: MIB_TCP_STATE) -> MIB_TCPROW_LH {
    MIB_TCPROW_LH {
        Anonymous: MIB_TCPROW_LH_0 { State: state },
        dwLocalAddr: u32::from_ne_bytes(local.ip().octets()),
        dwLocalPort: local.port().to_be().into(),
        dwRemoteAddr: u32::from_ne_bytes(remote.ip().octets()),
        dwRemotePort: remote.port().to_be().into(),
    }
}

fn read_v4(local: SocketAddrV4, remote: SocketAddrV4) -> Option<TcpStats> {
    let row = row(local, remote, MIB_TCP_STATE_ESTAB);
    let kind = TcpConnectionEstatsPath;
    // SAFETY: the row and both destinations live during the call, and their sizes travel with them.
    read_path(
        |on, data| unsafe {
            GetPerTcpConnectionEStats(&row, kind, Some(on), 0, None, 0, Some(data), 0)
        },
        |on| unsafe { SetPerTcpConnectionEStats(&row, kind, on, 0, 0) },
    )
}

fn read_v6(local: SocketAddrV6, remote: SocketAddrV6) -> Option<TcpStats> {
    let address = |end: SocketAddrV6| IN6_ADDR {
        u: IN6_ADDR_0 {
            Byte: end.ip().octets(),
        },
    };
    let row = MIB_TCP6ROW {
        State: MIB_TCP_STATE_ESTAB,
        LocalAddr: address(local),
        dwLocalScopeId: local.scope_id(),
        dwLocalPort: local.port().to_be().into(),
        RemoteAddr: address(remote),
        dwRemoteScopeId: remote.scope_id(),
        dwRemotePort: remote.port().to_be().into(),
    };
    let kind = TcpConnectionEstatsPath;
    // SAFETY: same as in `read_v4`.
    read_path(
        |on, data| unsafe {
            GetPerTcp6ConnectionEStats(&row, kind, Some(on), 0, None, 0, Some(data), 0)
        },
        |on| unsafe { SetPerTcp6ConnectionEStats(&row, kind, on, 0, 0) },
    )
}

/// Windows does not measure a connection until asked: the first time it is only turned on.
fn read_path(
    get: impl Fn(&mut [u8], &mut [u8]) -> u32,
    enable: impl Fn(&mut [u8]) -> u32,
) -> Option<TcpStats> {
    let mut on = [0_u8]; // TCP_ESTATS_PATH_RW_v0
    let mut path = TCP_ESTATS_PATH_ROD_v0::default();
    // SAFETY: the structure is only integers: any content is valid.
    let data =
        unsafe { std::slice::from_raw_parts_mut((&raw mut path).cast::<u8>(), size_of_val(&path)) };
    if get(&mut on, data) != NO_ERROR.0 {
        return None;
    }
    if on == [0] {
        // In a variable: Windows gives error 998 if the value is in read-only memory.
        on = [1];
        enable(&mut on);
        return None;
    }
    Some(TcpStats {
        // In milliseconds; 0 means there is no measurement yet.
        rtt_us: path.SmoothedRtt.checked_mul(1_000).filter(|rtt| *rtt > 0),
        retransmits: path.PktsRetrans,
    })
}
