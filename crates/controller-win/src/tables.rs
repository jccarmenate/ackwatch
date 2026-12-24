//! The TCP and UDP connection tables.

use std::{
    ffi::c_void,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
};

use controller_engine::system::Socket;
use controller_protocol::{Proto, TcpState};
use windows::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR},
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_MODULE,
        MIB_TCPROW_OWNER_MODULE, MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID,
        TCP_TABLE_OWNER_MODULE_ALL, UDP_TABLE_OWNER_PID,
    },
    Networking::WinSock::{AF_INET, AF_INET6},
};

use crate::process::unix_ms;

pub fn sockets() -> io::Result<Vec<Socket>> {
    let mut sockets = Vec::new();
    for row in tcp_rows::<MIB_TCPROW_OWNER_MODULE>(AF_INET.0)? {
        let local = v4(row.dwLocalAddr, row.dwLocalPort);
        let remote = v4(row.dwRemoteAddr, row.dwRemotePort);
        let opened = row.liCreateTimestamp;
        sockets.extend(tcp(local, remote, row.dwState, row.dwOwningPid, opened));
    }
    for row in tcp_rows::<MIB_TCP6ROW_OWNER_MODULE>(AF_INET6.0)? {
        let local = v6(row.ucLocalAddr, row.dwLocalPort);
        let remote = v6(row.ucRemoteAddr, row.dwRemotePort);
        let opened = row.liCreateTimestamp;
        sockets.extend(tcp(local, remote, row.dwState, row.dwOwningPid, opened));
    }
    for row in udp_rows::<MIB_UDPROW_OWNER_PID>(AF_INET.0)? {
        sockets.push(udp(v4(row.dwLocalAddr, row.dwLocalPort), row.dwOwningPid));
    }
    for row in udp_rows::<MIB_UDP6ROW_OWNER_PID>(AF_INET6.0)? {
        sockets.push(udp(v6(row.ucLocalAddr, row.dwLocalPort), row.dwOwningPid));
    }
    Ok(sockets)
}

fn tcp(local: SocketAddr, remote: SocketAddr, state: u32, pid: u32, opened: i64) -> Option<Socket> {
    let state = tcp_state(state)?;
    Some(Socket {
        proto: Proto::Tcp,
        local,
        remote: (state != TcpState::Listen).then_some(remote),
        state: Some(state),
        pid: owner(pid),
        // 0 when Windows does not know, as in `TIME_WAIT`.
        opened_ms: Some(unix_ms(opened as u64)).filter(|ms| *ms > 0),
    })
}

fn udp(local: SocketAddr, pid: u32) -> Socket {
    Socket {
        proto: Proto::Udp,
        local,
        remote: None,
        state: None,
        pid: owner(pid),
        opened_ms: None,
    }
}

/// Windows puts 0 when the connection no longer belongs to anyone.
fn owner(pid: u32) -> Option<u32> {
    (pid != 0).then_some(pid)
}

/// The values of `MIB_TCP_STATE`.
fn tcp_state(state: u32) -> Option<TcpState> {
    Some(match state {
        1 | 12 => TcpState::Closed,
        2 => TcpState::Listen,
        3 => TcpState::SynSent,
        4 => TcpState::SynReceived,
        5 => TcpState::Established,
        6 => TcpState::FinWait1,
        7 => TcpState::FinWait2,
        8 => TcpState::CloseWait,
        9 => TcpState::Closing,
        10 => TcpState::LastAck,
        11 => TcpState::TimeWait,
        _ => return None,
    })
}

fn v4(ip: u32, port: u32) -> SocketAddr {
    SocketAddr::new(Ipv4Addr::from(ip.to_ne_bytes()).into(), host_port(port))
}

fn v6(ip: [u8; 16], port: u32) -> SocketAddr {
    SocketAddr::new(Ipv6Addr::from(ip).into(), host_port(port))
}

/// The port comes in network order in the low 16 bits; the high ones may carry garbage.
fn host_port(port: u32) -> u16 {
    u16::from_be(port as u16)
}

fn tcp_rows<Row: Copy>(family: u16) -> io::Result<Vec<Row>> {
    // SAFETY: `rows` gives a buffer of `size` bytes and the requested class returns `Row` rows.
    rows(|table, size| unsafe {
        GetExtendedTcpTable(
            table,
            size,
            false,
            family.into(),
            TCP_TABLE_OWNER_MODULE_ALL,
            0,
        )
    })
}

fn udp_rows<Row: Copy>(family: u16) -> io::Result<Vec<Row>> {
    // SAFETY: same as in `tcp_rows`.
    rows(|table, size| unsafe {
        GetExtendedUdpTable(table, size, false, family.into(), UDP_TABLE_OWNER_PID, 0)
    })
}

/// The four tables are a u32 counter followed by the rows, each table with its own alignment.
fn rows<Row: Copy>(fetch: impl Fn(Option<*mut c_void>, *mut u32) -> u32) -> io::Result<Vec<Row>> {
    const { assert!(align_of::<Row>() == 4 || align_of::<Row>() == 8) };
    let mut buffer = vec![0_u64; 16 * 1024];
    // The table may grow between asking for the size and reading it.
    for _ in 0..5 {
        let mut size = (buffer.len() * 8) as u32;
        let code = fetch(Some(buffer.as_mut_ptr().cast()), &mut size);
        if code == ERROR_INSUFFICIENT_BUFFER.0 {
            buffer.resize(size as usize / 8 + 1024, 0);
            continue;
        }
        if code != NO_ERROR.0 {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        let start = buffer.as_ptr().cast::<u8>();
        // SAFETY: the buffer is never empty.
        let count = unsafe { start.cast::<u32>().read() } as usize;
        let room = (buffer.len() * 8 - align_of::<Row>()) / size_of::<Row>();
        if count > room {
            return Err(io::Error::other("the connection table does not add up"));
        }
        // SAFETY: `count` rows fit in the buffer, are aligned and were written by Windows.
        let rows: &[Row] =
            unsafe { std::slice::from_raw_parts(start.add(align_of::<Row>()).cast(), count) };
        return Ok(rows.to_vec());
    }
    Err(io::Error::other("the connection table keeps growing"))
}
