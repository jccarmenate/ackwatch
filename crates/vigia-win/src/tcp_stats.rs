//! Tiempo de ida y vuelta y retransmisiones de cada conexión TCP. Exige administrador.

use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6};

use vigia_engine::system::TcpStats;
use windows::Win32::{
    Foundation::NO_ERROR,
    NetworkManagement::IpHelper::{
        GetPerTcp6ConnectionEStats, GetPerTcpConnectionEStats, MIB_TCP_STATE_ESTAB, MIB_TCP6ROW,
        MIB_TCPROW_LH, MIB_TCPROW_LH_0, SetPerTcp6ConnectionEStats, SetPerTcpConnectionEStats,
        TCP_ESTATS_PATH_ROD_v0, TcpConnectionEstatsPath,
    },
    Networking::WinSock::{IN6_ADDR, IN6_ADDR_0},
};

/// `None` si la conexión ya no existe o si acaba de empezar a medirse.
pub fn read(flows: &[(SocketAddr, SocketAddr)]) -> Vec<Option<TcpStats>> {
    let read = |ends: &(SocketAddr, SocketAddr)| match *ends {
        (SocketAddr::V4(local), SocketAddr::V4(remote)) => read_v4(local, remote),
        (SocketAddr::V6(local), SocketAddr::V6(remote)) => read_v6(local, remote),
        _ => None,
    };
    flows.iter().map(read).collect()
}

fn read_v4(local: SocketAddrV4, remote: SocketAddrV4) -> Option<TcpStats> {
    let row = MIB_TCPROW_LH {
        Anonymous: MIB_TCPROW_LH_0 {
            State: MIB_TCP_STATE_ESTAB,
        },
        dwLocalAddr: u32::from_ne_bytes(local.ip().octets()),
        dwLocalPort: local.port().to_be().into(),
        dwRemoteAddr: u32::from_ne_bytes(remote.ip().octets()),
        dwRemotePort: remote.port().to_be().into(),
    };
    let kind = TcpConnectionEstatsPath;
    // SAFETY: la fila y los dos destinos viven durante la llamada, y sus tamaños viajan con ellos.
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
    // SAFETY: igual que en `read_v4`.
    read_path(
        |on, data| unsafe {
            GetPerTcp6ConnectionEStats(&row, kind, Some(on), 0, None, 0, Some(data), 0)
        },
        |on| unsafe { SetPerTcp6ConnectionEStats(&row, kind, on, 0, 0) },
    )
}

/// Windows no mide una conexión hasta que se le pide: la primera vez solo se activa.
fn read_path(
    get: impl Fn(&mut [u8], &mut [u8]) -> u32,
    enable: impl Fn(&mut [u8]) -> u32,
) -> Option<TcpStats> {
    let mut on = [0_u8]; // TCP_ESTATS_PATH_RW_v0
    let mut path = TCP_ESTATS_PATH_ROD_v0::default();
    // SAFETY: la estructura son solo enteros: vale cualquier contenido.
    let data =
        unsafe { std::slice::from_raw_parts_mut((&raw mut path).cast::<u8>(), size_of_val(&path)) };
    if get(&mut on, data) != NO_ERROR.0 {
        return None;
    }
    if on == [0] {
        // En una variable: Windows da error 998 si el valor está en memoria de solo lectura.
        on = [1];
        enable(&mut on);
        return None;
    }
    Some(TcpStats {
        // En milisegundos; 0 es que todavía no hay medida.
        rtt_us: path.SmoothedRtt.checked_mul(1_000).filter(|rtt| *rtt > 0),
        retransmits: path.PktsRetrans,
    })
}
