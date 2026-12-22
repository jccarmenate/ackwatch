//! Las dos fuentes de dueño: eventos ETW y la tabla de conexiones de Windows.

use std::{
    collections::HashMap,
    error::Error,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::mpsc::Sender,
    time::Instant,
};

use ferrisetw::{
    EventRecord,
    parser::Parser,
    provider::Provider,
    schema_locator::SchemaLocator,
    trace::{TraceProperties, UserTrace, stop_trace_by_name},
};
use windows::{
    Win32::{
        Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR},
        NetworkManagement::IpHelper::{
            GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
            MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
            UDP_TABLE_OWNER_PID,
        },
        Networking::WinSock::{AF_INET, AF_INET6},
        System::LibraryLoader::{LOAD_WITH_ALTERED_SEARCH_PATH, LoadLibraryExW},
    },
    core::w,
};

use crate::{FlowKey, Proto};

const SESSION: &str = "vigia-s2";

pub fn load_npcap() -> Result<(), Box<dyn Error>> {
    // Con esta marca también se encuentra Packet.dll, que está en la misma carpeta.
    unsafe {
        LoadLibraryExW(
            w!(r"C:\Windows\System32\Npcap\wpcap.dll"),
            None,
            LOAD_WITH_ALTERED_SEARCH_PATH,
        )
    }
    .map_err(|e| format!("Npcap no está instalado: {e}"))?;
    Ok(())
}

pub struct EtwEvent {
    pub key: FlowKey,
    pub pid: u32,
    pub received: bool,
    pub size: u32,
    /// Cuándo llegó al programa, no cuándo ocurrió: es lo que cuenta para la atribución.
    pub at: Instant,
}

pub fn start_etw(sender: Sender<EtwEvent>) -> Result<UserTrace, Box<dyn Error>> {
    let provider = Provider::by_guid("7DD42A49-5329-4832-8DFD-43D979153A88")
        .any(0x30)
        .add_callback(move |record: &EventRecord, schemas: &SchemaLocator| {
            if let Some(event) = parse(record, schemas) {
                let _ = sender.send(event);
            }
        })
        .build();
    let _ = stop_trace_by_name(SESSION);
    UserTrace::new()
        .named(SESSION.into())
        .set_trace_properties(TraceProperties {
            buffer_size: 64,
            min_buffer: 64,
            max_buffer: 256,
            ..Default::default()
        })
        .enable(provider)
        .start_and_process()
        .map_err(|e| format!("no se pudo abrir ETW (¿administrador?): {e:?}").into())
}

fn parse(record: &EventRecord, schemas: &SchemaLocator) -> Option<EtwEvent> {
    // (protocolo, recibido, lleva datos)
    let (proto, received, has_data) = match record.event_id() {
        10 | 26 => (Proto::Tcp, false, true),
        11 | 27 => (Proto::Tcp, true, true),
        // Conexión pedida, aceptada y cerrada.
        12 | 28 | 13 | 29 | 15 | 31 => (Proto::Tcp, false, false),
        42 | 58 => (Proto::Udp, false, true),
        43 | 59 => (Proto::Udp, true, true),
        _ => return None,
    };
    let schema = schemas.event_schema(record).ok()?;
    let parser = Parser::create(record, &schema);
    let addr = |ip: &str, port: &str| {
        let ip: IpAddr = parser.try_parse(ip).ok()?;
        let port: u16 = parser.try_parse(port).ok()?;
        Some(SocketAddr::new(ip, u16::from_be(port)))
    };
    let (mut local, mut remote) = (addr("saddr", "sport")?, addr("daddr", "dport")?);
    if proto == Proto::Udp && received {
        std::mem::swap(&mut local, &mut remote);
    }
    let pid = parser.try_parse("PID").ok()?;
    if pid == 0 {
        return None;
    }
    let size = if has_data {
        parser.try_parse("size").ok()?
    } else {
        0
    };
    Some(EtwEvent {
        key: FlowKey {
            proto,
            local,
            remote,
        },
        pid,
        received,
        size,
        at: Instant::now(),
    })
}

/// Instantánea de los sockets abiertos. UDP solo tiene extremo local.
pub struct Table {
    tcp: HashMap<(SocketAddr, SocketAddr), u32>,
    udp: HashMap<SocketAddr, u32>,
}

impl Table {
    pub fn snapshot() -> Result<Self, Box<dyn Error>> {
        let port = |raw: u32| u16::from_be(raw as u16);
        let v4 = |ip: u32, p| SocketAddr::new(Ipv4Addr::from(ip.to_ne_bytes()).into(), port(p));
        let v6 = |ip: [u8; 16], p| SocketAddr::new(Ipv6Addr::from(ip).into(), port(p));

        let mut tcp = HashMap::new();
        for row in tcp_rows::<MIB_TCPROW_OWNER_PID>(AF_INET.0)? {
            let ends = (
                v4(row.dwLocalAddr, row.dwLocalPort),
                v4(row.dwRemoteAddr, row.dwRemotePort),
            );
            tcp.insert(ends, row.dwOwningPid);
        }
        for row in tcp_rows::<MIB_TCP6ROW_OWNER_PID>(AF_INET6.0)? {
            let ends = (
                v6(row.ucLocalAddr, row.dwLocalPort),
                v6(row.ucRemoteAddr, row.dwRemotePort),
            );
            tcp.insert(ends, row.dwOwningPid);
        }
        tcp.retain(|_, pid| *pid != 0); // conexiones en TIME_WAIT, ya sin dueño

        let mut udp = HashMap::new();
        for row in udp_rows::<MIB_UDPROW_OWNER_PID>(AF_INET.0)? {
            udp.insert(v4(row.dwLocalAddr, row.dwLocalPort), row.dwOwningPid);
        }
        for row in udp_rows::<MIB_UDP6ROW_OWNER_PID>(AF_INET6.0)? {
            udp.insert(v6(row.ucLocalAddr, row.dwLocalPort), row.dwOwningPid);
        }
        Ok(Self { tcp, udp })
    }

    pub fn owner(&self, key: &FlowKey) -> Option<u32> {
        match key.proto {
            Proto::Tcp => self.tcp.get(&(key.local, key.remote)).copied(),
            Proto::Udp => [
                key.local.ip(),
                Ipv4Addr::UNSPECIFIED.into(),
                Ipv6Addr::UNSPECIFIED.into(),
            ]
            .into_iter()
            .find_map(|ip| {
                self.udp
                    .get(&SocketAddr::new(ip, key.local.port()))
                    .copied()
            }),
        }
    }
}

fn tcp_rows<Row: Copy>(family: u16) -> Result<Vec<Row>, Box<dyn Error>> {
    rows(|table, size| unsafe {
        GetExtendedTcpTable(
            table,
            size,
            false,
            family.into(),
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    })
}

fn udp_rows<Row: Copy>(family: u16) -> Result<Vec<Row>, Box<dyn Error>> {
    rows(|table, size| unsafe {
        GetExtendedUdpTable(table, size, false, family.into(), UDP_TABLE_OWNER_PID, 0)
    })
}

/// Las cuatro tablas son un contador u32 seguido de las filas, alineadas a 4 bytes.
fn rows<Row: Copy>(
    fetch: impl Fn(Option<*mut std::ffi::c_void>, *mut u32) -> u32,
) -> Result<Vec<Row>, Box<dyn Error>> {
    const { assert!(align_of::<Row>() == 4) };
    let mut buffer = vec![0u32; 16 * 1024];
    loop {
        let mut size = (buffer.len() * 4) as u32;
        let code = fetch(Some(buffer.as_mut_ptr().cast()), &mut size);
        if code == ERROR_INSUFFICIENT_BUFFER.0 {
            buffer.resize(size as usize / 4 + 1024, 0);
            continue;
        }
        if code != NO_ERROR.0 {
            return Err(std::io::Error::from_raw_os_error(code as i32).into());
        }
        let count = buffer[0] as usize;
        assert!(4 + count * size_of::<Row>() <= buffer.len() * 4);
        return Ok(unsafe {
            std::slice::from_raw_parts(buffer.as_ptr().add(1).cast::<Row>(), count)
        }
        .to_vec());
    }
}
