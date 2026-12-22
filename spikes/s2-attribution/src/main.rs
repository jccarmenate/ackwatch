//! S2: ¿se puede unir cada paquete de Npcap con su proceso?
//! ETW necesita administrador; con `--no-etw` solo se usa la tabla de conexiones.

mod owners;

use std::{
    collections::{HashMap, HashSet},
    error::Error,
    fs::File,
    io::Write,
    net::{IpAddr, SocketAddr, UdpSocket},
    sync::mpsc,
    time::{Duration, Instant},
};

use etherparse::{LaxNetSlice, LaxSlicedPacket, TransportSlice};
use owners::{EtwEvent, Table};

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Proto {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub proto: Proto,
    pub local: SocketAddr,
    pub remote: SocketAddr,
}

#[derive(Default, Clone, Copy)]
struct Traffic {
    rx: u64,
    tx: u64,
}

struct Flow {
    first_seen: Instant,
    packets: u64,
    wire_bytes: u64,
    payload: Traffic,
    etw: Option<(u32, Instant)>,
    table: Option<(u32, Instant)>,
}

struct Args {
    seconds: u64,
    iface: Option<String>,
    out: Option<String>,
    etw: bool,
}

fn main() -> Result<(), Box<dyn Error>> {
    let args = parse_args()?;
    // El proceso elevado no puede redirigir su salida: escribe él mismo el fichero.
    match &args.out {
        None => run(&args, &mut std::io::stdout()),
        Some(path) => {
            let mut out = File::create(path)?;
            let result = run(&args, &mut out);
            if let Err(error) = &result {
                writeln!(out, "ERROR {error}")?;
            }
            result
        }
    }
}

fn parse_args() -> Result<Args, Box<dyn Error>> {
    let mut args = Args {
        seconds: 60,
        iface: None,
        out: None,
        etw: true,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut value = || it.next().ok_or(format!("falta el valor de {flag}"));
        match flag.as_str() {
            "--seconds" => args.seconds = value()?.parse()?,
            "--iface" => args.iface = Some(value()?),
            "--out" => args.out = Some(value()?),
            "--no-etw" => args.etw = false,
            _ => {
                return Err(
                    "uso: s2-attribution [--seconds N] [--iface TEXTO] [--out RUTA] [--no-etw]"
                        .into(),
                );
            }
        }
    }
    Ok(args)
}

fn run(args: &Args, out: &mut dyn Write) -> Result<(), Box<dyn Error>> {
    owners::load_npcap()?;
    let device = pick_device(args.iface.as_deref())?;
    let local_ips: HashSet<IpAddr> = device.addresses.iter().map(|a| a.addr).collect();
    writeln!(
        out,
        "IFACE {}",
        device.desc.as_deref().unwrap_or(&device.name)
    )?;

    let mut capture = pcap::Capture::from_device(device)?
        .promisc(false)
        .snaplen(256)
        .buffer_size(16 << 20)
        .timeout(50)
        .immediate_mode(true)
        .open()?;
    let has_ethernet = match capture.get_datalink().0 {
        1 => true,
        12 | 14 | 101 => false,
        other => return Err(format!("tipo de enlace no admitido: {other}").into()),
    };

    let (sender, events) = mpsc::channel();
    let session = args.etw.then(|| owners::start_etw(sender)).transpose()?;
    writeln!(out, "READY")?;
    out.flush()?;

    let mut flows: HashMap<FlowKey, Flow> = HashMap::new();
    let mut etw_owner: HashMap<FlowKey, (u32, Instant)> = HashMap::new();
    let mut etw_bytes: HashMap<FlowKey, Traffic> = HashMap::new();
    let (mut icmp, mut multicast, mut other) = (0u64, 0u64, 0u64);
    let mut last_table = Instant::now() - Duration::from_secs(1);
    let mut new_flows = false;

    let start = Instant::now();
    let end = start + Duration::from_secs(args.seconds);
    // Dos segundos extra sin contar paquetes, para los dueños que llegan tarde.
    while Instant::now() < end + Duration::from_secs(2) {
        let packet = match capture.next_packet() {
            Ok(packet) if Instant::now() < end => Some(packet),
            Ok(_) | Err(pcap::Error::TimeoutExpired) => None,
            Err(error) => return Err(error.into()),
        };
        if let Some(packet) = packet {
            let wire = u64::from(packet.header.len);
            match classify(packet.data, wire, has_ethernet, &local_ips) {
                Seen::Flow {
                    key,
                    payload,
                    received,
                } => {
                    let flow = flows.entry(key).or_insert_with(|| {
                        new_flows = true;
                        Flow {
                            first_seen: Instant::now(),
                            packets: 0,
                            wire_bytes: 0,
                            payload: Traffic::default(),
                            etw: etw_owner.get(&key).copied(),
                            table: None,
                        }
                    });
                    flow.packets += 1;
                    flow.wire_bytes += wire;
                    *(if received {
                        &mut flow.payload.rx
                    } else {
                        &mut flow.payload.tx
                    }) += payload;
                }
                Seen::Icmp => icmp += 1,
                Seen::Multicast => multicast += 1,
                Seen::Other => other += 1,
            }
        }

        for EtwEvent {
            key,
            pid,
            received,
            size,
            at,
        } in events.try_iter()
        {
            etw_owner.entry(key).or_insert((pid, at));
            if let Some(flow) = flows.get_mut(&key) {
                flow.etw.get_or_insert((pid, at));
            }
            if at < end + Duration::from_secs(1) {
                let traffic = etw_bytes.entry(key).or_default();
                *(if received {
                    &mut traffic.rx
                } else {
                    &mut traffic.tx
                }) += u64::from(size);
            }
        }

        if new_flows && last_table.elapsed() >= Duration::from_millis(100) {
            let table = Table::snapshot()?;
            last_table = Instant::now();
            new_flows = false;
            for (key, flow) in flows.iter_mut().filter(|(_, flow)| flow.table.is_none()) {
                flow.table = table.owner(key).map(|pid| (pid, last_table));
            }
        }
    }
    let stats = capture.stats()?;
    if let Some(session) = session {
        session
            .stop()
            .map_err(|e| format!("al cerrar ETW: {e:?}"))?;
    }

    report(out, args.seconds, &flows, &etw_bytes, icmp)?;
    writeln!(out, "EXCLUDED multicast={multicast} other={other}")?;
    writeln!(
        out,
        "CAPTURE received={} dropped={} if_dropped={}",
        stats.received, stats.dropped, stats.if_dropped
    )?;
    writeln!(out, "END")?;
    Ok(())
}

/// Sin `--iface`, el adaptador por el que sale el tráfico a Internet.
fn pick_device(wanted: Option<&str>) -> Result<pcap::Device, Box<dyn Error>> {
    let devices = pcap::Device::list()?;
    let found = match wanted {
        Some(text) => devices
            .into_iter()
            .find(|d| d.desc.as_deref().unwrap_or(&d.name).contains(text)),
        None => {
            // `connect` en UDP no envía nada: solo consulta la tabla de rutas.
            let probe = UdpSocket::bind("0.0.0.0:0")?;
            probe.connect("1.1.1.1:53")?;
            let ip = probe.local_addr()?.ip();
            devices
                .into_iter()
                .find(|d| d.addresses.iter().any(|a| a.addr == ip))
        }
    };
    Ok(found.ok_or("no se encuentra el adaptador")?)
}

enum Seen {
    Flow {
        key: FlowKey,
        payload: u64,
        received: bool,
    },
    Icmp,
    Multicast,
    Other,
}

fn classify(data: &[u8], wire: u64, has_ethernet: bool, local_ips: &HashSet<IpAddr>) -> Seen {
    let parsed = if has_ethernet {
        LaxSlicedPacket::from_ethernet(data).ok()
    } else {
        LaxSlicedPacket::from_ip(data).ok()
    };
    let Some(packet) = parsed else {
        return Seen::Other;
    };
    let (source, destination): (IpAddr, IpAddr) = match &packet.net {
        Some(LaxNetSlice::Ipv4(ip)) => (
            ip.header().source_addr().into(),
            ip.header().destination_addr().into(),
        ),
        Some(LaxNetSlice::Ipv6(ip)) => (
            ip.header().source_addr().into(),
            ip.header().destination_addr().into(),
        ),
        _ => return Seen::Other,
    };
    let is_broadcast =
        matches!(destination, IpAddr::V4(ip) if ip.is_broadcast() || ip.octets()[3] == 255);
    if destination.is_multicast() || is_broadcast {
        return Seen::Multicast;
    }
    let received = !local_ips.contains(&source);
    if received && !local_ips.contains(&destination) {
        return Seen::Other;
    }
    // `payload_start`: dónde empiezan los datos. El tamaño sale del paquete en la red,
    // porque la captura se recorta a 256 bytes.
    let offset = |slice: &[u8]| slice.as_ptr() as u64 - data.as_ptr() as u64;
    let (proto, from, to, payload_start) = match &packet.transport {
        Some(TransportSlice::Tcp(tcp)) => {
            let start = offset(tcp.slice()) + tcp.header_slice().len() as u64;
            (Proto::Tcp, tcp.source_port(), tcp.destination_port(), start)
        }
        Some(TransportSlice::Udp(udp)) => (
            Proto::Udp,
            udp.source_port(),
            udp.destination_port(),
            offset(udp.slice()) + 8,
        ),
        Some(TransportSlice::Icmpv4(_) | TransportSlice::Icmpv6(_)) => return Seen::Icmp,
        _ => return Seen::Other,
    };
    let (source, destination) = (
        SocketAddr::new(source, from),
        SocketAddr::new(destination, to),
    );
    let (local, remote) = if received {
        (destination, source)
    } else {
        (source, destination)
    };
    // Ethernet rellena hasta 60 bytes: un ACK vacío parecería llevar 6 bytes de datos.
    let payload = if has_ethernet && wire <= 60 {
        0
    } else {
        wire.saturating_sub(payload_start)
    };
    Seen::Flow {
        key: FlowKey {
            proto,
            local,
            remote,
        },
        payload,
        received,
    }
}

type Owner = fn(&Flow) -> Option<(u32, Instant)>;

fn report(
    out: &mut dyn Write,
    seconds: u64,
    flows: &HashMap<FlowKey, Flow>,
    etw_bytes: &HashMap<FlowKey, Traffic>,
    icmp: u64,
) -> std::io::Result<()> {
    let pct = |part: u64, total: u64| {
        if total == 0 {
            100.0
        } else {
            part as f64 * 100.0 / total as f64
        }
    };
    let sources: [(&str, Owner); 3] = [
        ("both", |f| match (f.etw, f.table) {
            (Some(a), Some(b)) => Some(if a.1 <= b.1 { a } else { b }),
            (a, b) => a.or(b),
        }),
        ("etw", |f| f.etw),
        ("table", |f| f.table),
    ];
    // Las tres fuentes se evalúan sobre el mismo tráfico.
    for (name, owner) in sources {
        let sum = |proto: Option<Proto>, owned: bool, value: fn(&Flow) -> u64| -> u64 {
            flows
                .iter()
                .filter(|(key, flow)| {
                    proto.is_none_or(|p| p == key.proto) && (!owned || owner(flow).is_some())
                })
                .map(|(_, flow)| value(flow))
                .sum()
        };
        writeln!(
            out,
            "SCENARIO sources={name} duration_s={seconds} flows={}",
            flows.len()
        )?;
        for (label, proto, value, extra) in [
            ("PACKETS", None, (|f| f.packets) as fn(&Flow) -> u64, icmp),
            ("TCP_BYTES", Some(Proto::Tcp), |f| f.wire_bytes, 0),
            ("UDP_PACKETS", Some(Proto::Udp), |f| f.packets, 0),
        ] {
            let (total, attributed) = (sum(proto, false, value) + extra, sum(proto, true, value));
            writeln!(
                out,
                "{label} total={total} attributed={attributed} pct={:.2}",
                pct(attributed, total)
            )?;
        }
        let mut latency: Vec<u128> = flows
            .values()
            .filter_map(|flow| {
                Some(
                    owner(flow)?
                        .1
                        .saturating_duration_since(flow.first_seen)
                        .as_millis(),
                )
            })
            .collect();
        latency.sort_unstable();
        let at = |p: usize| {
            latency
                .get(latency.len().saturating_sub(1) * p / 100)
                .copied()
                .unwrap_or_default()
        };
        writeln!(
            out,
            "LATENCY_MS first_packet_to_pid p50={} p95={} max={}",
            at(50),
            at(95),
            at(100)
        )?;
    }
    // El puerto 443 en UDP es QUIC. Aquí cuenta cualquiera de las dos fuentes.
    let quic = flows
        .iter()
        .filter(|(key, _)| key.proto == Proto::Udp && key.remote.port() == 443);
    let (mut total, mut attributed) = (0, 0);
    for (_, flow) in quic {
        total += flow.packets;
        attributed += if flow.etw.or(flow.table).is_some() {
            flow.packets
        } else {
            0
        };
    }
    writeln!(
        out,
        "UDP_443_PACKETS total={total} attributed={attributed} pct={:.2}",
        pct(attributed, total)
    )?;
    writeln!(out, "ICMP_PACKETS total={icmp}")?;

    for proto in [Proto::Tcp, Proto::Udp] {
        let mut compared = 0;
        let mut mismatches = Vec::new();
        for (key, flow) in flows.iter().filter(|(key, _)| key.proto == proto) {
            if let (Some((etw, _)), Some((table, _))) = (flow.etw, flow.table) {
                compared += 1;
                if etw != table {
                    mismatches.push(format!(
                        "MISMATCH {}->{}/{proto:?} etw={etw} table={table}",
                        key.local, key.remote
                    ));
                }
            }
        }
        writeln!(
            out,
            "CROSSCHECK proto={proto:?} flows_compared={compared} mismatches={}",
            mismatches.len()
        )?;
        for line in mismatches {
            writeln!(out, "{line}")?;
        }
        // Contraste de volumen que S1 dejó pendiente: envío, recepción y UDP.
        let (mut pcap, mut etw) = (Traffic::default(), Traffic::default());
        for (key, flow) in flows
            .iter()
            .filter(|(key, flow)| key.proto == proto && flow.etw.is_some())
        {
            pcap.rx += flow.payload.rx;
            pcap.tx += flow.payload.tx;
            let bytes = etw_bytes.get(key).copied().unwrap_or_default();
            etw.rx += bytes.rx;
            etw.tx += bytes.tx;
        }
        writeln!(
            out,
            "VOLUME proto={proto:?} rx_pcap={} rx_etw={} tx_pcap={} tx_etw={}",
            pcap.rx, etw.rx, pcap.tx, etw.tx
        )?;
    }

    let mut orphans: Vec<_> = flows
        .iter()
        .filter(|(_, f)| f.etw.is_none() && f.table.is_none())
        .collect();
    orphans.sort_by_key(|(_, flow)| std::cmp::Reverse(flow.packets));
    for (key, flow) in orphans.iter().take(30) {
        let age = flow.first_seen.elapsed().as_secs();
        writeln!(
            out,
            "UNATTRIBUTED {}->{}/{:?} packets={} age_s={age}",
            key.local, key.remote, key.proto, flow.packets
        )?;
    }
    Ok(())
}
