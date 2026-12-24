use std::net::SocketAddr;

use controller_engine::{
    flows::{Flow, Flows, MAX_FLOWS},
    system::{Adapter, Socket},
};
use controller_protocol::{ProcessKey, Proto, Scope, TcpState};

const LOCAL: &str = "192.168.1.10:50000";
const REMOTE: &str = "93.184.216.34:443";
const OWNER: ProcessKey = ProcessKey {
    pid: 7,
    started_ms: 1,
};

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn tcp(
    flows: &mut Flows,
    local: &str,
    remote: &str,
    received: bool,
    bytes: u32,
    now: u64,
) -> Scope {
    let (local, remote) = (addr(local), addr(remote));
    flows.traffic(Proto::Tcp, local, remote, Some(OWNER), received, bytes, now)
}

fn socket(
    proto: Proto,
    local: &str,
    remote: Option<&str>,
    state: Option<TcpState>,
    pid: Option<u32>,
) -> Socket {
    Socket {
        proto,
        local: addr(local),
        remote: remote.map(addr),
        state,
        pid,
        opened_ms: None,
    }
}

fn established(pid: Option<u32>, state: TcpState) -> [Socket; 1] {
    [socket(Proto::Tcp, LOCAL, Some(REMOTE), Some(state), pid)]
}

fn owner_of(pid: u32) -> Option<ProcessKey> {
    Some(ProcessKey { pid, started_ms: 1 })
}

fn only(flows: &Flows) -> &Flow {
    let all: Vec<_> = flows.iter().collect();
    assert_eq!(all.len(), 1);
    all[0]
}

#[test]
fn traffic_accumulates_in_one_flow() {
    let mut flows = Flows::default();
    tcp(&mut flows, LOCAL, REMOTE, true, 100, 0);
    tcp(&mut flows, LOCAL, REMOTE, true, 50, 1);
    tcp(&mut flows, LOCAL, REMOTE, false, 30, 2);
    let flow = only(&flows);
    assert_eq!((flow.down_bytes, flow.up_bytes), (150, 30));
    assert_eq!((flow.first_seen_ms, flow.last_seen_ms), (0, 2));
    assert_eq!(flow.owner, Some(OWNER));
}

#[test]
fn mapped_ipv4_is_the_same_flow() {
    let mut flows = Flows::default();
    tcp(
        &mut flows,
        "[::ffff:192.168.1.10]:50000",
        "[::ffff:93.184.216.34]:443",
        true,
        100,
        0,
    );
    flows.reconcile(&established(Some(7), TcpState::Established), owner_of, 0);
    let flow = only(&flows);
    assert_eq!(flow.local, addr(LOCAL));
    assert_eq!(flow.tcp_state, Some(TcpState::Established));
}

#[test]
fn own_address_counts_as_loopback() {
    let mut flows = Flows::default();
    for (local, remote) in [
        ("192.168.1.10:1", "192.168.1.10:2"),
        ("127.0.0.1:1", "127.0.0.1:2"),
        ("[::1]:1", "[::1]:2"),
    ] {
        assert_eq!(tcp(&mut flows, local, remote, true, 1, 0), Scope::Loopback);
    }
    assert_eq!(tcp(&mut flows, LOCAL, REMOTE, true, 1, 0), Scope::Network);
}

#[test]
fn tunnel_adapter_sets_scope() {
    let mut flows = Flows::default();
    let vpn = "10.8.0.2:1";
    assert_eq!(tcp(&mut flows, vpn, REMOTE, true, 1, 0), Scope::Network);
    flows.set_adapters(&[
        Adapter {
            addresses: vec![addr(vpn).ip()],
            tunnel: true,
            ..Adapter::default()
        },
        Adapter {
            addresses: vec![addr(LOCAL).ip()],
            tunnel: false,
            ..Adapter::default()
        },
    ]);
    // Also those seen before the adapter was known.
    assert_eq!(only(&flows).scope, Scope::Tunnel);
    assert_eq!(tcp(&mut flows, vpn, REMOTE, true, 1, 0), Scope::Tunnel);
    assert_eq!(tcp(&mut flows, LOCAL, REMOTE, true, 1, 0), Scope::Network);
}

#[test]
fn time_wait_keeps_owner() {
    let mut flows = Flows::default();
    flows.reconcile(&established(Some(7), TcpState::Established), owner_of, 0);
    // ETW reports the close, but Windows keeps it in the table.
    flows.close(addr(LOCAL), addr(REMOTE), 400);
    assert_eq!(only(&flows).closed_ms, Some(400));
    flows.reconcile(&established(None, TcpState::TimeWait), owner_of, 500);
    let flow = only(&flows);
    assert_eq!(flow.owner, Some(OWNER));
    assert_eq!(
        (flow.tcp_state, flow.closed_ms),
        (Some(TcpState::TimeWait), None)
    );
}

#[test]
fn closed_flow_lingers_then_goes() {
    let mut flows = Flows::default();
    tcp(&mut flows, LOCAL, REMOTE, true, 1, 0);
    flows.close(addr(LOCAL), addr(REMOTE), 10_000);
    flows.expire(11_999);
    assert_eq!(flows.iter().count(), 1);
    flows.expire(12_001);
    assert_eq!(flows.iter().count(), 0);
}

#[test]
fn fresh_etw_flow_survives_reconcile() {
    let mut flows = Flows::default();
    tcp(&mut flows, LOCAL, REMOTE, true, 1, 5_000);
    flows.reconcile(&[], owner_of, 5_500);
    assert_eq!(only(&flows).closed_ms, None);
    flows.reconcile(&[], owner_of, 6_500);
    assert_eq!(only(&flows).closed_ms, Some(6_500));
}

#[test]
fn udp_that_speaks_again_is_not_closed() {
    let mut flows = Flows::default();
    let (local, remote) = (addr(LOCAL), addr(REMOTE));
    flows.traffic(Proto::Udp, local, remote, None, false, 10, 0);
    flows.expire(30_001);
    flows.traffic(Proto::Udp, local, remote, None, false, 10, 30_500);
    flows.expire(40_000);
    let flow = only(&flows);
    assert_eq!((flow.closed_ms, flow.up_bytes), (None, 20));
}

#[test]
fn udp_expires_when_idle() {
    let mut flows = Flows::default();
    flows.traffic(Proto::Udp, addr(LOCAL), addr(REMOTE), None, true, 1, 0);
    flows.expire(30_000);
    assert_eq!(only(&flows).closed_ms, None);
    flows.expire(30_001);
    assert_eq!(only(&flows).closed_ms, Some(30_001));
}

#[test]
fn flow_flood_is_bounded() {
    let mut flows = Flows::default();
    // Old and quiet, but it is an open connection: it does not pay for the flood.
    flows.reconcile(&established(Some(7), TcpState::Established), owner_of, 0);
    let remote = |n: u32| SocketAddr::new(std::net::Ipv4Addr::from(0x0b00_0000 + n).into(), 6881);
    for n in 0..100_000 {
        flows.traffic(
            Proto::Udp,
            addr(LOCAL),
            remote(n),
            Some(OWNER),
            true,
            1,
            n.into(),
        );
        assert!(flows.iter().len() <= MAX_FLOWS);
    }
    assert!(flows.iter().any(|flow| flow.proto == Proto::Tcp));
    assert!(flows.iter().any(|flow| flow.remote == remote(99_999)));
    assert!(!flows.iter().any(|flow| flow.remote == remote(0)));
}

#[test]
fn ports_come_from_listeners() {
    let mut flows = Flows::default();
    let sockets = [
        socket(
            Proto::Tcp,
            "0.0.0.0:445",
            None,
            Some(TcpState::Listen),
            Some(4),
        ),
        socket(Proto::Udp, "0.0.0.0:5353", None, None, Some(7)),
        // Two programs can share a UDP port.
        socket(Proto::Udp, "0.0.0.0:5353", None, None, Some(8)),
    ];
    flows.reconcile(&sockets, owner_of, 0);
    assert_eq!(flows.iter().count(), 0);
    assert_eq!(flows.listening().len(), 3);

    flows.reconcile(&sockets[..2], owner_of, 1_000);
    let closed: Vec<_> = flows
        .listening()
        .iter()
        .filter(|l| l.closed_ms.is_some())
        .collect();
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].owner, owner_of(8));
    flows.expire(3_001);
    assert_eq!(flows.listening().len(), 2);
}

#[test]
fn reused_ports_change_owner() {
    let mut flows = Flows::default();
    flows.reconcile(&established(Some(7), TcpState::Established), owner_of, 0);
    flows.reconcile(&established(Some(8), TcpState::Established), owner_of, 500);
    assert_eq!(only(&flows).owner, owner_of(8));
}
