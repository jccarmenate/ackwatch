//! Where it fails, and the way to an address, over networks that are made up.

use std::{
    io::{self, ErrorKind},
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use controller_engine::{
    check::{PAGE, check},
    places::Places,
    route::trace,
    source::PacketSource,
    system::{Adapter, Echo, Probe, Socket},
};
use controller_protocol::{
    CaptureMeans,
    CheckLink::{self, Address, Dns, Internet, Portal, Proxy, Router},
    Outcome::{self, *},
    Proto, ProxyProtocol, Trace,
};

const ROUTER: &str = "192.168.1.1";
const DNS: &str = "192.168.1.53";
const PROXY: &str = "http://127.0.0.1:8080/";

/// A home network where everything works, and what to break of it.
struct Net {
    adapters: Vec<Adapter>,
    router: bool,
    /// To the Internet by number.
    out: io::Result<()>,
    names: bool,
    /// What answers in place of the test page. `None`: nobody.
    page: Option<bool>,
    proxy: Option<Option<bool>>,
    ping: Ping,
    pings: AtomicU32,
}

#[derive(PartialEq)]
enum Ping {
    Works,
    /// The destination does not answer, though what is before it does.
    Silent,
    /// The second device says there is no way.
    Refused,
    /// The same, only in the second round.
    Cut,
    Forbidden,
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn card(address: &str) -> Adapter {
    Adapter {
        name: "Wi-Fi".into(),
        addresses: vec![ip("fe80::1"), ip(address)],
        physical: true,
        ..Adapter::default()
    }
}

fn home() -> Adapter {
    Adapter {
        gateways: vec![ip("fe80::2"), ip(ROUTER)],
        dns: vec![ip(DNS)],
        default_route: true,
        ..card("192.168.1.10")
    }
}

impl Default for Net {
    fn default() -> Self {
        Self {
            adapters: vec![home()],
            router: true,
            out: Ok(()),
            names: true,
            page: Some(true),
            proxy: None,
            ping: Ping::Works,
            pings: AtomicU32::new(0),
        }
    }
}

fn no(kind: ErrorKind) -> io::Result<()> {
    Err(kind.into())
}

impl Probe for Net {
    fn proxies_for(&self, url: &str) -> io::Result<Vec<String>> {
        assert_eq!(url, PAGE);
        Ok(self.proxy.iter().map(|_| PROXY.into()).collect())
    }
    fn speaks(&self, _: u16) -> Vec<ProxyProtocol> {
        unreachable!()
    }
    fn listen(&self, _: Proto, _: u16) -> io::Result<()> {
        unreachable!()
    }
    fn reserved_urls(&self) -> Vec<String> {
        unreachable!()
    }
    fn sockets(&self) -> io::Result<Vec<Socket>> {
        unreachable!()
    }
    fn close(&self, _: SocketAddrV4, _: SocketAddrV4) -> io::Result<()> {
        unreachable!()
    }
    fn can_capture(&self) -> CaptureMeans {
        unreachable!()
    }
    fn capture(&self, _: &str, _: &str) -> io::Result<Box<dyn PacketSource>> {
        unreachable!()
    }

    fn adapters(&self) -> io::Result<Vec<Adapter>> {
        Ok(self.adapters.clone())
    }
    fn is_near(&self, address: Ipv4Addr) -> bool {
        assert_eq!(IpAddr::V4(address), ip(ROUTER));
        self.router
    }
    fn reach(&self, address: SocketAddr) -> io::Result<()> {
        assert_eq!(address.port(), 443);
        let mut own = self.adapters.iter().flat_map(|adapter| &adapter.addresses);
        let made_up = [ip("fe80::1"), ip("169.254.7.7")];
        if !own.any(|own| own.is_ipv4() == address.is_ipv4() && !made_up.contains(own)) {
            return no(ErrorKind::NetworkUnreachable);
        }
        self.out.as_ref().map(|_| ()).map_err(|e| e.kind().into())
    }
    fn resolve(&self, name: &str, fresh: bool) -> io::Result<Vec<IpAddr>> {
        assert_eq!(fresh, name == "www.msftconnecttest.com");
        match name {
            "nowhere.example" => Ok(vec![]),
            "six.example" => Ok(vec![ip("2001:db8::1")]),
            _ if self.names => Ok(vec![ip("2001:db8::1"), ip("10.0.0.4")]),
            _ => Err(ErrorKind::TimedOut.into()),
        }
    }
    fn test_page(&self, proxy: Option<&str>) -> io::Result<bool> {
        let answer = match proxy {
            Some(proxy) => {
                assert_eq!(proxy, PROXY);
                self.proxy.unwrap()
            }
            None => self.page,
        };
        answer.ok_or(ErrorKind::TimedOut.into())
    }
    /// Three devices, the second one silent, and then the destination: 10.0.0.4.
    fn echo(&self, to: Ipv4Addr, ttl: u8) -> io::Result<Option<Echo>> {
        let before = self.pings.fetch_add(1, Ordering::Relaxed);
        let from = |n, last| {
            Some(Echo {
                from: Ipv4Addr::new(10, 0, 0, n),
                took: Duration::from_millis(n.into()),
                last,
            })
        };
        assert_eq!(to, Ipv4Addr::new(10, 0, 0, 4));
        match (&self.ping, ttl) {
            (Ping::Forbidden, _) => Err(io::Error::other("it cannot get out")),
            (Ping::Refused, 2..) => Ok(from(2, true)),
            // The first round is of 30, and the next ones of 4.
            (Ping::Cut, 2..) if (30..34).contains(&before) => Ok(from(2, true)),
            (_, 2) => Ok(None),
            (_, 1 | 3) => Ok(from(ttl, false)),
            (Ping::Silent, _) => Ok(None),
            _ => Ok(from(4, true)),
        }
    }
    fn name_of(&self, address: IpAddr) -> Option<String> {
        (address == ip("10.0.0.1")).then(|| "router.home".into())
    }
}

fn found(net: &Net) -> Vec<(CheckLink, Outcome, String)> {
    let mut steps = Vec::new();
    check(net, |step| {
        steps.push((step.link, step.outcome, step.detail))
    });
    steps
}

/// What fails, after everything else went well.
#[track_caller]
fn fails(net: Net, fine: &[CheckLink], broken: (CheckLink, Outcome, &str)) {
    let steps = found(&net);
    let (last, before) = steps.split_last().unwrap();
    assert_eq!((last.0, last.1, last.2.as_str()), broken, "{steps:?}");
    let before: Vec<_> = before.iter().map(|(link, ..)| *link).collect();
    assert_eq!(before, fine);
    assert!(steps.iter().filter(|step| step.1 != Fine).count() == 1);
}

#[test]
fn when_all_is_well_it_says_so() {
    let detail = |link, text: &str| (link, Fine, text.to_string());
    let well = [
        detail(CheckLink::Adapter, "Wi-Fi"),
        detail(Address, "192.168.1.10"),
        detail(Router, ROUTER),
        detail(Internet, ""),
        detail(Dns, DNS),
        detail(Portal, ""),
    ];
    assert_eq!(found(&Net::default()), well);
    let proxied = found(&Net {
        proxy: Some(Some(true)),
        ..Net::default()
    });
    assert_eq!(proxied.last().unwrap(), &detail(Proxy, PROXY));
}

#[test]
fn the_six_faults_are_told_apart() {
    let virtual_one = Adapter {
        name: "vEthernet".into(),
        physical: false,
        ..card("172.20.0.1")
    };
    let net = Net {
        adapters: vec![virtual_one.clone()],
        ..Net::default()
    };
    fails(net, &[], (CheckLink::Adapter, Failed, ""));

    let net = Net {
        adapters: vec![virtual_one, card("169.254.7.7")],
        ..Net::default()
    };
    fails(net, &[CheckLink::Adapter], (Address, Failed, "169.254.7.7"));

    let dead = || Net {
        out: no(ErrorKind::TimedOut),
        names: false,
        page: None,
        ..Net::default()
    };
    let near = [CheckLink::Adapter, Address];
    let net = Net {
        router: false,
        ..dead()
    };
    fails(net, &near, (Router, Failed, ROUTER));

    let near = [CheckLink::Adapter, Address, Router];
    fails(dead(), &near, (Internet, Failed, ""));

    let net = Net {
        names: false,
        page: None,
        ..Net::default()
    };
    let near = [CheckLink::Adapter, Address, Router, Internet];
    fails(net, &near, (Dns, Failed, DNS));

    // It lets nothing else out until one signs in.
    let net = Net {
        out: no(ErrorKind::TimedOut),
        page: Some(false),
        ..Net::default()
    };
    let near = [CheckLink::Adapter, Address, Router, Dns];
    fails(net, &near, (Portal, Failed, ""));

    let net = Net {
        proxy: Some(None),
        ..Net::default()
    };
    let near = [CheckLink::Adapter, Address, Router, Internet, Dns, Portal];
    fails(net, &near, (Proxy, Failed, PROXY));
}

#[test]
fn what_works_further_on_clears_what_is_before() {
    let quiet = found(&Net {
        router: false,
        ..Net::default()
    });
    assert_eq!(quiet[2], (Router, Fine, ROUTER.into()));

    // An office where all has to go through the proxy.
    let office = found(&Net {
        out: no(ErrorKind::TimedOut),
        names: false,
        page: None,
        proxy: Some(Some(true)),
        ..Net::default()
    });
    assert!(office.iter().all(|step| step.1 == Fine), "{office:?}");
    assert_eq!(office.last().unwrap().0, Proxy);

    // If it is down, there is no telling which of the two it is.
    let office = found(&Net {
        out: no(ErrorKind::TimedOut),
        page: None,
        proxy: Some(None),
        ..Net::default()
    });
    let broken: Vec<_> = office.iter().filter(|step| step.1 == Failed).collect();
    assert_eq!(broken.len(), 2);
    assert_eq!((broken[0].0, broken[1].0), (Internet, Proxy));
}

#[test]
fn a_firewall_of_this_machine_is_not_a_fault_of_the_network() {
    let net = Net {
        out: no(ErrorKind::PermissionDenied),
        names: true,
        page: None,
        ..Net::default()
    };
    let near = [CheckLink::Adapter, Address, Router];
    fails(net, &near, (Internet, Blocked, ""));
}

#[test]
fn with_a_vpn_the_router_is_that_of_the_card() {
    let vpn = Adapter {
        name: "ExpressVPN".into(),
        tunnel: true,
        physical: false,
        default_route: true,
        dns: vec![ip("10.8.0.1")],
        ..card("10.8.0.2")
    };
    let card = Adapter {
        default_route: false,
        ..home()
    };
    let steps = found(&Net {
        adapters: vec![card, vpn],
        ..Net::default()
    });
    let details: Vec<_> = steps.iter().map(|(.., detail)| detail.as_str()).collect();
    let expected = [
        "ExpressVPN",
        "10.8.0.2",
        ROUTER,
        "ExpressVPN",
        "10.8.0.1",
        "",
    ];
    assert_eq!(details, expected);
}

#[test]
fn a_network_with_only_ipv6_is_well() {
    let own = ip("2001:db8::10");
    let six = |out| Net {
        adapters: vec![Adapter {
            // Windows makes the last one up when nobody gives it any.
            addresses: vec![ip("fe80::1"), own, ip("169.254.7.7")],
            gateways: vec![ip("fe80::2")],
            ..home()
        }],
        out,
        page: None, // it may only be there over IPv4
        ..Net::default()
    };
    let steps = found(&six(Ok(())));
    let links: Vec<_> = steps.iter().map(|(link, ..)| *link).collect();
    assert_eq!(links, [CheckLink::Adapter, Address, Internet, Dns]);
    assert!(steps.iter().all(|step| step.1 == Fine), "{steps:?}");
    assert_eq!(steps[1].2, own.to_string());

    let before = [CheckLink::Adapter, Address];
    let cut = six(no(ErrorKind::TimedOut));
    fails(cut, &before, (Internet, Failed, ""));
    let forbidden = six(no(ErrorKind::PermissionDenied));
    fails(forbidden, &before, (Internet, Blocked, ""));
}

#[test]
fn an_adapter_without_a_way_out_is_not_well() {
    let lost = Adapter {
        gateways: vec![],
        default_route: false,
        ..home()
    };
    let net = Net {
        adapters: vec![lost],
        ..Net::default()
    };
    fails(net, &[CheckLink::Adapter, Address], (Router, Failed, ""));
}

/// What it said each time, for `rounds`.
fn measure(net: Net, target: &str, rounds: usize) -> (Vec<Trace>, u32) {
    let net = Arc::new(net);
    let probe: Arc<dyn Probe> = net.clone();
    let mut told = Vec::new();
    trace(
        &probe,
        &Places::default(),
        target,
        Duration::from_millis(20),
        |route| {
            told.push(route.clone());
            told.len() < rounds
        },
    );
    (told, net.pings.load(Ordering::Relaxed))
}

fn who(route: &Trace) -> Vec<Option<&str>> {
    route
        .hops
        .iter()
        .map(|hop| hop.address.as_deref())
        .collect()
}

#[test]
fn each_device_on_the_way_is_measured() {
    // First it says the address.
    let (told, pings) = measure(Net::default(), "https://web.example:8443/a?b", 4);
    assert_eq!(told[0].address.as_deref(), Some("10.0.0.4"));
    assert!(told[0].hops.is_empty() && told[0].running && !told[0].by_port);
    let last = told.last().unwrap();
    let expected = [Some("10.0.0.1"), None, Some("10.0.0.3"), Some("10.0.0.4")];
    assert_eq!(who(last), expected);
    let counts: Vec<_> = last.hops.iter().map(|hop| (hop.sent, hop.lost)).collect();
    assert_eq!(counts, [(3, 0), (3, 3), (3, 0), (3, 0)]);
    let end = &last.hops[3];
    let times = (end.last_us, end.mean_us, end.worst_us);
    assert_eq!(times, (Some(4000), Some(4000), Some(4000)));
    assert_eq!(last.hops[1].mean_us, None);
    assert_eq!(last.hops[0].name.as_deref(), Some("router.home"));
    // Once it is known how far it is, nothing is sent further.
    assert_eq!(pings, 30 + 4 + 4);
}

#[test]
fn a_destination_that_does_not_answer_ends_in_a_silence() {
    let silent = Net {
        ping: Ping::Silent,
        ..Net::default()
    };
    let (told, _) = measure(silent, "10.0.0.4", 3);
    let expected = [Some("10.0.0.1"), None, Some("10.0.0.3"), None];
    assert_eq!(who(told.last().unwrap()), expected);

    let refused = Net {
        ping: Ping::Refused,
        ..Net::default()
    };
    let (told, _) = measure(refused, "10.0.0.4", 3);
    let expected = [Some("10.0.0.1"), Some("10.0.0.2")];
    assert_eq!(who(told.last().unwrap()), expected);
}

#[test]
fn a_moment_without_a_way_is_lost_and_the_rest_stays() {
    let cut = Net {
        ping: Ping::Cut,
        ..Net::default()
    };
    let (told, _) = measure(cut, "10.0.0.4", 4);
    let last = told.last().unwrap();
    let hop = |n| Some(["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"][n]);
    assert_eq!(who(last), [hop(0), hop(1), hop(2), hop(3)]);
    let counts: Vec<_> = last.hops.iter().map(|hop| (hop.sent, hop.lost)).collect();
    assert_eq!(counts, [(3, 0), (3, 2), (3, 1), (3, 1)]);
}

#[test]
fn if_ping_cannot_get_out_the_destination_is_connected_to() {
    let forbidden = |out| Net {
        ping: Ping::Forbidden,
        out,
        ..Net::default()
    };
    // That it refuses is also an answer.
    for (out, lost) in [
        (Ok(()), 0),
        (no(ErrorKind::ConnectionRefused), 0),
        (no(ErrorKind::TimedOut), 2),
    ] {
        let (told, _) = measure(forbidden(out), "web.example", 3);
        let last = told.last().unwrap();
        assert!(last.by_port);
        assert_eq!(who(last), [Some("10.0.0.4")]);
        assert_eq!((last.hops[0].sent, last.hops[0].lost), (2, lost));
    }
    // shortcut: IPv6 is only measured this way.
    let (told, pings) = measure(Net::default(), "six.example", 2);
    assert!(told[1].by_port);
    assert_eq!((who(&told[1]), pings), (vec![Some("2001:db8::1")], 0));
}

#[test]
fn what_this_machine_does_not_let_out_is_not_lost() {
    let net = Net {
        ping: Ping::Forbidden,
        out: no(ErrorKind::PermissionDenied),
        ..Net::default()
    };
    let (told, _) = measure(net, "10.0.0.4", 9);
    let last = told.last().unwrap();
    assert_eq!((told.len(), last.hops.len()), (2, 0));
    assert!(last.blocked && !last.running);
}

#[test]
fn a_name_that_does_not_exist_ends_at_once() {
    let (told, pings) = measure(Net::default(), "nowhere.example", 9);
    let last = told.last().unwrap();
    assert_eq!((told.len(), pings), (1, 0));
    assert!(last.address.is_none() && !last.running);
}
