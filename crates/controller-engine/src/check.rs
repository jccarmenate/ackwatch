//! Where the connection fails: the way to the Internet, link by link.

use std::{
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use controller_protocol::{CheckLink, CheckStep, Outcome};

use crate::system::{Adapter, Probe};

/// The page Windows itself uses to know whether there is Internet.
pub const PAGE: &str = "http://www.msftconnecttest.com/connecttest.txt";
const HOST: &str = "www.msftconnecttest.com";
/// Of Cloudflare and Google. Always there, and no name is needed to find them.
const KNOWN: [Ipv4Addr; 2] = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)];
/// The same ones, for whoever has no IPv4.
const KNOWN_V6: [Ipv6Addr; 2] = [
    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
    Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
];

/// Goes through it until something fails. It takes some seconds: each link is told as it is known.
/// Ping is not used, because many machines and networks block it and all the rest works.
pub fn check(probe: &dyn Probe, mut tell: impl FnMut(CheckStep)) {
    use CheckLink::*;
    let mut tell = |link, outcome, detail: String| {
        tell(CheckStep {
            link,
            outcome,
            detail,
        });
    };
    let (fine, failed) = (Outcome::Fine, Outcome::Failed);

    let adapters = probe.adapters().unwrap_or_default();
    let out = adapters.iter().find(|adapter| adapter.default_route);
    let cards = || adapters.iter().filter(|adapter| adapter.physical);
    let best = out.or_else(|| cards().max_by_key(|card| address(card).is_some_and(useful)));
    let Some(adapter) = best else {
        return tell(Adapter, failed, String::new());
    };
    tell(Adapter, fine, adapter.name.clone());

    let own = address(adapter);
    let text = own.map(|address| address.to_string()).unwrap_or_default();
    if !own.is_some_and(useful) {
        return tell(Address, failed, text);
    }
    tell(Address, fine, text);

    if out.is_none() {
        return tell(Router, failed, String::new());
    }
    // A VPN has none of its own: what it sends goes through that of the card.
    // shortcut: a router that is only there over IPv6 is not looked at, add it if they show up.
    let near = std::iter::once(adapter).chain(cards());
    let near = near.map(|adapter| adapter.gateways.iter().filter_map(v4).collect::<Vec<_>>());
    let gateways = near
        .into_iter()
        .find(|all| !all.is_empty())
        .unwrap_or_default();
    let answers = gateways.iter().any(|gateway| probe.is_near(*gateway));
    let known = match own.is_some_and(|own| own.is_ipv6()) {
        true => KNOWN_V6.map(IpAddr::V6),
        false => KNOWN.map(IpAddr::V4),
    };
    // If one answers, the other is not bothered.
    let (mut reaches, mut blocked) = (false, true);
    for address in known {
        match probe.reach(SocketAddr::new(address, 443)) {
            Ok(()) => {
                reaches = true;
                break;
            }
            Err(error) => blocked &= error.kind() == ErrorKind::PermissionDenied,
        }
    }
    if let Some(gateway) = gateways.first() {
        if !answers && !reaches {
            return tell(Router, failed, gateway.to_string());
        }
        tell(Router, fine, gateway.to_string());
    }

    let vpn = match adapter.tunnel {
        true => adapter.name.clone(),
        false => String::new(),
    };
    let servers = adapter.dns.iter().map(IpAddr::to_string);
    let servers = servers.collect::<Vec<_>>().join(", ");
    let named = probe
        .resolve(HOST, true)
        .is_ok_and(|found| !found.is_empty());
    let page = named.then(|| probe.test_page(None).ok()).flatten();
    let proxy = probe.proxies_for(PAGE).ok();
    let proxy = proxy.and_then(|all| all.into_iter().next());
    if let Some(proxy) = &proxy
        && probe.test_page(Some(proxy)).is_ok_and(|right| right)
    {
        // Without it, the way may be closed on purpose.
        tell(Internet, fine, vpn);
        if named {
            tell(Dns, fine, servers);
        }
        return tell(Proxy, fine, proxy.clone());
    }

    if reaches || page == Some(true) {
        tell(Internet, fine, vpn);
    } else if page.is_none() {
        let outcome = if blocked { Outcome::Blocked } else { failed };
        tell(Internet, outcome, vpn);
        // There is no telling which of the two it is.
        if let Some(proxy) = proxy {
            tell(Proxy, failed, proxy);
        }
        return;
    }
    if !named {
        return tell(Dns, failed, servers);
    }
    tell(Dns, fine, servers);
    match page {
        Some(true) => tell(Portal, fine, String::new()),
        Some(false) => return tell(Portal, failed, String::new()),
        None => {} // the web without encryption is closed, which harms nobody
    }
    if let Some(proxy) = proxy {
        tell(Proxy, failed, proxy);
    }
}

fn v4(address: &IpAddr) -> Option<Ipv4Addr> {
    match address {
        IpAddr::V4(address) => Some(*address),
        IpAddr::V6(_) => None,
    }
}

/// The one it uses to go out. If it has none, the one that Windows made up.
fn address(adapter: &Adapter) -> Option<IpAddr> {
    let all = || adapter.addresses.iter().copied();
    let mut good = all().filter(|address| useful(*address));
    // IPv4 first.
    let best = good.clone().find(IpAddr::is_ipv4).or_else(|| good.next());
    best.or_else(|| all().find(IpAddr::is_ipv4))
}

/// Not one of those that Windows makes up when nobody gives it any.
fn useful(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => !address.is_link_local() && !address.is_unspecified(),
        IpAddr::V6(address) => !address.is_unicast_link_local() && !address.is_unspecified(),
    }
}
