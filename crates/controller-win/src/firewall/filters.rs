//! Which filters are needed. Only the list: nothing in the system is changed here.

use std::{borrow::Cow, io, net::IpAddr, path::Path};

use controller_engine::{
    firewall::Rules,
    rule::{Order, Range},
};
use controller_protocol::{Decision, Proto};
use windows::{
    Win32::{
        Foundation::{ERROR_UNTRUSTED_MOUNT_POINT, HLOCAL, LocalFree},
        NetworkManagement::{
            IpHelper::ConvertInterfaceAliasToLuid,
            Ndis::NET_LUID_LH,
            WindowsFilteringPlatform::{
                FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD, FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD,
                FwpmFreeMemory0, FwpmGetAppIdFromFileName0,
            },
        },
        Security::{
            Authorization::{
                ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
                SDDL_REVISION_1,
            },
            LookupAccountNameW, PSECURITY_DESCRIPTOR, PSID, SID_NAME_USE,
        },
    },
    core::{GUID, HSTRING, PWSTR},
};

use super::windows_rules::{Program, RULES, Rule, Way};
use crate::folders;

/// From strongest to weakest. Among those of equal weight it does not matter: they do not conflict.
mod weight {
    pub const INTERNAL: u8 = 15;
    pub const SPY: u8 = 14;
    /// The user's own rules, each with its place among them.
    pub const CUSTOM: u8 = 13;
    pub const WINDOWS: u8 = 12;
    pub const BLOCKED: u8 = 10;
    pub const ALLOWED: u8 = 8;
    pub const REST: u8 = 0;
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Action {
    Permit,
    Block,
    /// Not answering that the port is closed.
    Hush,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Condition {
    App(Vec<u8>),
    /// A permission that only the wanted accounts meet.
    User(Vec<u8>),
    Loopback(bool),
    Protocol(u8),
    /// In ICMP, the message type.
    LocalPort(u16, u16),
    RemotePort(u16, u16),
    Remote(IpAddr),
    RemoteRange(IpAddr, IpAddr),
    LocalRange(IpAddr, IpAddr),
    /// The number Windows gives it.
    Adapter(u64),
}

/// Conditions of the same type add up; those of different types are all required.
#[derive(Debug, Clone, PartialEq)]
pub struct Filter {
    pub name: Cow<'static, str>,
    pub layer: GUID,
    pub weight: u8,
    /// Among those of its weight, the lowest goes first.
    pub rank: Option<u32>,
    pub action: Action,
    pub conditions: Vec<Condition>,
    /// Applies from machine start until the Windows filtering service starts.
    pub boot: bool,
    /// What it blocks is reported: allowing the program would fix it.
    pub tells: bool,
}

const CONNECT: [GUID; 2] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
];
const ACCEPT: [GUID; 2] = [
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
];
const DISCARD: [GUID; 2] = [
    FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD,
    FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD,
];

fn filter(name: &'static str, weight: u8, action: Action, conditions: &[Condition]) -> Filter {
    Filter {
        name: name.into(),
        layer: GUID::zeroed(),
        weight,
        rank: None,
        action,
        conditions: conditions.to_vec(),
        boot: false,
        tells: false,
    }
}

/// All the filters. With `only` they affect no other program: it is for the tests.
pub fn all(rules: &Rules, only: Option<&Path>) -> io::Result<Vec<Filter>> {
    let only = only.map(app_id).transpose()?.map(Condition::App);
    let mut filters = Vec::new();
    let mut add = |layers: &[GUID], filter: Filter| {
        for &layer in layers {
            let mut filter = Filter {
                layer,
                ..filter.clone()
            };
            let named = |condition: &Condition| matches!(condition, Condition::App(_));
            if let Some(only) = &only
                && !filter.conditions.iter().any(named)
            {
                filter.conditions.push(only.clone());
            }
            filters.push(filter);
        }
    };
    let every = [CONNECT, ACCEPT].concat();

    let internal = [Condition::Loopback(true)];
    let internal = filter(
        "Inside the machine",
        weight::INTERNAL,
        Action::Permit,
        &internal,
    );
    let mut rest = filter("Block everything else", weight::REST, Action::Block, &[]);
    rest.tells = true;
    for boot in [false, true] {
        let when = |filter: &Filter| Filter {
            boot,
            ..filter.clone()
        };
        add(&every, when(&internal));
        add(&every, when(&rest));
    }
    let neighbours = [Condition::Protocol(58), Condition::LocalPort(133, 137)];
    add(
        &[CONNECT[1], ACCEPT[1]],
        filter(
            "IPv6 neighbors",
            weight::INTERNAL,
            Action::Permit,
            &neighbours,
        ),
    );

    let spies: Vec<_> = spies().map(Condition::Remote).collect();
    for (version, layer) in CONNECT.iter().enumerate() {
        let mut spies = spies.clone();
        spies.retain(|spy| matches!(spy, Condition::Remote(ip) if ip.is_ipv6() == (version == 1)));
        if !spies.is_empty() {
            add(
                &[*layer],
                filter("Windows telemetry", weight::SPY, Action::Block, &spies),
            );
        }
    }

    for app in &rules.apps {
        // It no longer exists, or cannot be read: the others do not pay for it.
        let Ok(id) = app_id(Path::new(&app.path)) else {
            continue;
        };
        let app_filter = match app.decision {
            Decision::Allow => filter(
                "Allowed",
                weight::ALLOWED,
                Action::Permit,
                &[Condition::App(id)],
            ),
            Decision::Block => Filter {
                tells: true,
                ..filter(
                    "Blocked",
                    weight::BLOCKED,
                    Action::Block,
                    &[Condition::App(id)],
                )
            },
        };
        add(&every, app_filter);
    }

    for order in &rules.orders {
        custom(order, &mut add);
    }

    // What has no program, or is not its own, cannot be limited to `only`.
    if only.is_none() {
        let hush = [Condition::Loopback(false)];
        add(
            &DISCARD,
            filter("Stealth", weight::REST, Action::Hush, &hush),
        );
        for rule in &RULES {
            if rules.windows.get(rule.id).copied().unwrap_or(rule.on) {
                windows_rule(rule, &mut add);
            }
        }
    }
    Ok(filters)
}

/// A rule that names something Windows does not know now reaches nobody.
fn custom(order: &Order, add: &mut impl FnMut(&[GUID], Filter)) {
    fn all<T>(
        list: &Option<Vec<T>>,
        find: impl Fn(&T) -> Option<Condition>,
    ) -> Option<Vec<Condition>> {
        let Some(list) = list else {
            return Some(vec![]);
        };
        let mut found: Vec<_> = Vec::new();
        for condition in list.iter().filter_map(find) {
            if !found.contains(&condition) {
                found.push(condition);
            }
        }
        (!found.is_empty()).then_some(found)
    }
    let app = |path: &String| app_id(Path::new(path)).ok().map(Condition::App);
    let port =
        |make: fn(u16, u16) -> Condition| move |&(low, high): &(u16, u16)| Some(make(low, high));
    let adapter = |name: &String| adapter(name).map(Condition::Adapter);
    let who = [
        all(&order.programs, app),
        all(&order.adapters, adapter),
        all(&order.remote_ports, port(Condition::RemotePort)),
        all(&order.local_ports, port(Condition::LocalPort)),
    ];
    let Some(who) = who.into_iter().collect::<Option<Vec<_>>>() else {
        return;
    };
    let mut conditions = who.concat();
    if let Some(users) = &order.users {
        let Ok(users) = accounts(users) else {
            return;
        };
        conditions.push(Condition::User(users));
    }
    let ports = order.remote_ports.is_some() || order.local_ports.is_some();
    let protocols: &[u8] = match order.proto {
        Some(Proto::Tcp) => &[6],
        Some(Proto::Udp) => &[17],
        // In the others, what is looked at as a port is something else.
        None if ports => &[6, 17],
        None => &[],
    };
    conditions.extend(protocols.iter().copied().map(Condition::Protocol));
    let action = match order.decision {
        Decision::Allow => Action::Permit,
        Decision::Block => Action::Block,
    };
    let ways: &[[GUID; 2]] = match order.inbound {
        Some(false) => &[CONNECT],
        Some(true) => &[ACCEPT],
        None => &[CONNECT, ACCEPT],
    };
    for (version, layers) in [(4, 0), (6, 1)] {
        let own = |list: &Option<Vec<Range>>, make: fn(IpAddr, IpAddr) -> Condition| {
            all(list, |&(low, high)| {
                (low.is_ipv4() == (version == 4)).then(|| make(low, high))
            })
        };
        let remote = own(&order.remote, Condition::RemoteRange);
        let local = own(&order.local, Condition::LocalRange);
        let (Some(remote), Some(local)) = (remote, local) else {
            continue;
        };
        let layers: Vec<_> = ways.iter().map(|way| way[layers]).collect();
        let conditions = [conditions.clone(), remote, local].concat();
        let filter = Filter {
            name: order.name.clone().into(),
            rank: Some(order.rank),
            ..filter("", weight::CUSTOM, action, &conditions)
        };
        add(&layers, filter);
    }
}

fn adapter(name: &str) -> Option<u64> {
    let mut luid = NET_LUID_LH::default();
    // SAFETY: both live during the call, and any number is a valid one.
    unsafe {
        let code = ConvertInterfaceAliasToLuid(&HSTRING::from(name), &mut luid);
        code.is_ok().then_some(luid.Value)
    }
}

fn windows_rule(rule: &Rule, add: &mut impl FnMut(&[GUID], Filter)) {
    for part in rule.parts {
        // A Windows without that service or program does not need the rule.
        let Ok(mut who) = who(&part.program) else {
            continue;
        };
        who.extend(part.protocol.map(Condition::Protocol));
        let mut permit = |layers: &[GUID], ports: Vec<Condition>| {
            let conditions = [who.clone(), ports].concat();
            let permit = filter(rule.id, weight::WINDOWS, Action::Permit, &conditions);
            add(layers, permit);
        };
        let ports = part.ports.iter();
        let local: Vec<_> = ports
            .clone()
            .map(|&(low, high)| Condition::LocalPort(low, high))
            .collect();
        let remote: Vec<_> = ports
            .map(|&(low, high)| Condition::RemotePort(low, high))
            .collect();
        match part.way {
            Way::Out => permit(&CONNECT, remote),
            Way::In => permit(&ACCEPT, local),
            Way::Lan => {
                let every = [CONNECT, ACCEPT].concat();
                permit(&every, local);
                if !remote.is_empty() {
                    permit(&every, remote);
                }
            }
        }
    }
}

fn who(program: &Program) -> io::Result<Vec<Condition>> {
    let system = folders::system()?;
    Ok(match program {
        Program::System => vec![Condition::App(app_id(Path::new("System"))?)],
        Program::File(name) => vec![Condition::App(app_id(&system.join(name))?)],
        Program::Service(name) => vec![
            Condition::App(app_id(&system.join("svchost.exe"))?),
            Condition::User(accounts(&[format!(r"NT SERVICE\{name}")])?),
        ],
    })
}

/// The name Windows gives a program in the filters. It fails if it does not exist.
pub fn app_id(path: &Path) -> io::Result<Vec<u8>> {
    if path == Path::new("System") {
        // The kernel is not a file.
        let text = "System\0".encode_utf16();
        return Ok(text.flat_map(u16::to_le_bytes).collect());
    }
    let ask = |path: &Path| {
        let mut blob = std::ptr::null_mut();
        // SAFETY: if it succeeds, `blob` points to Windows memory that is copied and given back.
        unsafe {
            super::check(FwpmGetAppIdFromFileName0(&HSTRING::from(path), &mut blob))?;
            let id = std::slice::from_raw_parts((*blob).data, (*blob).size as usize).to_vec();
            FwpmFreeMemory0((&raw mut blob).cast());
            Ok(id)
        }
    };
    ask(path).or_else(|error: io::Error| match error.raw_os_error() {
        Some(code) if code == ERROR_UNTRUSTED_MOUNT_POINT.0 as i32 => ask(&folders::real(path)),
        _ => Err(error),
    })
}

/// A permission met only by these accounts. A service has its own: `NT SERVICE\name`.
pub fn accounts(names: &[String]) -> io::Result<Vec<u8>> {
    let mut rule = String::from("O:SYG:SYD:");
    for name in names {
        rule += &format!("(A;;CC;;;{})", sid(name)?);
    }
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    let mut len = 0;
    // SAFETY: what Windows allocates is copied and given back.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &HSTRING::from(rule),
            SDDL_REVISION_1,
            &mut descriptor,
            Some(&mut len),
        )?;
        let bytes = std::slice::from_raw_parts(descriptor.0.cast::<u8>(), len as usize).to_vec();
        LocalFree(Some(HLOCAL(descriptor.0)));
        Ok(bytes)
    }
}

fn sid(name: &str) -> io::Result<String> {
    let account = HSTRING::from(name);
    let mut sid = [0_u8; 68];
    let mut domain = [0_u16; 256];
    let (mut sid_len, mut domain_len) = (sid.len() as u32, domain.len() as u32);
    let mut kind = SID_NAME_USE::default();
    // SAFETY: each buffer goes with its size, and what Windows allocates is copied and given back.
    unsafe {
        let sid = PSID(sid.as_mut_ptr().cast());
        let domain = Some(PWSTR(domain.as_mut_ptr()));
        LookupAccountNameW(
            None,
            &account,
            Some(sid),
            &mut sid_len,
            domain,
            &mut domain_len,
            &mut kind,
        )?;
        let mut text = PWSTR::null();
        ConvertSidToStringSidW(sid, &mut text)?;
        let sid = text.display().to_string();
        LocalFree(Some(HLOCAL(text.0.cast())));
        Ok(sid)
    }
}

/// Where Windows sends usage data, according to WindowsSpyBlocker.
pub fn spies() -> impl Iterator<Item = IpAddr> {
    let lines = include_str!("spy.txt").lines().map(str::trim);
    let lines = lines.filter(|line| !line.is_empty() && !line.starts_with('#'));
    lines.map(|line| line.parse().expect("a test reads the whole list"))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn names(rules: &Rules) -> BTreeSet<String> {
        let filters = all(rules, None).unwrap();
        filters
            .iter()
            .map(|filter| filter.name.to_string())
            .collect()
    }

    #[test]
    fn the_whole_spy_list_is_read() {
        assert_eq!(spies().count(), 167);
        assert!(spies().all(|ip| !ip.is_loopback() && !ip.is_unspecified()));
    }

    #[test]
    fn windows_rules_come_as_in_simplewall() {
        let on: Vec<_> = RULES
            .iter()
            .filter(|rule| rule.on)
            .map(|rule| rule.id)
            .collect();
        let expected = "dns dhcp igmp llmnr mdns netbios ntp ssdp upnp ws_discovery ncsi \
                        certificates lsass kms";
        assert_eq!(on.join(" "), expected);
        let names = names(&Rules::default());
        assert!(on.iter().all(|id| names.contains(*id)), "{names:?}");
        assert!(!names.contains("smb") && !names.contains("rdp"));
    }

    #[test]
    fn a_windows_rule_can_be_turned_on_or_off() {
        let mut rules = Rules::default();
        rules.windows.insert("dns".into(), false);
        rules.windows.insert("smb".into(), true);
        let names = names(&rules);
        assert!(!names.contains("dns") && names.contains("smb"));
    }

    #[test]
    fn a_program_that_is_gone_does_not_stop_the_others() {
        let mut rules = Rules::default();
        let own = std::env::current_exe().unwrap();
        rules.decide(r"C:\does\not\exist.exe", Decision::Allow, None);
        rules.decide(own.to_str().unwrap(), Decision::Allow, None);
        let filters = all(&rules, None).unwrap();
        let allowed = filters.iter().filter(|filter| filter.name == "Allowed");
        assert_eq!(allowed.count(), 4, "inbound and outbound, IPv4 and IPv6");
    }

    fn order() -> Order {
        Order {
            rank: 3,
            name: "Mine".into(),
            decision: Decision::Block,
            inbound: None,
            proto: None,
            programs: None,
            remote: None,
            remote_ports: None,
            local: None,
            local_ports: None,
            adapters: None,
            users: None,
        }
    }

    fn mine(order: Order) -> Vec<Filter> {
        let rules = Rules {
            orders: vec![order],
            ..Rules::default()
        };
        let mut filters = all(&rules, None).unwrap();
        filters.retain(|filter| filter.weight == weight::CUSTOM);
        filters
    }

    #[test]
    fn an_own_rule_goes_to_its_layers_with_its_conditions() {
        let range = |text| controller_engine::rule::range(text).unwrap();
        let (four, six) = (range("10.0.0.0/8"), range("fe80::/10"));
        let filters = mine(Order {
            inbound: Some(false),
            remote: Some(vec![four, six]),
            remote_ports: Some(vec![(443, 443)]),
            ..order()
        });
        let found: Vec<_> = filters
            .iter()
            .map(|filter| (filter.layer, filter.conditions.clone(), filter.rank))
            .collect();
        let expected = |layer, (low, high)| {
            let conditions = vec![
                Condition::RemotePort(443, 443),
                Condition::Protocol(6),
                Condition::Protocol(17),
                Condition::RemoteRange(low, high),
            ];
            (layer, conditions, Some(3))
        };
        assert_eq!(
            found,
            [expected(CONNECT[0], four), expected(CONNECT[1], six)]
        );
        assert_eq!(mine(order()).len(), 4, "both ways, IPv4 and IPv6");
        let four = mine(Order {
            remote: Some(vec![four]),
            ..order()
        });
        assert_eq!(four.len(), 2, "with no IPv6 address, nothing there");
    }

    /// Without its condition it would apply to everyone.
    #[test]
    fn an_own_rule_for_something_missing_is_not_put() {
        let gone = |edit: &dyn Fn(&mut Order)| {
            let mut order = order();
            edit(&mut order);
            mine(order).is_empty()
        };
        let texts = |text: &str| Some(vec![text.to_string()]);
        assert!(gone(
            &|order| order.programs = texts(r"C:\does\not\exist.exe")
        ));
        assert!(gone(&|order| order.adapters = texts("No such adapter")));
        assert!(gone(&|order| order.users = texts("no such account")));
        assert!(!gone(&|order| order.users = texts(r"NT SERVICE\Dnscache")));
    }

    #[test]
    fn a_test_run_only_touches_its_own_program() {
        let own = std::env::current_exe().unwrap();
        let id = Condition::App(app_id(&own).unwrap());
        let filters = all(&Rules::default(), Some(&own)).unwrap();
        assert!(filters.iter().all(|filter| filter.conditions.contains(&id)));
    }

    #[test]
    fn only_what_an_answer_would_fix_is_told() {
        let filters = all(&Rules::default(), None).unwrap();
        for filter in &filters {
            assert_eq!(filter.tells, filter.name == "Block everything else");
        }
        let spies = filters.iter().find(|filter| filter.weight == weight::SPY);
        assert_eq!(spies.unwrap().action, Action::Block);
    }
}
