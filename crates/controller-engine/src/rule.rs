//! The user's own rules: what they mean, and whom they reach once what they name is known.

use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
};

use controller_protocol::{CustomRule, Decision, Proto, Reach};
use serde::{Deserialize, Serialize};

use crate::firewall::file_name;

/// Both ends included, of the same version.
pub type Range = (IpAddr, IpAddr);

/// Past this many addresses the older ones are forgotten.
const MAX_SITES: usize = 4_096;

const LAN: [&str; 10] = [
    "0.0.0.0",
    "10.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];
/// Everything else.
const INTERNET: [&str; 9] = [
    "0.0.0.1-9.255.255.255",
    "11.0.0.0-169.253.255.255",
    "169.255.0.0-172.15.255.255",
    "172.32.0.0-192.167.255.255",
    "192.169.0.0-223.255.255.255",
    "240.0.0.0-255.255.255.254",
    "::1-fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    "fe00::-fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    "fec0::-feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
];

/// What is wrong with a rule, and which entry.
#[derive(Debug, Clone, PartialEq)]
pub enum Wrong {
    /// It would apply to everything.
    Empty,
    Remote(String),
    Port(String),
    Hours,
    /// What stays inside the machine is not touched.
    Machine,
}

/// What the rules name and has to be seen first.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Known {
    /// Paths of the programs that some rule reaches by name.
    pub programs: BTreeSet<String>,
    /// The site as the rule writes it, and one of its addresses.
    pub sites: BTreeSet<(String, IpAddr)>,
    /// Name and identifier.
    pub adapters: BTreeSet<(String, String)>,
}

impl Known {
    pub fn learn(&mut self, new: Known) {
        self.programs.extend(new.programs);
        self.sites.extend(new.sites.iter().cloned());
        if self.sites.len() > MAX_SITES {
            self.sites = new.sites;
        }
        if !new.adapters.is_empty() {
            self.adapters = new.adapters;
        }
    }

    /// Without what these rules no longer name.
    pub fn named_by(mut self, rules: &[CustomRule]) -> Self {
        self.programs.retain(|path| {
            let mut entries = rules.iter().flat_map(|rule| &rule.programs);
            entries.any(|entry| is_program(entry, path))
        });
        self.sites
            .retain(|(site, _)| rules.iter().any(|rule| rule.remote.contains(site)));
        self
    }
}

/// A rule with everything it names already found: what the filters need.
/// In every list, `None` is any.
#[derive(Debug, Clone, PartialEq)]
pub struct Order {
    /// Of all those that fit, the lowest decides.
    pub rank: u32,
    pub name: String,
    pub decision: Decision,
    pub inbound: Option<bool>,
    pub proto: Option<Proto>,
    /// Paths.
    pub programs: Option<Vec<String>>,
    pub remote: Option<Vec<Range>>,
    pub remote_ports: Option<Vec<(u16, u16)>>,
    pub local: Option<Vec<Range>>,
    pub local_ports: Option<Vec<(u16, u16)>>,
    pub adapters: Option<Vec<String>>,
    pub users: Option<Vec<String>>,
}

/// `*`: any text. `?`: any letter.
fn like(pattern: &str, text: &str) -> bool {
    let (pattern, text): (Vec<_>, Vec<_>) = (pattern.chars().collect(), text.chars().collect());
    let (mut p, mut t) = (0, 0);
    // Where to go back to if what follows the last `*` does not fit.
    let mut star = None;
    while t < text.len() {
        match pattern.get(p) {
            Some('*') => {
                star = Some((p, t));
                p += 1;
            }
            Some(&letter) if letter == '?' || letter == text[t] => {
                p += 1;
                t += 1;
            }
            _ => {
                let Some((at, from)) = star else {
                    return false;
                };
                star = Some((at, from + 1));
                (p, t) = (at + 1, from + 1);
            }
        }
    }
    pattern[p..].iter().all(|letter| *letter == '*')
}

pub fn range(text: &str) -> Option<Range> {
    let text = text.trim();
    if let Some((low, high)) = text.split_once('-') {
        let (low, high): Range = (low.trim().parse().ok()?, high.trim().parse().ok()?);
        return (low.is_ipv4() == high.is_ipv4() && low <= high).then_some((low, high));
    }
    let Some((ip, bits)) = text.split_once('/') else {
        let ip = text.parse().ok()?;
        return Some((ip, ip));
    };
    let bits: u32 = bits.parse().ok()?;
    match ip.parse().ok()? {
        IpAddr::V4(ip) => {
            let (ip, rest) = (ip.to_bits(), u32::MAX.checked_shr(bits).unwrap_or(0));
            let ends = (
                IpAddr::V4((ip & !rest).into()),
                IpAddr::V4((ip | rest).into()),
            );
            (bits <= 32).then_some(ends)
        }
        IpAddr::V6(ip) => {
            let (ip, rest) = (ip.to_bits(), u128::MAX.checked_shr(bits).unwrap_or(0));
            let ends = (
                IpAddr::V6((ip & !rest).into()),
                IpAddr::V6((ip | rest).into()),
            );
            (bits <= 128).then_some(ends)
        }
    }
}

fn ports(text: &str) -> Option<(u16, u16)> {
    let (low, high) = text.split_once('-').unwrap_or((text, text));
    let (low, high) = (low.trim().parse().ok()?, high.trim().parse().ok()?);
    (0 < low && low <= high).then_some((low, high))
}

/// It could be the name of a site. An address that is badly written has no letters.
fn site(text: &str) -> bool {
    let fits = |letter: char| letter.is_alphanumeric() || "-_.*?".contains(letter);
    text.chars().all(fits) && text.contains(|letter: char| letter.is_alphabetic() || letter == '*')
}

/// `example.com` is also everything under it.
fn is_site(entry: &str, name: &str) -> bool {
    let (entry, name) = (entry.to_lowercase(), name.to_lowercase());
    let name = name.trim_end_matches('.');
    let above = name.strip_suffix(&*entry);
    like(&entry, name) || above.is_some_and(|start| start.ends_with('.'))
}

/// Without a folder, it is the name of the file.
fn is_program(entry: &str, path: &str) -> bool {
    let (entry, path) = (entry.to_lowercase(), path.to_lowercase());
    match entry.contains('\\') {
        true => like(&entry, &path),
        false => like(&entry, file_name(&path)),
    }
}

pub fn within(ranges: &[Range], ip: IpAddr) -> bool {
    // Any IPv4 address goes before any IPv6 one: a range never mixes them.
    ranges.iter().any(|(low, high)| *low <= ip && ip <= *high)
}

fn zone(reach: Reach) -> Vec<Range> {
    let texts: &[&str] = match reach {
        Reach::Internet => &INTERNET,
        Reach::Lan => &LAN,
        Reach::Machine => &[],
    };
    let ranges = texts.iter().map(|text| range(text));
    ranges
        .map(|range| range.expect("a test reads them all"))
        .collect()
}

fn common(some: &[Range], others: &[Range]) -> Vec<Range> {
    let pairs = some
        .iter()
        .flat_map(|one| others.iter().map(move |other| (one, other)));
    let common = pairs.map(|(one, other)| (one.0.max(other.0), one.1.min(other.1)));
    common.filter(|(low, high)| low <= high).collect()
}

/// `None` if the rule does not say; otherwise, those that could be found.
fn found<T>(entries: &[String], find: impl Fn(&String) -> Vec<T>) -> Option<Vec<T>> {
    (!entries.is_empty()).then(|| entries.iter().flat_map(find).collect())
}

pub fn check(rule: &CustomRule) -> Result<(), Wrong> {
    let lists = [
        &rule.programs,
        &rule.remote,
        &rule.remote_ports,
        &rule.local_ports,
        &rule.through,
        &rule.users,
    ];
    let any = rule.proto.is_none() && rule.reach.is_none();
    if any && lists.iter().all(|list| list.is_empty()) {
        return Err(Wrong::Empty);
    }
    if rule.reach == Some(Reach::Machine) {
        return Err(Wrong::Machine);
    }
    let unknown = |text: &&String| range(text).is_none() && !site(text);
    if let Some(text) = rule.remote.iter().find(unknown) {
        return Err(Wrong::Remote(text.clone()));
    }
    let mut written = rule.remote_ports.iter().chain(&rule.local_ports);
    if let Some(text) = written.find(|text| ports(text).is_none()) {
        return Err(Wrong::Port(text.clone()));
    }
    match rule.hours.is_none_or(|hours| hours.valid()) {
        true => Ok(()),
        false => Err(Wrong::Hours),
    }
}

/// Of all there is, what these rules name.
pub fn known<'a>(
    rules: &[CustomRule],
    paths: impl Iterator<Item = &'a str>,
    hosts: impl Iterator<Item = (&'a str, IpAddr)>,
    adapters: impl Iterator<Item = (String, String)>,
) -> Known {
    let mut known = Known::default();
    let programs: BTreeSet<_> = rules.iter().flat_map(|rule| &rule.programs).collect();
    if !programs.is_empty() {
        let named = |path: &&str| programs.iter().any(|entry| is_program(entry, path));
        known.programs = paths.filter(named).map(String::from).collect();
    }
    let remote = rules.iter().flat_map(|rule| &rule.remote);
    let sites: BTreeSet<_> = remote.filter(|text| range(text).is_none()).collect();
    if !sites.is_empty() {
        for (name, ip) in hosts {
            let named = sites.iter().filter(|entry| is_site(entry, name));
            known
                .sites
                .extend(named.map(|entry| (entry.to_string(), ip)));
        }
    }
    if rules.iter().any(|rule| !rule.through.is_empty()) {
        known.adapters = adapters.collect();
    }
    known
}

/// Those in force at that time. One that names something nobody has seen yet reaches nobody.
pub fn orders(rules: &[CustomRule], known: &Known, (day, minute): (usize, u16)) -> Vec<Order> {
    let mut orders = Vec::new();
    for (rank, rule) in rules.iter().enumerate() {
        if !rule.on || rule.hours.is_some_and(|hours| !hours.covers(day, minute)) {
            continue;
        }
        let programs = found(&rule.programs, |entry| {
            // A whole path needs no looking for.
            if entry.contains('\\') && !entry.contains(['*', '?']) {
                return vec![entry.clone()];
            }
            let seen = known.programs.iter();
            seen.filter(|path| is_program(entry, path))
                .cloned()
                .collect()
        });
        let mut remote = found(&rule.remote, |entry| match range(entry) {
            Some(range) => vec![range],
            None => {
                let own = known.sites.iter().filter(|(site, _)| site == entry);
                own.map(|(_, ip)| (*ip, *ip)).collect()
            }
        });
        if let Some(zone) = rule.reach.map(zone) {
            remote = Some(match remote {
                Some(remote) => common(&remote, &zone),
                None => zone,
            });
        }
        let list = |texts| found(texts, |text| ports(text).into_iter().collect());
        let order = Order {
            rank: rank as u32,
            name: rule.name.clone(),
            decision: rule.decision,
            inbound: rule.inbound,
            proto: rule.proto,
            programs,
            remote,
            remote_ports: list(&rule.remote_ports),
            local: None,
            local_ports: list(&rule.local_ports),
            adapters: None,
            users: (!rule.users.is_empty()).then(|| rule.users.clone()),
        };
        if rule.through.is_empty() {
            orders.push(order);
            continue;
        }
        // An address and an adapter are looked at in different places: one filter for each.
        let ranges = rule.through.iter().filter_map(|text| range(text));
        let present = |name: &&String| {
            let mut names = known.adapters.iter().map(|(name, _)| name);
            range(name).is_none() && names.any(|known| known.eq_ignore_ascii_case(name))
        };
        let adapters = rule.through.iter().filter(present).cloned();
        orders.push(Order {
            local: Some(ranges.collect()),
            ..order.clone()
        });
        orders.push(Order {
            adapters: Some(adapters.collect()),
            ..order
        });
    }
    fn nobody<T>(list: &Option<Vec<T>>) -> bool {
        list.as_ref().is_some_and(Vec::is_empty)
    }
    orders.retain(|order| {
        let paths = nobody(&order.programs) || nobody(&order.adapters);
        !paths && !nobody(&order.remote) && !nobody(&order.local)
    });
    orders
}

impl Order {
    /// What is not known about an attempt, like its account, does not fit.
    pub fn fits(
        &self,
        path: &str,
        proto: Option<Proto>,
        remote: SocketAddr,
        inbound: bool,
    ) -> bool {
        let unknown = self.users.is_some()
            || self.adapters.is_some()
            || self.local.is_some()
            || self.local_ports.is_some();
        let same = |program: &String| program.eq_ignore_ascii_case(path);
        let open = |&(low, high): &(u16, u16)| (low..=high).contains(&remote.port());
        let programs = self.programs.as_ref();
        let ranges = self.remote.as_ref();
        let ports = self.remote_ports.as_ref();
        !unknown
            && self.inbound.is_none_or(|wanted| wanted == inbound)
            && self.proto.is_none_or(|wanted| Some(wanted) == proto)
            && programs.is_none_or(|programs| programs.iter().any(same))
            && ranges.is_none_or(|ranges| within(ranges, remote.ip()))
            && ports.is_none_or(|ports| ports.iter().any(open))
    }
}

/// Whether it is on the local network, or for all of it.
pub fn near(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ip.is_private()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_unspecified()
        }
        IpAddr::V6(ip) => {
            ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.is_multicast()
                || ip.is_unspecified()
        }
    }
}

#[cfg(test)]
mod tests {
    use controller_protocol::Hours;

    use super::*;

    fn texts(texts: &[&str]) -> Vec<String> {
        texts.iter().map(|text| text.to_string()).collect()
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn rule() -> CustomRule {
        CustomRule {
            name: "One".into(),
            on: true,
            decision: Decision::Block,
            inbound: None,
            proto: None,
            reach: None,
            programs: vec![],
            remote: vec![],
            remote_ports: vec![],
            local_ports: vec![],
            through: vec![],
            users: vec![],
            hours: None,
        }
    }

    #[test]
    fn wildcards() {
        for (pattern, text, fits) in [
            ("*.exe", "a.exe", true),
            ("a*b*c", "a--b-b-c", true),
            ("a*b*c", "a--b-b-", false),
            ("?.exe", ".exe", false),
            ("?.exe", "a.exe", true),
            ("*", "", true),
            ("", "a", false),
            ("a", "ab", false),
        ] {
            assert_eq!(like(pattern, text), fits, "{pattern} {text}");
        }
    }

    #[test]
    fn addresses_as_they_are_written() {
        const ALL: &str = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
        for (text, ends) in [
            ("1.2.3.4", Some(("1.2.3.4", "1.2.3.4"))),
            ("10.1.2.3/8", Some(("10.0.0.0", "10.255.255.255"))),
            ("0.0.0.0/0", Some(("0.0.0.0", "255.255.255.255"))),
            ("1.2.3.4/32", Some(("1.2.3.4", "1.2.3.4"))),
            ("1.2.3.4 - 1.2.3.9", Some(("1.2.3.4", "1.2.3.9"))),
            ("2001:db8::/126", Some(("2001:db8::", "2001:db8::3"))),
            ("::/0", Some(("::", ALL))),
            ("1.2.3.9-1.2.3.4", None),
            ("1.2.3.4-::1", None),
            ("1.2.3.4/33", None),
            ("::/129", None),
            ("1.2.3", None),
            ("example.com", None),
        ] {
            let ends = ends.map(|(low, high)| (ip(low), ip(high)));
            assert_eq!(range(text), ends, "{text}");
        }
    }

    #[test]
    fn the_two_zones_share_nothing_and_leave_nothing_out() {
        let (lan, internet) = (zone(Reach::Lan), zone(Reach::Internet));
        for (low, high) in lan.iter().chain(&internet) {
            for ip in [*low, *high] {
                let expected = (near(ip), !near(ip));
                assert_eq!((within(&lan, ip), within(&internet, ip)), expected, "{ip}");
            }
        }
        assert!(common(&lan, &internet).is_empty());
        let size = |(low, high): &Range| match (low, high) {
            (IpAddr::V4(low), IpAddr::V4(high)) => u64::from(high.to_bits() - low.to_bits()) + 1,
            _ => 0,
        };
        let sizes = lan.iter().chain(&internet).map(size);
        assert_eq!(sizes.sum::<u64>(), 1 << 32);
    }

    #[test]
    fn what_cannot_be_understood_is_told() {
        let checked = |edit: &dyn Fn(&mut CustomRule)| {
            let mut rule = rule();
            edit(&mut rule);
            check(&rule)
        };
        assert_eq!(checked(&|_| {}), Err(Wrong::Empty));
        assert_eq!(checked(&|rule| rule.reach = Some(Reach::Lan)), Ok(()));
        let machine = checked(&|rule| rule.reach = Some(Reach::Machine));
        assert_eq!(machine, Err(Wrong::Machine));
        for good in ["example.com", "*.example.com", "10.0.0.0/8", "ñandú.es"] {
            let checked = checked(&|rule| rule.remote = texts(&[good]));
            assert_eq!(checked, Ok(()), "{good}");
        }
        for bad in ["1.2.3", "10.0.0.0/33", "a b", "http://example.com", ""] {
            let wrong = checked(&|rule| rule.remote = texts(&["1.2.3.4", bad]));
            assert_eq!(wrong, Err(Wrong::Remote(bad.into())));
        }
        for bad in ["0", "70000", "9-8", "http", "1-2-3", ""] {
            let wrong = checked(&|rule| rule.local_ports = texts(&["80", bad]));
            assert_eq!(wrong, Err(Wrong::Port(bad.into())));
        }
        let never = Hours {
            days: [false; 7],
            from: 0,
            to: 60,
        };
        let wrong = checked(&|rule| {
            rule.proto = Some(Proto::Udp);
            rule.hours = Some(never);
        });
        assert_eq!(wrong, Err(Wrong::Hours));
    }

    #[test]
    fn a_name_reaches_what_has_been_seen_with_it() {
        let rules = [CustomRule {
            programs: texts(&["chrome.exe", r"D:\Games\*", r"C:\new.exe"]),
            remote: texts(&["example.com", "1.1.1.1"]),
            ..rule()
        }];
        let paths = [r"C:\Chrome\Chrome.exe", r"D:\games\a\b.exe", r"C:\curl.exe"];
        let hosts = [
            ("example.com", ip("5.5.5.5")),
            ("WWW.example.com.", ip("::5")),
            ("badexample.com", ip("6.6.6.6")),
        ];
        let adapters = [("Wi-Fi".into(), "1".into())];
        let known = known(
            &rules,
            paths.into_iter(),
            hosts.into_iter(),
            adapters.into_iter(),
        );
        assert!(known.adapters.is_empty(), "no rule needs them");
        let orders = orders(&rules, &known, (0, 0));
        let [order] = &orders[..] else {
            panic!("{orders:?}");
        };
        let expected = texts(&[paths[0], paths[1], r"C:\new.exe"]);
        assert_eq!(order.programs, Some(expected));
        let mut remote = order.remote.clone().unwrap();
        remote.sort();
        let expected = ["1.1.1.1", "5.5.5.5", "::5"].map(|text| (ip(text), ip(text)));
        assert_eq!(remote, expected);
    }

    #[test]
    fn what_nobody_has_seen_reaches_nobody() {
        for edit in [
            |rule: &mut CustomRule| rule.programs = texts(&["chrome.exe"]),
            |rule: &mut CustomRule| rule.remote = texts(&["example.com"]),
            |rule: &mut CustomRule| rule.through = texts(&["Wi-Fi"]),
        ] {
            let mut rule = rule();
            edit(&mut rule);
            assert_eq!(orders(&[rule], &Known::default(), (0, 0)), []);
        }
    }

    #[test]
    fn the_zone_narrows_the_destination() {
        let rules = [CustomRule {
            remote: texts(&["10.0.0.0-11.0.0.5"]),
            reach: Some(Reach::Internet),
            ..rule()
        }];
        let orders = orders(&rules, &Known::default(), (0, 0));
        assert_eq!(
            orders[0].remote,
            Some(vec![range("11.0.0.0-11.0.0.5").unwrap()])
        );
    }

    #[test]
    fn through_an_adapter_or_an_address() {
        let rules = [CustomRule {
            through: texts(&["192.168.1.10", "wi-fi", "Gone"]),
            ..rule()
        }];
        let mut known = Known::default();
        known.adapters.insert(("Wi-Fi".into(), "1".into()));
        let orders = orders(&rules, &known, (0, 0));
        let found = orders
            .into_iter()
            .map(|order| (order.local, order.adapters));
        let local = vec![range("192.168.1.10").unwrap()];
        let expected = [(Some(local), None), (None, Some(texts(&["wi-fi"])))];
        assert_eq!(found.collect::<Vec<_>>(), expected);
    }

    #[test]
    fn off_or_out_of_its_hours_it_does_not_count() {
        let morning = Hours {
            days: [true; 7],
            from: 8 * 60,
            to: 9 * 60,
        };
        let lan = CustomRule {
            reach: Some(Reach::Lan),
            ..rule()
        };
        let mut rules = [lan.clone(), lan];
        (rules[0].on, rules[1].hours) = (false, Some(morning));
        let ranks = |minute| {
            let orders = orders(&rules, &Known::default(), (0, minute));
            orders.iter().map(|order| order.rank).collect::<Vec<_>>()
        };
        assert_eq!((ranks(8 * 60), ranks(9 * 60)), (vec![1], vec![]));
    }

    #[test]
    fn sites_do_not_pile_up_forever() {
        let site = |n: u32| ("a.com".to_string(), IpAddr::V4(n.into()));
        let mut known = Known::default();
        for n in 0..5_000 {
            known.learn(Known {
                sites: BTreeSet::from([site(n)]),
                ..Known::default()
            });
        }
        assert!(known.sites.len() < MAX_SITES && known.sites.contains(&site(4_999)));

        // Those already known do not count twice.
        let many = |n: u32| Known {
            sites: (0..n).map(site).collect(),
            ..Known::default()
        };
        let mut known = many(2_100);
        known.learn(many(2_000));
        assert_eq!(known.sites.len(), 2_100);
    }
}
