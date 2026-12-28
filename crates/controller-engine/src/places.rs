//! Where each address is, whose it is and whether its network has a bad name, from lists that are
//! downloaded when the user asks. The addresses are looked up here: none of them leaves the machine.

use std::{
    cmp::Reverse,
    collections::HashMap,
    io::{self, BufRead, ErrorKind},
    net::IpAddr,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use controller_protocol::{Country, Endpoint, Event, ListedStatus, Month, Place};
use serde::Deserialize;

use crate::{
    journal::{Code, LOCAL, code},
    rule::{near, range},
    runner::lock,
};

/// How often the list of networks with a bad name is brought again. Whoever makes it blocks those
/// who ask for more.
const RENEWED: Duration = Duration::from_secs(24 * 60 * 60);
/// If it could not be brought, how long until the next time.
const RETRIED: Duration = Duration::from_secs(60 * 60);

/// Where the lists are kept and where they come from. What brings or loads them takes a while, but
/// `load_listed` little.
pub trait Maps: Send + Sync {
    /// The month of the newest ones here.
    fn latest(&self) -> Option<Month>;
    fn load(&self, month: Month) -> io::Result<Atlas>;
    /// Brings newer ones than `have`, if there are.
    fn update(&self, have: Option<Month>) -> io::Result<()>;
    /// When the list of networks with a bad name was brought. `None`: it is not wanted.
    fn listed(&self) -> Option<SystemTime>;
    fn load_listed(&self) -> io::Result<Listed>;
    /// Brings the one there is now. From then on it is wanted.
    fn update_listed(&self) -> io::Result<()>;
    fn remove_listed(&self) -> io::Result<()>;
}

/// From each start to the next one, the same name. 0: there is none.
struct Track<T> {
    starts: Vec<T>,
    names: Vec<u32>,
    /// Right after the last one. `None`: there is nothing left.
    next: Option<u128>,
}

impl<T: Copy + Ord + TryFrom<u128>> Track<T> {
    fn new() -> Self {
        Self {
            starts: Vec::new(),
            names: Vec::new(),
            next: Some(0),
        }
    }

    /// They have to come in order. `None`: they do not.
    fn add(&mut self, first: u128, last: u128, name: u32) -> Option<()> {
        let next = self.next.filter(|next| *next <= first && first <= last)?;
        if next < first {
            self.start(next, 0)?;
        }
        self.start(first, name)?;
        self.next = last.checked_add(1);
        Some(())
    }

    fn start(&mut self, at: u128, name: u32) -> Option<()> {
        if self.names.last() != Some(&name) {
            self.starts.push(T::try_from(at).ok()?);
            self.names.push(name);
        }
        Some(())
    }

    fn end(&mut self) {
        if let Some(next) = self.next {
            let _ = self.start(next, 0); // past the last address there is nothing to say
        }
        self.starts.shrink_to_fit();
        self.names.shrink_to_fit();
    }

    fn find(&self, at: T) -> u32 {
        let after = self.starts.partition_point(|start| *start <= at);
        after.checked_sub(1).map_or(0, |n| self.names[n])
    }
}

/// A list of ranges, each with its name.
struct List<N> {
    v4: Track<u32>,
    v6: Track<u128>,
    names: Vec<N>,
}

impl<N> Default for List<N> {
    fn default() -> Self {
        Self {
            v4: Track::new(),
            v6: Track::new(),
            names: Vec::new(),
        }
    }
}

impl<N> List<N> {
    /// Each line, `first,last,` and what `name` understands. What it does not is left without one.
    fn read(mut lines: impl BufRead, name: impl Fn(&str) -> Option<N>) -> io::Result<Self> {
        let mut list = Self::default();
        let mut known: HashMap<String, u32> = HashMap::new();
        let mut line = String::new();
        while lines.read_line(&mut line)? > 0 {
            list.line(line.trim_end(), &mut known, &name)
                .ok_or(ErrorKind::InvalidData)?;
            line.clear();
        }
        if list.names.is_empty() {
            return Err(ErrorKind::InvalidData.into());
        }
        list.v4.end();
        list.v6.end();
        Ok(list)
    }

    fn line(
        &mut self,
        line: &str,
        known: &mut HashMap<String, u32>,
        name: impl Fn(&str) -> Option<N>,
    ) -> Option<()> {
        let mut parts = line.splitn(3, ',');
        let first: IpAddr = parts.next()?.parse().ok()?;
        let last: IpAddr = parts.next()?.parse().ok()?;
        let rest = parts.next()?;
        let name = match known.get(rest) {
            Some(name) => *name,
            None => {
                let new = name(rest).map(|name| {
                    self.names.push(name);
                    self.names.len() as u32
                });
                let new = new.unwrap_or(0);
                known.insert(rest.into(), new);
                new
            }
        };
        self.add(first, last, name)
    }

    /// The name goes by its place in `names`, from 1.
    fn add(&mut self, first: IpAddr, last: IpAddr, name: u32) -> Option<()> {
        match (first, last) {
            (IpAddr::V4(first), IpAddr::V4(last)) => {
                let (first, last) = (first.to_bits().into(), last.to_bits().into());
                self.v4.add(first, last, name)
            }
            (IpAddr::V6(first), IpAddr::V6(last)) => {
                self.v6.add(first.to_bits(), last.to_bits(), name)
            }
            _ => None,
        }
    }

    fn find(&self, address: IpAddr) -> Option<&N> {
        let name = match address {
            IpAddr::V4(address) => self.v4.find(address.to_bits()),
            IpAddr::V6(address) => self.v6.find(address.to_bits()),
        };
        self.names.get((name as usize).checked_sub(1)?)
    }
}

/// `13335,"Cloudflare, Inc."`
fn owner(text: &str) -> Option<String> {
    let (_, name) = text.split_once(',')?;
    let quoted = name
        .strip_prefix('"')
        .and_then(|name| name.strip_suffix('"'));
    let name = quoted.map_or_else(|| name.into(), |name| name.replace("\"\"", "\""));
    Some(name).filter(|name| !name.is_empty())
}

/// The networks with a bad name, as they are written.
#[derive(Default)]
pub struct Listed(List<String>);

impl Listed {
    /// The DROP list by Spamhaus, as it comes: a network in each line and, after those of each
    /// version, how many there are.
    pub fn read(text: impl BufRead) -> io::Result<Self> {
        #[derive(Deserialize)]
        struct Line {
            cidr: Option<String>,
            records: Option<usize>,
        }
        let mut networks = Vec::new();
        let mut counted = 0;
        for line in text.lines() {
            let line: Line = serde_json::from_str(&line?)?;
            match (line.cidr, line.records) {
                (Some(name), _) => {
                    let (first, last) = range(&name).ok_or(ErrorKind::InvalidData)?;
                    networks.push((first, Reverse(last), name));
                }
                (None, Some(records)) if counted + records == networks.len() => {
                    counted = networks.len();
                }
                _ => return Err(ErrorKind::InvalidData.into()),
            }
        }
        if networks.is_empty() || counted < networks.len() {
            return Err(ErrorKind::InvalidData.into()); // cut short
        }
        networks.sort();
        let mut list = List::default();
        for (first, Reverse(last), name) in networks {
            list.names.push(name);
            // One inside another is left out: it is already there.
            let _ = list.add(first, last, list.names.len() as u32);
        }
        list.v4.end();
        list.v6.end();
        Ok(Self(list))
    }
}

/// The address, if it is out on the Internet.
pub fn far(address: IpAddr) -> Option<IpAddr> {
    let address = address.to_canonical();
    (!near(address) && !address.is_loopback()).then_some(address)
}

#[derive(Clone, Default)]
pub struct Atlas {
    countries: Arc<List<Country>>,
    owners: Arc<List<String>>,
    listed: Arc<Listed>,
}

impl Atlas {
    /// `country` gives the names of one from its two letters.
    pub fn read(
        countries: impl BufRead,
        owners: impl BufRead,
        country: impl Fn(&str) -> Option<Country>,
    ) -> io::Result<Self> {
        Ok(Self {
            countries: Arc::new(List::read(countries, country)?),
            owners: Arc::new(List::read(owners, owner)?),
            listed: Arc::default(),
        })
    }

    pub fn with(self, listed: Listed) -> Self {
        Self {
            listed: Arc::new(listed),
            ..self
        }
    }

    pub fn countries(&self) -> &[Country] {
        &self.countries.names
    }

    pub fn country(&self, address: IpAddr) -> Option<&Country> {
        self.countries.find(far(address)?)
    }

    /// What the history keeps of where it is.
    pub fn code(&self, address: IpAddr) -> Option<Code> {
        match far(address) {
            _ if self.countries().is_empty() => None,
            Some(_) => code(&self.country(address)?.code),
            None => Some(LOCAL),
        }
    }

    /// The network it is in, if it has a bad name.
    pub fn listed(&self, address: IpAddr) -> Option<&str> {
        self.listed.0.find(far(address)?).map(|name| &**name)
    }

    pub fn of(&self, address: IpAddr) -> Option<Place> {
        let place = Place {
            country: self.country(address).cloned(),
            owner: self.owners.find(far(address)?).cloned(),
            listed: self.listed(address).map(Into::into),
        };
        (place != Place::default()).then_some(place)
    }

    pub fn named(&self, end: &Endpoint) -> Option<Place> {
        self.of(end.ip.parse().ok()?)
    }
}

#[derive(Default)]
struct State {
    atlas: Arc<Atlas>,
    /// Of `atlas`.
    month: Option<Month>,
    /// The last one that was to be read, even if it could not.
    tried: Option<Month>,
    working: bool,
    downloading: bool,
    problem: Option<String>,
    /// When the one with the bad names was brought, even if it could not be read.
    listed_at: Option<SystemTime>,
    /// The last time that it was asked for.
    asked: Option<Instant>,
    listed: ListedStatus,
}

/// The lists in use, shared by whoever looks something up.
#[derive(Default)]
pub struct Places {
    maps: Option<Arc<dyn Maps>>,
    state: Mutex<State>,
}

impl Places {
    pub fn new(maps: Option<Arc<dyn Maps>>) -> Self {
        Self {
            maps,
            ..Self::default()
        }
    }

    pub fn atlas(&self) -> Arc<Atlas> {
        lock(&self.state).atlas.clone()
    }

    pub fn status(&self) -> Event {
        let state = lock(&self.state);
        Event::Places {
            month: state.month,
            downloading: state.downloading,
            problem: state.problem.clone(),
            listed: state.listed.clone(),
        }
    }

    /// Reads the newest lists here if they are others: this or another copy may have brought them.
    pub fn refresh(self: &Arc<Self>) {
        let latest = self.maps.as_ref().and_then(|maps| maps.latest());
        if latest.is_some() && lock(&self.state).tried != latest {
            self.work(false);
        }
        self.refresh_listed();
    }

    /// The same with the networks with a bad name, and brings them again when it is time.
    fn refresh_listed(self: &Arc<Self>) {
        let Some(maps) = &self.maps else {
            return;
        };
        let at = maps.listed();
        let mut state = lock(&self.state);
        if state.listed_at != at {
            state.listed_at = at;
            let since = at.and_then(|at| at.duration_since(UNIX_EPOCH).ok());
            state.listed.since_ms = since.map(|since| since.as_millis() as u64);
            match at.map_or(Ok(Listed::default()), |_| maps.load_listed()) {
                Ok(listed) => state.atlas = Arc::new(Atlas::clone(&state.atlas).with(listed)),
                Err(error) => state.listed.problem = Some(error.to_string()),
            }
        }
        // Also if the clock has gone back.
        let old = at.is_some_and(|at| at.elapsed().map_or(true, |age| age >= RENEWED));
        let rested = state.asked.is_none_or(|last| last.elapsed() >= RETRIED);
        drop(state);
        if old && rested {
            self.keep_listed(true);
        }
    }

    /// Brings the networks with a bad name, and from then on once a day, or forgets them.
    pub fn keep_listed(self: &Arc<Self>, on: bool) {
        let Some(maps) = self.maps.clone() else {
            return;
        };
        let mut state = lock(&self.state);
        if state.listed.downloading {
            return; // the window does not offer it meanwhile
        }
        (state.listed.problem, state.listed.protected) = (None, false);
        if !on {
            if let Err(error) = maps.remove_listed() {
                state.listed.protected = error.kind() == ErrorKind::PermissionDenied;
                state.listed.problem = Some(error.to_string());
            }
            drop(state);
            return self.refresh_listed();
        }
        state.listed.downloading = true;
        state.asked = Some(Instant::now());
        drop(state);
        let places = self.clone();
        thread::spawn(move || {
            let brought = maps.update_listed();
            let mut state = lock(&places.state);
            state.listed.downloading = false;
            state.listed.problem = brought.err().map(|error| error.to_string());
            drop(state);
            places.refresh_listed();
        });
    }

    /// Downloads newer ones, if there are.
    pub fn update(self: &Arc<Self>) {
        self.work(true);
    }

    /// On its own thread, and one at a time.
    fn work(self: &Arc<Self>, download: bool) {
        let Some(maps) = self.maps.clone() else {
            return;
        };
        let have = {
            let mut state = lock(&self.state);
            if state.working {
                return;
            }
            (state.working, state.downloading) = (true, download);
            if download {
                state.problem = None;
            }
            state.month
        };
        let places = self.clone();
        thread::spawn(move || {
            let done = match download {
                true => maps.update(have),
                false => Ok(()),
            };
            let latest = maps.latest();
            let new = latest.filter(|_| done.is_ok() && latest != have);
            let read = new.map(|month| maps.load(month));
            let mut state = lock(&places.state);
            (state.working, state.downloading) = (false, false);
            state.tried = latest;
            match (done, read) {
                (Err(error), _) | (_, Some(Err(error))) => state.problem = Some(error.to_string()),
                (Ok(()), Some(Ok(atlas))) => {
                    let listed = state.atlas.listed.clone();
                    (state.atlas, state.month) = (Arc::new(Atlas { listed, ..atlas }), latest);
                    state.problem = None;
                }
                (Ok(()), None) => {}
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    use super::*;

    const COUNTRIES: &str = "0.0.0.0,0.255.255.255,ZZ\n1.0.0.0,1.0.0.255,AU\n1.0.1.0,1.0.1.255,AU\n\
        1.0.2.0,255.255.255.255,DE\n::,1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,ZZ\n\
        2000::,2000::ff,DE\n2000::100,ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,AU\n";
    const OWNERS: &str = "1.0.0.0,1.0.0.255,13335,\"Cloudflare, Inc.\"\r\n\
        1.0.2.0,1.0.2.255,7,\"LLC \"\"HOSTOFF\"\"\"\r\n2000::,2000::1,7,Plain\r\n";

    fn country(code: &str) -> Option<Country> {
        let (es, en) = match code {
            "AU" => ("Australia", "Australia"),
            "DE" => ("Alemania", "Germany"),
            _ => return None,
        };
        let (code, es, en) = (code.into(), es.into(), en.into());
        Some(Country { code, es, en })
    }

    fn atlas() -> io::Result<Atlas> {
        Atlas::read(COUNTRIES.as_bytes(), OWNERS.as_bytes(), country)
    }

    #[test]
    fn each_address_is_in_its_range() {
        let atlas = atlas().unwrap();
        assert_eq!(atlas.countries.v4.starts.len(), 3, "the same one, together");
        for (address, expected, owner) in [
            ("0.255.255.255", None, None),
            ("1.0.0.0", Some("Australia"), Some("Cloudflare, Inc.")),
            ("1.0.0.255", Some("Australia"), Some("Cloudflare, Inc.")),
            ("1.0.1.0", Some("Australia"), None),
            ("1.0.2.7", Some("Germany"), Some("LLC \"HOSTOFF\"")),
            ("1.0.3.0", Some("Germany"), None),
            (
                "::ffff:1.0.0.1",
                Some("Australia"),
                Some("Cloudflare, Inc."),
            ),
            ("2000::1", Some("Germany"), Some("Plain")),
            ("2000::2", Some("Germany"), None),
            ("2a00::", Some("Australia"), None),
            // The list says something of these too, but they are of this network.
            ("192.168.1.1", None, None),
            ("127.0.0.1", None, None),
            ("fe80::1", None, None),
        ] {
            let place = atlas.of(address.parse().unwrap());
            let (found, whose) = place.map_or((None, None), |place| (place.country, place.owner));
            let found = found.map(|country| country.en);
            assert_eq!(found.as_deref(), expected, "{address}");
            assert_eq!(whose.as_deref(), owner, "{address}");
        }
        assert_eq!(Atlas::default().of([1, 0, 0, 1].into()), None);
        let end = |ip: &str| Endpoint {
            ip: ip.into(),
            port: 443,
        };
        let place = atlas.named(&end("1.0.0.1")).unwrap();
        assert_eq!(place.owner.unwrap(), "Cloudflare, Inc.");
        assert_eq!(atlas.named(&end("")), None);
    }

    #[test]
    fn what_is_not_a_list_is_not_taken() {
        for wrong in [
            "",
            "<html>",
            "1.0.0.0,1.0.0.255",
            "1.0.0.9,1.0.0.1,AU",
            "1.0.0.0,2000::,AU",
            "1.0.2.0,1.0.2.255,AU\n1.0.0.0,1.0.0.255,AU",
            "1.0.0.0,1.0.0.255,ZZ",
        ] {
            let read = Atlas::read(wrong.as_bytes(), OWNERS.as_bytes(), country);
            let error = read.err().map(|error| error.kind());
            assert_eq!(error, Some(ErrorKind::InvalidData), "{wrong}");
        }
    }

    const LISTED: &str = r#"{"cidr":"203.0.113.0/24","sblid":"SBL1","rir":"apnic"}
{"cidr":"198.51.100.0/25","sblid":"SBL2","rir":"arin"}
{"cidr":"198.51.100.0/24","sblid":"SBL3","rir":"arin"}
{"type":"metadata","timestamp":1797944204,"size":5738,"records":3,"copyright":"(c)"}
{"cidr":"2001:db8::/32","sblid":"SBL4","rir":"ripencc"}
{"type":"metadata","records":1}
"#;

    #[test]
    fn the_networks_with_a_bad_name_are_known() {
        let listed = || Listed::read(LISTED.as_bytes()).unwrap();
        // Also without the other lists.
        for atlas in [
            Atlas::default().with(listed()),
            atlas().unwrap().with(listed()),
        ] {
            for (address, expected) in [
                ("203.0.112.255", None),
                ("203.0.113.0", Some("203.0.113.0/24")),
                ("::ffff:203.0.113.255", Some("203.0.113.0/24")),
                ("203.0.114.0", None),
                ("198.51.100.1", Some("198.51.100.0/24")),
                ("198.51.100.200", Some("198.51.100.0/24")),
                ("2001:db8:ffff::1", Some("2001:db8::/32")),
                ("2001:db9::", None),
                ("192.168.1.1", None),
            ] {
                let address = address.parse().unwrap();
                assert_eq!(atlas.listed(address), expected, "{address}");
                let place = atlas.of(address).and_then(|place| place.listed);
                assert_eq!(place.as_deref(), expected, "{address}");
            }
        }
        let own = r#"{"cidr":"192.168.0.0/16"}
{"records":1}"#;
        let own = Atlas::default().with(Listed::read(own.as_bytes()).unwrap());
        assert_eq!(own.listed([192, 168, 1, 1].into()), None);
    }

    #[test]
    fn a_cut_list_of_networks_is_not_taken() {
        let lines: Vec<_> = LISTED.lines().collect();
        for wrong in [
            String::new(),
            "<html>".into(),
            "{}".into(),
            r#"{"records":0}"#.into(),
            lines[..2].join("\n"),
            lines[1..].join("\n"),
            lines[..5].join("\n"),
            LISTED.replace("/32", "/320"),
            LISTED[..LISTED.len() - 9].into(),
        ] {
            assert!(Listed::read(wrong.as_bytes()).is_err(), "{wrong}");
        }
    }

    /// Lists of months that are only numbers.
    #[derive(Default)]
    struct Fake {
        here: AtomicU32,
        there: AtomicU32,
        broken: AtomicU32,
        listed: Mutex<Option<SystemTime>>,
        /// How many times it has been brought.
        brought: AtomicU32,
        cut: AtomicBool,
    }

    impl Maps for Fake {
        fn latest(&self) -> Option<Month> {
            let month = self.here.load(Ordering::Relaxed);
            (month > 0).then_some((2026, month))
        }

        fn load(&self, month: Month) -> io::Result<Atlas> {
            match self.broken.load(Ordering::Relaxed) == month.1 {
                true => Err(ErrorKind::InvalidData.into()),
                false => atlas(),
            }
        }

        fn update(&self, have: Option<Month>) -> io::Result<()> {
            let there = self.there.load(Ordering::Relaxed);
            if there == 0 {
                return Err(io::Error::other("no network"));
            }
            if have < Some((2026, there)) {
                self.here.store(there, Ordering::Relaxed);
            }
            Ok(())
        }

        fn listed(&self) -> Option<SystemTime> {
            *lock(&self.listed)
        }

        fn load_listed(&self) -> io::Result<Listed> {
            Listed::read(LISTED.as_bytes())
        }

        fn update_listed(&self) -> io::Result<()> {
            self.brought.fetch_add(1, Ordering::Relaxed);
            if self.cut.load(Ordering::Relaxed) {
                return Err(io::Error::other("no network"));
            }
            *lock(&self.listed) = Some(SystemTime::now());
            Ok(())
        }

        fn remove_listed(&self) -> io::Result<()> {
            if self.cut.load(Ordering::Relaxed) {
                return Err(ErrorKind::PermissionDenied.into());
            }
            *lock(&self.listed) = None;
            Ok(())
        }
    }

    #[test]
    fn the_bad_names_are_brought_once_a_day_while_they_are_wanted() {
        let maps = Arc::new(Fake::default());
        let places = Arc::new(Places::new(Some(maps.clone())));
        let settle = || {
            let start = Instant::now();
            loop {
                let Event::Places { listed, .. } = places.status() else {
                    unreachable!()
                };
                if !listed.downloading {
                    let marks = places.atlas().listed([203, 0, 113, 9].into()).is_some();
                    let brought = maps.brought.load(Ordering::Relaxed);
                    return (listed.since_ms.is_some(), marks, brought, listed.problem);
                }
                assert!(start.elapsed() < Duration::from_secs(10));
                thread::sleep(Duration::from_millis(5));
            }
        };
        let cut = || Some("no network".to_owned());
        places.refresh();
        assert_eq!(settle(), (false, false, 0, None), "nothing by itself");

        maps.cut.store(true, Ordering::Relaxed);
        places.keep_listed(true);
        assert_eq!(settle(), (false, false, 1, cut()));
        maps.cut.store(false, Ordering::Relaxed);
        places.refresh();
        assert_eq!(settle().2, 1, "it was not left on");
        places.keep_listed(true);
        // It is read after it is brought.
        while !settle().1 {}
        assert_eq!(settle(), (true, true, 2, None));
        places.refresh();
        assert_eq!(settle().2, 2);

        // A day goes by, with and without a network.
        let age = |hours: u64| {
            let before = SystemTime::now() - Duration::from_secs(hours * 60 * 60);
            *lock(&maps.listed) = Some(before);
        };
        age(25);
        places.refresh();
        assert_eq!(settle().2, 2, "it has just been asked for");
        lock(&places.state).asked = None;
        maps.cut.store(true, Ordering::Relaxed);
        places.refresh();
        assert_eq!(settle(), (true, true, 3, cut()), "the old one still holds");
        places.refresh();
        assert_eq!(settle().2, 3, "it does not insist");
        lock(&places.state).asked = None;
        maps.cut.store(false, Ordering::Relaxed);
        places.refresh();
        assert_eq!(settle().2, 4);

        // The other lists do not take it away, nor the other way round.
        maps.there.store(3, Ordering::Relaxed);
        places.update();
        wait(&places);
        assert!(settle().1);
        assert!(places.atlas().of([1, 0, 0, 1].into()).is_some());

        let protected = || lock(&places.state).listed.protected;
        maps.cut.store(true, Ordering::Relaxed);
        places.keep_listed(false);
        assert!(settle().1 && protected(), "an administrator brought it");
        maps.cut.store(false, Ordering::Relaxed);
        places.keep_listed(false);
        assert_eq!(settle(), (false, false, 4, None));
        assert!(!protected());
        lock(&places.state).asked = None;
        places.refresh();
        assert_eq!(settle().2, 4, "it is no longer wanted");
        assert!(places.atlas().of([1, 0, 0, 1].into()).is_some());
    }

    fn wait(places: &Places) -> (Option<Month>, Option<String>) {
        let start = Instant::now();
        while lock(&places.state).working {
            assert!(start.elapsed() < Duration::from_secs(10));
            thread::sleep(Duration::from_millis(5));
        }
        match places.status() {
            Event::Places { month, problem, .. } => (month, problem),
            _ => unreachable!(),
        }
    }

    #[test]
    fn they_are_read_when_there_are_new_ones() {
        let maps = Arc::new(Fake::default());
        let places = Arc::new(Places::new(Some(maps.clone())));
        places.refresh();
        assert_eq!(wait(&places), (None, None));
        places.update();
        assert_eq!(wait(&places), (None, Some("no network".into())));

        maps.there.store(3, Ordering::Relaxed);
        places.update();
        assert_eq!(wait(&places), (Some((2026, 3)), None));
        assert!(places.atlas().of([1, 0, 0, 1].into()).is_some());

        // Another copy brings others, but they cannot be read: those there were still hold.
        maps.here.store(4, Ordering::Relaxed);
        maps.broken.store(4, Ordering::Relaxed);
        places.refresh();
        let (month, problem) = wait(&places);
        assert_eq!(month, Some((2026, 3)));
        assert!(problem.is_some());
        places.refresh();
        assert!(!lock(&places.state).working, "it does not insist");

        // Downloading them again is the way out.
        maps.there.store(4, Ordering::Relaxed);
        maps.broken.store(0, Ordering::Relaxed);
        places.update();
        assert_eq!(wait(&places), (Some((2026, 4)), None));
    }
}
