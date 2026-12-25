//! Where each address is and whose it is, from lists that are downloaded when the user asks. The
//! addresses are looked up here: none of them leaves the machine.

use std::{
    collections::HashMap,
    io::{self, BufRead, ErrorKind},
    net::IpAddr,
    sync::{Arc, Mutex},
    thread,
};

use controller_protocol::{Country, Endpoint, Event, Month, Place};

use crate::{rule::near, runner::lock};

/// Where the lists are kept and where they come from. All of it takes a while but `latest`.
pub trait Maps: Send + Sync {
    /// The month of the newest ones here.
    fn latest(&self) -> Option<Month>;
    fn load(&self, month: Month) -> io::Result<Atlas>;
    /// Brings newer ones than `have`, if there are.
    fn update(&self, have: Option<Month>) -> io::Result<()>;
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

/// The address, if it is out on the Internet.
pub fn far(address: IpAddr) -> Option<IpAddr> {
    let address = address.to_canonical();
    (!near(address) && !address.is_loopback()).then_some(address)
}

#[derive(Default)]
pub struct Atlas {
    countries: List<Country>,
    owners: List<String>,
}

impl Atlas {
    /// `country` gives the names of one from its two letters.
    pub fn read(
        countries: impl BufRead,
        owners: impl BufRead,
        country: impl Fn(&str) -> Option<Country>,
    ) -> io::Result<Self> {
        Ok(Self {
            countries: List::read(countries, country)?,
            owners: List::read(owners, owner)?,
        })
    }

    pub fn of(&self, address: IpAddr) -> Option<Place> {
        let address = far(address)?;
        let place = Place {
            country: self.countries.find(address).cloned(),
            owner: self.owners.find(address).cloned(),
        };
        (place.country.is_some() || place.owner.is_some()).then_some(place)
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
        }
    }

    /// Reads the newest lists here if they are others: this or another copy may have brought them.
    pub fn refresh(self: &Arc<Self>) {
        let latest = self.maps.as_ref().and_then(|maps| maps.latest());
        if latest.is_some() && lock(&self.state).tried != latest {
            self.work(false);
        }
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
                    (state.atlas, state.month) = (Arc::new(atlas), latest);
                    state.problem = None;
                }
                (Ok(()), None) => {}
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::atomic::{AtomicU32, Ordering},
        time::{Duration, Instant},
    };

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
        let (es, en) = (es.into(), en.into());
        Some(Country { es, en })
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

    /// Lists of months that are only numbers.
    #[derive(Default)]
    struct Fake {
        here: AtomicU32,
        there: AtomicU32,
        broken: AtomicU32,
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
