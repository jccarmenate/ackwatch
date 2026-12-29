//! The way to an address: who it goes through, how long each one takes and what is lost.

use std::{
    collections::HashMap,
    io::{self, ErrorKind},
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use controller_protocol::{Hop, Trace};

use crate::{places::Places, runner::lock, system::Probe};

/// As far as Windows looks.
const FARTHEST: usize = 30;

/// What has been measured of a device.
#[derive(Clone, Default)]
struct Tally {
    address: Option<IpAddr>,
    sent: u32,
    answered: u32,
    last: Duration,
    total: Duration,
    worst: Duration,
}

impl Tally {
    fn add(&mut self, answer: Option<(IpAddr, Duration)>) {
        self.sent += 1;
        if let Some((from, took)) = answer {
            self.address = Some(from);
            self.answered += 1;
            self.last = took;
            self.total += took;
            self.worst = self.worst.max(took);
        }
    }
}

/// Measures every `beat` until `tell` says that it is enough.
pub fn trace(
    probe: &Arc<dyn Probe>,
    places: &Places,
    target: &str,
    beat: Duration,
    mut tell: impl FnMut(&Trace) -> bool,
) {
    let mut route = Trace {
        target: target.into(),
        ..Trace::default()
    };
    let Some(to) = find(&**probe, split(target).0) else {
        tell(&route);
        return;
    };
    route.address = Some(to.to_string());
    route.running = true;
    let names = Arc::default();
    let mut hops: Vec<Tally> = Vec::new();
    // shortcut: over IPv6 only the destination is measured, add `Icmp6SendEcho2` if it is missed.
    route.by_port = to.is_ipv6();
    let mut next = Instant::now();
    while tell(&route) {
        thread::sleep(next.saturating_duration_since(Instant::now()));
        let start = Instant::now();
        next = start + beat;
        if !route.by_port {
            route.by_port = !go_through(&**probe, to, &mut hops);
        }
        if route.by_port {
            hops.resize(1, Tally::default());
            let answer = probe.reach(SocketAddr::new(to, 443));
            let took = start.elapsed();
            let there = match answer.map_err(|error| error.kind()) {
                Ok(()) => true,
                Err(ErrorKind::PermissionDenied) => {
                    (route.blocked, route.running) = (true, false);
                    route.hops.clear();
                    tell(&route);
                    return;
                }
                // That it refuses is also an answer.
                Err(kind) => kind == ErrorKind::ConnectionRefused,
            };
            hops[0].add(there.then_some((to, took)));
            hops[0].address = Some(to);
        }
        let atlas = places.atlas();
        let us = |time: Duration| time.as_micros() as u32;
        let hop = |tally: &Tally| {
            let seen = |time| (tally.answered > 0).then_some(us(time));
            Hop {
                address: tally.address.map(|address| address.to_string()),
                name: tally
                    .address
                    .and_then(|address| name(probe, &names, address)),
                place: tally.address.and_then(|address| atlas.of(address)),
                sent: tally.sent,
                lost: tally.sent - tally.answered,
                last_us: seen(tally.last),
                mean_us: seen(tally.total / tally.answered.max(1)),
                worst_us: seen(tally.worst),
            }
        };
        route.hops = hops.iter().map(hop).collect();
    }
}

/// A ping to each device on the way, all at once. `false`: the first ones do not even leave.
fn go_through(probe: &dyn Probe, to: IpAddr, hops: &mut Vec<Tally>) -> bool {
    let IpAddr::V4(to) = to else { return false };
    let first = hops.is_empty();
    if first {
        hops.resize(FARTHEST, Tally::default());
    }
    let answers: Vec<_> = thread::scope(|scope| {
        let asked = (1..=hops.len()).map(|ttl| scope.spawn(move || probe.echo(to, ttl as u8)));
        let asked: Vec<_> = asked.collect();
        let answers = asked.into_iter().map(|answer| answer.join());
        answers
            .map(|answer| answer.unwrap_or_else(|_| Err(io::Error::other("it broke"))))
            .collect()
    });
    if first && answers.iter().all(Result::is_err) {
        return false;
    }
    let answers = answers.into_iter().map(|answer| answer.ok().flatten());
    let mut answers: Vec<_> = answers.collect();
    let end = answers
        .iter()
        .position(|echo| echo.is_some_and(|echo| echo.last));
    // Somebody on the way says that there is none, in place of those behind: they are lost, not gone.
    let cut = end.filter(|end| !first && answers[*end].is_some_and(|echo| echo.from != to));
    if let Some(cut) = cut {
        answers[cut + 1..].fill(None);
    }
    for (tally, answer) in hops.iter_mut().zip(&answers) {
        tally.add(answer.map(|echo| (echo.from.into(), echo.took)));
    }
    let heard = answers.iter().rposition(Option::is_some);
    let length = match (end, heard) {
        _ if cut.is_some() => hops.len(),
        (Some(end), _) => end + 1,
        // One more than those that answer: that it goes on is also to be seen.
        (None, heard) if first => heard.map_or(1, |heard| heard + 2),
        // The way has become longer.
        (None, Some(heard)) => hops.len().max(heard + 2),
        (None, None) => hops.len(),
    };
    hops.resize(length.min(FARTHEST), Tally::default());
    true
}

/// It may take a while: each one is asked once, on the side, and shown when it is known.
fn name(
    probe: &Arc<dyn Probe>,
    names: &Arc<Mutex<HashMap<IpAddr, Option<String>>>>,
    address: IpAddr,
) -> Option<String> {
    let mut known = lock(names);
    if let Some(name) = known.get(&address) {
        return name.clone();
    }
    known.insert(address, None);
    let (probe, names) = (probe.clone(), names.clone());
    thread::spawn(move || {
        let name = probe.name_of(address);
        lock(&names).insert(address, name);
    });
    None
}

/// The machine and what is written as its port, also if an address of the web was pasted.
pub fn split(target: &str) -> (&str, Option<&str>) {
    let target = target.trim();
    let target = target.split_once("://").map_or(target, |(_, rest)| rest);
    let target = target.split(['/', '?', '#']).next().unwrap_or_default();
    if let Some(rest) = target.strip_prefix('[') {
        let (host, rest) = rest.split_once(']').unwrap_or((rest, ""));
        return (host, rest.strip_prefix(':'));
    }
    match target.split_once(':') {
        Some((host, port)) if !port.contains(':') => (host, Some(port)),
        _ => (target, None),
    }
}

fn find(probe: &dyn Probe, host: &str) -> Option<IpAddr> {
    if let Ok(address) = host.parse() {
        return Some(address);
    }
    let all = probe.resolve(host, false).unwrap_or_default();
    let v4 = all.iter().find(|address| address.is_ipv4());
    v4.or(all.first()).copied()
}

#[cfg(test)]
mod tests {
    use super::split;

    #[test]
    fn it_is_understood_however_it_is_written() {
        for (written, expected) in [
            (" example.com ", ("example.com", None)),
            ("https://example.com/a?b", ("example.com", None)),
            ("example.com:8443", ("example.com", Some("8443"))),
            ("1.1.1.1", ("1.1.1.1", None)),
            ("2001:db8::1", ("2001:db8::1", None)),
            ("http://[2001:db8::1]:80/", ("2001:db8::1", Some("80"))),
            ("[2001:db8::1]", ("2001:db8::1", None)),
        ] {
            assert_eq!(split(written), expected);
        }
    }
}
