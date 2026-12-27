//! What the firewall of Windows does with whoever comes from the network.

use std::ops::RangeInclusive;

use controller_protocol::{Exposure, Proto};

/// Its rules for what comes in, as far as they are understood.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Inbound {
    /// Those of the networks there are now.
    pub profiles: Vec<Profile>,
    /// Those that are on.
    pub rules: Vec<Rule>,
    /// An organization puts its own, which are not in the list.
    pub managed: bool,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Profile {
    /// Its bit in those of the rules.
    pub id: u32,
    pub on: bool,
    /// What it does with what no rule mentions.
    pub allows: bool,
    /// Nothing comes in, whatever the rules say.
    pub shut: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    /// The bits of the profiles it is for.
    pub profiles: u32,
    pub allows: bool,
    /// `None`: any.
    pub proto: Option<Proto>,
    /// Empty: any.
    pub ports: Vec<RangeInclusive<u16>>,
    /// Its path, or `System`. `None`: any.
    pub program: Option<String>,
    /// The name that is shown. `Some("*")`: any service.
    pub service: Option<String>,
    /// Only for the applications of a package of the Store.
    pub packaged: bool,
    /// From any address.
    pub everywhere: bool,
    /// It also depends on something that is not understood here.
    pub vague: bool,
}

/// Who waits, and where.
pub struct Waiting<'a> {
    pub proto: Proto,
    pub port: u16,
    pub name: &'a str,
    pub path: Option<&'a str>,
    pub services: &'a [String],
}

/// Whether a rule is for somebody.
#[derive(Clone, Copy, PartialEq, PartialOrd)]
enum Fit {
    No,
    Maybe,
    Yes,
}

impl Inbound {
    /// Of a port that listens on the network.
    pub fn exposure(&self, waiting: &Waiting) -> Exposure {
        if self.managed {
            return Exposure::ExposedUnknown;
        }
        let rules = self.rules.iter().map(|rule| (rule, rule.fits(waiting)));
        let rules: Vec<_> = rules.filter(|(_, fit)| *fit != Fit::No).collect();
        let all = self.profiles.iter().map(|profile| through(profile, &rules));
        // shortcut: the most open network counts, also for a port that only waits in another one.
        all.max_by_key(|exposure| match exposure {
            Exposure::ExposedFirewallOff => 4,
            Exposure::Exposed => 3,
            Exposure::ExposedUnknown => 2,
            Exposure::ExposedToSome => 1,
            Exposure::Filtered | Exposure::Local => 0,
        })
        .unwrap_or(Exposure::ExposedUnknown)
    }
}

/// In networks of a kind, with the rules that may be for the port.
fn through(profile: &Profile, rules: &[(&Rule, Fit)]) -> Exposure {
    if !profile.on {
        return Exposure::ExposedFirewallOff;
    }
    if profile.shut {
        return Exposure::Filtered;
    }
    let here = |allows| {
        move |sure: bool, everywhere: bool| {
            rules.iter().any(|(rule, fit)| {
                rule.profiles & profile.id != 0
                    && rule.allows == allows
                    && (*fit == Fit::Yes) == sure
                    && rule.everywhere == everywhere
            })
        }
    };
    let (allowed, forbidden) = (here(true), here(false));
    if forbidden(true, true) {
        return Exposure::Filtered;
    }
    let exposure = if profile.allows || allowed(true, true) {
        Exposure::Exposed
    } else if allowed(false, true) || allowed(false, false) {
        Exposure::ExposedUnknown
    } else if allowed(true, false) {
        Exposure::ExposedToSome
    } else {
        return Exposure::Filtered;
    };
    if forbidden(false, true) || forbidden(false, false) {
        return Exposure::ExposedUnknown;
    }
    match forbidden(true, false) && exposure == Exposure::Exposed {
        true => Exposure::ExposedToSome,
        false => exposure,
    }
}

impl Rule {
    fn fits(&self, waiting: &Waiting) -> Fit {
        let proto = self.proto.is_none_or(|proto| proto == waiting.proto);
        let mut ports = self.ports.iter();
        let port = self.ports.is_empty() || ports.any(|ports| ports.contains(&waiting.port));
        let service = self.service.as_deref().is_none_or(|service| {
            let mut own = waiting.services.iter();
            own.any(|own| service == "*" || same(own, service))
        });
        if !proto || !port || !service {
            return Fit::No;
        }
        let program = match (&self.program, waiting.path) {
            (None, _) => Fit::Yes,
            (Some(program), Some(path)) if same(program, path) => Fit::Yes,
            (Some(_), Some(_)) => Fit::No,
            // The system itself has no path; of others, it is not always known.
            (Some(program), None) if same(program, waiting.name) => Fit::Yes,
            (Some(program), None) => match program.rsplit('\\').next() {
                // It has the service that the rule names.
                Some(name) if same(name, waiting.name) => match self.service.as_deref() {
                    None | Some("*") => Fit::Maybe,
                    Some(_) => Fit::Yes,
                },
                _ => Fit::No,
            },
        };
        // shortcut: which package a program is from is not asked, only whether it is of some.
        let store = |path: &str| {
            let path = path.to_lowercase();
            path.contains(r"\windowsapps\") || path.contains(r"\systemapps\")
        };
        let mut most = if self.vague { Fit::Maybe } else { Fit::Yes };
        if self.packaged {
            most = match waiting.path.is_some_and(store) {
                true => Fit::Maybe,
                false => return Fit::No,
            };
        }
        if program < most { program } else { most }
    }
}

fn same(one: &str, other: &str) -> bool {
    one.to_lowercase() == other.to_lowercase()
}
