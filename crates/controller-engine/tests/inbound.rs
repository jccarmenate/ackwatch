//! What the firewall of Windows lets in, with rules that are made up.
#![allow(clippy::single_range_in_vec_init)] // a list of ranges with only one

use controller_engine::inbound::{Inbound, Profile, Rule, Waiting};
use controller_protocol::{Exposure, Exposure::*, Proto};

const SERVER: &str = r"C:\Program Files\Server\server.exe";
const PRIVATE: u32 = 2;
const PUBLIC: u32 = 4;

/// It lets everything in, everywhere.
fn any() -> Rule {
    Rule {
        profiles: u32::MAX,
        allows: true,
        proto: None,
        ports: vec![],
        program: None,
        service: None,
        packaged: false,
        everywhere: true,
        vague: false,
    }
}

fn on(id: u32) -> Profile {
    Profile {
        id,
        on: true,
        ..Profile::default()
    }
}

fn with(rules: impl Into<Vec<Rule>>) -> Inbound {
    Inbound {
        profiles: vec![on(PUBLIC)],
        rules: rules.into(),
        managed: false,
    }
}

/// Of a server on TCP 8080.
fn server(inbound: &Inbound) -> Exposure {
    inbound.exposure(&Waiting {
        proto: Proto::Tcp,
        port: 8080,
        name: "server.exe",
        path: Some(SERVER),
        services: &[],
    })
}

#[test]
fn it_blocks_what_no_rule_lets_in() {
    assert_eq!(server(&with([])), Filtered);
    let open = Profile {
        allows: true,
        ..on(PUBLIC)
    };
    let inbound = Inbound {
        profiles: vec![open.clone()],
        ..with([])
    };
    assert_eq!(server(&inbound), Exposed);
    let shut = Inbound {
        profiles: vec![Profile { shut: true, ..open }],
        ..with([any()])
    };
    assert_eq!(server(&shut), Filtered);
}

#[test]
fn off_it_blocks_nothing() {
    let off = Profile {
        id: PRIVATE,
        shut: true,
        ..Profile::default()
    };
    let forbids = Rule {
        allows: false,
        ..any()
    };
    let mut inbound = Inbound {
        profiles: vec![off],
        ..with([forbids])
    };
    assert_eq!(server(&inbound), ExposedFirewallOff);
    // Being off in one network is enough.
    inbound.profiles.insert(0, on(PUBLIC));
    assert_eq!(server(&inbound), ExposedFirewallOff);
    // Without a network, nobody knows which one will come.
    inbound.profiles.clear();
    assert_eq!(server(&inbound), ExposedUnknown);
}

#[test]
fn a_rule_is_only_for_what_it_names() {
    let mine = |change: fn(&mut Rule)| {
        let mut rule = any();
        change(&mut rule);
        server(&with([rule]))
    };
    assert_eq!(mine(|_| ()), Exposed);
    assert_eq!(mine(|rule| rule.proto = Some(Proto::Tcp)), Exposed);
    assert_eq!(mine(|rule| rule.proto = Some(Proto::Udp)), Filtered);
    assert_eq!(
        mine(|rule| rule.ports = vec![80..=80, 8000..=9000]),
        Exposed
    );
    assert_eq!(mine(|rule| rule.ports = vec![80..=80]), Filtered);
    let upper = |rule: &mut Rule| rule.program = Some(SERVER.to_uppercase());
    assert_eq!(mine(upper), Exposed);
    let other = |rule: &mut Rule| rule.program = Some(r"C:\Temp\server.exe".into());
    assert_eq!(mine(other), Filtered);
    assert_eq!(mine(|rule| rule.program = Some("System".into())), Filtered);
    assert_eq!(mine(|rule| rule.service = Some("*".into())), Filtered);
    assert_eq!(mine(|rule| rule.profiles = PRIVATE), Filtered);
    assert_eq!(mine(|rule| rule.packaged = true), Filtered);
    assert_eq!(mine(|rule| rule.everywhere = false), ExposedToSome);
    assert_eq!(mine(|rule| rule.vague = true), ExposedUnknown);
}

#[test]
fn what_forbids_wins() {
    let forbids = |change: fn(&mut Rule)| {
        let mut rule = Rule {
            allows: false,
            ..any()
        };
        change(&mut rule);
        server(&with([any(), rule]))
    };
    assert_eq!(forbids(|_| ()), Filtered);
    assert_eq!(forbids(|rule| rule.ports = vec![80..=80]), Exposed);
    assert_eq!(forbids(|rule| rule.everywhere = false), ExposedToSome);
    assert_eq!(forbids(|rule| rule.vague = true), ExposedUnknown);
}

#[test]
fn with_two_networks_the_most_open_one_counts() {
    let only = |profiles, everywhere| Rule {
        profiles,
        everywhere,
        ..any()
    };
    let mut inbound = with([only(PRIVATE, false)]);
    inbound.profiles.push(on(PRIVATE));
    assert_eq!(server(&inbound), ExposedToSome);
    inbound.rules.push(only(PUBLIC, true));
    assert_eq!(server(&inbound), Exposed);
}

#[test]
fn services_the_system_and_the_store_have_their_own_rules() {
    let seen = |rule: Rule, name, path, services: &[&str]| {
        let services: Vec<_> = services.iter().map(|name| name.to_string()).collect();
        with([rule]).exposure(&Waiting {
            proto: Proto::Tcp,
            port: 135,
            name,
            path,
            services: &services,
        })
    };
    let svchost = r"C:\Windows\System32\svchost.exe";
    let host = Some(svchost);
    let service = |name: &str| Rule {
        service: Some(name.into()),
        ..any()
    };
    let rpc = &["DCOM", "Remote Procedure Call"];
    let ours = service("remote procedure call");
    assert_eq!(seen(ours, "svchost.exe", host, rpc), Exposed);
    assert_eq!(seen(service("*"), "svchost.exe", host, rpc), Exposed);
    assert_eq!(seen(service("Print"), "svchost.exe", host, rpc), Filtered);

    let program = |path: &str| Rule {
        program: Some(path.into()),
        ..any()
    };
    assert_eq!(seen(program("system"), "System", None, &[]), Exposed);
    // Without permission, its path is not known.
    assert_eq!(
        seen(program(SERVER), "server.exe", None, &[]),
        ExposedUnknown
    );
    assert_eq!(seen(program(SERVER), "other.exe", None, &[]), Filtered);

    // Unless the rule is for one of its services.
    let ours = Rule {
        service: Some("DCOM".into()),
        ..program(svchost)
    };
    assert_eq!(seen(ours, "svchost.exe", None, rpc), Exposed);
    let every = Rule {
        service: Some("*".into()),
        ..program(svchost)
    };
    assert_eq!(seen(every, "svchost.exe", None, rpc), ExposedUnknown);

    let packaged = Rule {
        packaged: true,
        ..any()
    };
    let app = Some(r"C:\Program Files\WindowsApps\Some.App_1.0\app.exe");
    assert_eq!(seen(packaged, "app.exe", app, &[]), ExposedUnknown);
}

#[test]
fn an_organization_may_say_otherwise() {
    let managed = |rules: Vec<Rule>| {
        server(&Inbound {
            managed: true,
            ..with(rules)
        })
    };
    assert_eq!(managed(vec![]), ExposedUnknown);
    assert_eq!(managed(vec![any()]), ExposedUnknown);
}
