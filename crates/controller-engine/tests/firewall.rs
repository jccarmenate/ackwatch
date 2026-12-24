//! The firewall's decisions, without Windows.

use controller_engine::firewall::{Attempt, Firewall, Presence, Rules};
use controller_protocol::{Decision, Proto, Signature, SignatureStatus};

const OLD: &str = r"C:\Users\x\AppData\Local\Discord\app-1.0.9170\Discord.exe";
const NEW: &str = r"C:\Users\x\AppData\Local\Discord\app-1.0.9171\Discord.exe";
const LATER_MS: u64 = 15 * 60_000;

fn signed(by: &str) -> Signature {
    Signature {
        status: SignatureStatus::Valid,
        signer: Some(by.into()),
    }
}

fn plain(status: SignatureStatus) -> Signature {
    Signature {
        status,
        signer: None,
    }
}

fn with(path: &str, decision: Decision, signature: &Signature) -> Rules {
    let mut rules = Rules::default();
    rules.decide(path, decision, Some(signature));
    rules
}

fn attempt(path: &str) -> Attempt {
    Attempt {
        path: path.into(),
        remote: "162.159.135.232:443".parse().unwrap(),
        proto: Some(Proto::Tcp),
        inbound: false,
    }
}

/// A program already seen and with its signature checked.
fn arrive(firewall: &mut Firewall, path: &str, now_ms: u64) {
    if firewall.attempt(attempt(path), now_ms) {
        firewall.verified(path, plain(SignatureStatus::Unsigned));
    }
}

fn asked(firewall: &Firewall) -> Option<(String, u32)> {
    firewall.notice().map(|notice| (notice.path, notice.more))
}

#[test]
fn the_new_version_inherits_the_decision() {
    let discord = signed("Discord Inc.");
    let rules = with(OLD, Decision::Allow, &discord);
    assert_eq!(rules.inherited(NEW, &discord), Some(Decision::Allow));
    let blocked = with(OLD, Decision::Block, &discord);
    assert_eq!(blocked.inherited(NEW, &discord), Some(Decision::Block));

    let claude = signed("Anthropic, PBC");
    let rules = with(
        r"C:\Program Files\WindowsApps\Claude_1.2.3.0_x64__abc\claude.exe",
        Decision::Allow,
        &claude,
    );
    let new = r"c:\program files\windowsapps\Claude_1.13.0.0_x64__abc\Claude.exe";
    assert_eq!(rules.inherited(new, &claude), Some(Decision::Allow));
}

#[test]
fn only_the_same_signed_program_inherits() {
    let discord = signed("Discord Inc.");
    let rules = with(OLD, Decision::Allow, &discord);
    for stranger in [
        signed("Other"),
        plain(SignatureStatus::Valid),
        plain(SignatureStatus::Unsigned),
        plain(SignatureStatus::Invalid),
        plain(SignatureStatus::Pending),
        plain(SignatureStatus::Unknown),
    ] {
        assert_eq!(rules.inherited(NEW, &stranger), None, "{stranger:?}");
    }
    // A broken signature that keeps the vendor's name.
    let broken = Signature {
        status: SignatureStatus::Invalid,
        ..discord.clone()
    };
    assert_eq!(rules.inherited(NEW, &broken), None);
    for path in [
        r"C:\Users\x\AppData\Local\Discord\app-1.0.9171\Update.exe",
        r"C:\Users\x\AppData\Local\Other\app-1.0.9171\Discord.exe",
        r"C:\Users\x\AppData\Local\Discord\app-1.0.9171\sub\Discord.exe",
        r"C:\Users\x\AppData\Local\Discord\app-x\Discord.exe",
    ] {
        assert_eq!(rules.inherited(path, &discord), None, "{path}");
    }
    let unsigned = with(OLD, Decision::Allow, &plain(SignatureStatus::Unsigned));
    assert_eq!(unsigned.inherited(NEW, &discord), None);
}

#[test]
fn contradictory_versions_ask_again() {
    let discord = signed("Discord Inc.");
    let mut rules = with(OLD, Decision::Allow, &discord);
    let older = OLD.replace("9170", "9169");
    rules.decide(&older, Decision::Block, Some(&discord));
    assert_eq!(rules.inherited(NEW, &discord), None);
}

#[test]
fn changing_your_mind_does_not_duplicate() {
    let discord = signed("Discord Inc.");
    let mut rules = with(OLD, Decision::Allow, &discord);
    // With no signature at hand, the one already known is kept.
    rules.decide(&OLD.to_uppercase(), Decision::Block, None);
    assert_eq!(rules.apps.len(), 1);
    let app = rules.find(OLD).unwrap();
    assert_eq!(app.decision, Decision::Block);
    assert_eq!(app.signer.as_deref(), Some("Discord Inc."));
    rules.forget(OLD);
    assert_eq!(rules.find(OLD), None);
}

#[test]
fn a_noisy_program_asks_once() {
    let mut firewall = Firewall::default();
    assert!(
        firewall.attempt(attempt(OLD), 0),
        "its signature must be checked"
    );
    assert_eq!(asked(&firewall), None, "its signer is not known yet");
    for now in 1..10_000 {
        assert!(!firewall.attempt(attempt(&OLD.to_lowercase()), now));
    }
    assert!(!firewall.verified(OLD, plain(SignatureStatus::Unsigned)));
    assert_eq!(asked(&firewall), Some((OLD.into(), 0)));
    assert_eq!((firewall.waiting(), firewall.attempts(OLD)), (1, 10_000));
    let notice = firewall.notice().unwrap();
    assert_eq!(notice.name, "Discord.exe");
    assert_eq!(
        (&*notice.remote.ip, notice.remote.port),
        ("162.159.135.232", 443)
    );
}

#[test]
fn decided_programs_do_not_ask() {
    let mut firewall = Firewall::default();
    arrive(&mut firewall, OLD, 0);
    firewall.decide(OLD, Decision::Block);
    assert!(!firewall.attempt(attempt(OLD), 1));
    assert_eq!((asked(&firewall), firewall.waiting()), (None, 0));
    assert_eq!(firewall.attempts(OLD), 2);
    // Once forgotten it is pending again, and asks.
    firewall.rules.forget(OLD);
    assert_eq!(asked(&firewall), Some((OLD.into(), 0)));
}

#[test]
fn they_ask_in_order_and_later_means_a_quarter_of_an_hour() {
    let mut firewall = Firewall::default();
    arrive(&mut firewall, r"C:\a.exe", 0);
    arrive(&mut firewall, r"C:\b.exe", 1);
    assert_eq!(asked(&firewall), Some((r"C:\a.exe".into(), 1)));
    firewall.later(r"C:\a.exe", 10);
    assert_eq!(asked(&firewall), Some((r"C:\b.exe".into(), 0)));
    firewall.decide(r"C:\b.exe", Decision::Allow);
    arrive(&mut firewall, r"C:\a.exe", 9 + LATER_MS);
    assert_eq!(asked(&firewall), None);
    assert_eq!(firewall.waiting(), 1, "still in the list");
    arrive(&mut firewall, r"C:\a.exe", 10 + LATER_MS);
    assert_eq!(asked(&firewall), Some((r"C:\a.exe".into(), 0)));
}

#[test]
fn an_updated_program_needs_no_answer() {
    let discord = signed("Discord Inc.");
    let mut firewall = Firewall::new(with(OLD, Decision::Allow, &discord));
    assert!(firewall.attempt(attempt(NEW), 0));
    assert!(
        firewall.verified(NEW, discord),
        "the filters must be rebuilt"
    );
    assert_eq!(firewall.rules.find(NEW).unwrap().decision, Decision::Allow);
    assert_eq!((asked(&firewall), firewall.waiting()), (None, 0));
}

#[test]
fn only_what_is_gone_for_sure_is_cleaned() {
    let mut firewall = Firewall::default();
    for path in [r"C:\gone.exe", r"D:\usb.exe", r"C:\here.exe", "System"] {
        firewall.rules.decide(path, Decision::Allow, None);
    }
    arrive(&mut firewall, r"C:\pending.exe", 0);
    let mut gone = firewall.clean(|path| match path {
        r"C:\gone.exe" | r"C:\pending.exe" => Presence::Gone,
        r"C:\here.exe" => Presence::Exists,
        _ => Presence::Unknown,
    });
    gone.sort();
    assert_eq!(gone, [r"C:\gone.exe", r"C:\pending.exe"]);
    let left: Vec<_> = firewall.rules.apps.iter().map(|app| &*app.path).collect();
    assert_eq!(left, [r"D:\usb.exe", r"C:\here.exe", "System"]);
    assert_eq!((asked(&firewall), firewall.waiting()), (None, 0));
}

#[test]
fn a_flood_of_programs_does_not_fill_the_memory() {
    let mut firewall = Firewall::default();
    firewall.rules.decide(r"C:\mine.exe", Decision::Block, None);
    arrive(&mut firewall, r"C:\mine.exe", 0);
    for n in 0..1_500 {
        arrive(&mut firewall, &format!(r"C:\{n}.exe"), n + 1);
    }
    assert_eq!(firewall.waiting(), 1_000);
    assert_eq!(asked(&firewall), Some((r"C:\500.exe".into(), 999)));
    assert_eq!(
        firewall.attempts(r"C:\mine.exe"),
        1,
        "what was decided stays"
    );
}
