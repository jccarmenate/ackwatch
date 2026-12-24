//! The running firewall, with a fake Windows.

use std::{
    collections::BTreeSet,
    io,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use controller_engine::{
    firewall::{Attempt, Presence, Rules},
    guard::Guard,
    system::{AttemptSink, Wall, WallTools},
};
use controller_protocol::{
    AppStatus, Column, Command, Decision, ErrorCode, Event, FirewallCommand, FirewallProblem,
    FirewallRow, FirewallStatus, Proto, Query, Signature, SignatureStatus, Sort, View,
};

const OLD: &str = r"C:\Discord\app-1.0.1\Discord.exe";
const NEW: &str = r"C:\Discord\app-1.0.2\Discord.exe";
const HOUR: Duration = Duration::from_secs(3_600);

/// What has happened in the fake Windows.
#[derive(Default)]
struct World {
    saved: Rules,
    damaged: bool,
    not_admin: bool,
    apply_fails: bool,
    save_fails: bool,
    /// The filters in place; `None`: none.
    applied: Option<Rules>,
    applies: u32,
    autostart: Option<bool>,
    autostart_fails: bool,
    sink: Option<AttemptSink>,
    gone: Vec<String>,
}

#[derive(Clone, Default)]
struct FakeWall(Arc<Mutex<World>>);

fn or_fail(fails: bool) -> io::Result<()> {
    match fails {
        true => Err(io::Error::other("refused")),
        false => Ok(()),
    }
}

impl Wall for FakeWall {
    fn available(&self) -> bool {
        !self.0.lock().unwrap().not_admin
    }
    fn windows_rules(&self) -> &'static [(&'static str, bool)] {
        &[("dns", true), ("windows_update", false)]
    }
    fn apply(&mut self, rules: &Rules) -> io::Result<()> {
        let mut world = self.0.lock().unwrap();
        or_fail(world.apply_fails)?;
        world.applies += 1;
        world.applied = Some(rules.clone());
        Ok(())
    }
    fn remove(&mut self) -> io::Result<()> {
        self.0.lock().unwrap().applied = None;
        Ok(())
    }
    fn watch(&mut self, sink: AttemptSink) -> io::Result<()> {
        self.0.lock().unwrap().sink = Some(sink);
        Ok(())
    }
    fn load(&self) -> io::Result<Rules> {
        let world = self.0.lock().unwrap();
        or_fail(world.damaged)?;
        Ok(world.saved.clone())
    }
    fn save(&self, rules: &Rules) -> io::Result<()> {
        let mut world = self.0.lock().unwrap();
        or_fail(world.save_fails)?;
        world.saved = rules.clone();
        Ok(())
    }
    fn tools(&self) -> WallTools {
        let (world, other) = (self.0.clone(), self.0.clone());
        WallTools {
            autostart: Box::new(move |on| {
                let mut world = other.lock().unwrap();
                world.autostart = Some(on);
                or_fail(world.autostart_fails)
            }),
            verifier: Arc::new(|_| signature()),
            presence: Box::new(move |path| {
                match world.lock().unwrap().gone.iter().any(|gone| gone == path) {
                    true => Presence::Gone,
                    false => Presence::Exists,
                }
            }),
            simplewall: Box::new(|| true),
        }
    }
}

fn signature() -> Signature {
    Signature {
        status: SignatureStatus::Valid,
        signer: Some("Discord Inc.".into()),
    }
}

fn allowed(paths: &[&str]) -> Rules {
    let mut rules = Rules {
        on: true,
        ..Rules::default()
    };
    for path in paths {
        rules.decide(path, Decision::Allow, Some(&signature()));
    }
    rules
}

fn world(setup: impl FnOnce(&mut World)) -> FakeWall {
    let wall = FakeWall::default();
    setup(&mut wall.0.lock().unwrap());
    wall
}

fn status(event: Event) -> FirewallStatus {
    match event {
        Event::Firewall(status) => *status,
        other => panic!("{other:?}"),
    }
}

fn refused(event: Event) -> ErrorCode {
    match event {
        Event::Error { code, .. } => code,
        other => panic!("{other:?}"),
    }
}

fn decide(path: &str, decision: Decision) -> FirewallCommand {
    FirewallCommand::Decide {
        path: path.into(),
        decision,
    }
}

fn query() -> Query {
    Query {
        view: View::Firewall,
        filter: String::new(),
        sort: None,
        process: None,
        active: false,
        reach: None,
        offset: 0,
        limit: 50,
    }
}

fn rows(guard: &Guard, query: &Query) -> Vec<FirewallRow> {
    match guard.query(query) {
        Event::FirewallRows { rows, .. } => rows,
        other => panic!("{other:?}"),
    }
}

fn attempt(wall: &FakeWall, path: &str) {
    let sink = wall.0.lock().unwrap().sink.clone().expect("not watching");
    sink(Attempt {
        path: path.into(),
        remote: "162.159.135.232:443".parse().unwrap(),
        proto: Some(Proto::Tcp),
        inbound: false,
    });
}

fn wait(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done() {
        assert!(Instant::now() < deadline, "never happened: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn watching(wall: &FakeWall) {
    wait("watch", || wall.0.lock().unwrap().sink.is_some());
}

#[test]
fn nothing_is_blocked_until_you_turn_it_on() {
    let wall = world(|_| {});
    let guard = Guard::start(Box::new(wall.clone()), HOUR);
    wait("simplewall", || status(guard.status()).simplewall);
    let now = status(guard.status());
    assert_eq!((now.on, now.available, now.problem), (false, true, None));
    let on: Vec<_> = now
        .windows
        .iter()
        .map(|rule| (&*rule.id, rule.on))
        .collect();
    assert_eq!(on, [("dns", true), ("windows_update", false)]);
    assert_eq!(wall.0.lock().unwrap().applies, 0);

    assert!(status(guard.command(FirewallCommand::Enable)).on);
    {
        let world = wall.0.lock().unwrap();
        assert!(world.applied.as_ref().unwrap().on && world.saved.on);
    }
    let autostart = |wanted| wall.0.lock().unwrap().autostart == Some(wanted);
    wait("autostart", || autostart(true));
    assert!(!status(guard.command(FirewallCommand::Disable)).on);
    wait("no autostart", || autostart(false));
    let world = wall.0.lock().unwrap();
    assert_eq!((&world.applied, world.saved.on), (&None, false));
}

#[test]
fn failing_to_start_with_windows_is_said_but_it_still_blocks() {
    let wall = world(|world| {
        world.saved = allowed(&[]);
        world.autostart_fails = true;
    });
    let guard = Guard::start(Box::new(wall.clone()), HOUR);
    let problem = Some(FirewallProblem::Autostart);
    wait("problem", || status(guard.status()).problem == problem);
    assert!(status(guard.status()).on && wall.0.lock().unwrap().applied.is_some());
}

#[test]
fn a_blocked_program_asks_and_the_answer_is_applied_and_kept() {
    let wall = world(|world| world.saved = allowed(&[]));
    let guard = Guard::start(Box::new(wall.clone()), HOUR);
    watching(&wall);
    attempt(&wall, NEW);
    wait("notice", || status(guard.status()).notice.is_some());
    assert_eq!(rows(&guard, &query())[0].status, AppStatus::Pending);
    let after = status(guard.command(decide(NEW, Decision::Allow)));
    assert_eq!((after.notice, after.waiting), (None, 0));
    let world = wall.0.lock().unwrap();
    assert_eq!(
        world.applied.as_ref().unwrap().find(NEW),
        world.saved.find(NEW)
    );
    assert_eq!(world.saved.find(NEW).unwrap().signer, signature().signer);
}

#[test]
fn an_updated_program_keeps_working_and_the_old_one_is_forgotten() {
    let wall = world(|world| world.saved = allowed(&[OLD]));
    let guard = Guard::start(Box::new(wall.clone()), Duration::from_millis(300));
    watching(&wall);
    attempt(&wall, NEW);
    wait("inheritance", || {
        wall.0.lock().unwrap().saved.find(NEW).is_some()
    });
    assert_eq!(status(guard.status()).notice, None);
    wall.0.lock().unwrap().gone.push(OLD.into());
    wait("cleanup", || {
        wall.0.lock().unwrap().saved.find(OLD).is_none()
    });
    let world = wall.0.lock().unwrap();
    assert!(world.saved.find(NEW).is_some());
    assert_eq!(world.applied.as_ref(), Some(&world.saved));
}

#[test]
fn it_cleans_before_blocking_again() {
    let wall = world(|world| {
        world.saved = allowed(&[OLD, NEW]);
        world.gone.push(OLD.into());
    });
    let _guard = Guard::start(Box::new(wall.clone()), HOUR);
    watching(&wall);
    let world = wall.0.lock().unwrap();
    assert_eq!(world.saved.apps.len(), 1);
    assert_eq!(world.applied.as_ref(), Some(&world.saved));
}

#[test]
fn what_cannot_be_applied_is_not_kept() {
    for broken in ["filters", "disk"] {
        let wall = world(|world| world.saved = allowed(&[OLD]));
        let guard = Guard::start(Box::new(wall.clone()), HOUR);
        watching(&wall);
        {
            let mut world = wall.0.lock().unwrap();
            match broken {
                "filters" => world.apply_fails = true,
                _ => world.save_fails = true,
            }
        }
        let answer = guard.command(decide(OLD, Decision::Block));
        assert_eq!(refused(answer), ErrorCode::Io, "{broken}");
        assert_eq!(rows(&guard, &query())[0].status, AppStatus::Allowed);
        let world = wall.0.lock().unwrap();
        assert_eq!(world.saved, allowed(&[OLD]));
        assert_eq!(world.applied, Some(allowed(&[OLD])), "{broken}");
    }
}

#[test]
fn a_quota_blocks_without_touching_the_decision() {
    let wall = world(|world| world.saved = allowed(&[OLD, NEW, r"C:\curl.exe"]));
    let guard = Guard::start(Box::new(wall.clone()), HOUR);
    watching(&wall);
    let decision = |path| {
        let world = wall.0.lock().unwrap();
        let applied = world.applied.as_ref().unwrap().find(path).unwrap().decision;
        (applied, world.saved.find(path).unwrap().decision)
    };
    let applies = || wall.0.lock().unwrap().applies;
    let over = BTreeSet::from(["discord.exe".to_string()]);
    guard.limit(over.clone());
    // Every version: the account is one.
    for path in [OLD, NEW] {
        assert_eq!(decision(path), (Decision::Block, Decision::Allow));
    }
    assert_eq!(decision(r"C:\curl.exe"), (Decision::Allow, Decision::Allow));
    assert!(guard.cuts("Discord.exe") && !guard.cuts("curl.exe"));
    let shown = |status| {
        let rows = rows(&guard, &query());
        rows.iter().filter(|row| row.status == status).count()
    };
    assert_eq!(
        (shown(AppStatus::OverQuota), shown(AppStatus::Allowed)),
        (2, 1)
    );
    let before = applies();
    guard.limit(over);
    assert_eq!(applies(), before, "nothing new to put");
    // Another change does not let it out.
    status(guard.command(decide(r"C:\curl.exe", Decision::Block)));
    assert_eq!(decision(NEW).0, Decision::Block);

    guard.limit(BTreeSet::new());
    assert_eq!(decision(NEW), (Decision::Allow, Decision::Allow));
    assert!(!guard.cuts("Discord.exe"));
}

#[test]
fn a_quota_puts_nothing_with_the_firewall_off() {
    let wall = world(|_| {});
    let guard = Guard::start(Box::new(wall.clone()), HOUR);
    guard.limit(BTreeSet::from(["discord.exe".to_string()]));
    assert!(!guard.cuts("Discord.exe"));
    assert_eq!(wall.0.lock().unwrap().applies, 0);
}

#[test]
fn a_quota_that_could_not_be_put_is_tried_again() {
    let wall = world(|world| world.saved = allowed(&[NEW]));
    let guard = Guard::start(Box::new(wall.clone()), HOUR);
    watching(&wall);
    let over = || BTreeSet::from(["discord.exe".to_string()]);
    wall.0.lock().unwrap().apply_fails = true;
    guard.limit(over());
    assert!(!guard.cuts("Discord.exe"), "it must not say it blocks");
    wall.0.lock().unwrap().apply_fails = false;
    guard.limit(over());
    assert!(guard.cuts("Discord.exe"));
}

#[test]
fn a_failure_turning_it_on_leaves_it_off() {
    let wall = world(|world| world.apply_fails = true);
    let guard = Guard::start(Box::new(wall.clone()), HOUR);
    assert_eq!(
        refused(guard.command(FirewallCommand::Enable)),
        ErrorCode::Io
    );
    assert!(!status(guard.status()).on);
    let world = wall.0.lock().unwrap();
    assert_eq!((world.autostart, world.saved.on), (None, false));
}

#[test]
fn without_admin_it_only_looks() {
    let wall = world(|world| {
        world.saved = allowed(&[OLD]);
        world.not_admin = true;
        world.gone.push(OLD.into());
    });
    let guard = Guard::start(Box::new(wall.clone()), Duration::from_millis(60));
    wait("simplewall", || status(guard.status()).simplewall);
    let now = status(guard.status());
    assert_eq!((now.on, now.available), (true, false));
    assert_eq!(
        refused(guard.command(FirewallCommand::Disable)),
        ErrorCode::Unavailable
    );
    let world = wall.0.lock().unwrap();
    assert_eq!((world.applies, &world.saved), (0, &allowed(&[OLD])));
}

/// Saying "off" with the filters in place would leave no network and no explanation.
#[test]
fn without_decisions_nothing_stays_blocked() {
    let wall = world(|world| {
        world.damaged = true;
        world.applied = Some(allowed(&[OLD]));
    });
    let guard = Guard::start(Box::new(wall.clone()), HOUR);
    wait("remove", || wall.0.lock().unwrap().applied.is_none());
    assert!(!status(guard.status()).on);
}

#[test]
fn what_cannot_be_read_is_said() {
    let wall = world(|world| world.damaged = true);
    let guard = Guard::start(Box::new(wall), HOUR);
    let now = status(guard.status());
    assert_eq!(
        (now.on, now.problem),
        (false, Some(FirewallProblem::Damaged))
    );
}

#[test]
fn windows_rules_can_be_changed_one_by_one() {
    let wall = world(|world| world.saved = allowed(&[]));
    let guard = Guard::start(Box::new(wall.clone()), HOUR);
    let change = |id: &str, on| FirewallCommand::Windows { id: id.into(), on };
    assert!(status(guard.command(change("windows_update", true))).windows[1].on);
    assert!(wall.0.lock().unwrap().saved.windows["windows_update"]);
    assert_eq!(
        refused(guard.command(change("nothing", true))),
        ErrorCode::BadRequest
    );
}

#[test]
fn programs_are_listed_pending_first_and_can_be_searched() {
    let wall = world(|world| {
        world.saved = allowed(&[r"C:\zeta.exe", r"C:\alpha.exe"]);
        world.saved.decide(r"C:\rogue.exe", Decision::Block, None);
    });
    let guard = Guard::start(Box::new(wall.clone()), HOUR);
    watching(&wall);
    attempt(&wall, NEW);
    attempt(&wall, r"C:\rogue.exe");
    wait("attempt", || {
        rows(&guard, &query())
            .iter()
            .any(|row| row.name == "rogue.exe" && row.attempts == 1)
    });
    let names = |query: &Query| -> Vec<_> {
        rows(&guard, query)
            .into_iter()
            .map(|row| row.name)
            .collect()
    };
    assert_eq!(
        names(&query()),
        ["Discord.exe", "alpha.exe", "rogue.exe", "zeta.exe"]
    );
    let mut by_attempts = query();
    by_attempts.sort = Some(Sort {
        column: Column::Attempts,
        desc: true,
    });
    assert_eq!(
        names(&by_attempts),
        ["Discord.exe", "rogue.exe", "alpha.exe", "zeta.exe"]
    );
    let mut searched = query();
    searched.filter = "discord.exe 162.159".into();
    assert_eq!(names(&searched), ["Discord.exe"]);
    let (csv, count) = guard.csv(&query(), ';').unwrap();
    assert_eq!(count, 4);
    assert!(
        csv.contains("rogue.exe;blocked;162.159.135.232:443;1;"),
        "{csv}"
    );
}

#[test]
fn without_a_wall_the_engine_says_so() {
    let mut engine = controller_engine::Engine::new();
    for command in [Command::FirewallStatus, Command::Query(query())] {
        let answer = engine.handle(command).remove(0);
        assert_eq!(refused(answer), ErrorCode::Unavailable);
    }
}
