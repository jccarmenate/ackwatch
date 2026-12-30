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
    rule::Known,
    system::{AttemptSink, Wall, WallTools},
};
use controller_protocol::{
    AppStatus, Column, Command, CustomRule, Decision, ErrorCode, Event, FirewallCommand,
    FirewallProblem, FirewallRow, FirewallStatus, Hours, Proto, Query, Signature, SignatureStatus,
    Sort, View,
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
    watch_fails: bool,
    /// The filters in place; `None`: none.
    applied: Option<Rules>,
    applies: u32,
    autostart: Option<bool>,
    autostart_fails: bool,
    sink: Option<AttemptSink>,
    gone: Vec<String>,
    /// Monday at midnight, if nothing is said.
    moment: (usize, u16),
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
        let mut world = self.0.lock().unwrap();
        or_fail(world.watch_fails)?;
        world.sink = Some(sink);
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
    fn moment(&self) -> (usize, u16) {
        self.0.lock().unwrap().moment
    }
    fn account(&self, name: &str) -> bool {
        name == "me"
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
        past: None,
        traffic: None,
        severity: None,
        marks: vec![],
        spanish: false,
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

/// At startup Windows may not be ready yet.
#[test]
fn what_could_not_be_started_is_tried_again() {
    for (filters, reports) in [(true, false), (false, true), (true, true)] {
        let wall = world(|world| {
            world.saved = allowed(&[OLD]);
            (world.apply_fails, world.watch_fails) = (filters, reports);
        });
        let guard = Guard::start(Box::new(wall.clone()), Duration::from_millis(600));
        wait("problem", || status(guard.status()).problem.is_some());
        {
            let mut world = wall.0.lock().unwrap();
            (world.apply_fails, world.watch_fails) = (false, false);
        }
        wait("recovery", || status(guard.status()).problem.is_none());
        let applies = {
            let world = wall.0.lock().unwrap();
            assert_eq!(world.applied, Some(allowed(&[OLD])));
            assert!(world.sink.is_some());
            world.applies
        };
        // Once it works it is left alone.
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(wall.0.lock().unwrap().applies, applies);
    }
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

/// On a USB drive, it may not have been there when the filters were put.
#[test]
fn what_is_allowed_but_was_missing_is_let_in_when_it_tries() {
    let mut own = allowed(&[]);
    own.custom = vec![CustomRule {
        programs: vec!["discord.exe".into()],
        ..own_rule("own", Decision::Allow)
    }];
    own.memory.known.programs = BTreeSet::from([OLD.into()]);
    for saved in [allowed(&[OLD]), own] {
        let wall = world(|world| world.saved = saved);
        let guard = Guard::start(Box::new(wall.clone()), HOUR);
        watching(&wall);
        let applies = || wall.0.lock().unwrap().applies;
        let before = applies();
        attempt(&wall, OLD);
        wait("its filter", || applies() == before + 1);
        // Windows reports late: not once for each one.
        attempt(&wall, OLD);
        attempt(&wall, r"C:\last.exe");
        wait("the last one", || status(guard.status()).notice.is_some());
        assert_eq!(applies(), before + 1);
    }
}

#[test]
fn what_is_blocked_on_purpose_puts_nothing_again() {
    let mut own = allowed(&[OLD]);
    own.custom = vec![CustomRule {
        programs: vec!["discord.exe".into()],
        ..own_rule("own", Decision::Block)
    }];
    let mut blocked = allowed(&[]);
    blocked.decide(OLD, Decision::Block, None);
    for saved in [own, blocked] {
        let wall = world(|world| world.saved = saved);
        let guard = Guard::start(Box::new(wall.clone()), HOUR);
        watching(&wall);
        let before = wall.0.lock().unwrap().applies;
        attempt(&wall, OLD);
        attempt(&wall, r"C:\last.exe");
        wait("the last one", || status(guard.status()).notice.is_some());
        assert_eq!(wall.0.lock().unwrap().applies, before);
    }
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

/// What is in place for a program, and what was decided about it.
fn both(wall: &FakeWall, path: &str) -> (Option<Decision>, Option<Decision>) {
    let world = wall.0.lock().unwrap();
    let find = |rules: &Rules| rules.find(path).map(|app| app.decision);
    (world.applied.as_ref().and_then(find), find(&world.saved))
}

fn allow_for(path: &str, minutes: u32) -> FirewallCommand {
    FirewallCommand::AllowFor {
        path: path.into(),
        minutes,
    }
}

fn hours(name: &str, from: u16, to: u16) -> FirewallCommand {
    FirewallCommand::Hours {
        name: name.into(),
        hours: Some(Hours {
            days: [true, false, false, false, false, false, false],
            from: from * 60,
            to: to * 60,
        }),
    }
}

#[test]
fn a_permission_for_a_while_does_not_change_the_decision() {
    let rogue = r"C:\rogue.exe";
    let wall = world(|world| {
        world.saved = allowed(&[]);
        world.saved.decide(rogue, Decision::Block, None);
    });
    let guard = Guard::start(Box::new(wall.clone()), HOUR);
    watching(&wall);
    attempt(&wall, NEW);
    wait("notice", || status(guard.status()).notice.is_some());
    // If Windows refuses, it keeps asking.
    wall.0.lock().unwrap().apply_fails = true;
    assert_eq!(refused(guard.command(allow_for(NEW, 60))), ErrorCode::Io);
    assert!(status(guard.status()).notice.is_some());
    wall.0.lock().unwrap().apply_fails = false;
    let after = status(guard.command(allow_for(NEW, 60)));
    assert_eq!((after.notice, after.waiting), (None, 0));
    status(guard.command(allow_for(rogue, 60)));
    assert_eq!(both(&wall, NEW), (Some(Decision::Allow), None));
    assert_eq!(
        both(&wall, rogue),
        (Some(Decision::Allow), Some(Decision::Block))
    );
    for row in rows(&guard, &query()) {
        assert_eq!(row.status, AppStatus::Temporary, "{}", row.name);
        assert!(row.until_ms.is_some());
    }
    // It wins over its quota: whoever gives it knows.
    guard.limit(BTreeSet::from(["discord.exe".to_string()]));
    assert_eq!(both(&wall, NEW).0, Some(Decision::Allow));
    // Any other answer ends it.
    status(guard.command(decide(rogue, Decision::Block)));
    status(guard.command(FirewallCommand::Forget { path: NEW.into() }));
    assert_eq!(both(&wall, rogue).0, Some(Decision::Block));
    assert_eq!(both(&wall, NEW), (None, None));
    assert_eq!(status(guard.status()).waiting, 1);
    for minutes in [0, 24 * 60 + 1] {
        let answer = guard.command(allow_for(rogue, minutes));
        assert_eq!(refused(answer), ErrorCode::BadRequest);
    }
}

#[test]
fn a_permission_that_is_over_ends_even_if_it_was_closed_meanwhile() {
    let pass = |until_ms| controller_engine::firewall::Pass {
        path: NEW.into(),
        until_ms,
    };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let now = now.unwrap().as_millis() as u64;
    let wall = world(|world| {
        world.saved = allowed(&[]);
        world.saved.passes = vec![pass(now - 1)];
    });
    let _guard = Guard::start(Box::new(wall.clone()), HOUR);
    watching(&wall);
    assert_eq!(both(&wall, NEW), (None, None));
    assert_eq!(wall.0.lock().unwrap().saved.passes, []);

    let wall = world(|world| {
        world.saved = allowed(&[]);
        world.saved.passes = vec![pass(now + 1_000)];
    });
    let _guard = Guard::start(Box::new(wall.clone()), Duration::from_millis(600));
    watching(&wall);
    assert_eq!(both(&wall, NEW).0, Some(Decision::Allow));
    wait("end", || both(&wall, NEW).0.is_none());
    assert_eq!(wall.0.lock().unwrap().saved.passes, []);
}

#[test]
fn a_permission_for_a_while_ends_on_closing() {
    let wall = world(|world| world.saved = allowed(&[OLD]));
    let guard = Guard::start(Box::new(wall.clone()), HOUR);
    watching(&wall);
    status(guard.command(allow_for(NEW, 60)));
    assert_eq!(both(&wall, NEW).0, Some(Decision::Allow));
    // The filters stay in Windows, and nobody would be there to end it.
    drop(guard);
    assert_eq!(both(&wall, NEW), (None, None));
    assert_eq!(wall.0.lock().unwrap().saved.passes, []);
    assert_eq!(both(&wall, OLD).0, Some(Decision::Allow));
}

#[test]
fn outside_its_hours_a_program_is_blocked_and_then_let_in_again() {
    let wall = world(|world| {
        world.saved = allowed(&[OLD, NEW]);
        world.moment = (0, 21 * 60);
    });
    let guard = Guard::start(Box::new(wall.clone()), Duration::from_millis(600));
    watching(&wall);
    status(guard.command(hours("Discord.exe", 22, 8)));
    let own = both(&wall, NEW);
    assert_eq!(own, (Some(Decision::Allow), Some(Decision::Allow)));
    assert!(rows(&guard, &query())[0].hours.is_some());
    wall.0.lock().unwrap().moment = (0, 22 * 60);
    // Every version.
    for path in [OLD, NEW] {
        wait("closing", || both(&wall, path).0 == Some(Decision::Block));
        assert_eq!(both(&wall, path).1, Some(Decision::Allow));
    }
    assert_eq!(rows(&guard, &query())[0].status, AppStatus::OffHours);
    wall.0.lock().unwrap().moment = (1, 8 * 60);
    wait("opening", || both(&wall, NEW).0 == Some(Decision::Allow));
}

#[test]
fn hours_hold_at_once_and_can_be_removed() {
    let wall = world(|world| world.saved = allowed(&[NEW]));
    let guard = Guard::start(Box::new(wall.clone()), HOUR);
    watching(&wall);
    status(guard.command(hours("Discord.exe", 0, 1)));
    assert_eq!(both(&wall, NEW).0, Some(Decision::Block));
    let none = FirewallCommand::Hours {
        name: "Discord.exe".into(),
        hours: None,
    };
    status(guard.command(none));
    assert_eq!(both(&wall, NEW).0, Some(Decision::Allow));
    assert!(wall.0.lock().unwrap().saved.hours.is_empty());
    let mut never = hours("Discord.exe", 0, 1);
    if let FirewallCommand::Hours {
        hours: Some(hours), ..
    } = &mut never
    {
        hours.days = [false; 7];
    }
    for wrong in [never, hours("Discord.exe", 0, 24)] {
        assert_eq!(refused(guard.command(wrong)), ErrorCode::BadRequest);
    }
}

/// Whoever updates does not lose what they had decided.
#[test]
fn what_was_saved_before_these_still_reads() {
    let old = r#"{"on":true,"apps":[],"windows":{}}"#;
    assert_eq!(serde_json::from_str::<Rules>(old).unwrap(), allowed(&[]));
}

fn own_rule(name: &str, decision: Decision) -> CustomRule {
    CustomRule {
        name: name.into(),
        on: true,
        decision,
        inbound: None,
        proto: Some(Proto::Tcp),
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

/// The names of the own rules in place.
fn orders(wall: &FakeWall) -> Vec<String> {
    let world = wall.0.lock().unwrap();
    let orders = &world.applied.as_ref().unwrap().orders;
    orders.iter().map(|order| order.name.clone()).collect()
}

#[test]
fn own_rules_are_put_in_order_kept_and_checked() {
    let wall = world(|world| world.saved = allowed(&[]));
    let guard = Guard::start(Box::new(wall.clone()), HOUR);
    watching(&wall);
    let set = |rules: &[CustomRule]| {
        guard.command(FirewallCommand::Rules {
            rules: rules.to_vec(),
        })
    };
    let (one, two) = (
        own_rule("one", Decision::Allow),
        own_rule("two", Decision::Block),
    );
    let now = status(set(&[one.clone(), two.clone()]));
    assert_eq!(now.rules, [one.clone(), two.clone()]);
    assert_eq!(orders(&wall), ["one", "two"]);
    let kept = [two, one.clone()];
    status(set(&kept));
    assert_eq!(orders(&wall), ["two", "one"]);
    assert_eq!(wall.0.lock().unwrap().saved.custom, kept);

    // One that is wrong changes nothing.
    let mut everything = one.clone();
    everything.proto = None;
    let mut nobody = one.clone();
    nobody.users = vec!["me".into(), "nobody".into()];
    for wrong in [everything, nobody] {
        assert_eq!(
            refused(set(&[one.clone(), wrong.clone()])),
            ErrorCode::BadRequest
        );
    }
    assert_eq!(wall.0.lock().unwrap().saved.custom, kept);
}

#[test]
fn an_account_deleted_later_does_not_get_in_the_way() {
    let mut gone = own_rule("gone", Decision::Block);
    gone.users = vec!["deleted".into()];
    let wall = world(|world| {
        world.saved = allowed(&[]);
        world.saved.custom = vec![gone.clone()];
    });
    let guard = Guard::start(Box::new(wall.clone()), HOUR);
    gone.on = false;
    let rules = vec![own_rule("new", Decision::Allow), gone];
    let now = status(guard.command(FirewallCommand::Rules {
        rules: rules.clone(),
    }));
    assert_eq!(now.rules, rules);
}

/// Just opened, nothing has been seen yet: what is allowed must not get ahead of the rule.
#[test]
fn an_own_rule_reaches_what_was_already_decided() {
    let wall = world(|world| {
        world.saved = allowed(&[NEW]);
        world.saved.custom = ["discord.exe", "other.exe"]
            .map(|name| CustomRule {
                programs: vec![name.into()],
                ..own_rule(name, Decision::Block)
            })
            .to_vec();
    });
    let guard = Guard::start(Box::new(wall.clone()), HOUR);
    watching(&wall);
    assert_eq!(orders(&wall), ["discord.exe"]);
    assert_eq!(status(guard.status()).idle, [1]);
}

#[test]
fn an_own_rule_is_put_once_what_it_names_is_seen() {
    let wall = world(|world| {
        world.saved = allowed(&[]);
        world.saved.custom = vec![CustomRule {
            remote: vec!["example.com".into()],
            ..own_rule("site", Decision::Allow)
        }];
    });
    let guard = Guard::start(Box::new(wall.clone()), HOUR);
    watching(&wall);
    assert_eq!(guard.rules().len(), 1);
    assert!(orders(&wall).is_empty());
    // It tries before the address is known: it asks, until the rule settles it.
    attempt(&wall, NEW);
    wait("notice", || status(guard.status()).notice.is_some());
    let applies = || wall.0.lock().unwrap().applies;
    let seen = Known {
        sites: BTreeSet::from([("example.com".into(), "162.159.135.232".parse().unwrap())]),
        ..Known::default()
    };
    guard.learn(seen.clone());
    assert_eq!(orders(&wall), ["site"]);
    let now = status(guard.status());
    assert_eq!((now.notice, now.waiting), (None, 0));
    let before = applies();
    guard.learn(seen);
    assert_eq!(applies(), before, "nothing new to put");
}

/// With a rule about a site that was seen, and a program that waits for an answer.
fn seen_and_waiting(tick: Duration) -> (FakeWall, Guard) {
    let wall = world(|world| {
        world.saved = allowed(&[OLD]);
        world.saved.custom = vec![CustomRule {
            remote: vec!["example.com".into()],
            ..own_rule("site", Decision::Block)
        }];
    });
    let guard = Guard::start(Box::new(wall.clone()), tick);
    watching(&wall);
    guard.learn(Known {
        sites: BTreeSet::from([("example.com".into(), "1.2.3.4".parse().unwrap())]),
        ..Known::default()
    });
    attempt(&wall, r"C:\rogue.exe");
    wait("notice", || status(guard.status()).notice.is_some());
    (wall, guard)
}

#[test]
fn nothing_is_lost_on_closing() {
    let (wall, guard) = seen_and_waiting(HOUR);
    drop(guard);
    {
        let mut world = wall.0.lock().unwrap();
        (world.sink, world.applied) = (None, None);
    }
    let guard = Guard::start(Box::new(wall.clone()), HOUR);
    watching(&wall);
    assert_eq!(orders(&wall), ["site"], "without seeing it again");
    let row = rows(&guard, &query()).remove(0);
    assert_eq!((&*row.name, row.status), ("rogue.exe", AppStatus::Pending));
    assert_eq!(row.signature.status, SignatureStatus::Unknown);
    let now = status(guard.status());
    assert_eq!((now.notice, now.waiting), (None, 1), "it does not nag");
    // Once it tries again it asks, with who signs it now.
    attempt(&wall, r"C:\rogue.exe");
    wait("notice", || status(guard.status()).notice.is_some());
    assert_eq!(
        status(guard.status()).notice.unwrap().signature,
        signature()
    );
}

#[test]
fn a_power_cut_loses_a_minute_at_most() {
    let (wall, _guard) = seen_and_waiting(Duration::from_millis(600));
    wait("it is kept", || {
        let again = Guard::start(
            Box::new(world(|world| {
                world.saved = wall.0.lock().unwrap().saved.clone();
            })),
            HOUR,
        );
        status(again.status()).waiting == 1
    });
}

#[test]
fn what_waits_can_be_forgotten() {
    let (_wall, guard) = seen_and_waiting(HOUR);
    let path = r"C:\rogue.exe".into();
    let now = status(guard.command(FirewallCommand::Forget { path }));
    assert_eq!((now.notice, now.waiting), (None, 0));
}

#[test]
fn what_is_decided_with_it_off_is_kept_and_holds_once_on() {
    let wall = world(|_| {});
    let guard = Guard::start(Box::new(wall.clone()), HOUR);
    status(guard.command(decide(OLD, Decision::Allow)));
    status(guard.command(FirewallCommand::Rules {
        rules: vec![own_rule("one", Decision::Block)],
    }));
    assert!(wall.0.lock().unwrap().applied.is_none());
    drop(guard);
    let guard = Guard::start(Box::new(wall.clone()), HOUR);
    assert_eq!(rows(&guard, &query())[0].status, AppStatus::Allowed);
    status(guard.command(FirewallCommand::Enable));
    assert_eq!(both(&wall, OLD).0, Some(Decision::Allow));
    assert_eq!(orders(&wall), ["one"]);
}

#[test]
fn an_own_rule_only_holds_during_its_hours() {
    let wall = world(|world| {
        world.saved = allowed(&[]);
        world.saved.custom = vec![CustomRule {
            hours: Some(Hours {
                days: [true; 7],
                from: 9 * 60,
                to: 10 * 60,
            }),
            ..own_rule("morning", Decision::Block)
        }];
    });
    let tick = Duration::from_millis(600);
    let _guard = Guard::start(Box::new(wall.clone()), tick);
    watching(&wall);
    assert!(orders(&wall).is_empty());
    wall.0.lock().unwrap().moment = (0, 9 * 60);
    wait("it starts", || orders(&wall) == ["morning"]);
    wall.0.lock().unwrap().moment = (0, 10 * 60);
    wait("it ends", || orders(&wall).is_empty());
}

fn import(allow: &[&str], block: &[&str]) -> FirewallCommand {
    let paths = |all: &[&str]| all.iter().map(|path| path.to_string()).collect();
    FirewallCommand::Import {
        allow: paths(allow),
        block: paths(block),
    }
}

#[test]
fn what_another_firewall_had_comes_in_at_once_without_touching_what_was_decided() {
    let wall = world(|world| {
        world.saved = allowed(&[]);
        world.saved.decide(r"C:\rogue.exe", Decision::Block, None);
    });
    let guard = Guard::start(Box::new(wall.clone()), HOUR);
    watching(&wall);
    let for_an_hour = FirewallCommand::AllowFor {
        path: r"C:\hour.exe".into(),
        minutes: 60,
    };
    status(guard.command(for_an_hour));
    let applies = || wall.0.lock().unwrap().applies;
    let before = applies();
    let allow = [r"c:\ROGUE.exe", r"C:\hour.exe", OLD, r"C:\a.exe"];
    status(guard.command(import(&allow, &[r"C:\b.exe"])));
    wait("signers", || {
        let world = wall.0.lock().unwrap();
        world.saved.find(OLD).unwrap().signer.is_some()
    });
    assert_eq!(
        applies(),
        before + 2,
        "once for all, and once their signers"
    );
    let saved = wall.0.lock().unwrap().saved.clone();
    let decision = |path| saved.find(path).map(|app| app.decision);
    assert_eq!(decision(r"C:\rogue.exe"), Some(Decision::Block));
    assert_eq!(decision(r"C:\hour.exe"), None);
    assert_eq!(decision(r"C:\a.exe"), Some(Decision::Allow));
    assert_eq!(decision(r"C:\b.exe"), Some(Decision::Block));
    // So their next version does not ask.
    attempt(&wall, NEW);
    wait("inheritance", || {
        wall.0.lock().unwrap().saved.find(NEW).is_some()
    });
}

#[test]
fn bringing_it_in_blocks_nothing_while_it_is_off_and_is_all_or_nothing() {
    let wall = world(|_| {});
    let guard = Guard::start(Box::new(wall.clone()), HOUR);
    assert!(!status(guard.command(import(&[OLD], &[]))).on);
    assert_eq!(rows(&guard, &query()).len(), 1);
    assert_eq!(wall.0.lock().unwrap().applied, None);
    wall.0.lock().unwrap().save_fails = true;
    let failed = guard.command(import(&[r"C:\a.exe"], &[r"C:\b.exe"]));
    assert_eq!(refused(failed), ErrorCode::Io);
    assert_eq!(rows(&guard, &query()).len(), 1);
}

/// `--turn-off-firewall` with the window open, which on closing would turn it on again.
#[test]
fn turned_off_from_outside_it_stays_off() {
    let turned_off = |wall: &FakeWall| {
        let mut world = wall.0.lock().unwrap();
        world.applied = None;
        world.saved.on = false;
    };
    let off = |wall: &FakeWall| {
        let world = wall.0.lock().unwrap();
        world.applied.is_none() && !world.saved.on
    };
    // It is noticed by itself.
    let wall = world(|world| world.saved = allowed(&[OLD]));
    let guard = Guard::start(Box::new(wall.clone()), Duration::from_millis(600));
    watching(&wall);
    turned_off(&wall);
    wait("off", || !status(guard.status()).on);
    drop(guard);
    assert!(off(&wall));
    // And nothing that is done before that puts the filters back.
    type Deed = fn(&Guard, &FakeWall);
    let deeds: [Deed; 4] = [
        |guard, _| drop(guard.command(decide(NEW, Decision::Allow))),
        |guard, _| guard.limit(BTreeSet::from(["discord.exe".into()])),
        |_, wall| attempt(wall, OLD),
        |_, wall| attempt(wall, r"C:\late.exe"),
    ];
    for deed in deeds {
        let wall = world(|world| world.saved = allowed(&[OLD]));
        let guard = Guard::start(Box::new(wall.clone()), HOUR);
        watching(&wall);
        turned_off(&wall);
        deed(&guard, &wall);
        drop(guard);
        assert!(off(&wall));
    }
    // It can be turned on again.
    let guard = Guard::start(Box::new(wall.clone()), HOUR);
    assert!(status(guard.command(FirewallCommand::Enable)).on);
}

#[test]
fn a_failure_with_the_filters_is_no_longer_said_once_they_are_in_place() {
    let wall = world(|world| world.saved = allowed(&[OLD]));
    let guard = Guard::start(Box::new(wall.clone()), Duration::from_millis(600));
    watching(&wall);
    let problem = || status(guard.status()).problem;
    wall.0.lock().unwrap().apply_fails = true;
    guard.limit(BTreeSet::from(["discord.exe".into()]));
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(problem(), Some(FirewallProblem::Filters), "still failing");
    wall.0.lock().unwrap().apply_fails = false;
    wait("recovery", || problem().is_none());
}

/// They go over the decision, so on its own it would be a lie.
#[test]
fn a_program_named_by_an_own_rule_says_so() {
    let wall = world(|world| world.saved = allowed(&[OLD, r"C:\other.exe"]));
    let guard = Guard::start(Box::new(wall.clone()), HOUR);
    let ruled = |rule: CustomRule| {
        status(guard.command(FirewallCommand::Rules { rules: vec![rule] }));
        let rows = rows(&guard, &query()).into_iter();
        let ruled = rows.filter(|row| row.ruled).map(|row| row.name);
        ruled.collect::<Vec<_>>()
    };
    let rule = CustomRule {
        programs: vec!["discord.exe".into()],
        ..own_rule("no", Decision::Block)
    };
    assert_eq!(ruled(rule.clone()), ["Discord.exe"]);
    assert!(ruled(CustomRule { on: false, ..rule }).is_empty());
    let any = own_rule("whichever program", Decision::Block);
    assert!(ruled(any).is_empty(), "it names nobody");
}
