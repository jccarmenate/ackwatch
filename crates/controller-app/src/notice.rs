//! The notices: a program wants to connect, has reached its quota, or does something unusual.

use std::time::{Duration, Instant};

use controller_protocol::{
    Alert, AlertCommand, Command, Decision, FirewallCommand, FirewallStatus, Notice, Period,
    QuotaNotice, SignatureStatus, What, can_be_cut,
};
use eframe::egui::{
    Button, Color32, FontId, Frame, Label, Margin, RichText, Ui, Vec2, accesskit, text::LayoutJob,
    vec2,
};

use crate::{alerts, firewall::HOUR, look::DARK, texts::Lang, views};

/// With a line more for each thing that is not always told.
pub fn size(shown: &Shown) -> Vec2 {
    let more = match &shown.news {
        News::Connect(notice) => {
            let place = notice.place.as_ref();
            let known = place.is_some_and(|place| place.country.is_some() || place.owner.is_some());
            let listed = place.is_some_and(|place| place.listed.is_some());
            let odd = suspicious(notice, Lang::En).is_some();
            1 + u8::from(known) + u8::from(listed) + u8::from(odd)
        }
        News::Alert(alert) => {
            u8::from(folder(alert).is_some())
                + u8::from(shown.failed || can_block(alert).is_some() && !shown.wall)
        }
        News::Quota(_) => 0,
    };
    vec2(360.0, 162.0 + 22.0 * f32::from(more))
}

/// Without an answer, it goes away. If it wanted to connect, it stays blocked.
const PATIENCE: Duration = Duration::from_secs(60);
/// It cannot be answered right after it appears: the click was meant for something else.
const CARE: Duration = Duration::from_millis(500);

/// Which notice is showing.
#[derive(Default)]
pub struct Notices {
    pub shown: Option<Shown>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum News {
    Connect(Notice),
    Quota(QuotaNotice),
    Alert(Alert),
}

impl News {
    /// What to tell the engine so that it goes away. It is also what tells one from another.
    pub fn dismiss(&self) -> Command {
        match self {
            News::Connect(Notice { path, .. }) => {
                Command::Firewall(FirewallCommand::Later { path: path.clone() })
            }
            News::Quota(QuotaNotice { name, .. }) => Command::QuotaSeen { name: name.clone() },
            // It is still unseen in the list.
            News::Alert(alert) => Command::Alerts(AlertCommand::Told { id: alert.id }),
        }
    }

    /// What is left to tell the engine once this answer has been carried out.
    pub fn after(&self, answer: &Command) -> Option<Command> {
        match (self, answer) {
            (News::Alert(Alert { id, .. }), Command::Firewall(_)) => {
                Some(Command::Alerts(AlertCommand::Seen { id: *id }))
            }
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq)]
pub struct Shown {
    pub news: News,
    pub since: Instant,
    /// It was answered and could not be applied.
    pub failed: bool,
    /// The firewall is on.
    pub wall: bool,
}

impl Notices {
    /// What to tell the engine, if time has run out.
    pub fn update(
        &mut self,
        status: &FirewallStatus,
        quota: Option<&QuotaNotice>,
        alert: Option<&Alert>,
        busy: impl FnOnce() -> bool,
        now: Instant,
    ) -> Option<Command> {
        let asking = status.notice.clone().map(News::Connect);
        let asking = asking.filter(|_| status.on && status.available);
        // First, whoever is waiting for an answer.
        let news = asking.or(quota.cloned().map(News::Quota));
        let news = news.or(alert.cloned().map(News::Alert));
        let Some(news) = news.filter(|_| !busy()) else {
            self.shown = None;
            return None;
        };
        match &mut self.shown {
            Some(shown) if shown.news.dismiss() == news.dismiss() => {
                shown.wall = status.on;
                if now.duration_since(shown.since) >= PATIENCE {
                    self.shown = None;
                    return Some(news.dismiss());
                }
                // Nothing else changes while it is being read.
                match (&mut shown.news, news) {
                    (News::Connect(old), News::Connect(new)) => old.more = new.more,
                    // Checking it may take longer than telling about it.
                    (News::Alert(old), News::Alert(new)) => old.signature = new.signature,
                    _ => {}
                }
            }
            _ => {
                self.shown = Some(Shown {
                    news,
                    since: now,
                    failed: false,
                    wall: status.on,
                });
            }
        }
        None
    }
}

pub fn show(ui: &mut Ui, shown: &Shown, lang: Lang, now: Instant) -> Option<Command> {
    let back = Frame::new()
        .fill(Color32::from_black_alpha(235))
        .corner_radius(8)
        .inner_margin(Margin::same(14));
    back.show(ui, |ui| {
        ui.set_min_size(ui.available_size());
        ui.spacing_mut().interact_size.y = 0.0;
        ui.spacing_mut().item_spacing = vec2(8.0, 6.0);
        ui.visuals_mut().override_text_color = Some(DARK.ink);
        let age = now.duration_since(shown.since);
        let ready = age >= CARE;
        if !ready {
            ui.request_repaint_after(CARE - age);
        }
        match &shown.news {
            News::Connect(notice) => connect(ui, notice, shown.failed, ready, lang),
            News::Quota(notice) => quota(ui, notice, ready, lang),
            News::Alert(alert) => unusual(ui, shown, alert, ready, lang),
        }
    })
    .inner
}

fn line(ui: &mut Ui, text: String, size: f32, color: Color32) {
    let text = RichText::new(text).size(size).color(color);
    ui.add(Label::new(text).truncate());
}

fn quota(ui: &mut Ui, notice: &QuotaNotice, ready: bool, lang: Lang) -> Option<Command> {
    let t = lang.t();
    let quota = notice.quota;
    let title = t.quota_reached.replace("{name}", &notice.name);
    line(ui, title, 16.0, Color32::WHITE);
    let used = views::against(Some(notice.used), quota, lang);
    let used = format!("{used}, {}", views::period(quota.period, t));
    line(ui, used, 13.0, DARK.ink);
    let then = match (notice.blocked, quota.block, quota.period) {
        (true, _, Period::Day) => t.quota_cut_day,
        (true, _, Period::Month) => t.quota_cut_month,
        (false, true, _) => t.quota_not_cut,
        (false, false, _) => t.quota_told,
    };
    ui.add(Label::new(RichText::new(then).size(13.0)).wrap());
    ui.add_space(4.0);
    let read = ui.add_enabled(ready, Button::new(t.quota_ok));
    let name = notice.name.clone();
    read.clicked().then_some(Command::QuotaSeen { name })
}

/// From where it has connected: it may only have the name of a known one.
fn folder(alert: &Alert) -> Option<&str> {
    let path = alert.path.as_deref();
    let about = matches!(alert.what, What::Connected { .. } | What::Listed { .. });
    let path = path.filter(|_| about);
    Some(path?.rsplit_once('\\')?.0)
}

/// The program that the firewall could block. Not the services of Windows: they would all go.
fn can_block(alert: &Alert) -> Option<&String> {
    let name = alert.name.as_deref()?;
    alert.path.as_ref().filter(|_| can_be_cut(name))
}

/// What there is to be wary of in a program that asks to connect.
fn suspicious(notice: &Notice, lang: Lang) -> Option<&'static str> {
    let t = lang.t();
    match notice.signature.status {
        SignatureStatus::Invalid => Some(t.fw_broken),
        SignatureStatus::Unsigned if notice.moved => Some(t.fw_moved),
        _ => None,
    }
}

/// `Told` is that it is to be seen in the list.
fn unusual(ui: &mut Ui, shown: &Shown, alert: &Alert, ready: bool, lang: Lang) -> Option<Command> {
    let t = lang.t();
    let font = FontId::proportional(16.0);
    let title = alerts::title(alert, t);
    let mut title = LayoutJob::simple(title, font, Color32::WHITE, ui.available_width());
    title.wrap.max_rows = 2;
    ui.add(Label::new(title));
    let signature = alert.signature.as_ref();
    let signature = signature.map(|signature| views::signature(signature, lang));
    for text in signature
        .into_iter()
        .chain([alerts::details(&alert.what, lang)])
        .chain(folder(alert).map(String::from))
    {
        line(ui, text, 13.0, DARK.ink);
    }
    let path = can_block(alert);
    if shown.failed {
        line(ui, t.fw_notice_failed.into(), 12.0, Color32::WHITE);
    } else if path.is_some() && !shown.wall {
        line(ui, t.menu_block_off.into(), 12.0, DARK.quiet);
    }
    ui.add_space(4.0);
    let id = alert.id;
    let block = path
        .filter(|_| shown.wall)
        .map(|path| FirewallCommand::Decide {
            path: path.clone(),
            decision: Decision::Block,
        });
    let block = block.map(|order| (t.fw_block, Command::Firewall(order)));
    let mut answer = None;
    ui.horizontal(|ui| {
        let own = [
            (t.alert_see, Command::Alerts(AlertCommand::Told { id })),
            (t.quota_ok, Command::Alerts(AlertCommand::Seen { id })),
        ];
        for (text, order) in block.into_iter().chain(own) {
            if ui.add_enabled(ready, Button::new(text)).clicked() {
                answer = Some(order);
            }
        }
    });
    answer
}

fn connect(ui: &mut Ui, notice: &Notice, failed: bool, ready: bool, lang: Lang) -> Option<Command> {
    let t = lang.t();
    let mut answer = None;
    let title = if notice.inbound {
        t.fw_wants_in
    } else {
        t.fw_wants_out
    };
    line(
        ui,
        title.replace("{name}", &notice.name),
        16.0,
        Color32::WHITE,
    );
    line(ui, t.fw_held.into(), 13.0, DARK.warn);
    line(
        ui,
        views::signature(&notice.signature, lang),
        13.0,
        DARK.ink,
    );
    if let Some(odd) = suspicious(notice, lang) {
        line(ui, odd.into(), 13.0, Color32::WHITE);
    }
    let proto = notice
        .proto
        .map(|proto| format!("{proto:?}").to_uppercase());
    let way = if notice.inbound {
        t.fw_inbound
    } else {
        t.fw_outbound
    };
    let parts = [
        Some(views::endpoint(&notice.remote)),
        proto,
        Some(way.into()),
    ];
    let parts: Vec<String> = parts.into_iter().flatten().collect();
    line(ui, parts.join(", "), 13.0, DARK.ink);
    if let Some(place) = &notice.place {
        let country = place.country.as_ref();
        let country = country.map(|country| country.name(lang == Lang::Es));
        let known: Vec<_> = country.into_iter().chain(place.owner.as_deref()).collect();
        if !known.is_empty() {
            line(ui, known.join(", "), 13.0, DARK.ink);
        }
        if place.listed.is_some() {
            line(ui, t.listed_notice.into(), 13.0, Color32::WHITE);
        }
    }
    line(ui, notice.path.clone(), 12.0, DARK.quiet);
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        let path = || notice.path.clone();
        let decide = |decision| FirewallCommand::Decide {
            path: path(),
            decision,
        };
        for (text, order) in [
            (t.fw_allow, decide(Decision::Allow)),
            (
                t.fw_hour,
                FirewallCommand::AllowFor {
                    path: path(),
                    minutes: HOUR,
                },
            ),
            (t.fw_block, decide(Decision::Block)),
            (t.fw_later, FirewallCommand::Later { path: path() }),
        ] {
            let button = ui.add_enabled(ready, Button::new(text));
            if text == t.fw_hour {
                let whole = |node: &mut accesskit::Node| node.set_label(t.fw_allow_hour);
                ui.ctx().accesskit_node_builder(button.id, whole);
            }
            if button.clicked() {
                answer = Some(Command::Firewall(order));
            }
        }
        let more = match (failed, notice.more) {
            (true, _) => t.fw_notice_failed.into(),
            (false, 0) => String::new(),
            (false, more) => t.fw_more.replace("{count}", &more.to_string()),
        };
        line(ui, more, 12.0, DARK.quiet);
    });
    answer
}

#[cfg(test)]
mod tests {
    use controller_protocol::{Endpoint, Event, Place, Pointed, Signature};
    use egui_kittest::{Harness, kittest::Queryable};

    use super::*;
    use crate::fake::canonical;

    fn status(path: &str) -> FirewallStatus {
        let mut events = canonical().into_iter();
        let found = events.find_map(|event| match event {
            Event::Firewall(status) if status.on => Some(*status),
            _ => None,
        });
        let mut status = found.unwrap();
        status.notice.as_mut().unwrap().path = path.into();
        status
    }

    fn after(start: Instant, seconds: f64) -> Instant {
        start + Duration::from_secs_f64(seconds)
    }

    #[test]
    fn one_at_a_time_and_each_with_its_minute() {
        let start = Instant::now();
        let mut notices = Notices::default();
        assert_eq!(
            notices.update(&status("a"), None, None, || false, start),
            None
        );
        assert_eq!(
            notices.update(&status("a"), None, None, || false, after(start, 59.0)),
            None
        );
        let later = Command::Firewall(FirewallCommand::Later { path: "a".into() });
        let over = notices.update(&status("a"), None, None, || false, after(start, 60.0));
        assert_eq!(over, Some(later));
        assert!(notices.shown.is_none());
        assert_eq!(
            notices.update(&status("b"), None, None, || false, after(start, 61.0)),
            None
        );
        assert_eq!(
            notices.update(&status("b"), None, None, || false, after(start, 119.0)),
            None
        );
        let news = &notices.shown.as_ref().unwrap().news;
        assert!(matches!(news, News::Connect(notice) if notice.path == "b"));
    }

    #[test]
    fn it_does_not_interrupt_a_game_nor_speak_when_off() {
        let start = Instant::now();
        let mut notices = Notices::default();
        assert_eq!(
            notices.update(&status("a"), None, None, || true, start),
            None
        );
        assert!(notices.shown.is_none());
        notices.update(&status("a"), None, None, || false, start);
        assert!(notices.shown.is_some());
        // Time does not run while a game is on: on return it starts again.
        assert_eq!(
            notices.update(&status("a"), None, None, || true, after(start, 70.0)),
            None
        );
        assert_eq!(
            notices.update(&status("a"), None, None, || false, after(start, 71.0)),
            None
        );
        assert!(notices.shown.is_some());
        for off in [
            FirewallStatus {
                on: false,
                ..status("a")
            },
            FirewallStatus {
                available: false,
                ..status("a")
            },
            FirewallStatus {
                notice: None,
                ..status("a")
            },
        ] {
            assert_eq!(notices.update(&off, None, None, || false, start), None);
            assert!(notices.shown.is_none());
        }
    }

    struct Stage {
        shown: Shown,
        now: Instant,
        answers: Vec<Command>,
    }

    fn stage(change: impl FnOnce(&mut Shown), seconds: f64) -> Harness<'static, Stage> {
        let since = Instant::now();
        let mut shown = Shown {
            news: News::Connect(status(r"C:\Discord\Discord.exe").notice.unwrap()),
            since,
            failed: false,
            wall: true,
        };
        change(&mut shown);
        let size = size(&shown);
        let state = Stage {
            shown,
            now: after(since, seconds),
            answers: Vec::new(),
        };
        let mut harness = Harness::builder()
            .with_size(size)
            .allow_missing_glyphs()
            .with_context_setup(crate::look::install)
            .build_ui_state(
                |ui, stage: &mut Stage| {
                    let answer = show(ui, &stage.shown, Lang::Es, stage.now);
                    stage.answers.extend(answer);
                },
                state,
            );
        harness.run_steps(3);
        harness
    }

    #[test]
    fn it_says_who_and_where() {
        let harness = stage(|_| {}, 1.0);
        harness.get_by_label("Discord.exe quiere conectarse");
        harness.get_by_label("Bloqueado hasta que respondas");
        harness.get_by_label_contains("Discord Inc.");
        harness.get_by_label("162.159.135.232:443, TCP, saliente");
        harness.get_by_label("1 más esperan");

        let harness = stage(
            |shown| {
                shown.failed = true;
                let News::Connect(notice) = &mut shown.news else {
                    unreachable!()
                };
                (notice.inbound, notice.proto) = (true, None);
                notice.remote = Endpoint {
                    ip: "2001:db8::1".into(),
                    port: 0,
                };
                notice.signature = Signature {
                    status: SignatureStatus::Unsigned,
                    signer: None,
                };
            },
            1.0,
        );
        harness.get_by_label("Alguien quiere conectarse a Discord.exe");
        harness.get_by_label("Sin firma");
        harness.get_by_label("[2001:db8::1]:0, entrante");
        harness.get_by_label_contains("No se pudo");
    }

    #[test]
    fn the_buttons_answer_but_not_in_the_first_half_second() {
        let path = || r"C:\Discord\Discord.exe".to_string();
        let decide = |decision| FirewallCommand::Decide {
            path: path(),
            decision,
        };
        for (button, answer) in [
            ("Permitir", decide(Decision::Allow)),
            (
                "Permitir 1 hora",
                FirewallCommand::AllowFor {
                    path: path(),
                    minutes: 60,
                },
            ),
            ("Bloquear", decide(Decision::Block)),
            ("Más tarde", FirewallCommand::Later { path: path() }),
        ] {
            let mut harness = stage(|_| {}, 0.4);
            harness.get_by_label(button).click();
            harness.run_steps(3);
            assert_eq!(harness.state().answers, []);
            harness.state_mut().now += Duration::from_millis(100);
            harness.run_steps(2);
            harness.get_by_label(button).click();
            harness.run_steps(3);
            assert_eq!(harness.state().answers, [Command::Firewall(answer)]);
        }
    }

    #[test]
    fn what_is_odd_about_who_asks_is_told_apart() {
        use SignatureStatus::{Invalid, Unsigned, Valid};
        let (broken, disguised) = ("La firma de su archivo no es válida", "Se llama como otro");
        for (status, moved, expected) in [
            (Invalid, false, Some(broken)),
            (Unsigned, true, Some(disguised)),
            (Unsigned, false, None),
            (Valid, true, None),
        ] {
            let change = |shown: &mut Shown| {
                let News::Connect(notice) = &mut shown.news else {
                    unreachable!()
                };
                notice.signature.status = status;
                notice.moved = moved;
            };
            let harness = stage(change, 1.0);
            for text in [broken, disguised] {
                let told = harness.query_by_label_contains(text).is_some();
                assert_eq!(told, expected == Some(text), "{status:?} {moved}");
            }
            let size = size(&harness.state().shown);
            let button = harness.get_by_label("Bloquear").rect();
            assert!(button.bottom() < size.y - 8.0, "{button}");
        }
    }

    #[test]
    fn everything_fits_with_a_very_long_path() {
        for placed in [true, false] {
            fits(placed);
        }
    }

    fn fits(placed: bool) {
        let harness = stage(
            |shown| {
                let News::Connect(notice) = &mut shown.news else {
                    unreachable!()
                };
                notice.path = format!(r"C:\{}\a.exe", "long folder".repeat(20));
                notice.name = "very long name".repeat(8);
                let owner = "very long owner".repeat(8);
                notice.place.as_mut().unwrap().owner = Some(owner);
                notice.place.take_if(|_| !placed);
            },
            1.0,
        );
        let owner = harness.query_by_label_contains("very long owner");
        assert_eq!(owner.is_some(), placed);
        let size = size(&harness.state().shown);
        for button in ["Permitir", "Permitir 1 hora", "Bloquear", "Más tarde"] {
            let rect = harness.get_by_label(button).rect();
            assert!(
                rect.right() < size.x && rect.bottom() < size.y - 8.0,
                "{rect}"
            );
        }
    }

    fn reached(change: impl FnOnce(&mut QuotaNotice)) -> QuotaNotice {
        let mut events = canonical().into_iter();
        let found = events.find_map(|event| match event {
            Event::QuotaStatus { notice, .. } => notice,
            _ => None,
        });
        let mut notice = found.unwrap();
        change(&mut notice);
        notice
    }

    #[test]
    fn a_quota_waits_behind_who_wants_to_connect_and_is_told_with_it_off() {
        let start = Instant::now();
        let mut notices = Notices::default();
        let quota = reached(|_| {});
        notices.update(&status("a"), Some(&quota), None, || false, start);
        let shown = |notices: &Notices| notices.shown.clone().unwrap().news;
        assert!(matches!(shown(&notices), News::Connect(_)));
        let off = FirewallStatus::default();
        notices.update(&off, Some(&quota), None, || false, start);
        assert_eq!(shown(&notices), News::Quota(quota.clone()));
        // It keeps growing, but it is the same notice.
        let more = reached(|quota| quota.used += 1);
        let over = notices.update(&off, Some(&more), None, || false, after(start, 60.0));
        assert_eq!(over, Some(quota_seen()));
    }

    fn quota_seen() -> Command {
        Command::QuotaSeen {
            name: "chrome.exe".into(),
        }
    }

    #[test]
    fn a_quota_says_how_much_and_what_happens() {
        let say = |change: fn(&mut QuotaNotice), expected: &str| {
            let news = News::Quota(reached(change));
            let harness = stage(|shown| shown.news = news, 1.0);
            harness.get_by_label("chrome.exe ha llegado a su cuota");
            harness.get_by_label_contains(expected);
            let button = harness.get_by_label("Entendido").rect();
            let size = size(&harness.state().shown);
            assert!(button.bottom() < size.y - 8.0, "{button}");
            harness
        };
        let mut harness = say(|_| {}, "hasta que vuelva a haber margen");
        harness.get_by_label("3 GB de 2 GB, 30 días");
        harness.get_by_label("Entendido").click();
        harness.run_steps(3);
        assert_eq!(harness.state().answers, [quota_seen()]);
        say(|notice| notice.quota.period = Period::Day, "hasta mañana");
        say(|notice| notice.blocked = false, "está desactivado");
        let only_tells = |notice: &mut QuotaNotice| {
            (notice.blocked, notice.quota.block) = (false, false);
        };
        say(only_tells, "sigue conectado");
    }

    fn alert(change: impl FnOnce(&mut Alert)) -> Alert {
        let mut events = canonical().into_iter();
        let found = events.find_map(|event| match event {
            Event::Alerts(status) => status.notice,
            _ => None,
        });
        let mut alert = found.unwrap();
        change(&mut alert);
        alert
    }

    #[test]
    fn an_alert_waits_behind_the_rest_and_ends_by_itself_unseen() {
        let start = Instant::now();
        let mut notices = Notices::default();
        let (off, quota) = (FirewallStatus::default(), reached(|_| {}));
        let checking = alert(|alert| {
            alert.signature.as_mut().unwrap().status = SignatureStatus::Pending;
        });
        notices.update(&off, Some(&quota), Some(&checking), || false, start);
        let shown = |notices: &Notices| notices.shown.clone().unwrap().news;
        assert!(matches!(shown(&notices), News::Quota(_)));
        notices.update(&off, None, Some(&checking), || true, start);
        assert!(notices.shown.is_none());
        notices.update(&off, None, Some(&checking), || false, start);
        assert_eq!(shown(&notices), News::Alert(checking));
        // Who signed it is known later, and it is the same notice.
        let known = alert(|_| {});
        let over = notices.update(&off, None, Some(&known), || false, after(start, 59.0));
        assert_eq!((over, shown(&notices)), (None, News::Alert(known.clone())));
        let over = notices.update(&off, None, Some(&known), || false, after(start, 60.0));
        let told = AlertCommand::Told { id: known.id };
        assert_eq!(over, Some(Command::Alerts(told)));
    }

    #[test]
    fn an_alert_says_what_happened_and_its_buttons_answer() {
        let block = FirewallCommand::Decide {
            path: r"C:\Tools\curl.exe".into(),
            decision: Decision::Block,
        };
        let seen = Command::Alerts(AlertCommand::Seen { id: 4 });
        let news = News::Alert(alert(|_| {}));
        // Once it is blocked there is nothing left to look at.
        assert_eq!(
            news.after(&Command::Firewall(block.clone())),
            Some(seen.clone())
        );
        assert_eq!(news.after(&seen), None);
        for (button, answer) in [
            ("Entendido", seen),
            ("Ver", Command::Alerts(AlertCommand::Told { id: 4 })),
            ("Bloquear", Command::Firewall(block)),
        ] {
            let mut harness = stage(|shown| shown.news = news.clone(), 1.0);
            harness.get_by_label("Otro curl.exe, de otra carpeta, se ha conectado a Internet");
            harness.get_by_label("Sin firma");
            harness.get_by_label("example.com, Alemania, Example Hosting");
            harness.get_by_label(r"C:\Tools");
            harness.get_by_label(button).click();
            harness.run_steps(3);
            assert_eq!(harness.state().answers, [answer]);
        }
    }

    #[test]
    fn an_alert_only_offers_to_block_what_the_firewall_can() {
        let off = "Para bloquear, activa antes el cortafuegos";
        for (name, wall, failed, blocks, told) in [
            ("curl.exe", true, false, true, None),
            ("curl.exe", false, false, false, Some(off)),
            ("curl.exe", true, true, true, Some("No se pudo aplicar")),
            // It would leave Windows without any of its services.
            ("svchost.exe", true, false, false, None),
        ] {
            let change = |shown: &mut Shown| {
                shown.news = News::Alert(alert(|alert| alert.name = Some(name.into())));
                (shown.wall, shown.failed) = (wall, failed);
            };
            let harness = stage(change, 1.0);
            assert_eq!(harness.query_by_label("Bloquear").is_some(), blocks);
            for text in [off, "No se pudo aplicar"] {
                let found = harness.query_by_label_contains(text).is_some();
                assert_eq!(found, told == Some(text), "{name} {wall} {failed}");
            }
            let button = harness.get_by_label("Entendido").rect();
            assert!(button.bottom() < size(&harness.state().shown).y - 8.0);
        }
    }

    fn listed() -> What {
        What::Listed {
            remote: Some(Endpoint {
                ip: "2001:db8:1111:2222:3333:4444:5555:6666".into(),
                port: 443,
            }),
            host: None,
            place: Some(Place {
                listed: Some("2001:db8:1111::/48".into()),
                ..Place::default()
            }),
        }
    }

    #[test]
    fn a_network_with_a_bad_name_is_told() {
        let about = alert(|alert| alert.what = listed());
        let harness = stage(|shown| shown.news = News::Alert(about), 1.0);
        harness.get_by_label("curl.exe se ha conectado a una red con mala fama");
        harness.get_by_label_contains("red 2001:db8:1111::/48");

        // And also when it asks for permission, with whatever else is known of it.
        for (owner, height) in [(None, 206.0), (Some("Edge"), 228.0)] {
            let place = Place {
                country: None,
                owner: owner.map(Into::into),
                listed: Some("203.0.113.0/24".into()),
            };
            let change = |shown: &mut Shown| {
                let News::Connect(notice) = &mut shown.news else {
                    unreachable!()
                };
                notice.place = Some(place);
            };
            let harness = stage(change, 1.0);
            assert_eq!(size(&harness.state().shown).y, height);
            harness.get_by_label("Esa red tiene mala fama (Spamhaus)");
            let button = harness.get_by_label("Bloquear").rect();
            assert!(button.bottom() < height - 8.0, "{button}");
        }
    }

    #[test]
    fn an_alert_fits_whatever_it_is_about() {
        for what in [
            alert(|_| {}).what,
            listed(),
            What::Listening {
                port: 65_535,
                more: vec![65_535; 100],
            },
            What::Spike {
                used: 123_456_789_012,
                usual: 12_345_678_901,
            },
            What::Proxy { now: vec![] },
            What::Dns {
                adapter: "very long name".repeat(8),
                now: vec!["2606:4700:4700::1111".into(); 4],
            },
            What::Hosts {
                names: vec![
                    Pointed {
                        name: "very-long-name.".repeat(8),
                        address: "2606:4700:4700::1111".into(),
                    };
                    3
                ],
                total: 5_000,
            },
        ] {
            let proxy = matches!(
                what,
                What::Proxy { .. } | What::Dns { .. } | What::Hosts { .. }
            );
            let about = alert(|alert| {
                alert.what = what;
                alert.name = (!proxy).then(|| "very long name".repeat(8));
                alert.path.take_if(|_| proxy);
                alert.signature.take_if(|_| proxy);
            });
            let harness = stage(|shown| shown.news = News::Alert(about), 1.0);
            let size = size(&harness.state().shown);
            let block = "Bloquear";
            assert_eq!(harness.query_by_label(block).is_none(), proxy);
            for button in ["Entendido", "Ver", block] {
                let Some(button) = harness.query_by_label(button) else {
                    continue;
                };
                let rect = button.rect();
                assert!(
                    rect.right() < size.x - 8.0 && rect.bottom() < size.y - 8.0,
                    "{rect}"
                );
            }
        }
    }
}
