//! The firewall tab.

use std::{
    path::PathBuf,
    sync::mpsc::{Receiver, TryRecvError, channel},
};

use controller_engine::simplewall::Profile;
use controller_protocol::{
    AppStatus, Command, CustomRule, Decision, Event, FirewallCommand, FirewallProblem, FirewallRow,
    FirewallStatus, Query, View, WindowsRule,
};
use eframe::egui::{
    Align, Button, CentralPanel, Checkbox, Frame, Id, Key, Label, Layout, Margin, Modal, Modifiers,
    Panel, Popup, RichText, ScrollArea, Ui, vec2,
};

use controller_win::simplewall;

use crate::{
    detail::{close, fact, named},
    format::age,
    hours::Dialog,
    icons,
    look::{WARNING, info, light, palette, warning},
    poll::Poll,
    quota::Answer,
    rules::{self, Asked},
    table::{Ask, Chosen, Program, Table, now_ms},
    texts::{Lang, Texts},
    views::{self, endpoint, signature},
    window::{Action, Told, aside},
};

const EVERY: f64 = 0.5;
/// What a permission for a while lasts, in minutes.
pub const HOUR: u32 = 60;
/// With less, the button that brings the decisions of simplewall goes in a row of its own.
const ONE_ROW: f32 = 740.0;

/// What can be done with the chosen programs.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Change {
    Allow,
    Hour,
    Block,
    /// Asking for the hours when they stay blocked.
    Hours,
    Forget,
}

/// The name of each one and, if it takes more, what it does.
pub fn changes(t: &'static Texts) -> [(&'static str, Option<&'static str>, Change); 5] {
    [
        (t.fw_allow, None, Change::Allow),
        (t.fw_allow_hour, Some(t.fw_allow_hour_help), Change::Hour),
        (t.fw_block, None, Change::Block),
        (t.hours_menu, None, Change::Hours),
        (t.fw_forget, Some(t.fw_forget_help), Change::Forget),
    ]
}

#[derive(Clone, Copy, PartialEq)]
enum Side {
    Windows,
    Own,
}

pub struct Firewall {
    status: Poll<(), FirewallStatus>,
    /// "Turn off" was pressed and is still to be confirmed.
    leaving: bool,
    /// Which rules are showing beside the table. With them, no program is chosen.
    side: Option<Side>,
    /// The last program chosen. `None`: it is no longer in the list.
    row: Poll<String, Option<FirewallRow>>,
    hours: Option<Dialog>,
    rule: Option<rules::Dialog>,
    /// Whether there is something of simplewall to bring.
    pub importable: bool,
    import: Option<Import>,
}

/// What simplewall had decided.
enum Import {
    /// `None`: it is not understood.
    Reading(Receiver<Option<Profile>>),
    /// To be confirmed.
    Sure(Profile),
}

/// The command and, if it could not be done, why.
pub fn command(ask: Ask, command: FirewallCommand) -> Result<FirewallStatus, String> {
    match ask(Command::Firewall(command)).into_iter().next() {
        Some(Event::Firewall(status)) => Ok(*status),
        Some(Event::Error { message, .. }) => Err(message),
        _ => Err(String::new()),
    }
}

pub fn status(ask: Ask) -> Option<FirewallStatus> {
    match ask(Command::FirewallStatus).into_iter().next()? {
        Event::Firewall(status) => Some(*status),
        _ => None,
    }
}

/// What was decided about a program. `None`: nothing yet.
pub fn rule(ask: Ask, path: &str) -> Option<FirewallRow> {
    let query = Query {
        view: View::Firewall,
        filter: path.into(),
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
        limit: 100,
    };
    let Some(Event::FirewallRows { rows, .. }) = ask(Command::Query(query)).into_iter().next()
    else {
        return None;
    };
    let own = |row: &FirewallRow| row.path.eq_ignore_ascii_case(path);
    rows.into_iter().find(own)
}

/// Amber too if one of the user's own rules names it: it may hold only for some sites or ports, so
/// neither green nor red would be true.
pub fn shown(row: &FirewallRow) -> AppStatus {
    match row.ruled {
        true => AppStatus::Pending,
        false => row.status,
    }
}

fn word(status: AppStatus, t: &'static Texts) -> &'static str {
    match status {
        AppStatus::Pending => t.pending,
        AppStatus::Allowed => t.allowed,
        AppStatus::Blocked => t.blocked,
        AppStatus::OverQuota => t.over_quota,
        AppStatus::OffHours => t.off_hours,
        AppStatus::Temporary => t.temporary,
    }
}

/// What the firewall does with a program, and the buttons that change it. `able`: it can be changed.
pub fn decision(
    ui: &mut Ui,
    decided: Option<&FirewallRow>,
    able: bool,
    path: &str,
    name: &str,
    t: &'static Texts,
) -> Option<Chosen> {
    use AppStatus::{Allowed, Blocked, OffHours, OverQuota, Temporary};
    let rule = decided.map(|row| row.status);
    let mut chosen = None;
    ui.horizontal_wrapped(|ui| {
        if let Some(row) = decided {
            light(ui, shown(row));
        }
        ui.label(rule.map_or(t.rule_none, |rule| word(rule, t)));
        if decided.is_some_and(|row| row.ruled) {
            let text = ui.colored_label(palette(ui).quiet, t.ruled);
            text.on_hover_text(t.ruled_help);
        }
        let decide = |decision| Chosen::Decide {
            programs: vec![Program {
                path: path.into(),
                name: name.into(),
            }],
            decision,
        };
        let pass = Chosen::Pass {
            path: path.into(),
            name: name.into(),
        };
        // Allowing it again would not give it more quota or more hours.
        for (done, text, order) in [
            (
                &[Allowed, OverQuota, OffHours][..],
                t.fw_allow,
                decide(Decision::Allow),
            ),
            (&[Allowed, Temporary], t.fw_allow_hour, pass),
            (&[Blocked], t.fw_block, decide(Decision::Block)),
        ] {
            if rule.is_some_and(|rule| done.contains(&rule)) {
                continue;
            }
            let button = ui.add_enabled(able, Button::new(text));
            if button.on_disabled_hover_text(t.fw_need_admin).clicked() {
                chosen = Some(order);
            }
        }
    });
    chosen
}

impl Firewall {
    pub fn new() -> Self {
        Self {
            status: Poll::new(EVERY),
            leaving: false,
            side: None,
            row: Poll::new(EVERY),
            hours: None,
            rule: None,
            importable: false,
            import: None,
        }
    }

    /// Reads that profile of simplewall, to ask what to do with it. On its own thread: it looks at
    /// whether hundreds of programs still exist, and some may be on a network drive.
    pub fn import(&mut self, path: PathBuf, ui: &Ui) {
        let (tell, answer) = channel();
        let ctx = ui.ctx().clone();
        std::thread::spawn(move || {
            let _ = tell.send(simplewall::read(&path));
            ctx.request_repaint();
        });
        self.import = Some(Import::Reading(answer));
    }

    pub fn refresh(&mut self, now: f64, ask: Ask) {
        self.status.refresh((), now, |()| status(ask));
    }

    pub fn status(&self) -> Option<&FirewallStatus> {
        self.status.value()
    }

    /// It blocks, and can be told what.
    pub fn active(&self) -> bool {
        let status = self.status.value();
        status.is_some_and(|status| status.on && status.available)
    }

    /// Opens the dialog of a new rule with this already written.
    pub fn write(&mut self, rule: CustomRule) {
        self.side = Some(Side::Own);
        self.rule = Some(rules::Dialog::new(None, rule));
    }

    /// How many programs are waiting for an answer, if it is on.
    pub fn waiting(&self) -> Option<u32> {
        let on = self.status.value().filter(|status| status.on);
        on.map(|status| status.waiting)
    }

    pub fn show(
        &mut self,
        ui: &mut Ui,
        ask: Ask,
        table: &mut Table,
        filter: &str,
        message: &mut Told,
        lang: Lang,
    ) -> Option<Action> {
        let t = lang.t();
        let status = self.status.value()?.clone();
        let colors = palette(ui);
        let paper = Frame::new().fill(colors.paper);
        let strip = paper.inner_margin(Margin::symmetric(12, 6));
        let mut orders = Vec::new();
        let mut action = None;

        if let Some(text) = problem(&status, t) {
            Panel::top("firewall problem").frame(strip).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(WARNING).size(16.0).color(colors.warn));
                    ui.label(text);
                });
            });
        }
        if !status.available {
            Panel::top("administrator").frame(strip).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(t.fw_need_admin);
                    if ui.button(t.relaunch).clicked() {
                        action = Some(Action::Elevate);
                    }
                });
            });
        }
        Panel::top("commands").frame(strip).show(ui, |ui| {
            let some = self.importable || status.simplewall;
            let apart = some && ui.available_width() < ONE_ROW;
            let mut import = |ui: &mut Ui| {
                let import = ui.add_enabled(status.available, Button::new(t.import));
                if import.on_hover_text(t.import_help).clicked() {
                    action = Some(Action::ImportRules);
                }
            };
            if apart {
                import(ui);
            }
            ui.horizontal(|ui| {
                if some && !apart {
                    import(ui);
                }
                self.state(ui, &status, t, &mut orders);
            });
        });
        if self.side.is_some() {
            table.clear();
        }
        let mut asked = None;
        let count = table.selected().count();
        if let Some(path) = table.selected().last() {
            let now = ui.input(|input| input.time);
            self.row
                .refresh(path.into(), now, |path| Some(rule(&mut *ask, path)));
            if let Some(Some(row)) = self.row.value() {
                // Closing a dialog must not close this too.
                let dialog = self.hours.is_some() || self.rule.is_some() || self.import.is_some();
                let esc =
                    |ui: &Ui| ui.input_mut(|input| input.consume_key(Modifiers::NONE, Key::Escape));
                if !dialog && !Popup::is_any_open(ui.ctx()) && esc(ui) {
                    asked = Some(Chosen::Close);
                }
                let panel = Panel::right("rules").resizable(false).exact_size(340.0);
                let panel = panel
                    .frame(paper.inner_margin(12))
                    .show(ui, |ui| program(ui, row, count, status.available, lang));
                asked = asked.or(panel.inner);
            }
        }
        if let Some(which) = self.side {
            let side = paper.inner_margin(12);
            let panel = Panel::right("rules").resizable(false).exact_size(340.0);
            panel.frame(side).show(ui, |ui| match which {
                Side::Windows => windows(ui, &status, t, &mut orders),
                Side::Own => match rules::panel(ui, &status, t) {
                    Some(Asked::Set(rules)) => orders.push(FirewallCommand::Rules { rules }),
                    Some(Asked::Write(dialog)) => self.rule = Some(*dialog),
                    None => {}
                },
            });
        }
        CentralPanel::default().frame(paper).show(ui, |ui| {
            table.can_block = status.available;
            asked = table.show(ui, &mut *ask, filter, lang).or(asked.take());
        });
        if table.selected().next().is_some() {
            self.side = None;
        }
        match asked {
            Some(Chosen::Folder(path)) => action = Some(Action::Folder(path)),
            Some(Chosen::Site(address)) => action = Some(Action::Site(address)),
            Some(Chosen::Close) => {
                table.clear();
                table.take_focus();
            }
            Some(Chosen::Change(change)) => {
                self.change(change, table, &mut orders);
                if change != Change::Hours {
                    table.take_focus(); // to go on with the next one
                }
            }
            _ => {}
        }

        if let Some(dialog) = &mut self.hours
            && let Some(answer) = dialog.show(ui, lang)
        {
            if let Answer::Set(hours) = answer {
                let names = std::mem::take(&mut dialog.names).into_iter();
                orders.extend(names.map(|name| FirewallCommand::Hours { name, hours }));
            }
            self.hours = None;
            table.take_focus();
        }

        if let Some(dialog) = &mut self.rule
            && let Some(answer) = dialog.show(ui, lang)
        {
            let mut done = Ok(());
            if let Answer::Set(Some(rule)) = answer {
                let mut rules = status.rules.clone();
                match dialog.place.and_then(|place| rules.get_mut(place)) {
                    Some(old) => *old = rule.clone(),
                    // The first one that fits decides: this way the new one does something.
                    None => rules.insert(0, rule.clone()),
                }
                let order = FirewallCommand::Rules { rules };
                done = command(&mut *ask, order).map(drop);
                if let Err(why) = &done {
                    dialog.refused(&rule, why, t);
                }
                self.status = Poll::new(EVERY);
            }
            if done.is_ok() {
                self.rule = None;
                table.take_focus();
            }
        }

        if let Some(Import::Reading(answer)) = &self.import {
            match answer.try_recv() {
                Err(TryRecvError::Empty) => {}
                Ok(Some(profile)) => self.import = Some(Import::Sure(profile)),
                Ok(None) | Err(TryRecvError::Disconnected) => {
                    self.import = None;
                    *message = Told::Failed(t.import_unreadable.into());
                }
            }
        }
        if let Some(Import::Sure(profile)) = &self.import
            && let Some(yes) = confirm(ui, profile, t)
        {
            if yes {
                orders.push(FirewallCommand::Import {
                    allow: profile.allow.clone(),
                    block: profile.block.clone(),
                });
            }
            self.import = None;
            table.take_focus();
        }

        for order in orders {
            *message = Told::Nothing;
            let imported = matches!(order, FirewallCommand::Import { .. });
            if let Err(why) = command(&mut *ask, order) {
                *message = Told::Failed(t.fw_failed.replace("{why}", &why));
                break;
            }
            if imported {
                *message = Told::Done(t.import_done.into());
            }
            // So it shows in the next frame.
            self.status = Poll::new(EVERY);
            self.row = Poll::new(EVERY);
        }
        if self.status.value().is_none() {
            self.refresh(ui.input(|input| input.time), ask);
        }
        action
    }

    /// For every chosen program.
    fn change(&mut self, change: Change, table: &Table, orders: &mut Vec<FirewallCommand>) {
        let chosen = table.selected().map(String::from);
        let decide = |decision| move |path| FirewallCommand::Decide { path, decision };
        match change {
            Change::Allow => orders.extend(chosen.map(decide(Decision::Allow))),
            Change::Block => orders.extend(chosen.map(decide(Decision::Block))),
            Change::Hour => orders.extend(chosen.map(|path| FirewallCommand::AllowFor {
                path,
                minutes: HOUR,
            })),
            Change::Forget => {
                orders.extend(chosen.map(|path| FirewallCommand::Forget { path }));
            }
            Change::Hours => {
                let name = |path: String| path.rsplit('\\').next().unwrap_or(&path).to_string();
                let mut names: Vec<_> = chosen.map(name).collect();
                names.sort();
                names.dedup();
                // Of several, those of the last one.
                let row = self.row.value().and_then(Option::as_ref);
                self.hours = Some(Dialog::new(names, row.and_then(|row| row.hours)));
            }
        }
    }

    /// Turning it on and off, and its rules, on the right.
    fn state(
        &mut self,
        ui: &mut Ui,
        status: &FirewallStatus,
        t: &'static Texts,
        orders: &mut Vec<FirewallCommand>,
    ) {
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if self.leaving {
                if ui.button(t.cancel).clicked() {
                    self.leaving = false;
                }
                if ui.button(t.fw_yes_disable).clicked() {
                    self.leaving = false;
                    orders.push(FirewallCommand::Disable);
                }
                ui.label(t.fw_sure);
                return;
            }
            let what = [t.fw_what, t.fw_how, t.fw_kept].join("\n\n");
            if status.on {
                let disable = Button::new(t.fw_disable);
                self.leaving = ui.add_enabled(status.available, disable).clicked();
                ui.colored_label(palette(ui).quiet, t.fw_on);
            } else {
                let enable = ui.add_enabled(status.available, Button::new(t.fw_enable));
                if enable.on_hover_text(&what).clicked() {
                    orders.push(FirewallCommand::Enable);
                }
                info(ui, &what);
                ui.strong(t.fw_off);
            }
            ui.add_space(8.0);
            for (side, name, help) in [
                (Side::Windows, t.fw_windows, t.fw_windows_help),
                (Side::Own, t.own_rules, t.own_rules_help),
            ] {
                let open = self.side == Some(side);
                let button = ui.selectable_label(open, name).on_hover_text(help);
                if button.clicked() {
                    self.side = (!open).then_some(side);
                }
            }
            if status.simplewall {
                ui.add_space(8.0);
                warning(ui, "simplewall", t.fw_simplewall);
            }
        });
    }
}

/// The last chosen program, or how many there are, and what can be done with them.
fn program(ui: &mut Ui, row: &FirewallRow, count: usize, able: bool, lang: Lang) -> Option<Chosen> {
    let t = lang.t();
    let quiet = palette(ui).quiet;
    let mut chosen = None;
    let one = count == 1;
    ui.horizontal(|ui| {
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if close(ui, t).clicked() {
                chosen = Some(Chosen::Close);
            }
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                let icon = icons::of(ui.ctx(), &row.path).filter(|_| one);
                if let Some(icon) = icon {
                    ui.image((icon, vec2(16.0, 16.0)));
                }
                let name = match one {
                    true => row.name.clone(),
                    false => t.fw_several.replace("{count}", &count.to_string()),
                };
                ui.add(Label::new(RichText::new(name).size(16.0)).truncate());
            });
        });
    });
    let mut button = |ui: &mut Ui, marked, (text, help, change): (&str, Option<&str>, _)| {
        let button = Button::selectable(marked, text).frame_when_inactive(true);
        let mut button = ui.add_enabled(able, button);
        if let Some(help) = help {
            button = button.on_hover_text(help);
        }
        if button.on_disabled_hover_text(t.fw_need_admin).clicked() {
            chosen = Some(Chosen::Change(change));
        }
    };
    let [allow, hour, block, hours, forget] = changes(t);
    let mut folder = false;
    ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 6.0;
        if one {
            aside(ui, &row.path);
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                light(ui, shown(row));
                ui.strong(word(row.status, t));
                if let Some(until) = row.until_ms {
                    let left = age(now_ms(), until + 59_999);
                    ui.colored_label(quiet, t.time_left.replace("{time}", &left));
                }
            });
            let why = match row.status {
                _ if row.ruled => Some(t.ruled_help),
                AppStatus::Pending => Some(t.fw_pending_why),
                AppStatus::OverQuota => Some(t.fw_quota_why),
                AppStatus::OffHours => Some(t.fw_hours_why),
                _ => None,
            };
            if let Some(why) = why {
                ui.add(Label::new(why).wrap());
            }
        }
        ui.add_space(6.0);
        ui.colored_label(quiet, t.fw_connection);
        ui.horizontal_wrapped(|ui| {
            use AppStatus::{Allowed, Blocked, OffHours, OverQuota, Temporary};
            for (states, order) in [
                (&[Allowed, OverQuota, OffHours][..], allow),
                (&[Temporary], hour),
                (&[Blocked], block),
            ] {
                button(ui, one && states.contains(&row.status), order);
            }
        });
        ui.add_space(6.0);
        if one {
            named(ui, t.hours, |ui| {
                ui.vertical(|ui| {
                    if let Some(own) = row.hours {
                        let own = views::hours(own, t);
                        ui.add(Label::new(format!("{} {}", own.text, own.note)).wrap());
                    }
                    button(ui, false, hours);
                });
            });
            let count = row.attempts.to_string();
            let attempts = row.last_ms.map_or(count.clone(), |last| {
                let last = t.fw_attempts.replace("{time}", &age(last, now_ms()));
                last.replace("{count}", &count)
            });
            fact(ui, t.attempts, attempts);
            if let Some(remote) = &row.remote {
                fact(ui, t.destination, endpoint(remote));
            }
            fact(ui, t.signature, signature(&row.signature, lang));
            ui.add_space(6.0);
            folder = ui.button(t.menu_folder).clicked();
        } else {
            button(ui, false, hours);
        }
        ui.add_space(6.0);
        button(ui, false, forget);
        aside(ui, t.fw_forget_help);
    });
    if folder {
        chosen = Some(Chosen::Folder(row.path.clone()));
    }
    chosen
}

/// Whether to bring it, once answered.
fn confirm(ui: &Ui, profile: &Profile, t: &'static Texts) -> Option<bool> {
    let mut answer = None;
    let frame = Frame::popup(ui.style()).inner_margin(16);
    let modal = Modal::new(Id::unique("import")).frame(frame);
    let modal = modal.show(ui.ctx(), |ui| {
        let quiet = palette(ui).quiet;
        ui.set_width(400.0);
        ui.spacing_mut().item_spacing.y = 8.0;
        ui.label(RichText::new(t.import_title).size(16.0));
        let (allow, block) = (profile.allow.len(), profile.block.len());
        for (text, count) in [(t.import_allow, allow), (t.import_block, block)] {
            ui.label(text.replace("{count}", &count.to_string()));
        }
        for (text, count) in [
            (t.import_gone, profile.gone),
            (t.import_undecided, profile.undecided),
            (t.import_others, profile.others),
            (t.import_rules, profile.rules),
        ] {
            if count > 0 {
                let text = text.replace("{count}", &count.to_string());
                ui.add(Label::new(RichText::new(text).color(quiet)).wrap());
            }
        }
        ui.add(Label::new(t.import_check).wrap());
        ui.horizontal(|ui| {
            let yes = ui.add_enabled(allow + block > 0, Button::new(t.import_yes));
            if yes.clicked() {
                answer = Some(true);
            }
            let cancel = ui.button(t.cancel);
            if ui.memory(|memory| memory.focused().is_none()) {
                cancel.request_focus();
            }
            if cancel.clicked() {
                answer = Some(false);
            }
        });
    });
    answer.or(modal.should_close().then_some(false))
}

fn problem(status: &FirewallStatus, t: &'static Texts) -> Option<&'static str> {
    status.problem.map(|problem| match problem {
        FirewallProblem::Damaged => t.fw_damaged,
        FirewallProblem::Filters => t.fw_filters,
        FirewallProblem::Watch => t.fw_watch,
        FirewallProblem::Autostart => t.fw_autostart,
    })
}

fn windows(
    ui: &mut Ui,
    status: &FirewallStatus,
    t: &'static Texts,
    orders: &mut Vec<FirewallCommand>,
) {
    ui.label(RichText::new(t.fw_windows).size(16.0));
    ui.colored_label(palette(ui).quiet, t.fw_windows_help);
    ui.add_space(8.0);
    ScrollArea::vertical().show(ui, |ui| {
        for WindowsRule { id, on } in &status.windows {
            let mut on = *on;
            let check = Checkbox::new(&mut on, rule_name(id, t));
            if ui.add_enabled(status.available, check).changed() {
                orders.push(FirewallCommand::Windows { id: id.clone(), on });
            }
        }
    });
}

fn rule_name<'a>(id: &'a str, t: &'static Texts) -> &'a str {
    match id {
        "dns" => t.rule_dns,
        "dhcp" => t.rule_dhcp,
        "igmp" => t.rule_igmp,
        "llmnr" => t.rule_llmnr,
        "mdns" => t.rule_mdns,
        "netbios" => t.rule_netbios,
        "ntp" => t.rule_ntp,
        "ssdp" => t.rule_ssdp,
        "upnp" => t.rule_upnp,
        "ws_discovery" => t.rule_ws_discovery,
        "ncsi" => t.rule_ncsi,
        "certificates" => t.rule_certificates,
        "lsass" => t.rule_lsass,
        "kms" => t.rule_kms,
        "windows_update" => t.rule_windows_update,
        "microsoft_account" => t.rule_microsoft_account,
        "printers" => t.rule_printers,
        "rdp" => t.rule_rdp,
        "smb" => t.rule_smb,
        "snmp" => t.rule_snmp,
        "ipsec" => t.rule_ipsec,
        _ => id,
    }
}

#[cfg(test)]
mod tests {
    use controller_engine::system::Wall;
    use controller_protocol::{ErrorCode, Hours, Proto, Reach, View};
    use eframe::egui::{
        Key, Modifiers, Shape,
        accesskit::{Role, Toggled},
    };
    use egui_kittest::{
        Harness,
        kittest::{NodeT, Queryable},
    };

    use super::*;
    use crate::fake::{Fake, canonical};

    struct Stage {
        firewall: Firewall,
        table: Table,
        fake: Fake,
        message: Told,
        actions: Vec<Action>,
        lang: Lang,
        /// The profile that has been chosen.
        bring: Option<PathBuf>,
    }

    /// The canonical state turned on, with some change.
    fn answering(change: impl FnOnce(&mut FirewallStatus)) -> Fake {
        let mut events = canonical().into_iter();
        let mut event = events.find(|event| matches!(event, Event::Firewall(_)));
        if let Some(Event::Firewall(status)) = &mut event {
            change(status);
        }
        Fake {
            answers: event.into_iter().collect(),
            ..Fake::default()
        }
    }

    fn stage(fake: Fake) -> Harness<'static, Stage> {
        sized(fake, [1280.0, 700.0])
    }

    fn sized(fake: Fake, size: [f32; 2]) -> Harness<'static, Stage> {
        let state = Stage {
            firewall: Firewall::new(),
            table: Table::new(View::Firewall, None),
            fake,
            message: Told::Nothing,
            actions: Vec::new(),
            lang: Lang::Es,
            bring: None,
        };
        let mut harness = Harness::builder()
            .with_size(size)
            .with_step_dt(0.02)
            .allow_missing_glyphs()
            .with_context_setup(crate::look::install)
            .build_ui_state(
                |ui, stage: &mut Stage| {
                    let fake = &mut stage.fake;
                    let mut ask = |command| fake.ask(command);
                    let now = ui.input(|input| input.time);
                    stage.firewall.refresh(now, &mut ask);
                    if let Some(path) = stage.bring.take() {
                        stage.firewall.import(path, ui);
                    }
                    let action = stage.firewall.show(
                        ui,
                        &mut ask,
                        &mut stage.table,
                        "",
                        &mut stage.message,
                        stage.lang,
                    );
                    stage.actions.extend(action);
                },
                state,
            );
        harness.run_steps(4);
        harness
    }

    fn click(harness: &mut Harness<Stage>, label: &str) {
        harness.get_by_label(label).click();
        harness.run_steps(4);
    }

    fn orders(harness: &Harness<Stage>) -> Vec<FirewallCommand> {
        let asked = harness.state().fake.asked.iter();
        let orders = asked.filter_map(|command| match command {
            Command::Firewall(order) => Some(order.clone()),
            _ => None,
        });
        orders.collect()
    }

    #[test]
    fn off_it_explains_itself_and_turns_on() {
        let mut harness = stage(answering(|status| status.on = false));
        harness.get_by_label("Cortafuegos apagado");
        assert!(harness.query_by_label("Desactivar").is_none());
        assert_eq!(harness.state().firewall.waiting(), None);
        click(&mut harness, "Activar");
        assert_eq!(orders(&harness), [FirewallCommand::Enable]);
    }

    #[test]
    fn off_what_was_decided_is_there_and_can_be_changed() {
        let mut harness = stage(answering(|status| status.on = false));
        harness.get_by_label_contains("rogue.exe Bloqueado").click();
        harness.run_steps(4);
        click(&mut harness, "Permitir");
        let expected = FirewallCommand::Decide {
            path: r"C:\rogue.exe".into(),
            decision: Decision::Allow,
        };
        assert_eq!(orders(&harness), [expected]);
        click(&mut harness, "Mis reglas");
        harness.get_by_label("Web of the browser");
    }

    #[test]
    fn off_there_is_room_for_the_list() {
        for lang in [Lang::Es, Lang::En] {
            let fake = answering(|status| (status.on, status.available) = (false, false));
            let mut harness = sized(fake, crate::window::MIN_SIZE);
            harness.state_mut().lang = lang;
            harness.run_steps(4);
            let rect = |label| harness.get_by_label(label).rect();
            // What the window puts above and below takes about 150 more.
            let own = rect(lang.t().own_rules);
            assert!(own.bottom() < 180.0, "{own}");
        }
    }

    #[test]
    fn what_it_does_and_simplewall_are_signs_that_tell_on_pointing_at_them() {
        for lang in [Lang::Es, Lang::En] {
            let t = lang.t();
            let mut harness = stage(answering(|status| status.on = false));
            harness.state_mut().lang = lang;
            harness.run_steps(4);
            for text in [t.fw_what, t.fw_simplewall] {
                let sign = harness.get_by_label_contains(text).rect();
                assert!(sign.width() < 100.0 && sign.height() < 27.0, "{sign}");
                harness.hover_at(sign.center());
                harness.run_steps(60);
                let told = harness.get_all_by_label_contains(text).count();
                assert_eq!(told, 2, "the sign and what it says");
            }
        }
    }

    #[test]
    fn without_admin_it_asks_for_it_and_changes_nothing() {
        for on in [false, true] {
            let mut harness = stage(answering(|status| {
                (status.on, status.available) = (on, false);
            }));
            choose(&mut harness, "rogue.exe Bloqueado");
            for button in ["Permitir", "Permitir 1 hora", "Horario…", "Olvidar"] {
                click(&mut harness, button);
            }
            harness.get_by_label_contains("permisos de administrador");
            click(&mut harness, if on { "Desactivar" } else { "Activar" });
            assert_eq!(orders(&harness), []);
            click(&mut harness, "Reiniciar como administrador");
            assert_eq!(harness.state().actions, [Action::Elevate]);
        }
    }

    fn choose(harness: &mut Harness<Stage>, row: &str) {
        harness.get_by_label_contains(row).click();
        harness.run_steps(4);
    }

    /// Of the three that are always there, which one is marked.
    fn marked(harness: &Harness<Stage>) -> Vec<&'static str> {
        let all = ["Permitir", "Permitir 1 hora", "Bloquear"].into_iter();
        let on = |label: &&str| {
            harness.get_by_label(label).accesskit_node().toggled() == Some(Toggled::True)
        };
        all.filter(on).collect()
    }

    /// The canonical rows, with some change.
    fn with_rows(change: impl FnOnce(&mut Vec<FirewallRow>)) -> Fake {
        let mut fake = answering(|_| {});
        let mut rows = canonical().into_iter();
        let mut rows = rows.find(|event| matches!(event, Event::FirewallRows { .. }));
        if let Some(Event::FirewallRows { rows, .. }) = &mut rows {
            change(rows);
        }
        fake.answers.extend(rows);
        fake
    }

    #[test]
    fn choosing_a_program_opens_its_panel() {
        let mut harness = stage(answering(|_| {}));
        assert!(harness.query_by_label("Bloquear").is_none());
        choose(&mut harness, "rogue.exe Bloqueado");
        harness.get_by_label(r"C:\rogue.exe");
        assert_eq!(marked(&harness), ["Bloquear"]);
        // The panel goes with the arrows, also after deciding.
        click(&mut harness, "Permitir");
        harness.key_press(Key::ArrowUp);
        harness.run_steps(4);
        harness.get_by_label(r"C:\curl.exe");
        assert_eq!(marked(&harness), ["Permitir"]);
        harness.get_by_label("22:00–08:00 L M X J V");
        choose(&mut harness, "Discord.exe Pendiente");
        assert_eq!(marked(&harness), Vec::<&str>::new());
        harness.get_by_label("No se conecta hasta que decidas.");
        harness.get_by_label("162.159.135.232:443");
        harness.get_by_label_contains("3, el último hace ");
        click(&mut harness, "Abrir su carpeta");
        let folder = Action::Folder(r"C:\Discord\Discord.exe".into());
        assert_eq!(harness.state().actions, [folder]);
    }

    #[test]
    fn the_panel_closes_and_gives_way_to_the_rules() {
        let mut harness = stage(answering(|_| {}));
        let open = |harness: &Harness<Stage>| harness.query_by_label("Bloquear").is_some();
        choose(&mut harness, "rogue.exe Bloqueado");
        click(&mut harness, "Cerrar");
        assert!(!open(&harness));
        choose(&mut harness, "rogue.exe Bloqueado");
        // Esc is first for the dialog.
        click(&mut harness, "Horario…");
        for left in [true, false] {
            harness.key_press(Key::Escape);
            harness.run_steps(4);
            assert_eq!(open(&harness), left);
        }
        choose(&mut harness, "rogue.exe Bloqueado");
        click(&mut harness, "Mis reglas");
        assert!(!open(&harness));
        harness.get_by_label("Nueva regla…");
        choose(&mut harness, "rogue.exe Bloqueado");
        assert!(open(&harness));
        assert!(harness.query_by_label("Nueva regla…").is_none());
    }

    #[test]
    fn the_panel_says_why_an_allowed_program_does_not_connect() {
        for lang in [Lang::Es, Lang::En] {
            let t = lang.t();
            for (status, ruled, why) in [
                (AppStatus::OverQuota, false, t.fw_quota_why),
                (AppStatus::OffHours, false, t.fw_hours_why),
                (AppStatus::Allowed, true, t.ruled_help),
            ] {
                let mut harness = stage(with_rows(|rows| {
                    (rows[1].status, rows[1].ruled) = (status, ruled);
                }));
                harness.state_mut().lang = lang;
                harness.run_steps(4);
                choose(&mut harness, "curl.exe ");
                harness.get_by_label(why);
                let allow = harness.get_by_label(t.fw_allow);
                assert_eq!(allow.accesskit_node().toggled(), Some(Toggled::True));
            }
        }
        let mut harness = stage(with_rows(|rows| {
            let until = now_ms() + 45 * 60_000 - 30_000;
            (rows[1].status, rows[1].until_ms) = (AppStatus::Temporary, Some(until));
        }));
        choose(&mut harness, "curl.exe ");
        assert_eq!(marked(&harness), ["Permitir 1 hora"]);
        harness.get_by_label("quedan 45 min");
    }

    #[test]
    fn a_program_that_is_gone_leaves_no_panel() {
        let mut harness = stage(answering(|_| {}));
        choose(&mut harness, "rogue.exe Bloqueado");
        let gone = with_rows(|rows| rows.retain(|row| row.name != "rogue.exe"));
        harness.state_mut().fake = gone;
        click(&mut harness, "Olvidar");
        assert!(harness.query_by_label("Olvidar").is_none());
    }

    #[test]
    fn the_right_click_does_the_same() {
        let mut harness = stage(answering(|_| {}));
        let menu = |harness: &mut Harness<Stage>, item: &str| {
            let row = harness.get_by_label_contains("Discord.exe Pendiente");
            row.click_secondary();
            harness.run_steps(4);
            // The menu is drawn after the panel, which has the same.
            harness.get_all_by_label(item).last().unwrap().click();
            harness.run_steps(4);
        };
        menu(&mut harness, "Bloquear");
        let expected = FirewallCommand::Decide {
            path: r"C:\Discord\Discord.exe".into(),
            decision: Decision::Block,
        };
        assert_eq!(orders(&harness), [expected]);
        menu(&mut harness, "Horario…");
        harness.get_by_label("Bloquear Discord.exe a ciertas horas");
        click(&mut harness, "Cancelar");
        menu(&mut harness, Lang::Es.t().menu_check);
        let page = "https://www.virustotal.com/gui/ip-address/162.159.135.232";
        assert_eq!(harness.state().actions, [Action::Site(page.into())]);
    }

    #[test]
    fn the_buttons_apply_to_every_chosen_row() {
        let mut harness = stage(answering(|_| {}));
        choose(&mut harness, "Discord.exe Pendiente");
        harness
            .get_by_label_contains("rogue.exe Bloqueado")
            .click_modifiers(Modifiers::COMMAND);
        harness.run_steps(4);
        harness.get_by_label("2 programas elegidos");
        assert_eq!(marked(&harness), Vec::<&str>::new());
        let paths = [r"C:\Discord\Discord.exe", r"C:\rogue.exe"];
        for (button, decision) in [("Permitir", Decision::Allow), ("Bloquear", Decision::Block)] {
            harness.state_mut().fake.asked.clear();
            click(&mut harness, button);
            let expected = paths.map(|path| FirewallCommand::Decide {
                path: path.into(),
                decision,
            });
            assert_eq!(orders(&harness), expected);
        }
        harness.state_mut().fake.asked.clear();
        click(&mut harness, "Olvidar");
        let expected = paths.map(|path| FirewallCommand::Forget { path: path.into() });
        assert_eq!(orders(&harness), expected);
    }

    #[test]
    fn a_program_is_allowed_for_an_hour() {
        let mut harness = stage(answering(|_| {}));
        harness.get_by_label_contains("rogue.exe Bloqueado").click();
        harness.run_steps(4);
        click(&mut harness, "Permitir 1 hora");
        let expected = FirewallCommand::AllowFor {
            path: r"C:\rogue.exe".into(),
            minutes: 60,
        };
        assert_eq!(orders(&harness), [expected]);
    }

    #[test]
    fn hours_are_set_changed_and_removed() {
        let mut harness = stage(answering(|_| {}));
        let set = |harness: &Harness<Stage>| orders(harness).into_iter().last();
        let order = |name: &str, hours| {
            Some(FirewallCommand::Hours {
                name: name.into(),
                hours,
            })
        };
        // It has them, from Monday to Friday.
        let row = "curl.exe Permitido 22:00–08:00 L M X J V";
        harness.get_by_label_contains(row).click();
        harness.run_steps(4);
        click(&mut harness, "Horario…");
        harness.get_by_label("Bloquear curl.exe a ciertas horas");
        harness.get_by_label("del día siguiente");
        for (label, text) in [("Desde", "9"), ("Hasta", "14:30")] {
            let edit = harness.get_by_role_and_label(Role::TextInput, label);
            edit.focus();
            harness.run_steps(2);
            harness.key_press_modifiers(Modifiers::COMMAND, Key::A);
            let edit = harness.get_by_role_and_label(Role::TextInput, label);
            edit.type_text(text);
            harness.run_steps(3);
        }
        assert!(harness.query_by_label("del día siguiente").is_none());
        click(&mut harness, "lunes");
        click(&mut harness, "domingo");
        let to = harness.get_by_role_and_label(Role::TextInput, "Hasta");
        to.focus();
        harness.run_steps(2);
        harness.key_press(Key::Enter);
        harness.run_steps(4);
        let hours = Hours {
            days: [false, true, true, true, true, false, true],
            from: 9 * 60,
            to: 14 * 60 + 30,
        };
        assert_eq!(set(&harness), order("curl.exe", Some(hours)));
        click(&mut harness, "Horario…");
        click(&mut harness, "Quitar el horario");
        assert_eq!(set(&harness), order("curl.exe", None));

        // Without any day it would never do anything.
        let before = orders(&harness).len();
        click(&mut harness, "Horario…");
        for day in ["lunes", "martes", "miércoles", "jueves", "viernes"] {
            click(&mut harness, day);
        }
        click(&mut harness, "Guardar");
        click(&mut harness, "Cancelar");
        assert_eq!(orders(&harness).len(), before);
        assert!(harness.query_by_label("Cancelar").is_none());
    }

    /// The rules in the last order.
    fn own(harness: &Harness<Stage>) -> Vec<CustomRule> {
        match orders(harness).pop() {
            Some(FirewallCommand::Rules { rules }) => rules,
            other => panic!("{other:?}"),
        }
    }

    fn write(harness: &mut Harness<Stage>, label: &str, text: &str) {
        let edit = |harness: &Harness<Stage>| {
            let edit = harness.get_by_role_and_label(Role::TextInput, label);
            edit.focus();
        };
        edit(harness);
        harness.run_steps(2);
        harness.key_press_modifiers(Modifiers::COMMAND, Key::A);
        harness.key_press(Key::Delete);
        harness.run_steps(2);
        let edit = harness.get_by_role_and_label(Role::TextInput, label);
        edit.type_text(text);
        harness.run_steps(3);
    }

    #[test]
    fn a_rule_is_written_and_goes_first() {
        let mut harness = stage(answering(|_| {}));
        click(&mut harness, "Mis reglas");
        click(&mut harness, "Nueva regla…");
        // It would apply to everything.
        click(&mut harness, "Guardar");
        harness.get_by_label_contains("afectaría a todo");
        write(&mut harness, "Programas", r"curl.exe, C:\Juegos\*");
        write(&mut harness, "Destinos", "10.0.0.0/33");
        click(&mut harness, "Guardar");
        harness.get_by_label("«10.0.0.0/33» no es una dirección, un rango ni un sitio.");
        write(&mut harness, "Destinos", "10.0.0.0/8,, example.com ");
        write(&mut harness, "Puertos remotos", "http");
        click(&mut harness, "Guardar");
        harness.get_by_label("«http» no es un puerto ni un rango de puertos.");
        write(&mut harness, "Puertos remotos", "443");
        click(&mut harness, "UDP");
        click(&mut harness, "El otro");
        click(&mut harness, "Red local");
        click(&mut harness, "Solo a ciertas horas");
        write(&mut harness, "Desde", "9");
        write(&mut harness, "Hasta", "25");
        click(&mut harness, "Guardar");
        harness.get_by_label_contains("Revisa las horas");
        assert_eq!(orders(&harness), [], "nothing until it is right");
        write(&mut harness, "Hasta", "14:30");
        click(&mut harness, "Guardar");

        let texts = |texts: &[&str]| texts.iter().map(|text| text.to_string()).collect();
        let expected = CustomRule {
            name: r"curl.exe, C:\Juegos\*, 10.0.0.0/8, example.com, Red local, UDP, puerto 443, entrante, 09:00–14:30 todos los días".into(),
            inbound: Some(true),
            proto: Some(Proto::Udp),
            reach: Some(Reach::Lan),
            programs: texts(&["curl.exe", r"C:\Juegos\*"]),
            remote: texts(&["10.0.0.0/8", "example.com"]),
            remote_ports: texts(&["443"]),
            hours: Some(Hours {
                days: [true; 7],
                from: 9 * 60,
                to: 14 * 60 + 30,
            }),
            ..rules::blank()
        };
        let own = own(&harness);
        assert_eq!((own.len(), &own[0]), (2, &expected));
        assert!(harness.query_by_label("Guardar").is_none(), "it closes");
    }

    #[test]
    fn a_rule_is_changed_moved_switched_and_removed() {
        let mut harness = stage(answering(|status| {
            let mut second = status.rules[0].clone();
            (second.name, second.on) = ("Second".into(), false);
            status.rules.push(second);
        }));
        click(&mut harness, "Mis reglas");
        harness.get_by_label_contains("Ahora no actúa");
        let names = |harness: &Harness<Stage>| {
            let rules = own(harness).into_iter();
            rules.map(|rule| (rule.name, rule.on)).collect::<Vec<_>>()
        };
        let first = || "Web of the browser".to_string();
        click(&mut harness, "Second");
        assert_eq!(names(&harness), [(first(), true), ("Second".into(), true)]);
        for (button, expected) in [("Subir Second", 2), ("Bajar Web of the browser", 2)] {
            click(&mut harness, button);
            let names = names(&harness);
            assert_eq!((names.len(), &*names[0].0), (expected, "Second"));
        }
        // The ends have nowhere to go.
        let before = orders(&harness).len();
        click(&mut harness, "Subir Web of the browser");
        click(&mut harness, "Bajar Second");
        assert_eq!(orders(&harness).len(), before);
        click(&mut harness, "Quitar Web of the browser");
        assert_eq!(names(&harness), [("Second".into(), false)]);

        click(&mut harness, "Cambiar Second");
        click(&mut harness, "Permitir");
        write(&mut harness, "Nombre", "Other");
        harness.key_press(Key::Enter);
        harness.run_steps(4);
        let own = own(&harness);
        // What was not touched stays as it was.
        let expected = CustomRule {
            name: "Other".into(),
            on: false,
            decision: Decision::Allow,
            ..own[0].clone()
        };
        assert_eq!((own.len(), &own[1]), (2, &expected));
    }

    #[test]
    fn what_the_engine_refuses_is_not_lost() {
        let mut harness = stage(answering(|_| {}));
        click(&mut harness, "Mis reglas");
        click(&mut harness, "Nueva regla…");
        write(&mut harness, "Cuentas de Windows", "Nadie");
        harness.state_mut().fake.refusal = Some(Event::Error {
            code: ErrorCode::BadRequest,
            message: "Nadie".into(),
        });
        click(&mut harness, "Guardar");
        harness.get_by_label("Windows no conoce la cuenta «Nadie».");
        harness.state_mut().fake.refusal = None;
        click(&mut harness, "Guardar");
        assert_eq!(own(&harness)[0].users, ["Nadie"]);
        assert!(harness.query_by_label("Guardar").is_none());
    }

    #[test]
    fn the_dialog_fits_in_the_smallest_window() {
        for lang in [Lang::Es, Lang::En] {
            let mut harness = sized(answering(|_| {}), crate::window::USUAL);
            harness.state_mut().lang = lang;
            harness.run_steps(4);
            let t = lang.t();
            click(&mut harness, t.own_rules);
            click(&mut harness, t.own_new);
            click(&mut harness, t.own_timed);
            click(&mut harness, t.quota_save);
            let title = harness.get_by_label(t.own_new_title).rect();
            let save = harness.get_by_label(t.quota_save).rect();
            assert!(title.top() > 0.0, "{title}");
            assert!(save.bottom() < crate::window::USUAL[1], "{save}");
        }
    }

    #[test]
    fn turning_it_off_needs_a_second_yes() {
        let mut harness = stage(answering(|_| {}));
        click(&mut harness, "Desactivar");
        harness.get_by_label("¿Dejar que cualquier programa se conecte?");
        click(&mut harness, "Cancelar");
        assert_eq!(orders(&harness), []);
        click(&mut harness, "Desactivar");
        click(&mut harness, "Sí, desactivar");
        assert_eq!(orders(&harness), [FirewallCommand::Disable]);
    }

    #[test]
    fn what_gets_through_and_what_does_not_is_told_with_a_light() {
        let mut harness = stage(answering(|_| {}));
        let colors = &crate::look::DARK;
        let lights = |harness: &Harness<Stage>| {
            let shapes = &harness.output().shapes;
            [colors.warn, colors.down, colors.stop].map(|color| {
                let lit =
                    |shape: &Shape| matches!(shape, Shape::Circle(circle) if circle.fill == color);
                shapes.iter().filter(|clipped| lit(&clipped.shape)).count()
            })
        };
        // One pending, one allowed and one blocked.
        assert_eq!(lights(&harness), [1, 1, 1]);
        click(&mut harness, "Mis reglas");
        assert_eq!(lights(&harness), [1, 1, 2], "and a rule that blocks");
        for (status, color) in [
            (AppStatus::Temporary, colors.down),
            (AppStatus::OverQuota, colors.stop),
            (AppStatus::OffHours, colors.stop),
        ] {
            assert_eq!(colors.light(status), color);
        }
    }

    #[test]
    fn what_an_own_rule_decides_is_neither_green_nor_red() {
        let harness = stage(with_rows(|rows| rows[1].ruled = true));
        harness.get_by_label_contains("curl.exe Permitido mandan tus reglas");
        let colors = &crate::look::DARK;
        let lit = |shape: &Shape| matches!(shape, Shape::Circle(one) if one.fill == colors.down);
        let mut shapes = harness.output().shapes.iter();
        assert!(!shapes.any(|clipped| lit(&clipped.shape)));
    }

    #[test]
    fn windows_rules_have_a_box_each() {
        let mut harness = stage(answering(|_| {}));
        assert!(harness.query_by_label("Windows Update").is_none());
        click(&mut harness, "Reglas de Windows");
        click(&mut harness, "Windows Update");
        let expected = FirewallCommand::Windows {
            id: "windows_update".into(),
            on: true,
        };
        assert_eq!(orders(&harness), [expected]);
    }

    #[test]
    fn nothing_overlaps_in_the_smallest_window() {
        for (lang, rules, disable) in [
            (Lang::Es, "Reglas de Windows", "Desactivar"),
            (Lang::En, "Windows rules", "Turn off"),
        ] {
            let fake = answering(|status| status.windows[0].id = "ws_discovery".into());
            let mut harness = sized(fake, crate::window::USUAL);
            harness.state_mut().lang = lang;
            harness.run_steps(4);
            click(&mut harness, rules);
            click(&mut harness, disable);
            let t = lang.t();
            let rect = |label| harness.get_by_label(label).rect();
            let row = [t.import, t.fw_sure, t.fw_yes_disable, t.cancel].map(rect);
            for pair in row.windows(2) {
                assert!(pair[0].right() < pair[1].left(), "{pair:?}");
            }
            assert!(row[3].right() < crate::window::USUAL[0]);
            let longest = harness.get_by_label(t.rule_ws_discovery).rect();
            assert!(longest.right() < crate::window::USUAL[0], "{longest}");
        }
    }

    #[test]
    fn half_a_screen_is_enough() {
        for (lang, on) in [
            (Lang::Es, true),
            (Lang::En, true),
            (Lang::Es, false),
            (Lang::En, false),
        ] {
            let fake = answering(|status| status.on = on);
            let mut harness = sized(fake, crate::window::MIN_SIZE);
            harness.state_mut().lang = lang;
            harness.run_steps(4);
            let t = lang.t();
            let (state, turn) = if on {
                (t.fw_on, t.fw_disable)
            } else {
                (t.fw_off, t.fw_enable)
            };
            let sign = harness.get_by_label(t.fw_simplewall).rect();
            assert!(sign.left() >= 0.0, "{sign}");
            let own = harness.get_by_label(state).rect();
            assert!(harness.get_by_label(t.import).rect().bottom() <= own.top());
            let inside = |harness: &Harness<Stage>, label| {
                let rect = harness.get_by_label(label).rect();
                let inside = rect.left() >= 0.0 && rect.right() <= crate::window::MIN_SIZE[0];
                assert!(inside, "{label} {rect}");
            };
            for label in [state, t.own_rules, t.import, turn] {
                inside(&harness, label);
            }
            // By the keyboard: the middle of a row is out of sight.
            harness.state_mut().table.take_focus();
            harness.run_steps(2);
            harness.key_press(Key::ArrowDown);
            harness.run_steps(4);
            let row = [t.fw_allow, t.fw_allow_hour, t.fw_block];
            for label in row.into_iter().chain([t.hours_menu, t.close]) {
                inside(&harness, label);
            }
            let tops = row.map(|label| harness.get_by_label(label).rect().top());
            assert_eq!(tops, [tops[0]; 3], "in one row");
        }
    }

    #[test]
    fn one_row_has_room_for_everything() {
        for lang in [Lang::Es, Lang::En] {
            let fake = answering(|status| status.on = false);
            let mut harness = sized(fake, [ONE_ROW + 40.0, 600.0]); // 8 around it all, and 12 in the strip
            harness.state_mut().lang = lang;
            harness.run_steps(4);
            let t = lang.t();
            let rect = |label| harness.get_by_label(label).rect();
            let (last, sign) = (rect(t.import), rect(t.fw_simplewall));
            assert!(last.right() < sign.left(), "{last} {sign}");
            assert!(
                (last.center().y - sign.center().y).abs() < 4.0,
                "{last} {sign}"
            );
        }
    }

    #[test]
    fn what_simplewall_had_is_offered_only_to_whoever_has_it() {
        for (active, found, on) in [
            (false, false, false),
            (true, false, true),
            (false, true, true),
        ] {
            let mut harness = stage(answering(|status| status.simplewall = active));
            harness.state_mut().firewall.importable = found;
            harness.run_steps(4);
            assert_eq!(harness.query_by_label(Lang::Es.t().import).is_some(), on);
        }
        for (admin, actions) in [(false, vec![]), (true, vec![Action::ImportRules])] {
            let mut harness = stage(answering(|status| status.available = admin));
            click(&mut harness, "Importar de simplewall…");
            assert_eq!(harness.state().actions, actions);
        }
    }

    #[test]
    fn what_simplewall_had_is_counted_first_and_brought_if_confirmed() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("profile.xml");
        let own = std::env::current_exe().unwrap().display().to_string();
        let missing = folder.path().join("missing.exe").display().to_string();
        let item = |path: &str, more: &str| format!(r#"<item path="{path}" {more}/>"#);
        let apps = [
            item(&own, r#"is_enabled="true""#),
            item(&missing, r#"is_enabled="true""#),
            item("System", r#"is_enabled="true""#),
        ];
        let profile = format!("<root><apps>{}</apps></root>", apps.concat());
        let bring = |harness: &mut Harness<Stage>, text: &str| {
            std::fs::write(&file, text).unwrap();
            harness.state_mut().bring = Some(file.clone());
            harness.state_mut().message = Told::Nothing;
            for _ in 0..500 {
                harness.run_steps(2);
                let asks = harness.query_by_label("Importar").is_some();
                if asks || harness.state().message != Told::Nothing {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            panic!("it was never read");
        };
        let mut harness = stage(answering(|status| status.on = false));
        bring(&mut harness, &profile);
        harness.get_by_label("Programas permitidos: 1");
        harness.get_by_label("Programas bloqueados: 0");
        harness.get_by_label("Se dejan fuera los que ya no existen: 1");
        harness.get_by_label("Se dejan fuera servicios y aplicaciones de la Tienda: 1");
        let none = harness.query_by_label_contains("No se traen las reglas");
        assert!(none.is_none(), "what does not happen is not told");
        click(&mut harness, "Cancelar");
        assert!(harness.query_by_label("Importar").is_none());
        assert_eq!(orders(&harness), []);

        bring(&mut harness, &profile);
        click(&mut harness, "Importar");
        let expected = FirewallCommand::Import {
            allow: vec![own],
            block: vec![],
        };
        assert_eq!(orders(&harness), [expected]);
        let done = Told::Done("Lo de simplewall ya está en la lista".into());
        assert_eq!(harness.state().message, done);

        bring(&mut harness, "<root><apps></apps></root>");
        click(&mut harness, "Importar");
        assert_eq!(orders(&harness).len(), 1, "there is nothing to bring");
        click(&mut harness, "Cancelar");
        bring(&mut harness, "not a profile");
        let failed = Told::Failed(Lang::Es.t().import_unreadable.into());
        assert_eq!(harness.state().message, failed);
    }

    #[test]
    fn every_windows_rule_has_a_name() {
        for (id, _) in controller_win::firewall::WindowsWall::new().windows_rules() {
            for lang in [Lang::Es, Lang::En] {
                assert_ne!(rule_name(id, lang.t()), *id);
            }
        }
    }

    #[test]
    fn it_says_what_is_wrong() {
        let harness = stage(answering(|status| {
            status.problem = Some(FirewallProblem::Watch);
        }));
        harness.get_by_label_contains("simplewall también está activo");
        harness.get_by_label_contains("Windows no avisa de qué");

        let mut harness = stage(answering(|status| status.on = false));
        let error = Event::Error {
            code: ErrorCode::Io,
            message: "acceso denegado".into(),
        };
        harness.state_mut().fake.refusal = Some(error);
        click(&mut harness, "Activar");
        let told = "No se pudo cambiar el cortafuegos: acceso denegado";
        assert_eq!(harness.state().message, Told::Failed(told.into()));
    }
}
