//! The user's own rules: the panel with all of them and the dialog where one is written.

use controller_engine::rule::{Wrong, check};
use controller_protocol::{AppStatus, CustomRule, Decision, FirewallStatus, Proto, Reach};
use eframe::egui::{
    Button, Checkbox, Frame, Grid, Id, Key, Label, Modal, Response, RichText, ScrollArea, TextEdit,
    Ui,
};

use crate::{
    hours::Edit,
    look::{light, palette},
    quota::Answer,
    texts::{Lang, Texts},
    views::hours,
};

/// A rule that says nothing yet.
pub fn blank() -> CustomRule {
    CustomRule {
        name: String::new(),
        on: true,
        decision: Decision::Block,
        inbound: None,
        proto: None,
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

type List = fn(&mut CustomRule) -> &mut Vec<String>;
type Text = fn(&'static Texts) -> &'static str;

/// What is written as a list, with an example.
const LISTS: [(List, Text, Text); 6] = [
    (
        |rule| &mut rule.programs,
        |t| t.own_programs,
        |t| t.own_programs_hint,
    ),
    (
        |rule| &mut rule.remote,
        |t| t.own_remote,
        |_| "example.com, 10.0.0.0/8, 1.1.1.1-1.1.1.9",
    ),
    (
        |rule| &mut rule.remote_ports,
        |t| t.own_remote_ports,
        |_| "443, 8000-8100",
    ),
    (
        |rule| &mut rule.local_ports,
        |t| t.own_local_ports,
        |_| "5000",
    ),
    (
        |rule| &mut rule.through,
        |t| t.own_through,
        |_| "Wi-Fi, 192.168.1.10",
    ),
    (
        |rule| &mut rule.users,
        |t| t.own_users,
        |_| r"Ana, NT SERVICE\Dnscache",
    ),
];

pub struct Dialog {
    /// Its place among the others. `None`: it is new.
    pub place: Option<usize>,
    rule: CustomRule,
    lists: [String; 6],
    timed: bool,
    hours: Edit,
    wrong: String,
    opened: bool,
}

fn told(wrong: &Wrong, t: &'static Texts) -> String {
    match wrong {
        Wrong::Empty => t.own_empty.into(),
        Wrong::Remote(text) => t.own_bad_remote.replace("{text}", text),
        Wrong::Port(text) => t.own_bad_port.replace("{text}", text),
        Wrong::Hours => t.own_bad_hours.into(),
        Wrong::Machine => t.own_machine.into(),
    }
}

/// What it applies to, in one line.
fn describe(rule: &CustomRule, t: &'static Texts) -> String {
    let list = |label: &str, list: &[String]| {
        let text = format!("{label} {}", list.join(", "));
        (!list.is_empty()).then(|| text.trim().to_string())
    };
    let way = rule.inbound.map(|inbound| match inbound {
        true => t.fw_inbound.to_string(),
        false => t.fw_outbound.to_string(),
    });
    let reach = rule.reach.map(|reach| match reach {
        Reach::Internet => t.reach_internet.to_string(),
        Reach::Lan => t.reach_lan.to_string(),
        Reach::Machine => t.reach_machine.to_string(),
    });
    let parts = [
        list("", &rule.programs),
        list("", &rule.remote),
        reach,
        rule.proto.map(|proto| format!("{proto:?}").to_uppercase()),
        list(t.own_port, &rule.remote_ports),
        list(t.own_local_port, &rule.local_ports),
        way,
        list(t.own_by, &rule.through),
        list(t.own_user, &rule.users),
        rule.hours.map(|when| hours(when, t).plain()),
    ];
    let parts: Vec<_> = parts.into_iter().flatten().collect();
    parts.join(", ")
}

impl Dialog {
    pub fn new(place: Option<usize>, mut rule: CustomRule) -> Self {
        Self {
            place,
            lists: LISTS.map(|(list, ..)| list(&mut rule).join(", ")),
            timed: rule.hours.is_some(),
            hours: Edit::new(rule.hours),
            rule,
            wrong: String::new(),
            opened: false,
        }
    }

    fn written(&self, t: &'static Texts) -> Result<CustomRule, Wrong> {
        let mut rule = self.rule.clone();
        for ((list, ..), text) in LISTS.iter().zip(&self.lists) {
            // shortcut: a comma inside a name splits it, until someone has one; `?` stands for it.
            let entries = text.split(',').map(str::trim);
            let entries = entries.filter(|entry| !entry.is_empty());
            *list(&mut rule) = entries.map(String::from).collect();
        }
        rule.hours = match self.timed {
            true => Some(self.hours.hours().ok_or(Wrong::Hours)?),
            false => None,
        };
        check(&rule)?;
        rule.name = rule.name.trim().into();
        if rule.name.is_empty() {
            rule.name = describe(&rule, t);
        }
        Ok(rule)
    }

    /// The engine did not take it: it stays open, with what was written.
    pub fn refused(&mut self, rule: &CustomRule, why: &str, t: &'static Texts) {
        self.wrong = match rule.users.iter().any(|user| user == why) {
            true => t.own_bad_user.replace("{text}", why),
            false => t.fw_failed.replace("{why}", why),
        };
    }

    pub fn show(&mut self, ui: &Ui, lang: Lang) -> Option<Answer<CustomRule>> {
        let t = lang.t();
        let mut answer = None;
        let modal = Modal::new(Id::unique("own")).frame(Frame::popup(ui.style()).inner_margin(16));
        let modal = modal.show(ui.ctx(), |ui| {
            ui.set_width(560.0);
            ui.spacing_mut().item_spacing.y = 6.0;
            let title = match self.place {
                Some(_) => t.own_edit_title,
                None => t.own_new_title,
            };
            ui.label(RichText::new(title).size(16.0));
            let mut enter = false;
            Grid::new("own rule").num_columns(2).show(ui, |ui| {
                enter = self.fields(ui, lang);
            });
            let quiet = palette(ui).quiet;
            ui.add(Label::new(RichText::new(t.own_help).color(quiet)).wrap());
            if !self.wrong.is_empty() {
                ui.add(Label::new(RichText::new(&self.wrong).strong()).wrap());
            }
            ui.horizontal(|ui| {
                if ui.button(t.quota_save).clicked() || enter {
                    match self.written(t) {
                        Ok(rule) => answer = Some(Answer::Set(Some(rule))),
                        Err(wrong) => self.wrong = told(&wrong, t),
                    }
                }
                if ui.button(t.cancel).clicked() {
                    answer = Some(Answer::Cancel);
                }
            });
        });
        let closed = modal.should_close().then_some(Answer::Cancel);
        answer.or(closed)
    }

    /// Whether Enter was pressed in one of them.
    fn fields(&mut self, ui: &mut Ui, lang: Lang) -> bool {
        let t = lang.t();
        let rule = &mut self.rule;
        let mut enter = false;
        let mut text = |ui: &mut Ui, label: &str, text: &mut String, hint: &str| -> Response {
            ui.label(label);
            let edit = TextEdit::singleline(text).hint_text(hint);
            let edit = ui.add(edit.desired_width(f32::INFINITY));
            ui.ctx()
                .accesskit_node_builder(edit.id, |node| node.set_label(label));
            enter |= edit.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter));
            ui.end_row();
            edit
        };
        let name = text(ui, t.own_name, &mut rule.name, t.own_name_hint);
        if !std::mem::replace(&mut self.opened, true) {
            name.request_focus();
        }
        let does = [(Decision::Block, t.fw_block), (Decision::Allow, t.fw_allow)];
        pick(ui, t.own_action, &mut rule.decision, does);
        for ((_, label, hint), written) in LISTS.iter().zip(&mut self.lists) {
            text(
                ui,
                label(t),
                written,
                &format!("{} {}", t.own_example, hint(t)),
            );
        }
        let zones = [
            (None, t.own_any_zone),
            (Some(Reach::Internet), t.reach_internet),
            (Some(Reach::Lan), t.reach_lan),
        ];
        pick(ui, t.own_zone, &mut rule.reach, zones);
        let ways = [
            (None, t.own_both_ways),
            (Some(false), t.own_out),
            (Some(true), t.own_in),
        ];
        pick(ui, t.own_way, &mut rule.inbound, ways);
        let protocols = [
            (None, t.own_any_proto),
            (Some(Proto::Tcp), "TCP"),
            (Some(Proto::Udp), "UDP"),
        ];
        pick(ui, t.own_proto, &mut rule.proto, protocols);
        ui.label(t.own_when);
        ui.vertical(|ui| {
            ui.checkbox(&mut self.timed, t.own_timed);
            if self.timed {
                enter |= self.hours.show(ui, lang).1;
            }
        });
        ui.end_row();
        enter
    }
}

fn pick<T: PartialEq>(
    ui: &mut Ui,
    label: &str,
    now: &mut T,
    all: impl IntoIterator<Item = (T, &'static str)>,
) {
    ui.label(label);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        for (value, name) in all {
            ui.selectable_value(now, value, name);
        }
    });
    ui.end_row();
}

/// What was asked for in the panel.
pub enum Asked {
    /// These are the rules from now on.
    Set(Vec<CustomRule>),
    Write(Box<Dialog>),
}

pub fn panel(ui: &mut Ui, status: &FirewallStatus, t: &'static Texts) -> Option<Asked> {
    let quiet = palette(ui).quiet;
    let rules = &status.rules;
    let mut asked = None;
    ui.label(RichText::new(t.own_rules).size(16.0));
    ui.add(Label::new(RichText::new(t.own_rules_help).color(quiet)).wrap());
    ui.add_space(4.0);
    let new = ui.add_enabled(status.available, Button::new(t.own_new));
    if new.clicked() {
        asked = Some(Asked::Write(Box::new(Dialog::new(None, blank()))));
    }
    ui.add_space(4.0);
    ScrollArea::vertical().show(ui, |ui| {
        for (n, rule) in rules.iter().enumerate() {
            ui.separator();
            let change = |edit: &dyn Fn(&mut Vec<CustomRule>)| {
                let mut rules = rules.clone();
                edit(&mut rules);
                Some(Asked::Set(rules))
            };
            let mut on = rule.on;
            let check = Checkbox::new(&mut on, RichText::new(&rule.name).strong());
            if ui.add_enabled(status.available, check).changed() {
                asked = change(&|rules| rules[n].on = on);
            }
            let (does, shown) = match rule.decision {
                Decision::Allow => (t.fw_allow, AppStatus::Allowed),
                Decision::Block => (t.fw_block, AppStatus::Blocked),
            };
            let what = format!("{does}: {}", describe(rule, t));
            ui.horizontal_top(|ui| {
                // Off, it neither lets through nor blocks.
                if rule.on {
                    light(ui, shown);
                }
                ui.add(Label::new(RichText::new(what).color(quiet)).wrap());
            });
            if status.idle.contains(&(n as u32)) {
                ui.add(Label::new(t.own_idle).wrap());
            }
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                let button = |ui: &mut Ui, text: &str, label: &str, can: bool| {
                    let button = ui.add_enabled(status.available && can, Button::new(text));
                    let label = format!("{label} {}", rule.name);
                    ui.ctx()
                        .accesskit_node_builder(button.id, |node| node.set_label(label));
                    button.clicked()
                };
                if button(ui, "↑", t.own_up, n > 0) {
                    asked = change(&|rules| rules.swap(n, n - 1));
                }
                if button(ui, "↓", t.own_down, n + 1 < rules.len()) {
                    asked = change(&|rules| rules.swap(n, n + 1));
                }
                if button(ui, t.own_edit, t.own_edit, true) {
                    asked = Some(Asked::Write(Box::new(Dialog::new(Some(n), rule.clone()))));
                }
                if button(ui, t.own_remove, t.own_remove, true) {
                    asked = change(&|rules| {
                        rules.remove(n);
                    });
                }
            });
        }
    });
    asked
}
