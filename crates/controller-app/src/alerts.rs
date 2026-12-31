//! What was not as usual: how it is told, and what goes above the list.

use controller_engine::alerts::{is_remote, severity};
use controller_protocol::{
    Alert, AlertCommand, AlertKind, AlertStatus, Command, Decision, Endpoint, ErrorCode, Event,
    FirewallRow, FirewallStatus, Pointed, Query, RowState, Severity, SignatureStatus, View, What,
};
use controller_win::clock;
use eframe::egui::{
    Align, Button, Checkbox, Frame, Label, Layout, Popup, PopupCloseBehavior, RichText, ScrollArea,
    Ui,
};

use crate::{
    firewall::{decision, rule},
    format::{age, bytes},
    look::{light, palette},
    poll::Poll,
    table::{Ask, Chosen, Program, Table, counted, ids, names, now_ms, programs},
    texts::{Lang, Texts},
    views::{Line, endpoint},
};

const RULE_EVERY: f64 = 0.5;
const PORTS_EVERY: f64 = 2.0;
/// Of a program, how many of its ports the list says.
const PORTS: usize = 5;

pub fn status(ask: Ask) -> Option<AlertStatus> {
    match ask(Command::AlertStatus).pop()? {
        Event::Alerts(status) => Some(*status),
        // Without permission there is nothing to tell, nor what there was before.
        Event::Error {
            code: ErrorCode::Refused,
            ..
        } => Some(AlertStatus::default()),
        _ => None,
    }
}

/// What each kind is called, and when it tells.
pub fn kind(kind: AlertKind, t: &'static Texts) -> (&'static str, &'static str) {
    match kind {
        AlertKind::Connected => (t.alert_connected, t.alert_connected_help),
        AlertKind::Listed => (t.alert_listed, t.alert_listed_help),
        AlertKind::Listening => (t.alert_listening, t.alert_listening_help),
        AlertKind::Spike => (t.alert_spike, t.alert_spike_help),
        AlertKind::Proxy => (t.alert_proxy, t.alert_proxy_help),
        AlertKind::Dns => (t.alert_dns, t.alert_dns_help),
        AlertKind::Hosts => (t.alert_hosts, t.alert_hosts_help),
    }
}

pub fn level(severity: Severity, t: &'static Texts) -> &'static str {
    match severity {
        Severity::Critical => t.severity_critical,
        Severity::Review => t.severity_review,
        Severity::Usual => t.severity_usual,
    }
}

/// Why it matters as much as it does.
pub fn why(alert: &Alert, t: &'static Texts) -> &'static str {
    use Severity::{Critical, Review, Usual};
    let signed = alert.signature.as_ref().map(|signature| signature.status);
    match (&alert.what, severity(alert)) {
        (What::Listed { .. }, _) => t.why_listed,
        (What::Connected { moved: true, .. }, Critical)
            if signed != Some(SignatureStatus::Invalid) =>
        {
            t.why_moved
        }
        (What::Connected { .. }, Critical) => t.why_broken,
        (What::Connected { .. }, Review) => t.why_unsigned,
        (What::Connected { .. }, Usual) if signed == Some(SignatureStatus::Pending) => {
            t.sig_pending
        }
        (What::Connected { .. }, Usual) => t.why_signed,
        (What::Listening { .. }, Critical) => t.why_remote,
        (What::Listening { .. }, _) => t.why_listening,
        (What::Spike { .. }, _) => t.why_spike,
        (What::Proxy { .. }, Critical) => t.why_proxy,
        (What::Proxy { .. }, _) => t.why_no_proxy,
        (What::Dns { .. }, Critical) => t.why_dns,
        (What::Hosts { .. }, Critical) => t.why_hosts,
        (What::Hosts { .. }, Usual) => t.why_hosts_nowhere,
        (What::Dns { .. } | What::Hosts { .. }, _) => t.why_near,
    }
}

/// What to do about it.
fn todo(alert: &Alert, t: &'static Texts) -> &'static str {
    use Severity::{Critical, Review, Usual};
    let signed = alert.signature.as_ref().map(|signature| signature.status);
    match (&alert.what, severity(alert)) {
        (What::Connected { .. } | What::Listening { .. }, Usual)
            if signed == Some(SignatureStatus::Pending) =>
        {
            t.todo_wait
        }
        (_, Usual) => t.todo_nothing,
        (What::Listed { .. }, _) => t.todo_listed,
        (What::Connected { .. }, Critical) if signed == Some(SignatureStatus::Invalid) => {
            t.todo_broken
        }
        (What::Connected { .. }, Critical) => t.todo_moved,
        (What::Connected { .. }, Review) => t.todo_unsigned,
        (What::Listening { .. }, Critical) => t.todo_remote,
        (What::Listening { .. }, Review) => t.todo_unsigned,
        (What::Spike { .. }, _) => t.todo_spike,
        (What::Proxy { .. }, _) => t.todo_proxy,
        (What::Dns { .. }, Critical) => t.todo_dns,
        (What::Hosts { .. }, Critical) => t.todo_hosts,
        (What::Dns { .. } | What::Hosts { .. }, Review) => t.todo_near,
    }
}

pub fn title(alert: &Alert, t: &'static Texts) -> String {
    let title = match &alert.what {
        What::Connected { moved: true, .. } => t.alert_moved_title,
        What::Connected { .. } => t.alert_connected_title,
        What::Listed { .. } => t.alert_listed_title,
        What::Listening { port, .. } if is_remote(*port) => t.alert_remote_title,
        What::Listening { more, .. } if !more.is_empty() => t.alert_ports_title,
        What::Listening { .. } => t.alert_listening_title,
        What::Spike { .. } => t.alert_spike_title,
        What::Proxy { .. } => t.alert_proxy_title,
        What::Dns { .. } => t.alert_dns_title,
        What::Hosts { .. } => t.alert_hosts_title,
    };
    title.replace("{name}", alert.name.as_deref().unwrap_or_default())
}

/// The day it was, and the hour.
pub fn when(at_ms: u64, now_ms: u64, t: &'static Texts) -> (String, String) {
    let Some((month, day, hour, minute)) = clock::local(at_ms) else {
        return Default::default();
    };
    let is = |ms| clock::local(ms).is_some_and(|(of, on, ..)| (of, on) == (month, day));
    let day = if is(now_ms) {
        t.today.into()
    } else if is(now_ms.saturating_sub(86_400_000)) {
        t.yesterday.into()
    } else {
        let month = t.months.split(' ').nth(usize::from(month) - 1);
        format!("{day} {}", month.unwrap_or_default())
    };
    (day, format!("{hour}:{minute:02}"))
}

/// Several ports: how many, and which ones up to `most`.
fn several(port: u16, more: &[u16], most: usize, t: &'static Texts) -> String {
    let all = std::iter::once(&port).chain(more).take(most);
    let mut all = all.map(u16::to_string).collect::<Vec<_>>().join(", ");
    if more.len() >= most {
        all.push('…');
    }
    let count = (more.len() + 1).to_string();
    let text = t.alert_ports.replace("{count}", &count);
    text.replace("{ports}", &all)
}

pub fn details(what: &What, lang: Lang) -> String {
    let t = lang.t();
    match what {
        What::Connected {
            remote,
            host,
            place,
            ..
        }
        | What::Listed {
            remote,
            host,
            place,
        } => {
            let ip = remote.as_ref().map(|Endpoint { ip, .. }| ip.clone());
            let country = place.as_ref().and_then(|place| place.country.as_ref());
            let country = country.map(|country| country.name(lang == Lang::Es).into());
            let owner = place.as_ref().and_then(|place| place.owner.clone());
            let network = place.as_ref().and_then(|place| place.listed.as_ref());
            let network = network.map(|network| t.listed_network.replace("{network}", network));
            let all = [host.clone().or(ip), country, owner, network];
            all.into_iter().flatten().collect::<Vec<_>>().join(", ")
        }
        What::Listening { port, more } if more.is_empty() => {
            let text = match is_remote(*port) {
                true => t.alert_port_remote,
                false => t.alert_port,
            };
            text.replace("{port}", &port.to_string())
        }
        What::Listening { port, more } => several(*port, more, PORTS, t),
        What::Spike { used, usual } => t
            .alert_used
            .replace("{used}", &bytes(Some(*used), lang))
            .replace("{usual}", &bytes(Some(*usual), lang)),
        What::Proxy { now } if now.is_empty() => t.alert_no_proxy.into(),
        What::Proxy { now } => {
            let now: Vec<_> = now.iter().map(|proxy| &*proxy.value).collect();
            now.join(", ")
        }
        What::Dns { adapter, now } => format!("{adapter}: {}", now.join(", ")),
        What::Hosts { names, total } => {
            let one = |one: &Pointed| {
                let text = t.alert_host.replace("{name}", &one.name);
                text.replace("{address}", &one.address)
            };
            let mut all: Vec<_> = names.iter().map(one).collect();
            let more = total.saturating_sub(names.len() as u32);
            if more > 0 {
                all.push(t.alert_hosts_more.replace("{count}", &more.to_string()));
            }
            all.join(", ")
        }
    }
}

/// Which rows are seen, clearing the list, what is watched and who is left out, and whether it is still
/// learning. What has to be asked for. `shown`: what finds the rows in the list, if there are any.
pub fn bar(
    ui: &mut Ui,
    status: &AlertStatus,
    shown: Option<Query>,
    only: &mut Option<Severity>,
    lang: Lang,
) -> Option<AlertCommand> {
    let t = lang.t();
    let mut order = None;
    ui.horizontal(|ui| {
        let review = status.unseen.saturating_sub(status.critical);
        for (which, name, new) in [
            (None, t.severity_all, 0),
            (
                Some(Severity::Critical),
                t.severity_criticals,
                status.critical,
            ),
            (Some(Severity::Review), t.severity_review, review),
        ] {
            let name = match new {
                0 => name.into(),
                new => format!("{name} {new}"),
            };
            ui.selectable_value(only, which, name);
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let which = ui.button(t.alerts_which).on_hover_text(t.alerts_which_help);
            // Not as a menu: its style hides the boxes that are not ticked.
            Popup::from_toggle_button_response(&which)
                .frame(Frame::popup(ui.style()).inner_margin(12))
                .close_behavior(PopupCloseBehavior::CloseOnClickOutside)
                .show(|ui| {
                    for which in [
                        AlertKind::Connected,
                        AlertKind::Listed,
                        AlertKind::Listening,
                        AlertKind::Spike,
                        AlertKind::Proxy,
                        AlertKind::Dns,
                        AlertKind::Hosts,
                    ] {
                        let (name, help) = kind(which, t);
                        let mut on = !status.off.contains(&which);
                        let tick = ui.add_enabled(status.watching, Checkbox::new(&mut on, name));
                        if tick.on_hover_text(help).changed() {
                            order = Some(AlertCommand::Kind { kind: which, on });
                        }
                    }
                    if status.muted.is_empty() {
                        return;
                    }
                    ui.separator();
                    ScrollArea::vertical().max_height(160.0).show(ui, |ui| {
                        for name in &status.muted {
                            let again = t.alerts_unmute.replace("{name}", name);
                            if ui.button(again).clicked() {
                                order = Some(AlertCommand::Mute {
                                    names: vec![name.clone()],
                                    on: false,
                                });
                            }
                        }
                    });
                });
            if let Some(query) = shown
                && ui
                    .button(t.alerts_clear)
                    .on_hover_text(t.alerts_clear_help)
                    .clicked()
            {
                let query = Box::new(query);
                order = Some(AlertCommand::Clear { query });
            }
            if status.removed > 0 {
                let count = status.removed.to_string();
                let undo = ui.button(t.alerts_undo.replace("{count}", &count));
                if undo.on_hover_text(t.alerts_undo_help).clicked() {
                    order = Some(AlertCommand::Undo);
                }
            }
        });
    });
    if let Some(until) = status.learning_until_ms {
        // Rounded up: the first day is not 23 hours.
        let left = age(now_ms(), until + 3_599_999);
        let text = t.alerts_learning.replace("{time}", &left);
        ui.add(Label::new(RichText::new(text).color(palette(ui).quiet)).wrap());
    }
    order
}

/// What is known of the chosen one, besides what the list says.
pub struct Reading {
    /// The last one that was opened.
    opened: Option<u64>,
    rule: Poll<String, Option<FirewallRow>>,
    /// The ports that its program has open. `None`: it is not known.
    ports: Poll<String, Option<Vec<u16>>>,
}

impl Default for Reading {
    fn default() -> Self {
        Self {
            opened: None,
            rule: Poll::new(RULE_EVERY),
            ports: Poll::new(PORTS_EVERY),
        }
    }
}

/// The ports that this program has open now, in any of its processes.
fn open_ports(ask: Ask, path: &str, lang: Lang) -> Option<Vec<u16>> {
    let query = Table::new(View::Ports, None).query("", 0, 500, lang);
    match ask(Command::Query(query)).pop()? {
        Event::PortRows { total, rows, .. } if rows.len() >= total as usize => {
            let own = rows.into_iter().filter(|row| {
                let same = |own: &String| own.eq_ignore_ascii_case(path);
                row.path.as_ref().is_some_and(same) && row.state != RowState::Closed
            });
            Some(own.map(|row| row.port).collect())
        }
        _ => None,
    }
}

/// Who signs the program and whether its ports are still open.
fn facts(alert: &Alert, open: Option<&[u16]>, t: &'static Texts) -> [Option<String>; 2] {
    let signed = alert.signature.as_ref().map(|own| match own.status {
        SignatureStatus::Valid => match &own.signer {
            Some(signer) => t.alert_signed_by.replace("{signer}", signer),
            None => t.alert_signed.into(),
        },
        SignatureStatus::Unsigned => t.alert_unsigned.into(),
        SignatureStatus::Invalid => t.alert_broken.into(),
        SignatureStatus::Pending => t.sig_pending.into(),
        SignatureStatus::Unknown => t.alert_unknown.into(),
    });
    let still = match (&alert.what, open) {
        (What::Listening { port, more }, Some(open)) => {
            let all = std::iter::once(port).chain(more);
            let left: Vec<_> = all.filter(|port| open.contains(port)).collect();
            let text = match (left.is_empty(), more.is_empty()) {
                (true, true) => t.alert_port_closed,
                (true, false) => t.alert_ports_closed,
                (false, true) => t.alert_port_open,
                (false, false) => t.alert_ports_open,
            };
            let left: Vec<_> = left.into_iter().map(u16::to_string).collect();
            Some(text.replace("{ports}", &left.join(", ")))
        }
        _ => None,
    };
    [signed, still]
}

impl Reading {
    /// What the firewall does with its program may have changed.
    pub fn decided(&mut self) {
        self.rule.again();
    }

    /// `true` when it is not the one that was already open.
    pub fn opens(&mut self, id: u64) -> bool {
        self.opened.replace(id) != Some(id)
    }

    /// What happened, why it matters, what to do, the buttons to do it and what else is known. Of
    /// several, only the buttons.
    pub fn show(
        &mut self,
        ui: &mut Ui,
        ask: Ask,
        lines: &[&Line],
        firewall: Option<&FirewallStatus>,
        lang: Lang,
    ) -> Option<Chosen> {
        let t = lang.t();
        ui.spacing_mut().item_spacing.y = 8.0;
        let one = match lines {
            [line] => line.alert.as_ref(),
            _ => None,
        };
        match one {
            Some(alert) => tell(ui, alert, t),
            None => {
                let count = lines.len().to_string();
                ui.strong(t.alerts_chosen.replace("{count}", &count));
                let names = names(lines.iter().copied()).join(", ");
                ui.add(Label::new(RichText::new(names).color(palette(ui).quiet)).truncate());
            }
        }
        let mut chosen = None;
        let programs = programs(lines.iter().copied());
        let some = lines.iter().any(|line| line.path.is_some());
        if let (true, Some(firewall)) = (some, firewall) {
            chosen = match &programs[..] {
                [] => {
                    ui.add(Label::new(t.alert_services).wrap());
                    None
                }
                _ if !firewall.on => {
                    let row = ui.horizontal_wrapped(|ui| {
                        ui.label(t.menu_block_off);
                        ui.button(t.alert_wall).clicked()
                    });
                    row.inner.then_some(Chosen::Wall)
                }
                [Program { path, name }] => {
                    let now = ui.input(|input| input.time);
                    self.rule
                        .refresh(path.clone(), now, |path| Some(rule(&mut *ask, path)));
                    let decided = self.rule.value().and_then(Option::as_ref);
                    decision(ui, decided, firewall.available, path, name, t)
                }
                _ => decide(ui, &programs, firewall.available, t),
            };
        }
        ui.horizontal_wrapped(|ui| {
            let remove = counted(t.alert_remove, t.alert_remove_some, lines.len());
            if ui
                .button(remove)
                .on_hover_text(t.alert_remove_help)
                .clicked()
            {
                chosen = Some(Chosen::Remove(ids(lines.iter().copied())));
            }
            let names = names(lines.iter().copied());
            if names.is_empty() {
                return;
            }
            ui.menu_button(t.more, |ui| {
                let mute = counted(t.alert_mute, t.alert_mute_some, names.len());
                if ui.button(mute).on_hover_text(t.alert_mute_help).clicked() {
                    chosen = Some(Chosen::Mute(names));
                }
                if let [
                    Line {
                        path: Some(path), ..
                    },
                ] = lines
                    && ui.button(t.menu_folder).clicked()
                {
                    chosen = Some(Chosen::Folder(path.clone()));
                }
            });
        });
        if let Some(alert) = one {
            self.known(ui, ask, alert, lang);
        }
        chosen
    }

    /// When it was, and what else is known of it.
    fn known(&mut self, ui: &mut Ui, ask: Ask, alert: &Alert, lang: Lang) {
        let t = lang.t();
        let mut open = None;
        if let (AlertKind::Listening, Some(path)) = (alert.what.kind(), &alert.path) {
            let now = ui.input(|input| input.time);
            // Of another program, what is known is not about this one.
            self.ports
                .refresh(path.clone(), now, |path| Some(open_ports(ask, path, lang)));
            open = self.ports.value().and_then(Option::as_deref);
        }
        let remote = match &alert.what {
            What::Connected {
                remote,
                host: Some(_),
                ..
            }
            | What::Listed {
                remote,
                host: Some(_),
                ..
            } => remote.as_ref().map(endpoint),
            _ => None,
        };
        let details = match &alert.what {
            What::Listening { port, more } if !more.is_empty() => {
                several(*port, more, usize::MAX, t)
            }
            what => details(what, lang),
        };
        let (day, time) = when(alert.at_ms, now_ms(), t);
        let [signed, still] = facts(alert, open, t);
        ui.add_space(4.0);
        ui.spacing_mut().item_spacing.y = 3.0;
        let quiet = palette(ui).quiet;
        let all = [Some(format!("{day}, {time}")), signed, Some(details), still];
        for text in all
            .into_iter()
            .chain([remote, alert.path.clone()])
            .flatten()
        {
            ui.add(Label::new(RichText::new(text).color(quiet)).wrap());
        }
    }
}

/// What happened, why it matters and what to do.
fn tell(ui: &mut Ui, alert: &Alert, t: &'static Texts) {
    let matters = severity(alert);
    ui.horizontal(|ui| {
        ui.spacing_mut().interact_size.y = 18.0;
        light(ui, matters);
        ui.colored_label(palette(ui).quiet, level(matters, t));
    });
    ui.add(Label::new(RichText::new(title(alert, t)).size(16.0).strong()).wrap());
    ui.add(Label::new(why(alert, t)).wrap());
    ui.add(Label::new(RichText::new(todo(alert, t)).strong()).wrap());
}

/// The buttons to decide about several programs at once.
fn decide(ui: &mut Ui, programs: &[Program], able: bool, t: &'static Texts) -> Option<Chosen> {
    let mut chosen = None;
    ui.horizontal_wrapped(|ui| {
        for (text, decision) in [
            (t.alert_allow_some, Decision::Allow),
            (t.alert_block_some, Decision::Block),
        ] {
            let text = text.replace("{count}", &programs.len().to_string());
            let button = ui.add_enabled(able, Button::new(text));
            if button.on_disabled_hover_text(t.fw_need_admin).clicked() {
                let programs = programs.to_vec();
                chosen = Some(Chosen::Decide { programs, decision });
            }
        }
    });
    chosen
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_day_is_told_as_it_is_said() {
        let t = Lang::Es.t();
        const DAY: u64 = 86_400_000;
        // At noon in Greenwich, a day before is always the day before.
        let now = 1_798_632_000_000;
        assert_eq!(when(now, now, t).0, "Hoy");
        assert_eq!(when(now - DAY, now, t).0, "Ayer");
        let (day, time) = when(now - 3 * DAY, now, t);
        assert!(day.ends_with(" dic") && time.contains(':'), "{day} {time}");
    }

    #[test]
    fn the_first_names_and_how_many_more() {
        let one = |name: &str| Pointed {
            name: name.into(),
            address: "203.0.113.9".into(),
        };
        let told = |total| {
            let names = vec![one("a.example"), one("b.example")];
            details(&What::Hosts { names, total }, Lang::En)
        };
        let both = "a.example leads to 203.0.113.9, b.example leads to 203.0.113.9";
        assert_eq!(told(2), both);
        assert_eq!(told(5), format!("{both}, and 3 more"));
    }
}
