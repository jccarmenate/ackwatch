//! What was not as usual: how it is told, and what goes above the list.

use controller_engine::alerts::{is_remote, severity};
use controller_protocol::{
    Alert, AlertCommand, AlertKind, AlertStatus, Command, Endpoint, ErrorCode, Event, FirewallRow,
    FirewallStatus, Pointed, Severity, SignatureStatus, What, can_be_cut,
};
use eframe::egui::{Checkbox, Frame, Label, Popup, PopupCloseBehavior, RichText, ScrollArea, Ui};

use crate::{
    firewall::{decision, rule},
    format::{age, bytes},
    look::{light, palette},
    poll::Poll,
    table::{Ask, Chosen},
    texts::{Lang, Texts},
};

const RULE_EVERY: f64 = 0.5;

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

/// Why it matters as much as it does, and what to do.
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

pub fn title(alert: &Alert, t: &'static Texts) -> String {
    let title = match alert.what {
        What::Connected { moved: true, .. } => t.alert_moved_title,
        What::Connected { .. } => t.alert_connected_title,
        What::Listed { .. } => t.alert_listed_title,
        What::Listening { .. } => t.alert_listening_title,
        What::Spike { .. } => t.alert_spike_title,
        What::Proxy { .. } => t.alert_proxy_title,
        What::Dns { .. } => t.alert_dns_title,
        What::Hosts { .. } => t.alert_hosts_title,
    };
    title.replace("{name}", alert.name.as_deref().unwrap_or_default())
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
        What::Listening { port } => {
            let text = match is_remote(*port) {
                true => t.alert_port_remote,
                false => t.alert_port,
            };
            text.replace("{port}", &port.to_string())
        }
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

/// Which rows are seen, what is watched, who is left out, and whether it is still learning. What
/// has to be asked for.
pub fn bar(
    ui: &mut Ui,
    status: &AlertStatus,
    only: &mut Option<Severity>,
    now_ms: u64,
    lang: Lang,
) -> Option<AlertCommand> {
    let t = lang.t();
    let mut order = None;
    ui.horizontal_wrapped(|ui| {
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
            });
        if !status.muted.is_empty() {
            let count = status.muted.len().to_string();
            let muted = t.alerts_muted.replace("{count}", &count);
            ui.menu_button(muted, |ui| {
                for name in &status.muted {
                    let again = t.alerts_unmute.replace("{name}", name);
                    if ui.button(again).clicked() {
                        order = Some(AlertCommand::Mute {
                            name: name.clone(),
                            on: false,
                        });
                    }
                }
            });
        }
    });
    if let Some(until) = status.learning_until_ms {
        // Rounded up: the first day is not 23 hours.
        let left = age(now_ms, until + 3_599_999);
        let text = t.alerts_learning.replace("{time}", &left);
        ui.add(Label::new(RichText::new(text).color(palette(ui).quiet)).wrap());
    }
    order
}

/// The chosen one.
pub struct Reading {
    alert: Option<Alert>,
    rule: Poll<String, Option<FirewallRow>>,
}

impl Default for Reading {
    fn default() -> Self {
        Self {
            alert: None,
            rule: Poll::new(RULE_EVERY),
        }
    }
}

impl Reading {
    /// What the firewall does with its program may have changed.
    pub fn decided(&mut self) {
        self.rule = Poll::new(RULE_EVERY);
    }

    /// The row that was chosen. It stays when it is no longer among those loaded.
    pub fn choose(&mut self, chosen: bool, alert: Option<&Alert>) {
        if !chosen {
            self.alert = None;
        } else if alert.is_some() {
            self.alert = alert.cloned();
        }
    }

    /// Why it matters, and what can be done with its program.
    pub fn show(
        &mut self,
        ui: &mut Ui,
        ask: Ask,
        firewall: Option<&FirewallStatus>,
        lang: Lang,
    ) -> Option<Chosen> {
        let t = lang.t();
        let quiet = palette(ui).quiet;
        let Some(alert) = &self.alert else {
            ui.add(Label::new(RichText::new(t.alerts_choose).color(quiet)).wrap());
            return None;
        };
        let mut chosen = None;
        ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 5.0;
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().interact_size.y = 18.0;
                let matters = severity(alert);
                light(ui, matters);
                ui.strong(level(matters, t));
                ui.label(title(alert, t));
            });
            ui.add(Label::new(why(alert, t)).wrap());
            let about = [Some(details(&alert.what, lang)), alert.path.clone()];
            let about = about.into_iter().flatten().collect::<Vec<_>>().join(", ");
            ui.add(Label::new(RichText::new(about).color(quiet)).wrap());
            let (Some(name), Some(path), Some(firewall)) = (&alert.name, &alert.path, firewall)
            else {
                return;
            };
            if !can_be_cut(name) {
                ui.colored_label(quiet, t.alert_services);
            } else if !firewall.on {
                ui.colored_label(quiet, t.menu_block_off);
            } else {
                let now = ui.input(|input| input.time);
                self.rule
                    .refresh(path.clone(), now, |path| Some(rule(ask, path)));
                let decided = self.rule.value().and_then(Option::as_ref);
                chosen = decision(ui, decided, firewall.available, path, name, t);
            }
        });
        chosen
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
