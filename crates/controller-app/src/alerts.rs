//! What was not as usual: how it is told, and what goes above the list.

use controller_protocol::{
    Alert, AlertCommand, AlertKind, AlertStatus, Command, Endpoint, ErrorCode, Event, Pointed, What,
};
use eframe::egui::{Checkbox, Label, RichText, Ui};

use crate::{
    format::{age, bytes},
    look::palette,
    table::Ask,
    texts::{Lang, Texts},
};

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

pub fn title(alert: &Alert, t: &'static Texts) -> String {
    let title = match alert.what {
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
        What::Listening { port } => t.alert_port.replace("{port}", &port.to_string()),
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

/// Which ones are told, who is left out, and whether it is still learning. What has to be asked for.
pub fn bar(ui: &mut Ui, status: &AlertStatus, now_ms: u64, lang: Lang) -> Option<AlertCommand> {
    let t = lang.t();
    let mut order = None;
    ui.horizontal_wrapped(|ui| {
        ui.colored_label(palette(ui).quiet, t.alerts_which);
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
