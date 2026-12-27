//! What was not as usual: how it is told, and what goes above the list.

use controller_protocol::{
    Alert, AlertCommand, AlertKind, AlertStatus, Command, Endpoint, ErrorCode, Event, What,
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
        AlertKind::Listening => (t.alert_listening, t.alert_listening_help),
        AlertKind::Spike => (t.alert_spike, t.alert_spike_help),
        AlertKind::Proxy => (t.alert_proxy, t.alert_proxy_help),
    }
}

pub fn title(alert: &Alert, t: &'static Texts) -> String {
    let title = match alert.what {
        What::Connected { .. } => t.alert_connected_title,
        What::Listening { .. } => t.alert_listening_title,
        What::Spike { .. } => t.alert_spike_title,
        What::Proxy { .. } => t.alert_proxy_title,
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
        } => {
            let ip = remote.as_ref().map(|Endpoint { ip, .. }| ip.clone());
            let country = place.as_ref().and_then(|place| place.country.as_ref());
            let country = country.map(|country| country.name(lang == Lang::Es).into());
            let owner = place.as_ref().and_then(|place| place.owner.clone());
            let all = [host.clone().or(ip), country, owner];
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
            AlertKind::Listening,
            AlertKind::Spike,
            AlertKind::Proxy,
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
