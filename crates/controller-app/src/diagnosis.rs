//! In the network tab: where it fails, the way to an address, and the Wi-Fi.

use controller_protocol::{Check, CheckLink, Command, Nearby, Outcome, Trace, Wifi};
use eframe::egui::{Button, Grid, Key, Label, RichText, TextEdit, Ui};

use crate::{
    format::{UNKNOWN, duration, number},
    look::{WARNING, palette},
    network::title,
    texts::{Lang, Texts},
    views::place,
    window::Action,
};

pub fn check(ui: &mut Ui, check: Option<&Check>, t: &'static Texts) -> Option<Command> {
    title(ui, t.check, t.check_help);
    let busy = check.is_some_and(|check| !check.done);
    let asked = ui
        .add_enabled(!busy, Button::new(t.check_ask))
        .clicked()
        .then_some(Command::CheckNetwork);
    let Some(Check { done, steps }) = check else {
        return asked;
    };
    ui.add_space(4.0);
    let vpn = |detail: &str| !detail.is_empty();
    for step in steps {
        let name = match step.link {
            CheckLink::Adapter => t.check_adapter,
            CheckLink::Address => t.address,
            CheckLink::Router => t.check_router,
            CheckLink::Internet => t.check_internet,
            CheckLink::Dns => t.check_dns,
            CheckLink::Portal => t.check_portal,
            CheckLink::Proxy => t.check_proxy,
        };
        let detail = &step.detail;
        if step.outcome == Outcome::Fine {
            let detail = match step.link {
                CheckLink::Internet if vpn(detail) => t.check_by_vpn.replace("{name}", detail),
                CheckLink::Internet => t.check_reached.into(),
                CheckLink::Portal => t.check_portal_none.into(),
                _ => detail.clone(),
            };
            ui.add(Label::new(format!("✓ {name}: {detail}")).wrap());
            continue;
        }
        let what = match step.link {
            CheckLink::Adapter => t.check_no_adapter,
            CheckLink::Address => t.check_no_address,
            CheckLink::Router if detail.is_empty() => t.check_no_gateway,
            CheckLink::Router => t.check_no_router,
            CheckLink::Internet if step.outcome == Outcome::Blocked => t.check_blocked,
            CheckLink::Internet if vpn(detail) => t.check_no_vpn,
            CheckLink::Internet => t.check_no_internet,
            CheckLink::Dns => t.check_no_dns,
            CheckLink::Portal => t.check_sign_in,
            CheckLink::Proxy => t.check_no_proxy,
        };
        let detail = if detail.is_empty() { UNKNOWN } else { detail };
        let failed = RichText::new(format!("{WARNING} {name}"));
        ui.label(failed.color(palette(ui).warn));
        ui.add(Label::new(what.replace("{detail}", detail)).wrap());
    }
    if !done {
        ui.label(t.checking);
    } else if steps.iter().all(|step| step.outcome == Outcome::Fine) {
        ui.add(Label::new(t.check_fine).wrap());
    }
    asked
}

pub fn route(
    ui: &mut Ui,
    target: &mut String,
    route: Option<&Trace>,
    lang: Lang,
) -> Option<Command> {
    let t = lang.t();
    title(ui, t.route, t.route_help);
    let running = route.is_some_and(|route| route.running);
    let asked = ui.horizontal(|ui| {
        let width = (ui.available_width() - 110.0).clamp(80.0, 320.0);
        let edit = ui.add(TextEdit::singleline(target).desired_width(width));
        ui.ctx()
            .accesskit_node_builder(edit.id, |node| node.set_label(t.route_target));
        if running {
            let stop = ui.button(t.route_stop).clicked();
            return stop.then_some(Command::StopTrace);
        }
        let enter = edit.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter));
        let ready = !target.trim().is_empty();
        let measure = ui.add_enabled(ready, Button::new(t.route_ask)).clicked();
        (measure || enter && ready).then(|| Command::Trace {
            target: target.trim().into(),
        })
    });
    let Some(route) = route else {
        return asked.inner;
    };
    let address = match (&route.address, running) {
        (Some(address), _) if *address == route.target => address.clone(),
        (Some(address), _) => format!("{} ({address})", route.target),
        (None, true) => format!("{}: {}", route.target, t.checking),
        (None, false) => format!("{}: {}", route.target, t.route_unknown),
    };
    ui.add(Label::new(address).wrap());
    let v6 = route.address.as_deref().is_some_and(|to| to.contains(':'));
    let note = match route {
        Trace { blocked: true, .. } => Some(t.route_blocked),
        Trace { by_port: true, .. } if v6 => Some(t.route_v6),
        Trace { by_port: true, .. } => Some(t.route_by_port),
        _ => (route.hops.len() > 1).then_some(t.route_note),
    };
    if !route.hops.is_empty() {
        hops(ui, route, lang);
    }
    if let Some(note) = note {
        ui.add(Label::new(RichText::new(note).color(palette(ui).quiet)).wrap());
    }
    asked.inner
}

fn hops(ui: &mut Ui, route: &Trace, lang: Lang) {
    let t = lang.t();
    let quiet = palette(ui).quiet;
    // What the numbers leave.
    let width = (ui.available_width() - 270.0).clamp(100.0, 400.0);
    Grid::new("hops")
        .min_col_width(0.0)
        .spacing([12.0, 4.0])
        .show(ui, |ui| {
            let titles = [
                "",
                t.route_who,
                t.route_lost,
                t.route_last,
                t.route_mean,
                t.route_worst,
            ];
            for title in titles {
                ui.colored_label(quiet, title);
            }
            ui.end_row();
            for (index, hop) in route.hops.iter().enumerate() {
                // Only the destination is measured when it is by port, and its number is not known.
                let number = match route.by_port {
                    true => String::new(),
                    false => (index + 1).to_string(),
                };
                ui.colored_label(quiet, number);
                ui.vertical(|ui| {
                    ui.set_width(width);
                    ui.spacing_mut().item_spacing.y = 0.0;
                    ui.spacing_mut().interact_size.y = 18.0;
                    let Some(address) = &hop.address else {
                        ui.colored_label(quiet, t.route_silent);
                        return;
                    };
                    let name = hop.name.as_ref().unwrap_or(address);
                    ui.add(Label::new(name).truncate());
                    let place = place(hop.place.as_ref(), lang).map(|cell| cell.text);
                    let more = hop.name.is_some().then(|| address.clone());
                    let known = place.into_iter().filter(|name| name != UNKNOWN);
                    let more = more.into_iter().chain(known).collect::<Vec<_>>().join(", ");
                    if !more.is_empty() {
                        ui.add(Label::new(RichText::new(more).color(quiet)).truncate());
                    }
                });
                let lost = u64::from(hop.lost) * 100 / u64::from(hop.sent.max(1));
                ui.label(format!("{lost} %"));
                for time in [hop.last_us, hop.mean_us, hop.worst_us] {
                    let time = time.map(|us| duration(us.into(), lang));
                    ui.label(time.unwrap_or(UNKNOWN.into()));
                }
                ui.end_row();
            }
        });
}

/// The band, in GHz, and the channel.
fn channel(mhz: u32) -> (f64, u32) {
    match mhz {
        2_484 => (2.4, 14),
        0..3_000 => (2.4, mhz.saturating_sub(2_407) / 5),
        3_000..5_925 => (5.0, mhz.saturating_sub(5_000) / 5),
        _ => (6.0, (mhz - 5_925).saturating_sub(25) / 5),
    }
}

pub fn wifi(wifi: &Wifi, lang: Lang) -> String {
    let (band, channel) = channel(wifi.mhz);
    let mbps = |kbps: u32| number(f64::from(kbps) / 1e3, 0, lang);
    lang.t()
        .wifi_now
        .replace("{signal}", &wifi.signal.to_string())
        .replace("{band}", &number(band, 1, lang))
        .replace("{channel}", &channel.to_string())
        .replace("{down}", &mbps(wifi.down_kbps))
        .replace("{up}", &mbps(wifi.up_kbps))
}

/// How many are in the way of ours.
pub fn nearby(
    ui: &mut Ui,
    wifi: &Wifi,
    nearby: Option<&Nearby>,
    lang: Lang,
) -> (Option<Command>, Option<Action>) {
    let t = lang.t();
    let busy = nearby == Some(&Nearby::Looking);
    let asked = ui
        .add_enabled(!busy, Button::new(t.wifi_ask))
        .on_hover_text(t.wifi_ask_help)
        .clicked()
        .then_some(Command::FindWifi);
    let mut action = None;
    match nearby {
        None => {}
        Some(Nearby::Looking) => _ = ui.label(t.checking),
        Some(Nearby::Failed) => _ = ui.label(t.wifi_failed),
        Some(Nearby::Refused) => {
            ui.add(Label::new(t.wifi_refused).wrap());
            if ui.button(t.wifi_allow).clicked() {
                action = Some(Action::Site("ms-settings:privacy-location".into()));
            }
        }
        Some(Nearby::Found(found)) => {
            let (band, _) = channel(wifi.mhz);
            let here: Vec<_> = found
                .iter()
                .filter(|mhz| channel(**mhz).0 == band)
                .collect();
            let same = here.iter().filter(|mhz| ***mhz == wifi.mhz).count();
            // shortcut: in 5 and 6 GHz those of several channels at once also overlap, ask Windows
            // for their width if it is missed.
            let near = here
                .iter()
                .filter(|mhz| mhz.abs_diff(wifi.mhz) < 25)
                .count()
                - same;
            let text = match band == 2.4 {
                true => t.wifi_found_crossed,
                false => t.wifi_found,
            };
            let text = text
                .replace("{count}", &here.len().to_string())
                .replace("{band}", &number(band, 1, lang))
                .replace("{same}", &same.to_string())
                .replace("{near}", &near.to_string());
            ui.add(Label::new(text).wrap());
        }
    }
    (asked, action)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_channel_comes_from_the_frequency() {
        for (mhz, expected) in [
            (2_412, (2.4, 1)),
            (2_437, (2.4, 6)),
            (2_484, (2.4, 14)),
            (5_180, (5.0, 36)),
            (5_745, (5.0, 149)),
            (5_955, (6.0, 1)),
            (6_135, (6.0, 37)),
            (0, (2.4, 0)),
        ] {
            assert_eq!(channel(mhz), expected);
        }
    }
}
