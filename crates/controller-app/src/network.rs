//! The network tab: adapters, and every proxy between a program and the Internet.

use controller_protocol::{
    AdapterRow, Command, Event, NetworkStatus, ProxyAnswer, ProxyKind, ProxyLookup, ProxyOrigin,
    ProxyProtocol, ProxyScan, ProxySetting,
};
use eframe::egui::{Button, CentralPanel, Frame, Key, Label, RichText, ScrollArea, TextEdit, Ui};

use crate::{
    detail::fact,
    format::UNKNOWN,
    look::palette,
    poll::Poll,
    table::Ask,
    texts::{Lang, Texts},
};

const EVERY: f64 = 0.5;

pub struct Network {
    status: Poll<(), NetworkStatus>,
    url: String,
}

impl Network {
    pub fn new() -> Self {
        Self {
            status: Poll::new(EVERY),
            url: "https://www.example.com".into(),
        }
    }

    pub fn show(&mut self, ui: &mut Ui, ask: Ask, lang: Lang) {
        let t = lang.t();
        let now = ui.input(|input| input.time);
        self.status.refresh((), now, |()| {
            match ask(Command::Network).into_iter().next()? {
                Event::Network(status) => Some(*status),
                _ => None,
            }
        });
        ui.request_repaint_after_secs(EVERY as f32);
        let mut order = None;
        let paper = Frame::new().fill(palette(ui).paper).inner_margin(16);
        CentralPanel::default().frame(paper).show(ui, |ui| {
            let Some(status) = self.status.value() else {
                return;
            };
            ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                let left = |ui: &mut Ui| adapters(ui, status.adapters.as_deref(), t);
                let mut right = |ui: &mut Ui| {
                    proxies(ui, status.proxies.as_deref(), t);
                    ui.add_space(24.0);
                    let asked = lookup(ui, &mut self.url, status.lookup.as_ref(), t);
                    ui.add_space(24.0);
                    order = asked.or(scan(ui, status.scan.as_ref(), t));
                };
                if ui.available_width() < 800.0 {
                    left(ui);
                    right(ui);
                    return;
                }
                ui.columns(2, |sides| {
                    let [one, other] = sides else { return };
                    // Columns stretch what they contain; inside these it keeps its size.
                    one.vertical(left);
                    other.vertical(right);
                });
            });
        });
        if let Some(order) = order {
            ask(order);
            self.status = Poll::new(EVERY); // so it shows in the next frame
        }
    }
}

fn title(ui: &mut Ui, text: &str, help: &str) {
    ui.label(RichText::new(text).size(16.0));
    ui.add(Label::new(RichText::new(help).color(palette(ui).quiet)).wrap());
    ui.add_space(8.0);
}

fn adapters(ui: &mut Ui, adapters: Option<&[AdapterRow]>, t: &'static Texts) {
    title(ui, t.net_adapters, t.net_adapters_help);
    let Some(adapters) = adapters else {
        ui.label(UNKNOWN);
        return;
    };
    if adapters.is_empty() {
        ui.label(t.net_offline);
    }
    let list = |values: &[String]| match values.is_empty() {
        true => UNKNOWN.to_string(),
        false => values.join(", "),
    };
    for adapter in adapters {
        ui.horizontal_wrapped(|ui| {
            ui.strong(&adapter.name);
            if adapter.default_route {
                ui.label(t.net_way_out);
            }
            if adapter.tunnel {
                ui.label(t.scope_tunnel).on_hover_text(t.scope_tunnel_help);
            }
        });
        ui.colored_label(palette(ui).quiet, &adapter.description);
        fact(ui, t.net_addresses, list(&adapter.addresses));
        fact(ui, t.net_gateway, list(&adapter.gateways));
        fact(ui, t.net_dns, list(&adapter.dns));
        ui.add_space(16.0);
    }
}

fn proxies(ui: &mut Ui, proxies: Option<&[ProxySetting]>, t: &'static Texts) {
    title(ui, t.proxies, t.proxies_help);
    let Some(proxies) = proxies else {
        ui.label(UNKNOWN);
        return;
    };
    if proxies.is_empty() {
        ui.label(t.proxies_none);
    }
    for ProxySetting {
        origin,
        kind,
        value,
    } in proxies
    {
        let origin = match origin {
            ProxyOrigin::User => t.proxy_user,
            ProxyOrigin::Machine => t.proxy_machine,
            ProxyOrigin::Environment => t.proxy_environment,
            ProxyOrigin::ChromePolicy => t.proxy_chrome,
            ProxyOrigin::EdgePolicy => t.proxy_edge,
        };
        let value = match kind {
            ProxyKind::Server | ProxyKind::Mode => value.clone(),
            ProxyKind::Exceptions => t.proxy_except.replace("{value}", value),
            ProxyKind::Script => t.proxy_script.replace("{value}", value),
            ProxyKind::Detect => t.proxy_detect.into(),
        };
        fact(ui, origin, value);
    }
}

fn lookup(
    ui: &mut Ui,
    url: &mut String,
    lookup: Option<&ProxyLookup>,
    t: &'static Texts,
) -> Option<Command> {
    title(ui, t.lookup, t.lookup_help);
    let asked = ui.horizontal(|ui| {
        let width = (ui.available_width() - 110.0).clamp(80.0, 320.0);
        let edit = ui.add(TextEdit::singleline(url).desired_width(width));
        ui.ctx()
            .accesskit_node_builder(edit.id, |node| node.set_label(t.address));
        let enter = edit.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter));
        let ready = !url.trim().is_empty();
        ui.add_enabled(ready, Button::new(t.lookup_ask)).clicked() || enter && ready
    });
    if let Some(ProxyLookup { url, answer }) = lookup {
        let answer = match answer {
            None => t.checking.into(),
            Some(ProxyAnswer::Direct) => t.lookup_direct.into(),
            Some(ProxyAnswer::Through(proxies)) => {
                t.lookup_through.replace("{proxy}", &proxies.join(", "))
            }
            Some(ProxyAnswer::Failed) => t.lookup_failed.into(),
        };
        ui.add(Label::new(format!("{url}: {answer}")).wrap());
    }
    asked.inner.then(|| Command::ProxyFor {
        url: url.trim().into(),
    })
}

fn scan(ui: &mut Ui, scan: Option<&ProxyScan>, t: &'static Texts) -> Option<Command> {
    title(ui, t.scan, t.scan_help);
    let busy = scan.is_some_and(|scan| !scan.done);
    let asked = ui.add_enabled(!busy, Button::new(t.scan_ask)).clicked();
    if busy {
        ui.label(t.checking);
    }
    for proxy in scan.map_or(&[][..], |scan| &scan.found) {
        let speaks = proxy.speaks.iter().map(|protocol| match protocol {
            ProxyProtocol::Http => "HTTP",
            ProxyProtocol::Socks5 => "SOCKS5",
        });
        let speaks: Vec<_> = speaks.collect();
        let name = proxy.process_name.as_deref().unwrap_or(UNKNOWN);
        fact(
            ui,
            name,
            format!("127.0.0.1:{} ({})", proxy.port, speaks.join(", ")),
        );
    }
    if scan.is_some_and(|scan| scan.done && scan.found.is_empty()) {
        ui.label(t.scan_none);
    }
    asked.then_some(Command::FindProxies)
}

#[cfg(test)]
mod tests {
    use egui_kittest::{Harness, kittest::Queryable};

    use super::*;
    use crate::fake::Fake;

    fn stage(fake: Fake) -> Harness<'static, (Network, Fake)> {
        let mut harness = Harness::builder()
            .with_size([1020.0, 1000.0])
            .with_step_dt(0.02)
            .allow_missing_glyphs()
            .with_context_setup(crate::look::install)
            .build_ui_state(
                |ui, (network, fake): &mut (Network, Fake)| {
                    network.show(ui, &mut |command| fake.ask(command), Lang::Es);
                },
                (Network::new(), fake),
            );
        harness.run_steps(3);
        harness
    }

    fn saying(change: impl FnOnce(&mut NetworkStatus)) -> Fake {
        let mut status = NetworkStatus::default();
        change(&mut status);
        Fake {
            answers: vec![Event::Network(Box::new(status))],
            ..Fake::default()
        }
    }

    #[test]
    fn shows_adapters_and_who_set_each_proxy() {
        let harness = stage(Fake::default());
        for text in [
            "ExpressVPN",
            "Salida a Internet",
            "192.168.1.1",
            "127.0.0.1:8080",
            "Salvo: <local>",
            "Instrucciones en http://proxy.example/proxy.pac",
            "HTTPS_PROXY=http://proxy.example:3128",
            "https://example.com/: pasa por http://127.0.0.1:8080/",
            "fiddler.exe",
            "127.0.0.1:8080 (HTTP, SOCKS5)",
        ] {
            assert!(harness.query_all_by_label(text).next().is_some(), "{text}");
        }
    }

    #[test]
    fn asks_only_when_told() {
        let mut harness = stage(Fake::default());
        let orders = |harness: &Harness<(Network, Fake)>| {
            let mut asked = harness.state().1.asked.clone();
            asked.retain(|command| *command != Command::Network);
            asked
        };
        assert_eq!(orders(&harness), []);
        harness.get_by_label("Preguntar").click();
        harness.run_steps(3);
        harness.get_by_label("Buscar proxies").click();
        harness.run_steps(3);
        let url = "https://www.example.com".into();
        let expected = [Command::ProxyFor { url }, Command::FindProxies];
        assert_eq!(orders(&harness), expected);
    }

    #[test]
    fn unknown_is_not_none() {
        let harness = stage(saying(|_| ()));
        assert!(harness.query_by_label("Ningún proxy configurado").is_none());
        let harness = stage(saying(|status| {
            status.adapters = Some(vec![]);
            status.proxies = Some(vec![]);
            status.scan = Some(ProxyScan {
                done: true,
                found: vec![],
            });
        }));
        harness.get_by_label("Sin conexión: no hay ningún adaptador activo");
        harness.get_by_label("Ningún proxy configurado");
        harness.get_by_label("Ningún programa de este equipo responde como proxy");
    }
}
