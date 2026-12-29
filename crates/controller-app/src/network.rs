//! The network tab: adapters, and every proxy between a program and the Internet.

use controller_protocol::{
    Command, Event, NetworkStatus, ProxyAnswer, ProxyKind, ProxyLookup, ProxyOrigin, ProxyProtocol,
    ProxyScan, ProxySetting,
};
use eframe::egui::{Button, CentralPanel, Frame, Key, Label, RichText, ScrollArea, TextEdit, Ui};

use crate::{
    detail::fact,
    diagnosis,
    format::UNKNOWN,
    look::palette,
    poll::Poll,
    probes::Probes,
    table::Ask,
    texts::{Lang, Texts},
    window::Action,
};

const EVERY: f64 = 0.5;

pub struct Network {
    status: Poll<(), NetworkStatus>,
    url: String,
    /// Whose route is measured.
    target: String,
    probes: Probes,
}

impl Network {
    pub fn new() -> Self {
        Self {
            status: Poll::new(EVERY),
            url: "https://www.example.com".into(),
            target: "www.example.com".into(),
            probes: Probes::new(),
        }
    }

    pub fn show(&mut self, ui: &mut Ui, ask: Ask, lang: Lang) -> Option<Action> {
        let t = lang.t();
        let now = ui.input(|input| input.time);
        self.status.refresh((), now, |()| {
            match ask(Command::Network).into_iter().next()? {
                Event::Network(status) => Some(*status),
                _ => None,
            }
        });
        ui.request_repaint_after_secs(EVERY as f32);
        let (mut order, mut action) = (None, None);
        let paper = Frame::new().fill(palette(ui).paper).inner_margin(16);
        CentralPanel::default().frame(paper).show(ui, |ui| {
            let Some(status) = self.status.value() else {
                return;
            };
            ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                let mut checked = None;
                let mut left = |ui: &mut Ui| {
                    checked = diagnosis::check(ui, status.check.as_ref(), t);
                    ui.add_space(24.0);
                    let (asked, wanted) = adapters(ui, status, lang);
                    checked = checked.take().or(asked);
                    action = wanted;
                };
                let mut right = |ui: &mut Ui| {
                    let route = status.route.as_ref();
                    let traced = diagnosis::route(ui, &mut self.target, route, lang);
                    ui.add_space(24.0);
                    self.probes.show(ui, status.adapters.as_deref(), lang);
                    ui.add_space(24.0);
                    proxies(ui, status.proxies.as_deref(), t);
                    ui.add_space(24.0);
                    let asked = lookup(ui, &mut self.url, status.lookup.as_ref(), t);
                    ui.add_space(24.0);
                    order = traced.or(asked).or(scan(ui, status.scan.as_ref(), t));
                };
                if ui.available_width() < 800.0 {
                    left(ui);
                    ui.add_space(8.0);
                    right(ui);
                } else {
                    ui.columns(2, |sides| {
                        let [one, other] = sides else { return };
                        // Columns stretch what they contain; inside these it keeps its size.
                        one.vertical(left);
                        other.vertical(right);
                    });
                }
                order = order.take().or(checked);
            });
        });
        if let Some(order) = order {
            ask(order);
            self.status = Poll::new(EVERY); // so it shows in the next frame
        }
        action
    }
}

pub fn title(ui: &mut Ui, text: &str, help: &str) {
    ui.label(RichText::new(text).size(16.0));
    ui.add(Label::new(RichText::new(help).color(palette(ui).quiet)).wrap());
    ui.add_space(8.0);
}

/// Where an address is written, with its button. `true`: it is asked for.
pub fn entry(ui: &mut Ui, text: &mut String, name: &str, button: &str, able: bool) -> bool {
    let row = ui.horizontal(|ui| {
        let width = (ui.available_width() - 110.0).clamp(80.0, 320.0);
        let edit = ui.add(TextEdit::singleline(text).desired_width(width));
        ui.ctx()
            .accesskit_node_builder(edit.id, |node| node.set_label(name));
        let enter = edit.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter));
        ui.add_enabled(able, Button::new(button)).clicked() || enter && able
    });
    row.inner
}

fn adapters(ui: &mut Ui, status: &NetworkStatus, lang: Lang) -> (Option<Command>, Option<Action>) {
    let t = lang.t();
    title(ui, t.net_adapters, t.net_adapters_help);
    let (mut order, mut action) = (None, None);
    let Some(adapters) = &status.adapters else {
        ui.label(UNKNOWN);
        return (order, action);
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
        if let Some(wifi) = &adapter.wifi {
            fact(ui, "Wi-Fi", diagnosis::wifi(wifi, lang));
            let (asked, wanted) = diagnosis::nearby(ui, wifi, status.nearby.as_ref(), lang);
            (order, action) = (order.or(asked), action.or(wanted));
        }
        ui.add_space(16.0);
    }
    (order, action)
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
    let ready = !url.trim().is_empty();
    let asked = entry(ui, url, t.address, t.lookup_ask, ready);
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
    asked.then(|| Command::ProxyFor {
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
    use controller_protocol::{
        AdapterRow, Check, CheckLink, CheckStep, Hop, Nearby, Outcome, Trace, Wifi,
    };
    use egui_kittest::{
        Harness,
        kittest::{NodeT, Queryable},
    };

    use super::*;
    use crate::fake::Fake;

    type Stage = (Network, Fake, Option<Action>);

    fn stage(fake: Fake) -> Harness<'static, Stage> {
        let mut harness = Harness::builder()
            .with_size([1020.0, 1400.0])
            .with_step_dt(0.02)
            .allow_missing_glyphs()
            .with_context_setup(crate::look::install)
            .build_ui_state(
                |ui, (network, fake, action): &mut Stage| {
                    let asked = network.show(ui, &mut |command| fake.ask(command), Lang::Es);
                    *action = asked.or(action.take());
                },
                (Network::new(), fake, None),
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
        let orders = |harness: &Harness<Stage>| {
            let mut asked = harness.state().1.asked.clone();
            asked.retain(|command| *command != Command::Network);
            asked
        };
        assert_eq!(orders(&harness), []);
        harness.get_by_label("Preguntar").click();
        harness.run_steps(3);
        for button in ["Buscar proxies", "Comprobar", "Buscar redes alrededor"] {
            harness.get_by_label(button).click();
            harness.run_steps(3);
        }
        let url = "https://www.example.com".into();
        let expected = [
            Command::ProxyFor { url },
            Command::FindProxies,
            Command::CheckNetwork,
            Command::FindWifi,
        ];
        assert_eq!(orders(&harness), expected);
    }

    #[test]
    fn it_tells_where_it_fails_and_what_to_do() {
        let harness = stage(Fake::default());
        for text in [
            "✓ Router: 192.168.1.1",
            "✓ Internet: se llega",
            "⚠ Nombres (DNS)",
        ] {
            harness.get_by_label(text);
        }
        harness.get_by_label_contains("servidores de nombres (192.168.1.1) no responden");
        assert!(harness.query_by_label_contains("Todo el camino").is_none());

        let step = |link, outcome, detail: &str| CheckStep {
            link,
            outcome,
            detail: detail.into(),
        };
        let told = |done, steps: Vec<CheckStep>| {
            stage(saying(|status| status.check = Some(Check { done, steps })))
        };
        let vpn = step(CheckLink::Internet, Outcome::Fine, "ExpressVPN");
        let harness = told(true, vec![vpn.clone()]);
        harness.get_by_label("✓ Internet: se llega por ExpressVPN");
        harness.get_by_label_contains("Todo el camino funciona");
        // It is not known yet.
        let harness = told(false, vec![vpn]);
        assert!(harness.query_by_label_contains("Todo el camino").is_none());
        assert!(
            harness
                .get_by_label("Comprobar")
                .accesskit_node()
                .is_disabled()
        );
        for (link, outcome, detail, text) in [
            (
                CheckLink::Adapter,
                Outcome::Failed,
                "",
                "ningún adaptador conectado",
            ),
            (
                CheckLink::Address,
                Outcome::Failed,
                "169.254.7.7",
                "(tiene: 169.254.7.7)",
            ),
            (
                CheckLink::Router,
                Outcome::Failed,
                "",
                "puerta de enlace. Vuelve",
            ),
            (
                CheckLink::Router,
                Outcome::Failed,
                "10.0.0.1",
                "(10.0.0.1) no responde",
            ),
            (
                CheckLink::Internet,
                Outcome::Failed,
                "",
                "es de tu proveedor",
            ),
            (
                CheckLink::Internet,
                Outcome::Failed,
                "Proton",
                "por la VPN (Proton)",
            ),
            (
                CheckLink::Internet,
                Outcome::Blocked,
                "",
                "no deja salir a Ackwatch",
            ),
            (
                CheckLink::Portal,
                Outcome::Failed,
                "",
                "hoteles y aeropuertos",
            ),
            (
                CheckLink::Proxy,
                Outcome::Failed,
                "http://a:1/",
                "(http://a:1/) no responde",
            ),
        ] {
            told(true, vec![step(link, outcome, detail)]).get_by_label_contains(text);
        }
    }

    #[test]
    fn the_route_is_shown_until_it_is_stopped() {
        let mut harness = stage(Fake::default());
        for text in [
            "example.com (93.184.216.34)",
            "router.home",
            "No contesta",
            "100 %",
            "Alemania, Edgecast Inc.",
            "10 %",
            "2,5 ms",
            "90 ms",
        ] {
            assert!(harness.query_all_by_label(text).next().is_some(), "{text}");
        }
        harness.get_by_label("Parar").click();
        harness.run_steps(3);
        assert!(harness.state().1.asked.contains(&Command::StopTrace));

        let route = |change: fn(&mut Trace)| {
            let mut route = Trace {
                target: "example.com".into(),
                address: Some("93.184.216.34".into()),
                by_port: true,
                hops: vec![Hop::default()],
                ..Trace::default()
            };
            change(&mut route);
            stage(saying(|status| status.route = Some(route)))
        };
        route(|_| ()).get_by_label_contains("El ping no puede salir");
        route(|route| route.address = Some("2001:db8::1".into())).get_by_label_contains("En IPv6");
        route(|route| route.blocked = true).get_by_label_contains("no se puede medir");
        route(|route| route.address = None).get_by_label("example.com: no se encuentra");
    }

    #[test]
    fn the_wifi_is_in_its_adapter() {
        let harness = stage(Fake::default());
        harness.get_by_label("señal 95 %, 2,4 GHz, canal 6, baja a 117 y sube a 65 Mbps");
        // Of the four, one is in another band.
        harness
            .get_by_label_contains("llegan 3 redes, contando la tuya: 2 usan tu canal y 0 otros");

        let fake = saying(|status| {
            let wifi = Wifi {
                signal: 50,
                mhz: 5_180,
                down_kbps: 866_700,
                up_kbps: 866_700,
            };
            status.adapters = Some(vec![AdapterRow {
                name: "Wi-Fi".into(),
                description: String::new(),
                tunnel: false,
                default_route: true,
                addresses: vec![],
                gateways: vec![],
                dns: vec![],
                wifi: Some(wifi),
            }]);
            status.nearby = Some(Nearby::Refused);
        });
        let mut harness = stage(fake);
        harness.get_by_label_contains("permiso de ubicación");
        harness.get_by_label("Abrir el permiso en Windows").click();
        harness.run_steps(1);
        let settings = Action::Site("ms-settings:privacy-location".into());
        assert_eq!(harness.state().2, Some(settings));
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
