//! The main window: toolbar, notices, views and status bar.

use eframe::egui::{
    Align, CentralPanel, ComboBox, Frame, Key, Label, Layout, Margin, Modifiers, Panel, Response,
    Role, Sense, Stroke, StrokeKind, TextEdit, TextStyle, ThemePreference, Ui, WidgetInfo,
    WidgetText, pos2,
    text::{CCursor, CCursorRange},
    vec2,
};
use watcher_protocol::{BasicReason, Command, Event, Level, PortUse, Query, TopProcess, View};

use crate::{
    detail::Detail,
    firewall::Firewall,
    format::rate,
    look::{palette, signs},
    network::Network,
    poll::Poll,
    settings::Settings,
    table::{Ask, Table},
    texts::{Lang, Texts},
};

const VIEWS: [View; 5] = [
    View::Processes,
    View::Connections,
    View::Ports,
    View::Firewall,
    View::Network,
];
const STATUS_EVERY: f64 = 0.5;
/// To check a port it has to be taken for an instant: not too often.
const PORT_EVERY: f64 = 2.0;
pub const MIN_SIZE: [f32; 2] = [1020.0, 600.0];

/// What the window asks for and cannot do itself.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Export(Query),
    Elevate,
}

pub struct Window {
    view: View,
    /// One per view; the network's is not used.
    tables: [Table; 5],
    firewall: Firewall,
    network: Network,
    port: Poll<u16, Event>,
    filter: String,
    status: Poll<(), Event>,
    detail: Option<Detail>,
    pub message: String,
    /// What the right side of the bar took up in the previous frame.
    right: f32,
}

pub fn view_name(view: View, t: &'static Texts) -> &'static str {
    match view {
        View::Processes => t.processes,
        View::Connections => t.connections,
        View::Ports => t.ports,
        View::Firewall => t.firewall,
        View::Network => t.network,
    }
}

impl Window {
    pub fn new() -> Self {
        Self {
            view: View::Processes,
            tables: VIEWS.map(|view| Table::new(view, None)),
            firewall: Firewall::new(),
            network: Network::new(),
            port: Poll::new(PORT_EVERY),
            filter: String::new(),
            status: Poll::new(STATUS_EVERY),
            detail: None,
            message: String::new(),
            right: 0.0,
        }
    }

    pub fn export(&mut self, ask: Ask, query: Query, path: String, separator: char, lang: Lang) {
        let command = Command::ExportCsv {
            query,
            path,
            separator,
        };
        self.message = match ask(command).first() {
            Some(Event::Exported { rows }) => {
                lang.t().exported.replace("{rows}", &rows.to_string())
            }
            _ => lang.t().export_failed.into(),
        };
    }

    pub fn show(&mut self, ui: &mut Ui, ask: Ask, settings: &mut Settings) -> Option<Action> {
        ui.ctx().set_theme(settings.theme);
        let now = ui.input(|input| input.time);
        self.status
            .refresh((), now, |()| ask(Command::MonitorStatus).into_iter().next());
        let status = Status::of(self.status.value());
        self.firewall.refresh(now, &mut *ask);
        let colors = palette(ui);
        let frame = Frame::new().fill(colors.base);

        let bar = frame.inner_margin(Margin::symmetric(12, 0));
        let mut action = Panel::top("toolbar")
            .exact_size(48.0)
            .frame(bar)
            .show(ui, |ui| {
                ui.horizontal_centered(|ui| self.bar(ui, &status, settings))
                    .inner
            })
            .inner;
        let t = settings.lang.t();
        if let Some(reason) = status.reason.filter(|_| measures(self.view)) {
            let notice = Frame::new()
                .fill(colors.paper)
                .inner_margin(Margin::symmetric(12, 6));
            Panel::top("notice").frame(notice).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(match reason {
                        BasicReason::NotElevated => t.basic_not_elevated,
                        BasicReason::AlreadyRunning => t.basic_already_running,
                        BasicReason::EtwFailed => t.basic_etw_failed,
                    });
                    if reason == BasicReason::NotElevated && ui.button(t.relaunch).clicked() {
                        action = Some(Action::Elevate);
                    }
                });
            });
        }
        Panel::bottom("status")
            .exact_size(28.0)
            .frame(bar)
            .show(ui, |ui| {
                ui.horizontal_centered(|ui| self.footer(ui, &status, settings));
            });
        if self.view == View::Firewall {
            let asked = self.firewall.show(
                ui,
                &mut *ask,
                &mut self.tables[View::Firewall as usize],
                &self.filter,
                &mut self.message,
                settings.lang,
            );
            return action.or(asked);
        }
        if self.view == View::Network {
            self.network.show(ui, ask, settings.lang);
            return action;
        }
        self.tables[View::Processes as usize].only_network = settings.only_network;
        if let Some(detail) = &mut self.detail {
            let side = Frame::new().fill(colors.paper).inner_margin(12);
            let panel = Panel::right("detail").resizable(false).exact_size(440.0);
            let open = panel
                .frame(side)
                .show(ui, |ui| detail.show(ui, &mut *ask, settings.lang))
                .inner;
            if !open {
                self.detail = None;
                self.tables[self.view as usize].take_focus(); // back to the row
            }
        }
        if self.view == View::Ports
            && let Some(port) = self.filter.trim().parse().ok().filter(|port| *port > 0)
        {
            self.port.refresh(port, now, |&port| {
                ask(Command::PortCheck { port }).into_iter().next()
            });
            let strip = Frame::new().fill(colors.paper);
            let strip = strip.inner_margin(Margin::symmetric(12, 6));
            Panel::top("port").frame(strip).show(ui, |ui| {
                for line in self
                    .port
                    .value()
                    .map_or(vec![], |event| about_port(event, t))
                {
                    ui.add(Label::new(line).wrap());
                }
            });
        }
        CentralPanel::default()
            .frame(Frame::new().fill(colors.paper))
            .show(ui, |ui| {
                let table = &mut self.tables[self.view as usize];
                if let Some(process) = table.show(ui, ask, &self.filter, settings.lang) {
                    self.detail = Some(Detail::new(process));
                }
            });
        action
    }

    fn bar(&mut self, ui: &mut Ui, status: &Status, settings: &mut Settings) -> Option<Action> {
        let t = settings.lang.t();
        let mut action = None;
        ui.spacing_mut().item_spacing.x = 0.0;
        for view in VIEWS {
            let count = match view {
                View::Firewall => self.firewall.waiting(),
                View::Network => None,
                _ => status.counts.map(|counts| counts[view as usize]),
            };
            if tab(ui, view_name(view, t), count, view == self.view).clicked() {
                self.view = view;
            }
        }
        ui.add_space(16.0);
        ui.spacing_mut().item_spacing.x = 12.0;
        let rows = self.view != View::Network;
        if rows {
            self.search(ui, t);
        }
        let right = ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if rows && ui.button(t.export).clicked() {
                action = Some(Action::Export(Query {
                    view: self.view,
                    filter: self.filter.clone(),
                    sort: self.tables[self.view as usize].sort,
                    process: None,
                    active: self.tables[self.view as usize].only_network,
                    reach: None,
                    offset: 0,
                    limit: 0,
                }));
            }
            let colors = palette(ui);
            for (arrow, name, value, color) in [
                ("↑", t.total_up, status.up, colors.up),
                ("↓", t.total_down, status.down, colors.down),
            ] {
                let value = rate(value, settings.lang);
                let text = signs(format!("{arrow} {value}"), 18.0).color(color);
                let size = vec2(104.0, 28.0);
                let layout = Layout::right_to_left(Align::Center);
                ui.allocate_ui_with_layout(size, layout, |ui| {
                    ui.set_min_width(size.x);
                    let label = ui.label(text);
                    label.widget_info(|| {
                        WidgetInfo::labeled(Role::Label, true, format!("{name} {value}"))
                    });
                });
            }
            ui.min_rect().width()
        });
        self.right = right.inner;
        action
    }

    fn search(&mut self, ui: &mut Ui, t: &'static Texts) {
        let id = ui.scope_id().with("search");
        let find = ui.input_mut(|input| input.consume_key(Modifiers::COMMAND, Key::F));
        let edit = TextEdit::singleline(&mut self.filter)
            .id(id)
            .hint_text(t.search_hint)
            .desired_width((ui.available_width() - self.right - 24.0).clamp(60.0, 300.0));
        let mut edit = edit.show(ui);
        ui.ctx()
            .accesskit_node_builder(id, |node| node.set_label(t.search));
        if find {
            edit.response.request_focus();
            let all = CCursorRange::two(CCursor::new(0), CCursor::new(self.filter.chars().count()));
            edit.state.cursor.set_char_range(Some(all));
            edit.state.store(ui.ctx(), id);
        }
    }

    fn footer(&self, ui: &mut Ui, status: &Status, settings: &mut Settings) {
        let t = settings.lang.t();
        let quiet = palette(ui).quiet;
        ui.spacing_mut().item_spacing.x = 20.0;
        match status.level {
            Some(Level::Full) => ui.colored_label(quiet, t.level_full),
            Some(Level::Basic) => ui.colored_label(quiet, t.level_basic),
            None => return,
        };
        if status.tunnel {
            ui.colored_label(quiet, t.vpn_on).on_hover_text(t.vpn_help);
        }
        if status.lost_events > 0 {
            let text = t
                .lost_events
                .replace("{count}", &status.lost_events.to_string());
            ui.colored_label(quiet, text)
                .on_hover_text(t.lost_events_help);
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let langs = [(Lang::Es, "Español"), (Lang::En, "English")];
            choose(ui, t.language, &mut settings.lang, &langs);
            let themes = [
                (ThemePreference::System, t.theme_system),
                (ThemePreference::Light, t.theme_light),
                (ThemePreference::Dark, t.theme_dark),
            ];
            choose(ui, t.theme, &mut settings.theme, &themes);
            ui.checkbox(&mut settings.overlay, t.overlay)
                .on_hover_text(t.overlay_help);
            if self.view == View::Processes {
                ui.checkbox(&mut settings.only_network, t.only_network)
                    .on_hover_text(t.only_network_help);
            }
            let told = ui.add(Label::new(&self.message).truncate());
            ui.ctx().accesskit_node_builder(told.id, |node| {
                node.set_live(eframe::egui::accesskit::Live::Polite)
            });
        });
    }
}

/// Whether a program can use it and, if not, who has it.
fn about_port(event: &Event, t: &'static Texts) -> Vec<String> {
    let Event::PortCheck {
        port,
        tcp,
        udp,
        reserved,
    } = event
    else {
        return Vec::new();
    };
    let mut lines: Vec<_> = [("TCP", tcp), ("UDP", udp)]
        .into_iter()
        .map(|(proto, usage)| {
            let usage = match usage {
                PortUse::Free => t.port_free.to_string(),
                PortUse::Taken(names) if names.is_empty() => t.port_taken_unknown.into(),
                PortUse::Taken(names) => t.port_taken.replace("{names}", &names.join(", ")),
                PortUse::Excluded => t.port_excluded.into(),
            };
            format!("{proto} {port}: {usage}")
        })
        .collect();
    if !reserved.is_empty() {
        lines.push(t.port_reserved.replace("{urls}", &reserved.join(", ")));
    }
    lines
}

/// Whether it shows figures that are missing without administrator.
fn measures(view: View) -> bool {
    matches!(view, View::Processes | View::Connections)
}

/// The latest known about the monitor.
#[derive(Default)]
pub struct Status {
    pub level: Option<Level>,
    pub reason: Option<BasicReason>,
    pub lost_events: u64,
    pub down: Option<u64>,
    pub up: Option<u64>,
    pub top: Option<TopProcess>,
    pub tunnel: bool,
    /// Of the first three `VIEWS`.
    pub counts: Option<[u32; 3]>,
}

impl Status {
    pub fn of(event: Option<&Event>) -> Self {
        let Some(&Event::MonitorStatus {
            level,
            reason,
            lost_events,
            down_rate,
            up_rate,
            tunnel,
            processes,
            connections,
            ports,
            ref top,
            .. // the last minute: pending the new header
        }) = event
        else {
            return Self::default();
        };
        Self {
            level: Some(level),
            reason,
            lost_events,
            down: down_rate,
            up: up_rate,
            top: top.clone(),
            tunnel,
            counts: Some([processes, connections, ports]),
        }
    }
}

/// A tab with its number, underlined if it is the current one.
pub fn tab(ui: &mut Ui, name: &str, count: Option<u32>, current: bool) -> Response {
    let colors = palette(ui);
    let count = count.map(|count| count.to_string()).unwrap_or_default();
    let ink = if current { colors.ink } else { colors.quiet };
    let galley = |text: &str, size, color| {
        let text = signs(text, size).color(color);
        WidgetText::from(text).into_galley(ui, None, f32::INFINITY, TextStyle::Button)
    };
    let (title, number) = (galley(name, 15.0, ink), galley(&count, 12.0, colors.quiet));
    let gap = if count.is_empty() { 0.0 } else { 6.0 };
    let width = title.size().x + gap + number.size().x + 20.0;
    let (rect, tab) = ui.allocate_exact_size(vec2(width, ui.available_height()), Sense::click());
    tab.widget_info(|| {
        let text = format!("{name} {count}");
        WidgetInfo::selected(Role::Tab, true, current, text.trim())
    });
    let left = pos2(rect.left() + 10.0, rect.center().y);
    let after = left + vec2(title.size().x + gap, 2.0 - number.size().y / 2.0);
    ui.painter()
        .galley(left - vec2(0.0, title.size().y / 2.0), title, ink);
    ui.painter().galley(after, number, colors.quiet);
    if current || tab.hovered() {
        let line = Stroke::new(3.0, ink);
        ui.painter()
            .hline(rect.x_range(), rect.bottom() - 1.5, line);
    }
    if tab.has_focus() {
        let ring = Stroke::new(2.0, colors.down);
        ui.painter()
            .rect_stroke(rect, 0.0, ring, StrokeKind::Inside);
    }
    tab
}

fn choose<T: PartialEq + Copy>(ui: &mut Ui, name: &str, value: &mut T, options: &[(T, &str)]) {
    let current = options.iter().find(|(option, _)| option == value);
    let current = current.map_or("", |(_, text)| text);
    let combo = ComboBox::from_id_salt(name)
        .width(80.0)
        .selected_text(current)
        .show_ui(ui, |ui| {
            for (option, text) in options {
                ui.selectable_value(value, *option, *text);
            }
        });
    combo.response.widget_info(|| WidgetInfo {
        current_text_value: Some(current.into()),
        ..WidgetInfo::labeled(Role::ComboBox, true, name)
    });
}

#[cfg(test)]
mod tests {
    use egui_kittest::{Harness, kittest::Queryable};
    use watcher_protocol::{ErrorCode, RowState};

    use super::*;
    use crate::{
        fake::{Fake, canonical},
        settings::Corner,
    };

    struct Stage {
        window: Window,
        fake: Fake,
        settings: Settings,
        actions: Vec<Action>,
    }

    fn stage(fake: Fake) -> Harness<'static, Stage> {
        let state = Stage {
            window: Window::new(),
            fake,
            settings: Settings {
                lang: Lang::Es,
                theme: ThemePreference::Light,
                overlay: false,
                corner: Corner::TopLeft,
                only_network: true,
            },
            actions: Vec::new(),
        };
        let mut harness = Harness::builder()
            .with_size([1280.0, 800.0])
            .with_step_dt(0.02)
            .allow_missing_glyphs()
            .with_context_setup(crate::look::install)
            .build_ui_state(
                |ui, stage: &mut Stage| {
                    let Stage {
                        window,
                        fake,
                        settings,
                        actions,
                    } = stage;
                    actions.extend(window.show(ui, &mut |command| fake.ask(command), settings));
                },
                state,
            );
        harness.run_steps(3);
        harness
    }

    fn basic(why: BasicReason) -> Fake {
        let mut status = canonical().into_iter().find(
            |event| matches!(event, Event::MonitorStatus { level, .. } if *level == Level::Basic),
        );
        if let Some(Event::MonitorStatus { reason, .. }) = &mut status {
            *reason = Some(why);
        }
        Fake {
            answers: status.into_iter().collect(),
            ..Fake::default()
        }
    }

    fn click(harness: &mut Harness<Stage>, label: &str) {
        harness.get_by_label(label).click();
        harness.run_steps(4);
    }

    #[test]
    fn the_tabs_change_the_view_and_say_how_many() {
        let mut harness = stage(Fake::default());
        harness.get_by_label("Procesos 312");
        click(&mut harness, "Conexiones 88");
        harness.get_by_label_contains("ESTABLISHED");
        click(&mut harness, "Puertos 58");
        harness.get_by_label_contains("445 TCP");
    }

    #[test]
    fn ctrl_f_searches_and_the_filter_reaches_the_engine() {
        let mut harness = stage(Fake::default());
        harness.key_press_modifiers(Modifiers::COMMAND, Key::F);
        harness.run_steps(3);
        let search = harness.get_by_role(Role::TextInput);
        assert!(search.is_focused());
        search.type_text("443");
        harness.run_steps(3);
        assert_eq!(harness.state().fake.last_query().filter, "443");
        // If there is text, it selects it all: typing replaces it.
        harness.key_press_modifiers(Modifiers::COMMAND, Key::F);
        harness.run_steps(3);
        harness.get_by_role(Role::TextInput).type_text("dns");
        harness.run_steps(3);
        assert_eq!(harness.state().fake.last_query().filter, "dns");
    }

    #[test]
    fn says_what_basic_mode_cannot_do() {
        let mut harness = stage(basic(BasicReason::NotElevated));
        harness.get_by_label("Modo básico");
        harness.get_by_label_contains("Sin permisos de administrador");
        click(&mut harness, "Reiniciar como administrador");
        assert_eq!(harness.state().actions, [Action::Elevate]);
        click(&mut harness, "Conexiones 88");
        harness.get_by_label_contains("Sin permisos de administrador");
        // Ports are fully visible without permissions: there is nothing to warn about.
        click(&mut harness, "Puertos 58");
        assert!(harness.query_by_label_contains("Sin permisos").is_none());

        let harness = stage(basic(BasicReason::AlreadyRunning));
        harness.get_by_label_contains("Hay otra ventana de The Watcher");
        assert!(
            harness
                .query_by_label("Reiniciar como administrador")
                .is_none()
        );
    }

    #[test]
    fn nothing_overlaps_in_the_smallest_window() {
        let mut harness = stage(Fake::default());
        harness.set_size(vec2(MIN_SIZE[0], MIN_SIZE[1]));
        harness.run_steps(4);
        let search = harness.get_by_role(Role::TextInput).rect();
        let total = harness.get_by_label_contains("Bajada total").rect();
        assert!(search.width() > 80.0, "{search} {total}");
        assert!(search.right() < total.left(), "{search} {total}");
    }

    #[test]
    fn totals_and_vpn() {
        let harness = stage(Fake::default());
        harness.get_by_label("Bajada total 1,5 KB/s");
        harness.get_by_label("Subida total 0");
        harness.get_by_label("Vigilancia completa");
        harness.get_by_label("VPN activa");
        assert!(harness.query_by_label_contains("lost").is_none());
    }

    #[test]
    fn lost_events_are_told() {
        let mut status = canonical().into_iter().find(
            |event| matches!(event, Event::MonitorStatus { level, .. } if *level == Level::Full),
        );
        if let Some(Event::MonitorStatus { lost_events, .. }) = &mut status {
            *lost_events = 12;
        }
        let harness = stage(Fake {
            answers: status.into_iter().collect(),
            ..Fake::default()
        });
        harness.get_by_label("12 eventos perdidos");
    }

    #[test]
    fn the_language_changes_everything() {
        let mut harness = stage(Fake::default());
        click(&mut harness, "Idioma");
        click(&mut harness, "English");
        assert_eq!(harness.state().settings.lang, Lang::En);
        harness.get_by_label("Processes 312");
        harness.get_by_label("Last minute");
        harness.get_by_label("Total down 1.5 KB/s");
    }

    #[test]
    fn the_theme_changes() {
        let mut harness = stage(Fake::default());
        assert!(!harness.ctx.global_style().visuals.dark_mode);
        click(&mut harness, "Tema");
        click(&mut harness, "Oscuro");
        assert_eq!(harness.state().settings.theme, ThemePreference::Dark);
        assert!(harness.ctx.global_style().visuals.dark_mode);
    }

    #[test]
    fn the_overlay_is_switched_from_here() {
        let mut harness = stage(Fake::default());
        click(&mut harness, "Velocidad en pantalla");
        assert!(harness.state().settings.overlay);
    }

    #[test]
    fn export_carries_what_is_on_screen() {
        let mut harness = stage(Fake::default());
        click(&mut harness, "Puertos 58");
        harness.get_by_role(Role::TextInput).focus();
        harness.run_steps(2);
        harness.get_by_role(Role::TextInput).type_text("tcp");
        harness.run_steps(3);
        click(&mut harness, "Protocolo");
        click(&mut harness, "Exportar a CSV");
        let Some(Action::Export(query)) = harness.state().actions.first() else {
            panic!("no export was requested");
        };
        assert_eq!((query.view, &*query.filter), (View::Ports, "tcp"));
        assert_eq!(query.sort, harness.state().fake.last_query().sort);
        assert!(query.sort.is_some());
    }

    #[test]
    fn processes_are_those_that_use_the_network_unless_told() {
        let mut harness = stage(Fake::default());
        assert!(harness.state().fake.last_query().active);
        click(&mut harness, "Solo los que usan la red");
        assert!(!harness.state().settings.only_network);
        assert!(!harness.state().fake.last_query().active);
        click(&mut harness, "Exportar a CSV");
        let Some(Action::Export(query)) = harness.state().actions.first() else {
            panic!("no export was requested");
        };
        assert!(!query.active);
        // Elsewhere it means nothing.
        click(&mut harness, "Conexiones 88");
        assert!(harness.query_by_label("Solo los que usan la red").is_none());
    }

    #[test]
    fn a_port_in_the_search_says_whether_it_is_free() {
        let mut harness = stage(Fake::default());
        click(&mut harness, "Puertos 58");
        let checks = |harness: &Harness<Stage>| {
            let asked = harness.state().fake.asked.iter();
            let ports = asked.filter_map(|command| match command {
                Command::PortCheck { port } => Some(*port),
                _ => None,
            });
            ports.collect::<Vec<_>>()
        };
        for (text, expected) in [
            ("tcp", &[][..]),
            ("0", &[]),
            ("70000", &[]),
            ("8080", &[8080]),
        ] {
            harness.state_mut().window.filter = text.into();
            harness.run_steps(4);
            assert_eq!(checks(&harness), expected, "{text}");
        }
        harness.get_by_label("TCP 8080: lo usa fiddler.exe");
        harness.get_by_label("UDP 8080: libre");
        harness.get_by_label_contains("http://+:8080/app/");
    }

    #[test]
    fn the_network_has_nothing_to_search_or_export() {
        let mut harness = stage(Fake::default());
        click(&mut harness, "Red");
        harness.get_by_label("Adaptadores de red");
        assert!(harness.query_by_label("Exportar a CSV").is_none());
        assert!(harness.query_by_label("Buscar").is_none());
        click(&mut harness, "Procesos 312");
        harness.get_by_label("Buscar");
    }

    fn open_chrome(fake: Fake) -> Harness<'static, Stage> {
        let mut harness = stage(fake);
        for _ in 0..2 {
            harness.get_by_label_contains("chrome.exe 4242").click();
        }
        harness.run_steps(4);
        harness
    }

    fn detail(change: impl Fn(&mut Event)) -> Fake {
        let mut event = canonical()
            .into_iter()
            .find(|event| matches!(event, Event::ProcessDetail { .. }))
            .unwrap();
        change(&mut event);
        Fake {
            answers: vec![event],
            ..Fake::default()
        }
    }

    #[test]
    fn a_row_opens_its_detail_and_escape_goes_back_to_it() {
        let mut harness = open_chrome(Fake::default());
        harness.get_by_label("Detalle de chrome.exe");
        harness.get_by_label("Cliente DNS");
        assert!(harness.get_by_label("Cerrar").is_focused());
        // Collapsed: it may contain passwords.
        assert!(harness.query_by_label_contains("--type=renderer").is_none());
        click(&mut harness, "Línea de comandos");
        harness.run_steps(30);
        harness.get_by_label_contains("--type=renderer");

        harness.key_press(Key::Escape);
        harness.run_steps(3);
        assert!(harness.query_by_label("Detalle de chrome.exe").is_none());
        harness.key_press(Key::Enter);
        harness.run_steps(3);
        harness.get_by_label("Detalle de chrome.exe");
        click(&mut harness, "Cerrar");
        assert!(harness.query_by_label("Detalle de chrome.exe").is_none());
    }

    #[test]
    fn the_detail_lists_only_what_belongs_to_the_process() {
        let mut harness = open_chrome(Fake::default());
        let asked = |harness: &Harness<Stage>| {
            let own = |command: &Command| match command {
                Command::Query(query) => Some((query.view, query.process?.pid)),
                _ => None,
            };
            harness.state().fake.asked.iter().rev().find_map(own)
        };
        assert_eq!(asked(&harness), Some((View::Connections, 4242)));
        harness.get_by_role_and_label(Role::Tab, "Puertos").click();
        harness.run_steps(4);
        assert_eq!(asked(&harness), Some((View::Ports, 4242)));
    }

    #[test]
    fn a_dead_process_keeps_its_last_figures() {
        let mut harness = open_chrome(detail(|event| {
            if let Event::ProcessDetail { process, .. } = event {
                process.state = RowState::Normal;
            }
        }));
        assert!(harness.query_by_label("Terminado").is_none());
        harness.get_by_role(Role::Image);
        harness.state_mut().fake.unknown_process = true;
        harness.run_steps(40);
        harness.get_by_label("Terminado");
        harness.get_by_label("Cliente DNS");
    }

    #[test]
    fn without_measuring_there_is_no_chart() {
        let harness = open_chrome(detail(|event| {
            if let Event::ProcessDetail { process, .. } = event {
                (process.down_bytes, process.up_bytes) = (None, None);
            }
        }));
        harness.get_by_label("Detalle de chrome.exe");
        assert!(harness.query_by_role(Role::Image).is_none());
    }

    #[test]
    fn says_how_the_export_went() {
        let mut harness = stage(Fake::default());
        let query = harness.state().fake.last_query().clone();
        for (answer, told) in [
            (Event::Exported { rows: 600 }, "600 filas exportadas"),
            (
                Event::Error {
                    code: ErrorCode::Io,
                    message: "disco lleno".into(),
                },
                "No se pudo guardar el fichero",
            ),
        ] {
            let Stage { window, fake, .. } = harness.state_mut();
            fake.asked.clear();
            let mut ask = |command| {
                fake.ask(command);
                vec![answer.clone()]
            };
            let path = "C:/a.csv".to_string();
            window.export(&mut ask, query.clone(), path.clone(), ';', Lang::Es);
            let command = Command::ExportCsv {
                query: query.clone(),
                path,
                separator: ';',
            };
            assert_eq!(fake.asked, [command]);
            harness.run_steps(2);
            harness.get_by_label_contains(told);
        }
    }
}
