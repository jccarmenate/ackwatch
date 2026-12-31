//! The main window: toolbar, notices, views and status bar.

use std::{io::Write, path::Path};

use controller_engine::disk::replace;
use controller_protocol::{
    AdapterRow, AlertCommand, AlertStatus, BasicReason, CaptureCommand, Command, Decision,
    ErrorCode, Event, FirewallCommand, Level, Month, PortUse, ProcessKey, Query, Reach, TopProcess,
    View,
};
use controller_win::{process::NotEnded, setup::Choice};
use eframe::egui::{
    Align, Button, CentralPanel, Checkbox, Color32, Frame, Grid, Id, Key, Label, Layout, Margin,
    Modal, Modifiers, Panel, Popup, PopupCloseBehavior, Response, RichText, Role, ScrollArea,
    Sense, Stroke, StrokeKind, TextEdit, TextStyle, ThemePreference, Ui, WidgetInfo, WidgetText,
    pos2,
    text::{CCursor, CCursorRange},
    vec2,
};

use crate::{
    alerts,
    chart::{self, Chart},
    detail::{Detail, fact, named},
    firewall::{self, Firewall},
    format::{UNKNOWN, age, bytes},
    history::History,
    link::Service,
    look::{palette, signs},
    network::Network,
    overlay,
    packets::Packets,
    poll::Poll,
    quota::{Answer, Dialog},
    settings::{List, Settings, Style},
    sounds::{self, Sound},
    table::{self, Ask, Chosen, Program, Table, counted},
    texts::{Lang, Texts},
    timeline::{self, Timeline},
    update::Updates,
    views::{Tie, period},
};

const VIEWS: [View; 9] = [
    View::Processes,
    View::Connections,
    View::Ports,
    View::Packets,
    View::Usage,
    View::History,
    View::Firewall,
    View::Network,
    View::Alerts,
];
const STATUS_EVERY: f64 = 0.5;
/// With less, what is said about an alert goes below the list and not beside it.
const BESIDE: f32 = 860.0;
const PLACES_EVERY: f64 = 1.0;
/// To check a port it has to be taken for an instant: not too often.
const PORT_EVERY: f64 = 2.0;
/// Half of a Full HD screen at 150%.
pub const MIN_SIZE: [f32; 2] = [620.0, 600.0];
/// The least height of the side panel where the traffic also fits.
const CHARTED: f32 = 320.0;
/// The narrowest one where everything goes in one row.
#[cfg(test)]
pub const USUAL: [f32; 2] = [1210.0, 600.0];
/// With less, the buttons on each side of a strip go in two rows.
pub const ONE_ROW: f32 = 960.0;
/// The summary of the machine asks for every port.
const MACHINE_EVERY: f64 = 2.0;
/// How long what went well is told for, in seconds.
const TOLD: f64 = 8.0;
const KEYS: [Key; 9] = [
    Key::Num1,
    Key::Num2,
    Key::Num3,
    Key::Num4,
    Key::Num5,
    Key::Num6,
    Key::Num7,
    Key::Num8,
    Key::Num9,
];

/// What there is to say about what was just done.
#[derive(Debug, Clone, PartialEq, Default)]
pub enum Told {
    #[default]
    Nothing,
    Done(String),
    /// It stays until it is closed.
    Failed(String),
}

/// What the summary of the machine needs, besides what is already known.
struct Machine {
    /// The adapters that lead to the Internet, if they are known.
    ways: Option<Vec<String>>,
    /// How many ports can be reached from the network.
    exposed: Option<usize>,
}

/// What the window asks for and cannot do itself.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Export(Query),
    Elevate,
    /// Opening the folder of this program.
    Folder(String),
    /// Ending this process, called like this.
    End(ProcessKey, String),
    /// Opening this address in the browser.
    Site(String),
    /// Playing it, to know what it is like.
    Hear(Sound),
    /// Choosing the profile of simplewall to bring.
    ImportRules,
    SavePackets,
    OpenPackets,
    /// Another part of the same long capture.
    OpenPart(String),
    /// Choosing where long captures go.
    CaptureFolder,
    /// Installing the Windows service, or updating it, or removing it.
    Service(bool),
    /// Taking Ackwatch out of this computer. With `true`, also what was saved.
    Remove(bool),
    /// Installing it in this computer.
    Install(Choice),
    /// Whether it opens when the computer is turned on.
    OpenAtSignIn(bool),
    /// Changing to the new version, which is already in place.
    Reopen,
    Quit,
}

pub struct Window {
    view: View,
    /// The one of the last frame.
    before: View,
    /// One per view; the network's is not used.
    tables: [Table; 9],
    pub firewall: Firewall,
    pub packets: Packets,
    network: Network,
    history: History,
    alerts: Poll<(), AlertStatus>,
    reading: alerts::Reading,
    port: Poll<u16, Event>,
    filter: String,
    status: Poll<(), Event>,
    places: Poll<(), Event>,
    /// The lists of addresses were asked for here, and how it ended has not been told.
    fetching: bool,
    detail: Option<Detail>,
    quota: Option<Dialog>,
    /// The connection that would be closed, and whose it is.
    cutting: Option<(String, Tie)>,
    /// The programs that would be blocked, among which there is a part of Windows.
    blocking: Vec<Program>,
    /// The process that would be ended, what it is called and its services.
    ending: Option<(ProcessKey, String, Vec<String>)>,
    /// Ackwatch would be taken out of this computer, and whether with what was saved.
    pub removing: Option<bool>,
    /// It would be installed, and how.
    pub installing: Option<Choice>,
    /// Whether it opens when the computer is turned on. `None`: it is not installed.
    pub opens: Option<bool>,
    /// The overlay is being edited.
    pub editing: bool,
    /// So are the sounds.
    sounds: bool,
    chart: Chart,
    machine: Poll<(), Machine>,
    pub message: Told,
    /// That the saved usage was damaged has been told.
    damage_told: bool,
    /// The last thing told, and since when.
    told: (Told, f64),
    pub service: Service,
    pub updates: Updates,
    /// This window has administrator. With a service, things may work without it.
    pub elevated: bool,
}

pub fn view_name(view: View, t: &'static Texts) -> &'static str {
    match view {
        View::Processes => t.processes,
        View::Connections => t.connections,
        View::Ports => t.ports,
        View::Packets => t.packets,
        View::Usage => t.usage,
        View::History => t.history,
        View::Firewall => t.firewall,
        View::Network => t.network,
        View::Alerts => t.alerts,
    }
}

impl Window {
    pub fn new() -> Self {
        Self {
            view: View::Processes,
            before: View::Processes,
            tables: VIEWS.map(|view| Table::new(view, None)),
            firewall: Firewall::new(),
            packets: Packets::new(),
            network: Network::new(),
            history: History::new(),
            alerts: Poll::new(STATUS_EVERY),
            reading: alerts::Reading::default(),
            port: Poll::new(PORT_EVERY),
            filter: String::new(),
            status: Poll::new(STATUS_EVERY),
            places: Poll::new(PLACES_EVERY),
            fetching: false,
            detail: None,
            quota: None,
            cutting: None,
            blocking: Vec::new(),
            ending: None,
            removing: None,
            installing: None,
            opens: None,
            editing: false,
            sounds: false,
            chart: Chart::default(),
            machine: Poll::new(MACHINE_EVERY),
            message: Told::Nothing,
            damage_told: false,
            told: (Told::Nothing, 0.0),
            service: Service::Off,
            updates: Updates::new(),
            elevated: true,
        }
    }

    pub fn export(&mut self, ask: Ask, query: Query, path: String, separator: char, lang: Lang) {
        let command = Command::ExportCsv { query, separator };
        self.message = match ask(command).first() {
            Some(Event::Csv { text, rows })
                if replace(Path::new(&path), |new| new.write_all(text.as_bytes())).is_ok() =>
            {
                Told::Done(lang.t().exported.replace("{rows}", &rows.to_string()))
            }
            _ => Told::Failed(lang.t().export_failed.into()),
        };
    }

    pub fn save_packets(&mut self, ask: Ask, path: String, lang: Lang) {
        self.message = Told::Nothing;
        self.told_saving(ask(Command::SaveCapture { path }).first(), lang);
    }

    fn told_saving(&mut self, answer: Option<&Event>, lang: Lang) {
        self.packets.saving = matches!(answer, Some(Event::Saving));
        if self.packets.saving {
            return;
        }
        self.message = match answer {
            Some(Event::Exported { rows }) => {
                let rows = rows.to_string();
                Told::Done(lang.t().capture_saved.replace("{rows}", &rows))
            }
            Some(Event::Error { code, .. }) if *code == ErrorCode::Refused => {
                Told::Failed(lang.t().capture_would_lose.into())
            }
            _ => Told::Failed(lang.t().export_failed.into()),
        };
    }

    pub fn open_packets(&mut self, ask: Ask, path: String, lang: Lang) {
        let order = CaptureCommand::Open { path };
        self.message = match ask(Command::Capture(order)).pop() {
            Some(Event::Error {
                code: ErrorCode::BadFormat,
                ..
            }) => Told::Failed(lang.t().capture_unreadable.into()),
            Some(Event::Error { message, .. }) => {
                Told::Failed(lang.t().capture_unopened.replace("{why}", &message))
            }
            _ => {
                let table = &mut self.tables[View::Packets as usize];
                self.packets.replaced(table, false);
                // What was searched for among the others would hide these.
                self.filter.clear();
                Told::Nothing
            }
        };
    }

    /// Whether nothing would be lost. Otherwise it is asked, and `Action::Quit` comes later.
    pub fn may_quit(&mut self, ask: Ask) -> bool {
        self.packets.keep(Some(Action::Quit), ask).is_some()
    }

    pub fn show(&mut self, ui: &mut Ui, ask: Ask, settings: &mut Settings) -> Option<Action> {
        let mut action = self.content(ui, &mut *ask, settings);
        if let Some(Action::OpenPart(path)) = action {
            // The same is looked for in all of them.
            let filter = self.filter.clone();
            self.open_packets(&mut *ask, path, settings.lang);
            (self.filter, action) = (filter, None);
        }
        let action = self.packets.keep(action, ask);
        action.or(self.packets.confirm(ui, settings.lang.t()))
    }

    fn content(&mut self, ui: &mut Ui, ask: Ask, settings: &mut Settings) -> Option<Action> {
        ui.ctx().set_theme(settings.theme);
        // The window can be seen through, because the overlay needs it, and the lines between panels
        // are not opaque at their edges.
        let all = ui.ctx().content_rect();
        ui.painter().rect_filled(all, 0.0, palette(ui).base);
        let now = ui.input(|input| input.time);
        self.status
            .refresh((), now, |()| status(ask(Command::MonitorStatus)));
        let status = Status::of(self.status.value());
        if status.usage_damaged && !self.damage_told && self.message == Told::Nothing {
            self.message = Told::Failed(settings.lang.t().usage_damaged.into());
            self.damage_told = true;
        }
        self.places
            .refresh((), now, |()| ask(Command::Places).into_iter().next());
        self.told_places(settings.lang.t());
        self.firewall.refresh(now, &mut *ask);
        // While the list is being looked at, those that are new stay marked.
        if std::mem::replace(&mut self.before, self.view) == View::Alerts
            && self.view != View::Alerts
        {
            ask(Command::Alerts(AlertCommand::Left));
            self.alerts.again();
        }
        self.alerts.refresh((), now, |()| alerts::status(&mut *ask));
        if self.packets.saving {
            self.told_saving(ask(Command::CaptureSaved).first(), settings.lang);
        }
        if self.view == View::Packets || self.packets.running() {
            self.packets.refresh(now, &mut *ask);
        }
        for (view, key) in VIEWS.into_iter().zip(KEYS) {
            if ui.input_mut(|input| input.consume_key(Modifiers::COMMAND, key)) {
                self.go(view);
            }
        }
        let colors = palette(ui);
        let frame = Frame::new().fill(colors.base);

        let bar = frame.inner_margin(Margin::symmetric(12, 0));
        let mut action = Panel::top("toolbar")
            .exact_size(48.0)
            .frame(bar)
            .show(ui, |ui| {
                ui.horizontal_centered(|ui| self.bar(ui, &mut *ask, &status, settings))
                    .inner
            })
            .inner;
        settings.view = self.view;
        self.editing = self.editing && overlay::edit(ui, settings);
        if self.sounds {
            let heard;
            (self.sounds, heard) = sounds::edit(ui, &mut settings.sounds, settings.lang);
            action = action.or(heard.map(Action::Hear));
        }
        let t = settings.lang.t();
        self.failure(ui, t);
        let table = &mut self.tables[self.view as usize];
        table.list = settings.list;
        // What has been counted before is still known.
        let known = matches!(self.view, View::Usage | View::History | View::Packets);
        table.measured = known || status.level != Some(Level::Basic);
        table.placed = placed(self.places.value());
        table.can_block = self.firewall.active();
        table.can_limit = status.level == Some(Level::Full) && self.elevated;
        table.can_cut = self.elevated;
        table.missing = match self.view {
            View::History if self.service == Service::On && !self.elevated => {
                Some(t.service_history)
            }
            View::History if status.reason == Some(BasicReason::NotElevated) => {
                Some(t.empty_history)
            }
            View::Usage if status.reason == Some(BasicReason::NotElevated) => Some(t.empty_usage),
            View::Alerts if self.service == Service::On && !self.elevated => Some(t.alerts_admin),
            View::Alerts if status.reason == Some(BasicReason::NotElevated) => Some(t.alerts_basic),
            _ => None,
        };
        // The view itself says it, with the same button.
        let blank = table.blank(&self.filter);
        if let Some(reason) = status.reason.filter(|_| measures(self.view) && !blank) {
            let notice = Frame::new()
                .fill(colors.paper)
                .inner_margin(Margin::symmetric(12, 6));
            Panel::top("notice").frame(notice).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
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
        action = action.or(self.service_notice(ui, t));
        action = action.or(self.updates.notice(ui, settings));
        Panel::bottom("status")
            .exact_size(28.0)
            .frame(bar)
            .show(ui, |ui| {
                ui.horizontal_centered(|ui| self.footer(ui, &status, settings.lang));
            });
        let mut asked = None;
        let listed = match self.view {
            View::Network => false,
            View::Firewall => self.firewall.status().is_some(),
            _ => !blank,
        };
        if listed {
            let strip = Frame::new().fill(colors.paper);
            let strip = strip.inner_margin(Margin::symmetric(12, 6));
            let strip = Panel::top("tools").frame(strip);
            let tools = strip.show(ui, |ui| self.tools(ui, &status, settings));
            let (wanted, chosen) = tools.inner;
            action = action.or(wanted);
            asked = chosen;
        }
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
            let asked = self.network.show(ui, ask, settings.lang);
            return action.or(asked);
        }
        let side = self.sided(settings).then(|| {
            let most = (ui.available_width() * 0.5).clamp(300.0, 560.0);
            Panel::right("side")
                .resizable(true)
                .default_size(400.0)
                .size_range(300.0..=most)
                .frame(Frame::new().fill(colors.paper))
                .show(ui, |ui| self.side(ui, &mut *ask, &status, settings.lang))
                .inner
        });
        let table = &mut self.tables[self.view as usize];
        if self.view == View::Packets {
            let row = Frame::new().fill(colors.paper);
            let row = row.inner_margin(Margin::symmetric(12, 6));
            let strip = Panel::top("capture").frame(row).show(ui, |ui| {
                let bar = |ui: &mut Ui| self.packets.bar(ui, &mut *ask, table, settings.lang);
                ui.horizontal_wrapped(bar).inner
            });
            action = action.or(strip.inner);
        }
        if self.view == View::Packets && table.arriving() {
            if self.packets.marks.iter().any(|mark| !mark.is_empty()) {
                let row = Frame::new().fill(colors.paper);
                let row = row.inner_margin(Margin::symmetric(12, 4));
                let (packets, filter, lang) = (&mut self.packets, &self.filter, settings.lang);
                let marks = |ui: &mut Ui| packets.marks(ui, &mut *ask, table, filter, lang);
                let strip = Panel::top("marks").frame(row);
                if strip.show(ui, |ui| ui.horizontal(marks).inner).inner {
                    self.message = Told::Done(t.mark_nowhere.into());
                }
            }
            table.marks = self.packets.marks.to_vec();
            if let Some(timeline) = &mut self.packets.timeline {
                let row = Frame::new().fill(colors.paper);
                let row = row.inner_margin(Margin::symmetric(12, 4));
                let chart = Panel::top("timeline").exact_size(timeline::HEIGHT);
                chart.frame(row).show(ui, |ui| {
                    timeline.show(ui, &mut *ask, table, &self.filter, settings.lang);
                });
            }
            // Some rows always have to be in view.
            let most = (ui.available_height() - 150.0).clamp(100.0, 480.0);
            let id = table.selected().last().and_then(|id| id.parse().ok());
            Panel::bottom("packet")
                .resizable(true)
                .default_size(240.0)
                .size_range(100.0..=most)
                .frame(Frame::new().fill(colors.paper))
                .show(ui, |ui| {
                    self.packets.content(ui, &mut *ask, id, settings.lang);
                });
        }
        if let Some(known) = self.alerts.value()
            && self.view == View::Alerts
            && !blank
        {
            let row = Frame::new().fill(colors.paper);
            let row = row.inner_margin(Margin::symmetric(12, 6));
            let (total, lang) = (table.total(), settings.lang);
            let shown = (total > 0).then(|| table.query(&self.filter, 0, 0, lang));
            let only = &mut table.severity;
            let bar = |ui: &mut Ui| alerts::bar(ui, known, shown, only, lang);
            if let Some(order) = Panel::top("alerts").frame(row).show(ui, bar).inner {
                let cleared = match &order {
                    AlertCommand::Clear { query } => Some(query.clone()),
                    _ => None,
                };
                self.message = alerted(&mut *ask, order, t);
                if let Some(query) = cleared {
                    table.gone(false);
                    if let Some(Event::AlertRows { total: left, .. }) =
                        ask(Command::Query(*query)).pop()
                        && left as usize == total
                        && self.message == Told::Nothing
                    {
                        self.message = Told::Done(t.alerts_only_critical.into());
                    }
                }
                table.again();
                self.alerts.again();
            }
            let lines: Vec<_> = table.lines().collect();
            if let [line] = lines[..]
                && let Some(alert) = line.alert.as_ref().filter(|alert| !alert.seen)
                && self.reading.opens(alert.id)
            {
                ask(Command::Alerts(AlertCommand::Seen { id: alert.id }));
                self.alerts.again();
            }
            if !lines.is_empty() {
                let panel = match ui.available_width() >= BESIDE {
                    true => Panel::right("alert").default_size(360.0),
                    false => Panel::bottom("alert_below").default_size(260.0),
                };
                let panel = panel.resizable(true).size_range(180.0..=480.0);
                let frame = Frame::new().fill(colors.paper).inner_margin(16);
                let told = panel.frame(frame).show(ui, |ui| {
                    let area = ScrollArea::vertical().auto_shrink(false);
                    let area = area.id_salt("alert");
                    let firewall = self.firewall.status();
                    let show =
                        |ui: &mut Ui| self.reading.show(ui, &mut *ask, &lines, firewall, lang);
                    area.show(ui, show).inner
                });
                asked = told.inner.or(asked);
            }
        }
        if self.view == View::History {
            table.past = Some(self.history.past());
        }
        if self.view == View::History && !blank {
            let row = Frame::new().fill(colors.paper);
            let row = row.inner_margin(Margin::symmetric(12, 6));
            let (history, lang) = (&mut self.history, settings.lang);
            let told = Panel::top("stretch").frame(row).show(ui, |ui| {
                if ui.available_width() < ONE_ROW {
                    ui.horizontal_wrapped(|ui| history.bar(ui, table, lang));
                    return ui.horizontal(|ui| history.keep(ui, ask, table, lang)).inner;
                }
                let row = ui.horizontal(|ui| {
                    history.bar(ui, table, lang);
                    history.keep(ui, ask, table, lang)
                });
                row.inner
            });
            let told = told.inner.or(history.confirm(ui, &mut *ask, lang));
            if let Some(told) = told {
                self.message = told;
            }
            let chart = Panel::top("bars").exact_size(170.0).frame(row);
            chart.show(ui, |ui| history.chart(ui, table.story(), lang));
            table.past = Some(history.past());
        }
        if self.view == View::Ports
            && let Some(port) = one_port(&self.filter)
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
        let table = &mut self.tables[self.view as usize];
        let chosen = CentralPanel::default()
            .frame(Frame::new().fill(colors.paper))
            .show(ui, |ui| {
                table.show(ui, &mut *ask, &self.filter, settings.lang)
            });
        settings.list = table.list;
        if let Some(chosen) = side.flatten().or(asked).or(chosen.inner) {
            action = self.act(chosen, &mut *ask, settings).or(action);
        }
        self.limit(ui, &mut *ask, settings.lang);
        self.cut(ui, &mut *ask, t);
        self.block(ui, ask, t);
        let asked = self.end(ui, t).or(self.remove(ui, t));
        asked.or(self.install(ui, settings)).or(action)
    }

    /// What was chosen about a row, or in what is beside it.
    fn act(&mut self, chosen: Chosen, ask: Ask, settings: &Settings) -> Option<Action> {
        let t = settings.lang.t();
        match chosen {
            Chosen::Quota { name, quota } => {
                self.quota = Some(Dialog::new(name, quota, settings.lang));
            }
            Chosen::Open(process) => {
                if self.view == View::Packets {
                    self.go(View::Processes);
                }
                self.detail = Some(Detail::new(process, true));
            }
            Chosen::Close => {
                self.detail = None;
                self.tables[self.view as usize].take_focus(); // back to the row
            }
            Chosen::Elevate => return Some(Action::Elevate),
            Chosen::Change(_) => {} // the firewall's tab sees to it
            // With the panel hidden, only asking for the details brings it back.
            Chosen::Follow(_) if !self.sided(settings) => {}
            Chosen::Follow(process) => {
                self.detail
                    .get_or_insert_with(|| Detail::new(process, false))
                    .follow(process);
            }
            Chosen::Connections { name, pid } => {
                self.go(View::Connections);
                self.tables[View::Connections as usize].reach = None;
                self.filter = format!("{name} pid:{pid}");
            }
            Chosen::Packets { name, pid } => {
                self.go(View::Packets);
                let table = &mut self.tables[View::Packets as usize];
                self.packets.choose(None, table);
                self.filter = format!("{name} pid:{pid}");
            }
            Chosen::Talk { id, name } => {
                let table = &mut self.tables[View::Packets as usize];
                self.packets.follow(id, name, table);
                self.filter.clear(); // all of it, and not only what was searched for
            }
            Chosen::Folder(path) => return Some(Action::Folder(path)),
            Chosen::Site(address) => return Some(Action::Site(address)),
            Chosen::Decide {
                programs,
                decision: Decision::Block,
            } if programs.iter().any(Program::is_vital) => self.blocking = programs,
            Chosen::Decide { programs, decision } => {
                self.decide(&mut *ask, &programs, decision, t);
            }
            Chosen::Wall => self.go(View::Firewall),
            Chosen::Rule(rule) => {
                self.go(View::Firewall);
                self.firewall.write(rule);
            }
            Chosen::Cut { name, tie } => self.cutting = Some((name, tie)),
            Chosen::End {
                process,
                name,
                services,
            } => self.ending = Some((process, name, services)),
            Chosen::Pass { path, name } => {
                let minutes = firewall::HOUR;
                let order = FirewallCommand::AllowFor { path, minutes };
                self.message = decided(&mut *ask, order, t.menu_passed, &name, t);
                self.reading.decided();
            }
            Chosen::Mute(names) => {
                let done = counted(t.alert_muted, t.alert_muted_some, names.len());
                let done = done.replace("{name}", &names[0]);
                let order = AlertCommand::Mute { names, on: true };
                self.message = match alerted(&mut *ask, order, t) {
                    Told::Nothing => {
                        self.tables[View::Alerts as usize].gone(false);
                        Told::Done(done)
                    }
                    failed => failed,
                };
                self.alerts.again();
            }
            Chosen::Remove(ids) => {
                let one = ids.len() == 1;
                self.message = alerted(&mut *ask, AlertCommand::Remove { ids }, t);
                if self.message == Told::Nothing {
                    self.tables[View::Alerts as usize].gone(one);
                }
                self.alerts.again();
            }
            Chosen::Ignore { name, on } => {
                let done = match on {
                    true => t.ignore_done,
                    false => t.ignore_undone,
                };
                let order = Command::Ignore {
                    name: name.clone(),
                    on,
                };
                self.message = match ask(order).into_iter().next() {
                    Some(Event::Error { message, .. }) => {
                        Told::Failed(t.ignore_failed.replace("{why}", &message))
                    }
                    _ => Told::Done(done.replace("{name}", &name)),
                };
            }
        }
        None
    }

    /// What there is to say about the service, and what can be done.
    fn service_notice(&self, ui: &mut Ui, t: &'static Texts) -> Option<Action> {
        let turn_on = Action::Service(true);
        let (text, button) = match self.service {
            Service::Silent => (t.service_silent, Some((t.service_start, turn_on))),
            Service::Other => (t.service_other, Some((t.service_update, turn_on))),
            Service::Moving => (t.service_moving, None),
            Service::On | Service::Off => return None,
        };
        let button = match self.elevated || self.service == Service::Moving {
            true => button,
            false => Some((t.relaunch, Action::Elevate)),
        };
        let strip = Frame::new().fill(palette(ui).paper);
        let strip = strip.inner_margin(Margin::symmetric(12, 6));
        let shown = Panel::top("service").frame(strip).show(ui, |ui| {
            let line = ui.horizontal_wrapped(|ui| {
                ui.label(text);
                let (name, action) = button?;
                ui.button(name).clicked().then_some(action)
            });
            line.inner
        });
        shown.inner
    }

    /// The dialog of the quota, if it is open.
    fn limit(&mut self, ui: &Ui, ask: Ask, lang: Lang) {
        let active = self.firewall.active();
        let Some(dialog) = &mut self.quota else {
            return;
        };
        let Some(answer) = dialog.show(ui, active, lang) else {
            return;
        };
        let name = std::mem::take(&mut dialog.name);
        self.quota = None;
        self.tables[View::Usage as usize].take_focus();
        let Answer::Set(quota) = answer else {
            return;
        };
        let t = lang.t();
        let done = match quota {
            Some(quota) => {
                let limit = bytes(Some(quota.bytes), lang);
                let limit = format!("{limit}, {}", period(quota.period, t));
                t.quota_saved.replace("{limit}", &limit)
            }
            None => t.quota_removed.into(),
        };
        let order = Command::SetQuota {
            name: name.clone(),
            quota,
        };
        self.message = match ask(order).into_iter().next() {
            Some(Event::Error { message, .. }) => {
                Told::Failed(t.quota_failed.replace("{why}", &message))
            }
            _ => Told::Done(done.replace("{name}", &name)),
        };
    }

    /// Asks before closing a connection.
    fn cut(&mut self, ui: &Ui, ask: Ask, t: &'static Texts) {
        let Some((name, tie)) = &self.cutting else {
            return;
        };
        let told = |text: &str| text.replace("{name}", name).replace("{with}", &tie.with);
        let texts = [t.cut_title, &told(t.cut_help), t.cut_yes];
        let Some(go_on) = confirm(ui, texts, t) else {
            return;
        };
        if go_on {
            let order = Command::CloseConnection { id: tie.id };
            self.message = match ask(order).into_iter().next() {
                Some(Event::ConnectionClosed) => Told::Done(told(t.cut_done)),
                Some(Event::Error {
                    code: ErrorCode::NotFound,
                    ..
                }) => Told::Failed(t.cut_gone.into()),
                Some(Event::Error { message, .. }) => {
                    Told::Failed(t.cut_failed.replace("{why}", &message))
                }
                _ => Told::Failed(t.cut_failed.replace("{why}", UNKNOWN)),
            };
        }
        self.cutting = None;
        self.tables[self.view as usize].take_focus();
    }

    /// Asks before blocking a part of Windows.
    fn block(&mut self, ui: &Ui, ask: Ask, t: &'static Texts) {
        if self.blocking.is_empty() {
            return;
        }
        let count = self.blocking.len();
        let title = counted(t.vital_title, t.vital_title_some, count);
        let title = title.replace("{name}", &self.blocking[0].name);
        let vital = self.blocking.iter().filter(|one| one.is_vital());
        let names = vital.map(|one| &*one.name).collect::<Vec<_>>().join(", ");
        let help = t.vital_help.replace("{names}", &names);
        let Some(go_on) = confirm(ui, [&title, &help, t.fw_block], t) else {
            return;
        };
        let programs = std::mem::take(&mut self.blocking);
        if go_on {
            self.decide(ask, &programs, Decision::Block, t);
        }
        self.tables[self.view as usize].take_focus();
    }

    /// Up to the first one that cannot be changed.
    fn decide(&mut self, ask: Ask, programs: &[Program], decision: Decision, t: &'static Texts) {
        let (one, some) = match decision {
            Decision::Allow => (t.menu_allowed, t.menu_allowed_some),
            Decision::Block => (t.menu_blocked, t.menu_blocked_some),
        };
        let done = counted(one, some, programs.len());
        for Program { path, name } in programs {
            let path = path.clone();
            let order = FirewallCommand::Decide { path, decision };
            self.message = decided(&mut *ask, order, &done, name, t);
            if matches!(self.message, Told::Failed(_)) {
                break;
            }
        }
        self.reading.decided();
    }

    /// Asks before ending a process.
    fn end(&mut self, ui: &Ui, t: &'static Texts) -> Option<Action> {
        let (process, name, services) = self.ending.as_ref()?;
        let help = t.end_help.replace("{name}", name);
        let mut help = help.replace("{pid}", &process.pid.to_string());
        if !services.is_empty() {
            let services = t.end_services.replace("{services}", &services.join(", "));
            help = format!("{help}\n\n{services}");
        }
        let go_on = confirm(ui, [t.end_title, &help, t.end_yes], t)?;
        self.tables[self.view as usize].take_focus();
        let (process, name, _) = self.ending.take()?;
        go_on.then_some(Action::End(process, name))
    }

    /// Asks before taking Ackwatch out of this computer.
    fn remove(&mut self, ui: &Ui, t: &'static Texts) -> Option<Action> {
        let data = self.removing.as_mut()?;
        let texts = [t.remove_title, t.remove_help, t.remove_yes, t.cancel];
        let go_on = ask_first(ui, texts, |ui| {
            ui.checkbox(data, t.remove_data);
            aside(ui, t.remove_data_help);
        })?;
        let data = self.removing.take()?;
        go_on.then_some(Action::Remove(data))
    }

    /// Whether it is installed is only asked once: then it is in the settings.
    fn install(&mut self, ui: &Ui, settings: &mut Settings) -> Option<Action> {
        let t = settings.lang.t();
        let choice = self.installing.as_mut()?;
        let texts = [t.install_title, t.install_help, t.install_yes, t.install_no];
        let go_on = ask_first(ui, texts, |ui| {
            ui.checkbox(&mut choice.opens, t.opens);
            ui.checkbox(&mut choice.desktop, t.install_desktop);
        })?;
        let choice = self.installing.take()?;
        settings.portable = !go_on;
        go_on.then_some(Action::Install(choice))
    }

    /// What came of ending a process.
    pub fn ended(&mut self, pid: u32, name: &str, how: Result<(), NotEnded>, t: &'static Texts) {
        let told = |text: &str| {
            text.replace("{name}", name)
                .replace("{pid}", &pid.to_string())
        };
        self.message = match how {
            Ok(()) => Told::Done(told(t.end_done)),
            Err(NotEnded::Gone) => Told::Failed(t.end_gone.into()),
            Err(NotEnded::Needed) => Told::Failed(told(t.end_needed)),
            Err(NotEnded::Own) => Told::Failed(t.end_own.into()),
            Err(NotEnded::Denied) if self.elevated => Told::Failed(told(t.end_denied)),
            Err(NotEnded::Denied) => Told::Failed(told(t.end_admin)),
            Err(NotEnded::Other(error)) => {
                Told::Failed(told(t.end_failed).replace("{why}", &error.to_string()))
            }
        };
    }

    /// About the chosen program, and the traffic below: its own or the whole machine's.
    fn side(&mut self, ui: &mut Ui, ask: Ask, status: &Status, lang: Lang) -> Option<Chosen> {
        let t = lang.t();
        let inside = Frame::new().inner_margin(Margin::symmetric(12, 6));
        // The speed is also in the status bar: with little height, the rest goes first.
        if ui.available_height() >= CHARTED {
            Panel::bottom("traffic")
                .resizable(false)
                .exact_size((ui.available_height() * 0.35).clamp(180.0, 250.0))
                .frame(Frame::new())
                .show(ui, |ui| {
                    let own = self.detail.as_ref().and_then(Detail::traffic);
                    let (down, up): (Vec<_>, Vec<_>) = status.minute.iter().copied().unzip();
                    let (name, down, up, seconds) = match &own {
                        Some((name, down, up)) => (&**name, *down, *up, chart::FIVE_MINUTES),
                        None => (t.reach_machine, &*down, &*up, chart::MINUTE),
                    };
                    heading(ui, &t.traffic.replace("{name}", name));
                    inside.show(ui, |ui| self.chart.show(ui, (down, up), seconds, lang));
                });
        }
        heading(ui, t.info);
        let inside = inside.show(ui, |ui| match &mut self.detail {
            Some(detail) => {
                detail.placed = placed(self.places.value());
                detail.elevated = self.elevated;
                detail.show(ui, ask, self.firewall.status(), lang)
            }
            None => {
                let area = ScrollArea::vertical().id_salt("machine").auto_shrink(false);
                area.show(ui, |ui| self.about_machine(ui, ask, t));
                None
            }
        });
        inside.inner
    }

    /// What there is to know at a glance, with no program chosen.
    fn about_machine(&mut self, ui: &mut Ui, ask: Ask, t: &'static Texts) {
        let now = ui.input(|input| input.time);
        let every = Table::new(View::Ports, None).query("", 0, u32::MAX, Lang::En);
        self.machine.refresh((), now, |()| {
            let ways = match ask(Command::Network).into_iter().next() {
                Some(Event::Network(network)) => network.adapters.map(|all| {
                    let ways = all.into_iter().filter(|adapter| adapter.default_route);
                    let name = |adapter: AdapterRow| match adapter.tunnel {
                        true => format!("{} (VPN)", adapter.name),
                        false => adapter.name,
                    };
                    ways.map(name).collect()
                }),
                _ => None,
            };
            let exposed = match ask(Command::Query(every)).into_iter().next() {
                Some(Event::PortRows { rows, .. }) => {
                    let exposed = rows.iter().filter(|row| row.exposure.reachable());
                    Some(exposed.count())
                }
                _ => None,
            };
            Some(Machine { ways, exposed })
        });
        ui.label(signs(t.reach_machine, 16.0).color(palette(ui).ink));
        let known = self.machine.value();
        let ways = match known.and_then(|known| known.ways.as_ref()) {
            Some(ways) if ways.is_empty() => t.net_offline.into(),
            Some(ways) => ways.join(", "),
            None => UNKNOWN.into(),
        };
        fact(ui, t.machine_way, ways);
        let exposed = known.and_then(|known| known.exposed);
        let exposed = exposed.map_or(UNKNOWN.into(), |count| match count {
            1 => t.machine_port.into(),
            _ => t.machine_ports.replace("{count}", &count.to_string()),
        });
        let on = self.firewall.status().map(|status| match status.on {
            true => t.machine_on,
            false => t.machine_off,
        });
        let link = |ui: &mut Ui, text: &str| ui.link(RichText::new(text).underline()).clicked();
        if named(ui, t.machine_exposed, |ui| link(ui, &exposed)) {
            self.go(View::Ports);
        }
        if named(ui, t.firewall, |ui| link(ui, on.unwrap_or(UNKNOWN))) {
            self.go(View::Firewall);
        }
        let counts = match self.service {
            Service::Off => t.machine_stops,
            _ => t.machine_counts,
        };
        fact(ui, t.machine_closed, counts.into());
        ui.add_space(8.0);
        ui.add(Label::new(RichText::new(t.info_none).color(palette(ui).quiet)).wrap());
    }

    /// Whether the side panel shows. An application may be many processes, or none by now.
    fn sided(&self, settings: &Settings) -> bool {
        !matches!(
            self.view,
            View::Usage | View::History | View::Packets | View::Alerts
        ) && (settings.side || self.detail.is_some())
    }

    /// What went wrong last, until it is closed.
    fn failure(&mut self, ui: &mut Ui, t: &'static Texts) {
        let Told::Failed(text) = &self.message else {
            return;
        };
        let colors = palette(ui);
        let strip = Frame::new().fill(colors.gone);
        let strip = strip.inner_margin(Margin::symmetric(12, 6));
        let shown = Panel::top("failure").frame(strip).show(ui, |ui| {
            let row = ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                let close = ui.button("×").on_hover_text(t.close);
                close.widget_info(|| WidgetInfo::labeled(Role::Button, true, t.close));
                ui.with_layout(Layout::top_down(Align::Min), |ui| {
                    ui.add_space(4.0);
                    let told = ui.add(Label::new(text).wrap());
                    ui.ctx().accesskit_node_builder(told.id, |node| {
                        node.set_live(eframe::egui::accesskit::Live::Polite)
                    });
                });
                close.clicked()
            });
            row.inner
        });
        if shown.inner {
            self.message = Told::Nothing;
        }
    }

    /// The strip above the rows: which ones, the search, and what is done with them all.
    fn tools(
        &mut self,
        ui: &mut Ui,
        status: &Status,
        settings: &mut Settings,
    ) -> (Option<Action>, Option<Chosen>) {
        let t = settings.lang.t();
        let (mut action, mut asked) = (None, None);
        let some = matches!(
            self.view,
            View::Processes | View::Connections | View::Usage | View::Packets
        );
        let apart = some && ui.available_width() < ONE_ROW;
        ui.horizontal(|ui| {
            if some && !apart {
                asked = self.choices(ui, t);
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                if !matches!(
                    self.view,
                    View::Usage | View::History | View::Packets | View::Firewall | View::Alerts
                ) {
                    let shown = self.sided(settings);
                    let panel = ui.selectable_label(shown, t.panel);
                    if panel.on_hover_text(t.panel_help).clicked() {
                        settings.side = !shown;
                        self.detail = None;
                    }
                }
                let table = &self.tables[self.view as usize];
                if self.view == View::Packets && table.arriving() {
                    let timeline = &mut self.packets.timeline;
                    let shown = ui.selectable_label(timeline.is_some(), t.timeline);
                    if shown.on_hover_text(t.timeline_help).clicked() {
                        *timeline = timeline.is_none().then(Timeline::new);
                    }
                }
                if ui.button(t.export).clicked() {
                    action = Some(Action::Export(table.query(
                        &self.filter,
                        0,
                        0,
                        settings.lang,
                    )));
                }
                let rows = (table.total(), status.counts);
                if self.view == View::Packets && table.arriving() {
                    let some = !self.filter.trim().is_empty() && !table.refused();
                    let mark = ui.add_enabled(some && self.packets.free(), Button::new(t.mark));
                    let mark = mark.on_hover_text(t.mark_help);
                    if mark.on_disabled_hover_text(t.mark_help).clicked() {
                        self.packets.mark(&std::mem::take(&mut self.filter));
                    }
                }
                self.search(ui, rows, t);
            });
        });
        if apart {
            ui.horizontal(|ui| {
                asked = self.choices(ui, t);
            });
        }
        settings.list = self.tables[self.view as usize].list;
        (action, asked)
    }

    fn choices(&mut self, ui: &mut Ui, t: &'static Texts) -> Option<Chosen> {
        let table = &mut self.tables[self.view as usize];
        if self.view == View::Packets {
            self.packets.choices(ui, table, t);
            return None;
        }
        choices(ui, self.view, table, t)
    }

    pub fn go(&mut self, view: View) {
        if self.view != view {
            self.view = view;
            self.detail = None;
        }
    }

    /// Opens the one that was told, among all of them.
    pub fn see_alert(&mut self, ask: Ask, id: u64) {
        self.go(View::Alerts);
        self.filter.clear();
        let table = &mut self.tables[View::Alerts as usize];
        (table.severity, table.sort) = (None, None);
        // It has just happened: it is among the first ones.
        let query = table.query("", 0, 500, Lang::En);
        if let Some(Event::AlertRows { rows, .. }) = ask(Command::Query(query)).pop()
            && let Some(at) = rows.iter().position(|alert| alert.id == id)
        {
            table.jump(at);
            table.take_focus();
        }
    }

    /// How the download ended, once.
    fn told_places(&mut self, t: &'static Texts) {
        let Some(Event::Places {
            month,
            downloading: false,
            problem,
            ..
        }) = self.places.value()
        else {
            return;
        };
        if std::mem::take(&mut self.fetching) {
            self.message = match (problem, month) {
                (Some(why), _) => Told::Failed(t.places_failed.replace("{why}", why)),
                (None, Some(month)) => {
                    Told::Done(t.places_done.replace("{month}", &month_name(*month, t)))
                }
                (None, None) => Told::Nothing,
            };
        }
    }

    /// The lists with the country and the owner of each address, and with the bad names.
    fn lists(&mut self, ui: &mut Ui, ask: Ask, t: &'static Texts) -> Option<Action> {
        let Some(Event::Places {
            month,
            downloading,
            problem,
            listed,
        }) = self.places.value().cloned()
        else {
            return None;
        };
        ui.label(t.places);
        let failed = |why: String| t.places_problem.replace("{why}", &why);
        let told = match (problem, month) {
            (Some(why), _) => failed(why),
            (None, Some(month)) => t.places_month.replace("{month}", &month_name(month, t)),
            (None, None) => t.places_none.into(),
        };
        aside(ui, told);
        let text = match (downloading, month) {
            (true, _) => t.places_busy,
            (false, None) => t.places_get,
            (false, Some(_)) => t.places_update,
        };
        let row = ui.horizontal(|ui| {
            let get = ui.add_enabled(!downloading, Button::new(text));
            let credit = RichText::new("IP Geolocation by DB-IP").underline();
            let at_the_end = Layout::right_to_left(Align::Center);
            let credit = ui.with_layout(at_the_end, |ui| ui.link(credit)).inner;
            (get.on_hover_text(t.places_help).clicked(), credit.clicked())
        });
        let (get, credit) = row.inner;
        if get {
            ask(Command::UpdatePlaces);
            self.fetching = true;
            self.places = Poll::new(PLACES_EVERY); // what it knew is no longer so
        }
        let action = credit.then(|| Action::Site("https://db-ip.com".into()));

        ui.separator();
        ui.label(t.listed);
        // It is ticked while it is brought for the first time.
        let mut on = listed.since_ms.is_some() || listed.downloading;
        // The service keeps it for everyone.
        let able = (self.elevated || self.service == Service::Off) && !listed.downloading;
        let row = ui.horizontal(|ui| {
            let keep = ui.add_enabled(able, Checkbox::new(&mut on, t.listed_keep));
            let credit = RichText::new("Spamhaus Project").underline();
            let at_the_end = Layout::right_to_left(Align::Center);
            let credit = ui.with_layout(at_the_end, |ui| ui.link(credit)).inner;
            let keep = keep.on_hover_text(t.listed_local);
            (keep.changed(), credit.clicked())
        });
        let (changed, credit) = row.inner;
        if changed {
            ask(Command::KeepListed { on });
            self.places = Poll::new(PLACES_EVERY);
        }
        aside(ui, t.listed_help);
        let since = |since| {
            t.listed_since
                .replace("{age}", &age(since, table::now_ms()))
        };
        let told = match (listed.downloading, listed.problem) {
            (true, _) => Some(t.places_busy.into()),
            (false, Some(_)) if listed.protected && !self.elevated => {
                Some(t.listed_protected.into())
            }
            (false, Some(why)) => Some(failed(why)),
            (false, None) => listed.since_ms.map(since),
        };
        if let Some(told) = told {
            aside(ui, told);
        }
        let more = || Action::Site("https://www.spamhaus.org/drop/".into());
        action.or(credit.then(more))
    }

    /// What the settings button opens.
    fn preferences(&mut self, ui: &mut Ui, ask: Ask, settings: &mut Settings) -> Option<Action> {
        let t = settings.lang.t();
        let quiet = palette(ui).quiet;
        let mut action = None;
        ui.set_width(340.0);
        // Closer together in a low window: they all have to fit.
        let low = ui.ctx().content_rect().height() < 700.0;
        ui.spacing_mut().item_spacing.y = if low { 2.0 } else { 6.0 };
        let choices = Grid::new("choices").num_columns(2).spacing([16.0, 4.0]);
        choices.show(ui, |ui| {
            ui.colored_label(quiet, t.theme);
            ui.horizontal(|ui| {
                for (theme, name) in [
                    (ThemePreference::System, t.theme_system),
                    (ThemePreference::Light, t.theme_light),
                    (ThemePreference::Dark, t.theme_dark),
                ] {
                    ui.selectable_value(&mut settings.theme, theme, name);
                }
            });
            ui.end_row();
            ui.colored_label(quiet, t.language);
            ui.horizontal(|ui| {
                for (lang, name) in [(Lang::Es, "Español"), (Lang::En, "English")] {
                    ui.selectable_value(&mut settings.lang, lang, name);
                }
            });
            ui.end_row();
        });
        ui.separator();
        ui.horizontal(|ui| {
            ui.checkbox(&mut settings.overlay, t.overlay)
                .on_hover_text(t.overlay_help);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let edit = ui.button(t.overlay_edit_short);
                edit.widget_info(|| WidgetInfo::labeled(Role::Button, true, t.overlay_edit));
                if edit.clicked() {
                    settings.overlay = true; // to see what is being done
                    self.editing = true;
                    ui.close();
                }
            });
        });
        ui.horizontal(|ui| {
            ui.label(t.sounds);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let edit = ui.button(t.sounds_edit_short);
                edit.widget_info(|| WidgetInfo::labeled(Role::Button, true, t.sounds_edit));
                if edit.clicked() {
                    self.sounds = true;
                    ui.close();
                }
            });
        });
        let mut on = self.service != Service::Off;
        let able = self.elevated && self.service != Service::Moving;
        let keep = ui.add_enabled(able, Checkbox::new(&mut on, t.service_keep));
        if keep.changed() {
            action = Some(Action::Service(on));
        }
        // Below its text, not below its box.
        let spacing = ui.spacing();
        let left = (spacing.icon_width + spacing.icon_spacing) as i8;
        let below = Frame::new().inner_margin(Margin {
            left,
            ..Margin::ZERO
        });
        below.show(ui, |ui| {
            aside(ui, t.service_help);
            if !self.elevated {
                aside(ui, t.history_admin);
                if ui.link(RichText::new(t.relaunch).underline()).clicked() {
                    action = Some(Action::Elevate);
                }
            }
        });
        let guards = self.firewall.status().is_some_and(|status| status.on);
        match self.opens {
            Some(opens) => {
                let mut opens = opens || guards;
                let check = Checkbox::new(&mut opens, t.opens);
                let check = ui.add_enabled(self.elevated && !guards, check);
                let why = if guards {
                    t.opens_firewall
                } else {
                    t.history_admin
                };
                if check.on_disabled_hover_text(why).changed() {
                    action = Some(Action::OpenAtSignIn(opens));
                }
            }
            None => {
                if ui.button(t.install).clicked() {
                    self.installing = Some(Choice::FIRST);
                    ui.close();
                }
            }
        }
        ui.separator();
        self.updates.choice(ui, settings);
        ui.separator();
        action = self.lists(ui, ask, t).or(action);
        ui.separator();
        let remove = ui.add_enabled(able, Button::new(t.remove));
        if remove.on_disabled_hover_text(t.history_admin).clicked() {
            self.removing = Some(false);
            ui.close();
        }
        action
    }

    fn bar(
        &mut self,
        ui: &mut Ui,
        ask: Ask,
        status: &Status,
        settings: &mut Settings,
    ) -> Option<Action> {
        let t = settings.lang.t();
        let mut action = None;
        ui.spacing_mut().item_spacing.x = 0.0;
        let waiting = self.firewall.waiting();
        let unseen = self.alerts.value().map(|alerts| alerts.unseen);
        let count = |view| match view {
            View::Firewall => waiting,
            View::Alerts => unseen.filter(|unseen| *unseen > 0),
            View::Packets | View::Usage | View::History | View::Network => None,
            _ => status.counts.map(|counts| counts[view as usize]),
        };
        // Those that do not fit go in a menu, with room next to it for the one that is open.
        let room = ui.available_width() - 100.0;
        let more = tab_size(ui, t.more, None);
        let sizes = VIEWS.map(|view| tab_size(ui, view_name(view, t), count(view)));
        let mut fit = VIEWS.len();
        if sizes.iter().sum::<f32>() > room {
            let long = |fit| sizes[fit..].iter().copied().fold(0.0, f32::max);
            while sizes[..fit].iter().sum::<f32>() + long(fit) + more > room && fit > 1 {
                fit -= 1;
            }
        }
        let (shown, hidden) = VIEWS.split_at(fit);
        for (n, &view) in shown.iter().enumerate() {
            let tab = tab(ui, view_name(view, t), count(view), view == self.view);
            if tab.on_hover_text(format!("Ctrl+{}", n + 1)).clicked() {
                self.go(view);
            }
        }
        if !hidden.is_empty() {
            if hidden.contains(&self.view) {
                tab(ui, view_name(self.view, t), count(self.view), true);
            }
            let more = tab(ui, t.more, None, false);
            Popup::menu(&more).show(|ui| {
                for &view in hidden {
                    let name = view_name(view, t);
                    let name = match count(view) {
                        Some(count) => format!("{name} {count}"),
                        None => name.into(),
                    };
                    if ui.selectable_label(view == self.view, name).clicked() {
                        self.go(view);
                    }
                }
            });
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let button = ui.button(t.settings);
            // Not as a menu: its style hides the boxes that are not ticked.
            Popup::from_toggle_button_response(&button)
                .frame(Frame::popup(ui.style()).inner_margin(12))
                .close_behavior(PopupCloseBehavior::CloseOnClickOutside)
                .show(|ui| action = self.preferences(ui, ask, settings));
        });
        action
    }

    /// From right to left. `found`: how many rows there are, and the whole of the first views.
    fn search(&mut self, ui: &mut Ui, found: (usize, Option<[u32; 3]>), t: &'static Texts) {
        let id = ui.scope_id().with("search");
        let mut cleared = false;
        if !self.filter.is_empty() {
            let clear = ui.button("×").on_hover_text(t.search_clear);
            clear.widget_info(|| WidgetInfo::labeled(Role::Button, true, t.search_clear));
            cleared = clear.clicked();
            if cleared {
                self.filter.clear();
            }
        }
        let count = if self.filter.trim().is_empty() {
            0.0
        } else {
            90.0
        };
        // In a narrow window it has a row for itself.
        let widest = if ui.ctx().content_rect().width() < ONE_ROW {
            ONE_ROW
        } else {
            300.0
        };
        let find = ui.input_mut(|input| input.consume_key(Modifiers::COMMAND, Key::F));
        let edit = TextEdit::singleline(&mut self.filter)
            .id(id)
            .hint_text(t.search_hint)
            .desired_width((ui.available_width() - count - 16.0).clamp(60.0, widest));
        let mut edit = edit.show(ui);
        Response::clone(&edit.response).on_hover_text(t.search_help);
        ui.ctx()
            .accesskit_node_builder(id, |node| node.set_label(t.search));
        if find {
            edit.response.request_focus();
            let all = CCursorRange::two(CCursor::new(0), CCursor::new(self.filter.chars().count()));
            edit.state.cursor.set_char_range(Some(all));
            edit.state.store(ui.ctx(), id);
        }
        if cleared {
            edit.response.request_focus();
        }
        if count > 0.0 {
            let (rows, all) = found;
            let text = match all.and_then(|all| all.get(self.view as usize).copied()) {
                Some(all) => t.rows_of.replace("{all}", &all.to_string()),
                None => t.rows.into(),
            };
            let text = text.replace("{rows}", &rows.to_string());
            let text = RichText::new(text).color(palette(ui).quiet);
            ui.add(Label::new(text).truncate());
        }
    }

    fn footer(&mut self, ui: &mut Ui, status: &Status, lang: Lang) {
        let t = lang.t();
        let quiet = palette(ui).quiet;
        ui.spacing_mut().item_spacing.x = 20.0;
        overlay::speeds(ui, status, &Style::default(), palette(ui), quiet, lang);
        match status.level {
            Some(Level::Full) => ui.colored_label(quiet, t.level_full),
            Some(Level::Basic) => ui.colored_label(quiet, t.level_basic),
            None => return,
        };
        if self.service == Service::On {
            ui.colored_label(quiet, t.service_on)
                .on_hover_text(t.service_done);
        }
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
        if self.packets.running() {
            ui.strong(t.capture_on);
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let now = ui.input(|input| input.time);
            if self.told.0 != self.message {
                self.told = (self.message.clone(), now);
            }
            if now - self.told.1 > TOLD && matches!(self.message, Told::Done(_)) {
                self.message = Told::Nothing;
            }
            let text = match &self.message {
                Told::Done(text) => text,
                // What failed is above, with more room.
                Told::Nothing | Told::Failed(_) => "",
            };
            let told = ui.add(Label::new(text).truncate());
            ui.ctx().accesskit_node_builder(told.id, |node| {
                node.set_live(eframe::egui::accesskit::Live::Polite)
            });
        });
    }
}

/// Without an answer, what was known stands.
pub fn status(events: Vec<Event>) -> Option<Event> {
    let mut events = events.into_iter();
    events.find(|event| matches!(event, Event::MonitorStatus { .. }))
}

/// Gives the order to the firewall. What there is to say about it.
/// Asks before something that cannot be undone, with a title, what will happen and what says yes.
/// Nothing until it is answered.
fn confirm(ui: &Ui, texts: [&str; 3], t: &'static Texts) -> Option<bool> {
    let [title, help, yes] = texts;
    ask_first(ui, [title, help, yes, t.cancel], |_| {})
}

/// The same, with something more to choose.
fn ask_first(
    ui: &Ui,
    [title, help, yes, no]: [&str; 4],
    choose: impl FnOnce(&mut Ui),
) -> Option<bool> {
    let frame = Frame::popup(ui.style()).inner_margin(16);
    let modal = Modal::new(Id::unique("confirm")).frame(frame);
    let modal = modal.show(ui.ctx(), |ui| {
        ui.set_width(360.0);
        ui.spacing_mut().item_spacing.y = 8.0;
        ui.label(RichText::new(title).size(16.0));
        ui.add(Label::new(help).wrap());
        choose(ui);
        ui.horizontal(|ui| {
            let go_on = ui.button(yes).clicked();
            let cancel = ui.button(no);
            if ui.memory(|memory| memory.focused().is_none()) {
                cancel.request_focus();
            }
            (go_on, cancel.clicked())
        })
        .inner
    });
    let (go_on, cancel) = modal.inner;
    (modal.should_close() || go_on || cancel).then_some(go_on)
}

fn decided(ask: Ask, order: FirewallCommand, done: &str, name: &str, t: &Texts) -> Told {
    match firewall::command(ask, order) {
        Ok(_) => Told::Done(done.replace("{name}", name)),
        Err(why) => Told::Failed(t.fw_failed.replace("{why}", &why)),
    }
}

/// Gives the order about the alerts. Something to say, only if it failed.
fn alerted(ask: Ask, order: AlertCommand, t: &Texts) -> Told {
    match ask(Command::Alerts(order)).pop() {
        Some(Event::Error { message, .. }) => {
            Told::Failed(t.alerts_failed.replace("{why}", &message))
        }
        _ => Told::Nothing,
    }
}

/// The strip that names a panel.
fn heading(ui: &mut Ui, name: &str) {
    let colors = palette(ui);
    let strip = Frame::new().fill(colors.base);
    strip.inner_margin(Margin::symmetric(12, 4)).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.add(Label::new(RichText::new(name).color(colors.quiet)).truncate());
    });
}

/// The buttons above the table: which rows are shown and, in Usage, what is done with one.
fn choices(ui: &mut Ui, view: View, table: &mut Table, t: &'static Texts) -> Option<Chosen> {
    if view == View::Usage {
        let line = table.current().filter(|_| table.can_limit);
        let counted = line.filter(|line| !line.ignored);
        let quota = ui.add_enabled(counted.is_some(), Button::new(t.quota_menu));
        let why = match table.can_limit {
            true => t.quota_choose,
            false => t.quota_admin,
        };
        let quota = quota
            .on_hover_text(t.quota_hint)
            .on_disabled_hover_text(why);
        let text = line.map_or(t.ignore, |line| table::count(line, t));
        let ignore = ui.add_enabled(line.is_some(), Button::new(text));
        let ignore = ignore
            .on_hover_text(t.ignore_help)
            .on_disabled_hover_text(why);
        if ignore.clicked() {
            return line.map(table::ignore);
        }
        return counted.filter(|_| quota.clicked()).map(table::limit);
    }
    ui.spacing_mut().item_spacing.x = 4.0;
    if view == View::Connections {
        for (reach, name) in [
            (Some(Reach::Internet), t.reach_internet),
            (Some(Reach::Lan), t.reach_lan),
            (Some(Reach::Machine), t.reach_machine),
            (None, t.reach_all),
        ] {
            ui.selectable_value(&mut table.reach, reach, name);
        }
        return None;
    }
    for (list, name, help) in [
        (List::Network, t.list_network, Some(t.list_network_help)),
        (List::All, t.list_all, None),
        (List::Tree, t.list_tree, Some(t.list_tree_help)),
    ] {
        let mut button = ui.selectable_label(table.list == list, name);
        if let Some(help) = help {
            button = button.on_hover_text(help);
        }
        if button.clicked() {
            table.list = list;
            if list == List::Tree {
                table.sort = None;
            }
        }
    }
    None
}

/// What explains another text.
pub fn aside(ui: &mut Ui, text: impl Into<String>) {
    let text = RichText::new(text).color(palette(ui).quiet);
    ui.add(Label::new(text).wrap());
}

fn placed(places: Option<&Event>) -> bool {
    matches!(places, Some(Event::Places { month: Some(_), .. }))
}

/// Like `dic 2026`.
fn month_name((year, month): Month, t: &'static Texts) -> String {
    let name = t.months.split(' ').nth((month as usize).wrapping_sub(1));
    format!("{} {year}", name.unwrap_or_default())
}

/// `80` or `port:80`.
fn one_port(filter: &str) -> Option<u16> {
    let filter = filter.trim().to_lowercase();
    let named = ["port:", "puerto:"].iter();
    let number = named.fold(&*filter, |text, name| {
        text.strip_prefix(name).unwrap_or(text)
    });
    number.parse().ok().filter(|port| *port > 0)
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
    use View::{Alerts, Connections, History, Processes, Usage};
    matches!(view, Processes | Connections | Usage | History | Alerts)
}

/// The latest known about the monitor.
#[derive(Default)]
pub struct Status {
    pub level: Option<Level>,
    pub reason: Option<BasicReason>,
    pub lost_events: u64,
    pub usage_damaged: bool,
    pub down: Option<u64>,
    pub up: Option<u64>,
    /// Download and upload, one sample per second.
    pub minute: Vec<(u32, u32)>,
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
            usage_damaged,
            down_rate,
            up_rate,
            tunnel,
            processes,
            connections,
            ports,
            ref top,
            ref minute,
        }) = event
        else {
            return Self::default();
        };
        Self {
            level: Some(level),
            reason,
            lost_events,
            usage_damaged,
            down: down_rate,
            up: up_rate,
            minute: minute.clone(),
            top: top.clone(),
            tunnel,
            counts: Some([processes, connections, ports]),
        }
    }
}

type Writing = std::sync::Arc<eframe::egui::Galley>;

/// Its name and its number, the gap between them and the whole width.
fn tab_parts(ui: &Ui, name: &str, count: &str, ink: Color32) -> (Writing, Writing, f32, f32) {
    let galley = |text: &str, size, color| {
        let text = signs(text, size).color(color);
        WidgetText::from(text).into_galley(ui, None, f32::INFINITY, TextStyle::Button)
    };
    let (title, number) = (
        galley(name, 15.0, ink),
        galley(count, 12.0, palette(ui).quiet),
    );
    let gap = if count.is_empty() { 0.0 } else { 6.0 };
    let width = title.size().x + gap + number.size().x + 20.0;
    (title, number, gap, width)
}

fn tab_size(ui: &Ui, name: &str, count: Option<u32>) -> f32 {
    let count = count.map(|count| count.to_string()).unwrap_or_default();
    tab_parts(ui, name, &count, palette(ui).ink).3
}

/// A tab with its number, underlined if it is the current one.
pub fn tab(ui: &mut Ui, name: &str, count: Option<u32>, current: bool) -> Response {
    let colors = palette(ui);
    let count = count.map(|count| count.to_string()).unwrap_or_default();
    let ink = if current { colors.ink } else { colors.quiet };
    let (title, number, gap, width) = tab_parts(ui, name, &count, ink);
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

#[cfg(test)]
mod tests {
    use controller_protocol::{
        CaptureDisk, CaptureFile, CaptureMeans, CaptureStatus, ListedStatus, RowState, Severity,
        Traffic,
    };
    use egui_kittest::{
        Harness,
        kittest::{NodeT, Queryable},
    };

    use super::*;
    use crate::{
        fake::{Fake, canonical},
        settings::{Corner, Size},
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
                style: Style::default(),
                list: List::Network,
                view: View::Processes,
                side: true,
                sounds: sounds::Sounds::default(),
                portable: false,
                updates: Some(false),
                looked: 0,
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
        harness.get_by_label_contains("Abierta");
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
        harness.get_by_label_contains("Otro Ackwatch está midiendo");
        assert!(
            harness
                .query_by_label("Reiniciar como administrador")
                .is_none()
        );
    }

    fn capture(change: impl Fn(&mut CaptureStatus)) -> Fake {
        let status = canonical().into_iter().find_map(|event| match event {
            Event::Capture(status) => Some(status),
            _ => None,
        });
        let mut status = status.unwrap();
        change(&mut status);
        Fake {
            answers: vec![Event::Capture(status)],
            ..Fake::default()
        }
    }

    #[test]
    fn captures_and_shows_what_a_packet_says() {
        let mut harness = stage(capture(|status| status.running = false));
        click(&mut harness, "Paquetes");
        assert!(harness.query_by_label("Capturando paquetes").is_none());
        harness.get_by_label_contains("Elige un paquete");
        click(&mut harness, "Ejemplos de filtro");
        click(&mut harness, "Webs");
        click(&mut harness, "Capturar");
        let start = Command::Capture(CaptureCommand::Start {
            adapter: r"\Device\NPF_{A1}".into(),
            filter: "port 80 or port 443".into(),
            keep: None,
        });
        assert!(harness.state().fake.asked.contains(&start));

        harness.get_by_label_contains("DNS 71 B").click();
        harness.run_steps(4);
        let asked = &harness.state().fake.asked;
        assert!(asked.contains(&Command::Packet { id: 7 }));
        let line = "0000  12 34 41 42 00                                    ·4AB·";
        assert!(harness.query_all_by_value(line).next().is_some());
        click(&mut harness, "Puerto de destino: 53");
        let packets = &harness.state().window.packets;
        assert_eq!(packets.picked(), Some(0..2));

        click(&mut harness, "Guardar…");
        assert_eq!(harness.state().actions, [Action::SavePackets]);

        // Those that made room for others, and clearing, leave nothing of it.
        let gone = Event::Error {
            code: ErrorCode::NotFound,
            message: String::new(),
        };
        harness.state_mut().fake.no_packet = Some(gone);
        harness.get_by_label_contains("TCP 60 B").click();
        harness.run_steps(4);
        harness.get_by_label_contains("ya no se guarda");
        click(&mut harness, "Vaciar");
        harness.get_by_label_contains("Elige un paquete");
        // Its program, in its own tab.
        harness.get_by_label_contains("DNS 71 B").click_secondary();
        harness.run_steps(4);
        click(&mut harness, "Ver detalles");
        assert_eq!(harness.state().window.view, View::Processes);
        assert!(harness.state().window.detail.is_some());
    }

    #[test]
    fn it_is_always_in_view_that_it_is_capturing() {
        let mut harness = stage(Fake::default());
        click(&mut harness, "Paquetes");
        harness.get_by_label("Capturando paquetes");
        // It can only be started there, and is said everywhere.
        click(&mut harness, "Puertos 58");
        harness.get_by_label("Capturando paquetes");
        click(&mut harness, "Paquetes");
        click(&mut harness, "Detener");
        let stop = Command::Capture(CaptureCommand::Stop);
        assert!(harness.state().fake.asked.contains(&stop));
    }

    /// A slow disk does not hold up the window, which says what it is waiting for.
    #[test]
    fn while_it_writes_it_says_so() {
        let mut harness = stage(capture(|status| status.stopping = true));
        click(&mut harness, "Paquetes");
        for name in ["Deteniendo…", "Guardar…", "Vaciar"] {
            let button = harness.get_by_label(name);
            assert!(button.accesskit_node().is_disabled(), "{name}");
        }

        let mut harness = stage(capture(|status| status.running = false));
        click(&mut harness, "Paquetes");
        harness.state_mut().fake.saving = true;
        let Stage { window, fake, .. } = harness.state_mut();
        window.save_packets(&mut |command| fake.ask(command), "a".into(), Lang::Es);
        harness.run_steps(4);
        let button = harness.get_by_label("Guardando…");
        assert!(button.accesskit_node().is_disabled());
        harness.state_mut().fake.saving = false;
        harness.run_steps(4);
        harness.get_by_label("Guardados 600 paquetes");
        harness.get_by_label("Guardar…");
    }

    #[test]
    fn a_filter_that_is_not_understood_says_why() {
        let mut harness = stage(capture(|status| {
            status.running = false;
            status.bad_filter = true;
            status.problem = Some("syntax error".into());
        }));
        click(&mut harness, "Paquetes");
        harness.get_by_label("Ese filtro no se entiende: syntax error");
        // While it captures it cannot be changed, and is still in view.
        let mut harness = stage(Fake::default());
        click(&mut harness, "Paquetes");
        let filter = harness.get_by_label("Capturar solo…");
        assert!(filter.accesskit_node().is_disabled());
    }

    #[test]
    fn what_goes_wrong_is_in_the_list_and_added_up() {
        let mut harness = stage(Fake::default());
        click(&mut harness, "Paquetes");
        harness.get_by_label_contains("Repetido");
        click(&mut harness, "Conversaciones");
        harness.get_by_label_contains("3 (25,0 %)");
    }

    #[test]
    fn without_npcap_it_says_where_to_get_it() {
        let mut harness = stage(capture(|status| {
            status.means = CaptureMeans::Nothing;
            status.unsaved = false;
            status.running = false;
        }));
        click(&mut harness, "Paquetes");
        harness.get_by_label_contains("hace falta Npcap");
        assert!(harness.query_by_label("Capturar").is_none());
        click(&mut harness, "Abrir npcap.com");
        let site = Action::Site("https://npcap.com/#download".into());
        assert_eq!(harness.state().actions, [site]);
        // What was captured before, or elsewhere, can still be looked at.
        click(&mut harness, "Abrir…");
        assert_eq!(harness.state().actions.last(), Some(&Action::OpenPackets));
    }

    #[test]
    fn without_npcap_it_captures_with_what_windows_brings() {
        let mut harness = stage(capture(|status| {
            status.means = CaptureMeans::Elevate;
            status.unsaved = false;
            status.running = false;
        }));
        click(&mut harness, "Paquetes");
        harness.get_by_label_contains("reiniciar como administrador, o instalar Npcap");
        assert!(harness.query_by_label("Capturar").is_none());
        harness.get_by_label("Abrir npcap.com");
        click(&mut harness, "Reiniciar como administrador");
        assert_eq!(harness.state().actions, [Action::Elevate]);

        let mut harness = stage(capture(|status| {
            status.means = CaptureMeans::Windows;
            status.running = false;
            status.busy = true;
            status.problem = Some("resource busy".into());
        }));
        // What was written while there was Npcap does not count.
        harness.state_mut().window.packets.only = "port 80".into();
        click(&mut harness, "Paquetes");
        harness.get_by_label_contains("Otro programa está capturando");
        assert!(harness.query_by_label("Capturar solo…").is_none());
        click(&mut harness, "Capturar");
        let start = Command::Capture(CaptureCommand::Start {
            adapter: r"\Device\NPF_{A1}".into(),
            filter: String::new(),
            keep: None,
        });
        assert!(harness.state().fake.asked.contains(&start));
        click(&mut harness, "sin Npcap");
        let site = Action::Site("https://npcap.com/#download".into());
        assert_eq!(harness.state().actions, [site]);
    }

    #[test]
    fn a_long_capture_goes_to_the_chosen_folder() {
        let mut harness = stage(capture(|status| status.running = false));
        click(&mut harness, "Paquetes");
        click(&mut harness, "Guardar en disco");
        assert_eq!(harness.state().actions, [Action::CaptureFolder]);
        // It is not on until there is a folder.
        assert!(harness.query_by_label("hasta 5 GB ▾").is_none());
        harness.state_mut().window.packets.folder = Some(r"D:\largas".into());
        harness.run_steps(4);
        click(&mut harness, "hasta 5 GB ▾");
        click(&mut harness, "hasta 20 GB");
        click(&mut harness, "Capturar");
        let kept = harness
            .state()
            .fake
            .asked
            .iter()
            .find_map(|asked| match asked {
                Command::Capture(CaptureCommand::Start { keep, .. }) => keep.clone(),
                _ => None,
            });
        let kept = kept.unwrap();
        assert!(kept.start.starts_with(r"D:\largas\20"), "{}", kept.start);
        assert_eq!(kept.most_bytes, 20 << 30);

        let disk = |problem: Option<&str>, full| {
            let mut harness = stage(capture(|status| {
                status.discarded = 9;
                status.disk = Some(Box::new(CaptureDisk {
                    bytes: 3 << 30,
                    gone: false,
                    problem: problem.map(String::from),
                    full,
                }));
            }));
            click(&mut harness, "Paquetes");
            harness
        };
        let fine = disk(None, false);
        fine.get_by_label("3 GB en disco");
        assert!(fine.query_by_label("9 antiguos descartados").is_none());
        let full = disk(Some("x"), true);
        full.get_by_label_contains("falta sitio");
        full.get_by_label("9 antiguos descartados");
        disk(Some("no such disk"), false).get_by_label_contains("no such disk");
    }

    #[test]
    fn goes_from_one_part_of_a_long_capture_to_another() {
        let mut harness = stage(capture(|status| {
            status.running = false;
            status.unsaved = false;
            status.missed = 4;
            status.file = Some(Box::new(CaptureFile {
                path: r"D:\2026-12-28-101500-part0002.pcapng".into(),
                short: None,
                before: Some(r"D:\before.pcapng".into()),
                after: None,
            }));
        }));
        click(&mut harness, "Paquetes");
        // The whole name: the number of the part is at the end.
        harness.get_by_label("2026-12-28-101500-part0002.pcapng");
        harness.get_by_label("4 perdidos");
        let next = harness.get_by_label("Parte siguiente");
        assert!(next.accesskit_node().is_disabled());
        harness.state_mut().window.filter = "dns".into();
        click(&mut harness, "Parte anterior");
        let open = Command::Capture(CaptureCommand::Open {
            path: r"D:\before.pcapng".into(),
        });
        assert!(harness.state().fake.asked.contains(&open));
        assert_eq!(harness.state().window.filter, "dns");
        assert!(harness.state().actions.is_empty());
    }

    #[test]
    fn opening_a_capture_does_not_lose_what_is_not_saved() {
        let mut harness = stage(capture(|status| {
            status.running = false;
            status.unsaved = true;
        }));
        click(&mut harness, "Paquetes");
        click(&mut harness, "Abrir…");
        harness.get_by_label_contains("no se han guardado");
        // Enter does no harm.
        harness.key_press(Key::Enter);
        harness.run_steps(4);
        assert!(harness.state().actions.is_empty());
        assert!(harness.query_by_label("Seguir sin guardarlos").is_none());
        click(&mut harness, "Abrir…");
        click(&mut harness, "Seguir sin guardarlos");
        assert_eq!(harness.state().actions, [Action::OpenPackets]);
    }

    #[test]
    fn nothing_that_loses_the_packets_is_done_without_asking() {
        let quit = |harness: &mut Harness<Stage>| {
            let Stage { window, fake, .. } = harness.state_mut();
            let done = window.may_quit(&mut |command| fake.ask(command));
            harness.run_steps(4);
            done
        };
        let mut harness = stage(capture(|status| status.unsaved = true));
        assert!(quit(&mut harness), "nothing was captured here");
        click(&mut harness, "Paquetes");
        // Also from another tab.
        click(&mut harness, "Puertos 58");
        assert!(!quit(&mut harness));
        harness.get_by_label_contains("no se han guardado");
        click(&mut harness, "Cancelar");
        assert!(harness.state().actions.is_empty());
        assert!(!quit(&mut harness));
        click(&mut harness, "Seguir sin guardarlos");
        assert_eq!(harness.state().actions, [Action::Quit]);

        for (service, name) in [
            (Service::Silent, "Iniciarlo de nuevo"),
            (Service::Other, "Actualizar el servicio"),
        ] {
            harness.state_mut().actions.clear();
            harness.state_mut().window.service = service;
            harness.run_steps(4);
            click(&mut harness, name);
            assert!(harness.state().actions.is_empty(), "{name}");
            click(&mut harness, "Seguir sin guardarlos");
            assert_eq!(harness.state().actions, [Action::Service(true)]);
        }
        harness.state_mut().actions.clear();
        harness.state_mut().window.elevated = false;
        harness.run_steps(4);
        click(&mut harness, "Reiniciar como administrador");
        assert!(harness.state().actions.is_empty());
        click(&mut harness, "Seguir sin guardarlos");
        assert_eq!(harness.state().actions, [Action::Elevate]);

        // The one that installs it asks this one to end.
        harness.state_mut().actions.clear();
        harness.state_mut().window.installing = Some(Choice::FIRST);
        harness.run_steps(3);
        click(&mut harness, "Instalar");
        assert!(harness.state().actions.is_empty());
        click(&mut harness, "Seguir sin guardarlos");
        assert_eq!(harness.state().actions, [Action::Install(Choice::FIRST)]);

        // Once saved there is nothing to ask.
        harness.state_mut().fake = capture(|status| status.unsaved = false);
        assert!(quit(&mut harness));
    }

    fn open(harness: &mut Harness<Stage>, path: &str) {
        let Stage { window, fake, .. } = harness.state_mut();
        window.open_packets(&mut |command| fake.ask(command), path.into(), Lang::Es);
        harness.run_steps(4);
    }

    #[test]
    fn an_open_capture_says_where_it_comes_from_and_what_is_missing() {
        let file = |running| {
            let mut opened = canonical().into_iter().filter_map(|event| match event {
                Event::Capture(status) if status.file.is_some() => Some(status),
                _ => None,
            });
            let mut status = opened.next().unwrap();
            status.running = running;
            let name = "ñ".repeat(60);
            status.file.as_mut().unwrap().path = format!(r"C:\capturas\{name}.pcapng");
            Event::Capture(status)
        };
        let mut harness = stage(Fake {
            answers: vec![file(true)],
            ..Fake::default()
        });
        click(&mut harness, "Paquetes");
        open(&mut harness, "other.pcap");
        harness.get_by_label("leyendo…");
        assert!(harness.query_by_label("Capturando paquetes").is_none());
        assert!(
            harness
                .query_by_label_contains("hace falta Npcap")
                .is_none()
        );
        for name in ["Abrir…", "Guardar…"] {
            let button = harness.get_by_label(name);
            assert!(button.accesskit_node().is_disabled(), "{name}");
        }
        harness.state_mut().fake.answers = vec![file(false)];
        harness.run_steps(40);
        for width in [MIN_SIZE[0], USUAL[0]] {
            harness.set_size(vec2(width, 700.0));
            harness.run_steps(4);
            for name in ["ñññ", "solo el principio"] {
                let rect = harness.get_by_label_contains(name).rect();
                assert!(rect.right() <= width, "{name} {rect}");
            }
        }
        let why = |code| Event::Error {
            code,
            message: "acceso denegado".into(),
        };
        for (code, said) in [
            (ErrorCode::BadFormat, "tiene que ser pcap"),
            (ErrorCode::Io, "acceso denegado"),
        ] {
            harness.state_mut().fake.refusal = Some(why(code));
            open(&mut harness, "photo.jpg");
            harness.get_by_label_contains(said);
        }
        harness.state_mut().fake.refusal = Some(why(ErrorCode::Refused));
        let Stage { window, fake, .. } = harness.state_mut();
        window.save_packets(&mut |command| fake.ask(command), "a".into(), Lang::Es);
        harness.run_steps(4);
        harness.get_by_label_contains("Elige otro nombre");
    }

    /// The window can be seen through, for the sake of the overlay, and the lines between panels are
    /// not opaque at their edges.
    #[test]
    fn nothing_behind_the_window_shows_through() {
        let mut harness = stage(Fake::default());
        for theme in [ThemePreference::Light, ThemePreference::Dark] {
            harness.state_mut().settings.theme = theme;
            harness.run_steps(3);
            // The harness paints one of its own first, which the window does not have.
            let back = &harness.output().shapes[1].shape;
            let eframe::egui::Shape::Rect(back) = back else {
                panic!("{back:?}");
            };
            assert!(back.fill.is_opaque(), "{back:?}");
            let all = harness.ctx.content_rect();
            assert!(back.rect.contains_rect(all), "{back:?}");
        }
    }

    #[test]
    fn a_conversation_is_followed_and_read() {
        let mut harness = stage(capture(|status| status.running = false));
        click(&mut harness, "Paquetes");
        harness
            .get_by_role_and_label(Role::TextInput, "Buscar")
            .focus();
        harness
            .get_by_role_and_label(Role::TextInput, "Buscar")
            .type_text("dns");
        harness.run_steps(4);
        menu(&mut harness, "DNS 71 B", "Seguir la conversación");
        let query = harness.state().fake.last_query();
        let Some(Traffic::Conversation(id)) = query.traffic else {
            panic!("{query:?}");
        };
        assert_eq!(query.filter, "", "all of it");
        let asked = &harness.state().fake.asked;
        assert!(asked.contains(&Command::Conversation { id }));
        harness.get_by_label("GET /");
        harness.get_by_label_contains("Faltan 5 bytes");
        harness.get_by_label("Sitio: example.com");
        click(&mut harness, "Bytes");
        let line = "0000  47 45 54 20 2f 0d 0a                              GET /··";
        assert!(harness.query_all_by_value(line).next().is_some());
        // Its packets, one by one, are next to it.
        click(&mut harness, "Paquete");
        harness.get_by_label_contains("Elige un paquete");
        harness.get_by_label_contains("Dejar de seguir").click();
        harness.run_steps(4);
        assert_eq!(harness.state().fake.last_query().traffic, None);
        assert!(harness.query_by_label("Conversación").is_none());

        // Clearing leaves nothing to follow.
        menu(&mut harness, "DNS 71 B", "Seguir la conversación");
        click(&mut harness, "Vaciar");
        assert_eq!(harness.state().fake.last_query().traffic, None);
    }

    #[test]
    fn packets_are_added_up() {
        let mut harness = stage(capture(|status| status.running = false));
        // Adding them up does not need permissions.
        let basic = basic(BasicReason::NotElevated).answers;
        harness.state_mut().fake.answers.extend(basic);
        harness.run_steps(80);
        click(&mut harness, "Paquetes");
        click(&mut harness, "Protocolos");
        assert!(harness.query_by_label("Con quién").is_none());
        harness.get_by_label_contains("ARP");
        harness.get_by_label("Recibido");
        // There is no packet to look into.
        assert!(
            harness
                .query_by_label_contains("Elige un paquete")
                .is_none()
        );
        click(&mut harness, "Conversaciones");
        harness.get_by_label_contains("Con quién");
        let query = harness.state().fake.last_query();
        assert_eq!(query.traffic, Some(Traffic::Conversations));
        assert_eq!(
            query.sort.unwrap().column,
            controller_protocol::Column::Total
        );
        click(&mut harness, "Exportar a CSV");
        let Some(Action::Export(query)) = harness.state().actions.last() else {
            panic!();
        };
        assert_eq!(query.traffic, Some(Traffic::Conversations));
        // With the keyboard, like opening any other row.
        harness.get_by_label_contains("1.2.3.4:80").click();
        harness.run_steps(4);
        harness.key_press(Key::Enter);
        harness.run_steps(4);
        let query = harness.state().fake.last_query();
        assert!(matches!(query.traffic, Some(Traffic::Conversation(_))));
        harness.get_by_label("Dejar de seguir chrome.exe con 1.2.3.4:80");
        click(&mut harness, "Conversaciones");
        harness.run_steps(40); // or it would be the third click
        for _ in 0..2 {
            harness.get_by_label_contains("1.2.3.4:80").click();
            harness.run_steps(4);
        }
        harness.get_by_label("Dejar de seguir chrome.exe con 1.2.3.4:80");
        // From a program, its packets, and not what they add up to.
        click(&mut harness, "Programas");
        harness.state_mut().fake.answers.clear();
        harness.run_steps(80);
        click(&mut harness, "Procesos 312");
        menu(&mut harness, "chrome.exe 1,5", "Ver sus paquetes");
        assert_eq!(harness.state().fake.last_query().traffic, None);
    }

    #[test]
    fn the_chart_of_the_packets_leads_to_a_moment() {
        let mut fake = capture(|status| status.running = false);
        fake.many = Some(300);
        let mut harness = stage(fake);
        click(&mut harness, "Paquetes");
        let asked = |harness: &Harness<Stage>| {
            let asked = harness.state().fake.asked.iter().rev();
            let mut asked = asked.filter_map(|command| match command {
                Command::Timeline(query) => Some(query.clone()),
                _ => None,
            });
            asked.next()
        };
        assert_eq!(asked(&harness), None, "not until it is wanted");
        click(&mut harness, "Gráfica");
        harness.get_by_label("Bajada 1,3 MB/s");
        harness.get_by_label("Subida 171 KB/s");
        harness.get_by_label("Sin sentido 683 KB/s");
        harness.get_by_label("Repetidos o perdidos 1");
        harness.get_by_label("Media del segundo 1 al 2,5");

        harness
            .get_by_label_contains("Tráfico en el tiempo")
            .focus();
        harness.run_steps(2);
        harness.key_press(Key::ArrowLeft);
        harness.run_steps(3);
        harness.get_by_label("Bajada 0");
        harness.get_by_label("Sin sentido 2 MB/s");
        harness.get_by_label("Del segundo 2 al 2,5");
        harness.key_press(Key::Enter);
        harness.run_steps(6);
        assert!(
            harness
                .state()
                .fake
                .asked
                .contains(&Command::Packet { id: 3 })
        );

        // Far from what was loaded.
        let far = canonical().into_iter().find_map(|event| match event {
            Event::Timeline {
                start_us,
                step_us,
                mut moments,
            } => {
                moments[2].row = 250;
                Some(Event::Timeline {
                    start_us,
                    step_us,
                    moments,
                })
            }
            _ => None,
        });
        harness.state_mut().fake.answers.push(far.unwrap());
        harness.key_press(Key::ArrowRight);
        harness.key_press(Key::Enter);
        harness.run_steps(2);
        let plot = harness.get_by_label_contains("Tráfico en el tiempo").rect();
        harness.hover_at(pos2(plot.left() + 80.0, plot.center().y));
        harness.run_steps(3);
        harness.get_by_label("Del segundo 1 al 1,5");
        harness
            .get_by_label_contains("Tráfico en el tiempo")
            .click();
        harness.run_steps(6);
        assert!(
            harness
                .state()
                .fake
                .asked
                .contains(&Command::Packet { id: 251 })
        );
        harness.get_by_label_contains("packet 251.");

        // It is about what the list has: what is searched for, or a conversation.
        let search = |harness: &Harness<'static, Stage>, text: &str| {
            harness
                .get_by_role_and_label(Role::TextInput, "Buscar")
                .focus();
            harness
                .get_by_role_and_label(Role::TextInput, "Buscar")
                .type_text(text);
        };
        search(&harness, "dns");
        harness.run_steps(4);
        assert_eq!(asked(&harness).unwrap().filter, "dns");
        // There is no list to go to in what they add up to.
        click(&mut harness, "Protocolos");
        assert!(harness.query_by_label("Gráfica").is_none());
        assert!(
            harness
                .query_by_label_contains("Tráfico en el tiempo")
                .is_none()
        );
        // The tab is called the same.
        let mut both = harness.get_all_by_label("Paquetes");
        both.find(|one| one.rect().top() > 48.0).unwrap().click();
        drop(both);
        harness.run_steps(4);
        click(&mut harness, "Gráfica");
        assert!(
            harness
                .query_by_label_contains("Tráfico en el tiempo")
                .is_none()
        );
    }

    #[test]
    fn a_byte_leads_to_what_it_is() {
        let mut fake = capture(|status| status.running = false);
        // So many that the last one is out of view.
        let field = |n: u32| controller_protocol::PacketField {
            name: "Header".into(),
            value: format!("number {n}"),
            start: n,
            end: n + 1,
        };
        fake.answers.push(Event::Packet {
            id: 7,
            data: (0..60).map(|byte| byte + 0x40).collect(),
            layers: vec![controller_protocol::PacketLayer {
                name: "HTTP".into(),
                start: 0,
                end: 52,
                fields: (0..50).map(field).collect(),
            }],
        });
        let mut harness = stage(fake);
        click(&mut harness, "Paquetes");
        harness.get_by_label_contains("DNS 71 B").click();
        harness.run_steps(4);
        // The middle of a column of the line that begins like this.
        let spot = |harness: &Harness<Stage>, begins: &str, column: f32| {
            let lines = harness.query_all_by(|node| {
                node.value()
                    .is_some_and(|value| value.starts_with(begins) && value.len() > 40)
            });
            let line = lines.last().unwrap();
            let letters = line.value().unwrap().chars().count();
            let line = line.rect();
            let wide = line.width() / letters as f32;
            pos2(line.left() + (column + 0.5) * wide, line.center().y)
        };
        let press = |harness: &mut Harness<'static, Stage>, begins: &str, column: f32| {
            let at = spot(harness, begins, column);
            harness.drag_at(at);
            harness.run_steps(1);
            harness.drop_at(at);
            harness.run_steps(12);
        };
        let picked = |harness: &Harness<Stage>| harness.state().window.packets.picked();
        let last = harness.get_by_label("Cabecera: number 47").rect();
        assert!(last.top() > MIN_SIZE[1], "out of view: {last}");

        // The last of the third line, as a number, and its field comes into view.
        press(&mut harness, "0020  ", 6.0 + 15.0 * 3.0 + 2.0);
        assert_eq!(picked(&harness), Some(47..48));
        let list = harness.get_by_label_contains("DNS 71 B").rect();
        let shown = harness.get_by_label("Cabecera: number 47").rect();
        let bottom = harness.ctx.content_rect().bottom();
        assert!(list.bottom() < shown.top(), "{shown}");
        assert!(shown.bottom() < bottom, "{shown}");
        // As text.
        press(&mut harness, "0010  ", 56.0 + 15.0);
        assert_eq!(picked(&harness), Some(31..32));
        // Neither where it says which line it is, nor after the last byte, is there anything.
        press(&mut harness, "0010  ", 2.0);
        press(&mut harness, "0030  ", 6.0 + 15.0 * 3.0 + 1.0);
        assert_eq!(picked(&harness), Some(31..32));
        // One with no field leads to its layer, and one with nothing, to nothing.
        press(&mut harness, "0030  ", 6.0 + 3.0 * 3.0);
        assert_eq!(picked(&harness), Some(0..52));
        press(&mut harness, "0030  ", 6.0 + 4.0 * 3.0);
        assert_eq!(picked(&harness), Some(0..0));

        // It is said without pressing.
        let at = spot(&harness, "0010  ", 6.0);
        harness.hover_at(at);
        harness.run_steps(40);
        let said = harness.query_all_by_label("Cabecera: number 16").count();
        assert_eq!(said, 2, "in the list, and next to the pointer");
    }

    #[test]
    fn a_row_has_the_color_of_what_matters_most() {
        // How many whole rows have that color behind them, and how many single cells.
        let behind = |harness: &Harness<Stage>, color| {
            let shapes = harness.output().shapes.iter();
            let rects = shapes.filter_map(|shape| match &shape.shape {
                eframe::egui::Shape::Rect(rect) if rect.fill == color => Some(rect.rect.width()),
                _ => None,
            });
            let (rows, cells): (Vec<_>, Vec<_>) = rects.partition(|width| *width > 500.0);
            (rows.len(), cells.len())
        };
        let seen = |change: &dyn Fn(&mut Vec<controller_protocol::PacketRow>)| {
            let mut fake = capture(|status| status.running = false);
            let mut listed = canonical().into_iter().find_map(|event| match event {
                Event::PacketRows { rows, .. } => Some(rows),
                _ => None,
            });
            let rows = listed.as_mut().unwrap();
            change(rows);
            fake.answers.push(Event::PacketRows {
                total: rows.len() as u32,
                offset: 0,
                rows: rows.clone(),
            });
            let mut harness = stage(fake);
            harness.state_mut().settings.theme = ThemePreference::Dark;
            click(&mut harness, "Paquetes");
            harness
        };
        let colors = &crate::look::DARK;
        let mut harness = seen(&|_| {});
        assert_eq!(behind(&harness, colors.marks[0]), (1, 0));
        assert_eq!(behind(&harness, colors.flaw), (1, 0));
        // Its number goes after the name, without covering anything.
        let written = |text: &str| {
            let mut shapes = harness.output().shapes.iter();
            shapes.find_map(|shape| match &shape.shape {
                eframe::egui::Shape::Text(at) if at.galley.text() == text => {
                    Some(at.visual_bounding_rect())
                }
                _ => None,
            })
        };
        let (name, number) = (written("chrome.exe").unwrap(), written("1").unwrap());
        let apart = name.right()..name.right() + 40.0;
        assert!(apart.contains(&number.left()), "{name} {number}");
        // The chosen one shows that it is, and still says what is wrong with it.
        click(
            &mut harness,
            "1,250300 PID 77 Entra 1.2.3.4:443 192.168.1.10:50001 TCP 60 B Repetido ACK seq=5 ack=9 win=4096 len=0",
        );
        assert_eq!(behind(&harness, colors.pick).0, 1);
        assert_eq!(behind(&harness, colors.flaw), (0, 1));
        // The mark goes before what is wrong.
        let harness = seen(&|rows| rows[1].mark = Some(2));
        assert_eq!(behind(&harness, colors.marks[2]), (1, 0));
        assert_eq!(behind(&harness, colors.flaw), (0, 1));
        // This one is not a fault of the network.
        let harness = seen(&|rows| rows[1].issue = Some(controller_protocol::Issue::NotCaptured));
        assert_eq!(behind(&harness, colors.flaw), (0, 0));
    }

    #[test]
    fn a_search_is_marked_without_hiding_the_rest() {
        let mut fake = capture(|status| status.running = false);
        fake.many = Some(300);
        let mut harness = stage(fake);
        click(&mut harness, "Paquetes");
        let button = |harness: &Harness<Stage>| {
            let button = harness.get_by_role_and_label(Role::Button, "Resaltar");
            button.accesskit_node().is_disabled()
        };
        assert!(button(&harness), "there is nothing to mark");
        let mark = |harness: &mut Harness<'static, Stage>, text: &str| {
            harness.state_mut().window.filter = text.into();
            harness.run_steps(2);
            click(harness, "Resaltar");
        };
        mark(&mut harness, " dns ");
        let query = harness.state().fake.last_query();
        assert_eq!((&*query.filter, &*query.marks[0]), ("", "dns"));
        // Whoever cannot see the color hears it.
        harness.get_by_label_contains("packet 1. Resaltado 1");
        mark(&mut harness, "dns");
        mark(&mut harness, "port:443");
        mark(&mut harness, "chrome");
        let marks = |harness: &Harness<Stage>| harness.state().fake.last_query().marks.clone();
        assert_eq!(marks(&harness), ["dns", "port:443", "chrome"]);
        harness.state_mut().window.filter = "tls".into();
        harness.run_steps(2);
        assert!(button(&harness), "there is no room for more");

        // The others keep their color, and the new one takes the free one.
        click(&mut harness, "Dejar de resaltar port:443");
        assert_eq!(marks(&harness), ["dns", "", "chrome"]);
        click(&mut harness, "Resaltar");
        assert_eq!(marks(&harness), ["dns", "tls", "chrome"]);

        // To the next one after the chosen one, among what is listed.
        let next = |harness: &Harness<Stage>| {
            let mut asked = harness.state().fake.asked.iter().rev();
            asked.find_map(|command| match command {
                Command::Next { query, mark, after } => {
                    Some((query.filter.clone(), mark.clone(), *after))
                }
                _ => None,
            })
        };
        click(&mut harness, "Ir al siguiente: tls");
        assert_eq!(next(&harness), Some(("".into(), "tls".into(), None)));
        assert!(
            harness
                .state()
                .fake
                .asked
                .contains(&Command::Packet { id: 3 })
        );
        harness.state_mut().window.filter = "udp".into();
        click(&mut harness, "Ir al siguiente: dns");
        assert_eq!(next(&harness), Some(("udp".into(), "dns".into(), Some(3))));
        harness.state_mut().fake.answers = vec![Event::Next { row: None }];
        click(&mut harness, "Ir al siguiente: dns");
        harness.get_by_label("En la lista no hay ninguno");

        // What adds them up has no packets to color, and coming back they are still there.
        click(&mut harness, "Protocolos");
        assert!(harness.query_by_label("Resaltar").is_none());
        assert!(harness.query_by_label("Ir al siguiente: dns").is_none());
        let mut both = harness.get_all_by_label("Paquetes");
        both.find(|one| one.rect().top() > 48.0).unwrap().click();
        drop(both);
        harness.run_steps(4);
        assert_eq!(marks(&harness), ["dns", "tls", "chrome"]);
    }

    #[test]
    fn packets_fit_in_the_smallest_window() {
        for lang in [Lang::Es, Lang::En] {
            let mut harness = stage(capture(|status| status.running = false));
            harness.state_mut().settings.lang = lang;
            harness.state_mut().window.view = View::Packets;
            let long = "program:chrome port:443 a rather long search";
            harness.state_mut().window.packets.marks = [long, "dns", "port:443"].map(String::from);
            narrow(&mut harness);
            let t = lang.t();
            let mut lines = Vec::new();
            for mark in [long, "port:443"] {
                let leave = t.mark_leave.replace("{search}", mark);
                let leave = harness.get_by_label(&leave).rect();
                assert!(leave.right() <= MIN_SIZE[0], "{leave}");
                lines.push(leave.top());
            }
            assert_eq!(lines[0], lines[1], "in a single line");
            let search = harness.get_by_label(t.search).rect();
            assert!(search.width() > 120.0, "{search}");
            click(&mut harness, t.timeline);
            // With the chart there are still some rows.
            let about = |t: &Texts| t.timeline_all.split(' ').next().unwrap().to_owned();
            let above = harness.get_by_label_contains(&about(t)).rect();
            assert!(above.right() <= MIN_SIZE[0], "{above}");
            let losses = harness
                .get_by_label_contains(&format!("{} 1", t.losses))
                .rect();
            assert!(losses.bottom() < above.top(), "{losses} {above}");
            assert!(losses.right() <= MIN_SIZE[0], "{losses}");
            let row = harness.get_by_label_contains("DNS 71 B").rect();
            let said = harness.get_by_label_contains(t.packet_none).rect();
            assert!(row.bottom() + 24.0 < said.top(), "{row} {said}");
            menu(&mut harness, "DNS 71 B", t.talk_follow);
            let names = [
                t.traffic_protocols,
                t.timeline,
                t.export,
                t.mark,
                t.capture_open,
                t.talk_copy,
            ];
            for name in names {
                let rect = harness.get_by_label(name).rect();
                assert!(rect.right() <= MIN_SIZE[0], "{name} {rect}");
            }
            let leave = t.talk_leave.split('{').next().unwrap();
            let tag = harness.get_by_label_contains(leave).rect();
            assert!(tag.right() <= MIN_SIZE[0] && tag.width() > 80.0, "{tag}");
            harness.set_size(vec2(960.0, 700.0));
            harness.run_steps(4);
            let tag = harness.get_by_label_contains(leave).rect();
            let search = harness.get_by_label(t.search).rect();
            let apart = tag.top() > search.bottom() || tag.right() < search.left();
            assert!(search.width() > 120.0 && apart, "{tag} {search}");
        }
    }

    #[test]
    fn the_packets_of_a_program() {
        let mut harness = stage(Fake::default());
        harness
            .get_by_label_contains("chrome.exe 1,5")
            .click_secondary();
        harness.run_steps(4);
        click(&mut harness, "Ver sus paquetes");
        let query = harness.state().fake.last_query();
        assert_eq!(query.view, View::Packets);
        assert_eq!(query.filter, "chrome.exe pid:4242");
    }

    #[test]
    fn nothing_overlaps_in_the_smallest_window() {
        let mut harness = stage(Fake::default());
        harness.set_size(vec2(USUAL[0], USUAL[1]));
        harness.run_steps(4);
        let search = harness.get_by_role(Role::TextInput).rect();
        let export = harness.get_by_label("Exportar a CSV").rect();
        assert!((200.0..320.0).contains(&search.width()), "{search}");
        assert!(search.right() < export.left(), "{search} {export}");
        let settings = harness.get_by_label("Ajustes").rect();
        assert!(settings.right() <= USUAL[0], "{settings}");
        let row = harness.get_by_label_contains("chrome.exe 1,5").rect();
        let chart = harness
            .get_by_label_contains("último minuto. Máximo")
            .rect();
        let foot = harness.get_by_label("Vigilancia completa").rect();
        assert!(chart.left() > 560.0 && chart.width() > 300.0, "{chart}");
        assert!(row.bottom() < foot.top() && chart.bottom() < foot.top());
    }

    fn narrow(harness: &mut Harness<Stage>) {
        harness.set_size(vec2(MIN_SIZE[0], MIN_SIZE[1]));
        harness.run_steps(4);
    }

    #[test]
    fn half_a_screen_is_enough() {
        for lang in [Lang::Es, Lang::En] {
            let mut harness = stage(Fake::default());
            harness.state_mut().settings.lang = lang;
            narrow(&mut harness);
            let t = lang.t();
            let right = |harness: &Harness<Stage>, label: &str| {
                let rect = harness.get_by_label(label).rect();
                assert!(
                    rect.right() <= MIN_SIZE[0] && rect.left() >= 0.0,
                    "{label} {rect}"
                );
                rect
            };
            let more = right(&harness, t.more);
            assert!(more.right() < right(&harness, t.settings).left());
            let search = right(&harness, t.search);
            assert!(search.width() > 150.0, "{search}");
            assert!(search.right() < right(&harness, t.export).left());
            right(&harness, t.list_tree);
            // What does not fit is under "More", which says where one is.
            click(&mut harness, t.more);
            click(&mut harness, t.history);
            assert_eq!(harness.state().window.view, View::History);
            assert!(right(&harness, t.history).right() <= right(&harness, t.more).left());
            right(&harness, t.history_destinations);
            right(&harness, t.history_keep);
            right(&harness, t.history_clear);
        }
    }

    #[test]
    fn ctrl_and_a_number_change_the_view_and_it_is_remembered() {
        let mut harness = stage(Fake::default());
        harness.key_press_modifiers(Modifiers::COMMAND, Key::Num5);
        harness.run_steps(3);
        assert_eq!(harness.state().settings.view, View::Usage);
    }

    #[test]
    fn says_how_many_rows_the_search_finds() {
        let mut harness = stage(Fake::default());
        harness.get_by_role(Role::TextInput).focus();
        harness.get_by_role(Role::TextInput).type_text("chrome");
        harness.run_steps(4);
        harness.get_by_label("2 de 312");
        click(&mut harness, "Consumo");
        harness.get_by_label_contains(" filas");
    }

    #[test]
    fn the_panel_is_hidden_and_the_details_bring_it_back() {
        let mut harness = stage(Fake::default());
        click(&mut harness, "Panel");
        assert!(!harness.state().settings.side);
        assert!(harness.query_by_label("Información").is_none());
        harness.get_by_label_contains("chrome.exe 1,5").click();
        harness.run_steps(4);
        assert!(harness.query_by_label("Información").is_none());
        menu(&mut harness, "chrome.exe 1,5", "Ver detalles");
        harness.get_by_label("Detalle de chrome.exe");
        click(&mut harness, "Cerrar");
        assert!(harness.query_by_label("Información").is_none());
    }

    #[test]
    fn the_panel_leads_to_what_it_sums_up() {
        let mut harness = stage(Fake::default());
        harness.get_by_label("No cuenta");
        click(&mut harness, "1 puerto");
        assert_eq!(harness.state().window.view, View::Ports);
        click(&mut harness, "Encendido");
        assert_eq!(harness.state().window.view, View::Firewall);
    }

    #[test]
    fn without_permissions_an_empty_view_says_it_once() {
        for (view, says) in [("Consumo", "lo que gasta"), ("Historial", "con quién")] {
            let mut fake = basic(BasicReason::NotElevated);
            fake.no_history = true;
            let mut harness = stage(fake);
            click(&mut harness, view);
            harness.get_by_label_contains(says);
            for other in ["Sin permisos", "Cuota…", "Destinos", "Exportar"] {
                assert!(harness.query_by_label_contains(other).is_none(), "{other}");
            }
            click(&mut harness, "Reiniciar como administrador");
            assert_eq!(harness.state().actions, [Action::Elevate]);
        }
    }

    #[test]
    fn what_went_well_leaves_and_what_failed_stays() {
        let mut harness = stage(Fake::default());
        harness.state_mut().window.message = Told::Done("bien".into());
        harness.run_steps(3);
        harness.get_by_label("bien");
        harness.run_steps((TOLD / 0.02) as usize + 5);
        assert!(harness.query_by_label("bien").is_none());
        harness.state_mut().window.message = Told::Failed("mal".into());
        harness.run_steps((TOLD / 0.02) as usize + 5);
        harness.get_by_label("mal");
        click(&mut harness, "Cerrar");
        assert!(harness.query_by_label("mal").is_none());
    }

    #[test]
    fn with_little_height_nothing_is_painted_over_the_traffic() {
        // The lowest one, and what is left of a screen of 1080 lines at 200 %.
        for (height, charted) in [(MIN_SIZE[1], true), (492.0, false)] {
            let mut harness = stage(basic(BasicReason::NotElevated));
            harness.state_mut().window.message = Told::Failed("mal".into());
            harness.set_size(vec2(MIN_SIZE[0], height));
            harness.run_steps(5);
            let traffic = harness.query_by_label("Tráfico: Este equipo");
            assert_eq!(traffic.is_some(), charted, "{height}");
            let below = traffic.unwrap_or_else(|| harness.get_by_label(Lang::Es.t().level_basic));
            let below = below.rect().top();
            let last = Lang::Es.t().info_none;
            for painted in &harness.output().shapes {
                if let eframe::egui::Shape::Text(text) = &painted.shape
                    && text.galley.text() == last
                {
                    let seen = painted.clip_rect.intersect(text.visual_bounding_rect());
                    assert!(seen.bottom() <= below, "{seen} {below}");
                }
            }
            // And it can be reached.
            harness.get_by_label(last).scroll_to_me();
            harness.run_steps(5);
            let last = harness.get_by_label(last).rect();
            assert!(last.bottom() <= below, "{last} {below}");
        }
    }

    #[test]
    fn a_damaged_usage_file_is_told_once() {
        let mut status = canonical().into_iter().find(
            |event| matches!(event, Event::MonitorStatus { level, .. } if *level == Level::Full),
        );
        if let Some(Event::MonitorStatus { usage_damaged, .. }) = &mut status {
            *usage_damaged = true;
        }
        let mut harness = stage(Fake {
            answers: status.into_iter().collect(),
            ..Fake::default()
        });
        harness.get_by_label(Lang::Es.t().usage_damaged);
        click(&mut harness, "Cerrar");
        harness.run_steps((STATUS_EVERY / 0.02) as usize + 5);
        assert!(harness.query_by_label(Lang::Es.t().usage_damaged).is_none());
    }

    #[test]
    fn the_speed_is_one_more_figure_of_the_status_bar() {
        let harness = stage(Fake::default());
        let level = harness.get_by_label("Vigilancia completa").rect();
        for label in ["Bajada total 1,5 KB/s", "Subida total 0"] {
            let speed = harness.get_by_label(label).rect();
            assert!(speed.height() <= level.height() + 2.0, "{speed} {level}");
            assert!((speed.center().y - level.center().y).abs() < 2.0);
        }
    }

    #[test]
    fn usage_is_shown_without_measuring_and_can_be_searched() {
        let mut harness = stage(basic(BasicReason::NotElevated));
        click(&mut harness, "Consumo");
        harness.get_by_label_contains("chrome.exe 50 MB 3 GB");
        harness.get_by_label_contains("Sin permisos de administrador");
        assert!(harness.query_by_label("Información").is_none());
        let query = harness.state().fake.last_query();
        let largest = controller_protocol::Sort {
            column: controller_protocol::Column::Total,
            desc: true,
        };
        assert_eq!((query.view, query.sort), (View::Usage, Some(largest)));
        assert!(!query.active);
    }

    fn quotas_set(harness: &Harness<Stage>) -> Vec<Option<controller_protocol::Quota>> {
        let asked = harness.state().fake.asked.iter();
        let quotas = asked.filter_map(|command| match command {
            Command::SetQuota { quota, .. } => Some(*quota),
            _ => None,
        });
        quotas.collect()
    }

    #[test]
    fn a_quota_is_set_changed_and_removed() {
        let quota = |bytes, period, block| {
            Some(controller_protocol::Quota {
                bytes,
                period,
                block,
            })
        };
        let mut harness = stage(Fake::default());
        click(&mut harness, "Consumo");
        // With the button, for the row that has one.
        harness.get_by_label_contains("chrome.exe 50 MB").click();
        harness.run_steps(4);
        click(&mut harness, "Cuota…");
        harness.get_by_label("Cuota de chrome.exe");
        harness.get_by_label_contains("Lo que hayas decidido");
        click(&mut harness, "MB");
        click(&mut harness, "Al día");
        click(&mut harness, "Bloquear al llegar");
        harness.get_by_label_contains("solo te avisa");
        click(&mut harness, "Guardar");
        assert!(harness.query_by_label("Cuota de chrome.exe").is_none());
        harness.get_by_label("Cuota de chrome.exe: 2 MB, hoy");
        menu(&mut harness, "chrome.exe 50 MB", "Cuota…");
        click(&mut harness, "Quitar la cuota");
        harness.get_by_label("chrome.exe ya no tiene cuota");
        // With the keyboard, for one without it, which cannot be blocked.
        menu(&mut harness, "Windows Update (svchost.exe)", "Cuota…");
        harness.get_by_label_contains("no se puede bloquear solo");
        assert!(harness.query_by_label("Quitar la cuota").is_none());
        harness.key_press(Key::Enter);
        harness.run_steps(4);
        harness.get_by_label("Cuota de Windows Update (svchost.exe)");
        harness.get_by_label("Cantidad").type_text("1,5");
        harness.run_steps(3);
        harness.key_press(Key::Enter);
        harness.run_steps(4);
        let set = [
            quota(2 << 20, controller_protocol::Period::Day, false),
            None,
            quota(3 << 29, controller_protocol::Period::Day, false),
        ];
        assert_eq!(quotas_set(&harness), set);
    }

    #[test]
    fn a_quota_can_be_left_alone_and_its_failure_is_told() {
        let mut harness = stage(Fake::default());
        click(&mut harness, "Consumo");
        menu(&mut harness, "chrome.exe 50 MB", "Cuota…");
        harness.key_press(Key::Escape);
        harness.run_steps(4);
        assert!(harness.query_by_label("Cuota de chrome.exe").is_none());
        menu(&mut harness, "chrome.exe 50 MB", "Cuota…");
        harness.get_by_label("Cancelar").focus();
        harness.run_steps(2);
        harness.key_press(Key::Enter);
        harness.run_steps(4);
        assert!(harness.query_by_label("Cuota de chrome.exe").is_none());
        assert_eq!(quotas_set(&harness), []);
        harness.state_mut().fake.refusal = Some(Event::Error {
            code: ErrorCode::Unavailable,
            message: "no".into(),
        });
        menu(&mut harness, "chrome.exe 50 MB", "Cuota…");
        click(&mut harness, "Guardar");
        harness.get_by_label("No se pudo cambiar la cuota: no");
    }

    #[test]
    fn without_measuring_no_quota_can_be_set() {
        let mut harness = stage(basic(BasicReason::NotElevated));
        click(&mut harness, "Consumo");
        let quota = harness.get_by_label("Cuota…");
        assert!(quota.accesskit_node().is_disabled());
        menu(&mut harness, "chrome.exe 50 MB", "Cuota…");
        assert!(harness.query_by_label("Cuota de chrome.exe").is_none());
    }

    #[test]
    fn a_program_can_be_left_out_of_the_account_and_brought_back() {
        let ignored = |harness: &Harness<Stage>, name: &str, on| {
            let order = Command::Ignore {
                name: name.into(),
                on,
            };
            harness.state().fake.asked.contains(&order)
        };
        let mut harness = stage(Fake::default());
        click(&mut harness, "Consumo");
        menu(&mut harness, "chrome.exe 50 MB", "No contar");
        assert!(ignored(&harness, "chrome.exe", true));
        harness.get_by_label("chrome.exe ya no se cuenta");

        let mut events = canonical().into_iter();
        let mut usage = events.find(|event| matches!(event, Event::UsageRows { .. }));
        if let Some(Event::UsageRows { rows, .. }) = &mut usage {
            rows[0].ignored = true;
        }
        let mut harness = stage(Fake {
            answers: usage.into_iter().collect(),
            ..Fake::default()
        });
        click(&mut harness, "Consumo");
        // What it had used would look like all of it, and its quota does not hold.
        let row = "chrome.exe — — — — no se cuenta";
        menu(&mut harness, row, "Cuota…");
        assert!(harness.query_by_label("Cuota de chrome.exe").is_none());
        harness.key_press(Key::Escape);
        harness.run_steps(4);
        harness.get_by_label(row).click();
        harness.run_steps(4);
        click(&mut harness, "Volver a contar");
        assert!(ignored(&harness, "chrome.exe", false));
        harness.get_by_label("chrome.exe vuelve a contarse desde ahora");
    }

    #[test]
    fn usage_fits_in_the_smallest_window() {
        let mut harness = stage(Fake::default());
        harness.set_size(vec2(USUAL[0], USUAL[1]));
        click(&mut harness, "Consumo");
        let row = harness.get_by_label_contains("chrome.exe 50 MB").rect();
        assert!(row.right() <= USUAL[0], "{row}");
    }

    fn last_past(harness: &Harness<Stage>) -> (u32, u32, controller_protocol::By) {
        let past = harness.state().fake.last_query().past.unwrap();
        (past.days, past.back, past.by)
    }

    #[test]
    fn the_history_can_be_walked_through_and_added_up() {
        use controller_protocol::By;
        let mut harness = stage(Fake::default());
        click(&mut harness, "Historial");
        assert_eq!(last_past(&harness), (1, 0, By::Connection));
        click(&mut harness, "7 días");
        assert_eq!(last_past(&harness), (7, 0, By::Connection));
        harness.get_by_label("18 dic – 24 dic 2026");
        harness.get_by_label("Recibido 50 MB");
        harness.get_by_label_contains("chrome.exe example.com 443 TCP 12 50 MB 1 MB 51 MB");
        harness.get_by_label_contains("— 192.168.1.20 3389 local TCP");
        click(&mut harness, "Antes");
        assert_eq!(last_past(&harness), (7, 7, By::Connection));
        click(&mut harness, "Después");
        click(&mut harness, "Destinos");
        assert_eq!(last_past(&harness), (7, 0, By::Destination));
        assert!(harness.query_by_label("Programa").is_none());

        // The last but one day has 6 KB.
        let plot = harness.get_by_label_contains("Recibido y enviado").rect();
        let x = plot.right() - (plot.width() - 64.0) / 7.0 * 1.5;
        harness.hover_at(pos2(x, plot.center().y));
        harness.run_steps(3);
        harness.get_by_label("Recibido 2 KB");
        harness.get_by_label("23 dic 2026");
        harness.get_by_label_contains("Recibido y enviado").click();
        harness.run_steps(4);
        let (days, back, _) = last_past(&harness);
        assert_eq!(days, 1);
        assert!(back < 7, "{back}");
    }

    #[test]
    fn the_history_chart_goes_by_keyboard() {
        let mut harness = stage(Fake::default());
        click(&mut harness, "Historial");
        click(&mut harness, "7 días");
        harness.get_by_label_contains("Recibido y enviado").focus();
        harness.run_steps(2);
        for key in [Key::ArrowLeft, Key::ArrowLeft, Key::Enter] {
            harness.key_press(key);
            harness.run_steps(3);
        }
        let (days, back, _) = last_past(&harness);
        assert_eq!((days, back), (1, 1));
    }

    #[test]
    fn the_history_is_only_deleted_after_asking() {
        let mut harness = stage(Fake::default());
        let cleared = |harness: &Harness<Stage>| {
            let asked = &harness.state().fake.asked;
            asked.contains(&Command::ClearHistory)
        };
        click(&mut harness, "Historial");
        click(&mut harness, "Borrar…");
        harness.get_by_label("¿Borrar todo el historial?");
        harness.key_press(Key::Enter); // the keyboard is on "Cancel"
        harness.run_steps(4);
        assert!(
            harness
                .query_by_label("¿Borrar todo el historial?")
                .is_none()
        );
        assert!(!cleared(&harness));
        click(&mut harness, "Borrar…");
        click(&mut harness, "Borrar todo");
        assert!(cleared(&harness));
        harness.get_by_label("Historial borrado");
        click(&mut harness, "Guardar historial");
        let off = Command::KeepHistory { on: false };
        assert!(harness.state().fake.asked.contains(&off));
        harness.get_by_label_contains("ya no se guarda");
    }

    #[test]
    fn the_history_fits_in_the_smallest_window_and_needs_administrator() {
        let mut harness = stage(basic(BasicReason::NotElevated));
        harness.set_size(vec2(USUAL[0], USUAL[1]));
        click(&mut harness, "Historial");
        click(&mut harness, "Un año");
        click(&mut harness, "7 días");
        let clear = harness.get_by_label("Borrar…");
        assert!(clear.accesskit_node().is_disabled());
        let row = harness
            .get_by_label_contains("chrome.exe example.com")
            .rect();
        assert!(row.right() <= USUAL[0], "{row}");
        let by = harness.get_by_label("Destinos").rect();
        let keep = harness.get_by_label("Guardar historial").rect();
        assert!(by.right() < keep.left() && clear.rect().right() <= USUAL[0]);
        let export = harness.get_by_label("Exportar a CSV").rect();
        let search = harness.get_by_label("Buscar").rect();
        assert!(search.right() < export.left(), "{search} {export}");
    }

    fn ordered(harness: &Harness<Stage>) -> Vec<AlertCommand> {
        let asked = harness.state().fake.asked.iter();
        let orders = asked.filter_map(|command| match command {
            Command::Alerts(order) => Some(order.clone()),
            _ => None,
        });
        orders.collect()
    }

    #[test]
    fn the_alerts_are_new_until_they_have_been_looked_at() {
        let mut harness = stage(Fake::default());
        click(&mut harness, "Alertas 2");
        harness.get_by_label_contains("example.com, Alemania");
        harness.get_by_label_contains("3 puertos: 3000, 3001, 9229");
        harness.get_by_label_contains("3 GB hoy, y su media es de 200 MB al día");
        assert_eq!(harness.query_all_by_label_contains("nuevo").count(), 2);
        assert_eq!(ordered(&harness), []);
        click(&mut harness, "Red");
        assert_eq!(ordered(&harness), [AlertCommand::Left]);
    }

    #[test]
    fn the_alerts_are_chosen_by_how_much_they_matter() {
        let mut harness = stage(Fake::default());
        click(&mut harness, "Alertas 2");
        for (button, severity) in [
            ("Graves 1", Some(Severity::Critical)),
            ("A revisar 1", Some(Severity::Review)),
            ("Todas", None),
        ] {
            click(&mut harness, button);
            assert_eq!(harness.state().fake.last_query().severity, severity);
        }
        // From a card, whatever was being looked for does not hide it.
        click(&mut harness, "Graves 1");
        harness.state_mut().window.filter = "chrome".into();
        let Stage { window, fake, .. } = harness.state_mut();
        window.see_alert(&mut |command| fake.ask(command), 3);
        harness.run_steps(5);
        harness.get_by_label("node.exe ha abierto varios puertos que se ven desde la red");
        assert_eq!(ordered(&harness), [AlertCommand::Seen { id: 3 }]);
        let severity = harness.state().window.tables[View::Alerts as usize].severity;
        assert_eq!((&*harness.state().window.filter, severity), ("", None));
        // The keyboard goes on from there.
        harness.key_press(Key::ArrowDown);
        harness.run_steps(4);
        let table = &harness.state().window.tables[View::Alerts as usize];
        assert_eq!(table.selected().collect::<Vec<_>>(), ["2"]);
    }

    #[test]
    fn the_alerts_are_cleared_and_brought_back() {
        let removed = Event::Alerts(Box::new(AlertStatus {
            watching: true,
            removed: 12,
            ..AlertStatus::default()
        }));
        let mut harness = stage(Fake {
            answers: vec![removed],
            ..Fake::default()
        });
        harness.state_mut().window.go(View::Alerts);
        harness.run_steps(5);
        harness.state_mut().window.filter = "curl".into();
        harness.run_steps(5);
        click(&mut harness, "Limpiar lista");
        // Those that this engine leaves can only be critical.
        harness.get_by_label_contains("Solo quedan graves");
        let Some(AlertCommand::Clear { query }) = ordered(&harness).pop() else {
            panic!("{:?}", ordered(&harness));
        };
        assert_eq!((query.view, &*query.filter), (View::Alerts, "curl"));
        click(&mut harness, "Deshacer (12)");
        assert_eq!(ordered(&harness).pop(), Some(AlertCommand::Undo));
    }

    #[test]
    fn several_alerts_are_dealt_with_at_once() {
        let mut harness = stage(Fake::default());
        click(&mut harness, "Alertas 2");
        for row in ["example.com, Alemania", "3 puertos"] {
            let row = harness.get_by_label_contains(row);
            row.click_modifiers(Modifiers::COMMAND);
            harness.run_steps(4);
        }
        harness.get_by_label("2 alertas elegidas");
        click(&mut harness, "Permitir los 2");
        harness.get_by_label("2 programas quedan permitidos en el cortafuegos");
        let asked = harness.state().fake.asked.iter();
        let decided = asked.filter(|one| matches!(one, Command::Firewall(_)));
        assert_eq!(decided.count(), 2);
        click(&mut harness, "Quitar las 2 de la lista");
        let last = ordered(&harness).pop();
        assert_eq!(last, Some(AlertCommand::Remove { ids: vec![4, 3] }));
        assert!(harness.query_by_label("2 alertas elegidas").is_none());
    }

    #[test]
    fn a_part_of_windows_is_blocked_only_after_asking() {
        let mut events = crate::fake::canonical();
        let own = |event: &Event| matches!(event, Event::AlertRows { .. });
        let mut rows = events.swap_remove(events.iter().position(own).unwrap());
        if let Event::AlertRows { rows, .. } = &mut rows {
            rows[1].path = Some(r"C:\Windows\System32\LSASS.exe".into());
        }
        let mut harness = stage(Fake {
            answers: vec![rows],
            ..Fake::default()
        });
        click(&mut harness, "Alertas 2");
        let decided = |harness: &Harness<Stage>| {
            let asked = harness.state().fake.asked.iter();
            asked
                .filter(|one| matches!(one, Command::Firewall(_)))
                .count()
        };
        for (answer, expected) in [("Cancelar", 0), ("Bloquear", 1)] {
            menu(&mut harness, "nuevo Grave", "Bloquear en el cortafuegos");
            harness.get_by_label("¿Bloquear curl.exe?");
            assert_eq!(decided(&harness), 0);
            harness.get_all_by_label(answer).last().unwrap().click();
            harness.run_steps(4);
            assert_eq!(decided(&harness), expected);
        }
    }

    #[test]
    fn the_chosen_alert_says_why_it_matters_and_blocks_its_program() {
        let mut harness = stage(Fake::default());
        click(&mut harness, "Alertas 2");
        // Until one is chosen, all the room is for the list.
        assert!(harness.query_by_label("Quitar de la lista").is_none());
        harness
            .get_by_label_contains("example.com, Alemania")
            .click();
        harness.run_steps(5);
        harness.get_by_label("Otro curl.exe, de otra carpeta, se ha conectado a Internet");
        harness.get_by_label_contains("Los virus se disfrazan así");
        harness.get_by_label_contains("Nadie lo firma");
        harness.get_by_label_contains("93.184.215.14:443");
        harness.get_by_label_contains("Qué hacer: bloquéalo y pasa el antivirus");
        click(&mut harness, "Bloquear");
        let decided = |harness: &Harness<Stage>| {
            let asked = harness.state().fake.asked.iter();
            let orders = asked.filter_map(|command| match command {
                Command::Firewall(order) => Some(order.clone()),
                _ => None,
            });
            orders.collect::<Vec<_>>()
        };
        let order = FirewallCommand::Decide {
            path: r"C:\Tools\curl.exe".into(),
            decision: Decision::Block,
        };
        assert_eq!(decided(&harness), [order]);
        // One that is not about a program has nothing to block.
        harness
            .get_by_label_contains("bank.example lleva a")
            .click();
        harness.run_steps(5);
        harness.get_by_label_contains("aunque sea un sitio falso");
        assert!(harness.query_by_label("Bloquear").is_none());

        // With the firewall off, it says so.
        let off = Event::Firewall(Box::default());
        let mut harness = stage(Fake {
            answers: vec![off],
            ..Fake::default()
        });
        click(&mut harness, "Alertas 2");
        harness
            .get_by_label_contains("example.com, Alemania")
            .click();
        harness.run_steps(5);
        harness.get_by_label_contains("activa antes el cortafuegos");
        assert!(harness.query_by_label("Bloquear").is_none());
        click(&mut harness, "Ir al cortafuegos");
        assert_eq!(harness.state().window.view, View::Firewall);
    }

    #[test]
    fn what_is_said_of_an_alert_goes_beside_the_list_if_there_is_room() {
        for small in [false, true] {
            let mut harness = stage(Fake::default());
            if small {
                narrow(&mut harness);
            }
            harness.state_mut().window.go(View::Alerts);
            harness.run_steps(5);
            let row = harness.get_by_label_contains("example.com, Alemania");
            row.click();
            harness.run_steps(5);
            let row = harness.get_by_label_contains("nuevo Grave").rect();
            let told = harness.get_by_label_contains("Los virus se disfrazan así");
            let told = told.rect();
            match small {
                true => assert!(told.top() > row.bottom(), "{row} {told}"),
                false => assert!(told.left() > 500.0 && told.top() < 300.0, "{told}"),
            }
        }
    }

    #[test]
    fn each_kind_of_alert_is_turned_off_and_a_program_brought_back() {
        use controller_protocol::AlertKind;
        let mut harness = stage(Fake::default());
        click(&mut harness, "Alertas 2");
        click(&mut harness, "Qué se vigila…");
        click(&mut harness, "Primera conexión");
        click(&mut harness, "Cambio de proxy"); // it was off
        click(&mut harness, "Volver a avisar de updater.exe");
        let kind = |kind, on| AlertCommand::Kind { kind, on };
        let names = vec!["updater.exe".to_string()];
        let expected = [
            kind(AlertKind::Connected, false),
            kind(AlertKind::Proxy, true),
            AlertCommand::Mute { names, on: false },
        ];
        assert_eq!(ordered(&harness), expected);
        harness.state_mut().fake.refusal = Some(Event::Error {
            code: ErrorCode::Refused,
            message: "no".into(),
        });
        menu(&mut harness, "node.exe", "No avisar de este programa");
        let names = vec!["node.exe".to_string()];
        let last = ordered(&harness).pop();
        assert_eq!(last, Some(AlertCommand::Mute { names, on: true }));
        harness.get_by_label("No se pudo cambiar: no");
    }

    #[test]
    fn without_alerts_it_says_why() {
        let quiet = || Fake {
            no_history: true,
            ..Fake::default()
        };
        let mut harness = stage(quiet());
        click(&mut harness, "Alertas 2");
        harness.get_by_label("Nada fuera de lo normal en los últimos 30 días");
        let mut fake = basic(BasicReason::NotElevated);
        fake.no_history = true;
        fake.answers.push(Event::Alerts(Box::default()));
        let mut harness = stage(fake);
        click(&mut harness, "Alertas");
        harness.get_by_label_contains("Solo se vigila con Ackwatch abierto");
        assert!(harness.query_by_label("Qué se vigila…").is_none());
        let mut harness = stage(quiet());
        (
            harness.state_mut().window.service,
            harness.state_mut().window.elevated,
        ) = (Service::On, false);
        click(&mut harness, "Alertas 2");
        harness.get_by_label_contains("hacen falta permisos de administrador");
    }

    #[test]
    fn the_first_day_it_says_that_it_is_learning_and_it_fits() {
        let soon = table::now_ms() + 5 * 3_600_000;
        let fake = Fake {
            answers: vec![Event::Alerts(Box::new(AlertStatus {
                watching: true,
                learning_until_ms: Some(soon),
                removed: 12,
                ..AlertStatus::default()
            }))],
            ..Fake::default()
        };
        let mut harness = stage(fake);
        narrow(&mut harness);
        harness.state_mut().window.go(View::Alerts);
        harness.run_steps(5);
        harness.get_by_label_contains("Quedan 5 h");
        let mut before = 0.0;
        for name in [
            "Todas",
            "Graves",
            "A revisar",
            "Deshacer (12)",
            "Limpiar lista",
            "Qué se vigila…",
        ] {
            let rect = harness.get_by_label(name).rect();
            assert!(rect.left() > before, "{name} {rect}");
            before = rect.right();
        }
        assert!(before < MIN_SIZE[0], "{before}");
    }

    #[test]
    fn without_a_program_the_panel_is_about_the_machine() {
        let harness = stage(Fake::default());
        harness.get_by_label("Información");
        harness.get_by_label_contains("Elige un programa");
        harness.get_by_label("Tráfico: Este equipo");
        harness.get_by_label_contains("último minuto. Máximo");
    }

    #[test]
    fn a_program_shows_its_rule_and_it_can_be_changed() {
        let path = r"C:\rogue.exe";
        let mut harness = open_chrome(detail(|event| {
            if let Event::ProcessDetail { process, .. } = event {
                process.path = Some(path.to_uppercase());
            }
        }));
        harness.get_by_label("Tráfico: chrome.exe");
        harness.get_by_label("Bloqueado");
        assert!(
            harness.query_by_label("Bloquear").is_none(),
            "it already is"
        );
        click(&mut harness, "Permitir 1 hora");
        let order = Command::Firewall(FirewallCommand::AllowFor {
            path: path.to_uppercase(),
            minutes: 60,
        });
        assert!(harness.state().fake.asked.contains(&order));
        harness.get_by_label("chrome.exe puede conectarse durante 1 hora");
        click(&mut harness, "Permitir");
        let order = Command::Firewall(FirewallCommand::Decide {
            path: path.to_uppercase(),
            decision: Decision::Allow,
        });
        assert!(harness.state().fake.asked.contains(&order));
        harness.get_by_label("chrome.exe queda permitido en el cortafuegos");
        click(&mut harness, "Abrir su carpeta");
        assert_eq!(
            harness.state().actions,
            [Action::Folder(path.to_uppercase())]
        );
        click(&mut harness, "Ver sus conexiones");
        assert_eq!(
            harness.state().fake.last_query().filter,
            "chrome.exe pid:4242"
        );
    }

    #[test]
    fn totals_and_vpn() {
        let harness = stage(Fake::default());
        harness.get_by_label("Bajada total 1,5 KB/s");
        harness.get_by_label("Subida total 0");
        harness.get_by_label("Bajada y subida del último minuto. Máximo: 2 KB/s");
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
        click(&mut harness, "Ajustes");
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
        click(&mut harness, "Ajustes");
        click(&mut harness, "Oscuro");
        assert_eq!(harness.state().settings.theme, ThemePreference::Dark);
        assert!(harness.ctx.global_style().visuals.dark_mode);
    }

    #[test]
    fn the_settings_say_what_they_do_and_fit() {
        for lang in [Lang::Es, Lang::En] {
            let t = lang.t();
            let missing = Event::Places {
                month: None,
                downloading: false,
                problem: None,
                listed: ListedStatus {
                    problem: Some("WinHTTP 12029".into()),
                    ..ListedStatus::default()
                },
            };
            let mut harness = stage(Fake {
                answers: vec![missing],
                ..Fake::default()
            });
            harness.state_mut().settings.lang = lang;
            narrow(&mut harness);
            click(&mut harness, t.settings);
            let at = |harness: &Harness<Stage>, label: &str| {
                let rect = harness.get_by_label(label).rect();
                let window = eframe::egui::Rect::from_min_size(pos2(0.0, 0.0), MIN_SIZE.into());
                assert!(window.contains_rect(rect), "{label} {rect}");
                rect
            };
            // Each choice in a row, and what goes together, side by side.
            for row in [
                [t.theme, t.theme_system, t.theme_dark],
                [t.language, "Español", "English"],
                [t.overlay, t.overlay, t.overlay_edit],
                [t.sounds, t.sounds, t.sounds_edit],
                [t.updates_keep, t.updates_keep, t.updates_now],
                [t.places_get, t.places_get, "IP Geolocation by DB-IP"],
                [t.listed_keep, t.listed_keep, "Spamhaus Project"],
            ] {
                let [first, next, last] = row.map(|label| at(&harness, label));
                assert!(first.left() <= next.left() && next.right() <= last.right());
                let off = (first.center().y - last.center().y).abs();
                assert!(off < 3.0, "{row:?} {off}");
            }
            // It installs something: that is said without having to look for it.
            at(&harness, t.service_help);
            // Nor what is downloaded by itself.
            at(&harness, t.listed_help);
            assert!(harness.query_by_label(t.history_admin).is_none());
            // And why it cannot be changed, with the way out.
            harness.state_mut().window.elevated = false;
            harness.run_steps(4);
            at(&harness, t.history_admin);
            at(&harness, t.install);
            at(&harness, t.remove);
            at(
                &harness,
                &t.places_problem.replace("{why}", "WinHTTP 12029"),
            );
            click(&mut harness, t.relaunch);
            assert_eq!(harness.state().actions, [Action::Elevate]);
        }
    }

    /// Until the work of the updates ends. What it says.
    fn updated(harness: &mut Harness<Stage>) -> Option<Told> {
        for _ in 0..500 {
            let ctx = harness.ctx.clone();
            let Stage {
                window, settings, ..
            } = harness.state_mut();
            let told = window.updates.turn(settings, &ctx);
            if told.is_some() || !window.updates.working() {
                harness.run_steps(4);
                return told;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        panic!("it does not end");
    }

    fn a_new_one() -> std::io::Result<Option<controller_win::update::Release>> {
        Ok(Some(controller_win::update::Release {
            version: "9.0.0".into(),
            news: "## 9.0.0\n\n- **Faster.**".into(),
        }))
    }

    #[test]
    fn a_new_version_is_told_and_put_in_place_only_when_asked() {
        let mut harness = stage(Fake::default());
        let t = Lang::Es.t();
        let found = t.update_found.replace("{version}", "9.0.0");
        let state = harness.state_mut();
        state.window.updates = Updates::with(a_new_one, |version| {
            assert_eq!(version, "9.0.0");
            Ok(Box::new(|| Ok(())))
        });
        state.settings.updates = None;
        // Nothing is asked of anybody until it is wanted.
        assert_eq!(updated(&mut harness), None);
        assert!(!harness.state().window.updates.working());
        narrow(&mut harness);
        click(&mut harness, t.updates_yes);
        assert_eq!(harness.state().settings.updates, Some(true));
        assert!(harness.query_by_label(t.updates_ask).is_none());
        assert_eq!(updated(&mut harness), None);
        harness.get_by_label(&found);
        assert_eq!(harness.state().settings.looked, 0, "told again next time");
        click(&mut harness, t.update_news);
        harness.get_by_label("9.0.0\n\n• Faster.");
        click(&mut harness, t.close);
        assert!(harness.query_by_label("9.0.0\n\n• Faster.").is_none());
        assert!(harness.state().actions.is_empty());

        click(&mut harness, t.update_get);
        assert_eq!(updated(&mut harness), None);
        assert_eq!(harness.state().actions, [Action::Reopen]);
        assert!(harness.state().window.updates.open().is_ok());
        // If what is not saved kept it from closing, it can be done later.
        click(&mut harness, t.update_reopen);
        assert_eq!(harness.state().actions, [Action::Reopen, Action::Reopen]);
        click(&mut harness, t.update_later);
        assert!(harness.query_by_label(t.update_reopen).is_none());
    }

    #[test]
    fn a_new_version_left_for_later_is_told_again_another_day() {
        let mut harness = stage(Fake::default());
        let t = Lang::Es.t();
        let found = t.update_found.replace("{version}", "9.0.0");
        let state = harness.state_mut();
        state.window.updates = Updates::with(a_new_one, |_| unreachable!());
        (state.settings.updates, state.settings.looked) = (Some(true), 0);
        updated(&mut harness);
        click(&mut harness, t.update_later);
        updated(&mut harness);
        assert!(harness.query_by_label(&found).is_none(), "not today");
        // It stays open for days next to the clock.
        harness.state_mut().settings.looked -= 1;
        updated(&mut harness);
        harness.get_by_label(&found);
    }

    #[test]
    fn why_it_was_not_updated_is_told() {
        use std::io::{Error, ErrorKind};
        let t = Lang::Es.t();
        let whys: [(crate::update::Bring, String); 3] = [
            (
                |_| Err(ErrorKind::InvalidData.into()),
                t.update_unsigned.into(),
            ),
            (
                |_| Err(ErrorKind::PermissionDenied.into()),
                t.update_denied.into(),
            ),
            (
                |_| Err(Error::other("HTTP 503")),
                t.update_failed.replace("{why}", "HTTP 503"),
            ),
        ];
        for (bring, why) in whys {
            let mut harness = stage(Fake::default());
            harness.state_mut().window.updates = Updates::with(a_new_one, bring);
            click(&mut harness, t.settings);
            click(&mut harness, t.updates_now);
            assert_eq!(updated(&mut harness), None);
            click(&mut harness, t.settings);
            click(&mut harness, t.update_get);
            assert_eq!(updated(&mut harness), Some(Told::Failed(why)));
            assert!(harness.state().window.updates.open().is_err());
            harness.get_by_label(t.update_get); // it can be tried again
            assert!(harness.state().actions.is_empty());
        }
    }

    #[test]
    fn looking_by_hand_always_says_something_and_by_itself_only_what_is_new() {
        let t = Lang::Es.t();
        let mut harness = stage(Fake::default());
        let own = env!("CARGO_PKG_VERSION");
        harness.state_mut().window.updates = Updates::with(|| Ok(None), |_| unreachable!());
        click(&mut harness, t.settings);
        click(&mut harness, t.updates_now);
        let newest = t.update_newest.replace("{version}", own);
        assert_eq!(updated(&mut harness), Some(Told::Done(newest)));
        assert_eq!(updated(&mut harness), None);
        assert!(
            !harness.state().window.updates.working(),
            "it was not wanted"
        );

        let fails = || Err(std::io::Error::other("WinHTTP 12029"));
        harness.state_mut().window.updates = Updates::with(fails, |_| unreachable!());
        harness.state_mut().settings.updates = Some(true);
        assert_eq!(updated(&mut harness), None);
        let problem = t.places_problem.replace("{why}", "WinHTTP 12029");
        assert!(harness.query_by_label(&problem).is_none(), "today it did");
        harness.state_mut().settings.looked = 0;
        assert_eq!(updated(&mut harness), None);
        harness.get_by_label(&problem); // it can be seen
        // And it is not asked again right away.
        let ctx = harness.ctx.clone();
        let Stage {
            window, settings, ..
        } = harness.state_mut();
        assert_eq!(window.updates.turn(settings, &ctx), None);
        assert!(!window.updates.working());
        click(&mut harness, t.updates_now);
        let failed = t.update_look_failed.replace("{why}", "WinHTTP 12029");
        assert_eq!(updated(&mut harness), Some(Told::Failed(failed)));
    }

    #[test]
    fn the_overlay_is_switched_from_here() {
        let mut harness = stage(Fake::default());
        assert!(harness.query_by_label("Velocidad en pantalla").is_none());
        click(&mut harness, "Ajustes");
        click(&mut harness, "Velocidad en pantalla");
        assert!(harness.state().settings.overlay);
    }

    #[test]
    fn each_notice_is_given_a_sound_and_it_is_heard() {
        let mut harness = stage(Fake::default());
        click(&mut harness, "Ajustes");
        click(&mut harness, "Elegir los sonidos de los avisos…");
        let list = harness.get_by_role_and_label(Role::ComboBox, "Cuota agotada");
        list.click();
        harness.run_steps(4);
        click(&mut harness, "Silencio");
        let sounds = sounds::Sounds {
            quota: Sound::Silence,
            ..sounds::Sounds::default()
        };
        assert_eq!(harness.state().settings.sounds, sounds);
        click(&mut harness, "Escuchar Alerta");
        let heard = [Sound::Silence, Sound::Windows].map(Action::Hear);
        assert_eq!(harness.state().actions, heard);
        harness.key_press(Key::Escape);
        harness.run_steps(4);
        assert!(harness.query_by_label("Escuchar Alerta").is_none());
    }

    #[test]
    fn the_overlay_is_edited_and_every_change_counts_at_once() {
        let mut harness = stage(Fake::default());
        click(&mut harness, "Ajustes");
        click(&mut harness, "Editar la velocidad en pantalla…");
        assert!(harness.state().window.editing);
        assert!(harness.state().settings.overlay, "it is seen meanwhile");
        harness.state_mut().settings.style.at = Some([700, 300]);
        // The last one stays.
        for label in ["Bajada", "Programa que más usa", "Subida"] {
            harness.get_by_role_and_label(Role::CheckBox, label).click();
            harness.run_steps(4);
        }
        click(&mut harness, "Grande");
        let wanted = Style {
            down: false,
            top: false,
            size: Size::Large,
            at: Some([700, 300]),
            ..Style::default()
        };
        assert_eq!(harness.state().settings.style, wanted);
        click(&mut harness, "Arriba a la derecha");
        let settings = harness.state().settings;
        assert_eq!(settings.in_corner(), Some(Corner::TopRight));
        // With the keyboard too.
        harness.get_by_role(Role::Slider).focus();
        harness.run_steps(2);
        harness.key_press(Key::ArrowLeft);
        harness.run_steps(2);
        assert_eq!(harness.state().settings.style.opacity, 74);
        click(&mut harness, "Restablecer");
        let settings = harness.state().settings;
        assert_eq!(settings.style, Style::default());
        assert_eq!(settings.in_corner(), Some(Corner::BottomRight));
        harness.key_press(Key::Escape);
        harness.run_steps(4);
        assert!(!harness.state().window.editing);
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
        click(&mut harness, "Árbol");
        assert_eq!(harness.state().settings.list, List::Tree);
        let query = harness.state().fake.last_query();
        assert_eq!((query.active, query.sort), (false, None));
        click(&mut harness, "Todos");
        assert_eq!(harness.state().settings.list, List::All);
        let query = harness.state().fake.last_query();
        assert!(!query.active && query.sort.is_some());
        click(&mut harness, "Exportar a CSV");
        let Some(Action::Export(query)) = harness.state().actions.first() else {
            panic!("no export was requested");
        };
        assert!(!query.active);
        // Elsewhere it means nothing.
        click(&mut harness, "Conexiones 88");
        assert!(harness.query_by_label("Los que usan la red").is_none());
    }

    #[test]
    fn connections_start_with_the_internet() {
        let mut harness = stage(Fake::default());
        click(&mut harness, "Conexiones 88");
        assert_eq!(
            harness.state().fake.last_query().reach,
            Some(Reach::Internet)
        );
        for (button, reach) in [
            ("Red local", Some(Reach::Lan)),
            ("Este equipo", Some(Reach::Machine)),
            ("Todas", None),
        ] {
            // The panel is also about this computer.
            harness.get_by_role_and_label(Role::Button, button).click();
            harness.run_steps(4);
            assert_eq!(harness.state().fake.last_query().reach, reach);
        }
    }

    fn menu(harness: &mut Harness<Stage>, row: &str, item: &str) {
        harness.get_by_label_contains(row).click_secondary();
        harness.run_steps(4);
        // The panel may have a button with the same name.
        harness.get_all_by_label(item).last().unwrap().click();
        harness.run_steps(4);
    }

    #[test]
    fn from_a_process_to_its_connections() {
        let mut harness = stage(Fake::default());
        menu(&mut harness, "chrome.exe 1,5", "Ver sus conexiones");
        harness.run_steps(4);
        let query = harness.state().fake.last_query();
        assert_eq!((query.view, query.reach), (View::Connections, None));
        assert_eq!(query.filter, "chrome.exe pid:4242");
        click(&mut harness, "Borrar la búsqueda");
        assert_eq!(harness.state().fake.last_query().filter, "");
        assert!(harness.query_by_label("Borrar la búsqueda").is_none());
        assert!(harness.get_by_role(Role::TextInput).is_focused());
    }

    #[test]
    fn the_folder_is_asked_for_outside() {
        let mut harness = stage(Fake::default());
        menu(&mut harness, "chrome.exe 1,5", "Abrir su carpeta");
        let path = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
        assert_eq!(harness.state().actions, [Action::Folder(path.into())]);
    }

    #[test]
    fn blocks_from_the_menu_and_tells() {
        let mut harness = stage(Fake::default());
        menu(&mut harness, "chrome.exe 1,5", "Bloquear en el cortafuegos");
        let path = r"C:\Program Files\Google\Chrome\Application\chrome.exe".into();
        let decision = Decision::Block;
        let order = Command::Firewall(FirewallCommand::Decide { path, decision });
        assert!(harness.state().fake.asked.contains(&order));
        harness.get_by_label("chrome.exe queda bloqueado en el cortafuegos");

        harness.state_mut().fake.refusal = Some(Event::Error {
            code: ErrorCode::Io,
            message: "no".into(),
        });
        menu(&mut harness, "chrome.exe 1,5", "Bloquear en el cortafuegos");
        harness.get_by_label("No se pudo cambiar el cortafuegos: no");
    }

    #[test]
    fn a_connection_becomes_a_rule() {
        let mut harness = stage(Fake::default());
        click(&mut harness, "Conexiones 88");
        menu(&mut harness, "chrome.exe example.com", "Crear una regla…");
        harness.get_by_label("Nueva regla");
        click(&mut harness, "Guardar");
        let asked = harness.state().fake.asked.iter().rev();
        let rules = asked.clone().find_map(|command| match command {
            Command::Firewall(FirewallCommand::Rules { rules }) => Some(rules),
            _ => None,
        });
        let rule = &rules.unwrap()[0];
        assert_eq!(rule.name, "chrome.exe, example.com, TCP, puerto 443");
        assert_eq!(rule.decision, Decision::Block);
        // What stays inside the machine is not touched.
        click(&mut harness, "Conexiones 88");
        harness.get_by_label_contains("[::1]:53").click_secondary();
        harness.run_steps(4);
        harness.get_by_label("Copiar");
        assert!(harness.query_by_label("Crear una regla…").is_none());
    }

    #[test]
    fn a_connection_is_closed_only_after_asking() {
        let mut harness = stage(Fake::default());
        click(&mut harness, "Conexiones 88");
        let closed = |harness: &Harness<Stage>| {
            let asked = harness.state().fake.asked.iter();
            asked
                .filter(|command| matches!(command, Command::CloseConnection { .. }))
                .cloned()
                .collect::<Vec<_>>()
        };
        harness.state_mut().window.elevated = false;
        menu(
            &mut harness,
            "chrome.exe example.com",
            "Cerrar la conexión…",
        );
        assert!(harness.query_by_label("¿Cerrar esta conexión?").is_none());
        harness.key_press(Key::Escape);
        harness.state_mut().window.elevated = true;
        harness.run_steps(4);
        menu(
            &mut harness,
            "chrome.exe example.com",
            "Cerrar la conexión…",
        );
        harness.get_by_label("¿Cerrar esta conexión?");
        harness.get_by_label_contains("lo que chrome.exe tenga a medias con example.com");
        click(&mut harness, "Cancelar");
        assert_eq!(closed(&harness), []);
        menu(
            &mut harness,
            "chrome.exe example.com",
            "Cerrar la conexión…",
        );
        click(&mut harness, "Cerrar la conexión");
        assert_eq!(closed(&harness), [Command::CloseConnection { id: 7 }]);
        harness.get_by_label("Cerrada la conexión de chrome.exe con example.com");
        harness.state_mut().fake.refusal = Some(Event::Error {
            code: ErrorCode::NotFound,
            message: String::new(),
        });
        menu(
            &mut harness,
            "chrome.exe example.com",
            "Cerrar la conexión…",
        );
        click(&mut harness, "Cerrar la conexión");
        harness.get_by_label("Esa conexión ya no estaba abierta");
        // One that is over is not offered.
        harness.get_by_label_contains("[::1]:53").click_secondary();
        harness.run_steps(4);
        assert!(harness.query_by_label("Cerrar la conexión…").is_none());
    }

    #[test]
    fn a_process_is_ended_only_after_asking() {
        let mut harness = stage(Fake::default());
        let key = ProcessKey {
            pid: 4242,
            started_ms: 1_766_360_000_000,
        };
        for answer in ["Cancelar", "Terminar el proceso"] {
            assert_eq!(harness.state().actions, []);
            menu(&mut harness, "chrome.exe 1,5", "Terminar el proceso…");
            harness.get_by_label("¿Terminar este proceso?");
            harness.get_by_label_contains("chrome.exe (PID 4242) de golpe");
            assert!(harness.get_by_label("Cancelar").is_focused());
            click(&mut harness, answer);
            assert!(harness.query_by_label("¿Terminar este proceso?").is_none());
        }
        let end = Action::End(key, "chrome.exe".into());
        assert_eq!(harness.state().actions, [end]);
        // Also from what it has open, but not from its packets.
        for (tab, row, offered) in [
            ("Conexiones 88", "chrome.exe example.com", true),
            ("Puertos 58", "445", true),
            ("Paquetes", "chrome.exe", false),
        ] {
            click(&mut harness, tab);
            let row = harness.get_all_by_label_contains(row).last().unwrap();
            row.click_secondary();
            harness.run_steps(4);
            harness.get_by_label("Copiar");
            let item = harness.query_all_by_label("Terminar el proceso…").count();
            assert_eq!(item > 0, offered, "{tab}");
            harness.key_press(Key::Escape);
            harness.run_steps(4);
        }
    }

    #[test]
    fn ending_from_the_details_tells_the_services_that_stop() {
        // The made-up one is over.
        let harness = open_chrome(Fake::default());
        assert!(harness.query_by_label("Terminar el proceso…").is_none());
        let mut harness = open_chrome(detail(|event| {
            if let Event::ProcessDetail { process, .. } = event {
                process.state = RowState::Normal;
            }
        }));
        click(&mut harness, "Terminar el proceso…");
        harness.get_by_label_contains("estos servicios de Windows: Cliente DNS.");
    }

    #[test]
    fn says_why_a_process_was_not_ended() {
        let mut harness = stage(Fake::default());
        let other = std::io::Error::other("no");
        for (elevated, how, said) in [
            (false, Ok(()), "Terminado a.exe (PID 7)"),
            (false, Err(NotEnded::Gone), "ya había terminado"),
            (false, Err(NotEnded::Own), "no se termina a sí mismo"),
            (true, Err(NotEnded::Needed), "sin él, Windows se pararía"),
            (false, Err(NotEnded::Denied), "reiniciar Ackwatch"),
            (
                true,
                Err(NotEnded::Denied),
                "ni siquiera como administrador",
            ),
            (true, Err(NotEnded::Other(other)), "terminar a.exe: no"),
        ] {
            let window = &mut harness.state_mut().window;
            window.elevated = elevated;
            window.ended(7, "a.exe", how, Lang::Es.t());
            harness.run_steps(4);
            harness.get_by_label_contains(said);
        }
    }

    #[test]
    fn a_connection_in_the_details_of_its_process_has_its_menu() {
        let mut harness = open_chrome(Fake::default());
        harness.set_size(vec2(1400.0, 1200.0)); // its rows are at the end
        harness.state_mut().window.elevated = true;
        harness.run_steps(4);
        for item in ["Ver en VirusTotal", "Cerrar la conexión…"] {
            // Its middle does not fit in the panel.
            let row = harness.get_by_label_contains("example.com").rect();
            let pos = row.left_center() + vec2(20.0, 0.0);
            for pressed in [true, false] {
                harness.event(eframe::egui::Event::PointerButton {
                    pos,
                    button: eframe::egui::PointerButton::Secondary,
                    pressed,
                    modifiers: Modifiers::NONE,
                });
            }
            harness.run_steps(4);
            click(&mut harness, item);
        }
        assert_eq!(harness.state().actions.len(), 1);
        harness.get_by_label("¿Cerrar esta conexión?");
    }

    #[test]
    fn an_address_is_looked_up_outside_only_when_asked() {
        let mut harness = stage(Fake::default());
        click(&mut harness, "Conexiones 88");
        harness.get_by_label_contains("Alemania Edgecast Inc.");
        // Nobody outside knows about what stays here.
        harness.get_by_label_contains("[::1]:53").click_secondary();
        harness.run_steps(4);
        harness.get_by_label("Copiar");
        assert!(harness.query_by_label("Ver en VirusTotal").is_none());
        for (item, page) in [
            (
                "Ver en VirusTotal",
                "https://www.virustotal.com/gui/ip-address/",
            ),
            ("Ver de quién es", "https://bgp.he.net/ip/"),
        ] {
            assert!(harness.state().actions.is_empty());
            menu(&mut harness, "chrome.exe example.com", item);
            let site = Action::Site(format!("{page}93.184.216.34"));
            assert_eq!(std::mem::take(&mut harness.state_mut().actions), [site]);
        }
        assert!(harness.state().fake.last_query().spanish);
    }

    #[test]
    fn the_list_of_addresses_comes_only_when_asked() {
        let places = |month, downloading, problem: Option<&str>| {
            vec![Event::Places {
                month,
                downloading,
                problem: problem.map(Into::into),
                listed: ListedStatus::default(),
            }]
        };
        let mut harness = stage(Fake {
            answers: places(None, false, None),
            ..Fake::default()
        });
        let later = |harness: &mut Harness<Stage>, answers| {
            harness.state_mut().fake.answers = answers;
            harness.run_steps(60);
        };
        click(&mut harness, "Conexiones 88");
        assert!(
            harness.query_by_label("País").is_none(),
            "it would be empty"
        );
        click(&mut harness, "Ajustes");
        harness.get_by_label("Falta la lista de direcciones");
        let wanted = |harness: &Harness<Stage>| {
            let asked = harness.state().fake.asked.iter();
            asked
                .filter(|command| **command == Command::UpdatePlaces)
                .count()
        };
        assert_eq!(wanted(&harness), 0);
        harness.state_mut().fake.answers = places(None, true, None);
        click(&mut harness, "Descargar la lista (12 MB)");
        assert_eq!(wanted(&harness), 1);
        harness.get_by_label("Descargando…").click();
        harness.run_steps(4);
        assert_eq!(wanted(&harness), 1, "one at a time");

        later(&mut harness, places(None, false, Some("WinHTTP 12029")));
        harness.get_by_label("No se pudo: WinHTTP 12029");
        // And above, for when this closes.
        harness.get_by_label_contains("No se pudo preparar la lista");
        harness.state_mut().fake.answers = places(None, true, None);
        click(&mut harness, "Descargar la lista (12 MB)");
        later(&mut harness, places(Some((2026, 12)), false, None));
        harness.get_by_label("Lista de dic 2026");
        harness.get_by_label("Tienes la última lista de direcciones, la de dic 2026");
        harness.get_by_label("Actualizar la lista");
        harness.get_by_label("País");
        click(&mut harness, "IP Geolocation by DB-IP");
        let site = Action::Site("https://db-ip.com".into());
        assert_eq!(harness.state().actions, [site]);
    }

    #[test]
    fn the_bad_names_are_marked_only_if_that_is_turned_on() {
        let places = |since_ms, downloading, problem: Option<&str>| {
            vec![Event::Places {
                month: None,
                downloading: false,
                problem: None,
                listed: ListedStatus {
                    since_ms,
                    downloading,
                    problem: problem.map(Into::into),
                    protected: problem == Some("denied"),
                },
            }]
        };
        let mut harness = stage(Fake {
            answers: places(None, false, None),
            ..Fake::default()
        });
        let told = |harness: &Harness<Stage>| {
            let asked = harness.state().fake.asked.iter();
            let told = asked.filter_map(|command| match command {
                Command::KeepListed { on } => Some(*on),
                _ => None,
            });
            told.collect::<Vec<_>>()
        };
        let keep = "Marcarlas y avisar de ellas";
        let ticked = |harness: &Harness<Stage>| {
            let state = harness.get_by_label(keep).accesskit_node().toggled();
            state == Some(eframe::egui::accesskit::Toggled::True)
        };
        click(&mut harness, "Ajustes");
        assert!(!ticked(&harness));
        assert!(told(&harness).is_empty());
        harness.state_mut().fake.answers = places(None, true, None);
        click(&mut harness, keep);
        assert_eq!(told(&harness), [true]);
        assert!(ticked(&harness));
        harness.get_by_label("Descargando…");
        click(&mut harness, keep);
        assert_eq!(told(&harness), [true], "one at a time");

        let later = |harness: &mut Harness<Stage>, answers| {
            harness.state_mut().fake.answers = answers;
            harness.run_steps(60);
        };
        later(&mut harness, places(None, false, Some("WinHTTP 12029")));
        assert!(!ticked(&harness));
        harness.get_by_label("No se pudo: WinHTTP 12029");
        let since = table::now_ms() - 3 * 3_600_000;
        later(&mut harness, places(Some(since), false, None));
        assert!(ticked(&harness));
        harness.get_by_label("Lista de hace 3 h");
        click(&mut harness, keep);
        assert_eq!(told(&harness), [true, false]);
        later(&mut harness, places(Some(since), false, Some("denied")));
        assert!(ticked(&harness));
        harness.get_by_label("No se pudo: denied");
        harness.state_mut().window.elevated = false;
        harness.run_steps(4);
        harness.get_by_label_contains("ábrelo como administrador");
        click(&mut harness, "Spamhaus Project");
        let site = Action::Site("https://www.spamhaus.org/drop/".into());
        assert_eq!(harness.state().actions, [site]);

        // The service keeps it for everyone: not anybody can turn it off.
        let window = &mut harness.state_mut().window;
        (window.service, window.elevated) = (Service::On, false);
        harness.run_steps(4);
        click(&mut harness, keep);
        assert_eq!(told(&harness), [true, false]);
    }

    #[test]
    fn the_history_is_shown_by_country() {
        let countries = crate::fake::canonical().into_iter().filter(
            |event| matches!(event, Event::HistoryRows { rows, .. } if rows[0].land.is_some()),
        );
        let mut harness = stage(Fake {
            answers: countries.collect(),
            ..Fake::default()
        });
        click(&mut harness, "Historial");
        click(&mut harness, "7 días");
        click(&mut harness, "Países");
        assert_eq!(
            last_past(&harness),
            (7, 0, controller_protocol::By::Country)
        );
        assert!(harness.query_by_label("Programa").is_none());
        harness.get_by_label("País");
        harness.get_by_label_contains("Alemania 80 % 12 2,9 KB 1000 B 3,9 KB");
        harness.get_by_label_contains("Red local 20 % 1 995 B");
        harness.get_by_label_contains("Sin anotar < 1 % 1 5 B");
    }

    #[test]
    fn the_detail_follows_the_row_and_closes_with_the_tab() {
        let mut harness = stage(Fake {
            many: Some(50),
            ..Fake::default()
        });
        let shown = |harness: &Harness<Stage>| harness.state().window.detail.is_some();
        harness.get_by_label_contains("process3 ").click();
        harness.run_steps(4);
        assert!(shown(&harness), "choosing is enough");
        assert!(!harness.get_by_label("Cerrar").is_focused());
        menu(&mut harness, "process3 ", "Ver detalles");
        assert!(shown(&harness));
        harness.get_by_label_contains("process7 ").click();
        harness.run_steps(4);
        let asked = harness.state().fake.asked.iter().rev();
        let mut asked = asked.filter_map(|command| match command {
            Command::ProcessDetail { process } => Some(process.pid),
            _ => None,
        });
        assert_eq!(asked.next(), Some(7));
        assert!(
            !harness.get_by_label("Cerrar").is_focused(),
            "the arrows go on"
        );
        click(&mut harness, "Conexiones 88");
        assert!(!shown(&harness));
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
            ("puerto:3000", &[8080, 3000]),
            ("PORT:80", &[8080, 3000, 80]),
        ] {
            harness.state_mut().window.filter = text.into();
            harness.run_steps(4);
            assert_eq!(checks(&harness), expected, "{text}");
        }
        harness.state_mut().window.filter = "8080".into();
        harness.run_steps(4);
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
            harness.get_by_label_contains("chrome.exe 1,5").click();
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
        harness.state_mut().fake.unknown_process = true;
        harness.run_steps(40);
        harness.get_by_label("Terminado");
        harness.get_by_label("Cliente DNS");
    }

    #[test]
    fn without_measuring_the_chart_is_the_machines() {
        let harness = open_chrome(detail(|event| {
            if let Event::ProcessDetail { process, .. } = event {
                (process.down_bytes, process.up_bytes) = (None, None);
            }
        }));
        harness.get_by_label("Detalle de chrome.exe");
        harness.get_by_label("Tráfico: Este equipo");
        assert!(
            harness
                .query_by_label("Tráfico dentro del equipo")
                .is_none()
        );
    }

    #[test]
    fn the_panel_does_not_scroll_by_itself() {
        let mut harness = open_chrome(Fake::default());
        harness.set_size(vec2(USUAL[0], USUAL[1]));
        harness.run_steps(4);
        let before = harness.get_by_label("Ruta").rect();
        harness.get_by_label_contains("chrome.exe 1,5").click();
        harness.run_steps(60);
        assert_eq!(harness.get_by_label("Ruta").rect(), before);
    }

    #[test]
    fn the_service_is_turned_on_and_off_from_the_settings() {
        let mut harness = stage(Fake::default());
        let keep = "Seguir contando con la ventana cerrada";
        harness.get_by_label("Ajustes").click();
        harness.run_steps(3);
        harness.get_by_label(keep).click();
        harness.run_steps(3);
        harness.state_mut().window.service = Service::On;
        harness.run_steps(3);
        harness.get_by_label("Servicio activo");
        harness.get_by_label(keep).click();
        harness.run_steps(3);
        let asked = [Action::Service(true), Action::Service(false)];
        assert_eq!(harness.state().actions, asked);
        // Without administrator, or while it is changing, it cannot.
        for (service, elevated) in [(Service::Off, false), (Service::Moving, true)] {
            let window = &mut harness.state_mut().window;
            (window.service, window.elevated) = (service, elevated);
            harness.run_steps(3);
            assert!(harness.get_by_label(keep).accesskit_node().is_disabled());
        }
    }

    #[test]
    fn it_is_only_removed_if_confirmed_and_keeps_what_was_saved() {
        let mut harness = stage(Fake::default());
        let click = |harness: &mut Harness<Stage>, label: &str| {
            harness.get_by_label(label).click();
            harness.run_steps(3);
        };
        let remove = "Quitar Ackwatch de este equipo…";
        let data = "Borrar también mis reglas, ajustes, consumo e historial";
        for (chosen, answer, asked) in [
            (false, "Cancelar", None),
            (true, "Cancelar", None),
            // What was ticked before cancelling is not ticked any more.
            (false, "Quitar", Some(Action::Remove(false))),
            (true, "Quitar", Some(Action::Remove(true))),
        ] {
            harness.state_mut().actions.clear();
            click(&mut harness, "Ajustes");
            click(&mut harness, remove);
            assert!(harness.state().actions.is_empty(), "it asks first");
            if chosen {
                click(&mut harness, data);
            }
            click(&mut harness, answer);
            assert_eq!(harness.state().actions, Vec::from_iter(asked));
            assert!(harness.query_by_label(data).is_none());
        }
        harness.state_mut().window.elevated = false;
        click(&mut harness, "Ajustes");
        let button = harness.get_by_label(remove);
        assert!(button.accesskit_node().is_disabled());
    }

    #[test]
    fn it_is_installed_only_if_chosen_and_asks_once() {
        let mut harness = stage(Fake::default());
        let click = |harness: &mut Harness<Stage>, label: &str| {
            harness.get_by_label(label).click();
            harness.run_steps(3);
        };
        harness.state_mut().window.installing = Some(Choice::FIRST);
        harness.run_steps(3);
        click(&mut harness, "Usarlo sin instalar");
        assert!(harness.state().actions.is_empty() && harness.state().settings.portable);
        assert!(harness.query_by_label("Instalar").is_none());

        // It is still in the settings.
        click(&mut harness, "Ajustes");
        click(&mut harness, "Instalar Ackwatch en este equipo…");
        click(&mut harness, "Acceso directo en el escritorio");
        click(&mut harness, "Instalar");
        let choice = Choice {
            opens: true,
            desktop: true,
        };
        assert_eq!(harness.state().actions, [Action::Install(choice)]);
        assert!(!harness.state().settings.portable);
    }

    #[test]
    fn whether_it_opens_with_the_computer_is_chosen_unless_the_firewall_needs_it() {
        let opens = "Abrirlo al encender el equipo";
        for (on, elevated, able) in [
            (false, true, true),
            (true, true, false),
            (false, false, false),
        ] {
            let off = (!on).then(|| Event::Firewall(Box::default()));
            let mut harness = stage(Fake {
                answers: Vec::from_iter(off),
                ..Fake::default()
            });
            let window = &mut harness.state_mut().window;
            (window.opens, window.elevated) = (Some(false), elevated);
            harness.get_by_label("Ajustes").click();
            harness.run_steps(3);
            assert!(
                harness
                    .query_by_label("Instalar Ackwatch en este equipo…")
                    .is_none()
            );
            let check = harness.get_by_label(opens);
            assert_eq!(!check.accesskit_node().is_disabled(), able);
            use eframe::egui::accesskit::Toggled;
            let ticked = check.accesskit_node().toggled();
            assert_eq!(
                ticked,
                Some(if on { Toggled::True } else { Toggled::False })
            );
            check.click();
            harness.run_steps(3);
            let asked = able.then_some(Action::OpenAtSignIn(true));
            assert_eq!(harness.state().actions, Vec::from_iter(asked));
        }
    }

    #[test]
    fn says_what_is_wrong_with_the_service() {
        let mut harness = stage(Fake::default());
        for (service, elevated, told, button, action) in [
            (
                Service::Silent,
                true,
                "no responde",
                "Iniciarlo de nuevo",
                Action::Service(true),
            ),
            (
                Service::Other,
                true,
                "otra versión",
                "Actualizar el servicio",
                Action::Service(true),
            ),
            (
                Service::Other,
                false,
                "otra versión",
                "Reiniciar como administrador",
                Action::Elevate,
            ),
        ] {
            let stage = harness.state_mut();
            (stage.window.service, stage.window.elevated) = (service, elevated);
            stage.actions.clear();
            harness.run_steps(3);
            harness.get_by_label_contains(told);
            harness.get_by_label(button).click();
            harness.run_steps(3);
            assert_eq!(harness.state().actions, [action]);
        }
        harness.state_mut().window.service = Service::Moving;
        harness.run_steps(3);
        harness.get_by_label_contains("Cambiando el servicio");
        assert!(
            harness
                .query_by_label("Reiniciar como administrador")
                .is_none()
        );
    }

    #[test]
    fn with_the_service_and_without_administrator_it_only_looks() {
        let mut harness = stage(Fake::default());
        let window = &mut harness.state_mut().window;
        (window.service, window.elevated) = (Service::On, false);
        harness.state_mut().fake.no_history = true;
        harness.get_by_label_contains("Consumo").click();
        harness.run_steps(4);
        assert!(
            harness
                .get_by_label("Cuota…")
                .accesskit_node()
                .is_disabled()
        );
        harness.get_by_label_contains("Historial").click();
        harness.run_steps(4);
        harness.get_by_label_contains("Para ver el historial hacen falta");
        assert!(harness.query_by_label("Exportar a CSV").is_none());
        harness.get_by_label("Reiniciar como administrador").click();
        harness.run_steps(3);
        assert_eq!(harness.state().actions, [Action::Elevate]);
    }

    #[test]
    fn the_window_keeps_what_it_knew_and_does_not_ask_about_packets() {
        let mut harness = stage(Fake::default());
        harness.get_by_label("Vigilancia completa");
        let fake = &mut harness.state_mut().fake;
        assert!(!fake.asked.contains(&Command::CaptureStatus), "not in view");
        let error = Event::Error {
            code: ErrorCode::Unavailable,
            message: String::new(),
        };
        assert_eq!(super::status(vec![error]), None);
    }

    #[test]
    fn says_how_the_export_went() {
        let mut harness = stage(Fake::default());
        let query = harness.state().fake.last_query().clone();
        let folder = tempfile::tempdir().unwrap();
        let good = folder.path().join("José.csv");
        let failed = "No se pudo guardar el fichero";
        let csv = Event::Csv {
            text: "nombre\n".into(),
            rows: 600,
        };
        let error = Event::Error {
            code: ErrorCode::Io,
            message: String::new(),
        };
        std::fs::write(&good, "the one there was").unwrap();
        let mut before = std::fs::File::open(&good).unwrap();
        for (answer, path, told) in [
            (csv.clone(), good.clone(), "600 filas exportadas"),
            (csv, folder.path().join("missing").join("a.csv"), failed),
            (error, good.clone(), failed),
        ] {
            let Stage { window, fake, .. } = harness.state_mut();
            fake.asked.clear();
            let mut ask = |command| {
                fake.ask(command);
                vec![answer.clone()]
            };
            let path = path.to_string_lossy().into_owned();
            window.export(&mut ask, query.clone(), path, ';', Lang::Es);
            let command = Command::ExportCsv {
                query: query.clone(),
                separator: ';',
            };
            assert_eq!(fake.asked, [command]);
            harness.run_steps(2);
            harness.get_by_label_contains(told);
        }
        assert_eq!(std::fs::read_to_string(good).unwrap(), "nombre\n");
        // If it could not be finished, the one there was would still be whole.
        let mut text = String::new();
        std::io::Read::read_to_string(&mut before, &mut text).unwrap();
        assert_eq!(text, "the one there was");
    }
}
