//! The packets tab: what is being captured, and what the chosen packet says.

use std::{ops::Range, path::Path};

use controller_protocol::{
    CaptureAdapter, CaptureCommand, CaptureFile, CaptureMeans, CaptureStatus, Command, Event, Keep,
    PacketLayer, Short, Traffic,
};
use eframe::egui::{
    Align, Button, CentralPanel, Checkbox, Color32, ComboBox, FontId, Frame, Id, Label, Layout,
    Margin, Modal, Panel, Pos2, RichText, Role, ScrollArea, TextEdit, Ui, WidgetInfo,
    text::{LayoutJob, TextFormat},
};

use crate::{
    format,
    look::{MARKS, palette},
    poll::Poll,
    table::{Ask, Table},
    talk::Talk,
    texts::{Lang, Texts},
    timeline::Timeline,
    window::Action,
};

const EVERY: f64 = 0.5;
/// How wide the name of a conversation can be.
const TAG: f32 = 240.0;
/// How many letters of the name of a file are shown.
const NAME: usize = 34;
/// How much a long capture can take on disk, in GB.
const MOST: [u64; 3] = [1, 5, 20];
/// How many bytes go in each line.
pub const LINE: usize = 16;
pub const FONT: FontId = FontId::monospace(13.0);

pub struct Packets {
    status: Poll<(), CaptureStatus>,
    /// The adapter chosen in the list.
    adapter: Option<String>,
    shown: Option<Shown>,
    /// The conversation that is followed, and what it is called.
    talk: Option<(Talk, String)>,
    /// What is said in it is in view, and not the chosen packet.
    talking: bool,
    /// The chart above the list, if it was asked for.
    pub timeline: Option<Timeline>,
    /// The searches that color what they find. Each one keeps its place, and so its color, when
    /// another is removed. Empty: free. They are not remembered: they may say where one goes.
    pub marks: [String; MARKS],
    /// They are being saved, and it takes long.
    pub saving: bool,
    /// What waits for the answer to whether to lose so many that are not saved.
    losing: Option<(Action, u32)>,
    /// What is let through when capturing. Empty: everything.
    pub only: String,
    /// The folder for what no longer fits in memory, and how many GB. `None`: it is lost.
    pub folder: Option<String>,
    most: u64,
}

struct Shown {
    id: u64,
    /// `None`: it is no longer kept.
    content: Option<(Vec<u8>, Vec<PacketLayer>)>,
    /// The bytes of what was pointed at, and whether they, or what they say, are still to be
    /// brought into view.
    picked: Range<usize>,
    bring: bool,
    seek: bool,
}

fn status(event: Option<Event>) -> Option<CaptureStatus> {
    match event? {
        Event::Capture(status) => Some(status),
        _ => None,
    }
}

impl Packets {
    pub fn new() -> Self {
        Self {
            status: Poll::new(EVERY),
            adapter: None,
            shown: None,
            talk: None,
            talking: false,
            timeline: None,
            marks: Default::default(),
            saving: false,
            losing: None,
            only: String::new(),
            folder: None,
            most: 5,
        }
    }

    pub fn refresh(&mut self, now: f64, ask: Ask) {
        self.status
            .refresh((), now, |()| status(ask(Command::CaptureStatus).pop()));
    }

    #[cfg(test)]
    pub fn picked(&self) -> Option<Range<usize>> {
        Some(self.shown.as_ref()?.picked.clone())
    }

    /// It is capturing: reading a file is not.
    pub fn running(&self) -> bool {
        let capturing = |status: &CaptureStatus| status.running && status.file.is_none();
        self.status.value().is_some_and(capturing)
    }

    pub fn follow(&mut self, id: u32, name: String, table: &mut Table) {
        self.talk = Some((Talk::new(id), name));
        self.talking = true;
        table.change(Some(Traffic::Conversation(id)), false);
        table.take_focus();
    }

    /// Packets one by one, or what they add up to.
    pub fn choose(&mut self, traffic: Option<Traffic>, table: &mut Table) {
        if table.traffic != traffic {
            self.talk = None;
            table.change(traffic, self.running());
        }
    }

    /// Other packets, or none, are in the place of those there were. With `follow`, more come.
    pub fn replaced(&mut self, table: &mut Table, follow: bool) {
        (self.shown, self.talk) = (None, None);
        // So it is asked for in the next frame.
        self.status = Poll::new(EVERY);
        table.change(table.traffic.filter(|_| !table.arriving()), follow);
    }

    /// Which rows there are.
    pub fn choices(&mut self, ui: &mut Ui, table: &mut Table, t: &'static Texts) {
        ui.spacing_mut().item_spacing.x = 4.0;
        for (traffic, name) in [
            (None, t.packets),
            (Some(Traffic::Conversations), t.traffic_conversations),
            (Some(Traffic::Applications), t.traffic_programs),
            (Some(Traffic::Protocols), t.traffic_protocols),
        ] {
            // Those of a single conversation are packets too.
            let on = table.traffic.filter(|_| !table.arriving()) == traffic;
            if ui.selectable_label(on, name).clicked() {
                self.choose(traffic, table);
            }
        }
        let Some((_, name)) = &self.talk else {
            return;
        };
        let help = t.talk_leave.replace("{name}", name);
        let left = ui.scope(|ui| {
            ui.set_max_width(TAG.min(ui.available_width()));
            let tag = ui.add(Button::new(format!("×  {name}")).truncate());
            tag.widget_info(|| WidgetInfo::labeled(Role::Button, true, &help));
            tag.on_hover_text(&help).clicked()
        });
        if left.inner {
            self.choose(None, table);
        }
    }

    /// There is room for another mark.
    pub fn free(&self) -> bool {
        self.marks.iter().any(String::is_empty)
    }

    pub fn mark(&mut self, search: &str) {
        let search = search.trim();
        if self.marks.iter().any(|mark| mark == search) {
            return;
        }
        if let Some(free) = self.marks.iter_mut().find(|mark| mark.is_empty()) {
            *free = search.into();
        }
    }

    /// What is marked. Says whether what was asked for is nowhere in the list.
    pub fn marks(
        &mut self,
        ui: &mut Ui,
        ask: Ask,
        table: &mut Table,
        filter: &str,
        lang: Lang,
    ) -> bool {
        let (t, colors) = (lang.t(), palette(ui));
        let mut nowhere = false;
        // They take a single line, however long they are: below there are rows to leave room for.
        let widest = (ui.available_width() / MARKS as f32 - 44.0).min(TAG);
        ui.spacing_mut().item_spacing.x = 4.0;
        for (n, mark) in self.marks.iter_mut().enumerate() {
            if mark.is_empty() {
                continue;
            }
            let go = t.mark_next.replace("{search}", mark);
            let tag = ui.scope(|ui| {
                ui.set_max_width(widest);
                let text = format!("{}   {mark}", n + 1);
                ui.add(Button::new(text).fill(colors.marks[n]).truncate())
            });
            let tag = tag.inner.on_hover_text(&go);
            tag.widget_info(|| WidgetInfo::labeled(Role::Button, true, &go));
            if tag.clicked() {
                let query = table.query(filter, 0, 0, lang);
                let after = table.selected().last().and_then(|id| id.parse().ok());
                let mark = mark.clone();
                match ask(Command::Next { query, mark, after }).pop() {
                    Some(Event::Next { row: Some(row) }) => table.jump(row as usize),
                    _ => nowhere = true,
                }
            }
            let leave = t.mark_leave.replace("{search}", mark);
            let left = ui.button("×").on_hover_text(&leave);
            left.widget_info(|| WidgetInfo::labeled(Role::Button, true, &leave));
            if left.clicked() {
                mark.clear();
            }
            ui.add_space(8.0);
        }
        nowhere
    }

    /// The strip above the list.
    pub fn bar(&mut self, ui: &mut Ui, ask: Ask, table: &mut Table, lang: Lang) -> Option<Action> {
        let t = lang.t();
        let mut action = None;
        let status = self.status.value()?.clone();
        let some = status.packets > 0;
        let mut order = None;
        let mut site = false;
        match status.means {
            CaptureMeans::Npcap => (order, action) = self.source(ui, &status, t),
            CaptureMeans::Windows => {
                (order, action) = self.source(ui, &status, t);
                let limits = ui.link(RichText::new(t.capture_native).underline());
                site = limits.on_hover_text(t.capture_native_help).clicked();
            }
            CaptureMeans::Elevate | CaptureMeans::Nothing if status.file.is_some() => {}
            CaptureMeans::Elevate => {
                ui.add(Label::new(t.capture_elevate).wrap());
                if ui.button(t.relaunch).clicked() {
                    action = Some(Action::Elevate);
                }
                site = ui.button(t.capture_site).clicked();
            }
            CaptureMeans::Nothing => {
                ui.add(Label::new(t.capture_missing).wrap());
                site = ui.button(t.capture_site).clicked();
            }
        }
        if site {
            action = Some(Action::Site(t.capture_url.into()));
        }
        let open = ui.add_enabled(!status.running, Button::new(t.capture_open));
        if open.on_hover_text(t.capture_open_help).clicked() {
            action = Some(Action::OpenPackets);
        }
        let reading = status.running && status.file.is_some();
        let text = match self.saving {
            true => t.capture_saving,
            false => t.capture_save,
        };
        let ready = some && !reading && !status.stopping && !self.saving;
        let save = ui.add_enabled(ready, Button::new(text));
        if save.on_hover_text(t.capture_save_help).clicked() {
            action = Some(Action::SavePackets);
        }
        let clear = ui.add_enabled(some && !status.stopping, Button::new(t.capture_clear));
        if clear.clicked() {
            order = Some(CaptureCommand::Clear);
        }
        action = action.or(about(ui, &status, lang));
        if let Some(order) = order {
            // Capturing after opening a file starts afresh.
            if order == CaptureCommand::Clear
                || matches!(order, CaptureCommand::Start { .. }) && status.file.is_some()
            {
                let more = self.running() || order != CaptureCommand::Clear;
                self.replaced(table, more);
            }
            // So it shows in the next frame.
            self.status = Poll::new(EVERY);
            let answer = self::status(ask(Command::Capture(order)).pop());
            self.status
                .refresh((), ui.input(|input| input.time), |()| answer);
        }
        action
    }

    /// Holds back what would lose packets that have not been saved, until `confirm` lets it go.
    pub fn keep(&mut self, action: Option<Action>, ask: Ask) -> Option<Action> {
        let action = action?;
        let loses = matches!(
            action,
            Action::OpenPackets
                | Action::Elevate
                | Action::Service(_)
                | Action::Install(_)
                | Action::Remove(_)
                | Action::Reopen
                | Action::Quit
        );
        // Without having been here there are none, and what is known may be from before saving.
        if loses
            && self.status.value().is_some()
            && let Some(now) = status(ask(Command::CaptureStatus).pop())
            && now.unsaved
        {
            self.losing = Some((action, now.packets));
            return None;
        }
        Some(action)
    }

    /// Before losing what has not been saved.
    pub fn confirm(&mut self, ui: &Ui, t: &'static Texts) -> Option<Action> {
        let count = self.losing.as_ref()?.1;
        let frame = Frame::popup(ui.style()).inner_margin(16);
        let modal = Modal::new(Id::unique("lose packets")).frame(frame);
        let modal = modal.show(ui.ctx(), |ui| {
            ui.set_width(360.0);
            ui.spacing_mut().item_spacing.y = 8.0;
            ui.label(RichText::new(t.capture_lose_title).size(16.0));
            let text = t.capture_lose.replace("{count}", &count.to_string());
            ui.add(Label::new(text).wrap());
            ui.horizontal(|ui| {
                let go_on = ui.button(t.capture_lose_anyway).clicked();
                let cancel = ui.button(t.cancel);
                if ui.memory(|memory| memory.focused().is_none()) {
                    cancel.request_focus();
                }
                (go_on, cancel.clicked())
            })
            .inner
        });
        let (go_on, cancel) = modal.inner;
        let answered = modal.should_close() || go_on || cancel;
        let (action, _) = self.losing.take_if(|_| answered)?;
        go_on.then_some(action)
    }

    /// Where to listen, and whether it does.
    fn source(
        &mut self,
        ui: &mut Ui,
        status: &CaptureStatus,
        t: &'static Texts,
    ) -> (Option<CaptureCommand>, Option<Action>) {
        let usual = |id: &String| status.adapters.iter().any(|adapter| adapter.id == *id);
        let way_out = || status.adapters.iter().find(|adapter| adapter.default_route);
        let mut adapter = self
            .adapter
            .clone()
            .or(status.adapter.clone())
            .filter(usual);
        adapter = adapter.or_else(|| Some(way_out().or(status.adapters.first())?.id.clone()));
        let before = adapter.clone();
        let current = status.adapters.iter();
        let current = current
            .clone()
            .find(|one| Some(&one.id) == adapter.as_ref());
        ui.add_enabled_ui(!status.running, |ui| {
            let text = current.map_or(String::new(), |current| name(current, t));
            let list = ComboBox::from_id_salt("adapter").width(280.0).truncate();
            let list = list.selected_text(text).show_ui(ui, |ui| {
                for one in &status.adapters {
                    ui.selectable_value(&mut adapter, Some(one.id.clone()), name(one, t));
                }
            });
            ui.ctx()
                .accesskit_node_builder(list.response.id, |node| node.set_label(t.capture_adapter));
        });
        if adapter != before {
            self.adapter.clone_from(&adapter);
        }

        // It is Npcap that understands it.
        let filters = status.means == CaptureMeans::Npcap;
        if filters {
            ui.add_enabled_ui(!status.running, |ui| self.filter(ui, t));
        }
        let pick = ui.add_enabled_ui(!status.running, |ui| self.disk(ui, t));
        let pick = pick.inner.then_some(Action::CaptureFolder);

        let text = match status.running {
            true if status.stopping => t.capture_stopping,
            true => t.capture_stop,
            false => t.capture_start,
        };
        let ready = adapter.is_some() && !status.stopping;
        let button = ui.add_enabled(ready, Button::new(text));
        if !button.on_hover_text(t.capture_help).clicked() {
            return (None, pick);
        }
        let order = match (status.running, adapter) {
            (false, Some(adapter)) => CaptureCommand::Start {
                adapter,
                filter: match filters {
                    true => self.only.trim().into(),
                    false => String::new(),
                },
                keep: self.folder.as_ref().map(|folder| {
                    let start = Path::new(folder).join(controller_win::clock::stamp());
                    Keep {
                        start: start.to_string_lossy().into_owned(),
                        most_bytes: self.most << 30,
                    }
                }),
            },
            _ => CaptureCommand::Stop,
        };
        (Some(order), pick)
    }

    /// Whether what no longer fits goes to disk, and where. `true`: the folder has to be chosen.
    fn disk(&mut self, ui: &mut Ui, t: &'static Texts) -> bool {
        let mut on = self.folder.is_some();
        let mut pick = false;
        let keep = ui.add(Checkbox::new(&mut on, t.capture_disk));
        let keep = keep.on_hover_text(t.capture_disk_help);
        if keep.on_disabled_hover_text(t.capture_disk_help).changed() {
            // It is on once there is a folder.
            pick = on;
            self.folder = None;
        }
        if let Some(folder) = &self.folder {
            let size = |most: u64| t.capture_disk_most.replace("{most}", &most.to_string());
            let menu = ui.menu_button(format!("{} ▾", size(self.most)), |ui| {
                for most in MOST {
                    ui.selectable_value(&mut self.most, most, size(most));
                }
                ui.separator();
                pick = ui
                    .button(t.capture_disk_folder)
                    .on_hover_text(folder)
                    .clicked();
            });
            menu.response.on_hover_text(folder);
        }
        pick
    }

    /// What to let through, and examples of how it is written.
    fn filter(&mut self, ui: &mut Ui, t: &'static Texts) {
        ui.spacing_mut().item_spacing.x = 2.0;
        let only = TextEdit::singleline(&mut self.only).hint_text(t.capture_only);
        let only = ui.add(only.desired_width(170.0));
        only.widget_info(|| {
            let mut info = WidgetInfo::labeled(Role::TextInput, ui.is_enabled(), t.capture_only);
            info.current_text_value = Some(self.only.clone());
            info
        });
        only.on_hover_text(t.capture_only_help)
            .on_disabled_hover_text(t.capture_only_help);
        let examples = ui.menu_button("▾", |ui| {
            for (name, filter) in [
                (t.capture_only_all, ""),
                (t.capture_only_web, "port 80 or port 443"),
                (t.capture_only_names, "port 53"),
                (t.capture_only_address, "host 192.168.1.1"),
                (t.capture_only_port, "port 8080"),
            ] {
                if ui.button(name).on_hover_text(filter).clicked() {
                    self.only = filter.into();
                }
            }
        });
        let examples = examples.response;
        examples.widget_info(|| WidgetInfo::labeled(Role::Button, true, t.capture_only_examples));
        examples.on_hover_text(t.capture_only_examples);
    }

    /// What the chosen one says, and its bytes, or what the whole conversation says.
    pub fn content(&mut self, ui: &mut Ui, ask: Ask, id: Option<u64>, lang: Lang) {
        let t = lang.t();
        if let Some((talk, _)) = &mut self.talk {
            let captured = self.status.value();
            let captured = captured.map_or(0, |status| {
                status.discarded + u64::from(status.packets) // it also changes when it is full
            });
            talk.refresh(captured, ui.input(|input| input.time), &mut *ask);
            let row = Frame::new().inner_margin(Margin::symmetric(12, 4));
            Panel::top("said").frame(row).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.talking, true, t.talk);
                    ui.selectable_value(&mut self.talking, false, t.talk_packet);
                    if self.talking {
                        let right = Layout::right_to_left(Align::Center);
                        ui.with_layout(right, |ui| talk.bar(ui, lang));
                    }
                });
            });
            if self.talking {
                let inside = Frame::new().inner_margin(Margin::symmetric(12, 6));
                CentralPanel::default()
                    .frame(inside)
                    .show(ui, |ui| talk.show(ui, lang));
                return;
            }
        }
        if let Some(id) = id
            && self.shown.as_ref().is_none_or(|shown| shown.id != id)
        {
            let content = match ask(Command::Packet { id }).pop() {
                Some(Event::Packet { data, layers, .. }) => Some((data, layers)),
                _ => None,
            };
            self.shown = Some(Shown {
                id,
                content,
                picked: 0..0,
                bring: true,
                seek: false,
            });
        }
        let inside = Frame::new().inner_margin(Margin::symmetric(12, 6));
        let none = |ui: &mut Ui, text: &str| {
            inside.show(ui, |ui| {
                ui.add(Label::new(RichText::new(text).color(palette(ui).quiet)).wrap());
                ui.take_available_space(); // so the panel keeps its height
            });
        };
        let Some(shown) = self.shown.as_mut().filter(|_| id.is_some()) else {
            return none(ui, t.packet_none);
        };
        let Some((data, layers)) = &shown.content else {
            return none(ui, t.packet_gone);
        };
        let picked = Panel::right("bytes")
            .resizable(false)
            .exact_size((ui.available_width() * 0.6).min(556.0))
            .frame(inside)
            .show(ui, |ui| {
                let (picked, bring) = (&shown.picked, &mut shown.bring);
                bytes(ui, data, layers, picked, bring, lang)
            });
        if let Some(picked) = picked.inner {
            shown.picked = picked;
            shown.seek = true;
        }
        CentralPanel::default().frame(inside).show(ui, |ui| {
            ScrollArea::vertical()
                .id_salt(("layers", shown.id))
                .auto_shrink(false)
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    ui.spacing_mut().interact_size.y = 0.0;
                    ui.spacing_mut().button_padding.y = 1.0;
                    if let Some(picked) = tree(ui, layers, &shown.picked, &mut shown.seek, lang) {
                        shown.picked = picked;
                        shown.bring = true;
                    }
                });
        });
    }
}

/// What there is, and what is missing.
fn about(ui: &mut Ui, status: &CaptureStatus, lang: Lang) -> Option<Action> {
    let t = lang.t();
    let quiet = palette(ui).quiet;
    let count = |text: &str, count: u64| text.replace("{count}", &count.to_string());
    let packets = count(t.capture_count, status.packets.into());
    let lost = |ui: &mut Ui| {
        if status.missed > 0 {
            let missed = ui.label(count(t.capture_missed, status.missed));
            missed.on_hover_text(t.capture_missed_help);
        }
    };
    if let Some(file) = &status.file {
        let CaptureFile {
            path,
            short,
            before,
            after,
        } = &**file;
        let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
        let name = match name.char_indices().nth(NAME) {
            Some((end, _)) => format!("{}…", &name[..end]),
            None => name.into(),
        };
        ui.colored_label(quiet, name).on_hover_text(path);
        let mut other = None;
        if before.is_some() || after.is_some() {
            for (part, text) in [(before, t.capture_before), (after, t.capture_after)] {
                let there = part.is_some() && !status.running;
                if ui.add_enabled(there, Button::new(text)).clicked() {
                    other = part.clone().map(Action::OpenPart);
                }
            }
        }
        ui.colored_label(quiet, packets);
        lost(ui);
        if status.disk.as_ref().is_some_and(|disk| disk.gone) {
            let gone = ui.colored_label(quiet, t.capture_disk_gone);
            gone.on_hover_text(t.capture_disk_gone_help);
        }
        let (text, help) = match short {
            _ if status.running => (t.capture_reading, None),
            None => return other,
            Some(Short::Beginning) => (t.capture_beginning, Some(t.capture_beginning_help)),
            Some(Short::Damaged) => (t.capture_damaged, Some(t.capture_damaged_help)),
        };
        let text = ui.label(text);
        if let Some(help) = help {
            text.on_hover_text(help);
        }
        return other;
    }
    ui.colored_label(quiet, packets);
    lost(ui);
    let disk = status.disk.as_ref();
    let writes = status.running && disk.is_some_and(|disk| disk.problem.is_none());
    if let Some(disk) = disk {
        if writes {
            let size = format::bytes(Some(disk.bytes), lang);
            let size = ui.colored_label(quiet, t.capture_disk_size.replace("{size}", &size));
            size.on_hover_text(match disk.gone {
                true => t.capture_disk_gone_help,
                false => t.capture_disk_size_help,
            });
        } else if let Some(why) = &disk.problem {
            let text = match disk.full {
                true => t.capture_disk_full.into(),
                false => t.capture_disk_failed.replace("{why}", why),
            };
            ui.add(Label::new(text).truncate());
        }
    }
    if status.discarded > 0 && !writes {
        let gone = ui.colored_label(quiet, count(t.capture_discarded, status.discarded));
        gone.on_hover_text(t.capture_discarded_help);
    }
    if let Some(why) = &status.problem {
        let text = match () {
            () if status.bad_filter => t.capture_bad_filter,
            () if status.busy => t.capture_busy,
            () => t.capture_failed,
        };
        ui.add(Label::new(text.replace("{why}", why)).truncate());
    }
    None
}

fn name(adapter: &CaptureAdapter, t: &'static Texts) -> String {
    match &adapter.name {
        None => t.capture_machine.into(),
        Some(name) if adapter.default_route => format!("{name} ({})", t.capture_way_out),
        Some(name) => name.clone(),
    }
}

/// The bytes of what was pressed.
fn tree(
    ui: &mut Ui,
    layers: &[PacketLayer],
    picked: &Range<usize>,
    seek: &mut bool,
    lang: Lang,
) -> Option<Range<usize>> {
    let mut pressed = None;
    let mut line = |ui: &mut Ui, text: RichText, start: u32, end: u32| {
        let at = start as usize..end as usize;
        let chosen = *picked == at && !at.is_empty();
        let shown = ui.add(Button::selectable(chosen, text).wrap());
        if chosen && std::mem::take(seek) {
            shown.scroll_to_me(None);
        }
        if shown.clicked() {
            pressed = Some(at);
        }
    };
    for layer in layers {
        let name = RichText::new(word(&layer.name, lang)).strong();
        line(ui, name, layer.start, layer.end);
        ui.indent(layer.start, |ui| {
            for field in &layer.fields {
                let text = format!("{}: {}", word(&field.name, lang), field.value);
                line(ui, text.into(), field.start, field.end);
            }
        });
    }
    pressed
}

/// What a byte is part of: the smallest thing that has it, and which bytes it takes. A layer only if
/// none of its fields does.
fn part(layers: &[PacketLayer], byte: usize, lang: Lang) -> Option<(String, Range<usize>)> {
    let fields = layers.iter().flat_map(|layer| &layer.fields);
    let fields = fields.map(|field| (&field.name, Some(&field.value), field.start, field.end));
    let layers = layers.iter();
    let layers = layers.map(|layer| (&layer.name, None, layer.start, layer.end));
    let having = fields.chain(layers);
    let having =
        having.map(|(name, value, start, end)| (name, value, start as usize..end as usize));
    let having = having.filter(|(.., at)| at.contains(&byte));
    let (name, value, at) = having.min_by_key(|(.., at)| at.len())?;
    let name = word(name, lang);
    let text = value.map_or(name.into(), |value| format!("{name}: {value}"));
    Some((text, at))
}

/// Which byte of a line of `dump` is in that column, as a number or as text.
fn byte_in(column: usize) -> Option<usize> {
    let half = 3 * LINE / 2;
    match column.checked_sub(6)? {
        // The gap after each one is also its own.
        at if at <= half => Some((at / 3).min(LINE / 2 - 1)),
        at if at <= 2 * half => Some((at - 1) / 3),
        at => at.checked_sub(2 * half + 2).filter(|at| *at < LINE),
    }
}

/// Returns which bytes were chosen by pressing one. None of them, if it is not part of anything.
fn bytes(
    ui: &mut Ui,
    data: &[u8],
    layers: &[PacketLayer],
    picked: &Range<usize>,
    bring: &mut bool,
    lang: Lang,
) -> Option<Range<usize>> {
    let (height, wide) =
        ui.fonts_mut(|fonts| (fonts.row_height(&FONT), fonts.glyph_width(&FONT, '0')));
    let mut pressed = None;
    ui.spacing_mut().item_spacing.y = 0.0;
    let mut area = ScrollArea::both().id_salt("bytes").auto_shrink(false);
    if std::mem::take(bring) {
        let above = (picked.start / LINE).saturating_sub(2);
        area = area.vertical_scroll_offset(above as f32 * height);
    }
    area.show_rows(ui, height, data.len().div_ceil(LINE), |ui, rows| {
        for row in rows {
            let job = dump(ui, data, row * LINE, picked, palette(ui).ink);
            let line = ui.add(Label::new(job).extend());
            let column = |at: Pos2| ((at.x - line.rect.left()) / wide) as usize;
            let byte = |at: Pos2| Some(row * LINE + byte_in(column(at))?);
            let byte = |at| byte(at).filter(|byte| *byte < data.len());
            if line.clicked()
                && let Some(byte) = line.interact_pointer_pos().and_then(byte)
            {
                pressed = Some(part(layers, byte, lang).map_or(0..0, |(_, at)| at));
            }
            let over = line.hover_pos().and_then(byte);
            if let Some((what, _)) = over.and_then(|byte| part(layers, byte, lang)) {
                line.on_hover_text_at_pointer(what);
            }
        }
    });
    pressed
}

/// Where it is, the bytes and the same as text.
pub fn dump(ui: &Ui, data: &[u8], start: usize, picked: &Range<usize>, ink: Color32) -> LayoutJob {
    let colors = palette(ui);
    let mut job = LayoutJob::default();
    let plain = |color| TextFormat::simple(FONT, color);
    let format = |at: usize| TextFormat {
        background: match picked.contains(&at) {
            true => colors.pick,
            false => Color32::TRANSPARENT,
        },
        ..plain(ink)
    };
    job.append(&format!("{start:04x}  "), 0.0, plain(colors.quiet));
    for at in start..start + LINE {
        match data.get(at) {
            Some(byte) => job.append(&format!("{byte:02x}"), 0.0, format(at)),
            None => job.append("  ", 0.0, plain(colors.ink)),
        }
        // Between two that are pointed at, also the gap.
        let gap = if at % LINE == LINE / 2 - 1 { "  " } else { " " };
        let joined = picked.contains(&at) && picked.contains(&(at + 1)) && at + 1 < start + LINE;
        let format = if joined {
            format(at)
        } else {
            plain(colors.ink)
        };
        job.append(gap, 0.0, format);
    }
    job.append(" ", 0.0, plain(colors.ink));
    for (at, byte) in data.iter().enumerate().skip(start).take(LINE) {
        let seen = match byte {
            0x20..0x7f => char::from(*byte),
            _ => '·',
        };
        job.append(&seen.to_string(), 0.0, format(at));
    }
    job
}

/// The names of the fields come from the engine in English. Those of the protocols, and the ones
/// that are said the same way, stay.
fn word(name: &str, lang: Lang) -> &str {
    if lang == Lang::En {
        return name;
    }
    match name {
        "Acknowledgment" => "Confirmación",
        "Address" => "Dirección ofrecida",
        "Answer" => "Respuesta",
        "Application protocols" => "Protocolos de aplicación",
        "Cipher" => "Cifrado",
        "Code" => "Código",
        "Data" => "Datos",
        "Destination" => "Destino",
        "Destination ID" => "Identificador de destino",
        "Destination hardware" => "Tarjeta de destino",
        "Destination port" => "Puerto de destino",
        "First line" => "Primera línea",
        "Flags" => "Indicadores",
        "Fragment offset" => "Posición del fragmento",
        "Header" => "Cabecera",
        "Hop limit" => "Límite de saltos",
        "Host name" => "Nombre del equipo",
        "Identification" => "Identificación",
        "Length" => "Longitud",
        "Loopback" => "Este equipo",
        "Network" => "Red",
        "Operation" => "Operación",
        "Protocol" => "Protocolo",
        "Question" => "Pregunta",
        "Record" => "Registro",
        "Sequence" => "Secuencia",
        "Server name" => "Nombre del servidor",
        "Source" => "Origen",
        "Source ID" => "Identificador de origen",
        "Source hardware" => "Tarjeta de origen",
        "Source port" => "Puerto de origen",
        "Time to live" => "Saltos que le quedan",
        "Type" => "Tipo",
        "Version" => "Versión",
        "Versions" => "Versiones",
        "Window" => "Ventana",
        _ => name,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_byte_is_part_of_the_smallest_thing_that_has_it() {
        let field = |name: &str, value: &str, start, end| controller_protocol::PacketField {
            name: name.into(),
            value: value.into(),
            start,
            end,
        };
        let layer = |name: &str, start, end, fields| PacketLayer {
            name: name.into(),
            start,
            end,
            fields,
        };
        let layers = [
            layer(
                "IPv4",
                0,
                20,
                vec![
                    field("Flags", "DF", 6, 7),
                    field("Fragment offset", "0", 6, 8),
                ],
            ),
            layer(
                "TLS",
                20,
                60,
                vec![
                    field("Record", "Client hello", 20, 60),
                    field("Server name", "example.org", 30, 50),
                    // Read from what is encrypted, which has no place of its own.
                    field("Cipher", "x", 0, 0),
                ],
            ),
        ];
        let said = |byte| part(&layers, byte, Lang::En);
        for (byte, text, at) in [
            (6, "Flags: DF", 6..7),
            (7, "Fragment offset: 0", 6..8),
            (30, "Server name: example.org", 30..50),
            (49, "Server name: example.org", 30..50),
            // As large as its layer, and it says more.
            (50, "Record: Client hello", 20..60),
            (0, "IPv4", 0..20),
        ] {
            assert_eq!(said(byte), Some((text.into(), at)), "{byte}");
        }
        assert_eq!(said(60), None);
        assert_eq!(part(&layers, 6, Lang::Es).unwrap().1, 6..7);
    }

    #[test]
    fn each_column_has_its_byte() {
        let line = "0000  41 42 43 44 45 46 47 48  49 4a 4b 4c 4d 4e 4f 50  ABCDEFGHIJKLMNOP";
        for at in 0..LINE {
            let number = line.find(&format!("{:02x}", at + 0x41)).unwrap();
            let letter = line.find(char::from(at as u8 + 0x41)).unwrap();
            for column in [number, number + 1, number + 2, letter] {
                assert_eq!(byte_in(column), Some(at), "{column}");
            }
        }
        for column in [0, 3, 5, 55, line.len(), 500] {
            assert_eq!(byte_in(column), None, "{column}");
        }
    }

    /// If it were rounded, the last columns would be those of the byte next to them.
    #[test]
    fn every_column_is_as_wide_at_any_scale() {
        for scale in [1.0, 1.25, 1.5, 1.75, 2.0, 2.25] {
            let builder = egui_kittest::Harness::builder().with_pixels_per_point(scale);
            let harness = builder.build_ui(|ui| {
                crate::look::install(ui.ctx());
                let job = dump(ui, &[0, 0x41, 0xff].repeat(6), 0, &(0..0), Color32::BLACK);
                let letters = job.text.chars().count() as f32;
                let line = ui.add(Label::new(job).extend()).rect.width();
                let wide = ui.fonts_mut(|fonts| fonts.glyph_width(&FONT, '0'));
                ui.data_mut(|data| data.insert_temp(Id::unique("off"), line - letters * wide));
            });
            let off = harness
                .ctx
                .data(|data| data.get_temp::<f32>(Id::unique("off")));
            assert!(off.unwrap().abs() < 2.0, "{off:?} at {scale}");
        }
    }

    /// If the engine reads something new, its name also has to be said in Spanish.
    #[test]
    fn every_field_has_its_name_in_spanish() {
        let sources = [
            include_str!("../../controller-dissect/src/network.rs"),
            include_str!("../../controller-dissect/src/application.rs"),
        ];
        let mut names = Vec::new();
        for source in sources {
            for call in source.split("self.field(").skip(1) {
                let quoted = call.trim_start().strip_prefix('"');
                names.extend(quoted.and_then(|rest| rest.split('"').next()));
            }
        }
        assert!(names.len() > 40, "{}", names.len());
        for name in names
            .into_iter()
            .chain(["Destination ID", "Source ID", "Data"])
        {
            // The same in both.
            assert!(name == "Error" || word(name, Lang::Es) != name, "{name}");
        }
    }
}
