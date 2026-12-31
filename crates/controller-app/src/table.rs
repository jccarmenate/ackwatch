//! The table for every view: it only requests and paints the rows in view.

use std::{
    collections::BTreeSet,
    time::{SystemTime, UNIX_EPOCH},
};

use controller_protocol::{
    By, Column, Command, CustomRule, Decision, ErrorCode, Event, Past, ProcessKey, Query, Quota,
    Reach, RowState, Severity, Sort, Traffic, View, can_be_cut, is_vital,
};
use eframe::egui::{
    self, Align, Align2, Button, Color32, EventFilter, FontId, Id, Key, Layout, Modifiers, Popup,
    PopupKind, Pos2, Rect, Role, ScrollArea, Sense, SetOpenCommand, Stroke, StrokeKind, Ui,
    UiBuilder, WidgetInfo,
    accesskit::SortDirection,
    containers::menu::menu_style,
    pos2,
    text::{LayoutJob, TextFormat, TextWrapping},
    vec2,
};

use crate::{
    firewall::{Change, changes},
    format::UNKNOWN,
    history::Story,
    icons,
    look::{LIGHT_ROOM, LIGHT_SIZE, MARKS, Palette, palette},
    poll::Poll,
    settings::List,
    texts::Lang,
    views::{Cell, ColumnDef, Line, Page, Shape, Tie, Tone, page},
};

pub const EVERY: f64 = 0.25;
const ROW: f32 = 24.0;
const HEAD: f32 = 28.0;
const PAD: f32 = 8.0;
const ICON: f32 = 16.0;
/// Of a column.
const NARROWEST: f32 = 40.0;
const WIDEST: f32 = 1200.0;
/// Extra rows on each side.
const EXTRA: usize = 20;
const STEP: usize = 10;
/// Of the marks, in the order of their colors.
const NUMBERS: [&str; MARKS] = ["1", "2", "3"];
/// How many rows are selected at once with the keyboard.
// shortcut: with more rows it selects none; let the engine act on a search if it falls short.
const MOST: usize = 5_000;

/// Who the window talks to.
pub type Ask<'a> = &'a mut dyn FnMut(Command) -> Vec<Event>;

/// What was done with a row.
#[derive(Debug, Clone, PartialEq)]
pub enum Chosen {
    /// Its details were asked for.
    Open(ProcessKey),
    /// It is now the selected one.
    Follow(ProcessKey),
    Connections {
        name: String,
        pid: u32,
    },
    Packets {
        name: String,
        pid: u32,
    },
    Folder(String),
    Decide {
        programs: Vec<Program>,
        decision: Decision,
    },
    /// Its quota is to be changed. This is the one it has.
    Quota {
        name: String,
        quota: Option<Quota>,
    },
    /// Whether its usage is left out.
    Ignore {
        name: String,
        on: bool,
    },
    /// Not telling about these programs any more.
    Mute(Vec<String>),
    /// Taking these alerts out of the list.
    Remove(Vec<u64>),
    /// Going to the firewall's tab.
    Wall,
    /// Letting it connect for an hour.
    Pass {
        path: String,
        name: String,
    },
    /// Seeing only this conversation, and what is said in it.
    Talk {
        id: u32,
        name: String,
    },
    /// Opening this page.
    Site(String),
    /// Writing a rule, starting with this.
    Rule(CustomRule),
    /// Closing this connection of a program.
    Cut {
        name: String,
        tie: Tie,
    },
    /// Ending this process, which has these services.
    End {
        process: ProcessKey,
        name: String,
        services: Vec<String>,
    },
    /// In the firewall's tab, for every selected program.
    Change(Change),
    /// The panel with its details is no longer wanted.
    Close,
    /// Starting again with administrator.
    Elevate,
}

/// Which one it is, and what it is called.
#[derive(Debug, Clone, PartialEq)]
pub struct Program {
    pub path: String,
    pub name: String,
}

impl Program {
    /// Without the network, parts of Windows would stop working.
    pub fn is_vital(&self) -> bool {
        !can_be_cut(&self.path) || self.path.rsplit('\\').next().is_some_and(is_vital)
    }
}

/// Those of these rows, each one once, that are blocked without taking others with them.
pub fn programs<'a>(lines: impl Iterator<Item = &'a Line>) -> Vec<Program> {
    let mut all: Vec<Program> = Vec::new();
    for line in lines {
        if let Some(path) = line.path.clone().filter(|path| can_be_cut(path))
            && all.iter().all(|one| one.path != path)
        {
            let name = line.name.clone().unwrap_or_default();
            all.push(Program { path, name });
        }
    }
    all
}

/// The names in these rows, each one once.
pub fn names<'a>(lines: impl Iterator<Item = &'a Line>) -> Vec<String> {
    let names = lines.filter_map(|line| line.name.clone());
    names.collect::<BTreeSet<_>>().into_iter().collect()
}

/// The alerts that these rows are.
pub fn ids<'a>(lines: impl Iterator<Item = &'a Line>) -> Vec<u64> {
    let ids = lines.filter_map(|line| line.alert.as_ref());
    ids.map(|alert| alert.id).collect()
}

/// What a button does, and to how many if there are several.
pub fn counted(one: &str, some: &str, count: usize) -> String {
    match count {
        0 | 1 => one.into(),
        _ => some.replace("{count}", &count.to_string()),
    }
}

pub struct Table {
    view: View,
    /// Inside the detail: only what belongs to this process.
    process: Option<ProcessKey>,
    pub sort: Option<Sort>,
    pub list: List,
    /// Among the connections, only those that lead there.
    pub reach: Option<Reach>,
    /// Among the alerts, only these.
    pub severity: Option<Severity>,
    /// Of the history, which part.
    pub past: Option<Past>,
    /// Of the packets, which ones, or by what they are added up.
    pub traffic: Option<Traffic>,
    /// Searches that color the packets they find.
    pub marks: Vec<String>,
    /// Traffic is measured.
    pub measured: bool,
    /// There are lists with the place of each address.
    pub placed: bool,
    /// The firewall is on. In its own tab, it is enough that it can be told what to do.
    pub can_block: bool,
    /// Usage is being counted.
    pub can_limit: bool,
    /// It has administrator.
    pub can_cut: bool,
    /// What to say if, for want of permissions, there is nothing.
    pub missing: Option<&'static str>,
    elevate: bool,
    poll: Poll<(Query, Shape, Lang), Page>,
    top: f32,
    height: f32,
    scroll_to: Option<f32>,
    /// Among the packets: whether it is at the end, and whether it stays there as they come.
    at_end: bool,
    following: bool,
    /// How many times it has changed to other rows: each one scrolls from the start.
    turn: u32,
    /// Its row was opened, with a double click or Enter.
    entered: bool,
    /// The selected rows, as they were when they were selected: they may go out of view.
    selected: Vec<Line>,
    active: Option<Active>,
    /// Up to where they are being selected with Shift, from the active one.
    end: Option<usize>,
    /// Ctrl+A, or Delete, was pressed.
    all: bool,
    remove: bool,
    /// Among the alerts, what the selected ones were found with.
    looked: (String, Option<Severity>),
    /// The height there was for the table.
    room: f32,
    /// The last one said to be selected.
    followed: Option<String>,
    /// The row whose menu is open, and where. By then the row may be somewhere else.
    menu: Option<(Line, Pos2)>,
    focus: bool,
}

/// Row with the focus. `id` is missing until it has been loaded.
struct Active {
    index: usize,
    id: Option<String>,
    process: Option<ProcessKey>,
}

pub fn now_ms() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map_or(0, |now| now.as_millis() as u64)
}

fn copied(line: &Line) -> String {
    let cells: Vec<_> = line.cells.iter().map(Cell::plain).collect();
    // What the list of alerts does not show.
    let path = line.path.clone().filter(|_| line.alert.is_some());
    let cells: Vec<_> = cells.into_iter().chain(path).collect();
    cells.join("\t")
}

impl Table {
    pub fn new(view: View, process: Option<ProcessKey>) -> Self {
        Self {
            view,
            process,
            sort: None,
            list: List::All,
            reach: (view == View::Connections && process.is_none()).then_some(Reach::Internet),
            severity: None,
            past: None,
            traffic: None,
            marks: Vec::new(),
            measured: true,
            placed: false,
            can_block: false,
            can_limit: false,
            can_cut: false,
            missing: None,
            elevate: false,
            poll: Poll::new(EVERY),
            top: 0.0,
            height: 0.0,
            scroll_to: None,
            at_end: false,
            following: view == View::Packets,
            turn: 0,
            entered: false,
            selected: Vec::new(),
            active: None,
            end: None,
            all: false,
            remove: false,
            looked: (String::new(), None),
            room: 0.0,
            followed: None,
            menu: None,
            focus: false,
        }
    }

    fn shape(&self) -> Shape {
        Shape {
            view: self.view,
            nested: self.process.is_some(),
            measured: self.measured,
            placed: self.placed,
            by: self.past.map_or(By::Connection, |past| past.by),
            sums: self
                .traffic
                .filter(|by| !matches!(by, Traffic::Conversation(_))),
        }
    }

    /// How tall the header is. The alerts have none.
    fn head(&self) -> f32 {
        match self.view {
            View::Alerts => 0.0,
            _ => HEAD,
        }
    }

    /// Packets one by one, as they arrived.
    pub fn arriving(&self) -> bool {
        self.view == View::Packets && self.shape().sums.is_none()
    }

    /// Other rows. With `follow`, at the end, as they come.
    pub fn change(&mut self, traffic: Option<Traffic>, follow: bool) {
        *self = Self {
            traffic,
            following: follow,
            at_end: !follow,
            turn: self.turn + 1,
            sort: self.sort,
            can_block: self.can_block,
            placed: self.placed,
            ..Self::new(self.view, self.process)
        };
    }

    pub fn story(&self) -> Option<&Story> {
        self.poll.value()?.story.as_ref()
    }

    /// How many rows match, seen or not.
    pub fn total(&self) -> usize {
        self.poll.value().map_or(0, |page| page.total)
    }

    /// It cannot be searched like that.
    pub fn refused(&self) -> bool {
        self.poll.value().is_some_and(|page| page.refused.is_some())
    }

    /// There is nothing, and it is for want of permissions.
    pub fn blank(&self, filter: &str) -> bool {
        let nothing = |page: &Page| page.total == 0 && filter.trim().is_empty();
        self.missing.is_some() && self.poll.value().is_none_or(nothing)
    }

    /// The chosen one or, failing that, what matters first.
    fn order(&self) -> Option<Sort> {
        let shown = |sort: &Sort| {
            let columns = self.shape().columns();
            columns.iter().any(|column| column.id == sort.column)
        };
        let usual = match self.view {
            _ if self.process.is_some() => None,
            View::Packets if !self.arriving() => Some((Column::Total, true)),
            View::Processes if self.list == List::Tree => None,
            // By the speed of the moment the rows would not stop jumping.
            View::Processes if self.measured => Some((Column::Recent, true)),
            View::Processes => Some((Column::Connections, true)),
            View::Connections => Some((Column::Name, false)),
            // What can be reached from the network, first.
            View::Ports => Some((Column::Exposure, false)),
            View::Usage | View::History => Some((Column::Total, true)),
            View::Alerts => Some((Column::LastSeen, true)),
            View::Packets | View::Firewall | View::Network => None,
        };
        let usual = usual.map(|(column, desc)| Sort { column, desc });
        let own = self.sort.filter(|_| !self.arriving());
        own.filter(shown).or(usual)
    }

    pub fn query(&self, filter: &str, offset: u32, limit: u32, lang: Lang) -> Query {
        Query {
            view: self.view,
            filter: filter.into(),
            sort: self.order(),
            process: self.process,
            active: self.view == View::Processes && self.list == List::Network,
            reach: self.reach,
            severity: self.severity,
            past: self.past,
            traffic: self.traffic,
            marks: self.marks.clone(),
            spanish: lang == Lang::Es,
            offset,
            limit,
        }
    }

    /// The keys of the selected rows.
    pub fn selected(&self) -> impl Iterator<Item = &str> {
        self.selected.iter().map(|line| &*line.id)
    }

    /// The selected rows, as they are now if they are still loaded.
    pub fn lines(&self) -> impl Iterator<Item = &Line> {
        let page = self.poll.value();
        let latest = move |old| latest(page, old);
        self.selected.iter().map(latest)
    }

    /// None of them is selected any more. The arrows go on from where they were.
    pub fn clear(&mut self) {
        self.selected.clear();
    }

    /// The selected ones are no longer in the list. With `next`, the one below is selected.
    pub fn gone(&mut self, next: bool) {
        self.selected.clear();
        self.end = None;
        self.active = self.active.take().filter(|_| next).map(|row| Active {
            index: row.index,
            id: None,
            process: None,
        });
        self.poll.again();
        self.focus = true;
    }

    /// The rows have changed: they are asked for again without waiting.
    pub fn again(&mut self) {
        self.poll.again();
    }

    /// The row with the focus.
    pub fn current(&self) -> Option<&Line> {
        let active = self.active.as_ref()?;
        let line = line_at(self.poll.value()?, active.index)?;
        (active.id.as_ref() == Some(&line.id)).then_some(line)
    }

    /// It gets the keyboard on the next frame.
    pub fn take_focus(&mut self) {
        self.focus = true;
    }

    pub fn show(&mut self, ui: &mut Ui, ask: Ask, filter: &str, lang: Lang) -> Option<Chosen> {
        let id = ui
            .scope_id()
            .with(("table", self.view as u8, self.process.is_some(), self.turn));
        self.refresh(ui, &mut *ask, filter, lang);
        if std::mem::take(&mut self.focus) {
            ui.memory_mut(|memory| memory.request_focus(id));
        }
        let focused = ui.memory(|memory| memory.has_focus(id));
        let (mut opened, mut menu_key) = (None, false);
        if focused {
            let arrows = EventFilter {
                vertical_arrows: true,
                ..EventFilter::default()
            };
            ui.memory_mut(|memory| memory.set_focus_lock_filter(id, arrows));
            opened = self.keyboard(ui);
            if std::mem::take(&mut self.all) {
                self.select_all(&mut *ask, filter, lang);
            }
            menu_key = ui.input_mut(|input| {
                input.consume_key(Modifiers::NONE, Key::Menu)
                    || input.consume_key(Modifiers::SHIFT, Key::F10)
            });
        }

        // If something opens below, the row that was in view still is.
        let room = ui.available_height();
        let less = std::mem::replace(&mut self.room, room) - room;
        if less > 0.0
            && let Some(row) = &self.active
            && (self.top..self.top + self.height - self.head()).contains(&(row.index as f32 * ROW))
        {
            self.height -= less;
            self.reveal(row.index);
        }

        let mut area = ScrollArea::both().id_salt(id).auto_shrink(false);
        // While it is pressed, the row stays under the pointer.
        let pressed = ui.input(|input| input.pointer.any_down() || input.pointer.any_released());
        area = area.stick_to_bottom(self.following && !pressed);
        if let Some(top) = self.scroll_to.take() {
            area = area.vertical_scroll_offset(top);
        }
        let colors = palette(ui);
        let frame = ui.available_rect_before_wrap();
        ui.painter().rect_filled(frame, 0.0, colors.paper);
        let before = self.menu.take();
        let clicked = area.show_viewport(ui, |ui, visible| {
            self.top = visible.top();
            self.height = visible.height();
            let total = self.total();
            let end = visible.bottom() >= total as f32 * ROW + self.head() - 1.0;
            self.following |= end && !self.at_end && self.arriving();
            self.at_end = end;
            self.contents(ui, visible, id, focused, menu_key, filter, lang)
        });
        self.top = clicked.state.clamped_offset().y; // it may have moved to the end
        let new_menu = self.menu.is_some();
        self.menu = self.menu.take().or(before);
        let chosen = self.menu(ui, id, new_menu, menu_key, lang);
        let entered = std::mem::take(&mut self.entered) && !self.arriving();
        let talk = self.current().filter(|_| entered);
        let talk = talk.and_then(|line| line.talk.clone());
        let talk = talk.map(|(id, name)| Chosen::Talk { id, name });
        // What a packet says is already in view: its program is only asked for in the menu.
        let opened = opened
            .or(clicked.inner)
            .filter(|_| self.view != View::Packets);
        let opened = opened.map(Chosen::Open);
        let elevate = std::mem::take(&mut self.elevate).then_some(Chosen::Elevate);
        let ids = std::mem::take(&mut self.remove).then(|| ids(self.lines()));
        let remove = ids.filter(|ids| !ids.is_empty()).map(Chosen::Remove);
        let chosen = chosen.or(elevate).or(talk).or(remove);
        chosen.or(opened).or(self.follow())
    }

    /// Whether the selected row has changed.
    fn follow(&mut self) -> Option<Chosen> {
        let active = self.active.as_ref()?;
        if active.id.is_none() || active.id == self.followed {
            return None;
        }
        self.followed = active.id.clone();
        active.process.map(Chosen::Follow)
    }

    fn menu(&mut self, ui: &mut Ui, id: Id, new: bool, by_key: bool, lang: Lang) -> Option<Chosen> {
        let (line, at) = self.menu.clone()?;
        let popup = Popup::new(
            id.with(("menu", &line.id)),
            ui.ctx().clone(),
            at,
            ui.layer_id(),
        );
        let popup = popup
            .kind(PopupKind::Menu)
            .layout(Layout::top_down_justified(Align::Min))
            .style(menu_style)
            .open_memory(new.then_some(SetOpenCommand::Bool(true)));
        let t = lang.t();
        let mut chosen = None;
        let mut copy = false;
        let mut first = new && by_key;
        let mut item = |ui: &mut Ui, text: &str, enabled: bool| {
            let item = ui.add_enabled(enabled, Button::new(text));
            if std::mem::take(&mut first) {
                item.request_focus();
            }
            item
        };
        let shown = popup.show(|ui| {
            // Inside a process's detail, the rest is already there.
            let own = self.process.is_none();
            if let Some((id, name)) = line.talk.clone()
                && self.traffic != Some(Traffic::Conversation(id))
                && item(ui, t.talk_follow, true).clicked()
            {
                chosen = Some(Chosen::Talk { id, name });
            }
            if let (true, Some(process)) = (own, line.process) {
                if item(ui, t.menu_details, true).clicked() {
                    chosen = Some(Chosen::Open(process));
                }
                if let Some(name) = &line.name
                    && item(ui, t.menu_connections, true).clicked()
                {
                    chosen = Some(Chosen::Connections {
                        name: name.clone(),
                        pid: process.pid,
                    });
                }
                if let Some(name) = &line.name
                    && self.view != View::Packets
                    && item(ui, t.menu_packets, true).clicked()
                {
                    chosen = Some(Chosen::Packets {
                        name: name.clone(),
                        pid: process.pid,
                    });
                }
            }
            if self.view == View::Usage {
                let quota = item(ui, t.quota_menu, self.can_limit && !line.ignored);
                let why = match self.can_limit {
                    true => t.ignored,
                    false => t.quota_admin,
                };
                if quota.on_disabled_hover_text(why).clicked() {
                    chosen = Some(limit(&line));
                }
                let count = item(ui, count(&line, t), self.can_limit);
                let count = count.on_hover_text(t.ignore_help);
                if count.on_disabled_hover_text(t.quota_admin).clicked() {
                    chosen = Some(ignore(&line));
                }
            }
            if self.view == View::Alerts {
                let (names, ids) = (names(self.lines()), ids(self.lines()));
                let mute = counted(t.alert_mute, t.alert_mute_some, names.len());
                if !names.is_empty() && item(ui, &mute, true).clicked() {
                    chosen = Some(Chosen::Mute(names));
                }
                let remove = counted(t.alert_remove, t.alert_remove_some, ids.len());
                if item(ui, &remove, true).clicked() {
                    chosen = Some(Chosen::Remove(ids));
                }
            }
            if self.view == View::Firewall {
                for (text, help, change) in changes(t) {
                    let mut item = item(ui, text, self.can_block);
                    if let Some(help) = help {
                        item = item.on_hover_text(help);
                    }
                    if item.on_disabled_hover_text(t.fw_need_admin).clicked() {
                        chosen = Some(Chosen::Change(change));
                    }
                }
            }
            let path = line.path.as_ref().filter(|_| own);
            if let Some(path) = path
                && item(ui, t.menu_folder, true).clicked()
            {
                chosen = Some(Chosen::Folder(path.clone()));
            }
            // The only thing that tells anyone else about an address.
            for (text, page) in [
                (t.menu_check, "https://www.virustotal.com/gui/ip-address/"),
                (t.menu_owner, "https://bgp.he.net/ip/"),
            ] {
                if let Some(address) = &line.site
                    && item(ui, text, true)
                        .on_hover_text(t.menu_site_help)
                        .clicked()
                {
                    chosen = Some(Chosen::Site(format!("{page}{address}")));
                }
            }
            copy = item(ui, t.menu_copy, true).clicked();
            if path.is_some() && self.view != View::Firewall {
                let programs = programs(self.lines());
                let able = self.can_block && !programs.is_empty();
                let text = counted(t.menu_block, t.menu_block_some, programs.len());
                let why = match self.can_block {
                    true => t.alert_services,
                    false => t.menu_block_off,
                };
                let block = item(ui, &text, able);
                if block.on_disabled_hover_text(why).clicked() {
                    chosen = Some(Chosen::Decide {
                        programs,
                        decision: Decision::Block,
                    });
                }
            }
            if let Some(tie) = &line.tie {
                let cut = item(ui, t.menu_cut, tie.able && self.can_cut);
                let why = if tie.able { t.cut_admin } else { t.cut_unable };
                if cut.on_disabled_hover_text(why).clicked() {
                    chosen = Some(Chosen::Cut {
                        name: line.name.clone().unwrap_or(UNKNOWN.into()),
                        tie: tie.clone(),
                    });
                }
            }
            // A connection may be over and its process not.
            let views = [View::Processes, View::Connections, View::Ports];
            let over = self.view == View::Processes && line.state == RowState::Closed;
            if let (Some(process), Some(name)) = (line.process, &line.name)
                && own
                && views.contains(&self.view)
                && !over
                && item(ui, t.menu_end, true).clicked()
            {
                chosen = Some(Chosen::End {
                    process,
                    name: name.clone(),
                    services: line.services.clone(),
                });
            }
            if let Some(rule) = line.rule.as_ref().filter(|_| own) {
                let write = item(ui, t.menu_rule, self.can_block);
                if write.on_disabled_hover_text(t.menu_block_off).clicked() {
                    chosen = Some(Chosen::Rule(rule.clone()));
                }
            }
        });
        if copy {
            self.copy(ui);
        }
        // The dialog takes the keyboard: the row must not get it back when the menu closes.
        let dialog = |chosen: &Chosen| match chosen {
            Chosen::Quota { .. }
            | Chosen::Rule(_)
            | Chosen::Cut { .. }
            | Chosen::End { .. }
            | Chosen::Change(Change::Hours) => true,
            Chosen::Decide { programs, .. } => programs.iter().any(Program::is_vital),
            _ => false,
        };
        if shown.is_none() || chosen.as_ref().is_some_and(dialog) {
            self.menu = None;
        }
        // Back to the row, unless something else is about to take the keyboard.
        self.focus |= shown.is_none() || copy;
        chosen
    }

    fn copy(&self, ui: &Ui) {
        let lines: Vec<_> = self.lines().map(copied).collect();
        ui.copy_text(lines.join("\n"));
    }

    fn refresh(&mut self, ui: &Ui, ask: Ask, filter: &str, lang: Lang) {
        // In steps of 10 rows, so as not to ask on every frame of the scroll.
        let top = self.scroll_to.unwrap_or(self.top);
        let offset = ((top / ROW) as usize / STEP * STEP).saturating_sub(EXTRA);
        let limit = (self.height / ROW).ceil() as usize + 2 * EXTRA + STEP;
        let query = self.query(filter, offset as u32, limit as u32, lang);
        let now_ms = now_ms();
        let now = ui.input(|input| input.time);
        let key = (query, self.shape(), lang);
        self.poll.refresh(key, now, |(query, shape, lang)| {
            let event = ask(Command::Query(query.clone())).into_iter().next()?;
            page(event, *shape, *lang, now_ms)
        });
        ui.request_repaint_after_secs(EVERY as f32);
        // An alert that is no longer in the list is not to be read, nor blocked.
        let looked = (filter.to_string(), self.severity);
        if self.view == View::Alerts
            && self.looked != looked
            && let Some(page) = self.poll.value()
        {
            let there = |id: &String| page.lines.iter().any(|line| line.id == *id);
            self.selected.retain(|line| there(&line.id));
            self.active = self
                .active
                .take()
                .filter(|row| row.id.as_ref().is_none_or(there));
            self.end = None;
            self.looked = looked;
        }

        // The focused row is recognized by its key: its number changes when reordered.
        let (Some(active), Some(page)) = (&mut self.active, self.poll.value()) else {
            return;
        };
        if let Some(id) = &active.id {
            if let Some(found) = page.lines.iter().position(|line| line.id == *id) {
                active.index = page.offset + found;
            }
        } else if page.total == 0 {
            self.active = None; // so that the next one to come is not selected
        } else {
            active.index = active.index.min(page.total - 1);
            if let Some(line) = line_at(page, active.index) {
                active.id = Some(line.id.clone());
                active.process = line.process;
                self.selected = vec![line.clone()];
            }
        }
    }

    fn select(&mut self, index: usize, add: bool) {
        self.following = false; // so it does not get away
        let line = self.poll.value().and_then(|page| line_at(page, index));
        self.active = Some(Active {
            index,
            id: line.map(|line| line.id.clone()),
            process: line.and_then(|line| line.process),
        });
        let line = line.cloned();
        self.end = None;
        if !add {
            self.selected.clear();
        }
        if let Some(line) = line {
            match self.selected.iter().position(|one| one.id == line.id) {
                Some(already) => drop(self.selected.remove(already)),
                None => self.selected.push(line),
            }
        }
    }

    /// From the row with the focus, which keeps it, to this one.
    // shortcut: only the loaded rows, a screen or two; ask the engine for them all if it falls short.
    fn extend(&mut self, index: usize) {
        let (Some(active), Some(page)) = (&self.active, self.poll.value()) else {
            return self.select(index, false);
        };
        let down = active.index <= index;
        let range = active.index.min(index)..=active.index.max(index);
        let lines = range.filter_map(|index| line_at(page, index)).cloned();
        // With the arrows, those that are no longer loaded were selected on the way here.
        let going = self.end.is_some();
        let far = |line: &Line| going && page.lines.iter().all(|one| one.id != line.id);
        self.selected.retain(far);
        let at = if down { self.selected.len() } else { 0 };
        self.selected.splice(at..at, lines);
        self.end = Some(index);
        self.following = false; // so they do not get away
    }

    fn select_all(&mut self, ask: Ask, filter: &str, lang: Lang) {
        if self.total() > MOST {
            return;
        }
        if self.active.is_none() {
            self.select(0, false);
        }
        let mut lines: Vec<Line> = Vec::new();
        while lines.len() < self.total() {
            let query = self.query(filter, lines.len() as u32, MOST as u32, lang);
            let event = ask(Command::Query(query)).into_iter().next();
            let more = event.and_then(|event| page(event, self.shape(), lang, now_ms()));
            match more.filter(|page| !page.lines.is_empty()) {
                Some(page) => lines.extend(page.lines),
                None => break,
            }
        }
        self.selected = lines;
        self.end = None;
        self.following = false;
    }

    /// Scrolls just enough for this row to be in view.
    fn reveal(&mut self, index: usize) {
        let start = index as f32 * ROW;
        let end = start + ROW + self.head() - self.height;
        if start < self.top {
            self.scroll_to = Some(start);
        } else if end > self.top {
            self.scroll_to = Some(end);
        }
    }

    /// To a row that may not have been loaded, which becomes the chosen one.
    pub fn jump(&mut self, index: usize) {
        self.following = false;
        self.selected.clear();
        self.end = None;
        // Which one it is, only the rows that are now asked for know.
        self.poll.again();
        self.active = Some(Active {
            index,
            id: None,
            process: None,
        });
        self.scroll_to = Some(index as f32 * ROW);
    }

    fn keyboard(&mut self, ui: &Ui) -> Option<ProcessKey> {
        let total = self.total();
        if total == 0 {
            return None;
        }
        let page = (((self.height - self.head()) / ROW) as usize)
            .saturating_sub(1)
            .max(1);
        let from = match &self.active {
            Some(active) => self.end.unwrap_or(active.index),
            None => (self.top / ROW).ceil() as usize,
        };
        let first = self.active.is_none();
        for (key, to) in [
            (Key::ArrowDown, (from + 1).min(total - 1)),
            (Key::ArrowUp, from.saturating_sub(1)),
        ] {
            if !first && ui.input_mut(|input| input.consume_key(Modifiers::SHIFT, key)) {
                let page = self.poll.value();
                if page.is_some_and(|page| line_at(page, to).is_some()) {
                    self.extend(to);
                }
                self.reveal(to);
                return None;
            }
        }
        let targets = [
            (Key::ArrowDown, if first { from } else { from + 1 }),
            (Key::ArrowUp, from.saturating_sub(1)),
            (Key::PageDown, from + page),
            (Key::PageUp, from.saturating_sub(page)),
            (Key::Home, 0),
            (Key::End, total - 1),
        ];
        for (key, to) in targets {
            if ui.input_mut(|input| input.consume_key(Modifiers::NONE, key)) {
                let index = to.min(total - 1);
                self.select(index, false);
                self.reveal(index);
                return None;
            }
        }
        if ui.input(|input| input.events.contains(&egui::Event::Copy)) && !self.selected.is_empty()
        {
            self.copy(ui);
        }
        self.all = ui.input_mut(|input| input.consume_key(Modifiers::COMMAND, Key::A));
        self.remove = ui.input_mut(|input| input.consume_key(Modifiers::NONE, Key::Delete));
        if ui.input_mut(|input| input.consume_key(Modifiers::NONE, Key::Enter)) {
            self.entered = true;
            return self.active.as_ref()?.process;
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn contents(
        &mut self,
        ui: &mut Ui,
        visible: Rect,
        id: Id,
        focused: bool,
        menu_key: bool,
        filter: &str,
        lang: Lang,
    ) -> Option<ProcessKey> {
        let colors = palette(ui);
        let defs = self.shape().columns();
        let total = self.total();
        // Once one is changed, all of them are as they were seen, and none stretches.
        let own = Id::unique(format!("widths {:?}", self.shape()));
        let set = ui.data_mut(|data| data.get_persisted::<Vec<f32>>(own));
        let set = set.filter(|set| set.len() == defs.len());
        let mut widths: Vec<_> = defs.iter().map(|def| def.width).collect();
        if let Some(set) = &set {
            widths.clone_from(set);
        }
        let fixed: f32 = widths.iter().sum();
        let width = fixed.max(visible.width());
        ui.set_min_size(vec2(width, total as f32 * ROW + self.head()));
        let origin = ui.max_rect().min;
        let grows = self.shape().grows();
        for (def, wide) in defs.iter().zip(&mut widths) {
            if set.is_none() && def.id == grows {
                *wide += width - fixed;
            }
        }
        let mut left = origin.x;
        let edges: Vec<_> = widths
            .iter()
            .map(|wide| {
                let start = left;
                left += wide;
                (start, left)
            })
            .collect();
        // Sorted by program, its name goes only in the first of its rows. The day of the alerts, too.
        let alerts = self.view == View::Alerts;
        let grouped = alerts
            || self.view == View::Connections
                && self.process.is_none()
                && self.order().is_some_and(|sort| sort.column == Column::Name);
        let same = |above: &Line, line: &Line| match alerts {
            true => above.cells[0].text == line.cells[0].text,
            false => above.name.is_some() && above.name == line.name,
        };

        let seen = visible.translate(origin.to_vec2());
        let back = ui.interact(seen, id, Sense::click());
        ui.ctx().accesskit_node_builder(id, |node| {
            node.set_role(Role::Grid);
            node.set_row_count(total + 1);
        });
        let (head, body) = seen.split_top_bottom_at_y(seen.top() + self.head());

        let mut touched = None;
        let mut double = None;
        let mut menu = None;
        if let Some(page) = self.poll.value() {
            let ui = &mut ui.new_child(UiBuilder::new().id_salt("rows"));
            ui.set_clip_rect(ui.clip_rect().intersect(body));
            for (slot, line) in page.lines.iter().enumerate() {
                let index = page.offset + slot;
                let top = origin.y + self.head() + index as f32 * ROW;
                let rect = Rect::from_min_size(pos2(origin.x, top), vec2(width, ROW));
                if !rect.intersects(body) {
                    continue;
                }
                let selected = self.selected.iter().any(|one| one.id == line.id);
                let above = slot.checked_sub(1).map(|above| &page.lines[above]);
                let first = above.is_none_or(|above| !same(above, line));
                // The first one in view also says it: the one above cannot be read.
                let hushed = grouped && !first && !selected && top - ROW >= body.top();
                let at = self.active.as_ref();
                let active = at.is_some_and(|row| self.end.unwrap_or(row.index) == index);
                // No Tab key: it is reached with the arrows.
                let row = ui.interact(rect, id.with(slot), Sense::CLICK);
                row.widget_info(|| {
                    WidgetInfo::selected(Role::Row, true, selected, spoken(line, lang))
                });
                if active && focused {
                    let child = row.id.accesskit_id();
                    ui.ctx()
                        .accesskit_node_builder(id, |node| node.set_active_descendant(child));
                }
                let mark = line.mark.and_then(|mark| colors.marks.get(mark as usize));
                let fill = match line.state {
                    _ if selected => Some(colors.pick),
                    _ if let Some(color) = mark => Some(*color),
                    _ if line.flaw => Some(colors.flaw),
                    _ if alerts => None,
                    RowState::New => Some(colors.born),
                    RowState::Closed => Some(colors.gone),
                    RowState::Normal => (index % 2 == 1).then_some(colors.stripe),
                };
                if let Some(fill) = fill {
                    ui.painter().rect_filled(rect, 0.0, fill);
                }
                // Not seen yet. There is no room for the word, which is heard all the same.
                if alerts && line.state == RowState::New {
                    let bar = rect.with_max_x(rect.left() + 3.0);
                    ui.painter().rect_filled(bar, 0.0, colors.ink);
                }
                if grouped && first && index > 0 {
                    let line = Stroke::new(1.0, colors.line);
                    ui.painter().hline(rect.x_range(), rect.top(), line);
                }
                if active && focused {
                    let ring = Stroke::new(2.0, colors.down);
                    ui.painter()
                        .rect_stroke(rect, 0.0, ring, StrokeKind::Inside);
                }
                let mut hint = None;
                for (n, (cell, &(start, end))) in line.cells.iter().zip(&edges).enumerate() {
                    let rect = Rect::from_x_y_ranges(start + PAD..=end - PAD, rect.y_range());
                    let state = match line.mark {
                        Some(mark) if defs[n].id == Column::Name => {
                            NUMBERS.get(mark as usize).copied()
                        }
                        _ if n == 0 && !alerts => state_mark(line.state, lang),
                        _ => None,
                    };
                    if line.flaw && defs[n].id == Column::Issue && fill != Some(colors.flaw) {
                        let behind = rect.expand2(vec2(PAD / 2.0, -2.0));
                        ui.painter().rect_filled(behind, 3.0, colors.flaw);
                    }
                    let hidden = Cell::default();
                    let hushed = hushed && n == 0;
                    let seen = if hushed { &hidden } else { cell };
                    let cut = paint_cell(ui, rect, seen, state, defs[n].end, colors) || hushed;
                    let over = row
                        .hover_pos()
                        .is_some_and(|at| (start..end).contains(&at.x));
                    if over {
                        hint = cell.help.map(String::from).or(cut.then(|| cell.plain()));
                    }
                }
                let below = pos2(seen.left() + PAD, rect.bottom());
                let asked = match row.secondary_clicked() {
                    true => row.interact_pointer_pos(),
                    false => (active && menu_key).then_some(below),
                };
                if let Some(at) = asked {
                    menu = Some((index, selected, line.clone(), at));
                }
                if row.double_clicked() {
                    double = Some(line.process);
                } else if row.clicked() {
                    touched = Some((index, ui.input(|input| input.modifiers)));
                }
                if let Some(hint) = hint {
                    row.on_hover_text_at_pointer(hint);
                }
            }
        }
        match touched {
            Some((index, with)) if with.shift => {
                self.end = None;
                self.extend(index);
            }
            Some((index, with)) => self.select(index, with.command),
            None => {}
        }
        if let Some((index, selected, line, at)) = menu {
            if !selected {
                self.select(index, false);
            }
            self.menu = Some((line, at));
        }
        // The row of the first click: by the second one there may be another in its place.
        let active = self.active.as_ref();
        let opened = double.and_then(|below| active.map_or(below, |active| active.process));
        self.entered |= double.is_some();
        if touched.is_some() || double.is_some() || back.clicked() {
            back.request_focus();
        }

        if !alerts {
            ui.painter().rect_filled(head, 0.0, colors.base);
            let below = Stroke::new(1.0, colors.line);
            ui.painter().hline(head.x_range(), head.bottom(), below);
        }
        let (defs, edges) = if alerts {
            (&[][..], &[][..])
        } else {
            (&defs[..], &edges[..])
        };
        for (n, (def, &(start, end))) in defs.iter().zip(edges).enumerate() {
            let rect = Rect::from_x_y_ranges(start..=end, head.y_range());
            self.header(ui, id.with(("column", n)), rect, def, colors, lang);
        }
        for (n, &(start, end)) in edges.iter().enumerate() {
            let grip = Rect::from_center_size(pos2(end, head.center().y), vec2(8.0, HEAD));
            // No Tab key: there would be one more stop for each column.
            let grip = ui.interact(grip, id.with(("grip", n)), Sense::CLICK | Sense::DRAG);
            let held = grip.hovered() || grip.dragged();
            let ink = if held { colors.ink } else { colors.line };
            let middle = head.shrink2(vec2(0.0, 6.0)).y_range();
            ui.painter().vline(end, middle, Stroke::new(1.0, ink));
            if held {
                ui.set_cursor_icon(egui::CursorIcon::ResizeHorizontal);
            }
            if grip.double_clicked() {
                ui.data_mut(|data| data.remove::<Vec<f32>>(own));
            } else if grip.dragged()
                && let Some(at) = grip.interact_pointer_pos()
            {
                widths[n] = (at.x - start).clamp(NARROWEST, WIDEST);
                ui.data_mut(|data| data.insert_persisted(own, widths.clone()));
            }
        }

        let t = lang.t();
        let middle = body.shrink(24.0);
        let middle = Rect::from_center_size(
            pos2(middle.center().x, middle.top() + middle.height() * 0.4),
            vec2(middle.width().min(460.0), 120.0),
        );
        let middle = UiBuilder::new()
            .max_rect(middle)
            .layout(Layout::top_down(Align::Center));
        if let Some(missing) = self.missing.filter(|_| self.blank(filter)) {
            let ui = &mut ui.new_child(middle);
            ui.spacing_mut().item_spacing.y = 12.0;
            ui.label(missing);
            self.elevate = ui.button(t.relaunch).clicked();
        } else if self.poll.value().is_some() && total == 0 {
            let network = self.view == View::Processes && self.list == List::Network;
            let refused = self.poll.value().and_then(|page| page.refused.as_ref());
            let text = match filter.trim() {
                _ if let Some((code, what)) = refused => match code {
                    ErrorCode::NoField => t.no_field.replace("{what}", what),
                    _ => t.bad_value.replace("{what}", what),
                },
                "" if self.view == View::Firewall => t.fw_nobody.into(),
                "" if self.view == View::Usage => t.empty_usage.into(),
                "" if matches!(self.traffic, Some(Traffic::Conversation(_))) => t.talk_gone.into(),
                "" if self.view == View::Packets => t.empty_packets.into(),
                _ if self.story().is_some_and(|story| story.loading) => t.history_loading.into(),
                "" if self.view == View::History => t.empty_history.into(),
                "" if self.view == View::Alerts && !self.measured => t.alerts_blind.into(),
                "" if self.severity.is_some() => t.empty_severity.into(),
                "" if self.view == View::Alerts => t.empty_alerts.into(),
                "" if network => t.empty_network.into(),
                "" => t.empty.to_string(),
                _ if network => t.no_match_network.replace("{filter}", filter),
                _ if self.reach.is_some() => t.no_match_reach.replace("{filter}", filter),
                _ => t.no_match.replace("{filter}", filter),
            };
            ui.new_child(middle).colored_label(colors.quiet, text);
        }
        opened
    }

    fn header(
        &mut self,
        ui: &Ui,
        id: Id,
        rect: Rect,
        def: &ColumnDef,
        colors: &Palette,
        lang: Lang,
    ) {
        let label = (def.label)(lang.t());
        let sort = self.order().filter(|sort| sort.column == def.id);
        let head = ui.interact(rect, id, Sense::click());
        head.widget_info(|| WidgetInfo::labeled(Role::ColumnHeader, true, label));
        if let Some(sort) = sort {
            let direction = match sort.desc {
                true => SortDirection::Descending,
                false => SortDirection::Ascending,
            };
            ui.ctx()
                .accesskit_node_builder(id, |node| node.set_sort_direction(direction));
        }
        // The packets go as they arrived.
        if head.clicked() && !self.arriving() {
            let column = def.id;
            // A sorted tree is no longer one.
            if self.list == List::Tree {
                self.list = List::All;
            }
            self.sort = match sort {
                // Text, from A to Z; figures, the largest first.
                None => Some(Sort {
                    column,
                    desc: def.end,
                }),
                Some(Sort { desc, .. }) if desc == def.end => Some(Sort {
                    column,
                    desc: !desc,
                }),
                Some(_) => None,
            };
        }

        let strong = sort.is_some() || head.hovered() || head.has_focus();
        let ink = if strong { colors.ink } else { colors.quiet };
        let galley = ui.painter().layout_no_wrap(label.into(), font(13.0), ink);
        let arrow = if sort.is_some() { 12.0 } else { 0.0 };
        let left = match def.end {
            true => rect.right() - PAD - arrow - galley.size().x,
            false => rect.left() + PAD,
        };
        let at = pos2(left, rect.center().y - galley.size().y / 2.0);
        let tip = pos2(left + galley.size().x + 8.0, rect.center().y);
        ui.painter().galley(at, galley, ink);
        if let Some(sort) = sort {
            let way = if sort.desc { 1.0 } else { -1.0 };
            let corners = [(-4.0, -2.0), (4.0, -2.0), (0.0, 2.5)];
            let points = corners.map(|(x, y)| tip + vec2(x, y * way)).to_vec();
            ui.painter()
                .add(egui::Shape::convex_polygon(points, ink, Stroke::NONE));
        }
        if head.has_focus() {
            let ring = Stroke::new(2.0, colors.down);
            ui.painter()
                .rect_stroke(rect, 0.0, ring, StrokeKind::Inside);
        }
    }
}

/// What the button that counts it or not says.
pub fn count(line: &Line, t: &'static crate::texts::Texts) -> &'static str {
    match line.ignored {
        true => t.ignore_undo,
        false => t.ignore,
    }
}

pub fn ignore(line: &Line) -> Chosen {
    Chosen::Ignore {
        name: line.id.clone(),
        on: !line.ignored,
    }
}

pub fn limit(line: &Line) -> Chosen {
    Chosen::Quota {
        name: line.id.clone(),
        quota: line.quota,
    }
}

fn state_mark(state: RowState, lang: Lang) -> Option<&'static str> {
    match state {
        RowState::Normal => None,
        RowState::New => Some(lang.t().new),
        RowState::Closed => Some(lang.t().closed),
    }
}

/// The one of a mark, as heard.
fn marked(mark: usize, lang: Lang) -> String {
    lang.t().marked.replace("{n}", &(mark + 1).to_string())
}

/// The whole row, as heard by someone who cannot see it.
fn spoken(line: &Line, lang: Lang) -> String {
    let mut parts: Vec<_> = line.cells.iter().map(Cell::plain).collect();
    parts.insert(1, state_mark(line.state, lang).unwrap_or_default().into());
    parts.extend(line.mark.map(|mark| marked(mark as usize, lang)));
    parts.retain(|part| !part.is_empty());
    parts.join(" ")
}

pub fn font(size: f32) -> FontId {
    FontId::proportional(size)
}

/// Returns whether the text did not fit.
fn paint_cell(
    ui: &Ui,
    rect: Rect,
    cell: &Cell,
    state: Option<&str>,
    end: bool,
    colors: &Palette,
) -> bool {
    if let Some(values) = &cell.spark {
        spark(ui, rect, values, colors);
        return false;
    }
    let painter = ui.painter();
    let marks = [cell.mark, state].into_iter().flatten();
    let marks: Vec<_> = marks
        .map(|mark| painter.layout_no_wrap(mark.into(), font(11.0), colors.ink))
        .collect();
    let taken: f32 = marks.iter().map(|mark| mark.size().x + 18.0).sum();
    let mut indent = cell.indent;
    if let Some(path) = &cell.icon {
        let middle = pos2(rect.left() + indent + ICON / 2.0, rect.center().y);
        let square = Rect::from_center_size(middle, vec2(ICON, ICON));
        let whole = Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0));
        match icons::of(ui.ctx(), path) {
            Some(icon) => painter.image(icon, square, whole, Color32::WHITE),
            // Filled: an empty box looks like something to tick.
            None => painter.rect_filled(square.shrink(3.0), 2.0, colors.line),
        };
        indent += ICON + 6.0;
    }
    if let Some(status) = cell.light {
        let middle = pos2(rect.left() + indent + LIGHT_SIZE / 2.0, rect.center().y);
        painter.circle_filled(middle, LIGHT_SIZE / 2.0, colors.light(status));
        indent += LIGHT_ROOM;
    }
    let ink = match cell.tone {
        Tone::Normal => colors.ink,
        Tone::Quiet => colors.quiet,
        Tone::Down => colors.down,
        Tone::Up => colors.up,
    };
    let mut job = LayoutJob::default();
    job.append(&cell.text, 0.0, TextFormat::simple(font(13.0), ink));
    if !cell.note.is_empty() {
        job.append(
            &cell.note,
            8.0,
            TextFormat::simple(font(12.0), colors.quiet),
        );
    }
    job.wrap = TextWrapping {
        max_width: (rect.width() - indent - taken).max(0.0),
        max_rows: 1,
        break_anywhere: true,
        ..TextWrapping::default()
    };
    let galley = painter.layout_job(job);
    let (size, elided) = (galley.size(), galley.elided);
    let left = if end {
        rect.right() - size.x
    } else {
        rect.left() + indent
    };
    painter.galley(pos2(left, rect.center().y - size.y / 2.0), galley, ink);
    let gap = if size.x > 0.0 { 8.0 } else { 0.0 };
    let mut left = left + size.x + gap;
    for mark in marks {
        let size = mark.size();
        let frame =
            Align2::LEFT_CENTER.anchor_size(pos2(left, rect.center().y), size + vec2(10.0, 2.0));
        let line = Stroke::new(1.0, colors.ink);
        painter.rect_stroke(frame, 3.0, line, StrokeKind::Inside);
        painter.galley(frame.min + vec2(5.0, 1.0), mark, colors.ink);
        left = frame.right() + 8.0;
    }
    elided
}

/// No axes or text: the speed is already written beside it.
fn spark(ui: &Ui, rect: Rect, values: &[u32], colors: &Palette) {
    let max = values.iter().copied().max().unwrap_or(0);
    if max == 0 {
        return;
    }
    let rect = rect.shrink2(vec2(0.0, 4.0));
    // One value per second; the last one is now.
    let points = values.iter().rev().enumerate().map(|(ago, value)| {
        let x = rect.right() - ago as f32 / 59.0 * rect.width();
        pos2(
            x,
            rect.bottom() - *value as f32 / max as f32 * rect.height(),
        )
    });
    let line = Stroke::new(1.5, colors.quiet);
    ui.painter().add(egui::Shape::line(points.collect(), line));
}

/// This row as it is now, if it is still loaded.
fn latest<'a>(page: Option<&'a Page>, old: &'a Line) -> &'a Line {
    let lines = page.map_or(&[][..], |page| &page.lines);
    lines.iter().find(|line| line.id == old.id).unwrap_or(old)
}

fn line_at(page: &Page, index: usize) -> Option<&Line> {
    page.lines.get(index.checked_sub(page.offset)?)
}

#[cfg(test)]
mod tests {
    use eframe::egui::{Event as Input, Modifiers, OutputCommand, PointerButton};
    use egui_kittest::{Harness, kittest::Queryable};

    use super::*;
    use crate::fake::{Fake, key};

    struct Stage {
        table: Table,
        fake: Fake,
        filter: String,
        chosen: Vec<Chosen>,
    }

    fn stage(view: View, fake: Fake) -> Harness<'static, Stage> {
        let state = Stage {
            table: Table::new(view, None),
            fake,
            filter: String::new(),
            chosen: Vec::new(),
        };
        let mut harness = Harness::builder()
            .with_size([1300.0, 500.0])
            .with_step_dt(0.02)
            .allow_missing_glyphs()
            .with_context_setup(crate::look::install)
            .build_ui_state(
                |ui, stage: &mut Stage| {
                    let Stage {
                        table,
                        fake,
                        filter,
                        chosen,
                    } = stage;
                    let row = table.show(ui, &mut |command| fake.ask(command), filter, Lang::Es);
                    chosen.extend(row);
                },
                state,
            );
        harness.run_steps(3);
        harness
    }

    fn many() -> Harness<'static, Stage> {
        let fake = Fake {
            many: Some(1_000),
            ..Fake::default()
        };
        let mut harness = stage(View::Processes, fake);
        harness.state_mut().table.take_focus();
        harness.run_steps(2);
        harness
    }

    fn press(harness: &mut Harness<Stage>, key: Key) {
        harness.key_press(key);
        harness.run_steps(3);
    }

    fn chosen(harness: &Harness<Stage>) -> Vec<String> {
        let selected = &harness.state().table.selected;
        selected.iter().map(|line| line.id.clone()).collect()
    }

    #[test]
    fn each_view_shows_its_columns_and_rows() {
        for (view, column, row) in [
            (
                View::Processes,
                "Último minuto",
                "chrome.exe 1,5 KB/s 200 B/s 12 1 1 MB 2 KB 4242 Válida, Google LLC PC\\juan",
            ),
            (
                View::Connections,
                "Retransm.",
                "chrome.exe example.com 93.184.216.34:443 Abierta 1 MB 2 KB",
            ),
            (
                View::Ports,
                "Alcance",
                "445 TCP Visible desde la red System 0.0.0.0, :: 4",
            ),
            (
                View::Packets,
                "Contenido",
                "0,000000 chrome.exe Sale 192.168.1.10:50000 192.168.1.1:53 DNS 71 B A example.com",
            ),
            (
                View::Packets,
                "Sentido",
                "1,250300 PID 77 Entra 1.2.3.4:443 192.168.1.10:50001 TCP 60 B",
            ),
            (View::Packets, "Segundos", "2,000000 — — — — — 60 B"),
            (
                View::Usage,
                "Últimos 30 días",
                "chrome.exe 50 MB 3 GB 2,9 GB 102 MB 3 GB de 2 GB 30 días agotada",
            ),
            (
                View::Usage,
                "Hoy",
                "Windows Update (svchost.exe) — 1 MB 1 MB 0",
            ),
            (
                View::Firewall,
                "Intentos",
                "Discord.exe Pendiente 162.159.135.232:443 3 ",
            ),
            (
                View::Firewall,
                "Ruta",
                r"curl.exe Permitido 22:00–08:00 L M X J V — 0 — — C:\curl.exe",
            ),
        ] {
            let harness = stage(view, Fake::default());
            harness.get_by_label(column);
            harness.get_by_label_contains(row);
        }
    }

    #[test]
    fn marks_new_rows_and_never_shows_zero_for_unknown() {
        let harness = stage(View::Processes, Fake::default());
        harness.get_by_label_contains("System nuevo — — 0 6 — — 4 — —");
    }

    #[test]
    fn a_header_sorts_down_then_up_then_as_usual() {
        let mut harness = stage(View::Processes, Fake::default());
        let mut sorts = Vec::new();
        for _ in 0..3 {
            harness.get_by_label("Bajada").click();
            harness.run_steps(3);
            let sort = harness.state().fake.last_query().sort;
            sorts.push(sort.map(|sort| (sort.column, sort.desc)));
        }
        let usual = (Column::Recent, true);
        let column = Column::DownRate;
        let expected = [(column, true), (column, false), usual];
        assert_eq!(sorts, expected.map(Some));
        // Text starts at A.
        harness.get_by_label("Programa").click();
        harness.run_steps(3);
        let sort = harness.state().fake.last_query().sort.unwrap();
        assert_eq!((sort.column, sort.desc), (Column::Name, false));
        for _ in 0..2 {
            harness.get_by_label("Programa").click();
            harness.run_steps(3);
        }
        // The usual one also turns around.
        harness.get_by_label("Último minuto").click();
        harness.run_steps(3);
        let sort = harness.state().fake.last_query().sort.unwrap();
        assert_eq!((sort.column, sort.desc), (Column::Recent, false));
    }

    #[test]
    fn the_list_of_packets_follows_the_new_ones() {
        let fake = Fake {
            many: Some(100),
            ..Fake::default()
        };
        let mut harness = stage(View::Packets, fake);
        let grow = |harness: &mut Harness<Stage>, count| {
            harness.state_mut().fake.many = Some(count);
            harness.run_steps(20);
        };
        harness.get_by_label_contains("packet 100.");
        grow(&mut harness, 1_000);
        harness.get_by_label_contains("packet 1000.");
        // Choosing one keeps it in place.
        harness.get_by_label_contains("packet 998.").click();
        harness.run_steps(3);
        grow(&mut harness, 2_000);
        harness.get_by_label_contains("packet 998.");
        assert_eq!(chosen(&harness), ["998"]);
        assert!(harness.query_by_label_contains("packet 2000.").is_none());
        // Going to the end follows them again.
        press(&mut harness, Key::End);
        grow(&mut harness, 3_000);
        harness.get_by_label_contains("packet 3000.");
        harness.get_by_label("Programa").click();
        harness.run_steps(3);
        assert_eq!(harness.state().fake.last_query().sort, None);
    }

    #[test]
    fn the_list_does_not_move_under_a_click() {
        let fake = Fake {
            many: Some(100),
            ..Fake::default()
        };
        let mut harness = stage(View::Packets, fake);
        let at = harness.get_by_label_contains("packet 95.").rect().center();
        let button = |pressed| Input::PointerButton {
            pos: at,
            button: PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        harness.event(Input::PointerMoved(at));
        harness.event(button(true));
        harness.state_mut().fake.many = Some(200);
        harness.run_steps(20);
        harness.event(button(false));
        harness.run_steps(3);
        assert_eq!(chosen(&harness), ["95"]);

        // Nor if the new ones come in the very same frame, whichever it is.
        for wait in 0..13 {
            let fake = Fake {
                many: Some(100),
                ..Fake::default()
            };
            let mut harness = stage(View::Packets, fake);
            harness.run_steps(wait);
            harness.state_mut().fake.many = Some(200);
            harness.event(Input::PointerMoved(at));
            harness.event(button(true));
            harness.event(button(false));
            harness.run_steps(40);
            let id = chosen(&harness).remove(0);
            harness.get_by_label_contains(&format!("packet {id}."));
        }
    }

    #[test]
    fn what_matters_goes_first() {
        let mut table = Table::new(View::Processes, None);
        let usual = |table: &Table| table.order().map(|sort| (sort.column, sort.desc));
        assert_eq!(usual(&table), Some((Column::Recent, true)));
        table.sort = Some(Sort {
            column: Column::DownRate,
            desc: true,
        });
        table.measured = false;
        let connections = Some((Column::Connections, true));
        assert_eq!(usual(&table), connections, "its column is no longer there");
        (table.sort, table.list) = (None, List::Tree);
        assert_eq!(usual(&table), None);
        let table = Table::new(View::Connections, None);
        assert_eq!(usual(&table), Some((Column::Name, false)));
        assert_eq!(table.reach, Some(Reach::Internet));
        let table = Table::new(View::Ports, None);
        assert_eq!(usual(&table), Some((Column::Exposure, false)));
        let own = Table::new(View::Connections, Some(key(1)));
        assert_eq!((usual(&own), own.reach), (None, None));
    }

    #[test]
    fn without_measuring_there_are_no_empty_columns() {
        for view in [View::Processes, View::Connections] {
            let mut harness = stage(view, Fake::default());
            harness.get_by_label("Recibido");
            harness.state_mut().table.measured = false;
            harness.run_steps(3);
            for column in ["Bajada", "Recibido", "Enviado", "RTT", "Retransm."] {
                assert!(harness.query_by_label(column).is_none(), "{column}");
            }
        }
        let mut harness = stage(View::Processes, Fake::default());
        harness.state_mut().table.measured = false;
        harness.run_steps(3);
        harness.get_by_label("chrome.exe 12 1 4242 Válida, Google LLC PC\\juan");
    }

    #[test]
    fn a_header_ends_the_tree() {
        let mut harness = stage(View::Processes, Fake::default());
        harness.state_mut().table.list = List::Tree;
        harness.run_steps(3);
        assert_eq!(harness.state().fake.last_query().sort, None);
        harness.get_by_label("Subida").click();
        harness.run_steps(3);
        assert_eq!(harness.state().table.list, List::All);
        assert!(harness.state().fake.last_query().sort.is_some());
    }

    #[test]
    fn only_asks_for_the_rows_in_sight() {
        let harness = many();
        let query = harness.state().fake.last_query();
        assert_eq!(query.offset, 0);
        assert!((30..100).contains(&query.limit), "{}", query.limit);
    }

    #[test]
    fn arrows_pages_and_ends_move_the_selection() {
        let mut harness = many();
        press(&mut harness, Key::ArrowDown);
        assert_eq!(chosen(&harness), ["0-1"]);
        press(&mut harness, Key::ArrowDown);
        assert_eq!(chosen(&harness), ["1-1"]);
        press(&mut harness, Key::ArrowUp);
        press(&mut harness, Key::ArrowUp);
        assert_eq!(chosen(&harness), ["0-1"]);
        press(&mut harness, Key::PageDown);
        assert_eq!(chosen(&harness), ["18-1"]);
        press(&mut harness, Key::End);
        assert_eq!(chosen(&harness), ["999-1"]);
        harness.get_by_label_contains("process999");
        press(&mut harness, Key::PageUp);
        assert_eq!(chosen(&harness), ["981-1"]);
        press(&mut harness, Key::Home);
        assert_eq!(chosen(&harness), ["0-1"]);
        harness.get_by_label_contains("process0 ");
    }

    #[test]
    fn enter_and_double_click_open() {
        let mut harness = many();
        press(&mut harness, Key::ArrowDown);
        assert_eq!(harness.state().chosen, [Chosen::Follow(key(0))]);
        press(&mut harness, Key::Enter);
        assert_eq!(harness.state().chosen[1..], [Chosen::Open(key(0))]);

        let mut harness = many();
        for _ in 0..2 {
            harness.get_by_label_contains("process3 ").click();
        }
        harness.run_steps(3);
        let chosen = [Chosen::Follow(key(3)), Chosen::Open(key(3))];
        assert_eq!(harness.state().chosen, chosen);
    }

    #[test]
    fn a_slow_double_click_counts_if_windows_allows_it() {
        for (delay, opens) in [(0.3, false), (0.5, true)] {
            let mut harness = many();
            harness.ctx.options_mut(|options| {
                options.input_options.max_double_click_delay = delay;
            });
            let before = harness.ctx.input(|input| input.time);
            harness.get_by_label_contains("process3 ").click();
            harness.step();
            while harness.ctx.input(|input| input.time) < before + 0.38 {
                harness.step();
            }
            harness.get_by_label_contains("process3 ").click();
            harness.run_steps(3);
            let opened = harness.state().chosen.contains(&Chosen::Open(key(3)));
            assert_eq!(opened, opens, "{delay}");
        }
    }

    #[test]
    fn a_double_click_opens_the_row_of_the_first_one() {
        let mut harness = many();
        let at = harness.get_by_label_contains("process3 ").rect().center();
        let click = |harness: &mut Harness<Stage>| {
            for pressed in [true, false] {
                harness.event(Input::PointerButton {
                    pos: at,
                    button: PointerButton::Primary,
                    pressed,
                    modifiers: Modifiers::NONE,
                });
                harness.step();
            }
        };
        harness.event(Input::PointerMoved(at));
        click(&mut harness);
        // Between the two, the order changes and another row takes its place.
        harness.state_mut().table.sort = Some(Sort {
            column: Column::Pid,
            desc: true,
        });
        harness.step();
        assert!(harness.query_by_label_contains("process3 ").is_none());
        click(&mut harness);
        assert_eq!(harness.state().chosen.last(), Some(&Chosen::Open(key(3))));
    }

    fn menu(harness: &mut Harness<Stage>, row: &str) {
        harness.get_by_label_contains(row).click_secondary();
        harness.run_steps(4);
    }

    fn click_disabled(harness: &mut Harness<Stage>, item: &str) {
        harness.get_by_label(item).click();
        harness.run_steps(4);
        assert!(harness.state().chosen.is_empty(), "it cannot be done");
    }

    fn pick(harness: &mut Harness<Stage>, item: &str) -> Option<Chosen> {
        harness.state_mut().chosen.clear();
        harness.get_by_label(item).click();
        harness.run_steps(4);
        assert!(harness.query_by_label(item).is_none(), "it closes");
        harness.state().chosen.first().cloned()
    }

    #[test]
    fn the_right_click_acts_on_its_row() {
        let mut harness = many();
        harness.state_mut().table.can_block = true;
        let path = r"C:\Program Files\Google\Chrome\Application\chrome.exe".to_string();
        let name = "process5".to_string();
        for (item, expected) in [
            ("Ver detalles", Chosen::Open(key(5))),
            (
                "Ver sus conexiones",
                Chosen::Connections {
                    name: name.clone(),
                    pid: 5,
                },
            ),
            ("Abrir su carpeta", Chosen::Folder(path.clone())),
            (
                "Bloquear en el cortafuegos",
                Chosen::Decide {
                    programs: vec![Program { path, name }],
                    decision: Decision::Block,
                },
            ),
        ] {
            menu(&mut harness, "process5 ");
            assert_eq!(chosen(&harness), ["5-1"]);
            // The rows go on moving underneath.
            harness.state_mut().fake.many = Some(3);
            harness.run_steps(20);
            assert_eq!(pick(&mut harness, item), Some(expected));
            harness.state_mut().fake.many = Some(1_000);
            harness.run_steps(20);
        }
    }

    #[test]
    fn the_menu_opens_with_the_keyboard_and_gives_it_back() {
        for (modifiers, key) in [(Modifiers::NONE, Key::Menu), (Modifiers::SHIFT, Key::F10)] {
            let mut harness = many();
            press(&mut harness, Key::ArrowDown);
            harness.key_press_modifiers(modifiers, key);
            harness.run_steps(4);
            assert!(harness.get_by_label("Ver detalles").is_focused());
            harness.key_press(Key::Escape);
            harness.run_steps(4);
            assert!(harness.query_by_label("Ver detalles").is_none());
            press(&mut harness, Key::ArrowDown);
            assert_eq!(chosen(&harness), ["1-1"]);
        }
    }

    #[test]
    fn the_menu_offers_only_what_can_be_done() {
        let mut harness = many();
        menu(&mut harness, "process5 ");
        harness.get_by_label("Bloquear en el cortafuegos").click();
        harness.run_steps(4);
        let blocks = |chosen: &Chosen| matches!(chosen, Chosen::Decide { .. });
        assert!(!harness.state().chosen.iter().any(blocks), "it is off");

        // The system has no file to open or block.
        let mut harness = stage(View::Processes, Fake::default());
        menu(&mut harness, "System ");
        harness.get_by_label("Ver detalles");
        assert!(harness.query_by_label("Abrir su carpeta").is_none());

        let mut harness = stage(View::Firewall, Fake::default());
        menu(&mut harness, "curl.exe ");
        harness.get_by_label("Abrir su carpeta");
        for absent in ["Ver detalles", "Bloquear en el cortafuegos"] {
            assert!(harness.query_by_label(absent).is_none());
        }
        harness.state_mut().chosen.clear();
        click_disabled(&mut harness, "Permitir");
        harness.state_mut().table.can_block = true;
        for (item, change) in [
            ("Permitir", Change::Allow),
            ("Permitir 1 hora", Change::Hour),
            ("Bloquear", Change::Block),
            ("Horario…", Change::Hours),
            ("Olvidar", Change::Forget),
        ] {
            menu(&mut harness, "curl.exe ");
            assert_eq!(pick(&mut harness, item), Some(Chosen::Change(change)));
        }
    }

    #[test]
    fn the_menu_copies_every_selected_row() {
        let mut harness = many();
        harness.get_by_label_contains("process1 ").click();
        harness.run_steps(2);
        let other = harness.get_by_label_contains("process4 ");
        other.click_modifiers(Modifiers::COMMAND);
        harness.run_steps(2);
        menu(&mut harness, "process4 ");
        harness.get_by_label("Copiar").click();
        let mut text = None;
        for _ in 0..4 {
            harness.step();
            let commands = &harness.output().platform_output.commands;
            text = text.or(commands.iter().find_map(|command| match command {
                OutputCommand::CopyText(text) => Some(text.clone()),
                _ => None,
            }));
        }
        let text = text.unwrap();
        let names: Vec<_> = text.lines().map(|line| line.split('\t').next()).collect();
        assert_eq!(names, [Some("process1"), Some("process4")]);
    }

    #[test]
    fn shift_chooses_from_one_row_to_another() {
        let mut harness = many();
        for (row, with, expected) in [
            ("process3 ", Modifiers::NONE, vec!["3-1"]),
            ("process5 ", Modifiers::SHIFT, vec!["3-1", "4-1", "5-1"]),
            // From the same one, and not from the last.
            ("process2 ", Modifiers::SHIFT, vec!["2-1", "3-1"]),
            ("process5 ", Modifiers::COMMAND, vec!["2-1", "3-1", "5-1"]),
        ] {
            harness.get_by_label_contains(row).click_modifiers(with);
            harness.run_steps(2);
            assert_eq!(chosen(&harness), expected);
        }
    }

    #[test]
    fn shift_and_the_arrows_choose_row_by_row() {
        let mut harness = many();
        press(&mut harness, Key::ArrowDown);
        let mut shift = |key, times| {
            for _ in 0..times {
                harness.key_press_modifiers(Modifiers::SHIFT, key);
                harness.run_steps(3);
            }
            chosen(&harness)
        };
        assert_eq!(shift(Key::ArrowDown, 2), ["0-1", "1-1", "2-1"]);
        assert_eq!(shift(Key::ArrowUp, 1), ["0-1", "1-1"]);
        // Also those that went out of view on the way.
        let far = shift(Key::ArrowDown, 199);
        assert_eq!((far.len(), &*far[0], &*far[200]), (201, "0-1", "200-1"));
        // Without Shift, only the next one.
        press(&mut harness, Key::ArrowDown);
        assert_eq!(chosen(&harness), ["201-1"]);
    }

    #[test]
    fn every_row_is_chosen_at_once_unless_there_are_too_many() {
        for (many, expected) in [(1_000, 1_000), (MOST as u32 + 1, 1)] {
            let fake = Fake {
                many: Some(many),
                ..Fake::default()
            };
            let mut harness = stage(View::Processes, fake);
            harness.state_mut().table.take_focus();
            harness.run_steps(2);
            press(&mut harness, Key::ArrowDown);
            harness.key_press_modifiers(Modifiers::COMMAND, Key::A);
            harness.run_steps(3);
            assert_eq!(chosen(&harness).len(), expected);
        }
    }

    fn alerts(rows: impl FnOnce(&mut Vec<controller_protocol::Alert>)) -> Event {
        let mut events = crate::fake::canonical();
        let mut own = |event: &Event| matches!(event, Event::AlertRows { .. });
        let at = events.iter().position(&mut own).unwrap();
        let mut event = events.swap_remove(at);
        if let Event::AlertRows {
            total, rows: all, ..
        } = &mut event
        {
            rows(all);
            *total = all.len() as u32;
        }
        event
    }

    #[test]
    fn what_is_done_with_the_alerts_is_done_with_every_chosen_one() {
        let mut harness = stage(View::Alerts, Fake::default());
        harness.state_mut().table.can_block = true;
        for row in ["curl.exe", "node.exe", "bank.example"] {
            let row = harness.get_by_label_contains(row);
            row.click_modifiers(Modifiers::COMMAND);
            harness.run_steps(2);
        }
        for (item, expected) in [
            (
                "No avisar de estos 2 programas",
                Chosen::Mute(vec!["curl.exe".into(), "node.exe".into()]),
            ),
            ("Quitar las 3 de la lista", Chosen::Remove(vec![4, 3, 6])),
            (
                "Bloquear los 2 en el cortafuegos",
                Chosen::Decide {
                    programs: vec![
                        Program {
                            path: r"C:\Tools\curl.exe".into(),
                            name: "curl.exe".into(),
                        },
                        Program {
                            path: r"C:\Program Files\nodejs\node.exe".into(),
                            name: "node.exe".into(),
                        },
                    ],
                    decision: Decision::Block,
                },
            ),
        ] {
            menu(&mut harness, "curl.exe");
            harness.get_by_label(item).click();
            harness.run_steps(4);
            assert_eq!(harness.state().chosen.last(), Some(&expected));
        }
        press(&mut harness, Key::Delete);
        let last = harness.state().chosen.last();
        assert_eq!(last, Some(&Chosen::Remove(vec![4, 3, 6])));
    }

    #[test]
    fn an_alert_that_is_no_longer_listed_is_not_chosen() {
        let mut harness = stage(View::Alerts, Fake::default());
        harness.get_by_label_contains("curl.exe").click();
        harness.run_steps(3);
        assert_eq!(chosen(&harness), ["4"]);
        harness.state_mut().fake.answers = vec![alerts(|rows| rows.retain(|row| row.id != 4))];
        harness.state_mut().filter = "node".into();
        harness.run_steps(30); // the next click is not the second one of a double click
        assert_eq!(chosen(&harness), [""; 0]);

        // The one after the one that was removed is chosen, and it stays in the list.
        harness.get_by_label_contains("node.exe").click();
        harness.run_steps(3);
        harness.state_mut().fake.answers = vec![alerts(|rows| rows.retain(|row| row.id < 3))];
        harness.state_mut().table.gone(true);
        harness.run_steps(3);
        assert_eq!(chosen(&harness), ["1"]);
        // Without any left, the next one to arrive is not chosen by itself.
        harness.state_mut().fake.answers = vec![alerts(Vec::clear)];
        harness.state_mut().table.gone(true);
        harness.run_steps(3);
        harness.state_mut().fake.answers.clear();
        harness.state_mut().table.again();
        harness.run_steps(3);
        harness.get_by_label_contains("curl.exe");
        assert_eq!(chosen(&harness), [""; 0]);
    }

    #[test]
    fn what_holds_the_services_of_windows_is_not_blocked() {
        let host = alerts(|rows| {
            rows.retain(|row| row.id == 4);
            rows[0].name = Some("svchost.exe".into());
            rows[0].path = Some(r"C:\Windows\System32\svchost.exe".into());
        });
        let fake = Fake {
            answers: vec![host],
            ..Fake::default()
        };
        let mut harness = stage(View::Alerts, fake);
        harness.state_mut().table.can_block = true;
        menu(&mut harness, "svchost.exe");
        let blocks = |chosen: &Chosen| matches!(chosen, Chosen::Decide { .. });
        harness.get_by_label("Bloquear en el cortafuegos").click();
        harness.run_steps(4);
        assert!(!harness.state().chosen.iter().any(blocks));
    }

    #[test]
    fn copies_the_chosen_rows() {
        let mut harness = many();
        harness.get_by_label_contains("process1 ").click();
        harness.run_steps(2);
        let other = harness.get_by_label_contains("process4 ");
        other.click_modifiers(Modifiers::COMMAND);
        harness.run_steps(2);
        harness.event(Input::Copy);
        harness.step();
        let commands = &harness.output().platform_output.commands;
        let text = commands.iter().find_map(|command| match command {
            OutputCommand::CopyText(text) => Some(text),
            _ => None,
        });
        let line = |pid| {
            format!(
                "process{pid}\t1,5 KB/s\t200 B/s\t\t12\t1\t1 MB\t2 KB\t{pid}\tVálida, Google LLC\tPC\\juan"
            )
        };
        assert_eq!(text, Some(&format!("{}\n{}", line(1), line(4))));
    }

    #[test]
    fn the_selection_follows_its_row_when_sorted() {
        let mut harness = many();
        press(&mut harness, Key::ArrowDown);
        press(&mut harness, Key::ArrowDown);
        harness.state_mut().fake.many = Some(20);
        harness.get_by_label("PID").click();
        harness.run_steps(4);
        assert_eq!(chosen(&harness), ["1-1"]);
        harness.state_mut().table.take_focus();
        harness.run_steps(2);
        press(&mut harness, Key::ArrowDown);
        assert_eq!(chosen(&harness), ["0-1"], "the next one, in the new order");
    }

    #[test]
    fn a_program_is_written_once_for_all_its_connections() {
        let answers = crate::fake::canonical().into_iter().map(|mut event| {
            if let Event::ConnectionRows { total, rows, .. } = &mut event {
                let mut row = rows[0].clone();
                *rows = ["a.exe", "a.exe", "a.exe", "b.exe"]
                    .map(|name| {
                        row.id += 1;
                        row.process_name = Some(name.into());
                        row.clone()
                    })
                    .into();
                *total = 4;
            }
            event
        });
        let fake = Fake {
            answers: answers.collect(),
            ..Fake::default()
        };
        let mut harness = stage(View::Connections, fake);
        let written = |harness: &Harness<Stage>, name| {
            let shapes = harness.output().shapes.iter();
            let text = |shape: &&egui::epaint::ClippedShape| matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == name);
            shapes.filter(text).count()
        };
        assert_eq!(
            (written(&harness, "a.exe"), written(&harness, "b.exe")),
            (1, 1)
        );
        // It is still said in each one.
        assert_eq!(harness.get_all_by_label_contains("a.exe").count(), 3);
        // Sorted by something else, the rows of a program are not together.
        harness.get_by_label("Remoto").click();
        harness.run_steps(3);
        assert_eq!(written(&harness, "a.exe"), 3);
    }

    #[test]
    fn dragging_an_edge_changes_a_column_and_a_double_click_puts_it_back() {
        let mut harness = stage(View::Processes, Fake::default());
        let left = |harness: &Harness<Stage>, name| harness.get_by_label(name).rect().left();
        let (first, second) = (left(&harness, "Bajada"), left(&harness, "Subida"));
        let edge = pos2(first, HEAD / 2.0);
        harness.drag_at(edge);
        harness.run_steps(2);
        harness.hover_at(edge + vec2(-60.0, 0.0));
        harness.run_steps(2);
        harness.drop_at(edge + vec2(-60.0, 0.0));
        harness.run_steps(3);
        // It is kept the way eframe does.
        let mut kept = crate::settings::tests::Memory::default();
        harness
            .ctx
            .memory(|memory| eframe::set_value(&mut kept, "egui", memory));
        let mut later = stage(View::Processes, Fake::default());
        assert_eq!(left(&later, "Bajada"), first);
        let kept = eframe::get_value(&kept, "egui").unwrap();
        later.ctx.memory_mut(|memory| *memory = kept);
        later.run_steps(3);
        assert_eq!(left(&later, "Bajada"), left(&harness, "Bajada"));
        // Only that one: the rest move along.
        assert!((left(&harness, "Bajada") - first + 60.0).abs() < 2.0);
        assert!((left(&harness, "Subida") - second + 60.0).abs() < 2.0);
        assert_eq!(
            harness.state().fake.last_query().sort.unwrap().column,
            Column::Recent
        );
        for _ in 0..2 {
            harness.hover_at(edge + vec2(-60.0, 0.0));
            harness.drag_at(edge + vec2(-60.0, 0.0));
            harness.drop_at(edge + vec2(-60.0, 0.0));
            harness.run_steps(2);
        }
        harness.run_steps(2);
        assert_eq!(left(&harness, "Bajada"), first);
    }

    #[test]
    fn says_why_there_is_nothing() {
        let fake = Fake {
            many: Some(0),
            ..Fake::default()
        };
        let mut harness = stage(View::Processes, fake);
        harness.get_by_label("No hay nada que mostrar");
        harness.state_mut().filter = "zzz".into();
        harness.run_steps(3);
        harness.get_by_label("Nada coincide con «zzz»");
        harness.state_mut().table.list = List::Network;
        harness.run_steps(3);
        harness.get_by_label("Nada coincide con «zzz» entre los que usan la red");
        let table = Table::new(View::Connections, None);
        assert!(table.reach.is_some(), "then it says to look in the rest");
    }

    #[test]
    fn says_what_cannot_be_searched() {
        let mut harness = stage(View::Processes, Fake::default());
        assert!(harness.state().table.total() > 0);
        for (filter, said) in [
            ("país:", "Esta tabla no tiene ese dato: «país:»"),
            ("pid:abc", "No se entiende «pid:abc»"),
        ] {
            harness.state_mut().filter = filter.into();
            harness.run_steps(3);
            harness.get_by_label_contains(said);
            assert_eq!(
                harness.state().table.total(),
                0,
                "the ones from before go away"
            );
        }
    }
}
