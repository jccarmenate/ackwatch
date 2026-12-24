//! The table for every view: it only requests and paints the rows in view.

use std::time::{SystemTime, UNIX_EPOCH};

use eframe::egui::{
    self, Align2, EventFilter, FontId, Id, Key, Modifiers, Rect, Role, ScrollArea, Sense, Shape,
    Stroke, StrokeKind, Ui, UiBuilder, WidgetInfo,
    accesskit::SortDirection,
    pos2,
    text::{LayoutJob, TextFormat, TextWrapping},
    vec2,
};
use watcher_protocol::{Command, Event, ProcessKey, Query, RowState, Sort, View};

use crate::{
    look::{Palette, palette},
    poll::Poll,
    texts::Lang,
    views::{Cell, ColumnDef, Line, Page, Tone, columns, growing, page},
};

pub const EVERY: f64 = 0.25;
const ROW: f32 = 24.0;
const HEAD: f32 = 28.0;
const PAD: f32 = 8.0;
/// Extra rows on each side.
const EXTRA: usize = 20;
const STEP: usize = 10;

/// Who the window talks to.
pub type Ask<'a> = &'a mut dyn FnMut(Command) -> Vec<Event>;

pub struct Table {
    view: View,
    /// Inside the detail: only what belongs to this process.
    process: Option<ProcessKey>,
    pub sort: Option<Sort>,
    /// Only the processes that use the network.
    pub only_network: bool,
    poll: Poll<(Query, Lang), Page>,
    top: f32,
    height: f32,
    scroll_to: Option<f32>,
    /// The selected rows and, in case they go out of view, their text.
    selected: Vec<(String, String)>,
    active: Option<Active>,
    focus: bool,
}

/// Row with the focus. `id` is missing until it has been loaded.
struct Active {
    index: usize,
    id: Option<String>,
}

fn copied(line: &Line) -> String {
    let cells: Vec<_> = line.cells.iter().map(Cell::plain).collect();
    cells.join("\t")
}

impl Table {
    pub fn new(view: View, process: Option<ProcessKey>) -> Self {
        Self {
            view,
            process,
            sort: None,
            only_network: false,
            poll: Poll::new(EVERY),
            top: 0.0,
            height: 0.0,
            scroll_to: None,
            selected: Vec::new(),
            active: None,
            focus: false,
        }
    }

    /// The keys of the selected rows.
    pub fn selected(&self) -> impl Iterator<Item = &str> {
        self.selected.iter().map(|(id, _)| &**id)
    }

    /// It gets the keyboard on the next frame.
    pub fn take_focus(&mut self) {
        self.focus = true;
    }

    /// Returns the process of the row that was opened.
    pub fn show(&mut self, ui: &mut Ui, ask: Ask, filter: &str, lang: Lang) -> Option<ProcessKey> {
        let id = ui
            .scope_id()
            .with(("table", self.view as u8, self.process.is_some()));
        self.refresh(ui, ask, filter, lang);
        if std::mem::take(&mut self.focus) {
            ui.memory_mut(|memory| memory.request_focus(id));
        }
        let focused = ui.memory(|memory| memory.has_focus(id));
        let mut opened = None;
        if focused {
            let filter = EventFilter {
                vertical_arrows: true,
                ..EventFilter::default()
            };
            ui.memory_mut(|memory| memory.set_focus_lock_filter(id, filter));
            opened = self.keyboard(ui);
        }

        let mut area = ScrollArea::both().id_salt(id).auto_shrink(false);
        if let Some(top) = self.scroll_to.take() {
            area = area.vertical_scroll_offset(top);
        }
        let colors = palette(ui);
        let frame = ui.available_rect_before_wrap();
        ui.painter().rect_filled(frame, 0.0, colors.paper);
        let clicked = area.show_viewport(ui, |ui, visible| {
            self.top = visible.top();
            self.height = visible.height();
            self.contents(ui, visible, id, focused, filter, lang)
        });
        opened.or(clicked.inner)
    }

    fn refresh(&mut self, ui: &Ui, ask: Ask, filter: &str, lang: Lang) {
        // In steps of 10 rows, so as not to ask on every frame of the scroll.
        let top = self.scroll_to.unwrap_or(self.top);
        let offset = ((top / ROW) as usize / STEP * STEP).saturating_sub(EXTRA);
        let limit = (self.height / ROW).ceil() as usize + 2 * EXTRA + STEP;
        let query = Query {
            view: self.view,
            filter: filter.into(),
            sort: self.sort,
            process: self.process,
            active: self.only_network,
            reach: None,
            offset: offset as u32,
            limit: limit as u32,
        };
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |now| now.as_millis() as u64);
        let nested = self.process.is_some();
        let now = ui.input(|input| input.time);
        self.poll.refresh((query, lang), now, |(query, lang)| {
            let event = ask(Command::Query(query.clone())).into_iter().next()?;
            page(event, nested, *lang, now_ms)
        });
        ui.request_repaint_after_secs(EVERY as f32);

        // The focused row is recognized by its key: its number changes when reordered.
        let (Some(active), Some(page)) = (&mut self.active, self.poll.value()) else {
            return;
        };
        if let Some(id) = &active.id {
            if let Some(found) = page.lines.iter().position(|line| line.id == *id) {
                active.index = page.offset + found;
            }
        } else if let Some(line) = line_at(page, active.index) {
            active.id = Some(line.id.clone());
            self.selected = vec![(line.id.clone(), copied(line))];
        }
    }

    fn select(&mut self, index: usize, add: bool) {
        let line = self.poll.value().and_then(|page| line_at(page, index));
        let line = line.map(|line| (line.id.clone(), copied(line)));
        self.active = Some(Active {
            index,
            id: line.as_ref().map(|(id, _)| id.clone()),
        });
        if !add {
            self.selected.clear();
        }
        if let Some(line) = line {
            match self.selected.iter().position(|(id, _)| *id == line.0) {
                Some(already) => drop(self.selected.remove(already)),
                None => self.selected.push(line),
            }
        }
    }

    fn keyboard(&mut self, ui: &Ui) -> Option<ProcessKey> {
        let total = self.poll.value().map_or(0, |page| page.total);
        if total == 0 {
            return None;
        }
        let page = (((self.height - HEAD) / ROW) as usize)
            .saturating_sub(1)
            .max(1);
        let from = match &self.active {
            Some(active) => active.index,
            None => (self.top / ROW).ceil() as usize,
        };
        let first = self.active.is_none();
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
                let start = index as f32 * ROW;
                let end = start + ROW + HEAD - self.height;
                if start < self.top {
                    self.scroll_to = Some(start);
                } else if end > self.top {
                    self.scroll_to = Some(end);
                }
                return None;
            }
        }
        if ui.input(|input| input.events.contains(&egui::Event::Copy)) && !self.selected.is_empty()
        {
            let page = self.poll.value()?;
            // For those still loaded, the latest known; for the rest, what was there when selected.
            let latest = |(id, old): &(String, String)| {
                let line = page.lines.iter().find(|line| line.id == *id);
                line.map_or_else(|| old.clone(), copied)
            };
            let lines: Vec<_> = self.selected.iter().map(latest).collect();
            ui.copy_text(lines.join("\n"));
        }
        if ui.input_mut(|input| input.consume_key(Modifiers::NONE, Key::Enter)) {
            return line_at(self.poll.value()?, self.active.as_ref()?.index)?.process;
        }
        None
    }

    fn contents(
        &mut self,
        ui: &mut Ui,
        visible: Rect,
        id: Id,
        focused: bool,
        filter: &str,
        lang: Lang,
    ) -> Option<ProcessKey> {
        let colors = palette(ui);
        let defs = columns(self.view, self.process.is_some());
        let total = self.poll.value().map_or(0, |page| page.total);
        let fixed: f32 = defs.iter().map(|def| def.width).sum();
        let width = fixed.max(visible.width());
        ui.set_min_size(vec2(width, total as f32 * ROW + HEAD));
        let origin = ui.max_rect().min;
        let grow = growing(self.view, self.process.is_some());
        let mut left = origin.x;
        let edges: Vec<_> = (0..)
            .zip(defs)
            .map(|(n, def)| {
                let start = left;
                left += def.width + if n == grow { width - fixed } else { 0.0 };
                (start, left)
            })
            .collect();

        let seen = visible.translate(origin.to_vec2());
        let back = ui.interact(seen, id, Sense::click());
        ui.ctx().accesskit_node_builder(id, |node| {
            node.set_role(Role::Grid);
            node.set_row_count(total + 1);
        });
        let (head, body) = seen.split_top_bottom_at_y(seen.top() + HEAD);

        let mut touched = None;
        let mut opened = None;
        if let Some(page) = self.poll.value() {
            let ui = &mut ui.new_child(UiBuilder::new().id_salt("rows"));
            ui.set_clip_rect(ui.clip_rect().intersect(body));
            for (slot, line) in page.lines.iter().enumerate() {
                let index = page.offset + slot;
                let top = origin.y + HEAD + index as f32 * ROW;
                let rect = Rect::from_min_size(pos2(origin.x, top), vec2(width, ROW));
                if !rect.intersects(body) {
                    continue;
                }
                let selected = self.selected.iter().any(|(id, _)| *id == line.id);
                let active = self.active.as_ref().is_some_and(|row| row.index == index);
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
                let fill = match line.state {
                    _ if selected => Some(colors.pick),
                    RowState::New => Some(colors.born),
                    RowState::Closed => Some(colors.gone),
                    RowState::Normal => (index % 2 == 1).then_some(colors.stripe),
                };
                if let Some(fill) = fill {
                    ui.painter().rect_filled(rect, 0.0, fill);
                }
                if active && focused {
                    let ring = Stroke::new(2.0, colors.down);
                    ui.painter()
                        .rect_stroke(rect, 0.0, ring, StrokeKind::Inside);
                }
                let mut hint = None;
                for (n, (cell, &(start, end))) in line.cells.iter().zip(&edges).enumerate() {
                    let rect = Rect::from_x_y_ranges(start + PAD..=end - PAD, rect.y_range());
                    let state = if n == 0 {
                        state_mark(line.state, lang)
                    } else {
                        None
                    };
                    let cut = paint_cell(ui, rect, cell, state, defs[n].end, colors);
                    let over = row
                        .hover_pos()
                        .is_some_and(|at| (start..end).contains(&at.x));
                    if over {
                        hint = cell.help.map(String::from).or(cut.then(|| cell.plain()));
                    }
                }
                if row.double_clicked() {
                    opened = line.process;
                } else if row.clicked() {
                    touched = Some((index, ui.input(|input| input.modifiers.command)));
                }
                if let Some(hint) = hint {
                    row.on_hover_text_at_pointer(hint);
                }
            }
        }
        if let Some((index, add)) = touched {
            self.select(index, add);
        }
        if touched.is_some() || opened.is_some() || back.clicked() {
            back.request_focus();
        }

        ui.painter().rect_filled(head, 0.0, colors.base);
        let below = Stroke::new(1.0, colors.line);
        ui.painter().hline(head.x_range(), head.bottom(), below);
        for (n, (def, &(start, end))) in defs.iter().zip(&edges).enumerate() {
            let rect = Rect::from_x_y_ranges(start..=end, head.y_range());
            self.header(ui, id.with(("column", n)), rect, def, colors, lang);
        }

        if self.poll.value().is_some() && total == 0 {
            let t = lang.t();
            let text = match filter.trim() {
                "" if self.view == View::Firewall => t.fw_nobody.into(),
                "" if self.only_network => t.empty_network.into(),
                "" => t.empty.to_string(),
                _ if self.only_network => t.no_match_network.replace("{filter}", filter),
                _ => t.no_match.replace("{filter}", filter),
            };
            let place = UiBuilder::new().max_rect(body.shrink(24.0));
            ui.new_child(place).colored_label(colors.quiet, text);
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
        let sort = self.sort.filter(|sort| Some(sort.column) == def.id);
        let sense = if def.id.is_some() {
            Sense::click()
        } else {
            Sense::hover()
        };
        let head = ui.interact(rect, id, sense);
        head.widget_info(|| WidgetInfo::labeled(Role::ColumnHeader, true, label));
        if let Some(sort) = sort {
            let direction = match sort.desc {
                true => SortDirection::Descending,
                false => SortDirection::Ascending,
            };
            ui.ctx()
                .accesskit_node_builder(id, |node| node.set_sort_direction(direction));
        }
        if let (true, Some(column)) = (head.clicked(), def.id) {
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

        let strong = sort.is_some() || head.hovered() && def.id.is_some() || head.has_focus();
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
                .add(Shape::convex_polygon(points, ink, Stroke::NONE));
        }
        if head.has_focus() {
            let ring = Stroke::new(2.0, colors.down);
            ui.painter()
                .rect_stroke(rect, 0.0, ring, StrokeKind::Inside);
        }
    }
}

fn state_mark(state: RowState, lang: Lang) -> Option<&'static str> {
    match state {
        RowState::Normal => None,
        RowState::New => Some(lang.t().new),
        RowState::Closed => Some(lang.t().closed),
    }
}

/// The whole row, as heard by someone who cannot see it.
fn spoken(line: &Line, lang: Lang) -> String {
    let mut parts: Vec<_> = line.cells.iter().map(Cell::plain).collect();
    parts.insert(1, state_mark(line.state, lang).unwrap_or_default().into());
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
        max_width: (rect.width() - cell.indent - taken).max(0.0),
        max_rows: 1,
        break_anywhere: true,
        ..TextWrapping::default()
    };
    let galley = painter.layout_job(job);
    let (size, elided) = (galley.size(), galley.elided);
    let left = if end {
        rect.right() - size.x
    } else {
        rect.left() + cell.indent
    };
    painter.galley(pos2(left, rect.center().y - size.y / 2.0), galley, ink);
    let mut left = left + size.x + 8.0;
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
    ui.painter().add(Shape::line(points.collect(), line));
}

fn line_at(page: &Page, index: usize) -> Option<&Line> {
    page.lines.get(index.checked_sub(page.offset)?)
}

#[cfg(test)]
mod tests {
    use eframe::egui::{Event as Input, Modifiers, OutputCommand};
    use egui_kittest::{Harness, kittest::Queryable};
    use watcher_protocol::Column;

    use super::*;
    use crate::fake::{Fake, key};

    struct Stage {
        table: Table,
        fake: Fake,
        filter: String,
        opened: Option<ProcessKey>,
    }

    fn stage(view: View, fake: Fake) -> Harness<'static, Stage> {
        let state = Stage {
            table: Table::new(view, None),
            fake,
            filter: String::new(),
            opened: None,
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
                        opened,
                    } = stage;
                    let row = table.show(ui, &mut |command| fake.ask(command), filter, Lang::Es);
                    *opened = opened.or(row);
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
        selected.iter().map(|(id, _)| id.clone()).collect()
    }

    #[test]
    fn each_view_shows_its_columns_and_rows() {
        for (view, column, row) in [
            (
                View::Processes,
                "Último minuto",
                "chrome.exe 4242 1,5 KB/s 200 B/s 1 MB 2 KB 12 1 Válida, Google LLC PC\\juan",
            ),
            (
                View::Connections,
                "Retransm.",
                "chrome.exe TCP 10.8.0.2:50000 VPN 93.184.216.34:443 example.com ESTABLISHED",
            ),
            (View::Ports, "Alcance", "445 TCP 0.0.0.0, :: Red System 4"),
            (
                View::Firewall,
                "Intentos",
                "Discord.exe Pendiente 162.159.135.232:443 3 ",
            ),
            (
                View::Firewall,
                "Ruta",
                r"curl.exe Permitido — 0 — — C:\curl.exe",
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
        harness.get_by_label_contains("System nuevo 4 — — — — 0 6 — —");
    }

    #[test]
    fn a_header_sorts_down_then_up_then_not() {
        let mut harness = stage(View::Processes, Fake::default());
        let mut sorts = Vec::new();
        for _ in 0..3 {
            harness.get_by_label("Bajada").click();
            harness.run_steps(3);
            let sort = harness.state().fake.last_query().sort;
            sorts.push(sort.map(|sort| (sort.column, sort.desc)));
        }
        let column = Column::DownRate;
        assert_eq!(sorts, [Some((column, true)), Some((column, false)), None]);
        // Text starts at A.
        harness.get_by_label("Nombre").click();
        harness.run_steps(3);
        let sort = harness.state().fake.last_query().sort.unwrap();
        assert_eq!((sort.column, sort.desc), (Column::Name, false));
        for _ in 0..2 {
            harness.get_by_label("Nombre").click();
            harness.run_steps(3);
        }
        harness.get_by_label("Último minuto").click();
        harness.run_steps(3);
        assert_eq!(harness.state().fake.last_query().sort, None);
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
        assert_eq!(harness.state().opened, None);
        press(&mut harness, Key::Enter);
        assert_eq!(harness.state().opened, Some(key(0)));

        let mut harness = many();
        for _ in 0..2 {
            harness.get_by_label_contains("process3 ").click();
        }
        harness.run_steps(3);
        assert_eq!(harness.state().opened, Some(key(3)));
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
                "process{pid}\t{pid}\t1,5 KB/s\t200 B/s\t\t1 MB\t2 KB\t12\t1\tVálida, Google LLC\tPC\\juan"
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
        harness.state_mut().table.only_network = true;
        harness.run_steps(3);
        harness.get_by_label("Nada coincide con «zzz» entre los que usan la red");
    }
}
