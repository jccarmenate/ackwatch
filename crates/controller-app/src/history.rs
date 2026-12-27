//! What is above the history: which part of it is shown, and its chart.

use controller_protocol::{By, Command, Event, Past, date};
use eframe::egui::{
    Align, Align2, Button, Checkbox, EventFilter, Frame, Id, Key, Label, Layout, Modal, Modifiers,
    Rect, RichText, Role, Sense, Stroke, StrokeKind, Ui, WidgetInfo, pos2, vec2,
};

use crate::{
    chart::{ceiling, height},
    format::bytes,
    look::palette,
    table::{Ask, Table, font},
    texts::{Lang, Texts},
    window::Told,
};

/// What the engine keeps: 52 weeks.
const YEAR: u32 = 364;
/// For the figures of the scale.
const SCALE: f32 = 64.0;

/// The part that is not rows.
#[derive(Clone)]
pub struct Story {
    pub bars: Vec<(u64, u64)>,
    pub first_day: u32,
    pub loading: bool,
    pub keeping: bool,
}

pub struct History {
    past: Past,
    /// The bar pointed at.
    at: Option<usize>,
    /// It is being asked whether to delete it all.
    clearing: bool,
}

/// Like `24 dic`.
pub fn day(day: u32, t: &'static Texts) -> String {
    let (_, month, day) = date(day);
    let month = t.months.split(' ').nth(month as usize - 1);
    format!("{day} {}", month.unwrap_or_default())
}

/// Like `24 dic 2026`, or two of them.
fn stretch(first: u32, days: u32, t: &'static Texts) -> String {
    let last = first + days - 1;
    let (from, to) = (date(first).0, date(last).0);
    let end = format!("{} {to}", day(last, t));
    match days {
        1 => end,
        _ if from == to => format!("{} – {end}", day(first, t)),
        _ => format!("{} {from} – {end}", day(first, t)),
    }
}

impl History {
    pub fn new() -> Self {
        Self {
            past: Past {
                days: 1,
                back: 0,
                by: By::Connection,
            },
            at: None,
            clearing: false,
        }
    }

    pub fn past(&self) -> Past {
        self.past
    }

    /// Which part, and how it is added up.
    pub fn bar(&mut self, ui: &mut Ui, table: &Table, lang: Lang) {
        let t = lang.t();
        let story = table.story();
        ui.spacing_mut().item_spacing.x = 4.0;
        for (days, name) in [
            (1, t.history_day),
            (7, t.history_week),
            (30, t.history_month),
            (YEAR, t.history_year),
        ] {
            if ui.selectable_label(self.past.days == days, name).clicked() {
                (self.past.days, self.past.back) = (days, 0);
            }
        }
        ui.add_space(8.0);
        let Past { days, back, .. } = self.past;
        let arrow = |ui: &mut Ui, sign: &str, name: &'static str, on: bool| {
            let button = ui.add_enabled(on, Button::new(sign)).on_hover_text(name);
            button.widget_info(|| WidgetInfo::labeled(Role::Button, on, name));
            button.clicked()
        };
        if arrow(ui, "‹", t.history_before, back + days < YEAR) {
            self.past.back = back + days;
        }
        if arrow(ui, "›", t.history_after, back > 0) {
            self.past.back = back.saturating_sub(days);
        }
        if let Some(story) = story {
            ui.label(stretch(story.first_day, days, t));
        }
        ui.add_space(8.0);
        for (by, name) in [
            (By::Connection, t.connections),
            (By::Application, t.history_applications),
            (By::Destination, t.history_destinations),
            (By::Country, t.history_countries),
        ] {
            ui.selectable_value(&mut self.past.by, by, name);
        }
    }

    /// Whether it is kept, on the right. What there is to say about what was done.
    pub fn keep(&mut self, ui: &mut Ui, ask: Ask, table: &Table, lang: Lang) -> Option<Told> {
        let t = lang.t();
        let mut message = None;
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let able = table.can_limit;
            let clear = ui.add_enabled(able, Button::new(t.history_clear));
            self.clearing |= clear.on_disabled_hover_text(t.history_admin).clicked();
            let mut on = table.story().is_some_and(|story| story.keeping);
            let keep = ui.add_enabled(able, Checkbox::new(&mut on, t.history_keep));
            let keep = keep.on_hover_text(t.history_keep_help);
            if keep.on_disabled_hover_text(t.history_admin).changed() {
                let done = if on { t.history_on } else { t.history_off };
                message = Some(order(ask, Command::KeepHistory { on }, done, t));
            }
        });
        message
    }

    /// Whether to delete it all, if that was asked for.
    pub fn confirm(&mut self, ui: &Ui, ask: Ask, lang: Lang) -> Option<Told> {
        if !self.clearing {
            return None;
        }
        let t = lang.t();
        let mut message = None;
        let frame = Frame::popup(ui.style()).inner_margin(16);
        let modal = Modal::new(Id::unique("clear")).frame(frame);
        let modal = modal.show(ui.ctx(), |ui| {
            ui.set_width(360.0);
            ui.spacing_mut().item_spacing.y = 8.0;
            ui.label(RichText::new(t.history_clear_title).size(16.0));
            ui.add(Label::new(t.history_clear_help).wrap());
            ui.horizontal(|ui| {
                if ui.button(t.history_clear_all).clicked() {
                    message = Some(order(ask, Command::ClearHistory, t.history_cleared, t));
                }
                let cancel = ui.button(t.cancel);
                if ui.memory(|memory| memory.focused().is_none()) {
                    cancel.request_focus();
                }
                cancel.clicked()
            })
            .inner
        });
        if modal.should_close() || modal.inner || message.is_some() {
            self.clearing = false;
        }
        message
    }

    /// One bar for each hour, day or week. Choosing one goes into it.
    pub fn chart(&mut self, ui: &mut Ui, story: Option<&Story>, lang: Lang) {
        let t = lang.t();
        let colors = palette(ui);
        let Past { days, back, .. } = self.past;
        // Until the engine answers, there is what was asked before.
        let count = match days {
            1 => 24,
            2..=31 => days,
            _ => days.div_ceil(7),
        } as usize;
        let empty = vec![(0, 0); count];
        let (bars, first) = match story.filter(|story| story.bars.len() == count) {
            Some(story) => (&story.bars, story.first_day),
            None => (&empty, 0),
        };
        let name = |bar: usize| match days {
            1 => format!("{bar}:00"),
            2..=31 => day(first + bar as u32, t),
            _ => day(first + bar as u32 * 7, t),
        };
        let whole = |bar: usize| match days {
            1 => format!("{bar}:00–{}:00", bar + 1),
            2..=31 => stretch(first + bar as u32, 1, t),
            _ => stretch(first + bar as u32 * 7, 7, t),
        };
        self.at = self.at.filter(|at| *at < count);
        let all = bars
            .iter()
            .fold((0, 0), |all, bar| (all.0 + bar.0, all.1 + bar.1));
        let (what, (down, up)) = match self.at {
            Some(at) => (whole(at), bars[at]),
            None => (t.history_total.into(), all),
        };
        ui.horizontal(|ui| {
            for (name, value, color) in [(t.received, down, colors.down), (t.sent, up, colors.up)] {
                let (key, _) = ui.allocate_exact_size(vec2(12.0, 8.0), Sense::hover());
                ui.painter().rect_filled(key, 0.0, color);
                ui.label(format!("{name} {}", bytes(Some(value), lang)));
                ui.add_space(8.0);
            }
            ui.colored_label(colors.quiet, what);
            if story.is_some_and(|story| story.loading) {
                ui.colored_label(colors.quiet, t.history_loading);
            }
        });

        let size = vec2(
            ui.available_width(),
            (ui.available_height() - 18.0).max(40.0),
        );
        let (mut rect, plot) = ui.allocate_exact_size(size, Sense::click());
        rect.min.x += SCALE;
        let peak = bars.iter().map(|(down, up)| down + up).max().unwrap_or(0);
        plot.widget_info(|| {
            let peak = bytes(Some(peak), lang);
            WidgetInfo::labeled(Role::Image, true, t.history_chart.replace("{max}", &peak))
        });
        let step = rect.width() / count as f32;
        if let Some(pos) = plot.hover_pos() {
            let inside = rect.x_range().contains(pos.x);
            let bar = ((pos.x - rect.left()) / step) as usize;
            self.at = inside.then_some(bar.min(count - 1));
        } else if !plot.has_focus() {
            self.at = None;
        }
        let mut enter = plot.clicked();
        if plot.has_focus() {
            let filter = EventFilter {
                horizontal_arrows: true,
                ..EventFilter::default()
            };
            ui.memory_mut(|memory| memory.set_focus_lock_filter(plot.id, filter));
            let pressed = |key| ui.input_mut(|input| input.consume_key(Modifiers::NONE, key));
            if pressed(Key::ArrowLeft) {
                self.at = Some(self.at.map_or(count - 1, |at| at.saturating_sub(1)));
            }
            if pressed(Key::ArrowRight) {
                self.at = Some(self.at.map_or(0, |at| (at + 1).min(count - 1)));
            }
            enter |= pressed(Key::Enter);
        }

        let painter = ui.painter();
        painter.rect_filled(rect, 0.0, colors.base);
        let top = ceiling(peak);
        for (part, align) in [
            (0, Align2::RIGHT_BOTTOM),
            (1, Align2::RIGHT_CENTER),
            (2, Align2::RIGHT_TOP),
        ] {
            let y = height(rect, part as f32 / 2.0);
            painter.hline(rect.x_range(), y, Stroke::new(1.0, colors.line));
            let text = bytes(Some(top / 2 * part), lang);
            let at = pos2(rect.left() - 6.0, y);
            painter.text(at, align, text, font(11.0), colors.quiet);
        }
        for (n, &(down, up)) in bars.iter().enumerate() {
            let left = rect.left() + n as f32 * step;
            let column = rect.with_min_x(left).with_max_x(left + step);
            if self.at == Some(n) {
                painter.rect_filled(column, 0.0, colors.pick);
            }
            let share = |value: u64| height(rect, value as f32 / top as f32);
            let x = left + 1.0..=(left + step - 1.0);
            for (from, to, color) in [(0, down, colors.down), (down, down + up, colors.up)] {
                if to > from {
                    // However little, it has to be seen.
                    let y = share(to).min(share(from) - 1.0)..=share(from);
                    painter.rect_filled(Rect::from_x_y_ranges(x.clone(), y), 0.0, color);
                }
            }
            if n % count.div_ceil(8) == 0 && (days == 1 || first > 0) {
                let at = pos2(left + 1.0, rect.bottom() + 3.0);
                painter.text(at, Align2::LEFT_TOP, name(n), font(11.0), colors.quiet);
            }
        }
        if plot.has_focus() {
            let ring = Stroke::new(2.0, colors.down);
            painter.rect_stroke(rect, 0.0, ring, StrokeKind::Outside);
        }
        if enter
            && days > 1
            && let Some(at) = self.at
        {
            let inside = if days <= 31 { 1 } else { 7 };
            self.past.days = inside;
            self.past.back = back + days - inside * (at as u32 + 1);
            self.at = None;
        }
    }
}

fn order(ask: Ask, order: Command, done: &str, t: &Texts) -> Told {
    match ask(order).into_iter().next() {
        Some(Event::Error { message, .. }) => {
            Told::Failed(t.ignore_failed.replace("{why}", &message))
        }
        _ => Told::Done(done.into()),
    }
}
