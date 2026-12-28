//! Download and upload over time: the last five minutes of a process or the last one of the
//! whole machine. And the pieces of those that go by bars.

use eframe::egui::{
    Align, Align2, Color32, EventFilter, Key, Layout, Modifiers, Painter, Rect, Response, Role,
    Sense, Shape, Stroke, StrokeKind, Ui, WidgetInfo, pos2, vec2,
};

use crate::{
    format::{age, rate},
    look::palette,
    table::font,
    texts::Lang,
};

pub const FIVE_MINUTES: usize = 300;
pub const MINUTE: usize = 60;
/// For the figures of the scale.
pub const SCALE: f32 = 64.0;
/// A little air so the line is not clipped at the maximum or at zero.
const AIR: f32 = 2.0;

pub fn height(rect: Rect, share: f32) -> f32 {
    rect.bottom() - AIR - share * (rect.height() - 2.0 * AIR)
}

/// One value per second, the latest first and on the right edge.
fn trace(
    painter: &Painter,
    rect: Rect,
    values: impl Iterator<Item = u32>,
    (seconds, top): (usize, u64),
    color: Color32,
) {
    let points = values.take(seconds).enumerate().map(|(ago, value)| {
        let x = rect.right() - ago as f32 / (seconds - 1) as f32 * rect.width();
        pos2(x, height(rect, value as f32 / top as f32))
    });
    painter.add(Shape::line(points.collect(), Stroke::new(2.0, color)));
}

/// The top of the scale, so that its four parts are round figures.
pub fn ceiling(max: u64) -> u64 {
    max.checked_next_power_of_two().unwrap_or(max).max(1_024)
}

/// What a color means, and how much of it there is.
pub fn key(ui: &mut Ui, color: Color32, name: &str, value: &str) {
    let (key, _) = ui.allocate_exact_size(vec2(12.0, 8.0), Sense::hover());
    ui.painter().rect_filled(key, 0.0, color);
    ui.label(format!("{name} {value}"));
    ui.add_space(8.0);
}

/// Which bar is pointed at, with the mouse or with the arrows. Whether it is chosen.
pub fn point(ui: &Ui, plot: &Response, rect: Rect, count: usize, at: &mut Option<usize>) -> bool {
    let last = count.saturating_sub(1);
    if let Some(pos) = plot.hover_pos() {
        let inside = count > 0 && rect.x_range().contains(pos.x);
        let bar = (pos.x - rect.left()) / rect.width() * count as f32;
        *at = inside.then_some((bar as usize).min(last));
    } else if !plot.has_focus() {
        *at = None;
    }
    let mut chosen = plot.clicked();
    if plot.has_focus() {
        let filter = EventFilter {
            horizontal_arrows: true,
            ..EventFilter::default()
        };
        ui.memory_mut(|memory| memory.set_focus_lock_filter(plot.id, filter));
        let pressed = |key| ui.input_mut(|input| input.consume_key(Modifiers::NONE, key));
        if pressed(Key::ArrowLeft) {
            *at = Some(at.map_or(last, |at| at.saturating_sub(1)));
        }
        if pressed(Key::ArrowRight) {
            *at = Some(at.map_or(0, |at| (at + 1).min(last)));
        }
        chosen |= pressed(Key::Enter);
    }
    chosen
}

/// The lines of the scale, with their figures.
pub fn scale(ui: &Ui, rect: Rect, top: u64, text: impl Fn(u64) -> String) {
    let colors = palette(ui);
    for (part, align) in [
        (0, Align2::RIGHT_BOTTOM),
        (1, Align2::RIGHT_CENTER),
        (2, Align2::RIGHT_TOP),
    ] {
        let y = height(rect, part as f32 / 2.0);
        let line = Stroke::new(1.0, colors.line);
        ui.painter().hline(rect.x_range(), y, line);
        let at = pos2(rect.left() - 6.0, y);
        let text = text(top / 2 * part);
        ui.painter().text(at, align, text, font(11.0), colors.quiet);
    }
}

/// One on top of another, from the bottom up.
pub fn bar<const N: usize>(painter: &Painter, column: Rect, top: u64, parts: [(u64, Color32); N]) {
    let share = |value: u64| height(column, value as f32 / top as f32);
    let gap = if column.width() < 6.0 { 0.5 } else { 1.0 };
    let x = column.left() + gap..=column.right() - gap;
    let mut from = 0;
    for (value, color) in parts {
        let to = from + value;
        if value > 0 {
            // However little, it has to be seen.
            let y = share(to).min(share(from) - 1.0)..=share(from);
            painter.rect_filled(Rect::from_x_y_ranges(x.clone(), y), 0.0, color);
        }
        from = to;
    }
}

/// Around what has the keyboard.
pub fn ring(ui: &Ui, plot: &Response, rect: Rect) {
    if plot.has_focus() {
        let ring = Stroke::new(2.0, palette(ui).down);
        ui.painter()
            .rect_stroke(rect, 0.0, ring, StrokeKind::Outside);
    }
}

#[derive(Default)]
pub struct Chart {
    /// Seconds back from the instant pointed at.
    ago: usize,
}

impl Chart {
    /// One value per second; the last one is now. The figures above belong to the instant pointed at.
    /// It takes up all the room there is.
    pub fn show(&mut self, ui: &mut Ui, (down, up): (&[u32], &[u32]), seconds: usize, lang: Lang) {
        let colors = palette(ui);
        let oldest = down.len().saturating_sub(1);
        let at = self.ago.min(oldest);
        let max = down.iter().chain(up).copied().max().unwrap_or(0);
        let t = lang.t();
        let value = |values: &[u32]| {
            let index = values.len().checked_sub(1 + at);
            rate(index.map(|index| values[index].into()), lang)
        };
        let ago = |seconds: usize| t.ago.replace("{time}", &age(0, seconds as u64 * 1_000));
        ui.horizontal(|ui| {
            for (name, values, color) in
                [(t.down_rate, down, colors.down), (t.up_rate, up, colors.up)]
            {
                let (key, _) = ui.allocate_exact_size(vec2(12.0, 3.0), Sense::hover());
                ui.painter().rect_filled(key, 0.0, color);
                ui.label(format!("{name} {}", value(values)));
                ui.add_space(8.0);
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let when = if at == 0 { t.now.into() } else { ago(at) };
                ui.colored_label(colors.quiet, when);
            });
        });

        // The last line, with its gap.
        let below = 27.0 + ui.spacing().item_spacing.y;
        let size = vec2(
            ui.available_width(),
            (ui.available_height() - below).max(60.0),
        );
        let (mut rect, plot) = ui.allocate_exact_size(size, Sense::click());
        rect.min.x += SCALE;
        let peak = rate(Some(max.into()), lang);
        plot.widget_info(|| {
            let label = match seconds {
                MINUTE => t.minute_label,
                _ => t.chart_label,
            };
            let label = label.replace("{max}", &peak);
            WidgetInfo::labeled(Role::Image, true, label)
        });
        let last = (seconds - 1) as f32;
        if let Some(pos) = plot.hover_pos() {
            let ago = (rect.right() - pos.x) / rect.width() * last;
            self.ago = (ago.round().max(0.0) as usize).min(oldest);
        } else if !plot.has_focus() {
            self.ago = 0;
        }
        if plot.has_focus() {
            let filter = EventFilter {
                horizontal_arrows: true,
                ..EventFilter::default()
            };
            ui.memory_mut(|memory| memory.set_focus_lock_filter(plot.id, filter));
            let pressed = |key| ui.input_mut(|input| input.consume_key(Modifiers::NONE, key));
            if pressed(Key::ArrowLeft) {
                self.ago = (at + 1).min(oldest);
            }
            if pressed(Key::ArrowRight) {
                self.ago = at.saturating_sub(1);
            }
        }

        let painter = ui.painter();
        painter.rect_filled(rect, 0.0, colors.base);
        let top = ceiling(max.into());
        for part in 0..=4 {
            let y = height(rect, part as f32 / 4.0);
            painter.hline(rect.x_range(), y, Stroke::new(1.0, colors.line));
            // With little room, the figures would touch.
            if part % 2 == 1 && rect.height() < 100.0 {
                continue;
            }
            let align = match part {
                0 => Align2::RIGHT_BOTTOM,
                4 => Align2::RIGHT_TOP,
                _ => Align2::RIGHT_CENTER,
            };
            let text = rate(Some(top * part / 4), lang);
            painter.text(
                pos2(rect.left() - 6.0, y),
                align,
                text,
                font(11.0),
                colors.quiet,
            );
        }
        let x = |ago: usize| rect.right() - ago as f32 / last * rect.width();
        for (values, color) in [(up, colors.up), (down, colors.down)] {
            let latest = values.iter().rev().copied();
            trace(painter, rect, latest, (seconds, top), color);
        }
        if self.ago > 0 {
            let cross = Stroke::new(1.0, colors.ink);
            painter.vline(x(self.ago), rect.y_range(), cross);
        }
        ring(ui, &plot, rect);
        ui.horizontal(|ui| {
            ui.add_space(SCALE);
            ui.colored_label(colors.quiet, ago(seconds));
            ui.colored_label(colors.quiet, t.peak.replace("{max}", &peak));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.colored_label(colors.quiet, t.now);
            });
        });
    }
}

#[cfg(test)]
mod tests {
    use eframe::egui::{Key, Role};
    use egui_kittest::{Harness, kittest::Queryable};

    use super::*;

    fn stage(down: Vec<u32>) -> Harness<'static, Chart> {
        let up = vec![0; down.len()];
        let mut harness = Harness::builder()
            .with_size(vec2(464.0, 200.0))
            .allow_missing_glyphs()
            .with_context_setup(crate::look::install)
            .build_ui_state(
                move |ui, chart: &mut Chart| chart.show(ui, (&down, &up), FIVE_MINUTES, Lang::Es),
                Chart::default(),
            );
        harness.run_steps(2);
        harness
    }

    #[test]
    fn the_figures_are_those_of_the_marked_instant() {
        // 10 s ago, 1 KB/s; now, 5 KB/s.
        let mut down = vec![0; 300];
        (down[289], down[299]) = (1_024, 5_120);
        let mut harness = stage(down);
        harness.get_by_label("Bajada 5 KB/s");
        harness.get_by_label("Subida 0");
        assert_eq!(harness.get_all_by_label("ahora").count(), 2);
        harness.get_by_label("máx. 5 KB/s");

        let plot = harness.get_by_role(Role::Image).rect();
        let x = plot.right() - 10.0 / 299.0 * (plot.width() - SCALE);
        harness.hover_at(eframe::egui::pos2(x, plot.center().y));
        harness.run_steps(3);
        harness.get_by_label("Bajada 1 KB/s");
        harness.get_by_label("hace 10 s");

        harness.remove_cursor();
        harness.run_steps(3);
        harness.get_by_label("Bajada 5 KB/s");
    }

    #[test]
    fn the_scale_has_round_figures_above_the_maximum() {
        for (max, top) in [
            (0, 1_024),
            (1_024, 1_024),
            (1_025, 2_048),
            (37_000, 65_536),
            (u64::from(u32::MAX), 1 << 32),
            (u64::MAX, u64::MAX),
        ] {
            assert_eq!(ceiling(max), top, "{max}");
        }
    }

    #[test]
    fn arrows_walk_through_the_known_seconds() {
        let mut harness = stage(vec![1_024, 2_048, 3_072]);
        harness.get_by_role(Role::Image).focus();
        harness.run_steps(2);
        for (key, figure) in [
            (Key::ArrowLeft, "Bajada 2 KB/s"),
            (Key::ArrowLeft, "Bajada 1 KB/s"),
            (Key::ArrowLeft, "Bajada 1 KB/s"),
            (Key::ArrowRight, "Bajada 2 KB/s"),
            (Key::ArrowRight, "Bajada 3 KB/s"),
            (Key::ArrowRight, "Bajada 3 KB/s"),
        ] {
            harness.key_press(key);
            harness.run_steps(3);
            harness.get_by_label(figure);
        }
    }

    #[test]
    fn nothing_measured_yet_is_unknown() {
        stage(Vec::new()).get_by_label("Bajada —");
    }
}
