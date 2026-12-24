//! Download and upload over time: the last five minutes of a process and the last one of the
//! whole machine.

use eframe::egui::{
    Align, Color32, EventFilter, Key, Layout, Modifiers, Painter, Rect, Role, Sense, Shape, Stroke,
    StrokeKind, Ui, WidgetInfo, pos2, vec2,
};

use crate::{
    format::{age, rate},
    look::palette,
    texts::Lang,
};

const SECONDS: usize = 300;
const MINUTE: usize = 60;

/// One value per second, the latest first and on the right edge.
fn trace(
    painter: &Painter,
    rect: Rect,
    values: impl Iterator<Item = u32>,
    (seconds, max): (usize, u32),
    color: Color32,
) {
    // A little air so the line is not clipped at the maximum or at zero.
    let (top, bottom) = (rect.top() + 2.0, rect.bottom() - 2.0);
    let points = values.take(seconds).enumerate().map(|(ago, value)| {
        let x = rect.right() - ago as f32 / (seconds - 1) as f32 * rect.width();
        let height = value as f32 / max.max(1) as f32;
        pos2(x, bottom - height * (bottom - top))
    });
    painter.add(Shape::line(points.collect(), Stroke::new(2.0, color)));
}

/// The header's: what happened at each instant, on hover.
pub fn minute(ui: &mut Ui, values: &[(u32, u32)], lang: Lang) {
    let (t, colors) = (lang.t(), palette(ui));
    let Some(max) = values.iter().map(|&(down, up)| down.max(up)).max() else {
        return;
    };
    let peak = rate(Some(max.into()), lang);
    ui.allocate_ui(vec2(110.0, 20.0), |ui| {
        ui.set_min_width(110.0);
        ui.colored_label(colors.quiet, t.peak.replace("{max}", &peak));
    });
    let size = vec2(ui.available_width(), ui.available_height() - 12.0);
    let (rect, plot) = ui.allocate_exact_size(size, Sense::hover());
    plot.widget_info(|| {
        let label = t.minute_label.replace("{max}", &peak);
        WidgetInfo::labeled(Role::Image, true, label)
    });
    let painter = ui.painter();
    painter.rect_filled(rect, 0.0, colors.paper);
    let latest = || values.iter().rev().copied();
    let scale = (MINUTE, max);
    trace(painter, rect, latest().map(|(_, up)| up), scale, colors.up);
    trace(
        painter,
        rect,
        latest().map(|(down, _)| down),
        scale,
        colors.down,
    );
    let Some(pos) = plot.hover_pos() else {
        return;
    };
    let last = (MINUTE - 1) as f32;
    let ago = ((rect.right() - pos.x) / rect.width() * last).round() as usize;
    if let Some((down, up)) = latest().nth(ago) {
        let x = rect.right() - ago as f32 / last * rect.width();
        painter.vline(x, rect.y_range(), Stroke::new(1.0, colors.ink));
        let when = match ago {
            0 => t.now.into(),
            _ => t.ago.replace("{time}", &age(0, ago as u64 * 1_000)),
        };
        let (down, up) = (rate(Some(down.into()), lang), rate(Some(up.into()), lang));
        plot.on_hover_text_at_pointer(format!("{when}: ↓ {down}  ↑ {up}"));
    }
}

#[derive(Default)]
pub struct Chart {
    /// Seconds back from the instant pointed at.
    ago: usize,
}

impl Chart {
    /// One value per second; the last one is now. The figures above belong to the instant pointed at.
    pub fn show(&mut self, ui: &mut Ui, down: &[u32], up: &[u32], lang: Lang) {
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

        let size = vec2(ui.available_width(), 96.0);
        let (rect, plot) = ui.allocate_exact_size(size, Sense::click());
        let peak = rate(Some(max.into()), lang);
        plot.widget_info(|| {
            let label = t.chart_label.replace("{max}", &peak);
            WidgetInfo::labeled(Role::Image, true, label)
        });
        let last = (SECONDS - 1) as f32;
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
        let x = |ago: usize| rect.right() - ago as f32 / last * rect.width();
        for (values, color) in [(up, colors.up), (down, colors.down)] {
            let latest = values.iter().rev().copied();
            trace(painter, rect, latest, (SECONDS, max), color);
        }
        if self.ago > 0 {
            let cross = Stroke::new(1.0, colors.ink);
            painter.vline(x(self.ago), rect.y_range(), cross);
        }
        if plot.has_focus() {
            let ring = Stroke::new(2.0, colors.down);
            painter.rect_stroke(rect, 0.0, ring, StrokeKind::Outside);
        }
        ui.horizontal(|ui| {
            ui.colored_label(colors.quiet, ago(SECONDS));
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
            .with_size(vec2(400.0, 200.0))
            .allow_missing_glyphs()
            .with_context_setup(crate::look::install)
            .build_ui_state(
                move |ui, chart: &mut Chart| chart.show(ui, &down, &up, Lang::Es),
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
        let x = plot.right() - 10.0 / 299.0 * plot.width();
        harness.hover_at(eframe::egui::pos2(x, plot.center().y));
        harness.run_steps(3);
        harness.get_by_label("Bajada 1 KB/s");
        harness.get_by_label("hace 10 s");

        harness.remove_cursor();
        harness.run_steps(3);
        harness.get_by_label("Bajada 5 KB/s");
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
