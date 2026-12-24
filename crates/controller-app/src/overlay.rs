//! The overlay: speed and the application using the most.

use crate::{
    format::rate,
    look::{DARK, Palette, signs_font},
    settings::Corner,
    texts::Lang,
    window::Status,
};
use eframe::egui::{
    Align, Color32, Frame, Label, Layout, Margin, Pos2, RichText, Role, Ui, Vec2, WidgetInfo, pos2,
    text::{LayoutJob, TextFormat},
    vec2,
};

/// Distance to the screen edges, in points.
const MARGIN: f32 = 12.0;
const PADDING: Margin = Margin::symmetric(10, 0);
/// Fixed, so that nothing moves as the figures change.
const SPEED: f32 = 84.0;
const NAME: f32 = 110.0;

/// Without the traffic of each program there is no name to keep room for.
pub fn size(status: &Status) -> Vec2 {
    let name = if status.reason.is_none() { NAME } else { 0.0 };
    vec2(2.0 * SPEED + name + PADDING.sum().x, 28.0)
}

/// Gap between two small windows.
const GAP: f32 = 8.0;

/// Next to another window in the same corner, towards the center of the screen.
pub fn beside(at: Pos2, other: Vec2, corner: Corner) -> Pos2 {
    let step = vec2(0.0, other.y + GAP);
    match corner {
        Corner::TopLeft | Corner::TopRight => at + step,
        Corner::BottomLeft | Corner::BottomRight => at - step,
    }
}

/// Where it goes, in points. `area`, in pixels: left, top, right and bottom.
pub fn place(area: [i32; 4], scale: f32, size: Vec2, corner: Corner) -> Pos2 {
    let [left, top, right, bottom] = area.map(|edge| edge as f32 / scale);
    let (right, bottom) = (right - size.x - MARGIN, bottom - size.y - MARGIN);
    let (left, top) = (left + MARGIN, top + MARGIN);
    match corner {
        Corner::TopLeft => pos2(left, top),
        Corner::TopRight => pos2(right, top),
        Corner::BottomLeft => pos2(left, bottom),
        Corner::BottomRight => pos2(right, bottom),
    }
}

/// The whole machine's, small. Also in the status bar.
pub fn speeds(ui: &mut Ui, status: &Status, colors: &Palette, ink: Color32, lang: Lang) {
    let t = lang.t();
    for (arrow, name, value, color) in [
        ("↓", t.total_down, status.down, colors.down),
        ("↑", t.total_up, status.up, colors.up),
    ] {
        let value = rate(value, lang);
        let mut text = LayoutJob::default();
        let style = |color| TextFormat::simple(signs_font(13.0), color);
        text.append(arrow, 0.0, style(color));
        text.append(&value, 4.0, style(ink));
        let room = vec2(SPEED, ui.available_height());
        ui.allocate_ui_with_layout(room, Layout::left_to_right(Align::Center), |ui| {
            ui.set_min_width(SPEED);
            let label = ui.label(text);
            label.widget_info(|| WidgetInfo::labeled(Role::Label, true, format!("{name} {value}")));
        });
    }
}

pub fn show(ui: &mut Ui, status: &Status, lang: Lang) {
    let back = Frame::new()
        .fill(Color32::from_black_alpha(190))
        .corner_radius(6)
        .inner_margin(PADDING);
    back.show(ui, |ui| {
        ui.set_min_size(ui.available_size());
        ui.spacing_mut().item_spacing.x = 0.0;
        ui.horizontal_centered(|ui| {
            speeds(ui, status, &DARK, Color32::WHITE, lang);
            if let Some(top) = &status.top {
                let name = RichText::new(&top.name).size(12.0).color(DARK.quiet);
                ui.add(Label::new(name).truncate());
            }
        });
    });
}

#[cfg(test)]
mod tests {
    use controller_protocol::{BasicReason, TopProcess};
    use eframe::egui::Rect;
    use egui_kittest::{Harness, kittest::Queryable};

    use super::*;

    fn stage(status: Status) -> Harness<'static> {
        let mut harness = Harness::builder()
            .with_size(size(&status))
            .allow_missing_glyphs()
            .with_context_setup(crate::look::install)
            .build_ui(move |ui| show(ui, &status, Lang::Es));
        harness.run_steps(2);
        harness
    }

    fn measuring(name: &str) -> Status {
        Status {
            down: Some(13_000_000),
            up: Some(317_440),
            top: Some(TopProcess {
                name: name.into(),
                rate: 12_373_196,
            }),
            ..Status::default()
        }
    }

    #[test]
    fn two_small_windows_never_overlap() {
        let area = [0, 0, 1920, 1040];
        let (first, second) = (size(&Status::default()), crate::notice::SIZE);
        for corner in [
            Corner::TopLeft,
            Corner::TopRight,
            Corner::BottomLeft,
            Corner::BottomRight,
        ] {
            let a = Rect::from_min_size(place(area, 1.0, first, corner), first);
            let at = beside(place(area, 1.0, second, corner), first, corner);
            let b = Rect::from_min_size(at, second);
            assert!(!a.intersects(b), "{a} {b}");
            assert!(b.top() > 0.0 && b.bottom() < 1040.0);
        }
    }

    #[test]
    fn tells_the_speed_and_who_uses_most_in_one_line() {
        let harness = stage(measuring("chrome.exe"));
        let down = harness.get_by_label("Bajada total 12,4 MB/s").rect();
        let up = harness.get_by_label("Subida total 310 KB/s").rect();
        let name = harness.get_by_label("chrome.exe").rect();
        assert!(down.right() < up.left() && up.right() < name.left());
        for rect in [up, name] {
            assert!((rect.center().y - down.center().y).abs() < 2.0, "{rect}");
        }
        assert!(harness.query_by_label_contains("11,8").is_none());
    }

    #[test]
    fn a_long_name_is_cut() {
        let long = "a-very-long-program-name-that-does-not-fit-anywhere-at-all.exe";
        let status = measuring(long);
        let room = size(&status);
        let name = stage(status).get_by_label(long).rect();
        assert!(name.right() <= room.x, "{name} {room}");
    }

    #[test]
    fn the_longest_figure_fits_and_moves_nothing() {
        let up = |down| {
            let harness = stage(Status {
                down: Some(down),
                up: Some(0),
                ..Status::default()
            });
            let down = harness.get_by_label_contains("Bajada total").rect();
            let up = harness.get_by_label("Subida total 0").rect();
            assert!(down.right() < up.left(), "{down} {up}");
            up
        };
        assert_eq!(up(0), up(1_023 * 1_024));
    }

    #[test]
    fn without_administrator_only_the_speed() {
        let status = Status {
            down: Some(2_048),
            up: None,
            reason: Some(BasicReason::NotElevated),
            ..Status::default()
        };
        // Nothing to keep room for.
        assert!(size(&status).x < size(&measuring("chrome.exe")).x);
        let harness = stage(status);
        harness.get_by_label("Bajada total 2 KB/s");
        harness.get_by_label("Subida total —");
        assert!(harness.query_by_label_contains("administrador").is_none());
    }

    #[test]
    fn stays_inside_the_corner_of_any_screen() {
        let size = vec2(260.0, 64.0);
        // Taskbar at the bottom, at 150%.
        let area = [0, 0, 2560, 1528];
        for (corner, x, y) in [
            (Corner::TopLeft, 12.0, 12.0),
            (Corner::TopRight, 2560.0 / 1.5 - 272.0, 12.0),
            (Corner::BottomLeft, 12.0, 1528.0 / 1.5 - 76.0),
            (
                Corner::BottomRight,
                2560.0 / 1.5 - 272.0,
                1528.0 / 1.5 - 76.0,
            ),
        ] {
            assert_eq!(place(area, 1.5, size, corner), pos2(x, y));
        }
        // Taskbar on the left and at the top, at 100%.
        let area = [60, 40, 1920, 1080];
        assert_eq!(place(area, 1.0, size, Corner::TopLeft), pos2(72.0, 52.0));
    }
}
