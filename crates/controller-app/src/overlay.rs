//! The overlay: speed and the application using the most. And the dialog where it is edited.

use crate::{
    format::rate,
    look::{DARK, LIGHT, Palette, palette, signs_font},
    settings::{Corner, Settings, Size, Style},
    texts::Lang,
    window::Status,
};
use eframe::egui::{
    Align, Button, Checkbox, Color32, CursorIcon, Frame, Grid, Id, Label, Layout, Margin, Modal,
    Pos2, Rect, RichText, Role, Sense, Slider, Stroke, StrokeKind, Ui, Vec2, WidgetInfo, pos2,
    text::{LayoutJob, TextFormat},
    vec2,
};

/// Distance to the screen edges, in points.
const MARGIN: f32 = 12.0;
const PADDING: Margin = Margin::symmetric(10, 0);
/// Fixed, so that nothing moves as the figures change.
const SPEED: f32 = 84.0;
const NAME: f32 = 110.0;

fn zoom(style: &Style) -> f32 {
    match style.size {
        Size::Small => 0.85,
        Size::Normal => 1.0,
        Size::Large => 1.35,
    }
}

/// The name is all there is: without one, there has to be something in its place.
fn only_name(style: &Style) -> bool {
    !style.down && !style.up
}

/// Without the traffic of each program there is no name to keep room for.
pub fn size(status: &Status, style: &Style) -> Vec2 {
    let speeds = f32::from(u8::from(style.down) + u8::from(style.up));
    let named = style.top && (status.reason.is_none() || only_name(style));
    let name = if named { NAME } else { 0.0 };
    vec2(speeds * SPEED + name + PADDING.sum().x, 28.0) * zoom(style)
}

/// Gap between two small windows.
const GAP: f32 = 8.0;

/// If it would cover another window, next to it, towards the center of the screen.
pub fn beside(at: Pos2, size: Vec2, other: Rect, corner: Corner) -> Pos2 {
    if !Rect::from_min_size(at, size).intersects(other) {
        return at;
    }
    match corner {
        Corner::TopLeft | Corner::TopRight => pos2(at.x, other.bottom() + GAP),
        Corner::BottomLeft | Corner::BottomRight => pos2(at.x, other.top() - GAP - size.y),
    }
}

/// The closest place to `at` where all of it is seen. In pixels.
pub fn inside(area: [i32; 4], size: Vec2, at: [i32; 2]) -> [i32; 2] {
    let [left, top, right, bottom] = area;
    let fit = |at: i32, from: i32, to: i32, long: f32| at.min(to - long.ceil() as i32).max(from);
    [
        fit(at[0], left, right, size.x),
        fit(at[1], top, bottom, size.y),
    ]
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
pub fn speeds(
    ui: &mut Ui,
    status: &Status,
    style: &Style,
    colors: &Palette,
    ink: Color32,
    lang: Lang,
) {
    let t = lang.t();
    let zoom = zoom(style);
    for (shown, arrow, name, value, color) in [
        (style.down, "↓", t.total_down, status.down, colors.down),
        (style.up, "↑", t.total_up, status.up, colors.up),
    ] {
        if !shown {
            continue;
        }
        let value = rate(value, lang);
        let mut text = LayoutJob::default();
        let style = |color| TextFormat::simple(signs_font(13.0 * zoom), color);
        text.append(arrow, 0.0, style(color));
        text.append(&value, 4.0 * zoom, style(ink));
        let room = vec2(SPEED * zoom, ui.available_height());
        ui.allocate_ui_with_layout(room, Layout::left_to_right(Align::Center), |ui| {
            ui.set_min_width(SPEED * zoom);
            let label = ui.label(text);
            label.widget_info(|| WidgetInfo::labeled(Role::Label, true, format!("{name} {value}")));
        });
    }
}

/// `editing`: it can be grabbed. Whether it has just been.
pub fn show(ui: &mut Ui, status: &Status, style: &Style, editing: bool, lang: Lang) -> bool {
    let shade = (u32::from(style.opacity.min(100)) * 255 / 100) as u8;
    let (fill, colors, ink) = match style.light {
        true => (Color32::from_white_alpha(shade), &LIGHT, LIGHT.ink),
        false => (Color32::from_black_alpha(shade), &DARK, Color32::WHITE),
    };
    let whole = ui.max_rect();
    let back = Frame::new()
        .fill(fill)
        .corner_radius(6)
        .inner_margin(PADDING * zoom(style));
    back.show(ui, |ui| {
        ui.set_min_size(ui.available_size());
        ui.spacing_mut().item_spacing.x = 0.0;
        ui.horizontal_centered(|ui| {
            speeds(ui, status, style, colors, ink, lang);
            let name = status.top.as_ref().map(|top| top.name.as_str());
            let name = name.or(only_name(style).then_some("—"));
            if let Some(name) = name.filter(|_| style.top) {
                let name = RichText::new(name).size(12.0 * zoom(style));
                ui.add(Label::new(name.color(colors.quiet)).truncate());
            }
        });
    });
    if !editing {
        return false;
    }
    let edge = Stroke::new(1.0, colors.quiet);
    ui.painter()
        .rect_stroke(whole, 6.0, edge, StrokeKind::Inside);
    let grip = ui.interact(whole, Id::unique("grip"), Sense::drag());
    grip.on_hover_cursor(CursorIcon::Grab).drag_started()
}

/// Every change shows right away. Whether it goes on open.
pub fn edit(ui: &Ui, settings: &mut Settings) -> bool {
    let t = settings.lang.t();
    let mut open = true;
    let modal = Modal::new(Id::unique("edit the overlay"));
    let modal = modal.frame(Frame::popup(ui.style()).inner_margin(16));
    let modal = modal.show(ui.ctx(), |ui| {
        let quiet = palette(ui).quiet;
        ui.set_width(380.0);
        ui.spacing_mut().item_spacing.y = 8.0;
        ui.label(RichText::new(t.overlay).size(16.0));
        let rows = Grid::new("style").num_columns(2).spacing([16.0, 4.0]);
        rows.show(ui, |ui| {
            let style = &mut settings.style;
            let last = u8::from(style.down) + u8::from(style.up) + u8::from(style.top) == 1;
            for (title, shown, name) in [
                (t.overlay_shows, &mut style.down, t.overlay_down),
                ("", &mut style.up, t.overlay_up),
                ("", &mut style.top, t.overlay_top),
            ] {
                ui.colored_label(quiet, title);
                ui.add_enabled(!(last && *shown), Checkbox::new(shown, name))
                    .on_disabled_hover_text(t.overlay_one);
                ui.end_row();
            }
            ui.colored_label(quiet, t.overlay_size);
            ui.horizontal(|ui| {
                for (size, name) in [
                    (Size::Small, t.overlay_small),
                    (Size::Normal, t.overlay_normal),
                    (Size::Large, t.overlay_large),
                ] {
                    ui.selectable_value(&mut style.size, size, name);
                }
            });
            ui.end_row();
            ui.colored_label(quiet, t.overlay_back);
            ui.horizontal(|ui| {
                ui.selectable_value(&mut style.light, false, t.theme_dark);
                ui.selectable_value(&mut style.light, true, t.theme_light);
            });
            ui.end_row();
            let name = ui.colored_label(quiet, t.overlay_opacity);
            ui.scope(|ui| {
                // Like the paper, its rail would not be seen.
                ui.visuals_mut().widgets.inactive.bg_fill = palette(ui).line;
                let slider = Slider::new(&mut style.opacity, 0..=100).suffix(" %");
                ui.add(slider).labelled_by(name.id);
            });
            ui.end_row();
            for (title, corners) in [
                (t.overlay_place, [Corner::TopLeft, Corner::TopRight]),
                ("", [Corner::BottomLeft, Corner::BottomRight]),
            ] {
                ui.colored_label(quiet, title);
                ui.horizontal(|ui| {
                    for corner in corners {
                        let marked = settings.in_corner() == Some(corner);
                        let button = Button::selectable(marked, corner.name(t));
                        if ui.add_sized([130.0, 27.0], button).clicked() {
                            settings.set_corner(corner);
                        }
                    }
                });
                ui.end_row();
            }
        });
        ui.add(Label::new(RichText::new(t.overlay_drag).color(quiet)).wrap());
        ui.horizontal(|ui| {
            if ui.button(t.close).clicked() {
                open = false;
            }
            if ui.button(t.overlay_reset).clicked() {
                settings.style = Style::default();
                settings.corner = Settings::default().corner;
            }
        });
    });
    open && !modal.should_close()
}

#[cfg(test)]
mod tests {
    use controller_protocol::{BasicReason, TopProcess};
    use egui_kittest::{Harness, kittest::Queryable};

    use super::*;

    fn stage(status: Status) -> Harness<'static> {
        styled(status, Style::default())
    }

    fn styled(status: Status, style: Style) -> Harness<'static> {
        let mut harness = Harness::builder()
            .with_size(size(&status, &style))
            .allow_missing_glyphs()
            .with_context_setup(crate::look::install)
            .build_ui(move |ui| {
                show(ui, &status, &style, false, Lang::Es);
            });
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
        let first = size(&Status::default(), &Style::default());
        let second = vec2(360.0, 184.0);
        for corner in [
            Corner::TopLeft,
            Corner::TopRight,
            Corner::BottomLeft,
            Corner::BottomRight,
        ] {
            let a = Rect::from_min_size(place(area, 1.0, first, corner), first);
            let at = place(area, 1.0, second, corner);
            let b = Rect::from_min_size(beside(at, second, a, corner), second);
            assert!(!a.intersects(b), "{a} {b}");
            assert!(b.top() > 0.0 && b.bottom() < 1040.0);
            // Dragged to the middle, it is in nobody's way.
            let far = Rect::from_center_size(pos2(960.0, 520.0), first);
            assert_eq!(beside(at, second, far, corner), at);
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
        let room = size(&status, &Style::default());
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
        let style = Style::default();
        assert!(size(&status, &style).x < size(&measuring("chrome.exe"), &style).x);

        let harness = stage(status);
        harness.get_by_label("Bajada total 2 KB/s");
        harness.get_by_label("Subida total —");
        assert!(harness.query_by_label_contains("administrador").is_none());
    }

    #[test]
    fn with_the_name_alone_there_is_always_something() {
        let status = Status {
            reason: Some(BasicReason::NotElevated),
            ..Status::default()
        };
        let style = Style {
            down: false,
            up: false,
            ..Style::default()
        };
        styled(status, style).get_by_label("—");
    }

    #[test]
    fn shows_only_what_was_chosen_in_any_size() {
        let all = [Size::Small, Size::Normal, Size::Large];
        for (size_, light) in all.into_iter().zip([true, false, true]) {
            for (down, up, top) in [
                (true, false, false),
                (false, true, true),
                (false, false, true),
                (true, true, true),
            ] {
                let style = Style {
                    down,
                    up,
                    top,
                    size: size_,
                    light,
                    ..Style::default()
                };
                let status = Status {
                    down: Some(1_023 * 1_024),
                    ..measuring("chrome.exe")
                };
                let room = size(&status, &style);
                let harness = styled(status, style);
                for (shown, name) in [(down, "Bajada"), (up, "Subida"), (top, "chrome.exe")] {
                    let found = harness.query_by_label_contains(name);
                    assert_eq!(found.is_some(), shown, "{name} {style:?}");
                    if let Some(found) = found {
                        let whole = Rect::from_min_size(Pos2::ZERO, room);
                        assert!(whole.contains_rect(found.rect()), "{name} {style:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn wherever_it_is_dragged_all_of_it_is_seen() {
        // The screen on the left of the main one.
        let area = [-1920, 0, 0, 1040];
        let size = vec2(200.5, 28.0);
        for (at, seen) in [
            ([-1000, 500], [-1000, 500]),
            ([-2000, -30], [-1920, 0]),
            ([-10, 1030], [-201, 1012]),
        ] {
            assert_eq!(inside(area, size, at), seen);
        }
    }

    #[test]
    fn it_can_be_grabbed_only_while_it_is_edited() {
        for editing in [true, false] {
            let status = measuring("chrome.exe");
            let style = Style::default();
            let mut harness = Harness::builder()
                .with_size(size(&status, &style))
                .allow_missing_glyphs()
                .with_context_setup(crate::look::install)
                .build_ui_state(
                    move |ui, grabbed| {
                        *grabbed += u32::from(show(ui, &status, &style, editing, Lang::Es));
                    },
                    0,
                );
            // Also from a figure.
            harness.drag_at(pos2(30.0, 14.0));
            harness.run_steps(6);
            // Windows is told only once.
            assert_eq!(*harness.state(), u32::from(editing));
            // Let go, it can be grabbed again.
            harness.drop_at(pos2(30.0, 14.0));
            harness.run_steps(2);
            harness.drag_at(pos2(60.0, 14.0));
            harness.run_steps(6);
            assert_eq!(*harness.state(), 2 * u32::from(editing));
        }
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
