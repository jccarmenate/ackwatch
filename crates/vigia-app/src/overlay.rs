//! La ventana flotante: velocidad y aplicación que más consume.

use eframe::egui::{
    Align, Color32, Frame, Label, Layout, Margin, Pos2, RichText, Role, Ui, Vec2, WidgetInfo, pos2,
    text::{LayoutJob, TextFormat},
    vec2,
};
use vigia_protocol::BasicReason;

use crate::{
    format::rate,
    look::{DARK, signs_font},
    settings::Corner,
    texts::Lang,
    window::Status,
};

/// Distancia a los bordes de la pantalla, en puntos.
const MARGIN: f32 = 12.0;
pub const WIDTH: f32 = 260.0;

/// Crece para el aviso, que ocupa dos líneas.
pub fn size(status: &Status) -> Vec2 {
    let help = status.reason == Some(BasicReason::NotElevated);
    vec2(WIDTH, if help { 80.0 } else { 64.0 })
}

/// Hueco entre dos ventanas pequeñas.
const GAP: f32 = 8.0;

/// Junto a otra ventana que está en la misma esquina, hacia el centro de la pantalla.
pub fn beside(at: Pos2, other: Vec2, corner: Corner) -> Pos2 {
    let step = vec2(0.0, other.y + GAP);
    match corner {
        Corner::TopLeft | Corner::TopRight => at + step,
        Corner::BottomLeft | Corner::BottomRight => at - step,
    }
}

/// Dónde va, en puntos. `area`, en píxeles: izquierda, arriba, derecha y abajo.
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

pub fn show(ui: &mut Ui, status: &Status, lang: Lang) {
    let t = lang.t();
    let back = Frame::new()
        .fill(Color32::from_black_alpha(215))
        .corner_radius(8)
        .inner_margin(Margin::symmetric(12, 8));
    back.show(ui, |ui| {
        ui.set_min_size(ui.available_size());
        ui.spacing_mut().interact_size.y = 0.0;
        ui.spacing_mut().item_spacing = vec2(0.0, 4.0);
        ui.columns(2, |sides| {
            for (n, arrow, name, value, color) in [
                (0, "↓", t.total_down, status.down, DARK.down),
                (1, "↑", t.total_up, status.up, DARK.up),
            ] {
                let value = rate(value, lang);
                let mut text = LayoutJob::default();
                let style = |color| TextFormat::simple(signs_font(17.0), color);
                text.append(arrow, 0.0, style(color));
                text.append(&value, 6.0, style(Color32::WHITE));
                let label = sides[n].label(text);
                label.widget_info(|| {
                    WidgetInfo::labeled(Role::Label, true, format!("{name} {value}"))
                });
            }
        });
        if let Some(top) = &status.top {
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.colored_label(Color32::WHITE, rate(Some(top.rate), lang));
                    ui.add_space(8.0);
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        let name = RichText::new(&top.name).color(DARK.ink);
                        ui.add(Label::new(name).truncate());
                    });
                });
            });
        } else if status.reason == Some(BasicReason::NotElevated) {
            let help = RichText::new(t.overlay_elevate).size(12.0).color(DARK.ink);
            ui.add(Label::new(help).wrap());
        }
    });
}

#[cfg(test)]
mod tests {
    use eframe::egui::Rect;
    use egui_kittest::{Harness, kittest::Queryable};
    use vigia_protocol::TopProcess;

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
        let (first, second) = (vec2(WIDTH, 64.0), crate::notice::SIZE);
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
    fn tells_the_speed_and_who_uses_most() {
        let harness = stage(measuring("chrome.exe"));
        harness.get_by_label("Bajada total 12,4 MB/s");
        harness.get_by_label("Subida total 310 KB/s");
        harness.get_by_label("chrome.exe");
        harness.get_by_label("11,8 MB/s");
    }

    #[test]
    fn a_long_name_is_cut_and_leaves_room_for_the_figure() {
        let long = "un-nombre-de-programa-larguísimo-que-no-cabe-en-ninguna-parte.exe";
        let harness = stage(measuring(long));
        let name = harness.get_by_label(long).rect();
        let figure = harness.get_by_label("11,8 MB/s").rect();
        assert!(name.right() <= figure.left(), "{name} {figure}");
        assert!(figure.right() <= WIDTH, "{figure}");
    }

    #[test]
    fn says_nothing_more_without_traffic() {
        let harness = stage(Status {
            down: Some(0),
            up: Some(0),
            ..Status::default()
        });
        harness.get_by_label("Bajada total 0");
        assert!(harness.query_by_label_contains("administrador").is_none());
    }

    #[test]
    fn without_administrator_says_how_to_see_the_application() {
        let status = Status {
            down: Some(2_048),
            up: None,
            reason: Some(BasicReason::NotElevated),
            ..Status::default()
        };
        let room = size(&status);
        let harness = stage(status);
        harness.get_by_label("Bajada total 2 KB/s");
        harness.get_by_label("Subida total —");
        let help = harness.get_by_label_contains("abre Vigía como administrador");
        assert!(help.rect().bottom() <= room.y, "{} {room}", help.rect());
    }

    #[test]
    fn stays_inside_the_corner_of_any_screen() {
        let size = vec2(260.0, 64.0);
        // Barra de tareas abajo, al 150 %.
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
        // Barra a la izquierda y arriba, al 100 %.
        let area = [60, 40, 1920, 1080];
        assert_eq!(place(area, 1.0, size, Corner::TopLeft), pos2(72.0, 52.0));
    }
}
