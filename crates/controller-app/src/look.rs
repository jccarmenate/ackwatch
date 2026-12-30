//! Fonts and colors.

use std::sync::Arc;

use controller_protocol::{AppStatus, Severity};
use controller_win::folders;
use eframe::egui::{
    Color32, Context, CursorIcon, FontData, FontDefinitions, FontFamily, FontId, FontTweak, Label,
    RichText, Sense, Stroke, TextStyle, Theme, Ui, Visuals, WidgetInfo, accesskit::Role, vec2,
};

/// The DIN of road signs; it comes with Windows. Only in tabs and totals.
const SIGNS: &str = "signs";

pub fn install(ctx: &Context) {
    let folder = folders::windows().unwrap_or_else(|_| r"C:\Windows".into());
    let mut fonts = FontDefinitions::empty();
    // If one is missing, the system puts another in its place.
    let mut add = |file: &str, lower: f32, families: &[FontFamily]| {
        if let Ok(data) = std::fs::read(folder.join("Fonts").join(file)) {
            let data = FontData::from_owned(data).tweak(FontTweak {
                y_offset_factor: lower,
                ..FontTweak::default()
            });
            fonts.font_data.insert(file.into(), Arc::new(data));
            for family in families {
                fonts
                    .families
                    .entry(family.clone())
                    .or_default()
                    .push(file.into());
            }
        }
    };
    let signs = FontFamily::Name(SIGNS.into());
    // Bahnschrift leaves more room below than above.
    add("bahnschrift.ttf", 0.13, std::slice::from_ref(&signs));
    add("consola.ttf", 0.0, &[FontFamily::Monospace]);
    add(
        "segoeui.ttf",
        0.0,
        &[FontFamily::Proportional, signs, FontFamily::Monospace],
    );
    // Only for the marks that Segoe UI does not have.
    add("seguisym.ttf", 0.0, &[FontFamily::Proportional]);
    ctx.set_fonts(fonts);
    for (theme, colors) in [(Theme::Light, &LIGHT), (Theme::Dark, &DARK)] {
        ctx.set_visuals_of(theme, visuals(theme, colors));
        ctx.style_mut_of(theme, |style| {
            for (kind, size) in [(TextStyle::Body, 13.0), (TextStyle::Button, 13.0)] {
                style.text_styles.insert(kind, FontId::proportional(size));
            }
            style.spacing.button_padding = vec2(8.0, 5.0);
            // The height of a button: this way the text beside it lines up.
            style.spacing.interact_size.y = 27.0;
        });
    }
}

fn visuals(theme: Theme, colors: &Palette) -> Visuals {
    let mut visuals = theme.default_visuals();
    visuals.override_text_color = Some(colors.ink);
    visuals.weak_text_color = Some(colors.quiet);
    visuals.hyperlink_color = colors.ink;
    visuals.panel_fill = colors.base;
    visuals.window_fill = colors.paper;
    visuals.extreme_bg_color = colors.paper;
    visuals.selection.bg_fill = colors.pick;
    visuals.selection.stroke = Stroke::new(1.0, colors.ink);
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, colors.line);
    let widgets = &mut visuals.widgets;
    for (widget, line) in [
        (&mut widgets.inactive, colors.line),
        (&mut widgets.hovered, colors.quiet),
        (&mut widgets.active, colors.down),
        (&mut widgets.open, colors.quiet),
    ] {
        widget.bg_fill = colors.paper;
        widget.weak_bg_fill = colors.paper;
        widget.bg_stroke = Stroke::new(1.0, line);
        widget.corner_radius = 3.into();
        widget.expansion = 0.0;
    }
    // It is also what shows when reached with the Tab key.
    visuals.widgets.active.bg_stroke.width = 2.0;
    visuals
}

pub fn signs_font(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name(SIGNS.into()))
}

pub fn signs(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text).font(signs_font(size))
}

/// How many searches can be marked at once.
pub const MARKS: usize = 3;

pub const WARNING: &str = "⚠";

/// Something to beware of, told on pointing at it.
pub fn warning(ui: &mut Ui, name: &str, help: &str) {
    let text = RichText::new(format!("{WARNING} {name}"));
    mark(ui, text.color(palette(ui).warn), help);
}

/// An explanation, told on pointing at it.
pub fn info(ui: &mut Ui, help: &str) {
    let text = RichText::new("ⓘ").size(16.0);
    mark(ui, text.color(palette(ui).quiet), help);
}

/// What a light says. Always in front of a word that says the same.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Light {
    Good,
    Beware,
    Bad,
    Neither,
}

/// Whether a program gets through the firewall now.
impl From<AppStatus> for Light {
    fn from(status: AppStatus) -> Self {
        match status {
            AppStatus::Allowed | AppStatus::Temporary => Self::Good,
            AppStatus::Blocked | AppStatus::OverQuota | AppStatus::OffHours => Self::Bad,
            AppStatus::Pending => Self::Beware,
        }
    }
}

impl From<Severity> for Light {
    fn from(severity: Severity) -> Self {
        match severity {
            Severity::Critical => Self::Bad,
            Severity::Review => Self::Beware,
            Severity::Usual => Self::Neither,
        }
    }
}

/// How wide a light is, and what it takes with the gap after it.
pub const LIGHT_SIZE: f32 = 8.0;
pub const LIGHT_ROOM: f32 = 14.0;

pub fn light(ui: &mut Ui, light: impl Into<Light>) {
    let size = vec2(LIGHT_SIZE, ui.text_style_height(&TextStyle::Body));
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    let color = palette(ui).light(light);
    ui.painter()
        .circle_filled(rect.center(), LIGHT_SIZE / 2.0, color);
}

fn mark(ui: &mut Ui, text: RichText, help: &str) {
    let shown = ui.add(Label::new(text).selectable(false));
    shown.widget_info(|| WidgetInfo::labeled(Role::Label, true, help));
    shown.on_hover_cursor(CursorIcon::Help).on_hover_text(help);
}

/// Color means direction: green comes in, purple goes out. Besides, only a warning has one, the
/// lights, and what was asked to be marked, which also has its number: not everybody
/// can tell them apart.
pub struct Palette {
    pub base: Color32,
    pub paper: Color32,
    pub stripe: Color32,
    pub line: Color32,
    pub ink: Color32,
    pub quiet: Color32,
    pub pick: Color32,
    pub down: Color32,
    pub up: Color32,
    pub born: Color32,
    pub gone: Color32,
    pub warn: Color32,
    /// What does not get through.
    pub stop: Color32,
    /// Behind a packet that says something went wrong.
    pub flaw: Color32,
    /// Behind what each mark finds.
    pub marks: [Color32; MARKS],
}

pub static LIGHT: Palette = Palette {
    base: rgb(0xececed),
    paper: rgb(0xfcfcfc),
    stripe: rgb(0xf4f4f5),
    line: rgb(0xd3d4d7),
    ink: rgb(0x1b1c1f),
    quiet: rgb(0x5a5d63),
    pick: rgb(0xd5dbe3),
    down: rgb(0x1a7033),
    up: rgb(0x8338b0),
    born: rgb(0xd9f0dc),
    gone: rgb(0xf8dbdb),
    warn: rgb(0x8f6400),
    stop: rgb(0xb3261e),
    flaw: rgb(0xffecb3),
    marks: [rgb(0xc5e2ff), rgb(0xb5ede6), rgb(0xffd6ea)],
};

pub static DARK: Palette = Palette {
    base: rgb(0x1b1c1e),
    paper: rgb(0x222427),
    stripe: rgb(0x282a2e),
    line: rgb(0x3b3e43),
    ink: rgb(0xececee),
    quiet: rgb(0xa9adb3),
    pick: rgb(0x3d4856),
    down: rgb(0x3fb05c),
    up: rgb(0xba7ee6),
    born: rgb(0x1f4030),
    gone: rgb(0x4d2b2e),
    warn: rgb(0xe0b040),
    stop: rgb(0xf2827a),
    flaw: rgb(0x3a2e08),
    marks: [rgb(0x10305a), rgb(0x053631), rgb(0x4a1a3c)],
};

impl Palette {
    pub fn light(&self, light: impl Into<Light>) -> Color32 {
        match light.into() {
            Light::Good => self.down,
            Light::Bad => self.stop,
            Light::Beware => self.warn,
            Light::Neither => self.quiet,
        }
    }
}

const fn rgb(hex: u32) -> Color32 {
    Color32::from_rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

pub fn palette(ui: &Ui) -> &'static Palette {
    if ui.visuals().dark_mode {
        &DARK
    } else {
        &LIGHT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As WCAG measures it: from 1 to 21, and 4.5 is enough to read.
    fn contrast(a: Color32, b: Color32) -> f64 {
        let light = |color: Color32| {
            let [r, g, b, _] = color.to_array().map(|part| match f64::from(part) / 255.0 {
                low @ ..=0.04045 => low / 12.92,
                high => ((high + 0.055) / 1.055).powf(2.4),
            });
            0.2126 * r + 0.7152 * g + 0.0722 * b + 0.05
        };
        let (a, b) = (light(a), light(b));
        a.max(b) / a.min(b)
    }

    #[test]
    fn the_lights_can_be_told_from_any_row() {
        for colors in [&LIGHT, &DARK] {
            for behind in [colors.paper, colors.stripe, colors.pick, colors.base] {
                for light in [colors.down, colors.stop, colors.warn, colors.quiet] {
                    let contrast = contrast(light, behind);
                    // Enough for what is not text.
                    assert!(contrast >= 3.0, "{light:?} on {behind:?}: {contrast:.2}");
                }
            }
        }
    }

    #[test]
    fn everything_can_be_read_on_a_colored_row() {
        for colors in [&LIGHT, &DARK] {
            for behind in colors.marks.into_iter().chain([colors.flaw]) {
                for text in [colors.ink, colors.quiet, colors.down, colors.up] {
                    let contrast = contrast(text, behind);
                    assert!(contrast >= 4.5, "{text:?} on {behind:?}: {contrast:.2}");
                }
            }
        }
    }
}
