//! Fonts and colors.

use std::{path::Path, sync::Arc};

use eframe::egui::{
    Color32, Context, FontData, FontDefinitions, FontFamily, FontId, FontTweak, RichText, Stroke,
    TextStyle, Theme, Ui, Visuals, vec2,
};

/// The DIN of road signs; it comes with Windows. Only in tabs and totals.
const SIGNS: &str = "signs";

pub fn install(ctx: &Context) {
    let folder = std::env::var_os("WINDIR").unwrap_or_else(|| r"C:\Windows".into());
    let mut fonts = FontDefinitions::empty();
    // If one is missing, the system puts another in its place.
    let mut add = |file: &str, lower: f32, families: &[FontFamily]| {
        if let Ok(data) = std::fs::read(Path::new(&folder).join("Fonts").join(file)) {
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

/// Color means direction: green comes in, purple goes out. It is used for nothing else.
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
};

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
