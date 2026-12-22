//! Letras y colores.

use std::{path::Path, sync::Arc};

use eframe::egui::{
    Color32, Context, FontData, FontDefinitions, FontFamily, FontId, FontTweak, RichText, Stroke,
    TextStyle, Theme, Ui, Visuals, vec2,
};

/// La DIN de las señales; viene con Windows. Solo en pestañas y totales.
const SIGNS: &str = "signs";

pub fn install(ctx: &Context) {
    let folder = std::env::var_os("WINDIR").unwrap_or_else(|| r"C:\Windows".into());
    let mut fonts = FontDefinitions::empty();
    // Si falta alguna, el sistema pone otra en su lugar.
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
    // Bahnschrift reserva más hueco debajo que encima.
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
            // Lo que mide un botón: así el texto de al lado queda a su altura.
            style.spacing.interact_size.y = 27.0;
        });
    }
}

fn visuals(theme: Theme, colors: &Palette) -> Visuals {
    let mut visuals = theme.default_visuals();
    visuals.override_text_color = Some(colors.ink);
    visuals.weak_text_color = Some(colors.quiet);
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
    // También es lo que se ve al llegar con el tabulador.
    visuals.widgets.active.bg_stroke.width = 2.0;
    visuals
}

pub fn signs_font(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name(SIGNS.into()))
}

pub fn signs(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text).font(signs_font(size))
}

/// El color significa dirección: azul lo que entra, ámbar lo que sale. No se usa para nada más.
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

static LIGHT: Palette = Palette {
    base: rgb(0xe9eef2),
    paper: rgb(0xfbfcfd),
    stripe: rgb(0xf2f5f8),
    line: rgb(0xcfd8e0),
    ink: rgb(0x15212c),
    quiet: rgb(0x556472),
    pick: rgb(0xcddcea),
    down: rgb(0x075f8a),
    up: rgb(0x8f4b00),
    born: rgb(0xd9f0dc),
    gone: rgb(0xf8dbdb),
};

pub static DARK: Palette = Palette {
    base: rgb(0x16212b),
    paper: rgb(0x1c2934),
    stripe: rgb(0x202e3a),
    line: rgb(0x31414f),
    ink: rgb(0xe2e9ef),
    quiet: rgb(0x97a7b5),
    pick: rgb(0x35506a),
    down: rgb(0x42a9dc),
    up: rgb(0xcc8526),
    born: rgb(0x1d4231),
    gone: rgb(0x4d2a30),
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
