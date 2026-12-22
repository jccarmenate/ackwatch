//! Letras y colores.

use std::{path::Path, sync::Arc};

use eframe::egui::{Context, FontData, FontDefinitions, FontFamily, FontId, RichText};

/// La DIN de las señales; viene con Windows. Solo en pestañas y totales.
const SIGNS: &str = "signs";

pub fn install(ctx: &Context) {
    let folder = std::env::var_os("WINDIR").unwrap_or_else(|| r"C:\Windows".into());
    let mut fonts = FontDefinitions::empty();
    // Si falta alguna, el sistema pone otra en su lugar.
    let mut add = |file: &str, families: &[FontFamily]| {
        if let Ok(data) = std::fs::read(Path::new(&folder).join("Fonts").join(file)) {
            fonts
                .font_data
                .insert(file.into(), Arc::new(FontData::from_owned(data)));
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
    add("bahnschrift.ttf", &[signs.clone()]);
    add("consola.ttf", &[FontFamily::Monospace]);
    add(
        "segoeui.ttf",
        &[FontFamily::Proportional, signs, FontFamily::Monospace],
    );
    ctx.set_fonts(fonts);
}

pub fn signs(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text).font(FontId::new(size, FontFamily::Name(SIGNS.into())))
}
