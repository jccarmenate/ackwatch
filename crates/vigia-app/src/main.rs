//! La ventana de Vigía.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(test)]
mod fake;
mod format;
mod look;
mod poll;
mod table;
mod texts;
mod views;

use eframe::egui::{self, ViewportBuilder};

struct App;

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ui, |ui| {
            ui.label("↓ 12,4 MB/s  ↑ 310 KB/s — … ñ á");
            ui.label(look::signs("Procesos 312", 18.0));
            ui.monospace("C:\\Windows 日本");
        });
    }
}

fn main() -> eframe::Result {
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../assets/128x128.png"));
    let viewport = ViewportBuilder::default()
        .with_title("Vigía")
        .with_inner_size([1280.0, 800.0])
        .with_min_inner_size([900.0, 600.0])
        .with_icon(icon.expect("el icono va dentro del programa"));
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "Vigía",
        options,
        Box::new(|creation| {
            look::install(&creation.egui_ctx);
            Ok(Box::new(App))
        }),
    )
}
