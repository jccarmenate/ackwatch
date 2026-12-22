//! La ventana de Vigía.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(test)]
mod fake;
mod format;
mod look;
mod poll;
mod settings;
mod table;
mod texts;
mod views;
mod window;

use eframe::{
    Storage,
    egui::{Ui, ViewportBuilder},
};
use settings::Settings;
use vigia_engine::Engine;
use vigia_win::WindowsSource;
use window::Window;

struct App {
    engine: Engine,
    window: Window,
    settings: Settings,
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _: &mut eframe::Frame) {
        let ask = &mut |command| self.engine.handle(command);
        let _ = self.window.show(ui, ask, &mut self.settings);
    }

    fn save(&mut self, storage: &mut dyn Storage) {
        self.settings.save(storage);
    }
}

fn main() -> eframe::Result {
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../assets/128x128.png"));
    let viewport = ViewportBuilder::default()
        .with_title("Vigía")
        .with_inner_size([1280.0, 800.0])
        .with_min_inner_size(window::MIN_SIZE)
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
            Ok(Box::new(App {
                engine: Engine::with_monitor(Box::new(WindowsSource::new())),
                window: Window::new(),
                settings: Settings::load(creation.storage),
            }))
        }),
    )
}
