//! La ventana de Vigía.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod chart;
mod detail;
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

use std::{
    path::PathBuf,
    sync::mpsc::{Receiver, TryRecvError, channel},
};

use eframe::{
    Storage,
    egui::{Context, Ui, ViewportBuilder, ViewportCommand},
};
use settings::Settings;
use vigia_engine::Engine;
use vigia_protocol::Query;
use vigia_win::WindowsSource;
use window::{Action, Window, view_name};

struct App {
    engine: Engine,
    window: Window,
    settings: Settings,
    /// Lo que se está guardando, mientras se elige el fichero.
    saving: Option<(Query, Receiver<Option<PathBuf>>)>,
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, frame: &mut eframe::Frame) {
        let ask = &mut |command| self.engine.handle(command);
        let lang = self.settings.lang;
        match self.window.show(ui, ask, &mut self.settings) {
            // Si se cancela el aviso de Windows, todo sigue igual.
            Some(Action::Elevate) if vigia_win::elevation::relaunch().is_ok() => {
                ui.send_viewport_cmd(ViewportCommand::Close);
            }
            Some(Action::Export(query)) if self.saving.is_none() => {
                let name = view_name(query.view, lang.t()).to_lowercase();
                self.saving = Some((query, pick_file(name, frame, ui.ctx().clone())));
            }
            _ => {}
        }
        let Some((query, answer)) = &self.saving else {
            return;
        };
        match answer.try_recv() {
            Err(TryRecvError::Empty) => return,
            Ok(Some(path)) => {
                let path = path.to_string_lossy().into_owned();
                let separator = vigia_win::list_separator();
                self.window
                    .export(ask, query.clone(), path, separator, lang);
            }
            Ok(None) | Err(TryRecvError::Disconnected) => {}
        }
        self.saving = None;
    }

    fn save(&mut self, storage: &mut dyn Storage) {
        self.settings.save(storage);
    }
}

/// En su propio hilo, para que lo demás siga al día mientras se elige.
fn pick_file(name: String, parent: &eframe::Frame, ctx: Context) -> Receiver<Option<PathBuf>> {
    let (tell, answer) = channel();
    let dialog = rfd::FileDialog::new()
        .add_filter("CSV", &["csv"])
        .set_file_name(format!("vigia-{name}.csv"))
        .set_parent(parent);
    std::thread::spawn(move || {
        let _ = tell.send(dialog.save_file());
        ctx.request_repaint();
    });
    answer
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
                saving: None,
            }))
        }),
    )
}
