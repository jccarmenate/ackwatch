//! La ventana de Vigía.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod chart;
mod desk;
mod detail;
#[cfg(test)]
mod fake;
mod format;
mod look;
mod overlay;
mod poll;
mod settings;
mod table;
mod texts;
mod tray;
mod views;
mod window;

use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex, PoisonError,
        mpsc::{Receiver, TryRecvError, channel},
    },
    time::Duration,
};

use desk::Desk;
use eframe::{
    Storage,
    egui::{Context, Ui, ViewportBuilder, ViewportCommand, ViewportId, Visuals, WindowLevel},
};
use poll::Poll;
use settings::Settings;
use texts::Lang;
use tray::{Act, Tray};
use vigia_engine::Engine;
use vigia_protocol::{Command, Query};
use vigia_win::{WindowsSource, desktop, single};
use window::{Action, Status, Window, view_name};

const OVERLAY: &str = "Vigía: velocidad";

/// La ventana raíz es la principal: es la única que eframe hace accesible.
struct App {
    engine: Engine,
    window: Window,
    settings: Settings,
    desk: Desk,
    claim: single::Claim,
    /// Lo que se pide desde el icono o al abrir otra copia.
    acts: Receiver<Act>,
    tray: Option<Tray>,
    /// Una vez creada, la flotante se oculta y no se destruye: con algunos controladores gráficos,
    /// destruir una ventana secundaria termina el programa.
    overlay: Option<Overlay>,
    /// Lo que se está guardando, mientras se elige el fichero.
    saving: Option<(Query, Receiver<Option<PathBuf>>)>,
}

struct Overlay {
    /// Lo que enseña. La principal se redibuja mucho más a menudo.
    status: Poll<Lang, Arc<Status>>,
    /// Escala de su pantalla, que puede no ser la de la principal. Nada hasta su primer fotograma.
    scale: Arc<Mutex<Option<f32>>>,
}

impl App {
    fn main(&mut self, ui: &mut Ui, frame: &eframe::Frame) {
        let ask = &mut |command| self.engine.handle(command);
        let lang = self.settings.lang;
        match self.window.show(ui, ask, &mut self.settings) {
            // Si se cancela el aviso de Windows, todo sigue igual.
            Some(Action::Elevate) if vigia_win::elevation::relaunch("").is_ok() => {
                self.desk.quit = true;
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

    fn overlay(&mut self, ui: &mut Ui) {
        let shown = self.settings.overlay;
        if !shown && self.overlay.is_none() {
            return;
        }
        let overlay = self.overlay.get_or_insert_with(|| Overlay {
            // Algo menos de un segundo, que es cada cuánto se llega aquí en reposo.
            status: Poll::new(0.9),
            scale: Arc::default(),
        });
        let id = ViewportId::from_hash_of("flotante");
        let lang = self.settings.lang;
        let now = ui.input(|input| input.time);
        overlay.status.refresh(lang, now, |_| {
            ui.request_repaint_of(id);
            let event = self.engine.handle(Command::MonitorStatus).pop();
            Some(Arc::new(Status::of(event.as_ref())))
        });
        let Some(status) = overlay.status.value().cloned() else {
            return;
        };
        let size = overlay::size(&status);
        let mut builder = ViewportBuilder::default()
            .with_title(OVERLAY)
            .with_inner_size(size)
            .with_decorations(false)
            .with_transparent(true)
            .with_window_level(WindowLevel::AlwaysOnTop)
            .with_taskbar(false)
            .with_resizable(false)
            .with_active(false)
            .with_visible(shown);
        let own_scale = overlay.scale.clone();
        let scale = *own_scale.lock().unwrap_or_else(PoisonError::into_inner);
        let scale = scale.unwrap_or(ui.pixels_per_point());
        if let Some(area) = desktop::work_area() {
            let corner = self.settings.corner;
            builder = builder.with_position(overlay::place(area, scale, size, corner));
        }
        ui.show_viewport_deferred(id, builder, move |ui, _| {
            let mut scale = own_scale.lock().unwrap_or_else(PoisonError::into_inner);
            if scale.replace(ui.pixels_per_point()).is_none() {
                // Pedirlo al crearla no basta: no se vería (egui 2537).
                ui.send_viewport_cmd(ViewportCommand::MousePassthrough(true));
            }
            overlay::show(ui, &status, lang);
        });
        desktop::keep_in_background(OVERLAY);
    }
}

impl eframe::App for App {
    fn clear_color(&self, _: &Visuals) -> [f32; 4] {
        [0.0; 4]
    }

    /// También se llama con todo oculto o minimizado.
    fn logic(&mut self, ctx: &Context, _: &mut eframe::Frame) {
        for act in self.acts.try_iter() {
            self.desk.act(act, &mut self.settings);
            // Para que la flotante se entere aunque no haya nada a la vista.
            ctx.send_viewport_cmd(ViewportCommand::RequestPaintWhileHidden);
        }
        if let Some(tray) = &mut self.tray {
            tray.update(self.settings);
        }
        if ctx.input(|input| input.viewport().close_requested()) && !self.desk.quit {
            self.desk.closed(self.settings.overlay, self.tray.is_some());
            if !self.desk.quit {
                ctx.send_viewport_cmd(ViewportCommand::CancelClose);
                ctx.send_viewport_cmd(ViewportCommand::Visible(false));
            }
        } else if self.desk.quit || self.claim.replaced() {
            self.desk.quit = true;
            ctx.send_viewport_cmd(ViewportCommand::Close);
        } else if std::mem::take(&mut self.desk.front) {
            ctx.send_viewport_cmd(ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(ViewportCommand::Focus);
        }
        ctx.request_repaint_after(Duration::from_secs(1));
    }

    fn ui(&mut self, ui: &mut Ui, frame: &mut eframe::Frame) {
        if self.desk.open {
            self.main(ui, frame);
        }
        self.overlay(ui);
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
    let claim = match single::claim("vigia") {
        Ok(Some(claim)) => claim,
        Ok(None) => return Ok(()),
        Err(error) => panic!("no se pudo saber si Vigía ya está abierta: {error}"),
    };
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../assets/128x128.png"));
    let viewport = ViewportBuilder::default()
        .with_title("Vigía")
        .with_inner_size([1280.0, 800.0])
        .with_min_inner_size(window::MIN_SIZE)
        // Ella no lo es, pero de aquí sale si la flotante puede serlo.
        .with_transparent(true)
        .with_icon(icon.expect("el icono va dentro del programa"));
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "Vigía",
        options,
        Box::new(|creation| {
            let ctx = creation.egui_ctx.clone();
            look::install(&ctx);
            let settings = Settings::load(creation.storage);
            let (tell, acts) = channel();
            let tell = move |act| {
                let _ = tell.send(act);
                ctx.request_repaint_of(ViewportId::ROOT);
            };
            let open = tell.clone();
            claim.on_open(move || open(Act::Open));
            Ok(Box::new(App {
                engine: Engine::with_monitor(Box::new(WindowsSource::new())),
                window: Window::new(),
                settings,
                desk: Desk::new(),
                claim,
                acts,
                tray: Tray::new(settings, tell).ok(),
                overlay: None,
                saving: None,
            }))
        }),
    )
}
