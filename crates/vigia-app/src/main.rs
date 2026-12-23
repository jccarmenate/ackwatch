//! La ventana de Vigía.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod chart;
mod desk;
mod detail;
#[cfg(test)]
mod fake;
mod firewall;
mod format;
mod look;
mod notice;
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
        mpsc::{Receiver, Sender, TryRecvError, channel},
    },
    time::{Duration, Instant},
};

use desk::Desk;
use eframe::{
    Storage,
    egui::{
        Context, Pos2, Ui, Vec2, ViewportBuilder, ViewportCommand, ViewportId, Visuals, WindowLevel,
    },
};
use notice::{Notices, Shown};
use poll::Poll;
use settings::Settings;
use texts::Lang;
use tray::{Act, Tray};
use vigia_engine::Engine;
use vigia_protocol::{Command, FirewallCommand, FirewallStatus, Query};
use vigia_win::{
    WindowsSource, desktop, elevation, etw,
    firewall::{WindowsWall, turn_off},
    install, single,
};
use window::{Action, Status, Window, view_name};

const OVERLAY: &str = "Vigía: velocidad";
const NOTICE: &str = "Vigía: aviso";
/// Quita el cortafuegos sin abrir nada, por si deja sin red.
const TURN_OFF: &str = "--desactivar-cortafuegos";

/// Escala de la pantalla de una ventana, que puede no ser la de la principal. Nada hasta su primer
/// fotograma.
type Scale = Arc<Mutex<Option<f32>>>;

const FIREWALL_EVERY: f64 = 0.5;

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
    firewall: Poll<(), FirewallStatus>,
    notices: Notices,
    /// La ventana del aviso, que tampoco se destruye.
    card: Option<Card>,
    /// Por dónde llega lo que se contesta en ella.
    answers: (Sender<FirewallCommand>, Receiver<FirewallCommand>),
    started: Instant,
    /// Lo que se está guardando, mientras se elige el fichero.
    saving: Option<(Query, Receiver<Option<PathBuf>>)>,
}

struct Overlay {
    /// Lo que enseña. La principal se redibuja mucho más a menudo.
    status: Poll<Lang, Arc<Status>>,
    scale: Scale,
}

struct Card {
    /// El último aviso, que sigue ahí aunque no se vea.
    shown: Shown,
    scale: Scale,
}

impl App {
    fn main(&mut self, ui: &mut Ui, frame: &eframe::Frame) {
        let ask = &mut |command| self.engine.handle(command);
        let lang = self.settings.lang;
        match self.window.show(ui, ask, &mut self.settings) {
            // Si se cancela el aviso de Windows, todo sigue igual.
            Some(Action::Elevate) if elevation::relaunch("").is_ok() => {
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
        let corner = self.settings.corner;
        let own_scale = overlay.scale.clone();
        let builder = small_window(OVERLAY, size, shown, |area| {
            overlay::place(area, current(&own_scale, ui), size, corner)
        });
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

    fn notice(&mut self, ui: &mut Ui) {
        let visible = self.notices.shown.is_some();
        match (self.notices.shown.clone(), &mut self.card) {
            (Some(shown), Some(card)) => card.shown = shown,
            (Some(shown), card) => {
                let scale = Scale::default();
                *card = Some(Card { shown, scale });
            }
            (None, _) => {}
        }
        let Some(card) = &self.card else {
            return;
        };
        let id = ViewportId::from_hash_of("aviso");
        let corner = self.settings.corner;
        // Si se ve la flotante, encima o debajo de ella.
        let overlay = self.overlay.as_ref().filter(|_| self.settings.overlay);
        let other = overlay.and_then(|overlay| Some(overlay::size(overlay.status.value()?)));
        let own_scale = card.scale.clone();
        let builder = small_window(NOTICE, notice::SIZE, visible, |area| {
            let at = overlay::place(area, current(&own_scale, ui), notice::SIZE, corner);
            other.map_or(at, |other| overlay::beside(at, other, corner))
        });
        let (shown, lang) = (card.shown.clone(), self.settings.lang);
        let answer = self.answers.0.clone();
        ui.show_viewport_deferred(id, builder, move |ui, _| {
            *own_scale.lock().unwrap_or_else(PoisonError::into_inner) = Some(ui.pixels_per_point());
            if let Some(order) = notice::show(ui, &shown, lang, Instant::now()) {
                let _ = answer.send(order);
                ui.request_repaint_of(ViewportId::ROOT);
            }
        });
        desktop::keep_in_background(NOTICE);
    }

    /// Pregunta al cortafuegos si hay algo que avisar.
    fn guard(&mut self, ctx: &Context) {
        let ask = &mut |command| self.engine.handle(command);
        let before = self.notices.shown.clone();
        for order in self.answers.1.try_iter() {
            let failed = firewall::command(&mut *ask, order).is_err();
            if let Some(shown) = &mut self.notices.shown {
                shown.failed = failed;
            }
            self.firewall = Poll::new(FIREWALL_EVERY);
        }
        let now = Instant::now();
        let time = now.duration_since(self.started).as_secs_f64();
        self.firewall
            .refresh((), time, |()| firewall::status(&mut *ask));
        let Some(status) = self.firewall.value() else {
            return;
        };
        if let Some(order) = self.notices.update(status, desktop::fullscreen, now) {
            let _ = firewall::command(ask, order);
            self.firewall = Poll::new(FIREWALL_EVERY);
        }
        if self.notices.shown == before {
            return;
        }
        let path = |shown: &Option<Shown>| shown.as_ref().map(|shown| shown.notice.path.clone());
        if self.notices.shown.is_some() && path(&self.notices.shown) != path(&before) {
            desktop::chime();
        }
        // También con todo lo demás oculto.
        ctx.send_viewport_cmd(ViewportCommand::RequestPaintWhileHidden);
        ctx.request_repaint();
        ctx.request_repaint_of(ViewportId::from_hash_of("aviso"));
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
        self.guard(ctx);
        if ctx.input(|input| input.viewport().close_requested()) && !self.desk.quit {
            // Con el cortafuegos puesto hay que seguir para poder avisar.
            let status = self.firewall.value();
            let guarding = status.is_some_and(|status| status.on && status.available);
            let busy = self.settings.overlay || guarding;
            self.desk.closed(busy, self.tray.is_some());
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
        } else {
            // eframe la enseña siempre tras el primer fotograma, aunque se arranque en segundo plano.
            ui.send_viewport_cmd(ViewportCommand::Visible(false));
        }
        self.overlay(ui);
        self.notice(ui);
    }

    fn save(&mut self, storage: &mut dyn Storage) {
        self.settings.save(storage);
    }
}

/// Sin marco, encima de las demás y sin quitarles el foco.
fn small_window(
    title: &str,
    size: Vec2,
    shown: bool,
    place: impl FnOnce([i32; 4]) -> Pos2,
) -> ViewportBuilder {
    let builder = ViewportBuilder::default()
        .with_title(title)
        .with_inner_size(size)
        .with_decorations(false)
        .with_transparent(true)
        .with_window_level(WindowLevel::AlwaysOnTop)
        .with_taskbar(false)
        .with_resizable(false)
        .with_active(false)
        .with_visible(shown);
    match desktop::work_area() {
        Some(area) => builder.with_position(place(area)),
        None => builder,
    }
}

fn current(scale: &Scale, ui: &Ui) -> f32 {
    let scale = *scale.lock().unwrap_or_else(PoisonError::into_inner);
    scale.unwrap_or(ui.pixels_per_point())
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
    let argument = std::env::args().nth(1).unwrap_or_default();
    if argument == TURN_OFF {
        let done = match etw::is_elevated() {
            true => turn_off(),
            false => elevation::relaunch(TURN_OFF),
        };
        std::process::exit(done.is_err().into());
    }
    let background = argument == install::BACKGROUND;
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
            let tray = Tray::new(settings, tell).ok();
            let mut desk = Desk::new(!background);
            if tray.is_none() {
                desk.open = true; // no habría otra forma de abrirla
                desk.front = true;
            }
            Ok(Box::new(App {
                engine: Engine::with_monitor(Box::new(WindowsSource::new()))
                    .with_firewall(Box::new(WindowsWall::new())),
                window: Window::new(),
                settings,
                desk,
                claim,
                acts,
                tray,
                overlay: None,
                firewall: Poll::new(FIREWALL_EVERY),
                notices: Notices::default(),
                card: None,
                answers: channel(),
                started: Instant::now(),
                saving: None,
            }))
        }),
    )
}
