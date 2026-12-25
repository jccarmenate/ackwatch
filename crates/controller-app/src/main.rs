//! Net Controller's window.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod chart;
mod desk;
mod detail;
#[cfg(test)]
mod fake;
mod firewall;
mod format;
mod history;
mod hours;
mod icons;
mod link;
mod look;
mod network;
mod notice;
mod overlay;
mod packets;
mod poll;
mod quota;
mod rules;
mod settings;
mod table;
mod talk;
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

use controller_engine::Engine;
use controller_protocol::{Command, Event, FirewallStatus, Query, QuotaNotice};
use controller_win::{
    WindowsSource, desktop, elevation, etw,
    firewall::{WindowsWall, turn_off},
    install, service, single,
};
use desk::Desk;
use eframe::{
    Storage,
    egui::{
        Context, Pos2, Ui, Vec2, ViewportBuilder, ViewportCommand, ViewportId, Visuals, WindowLevel,
    },
};
use link::{Link, Service};
use notice::{Notices, Shown};
use poll::Poll;
use rfd::FileDialog;
use settings::Settings;
use texts::Lang;
use tray::{Act, Tray};
use window::{Action, Status, Told, Window, view_name};

const OVERLAY: &str = "Net Controller: velocidad";
const NOTICE: &str = "Net Controller: aviso";
/// Removes the firewall without opening anything, in case it cuts off the network.
const TURN_OFF: &str = "--desactivar-cortafuegos";

/// Screen scale of a window, which may not be the main window's. Nothing until its first
/// frame.
type Scale = Arc<Mutex<Option<f32>>>;

const FIREWALL_EVERY: f64 = 0.5;

/// The root window is the main one: it is the only one eframe makes accessible.
struct App {
    link: Link,
    window: Window,
    settings: Settings,
    desk: Desk,
    claim: single::Claim,
    /// What is asked for from the icon or by opening another copy.
    acts: Receiver<Act>,
    tray: Option<Tray>,
    /// Once created, the overlay is hidden and not destroyed: with some graphics drivers,
    /// destroying a secondary window ends the program.
    overlay: Option<Overlay>,
    firewall: Poll<(), FirewallStatus>,
    /// Whether there are quotas to keep an eye on, and what to tell about them.
    quotas: Poll<(), (bool, Option<QuotaNotice>)>,
    notices: Notices,
    /// The notice window, which is not destroyed either.
    card: Option<Card>,
    /// Where the answers given in it arrive.
    answers: (Sender<Command>, Receiver<Command>),
    started: Instant,
    /// What the file that is being chosen is for.
    picking: Option<(Pick, Receiver<Option<PathBuf>>)>,
}

enum Pick {
    Rows(Query),
    Packets,
    /// To open it, not to save it.
    Capture,
}

struct Overlay {
    /// What it shows. The main window is redrawn far more often.
    status: Poll<Lang, Arc<Status>>,
    scale: Scale,
}

struct Card {
    /// The last notice, still there even when it is not visible.
    shown: Shown,
    scale: Scale,
}

impl App {
    fn main(&mut self, ui: &mut Ui, frame: &eframe::Frame) {
        let ask = &mut |command| self.link.ask(command);
        let lang = self.settings.lang;
        match self.window.show(ui, ask, &mut self.settings) {
            // If the Windows prompt is cancelled, everything stays the same.
            Some(Action::Elevate) if elevation::relaunch("").is_ok() => {
                self.desk.quit = true;
                ui.send_viewport_cmd(ViewportCommand::Close);
            }
            Some(Action::Export(query)) if self.picking.is_none() => {
                let name = view_name(query.view, lang.t()).to_lowercase();
                let dialog = save_as(name, "csv");
                let file = pick_file(dialog, FileDialog::save_file, frame, ui.ctx().clone());
                self.picking = Some((Pick::Rows(query), file));
            }
            Some(Action::SavePackets) if self.picking.is_none() => {
                let name = lang.t().packets.to_lowercase();
                let dialog = save_as(name, "pcapng");
                let file = pick_file(dialog, FileDialog::save_file, frame, ui.ctx().clone());
                self.picking = Some((Pick::Packets, file));
            }
            Some(Action::OpenPackets) if self.picking.is_none() => {
                let dialog = FileDialog::new().add_filter("PCAP", &["pcapng", "pcap", "cap"]);
                let file = pick_file(dialog, FileDialog::pick_file, frame, ui.ctx().clone());
                self.picking = Some((Pick::Capture, file));
            }
            Some(Action::Service(on)) => {
                self.link.change(match on {
                    true => service::turn_on,
                    false => service::turn_off,
                });
                self.window.service = self.link.service();
                return;
            }
            Some(Action::Site(address)) => {
                // If it does not open, the address is on the button.
                let _ = desktop::open_site(&address);
            }
            Some(Action::Folder(path)) if desktop::show_in_folder(&path).is_err() => {
                self.window.message = Told::Failed(lang.t().menu_folder_failed.into());
            }
            _ => {}
        }
        let Some((what, answer)) = &self.picking else {
            return;
        };
        match answer.try_recv() {
            Err(TryRecvError::Empty) => return,
            Ok(Some(path)) => {
                let path = path.to_string_lossy().into_owned();
                match what {
                    Pick::Rows(query) => {
                        let separator = controller_win::list_separator();
                        self.window
                            .export(ask, query.clone(), path, separator, lang);
                    }
                    Pick::Packets => self.window.save_packets(ask, path, lang),
                    Pick::Capture => self.window.open_packets(ask, path, lang),
                }
            }
            Ok(None) | Err(TryRecvError::Disconnected) => {}
        }
        self.picking = None;
    }

    fn overlay(&mut self, ui: &mut Ui) {
        let shown = self.settings.overlay;
        if !shown && self.overlay.is_none() {
            return;
        }
        let overlay = self.overlay.get_or_insert_with(|| Overlay {
            // Slightly less than a second, which is how often this point is reached when idle.
            status: Poll::new(0.9),
            scale: Arc::default(),
        });
        let id = ViewportId::from_hash_of("overlay window");
        let lang = self.settings.lang;
        let now = ui.input(|input| input.time);
        overlay.status.refresh(lang, now, |_| {
            ui.request_repaint_of(id);
            let event = window::status(self.link.ask(Command::MonitorStatus))?;
            Some(Arc::new(Status::of(Some(&event))))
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
                // Asking for it on creation is not enough: it would not show (egui 2537).
                ui.send_viewport_cmd(ViewportCommand::MousePassthrough(true));
            }
            // Shortly after creating it, Windows stretches it to its own minimum height.
            if ui.available_height() > size.y + 1.0 {
                ui.send_viewport_cmd(ViewportCommand::InnerSize(size));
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
        let id = ViewportId::from_hash_of("notice");
        let corner = self.settings.corner;
        // If the overlay is showing, above or below it.
        let overlay = self.overlay.as_ref().filter(|_| self.settings.overlay);
        let other = overlay.and_then(|overlay| Some(overlay::size(overlay.status.value()?)));
        let own_scale = card.scale.clone();
        let size = notice::size(&card.shown.news);
        let builder = small_window(NOTICE, size, visible, |area| {
            let at = overlay::place(area, current(&own_scale, ui), size, corner);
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

    /// Asks the engine whether there is anything to notify. For the quotas, asking is also what
    /// keeps them.
    fn guard(&mut self, ctx: &Context) {
        let ask = &mut |command| self.link.ask(command);
        let before = self.notices.shown.clone();
        for order in self.answers.1.try_iter() {
            let answer = ask(order).pop();
            if let Some(shown) = &mut self.notices.shown {
                shown.failed = matches!(answer, None | Some(Event::Error { .. }));
            }
            self.firewall = Poll::new(FIREWALL_EVERY);
            self.quotas = Poll::new(FIREWALL_EVERY);
        }
        let now = Instant::now();
        let time = now.duration_since(self.started).as_secs_f64();
        self.firewall
            .refresh((), time, |()| firewall::status(&mut *ask));
        self.quotas
            .refresh((), time, |()| match ask(Command::QuotaStatus).pop()? {
                Event::QuotaStatus { watching, notice } => Some((watching, notice)),
                _ => None,
            });
        let quota = self.quotas.value();
        let quota = quota.and_then(|(_, notice)| notice.as_ref());
        let Some(status) = self.firewall.value() else {
            return;
        };
        let over = self.notices.update(status, quota, desktop::fullscreen, now);
        if let Some(order) = over {
            let _ = ask(order);
            self.firewall = Poll::new(FIREWALL_EVERY);
            self.quotas = Poll::new(FIREWALL_EVERY);
        }
        if self.notices.shown == before {
            return;
        }
        let which = |shown: &Option<Shown>| shown.as_ref().map(|shown| shown.news.dismiss());
        if self.notices.shown.is_some() && which(&self.notices.shown) != which(&before) {
            desktop::chime();
        }
        // Also with everything else hidden.
        ctx.send_viewport_cmd(ViewportCommand::RequestPaintWhileHidden);
        ctx.request_repaint();
        ctx.request_repaint_of(ViewportId::from_hash_of("notice"));
    }
}

impl eframe::App for App {
    fn clear_color(&self, _: &Visuals) -> [f32; 4] {
        [0.0; 4]
    }

    /// It is also called with everything hidden or minimized.
    fn logic(&mut self, ctx: &Context, _: &mut eframe::Frame) {
        for act in self.acts.try_iter() {
            self.desk.act(act, &mut self.settings);
            // So the overlay finds out even if nothing is in view.
            ctx.send_viewport_cmd(ViewportCommand::RequestPaintWhileHidden);
        }
        if let Some(tray) = &mut self.tray {
            tray.update(self.settings);
        }
        if let Some(done) = self.link.turn() {
            let t = self.settings.lang.t();
            self.window.message = match done {
                Err(why) => Told::Failed(t.service_failed.replace("{why}", &why.to_string())),
                Ok(()) if self.link.service() == Service::Off => {
                    Told::Done(t.service_removed.into())
                }
                Ok(()) => Told::Done(t.service_done.into()),
            };
        }
        self.window.service = self.link.service();
        self.guard(ctx);
        if ctx.input(|input| input.viewport().close_requested()) && !self.desk.quit {
            // With the firewall on it has to keep going to be able to notify, and with quotas to
            // count, unless there is a service.
            let status = self.firewall.value();
            let guarding = status.is_some_and(|status| status.on && status.available);
            let watching = self.quotas.value().is_some_and(|(watching, _)| *watching);
            let counting = watching && self.link.service() == Service::Off;
            let busy = self.settings.overlay || guarding || counting;
            self.desk.closed(busy, self.tray.is_some());
            if !self.desk.quit {
                // It is never captured without it being in view.
                self.link.stop_capture();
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
            // eframe always shows it after the first frame, even when started in the background.
            ui.send_viewport_cmd(ViewportCommand::Visible(false));
        }
        self.overlay(ui);
        self.notice(ui);
    }

    fn save(&mut self, storage: &mut dyn Storage) {
        self.settings.save(storage);
    }
}

/// Frameless, above the others and without taking their focus.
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

/// On its own thread, so everything else keeps up while choosing.
fn pick_file(
    dialog: FileDialog,
    pick: fn(FileDialog) -> Option<PathBuf>,
    parent: &eframe::Frame,
    ctx: Context,
) -> Receiver<Option<PathBuf>> {
    let (tell, answer) = channel();
    let dialog = dialog.set_parent(parent);
    std::thread::spawn(move || {
        let _ = tell.send(pick(dialog));
        ctx.request_repaint();
    });
    answer
}

fn save_as(name: String, kind: &str) -> FileDialog {
    FileDialog::new()
        .add_filter(kind.to_uppercase(), &[kind])
        .set_file_name(format!("net-controller-{name}.{kind}"))
}

fn main() -> eframe::Result {
    let argument = std::env::args().nth(1).unwrap_or_default();
    if argument == service::ARGUMENT {
        std::process::exit(service::run().is_err().into());
    }
    if argument == TURN_OFF {
        let done = match etw::is_elevated() {
            // It would put the filters back.
            true => service::paused(turn_off),
            false => elevation::relaunch(TURN_OFF),
        };
        std::process::exit(done.is_err().into());
    }
    let background = argument == install::BACKGROUND;
    let claim = match single::claim("net-controller") {
        Ok(Some(claim)) => claim,
        Ok(None) => return Ok(()),
        Err(error) => panic!("could not tell whether Net Controller is already open: {error}"),
    };
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../assets/128x128.png"));
    let viewport = ViewportBuilder::default()
        .with_title("Net Controller")
        .with_inner_size([1280.0, 800.0])
        .with_min_inner_size(window::MIN_SIZE)
        // The main one is not, but this is what decides whether the overlay can be.
        .with_transparent(true)
        .with_icon(icon.expect("the icon is inside the program"));
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "Net Controller",
        options,
        Box::new(|creation| {
            let ctx = creation.egui_ctx.clone();
            look::install(&ctx);
            ctx.options_mut(|options| {
                options.input_options.max_double_click_delay = desktop::double_click_time();
            });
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
                desk.open = true; // there would be no other way to open it
                desk.front = true;
            }
            let mut window = Window::new();
            window.elevated = etw::is_elevated();
            window.go(settings.view);
            Ok(Box::new(App {
                link: Link::new(link::find, || {
                    Engine::with_monitor(Box::new(WindowsSource::new()))
                        .with_firewall(Box::new(WindowsWall::new()))
                }),
                window,
                settings,
                desk,
                claim,
                acts,
                tray,
                overlay: None,
                firewall: Poll::new(FIREWALL_EVERY),
                quotas: Poll::new(FIREWALL_EVERY),
                notices: Notices::default(),
                card: None,
                answers: channel(),
                started: Instant::now(),
                picking: None,
            }))
        }),
    )
}
