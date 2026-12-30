//! Ackwatch's window.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod alerts;
mod chart;
mod desk;
mod detail;
mod diagnosis;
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
mod probes;
mod quota;
mod rules;
mod settings;
mod sounds;
mod table;
mod talk;
mod texts;
mod timeline;
mod tray;
mod update;
mod views;
mod window;

use std::{
    any::Any,
    cell::Cell,
    io,
    path::PathBuf,
    rc::Rc,
    sync::{
        Arc, Mutex, PoisonError,
        mpsc::{Receiver, Sender, TryRecvError, channel},
    },
    time::{Duration, Instant},
};

use controller_engine::Engine;
use controller_protocol::{
    AlertCommand, AlertStatus, Command, Event, FirewallStatus, Query, QuotaNotice,
};
use controller_win::{
    WindowsSource, desktop, elevation, etw,
    firewall::{WindowsWall, turn_off},
    folders, install, pktmon, process,
    remove::{Left, remove},
    service,
    setup::{self, Choice},
    simplewall, single, update as versions,
};
use desk::Desk;
use eframe::{
    Storage,
    egui::{
        Context, Pos2, Rect, Ui, Vec2, ViewportBuilder, ViewportCommand, ViewportId, Visuals,
        WindowLevel, pos2,
    },
};
use link::{Link, Service};
use notice::{Notices, Shown};
use poll::Poll;
use rfd::{FileDialog, MessageButtons, MessageDialog, MessageDialogResult, MessageLevel};
use settings::{Settings, Style};
use texts::{Lang, Texts};
use tray::{Act, Tray};
use window::{Action, Status, Told, Window, view_name};

/// By which one copy knows another. It is the one it has always had: one of before may be open, and
/// two would get in each other's way.
const NAME: &str = "net-controller";
const OVERLAY: &str = "Ackwatch: velocidad";
const NOTICE: &str = "Ackwatch: aviso";
/// Removes the firewall without opening anything, in case it cuts off the network. The second one
/// is from before 0.3.0, and may be written down somewhere.
const TURN_OFF: [&str; 2] = ["--turn-off-firewall", "--desactivar-cortafuegos"];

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
    alerts: Poll<(), AlertStatus>,
    notices: Notices,
    /// The notice window, which is not destroyed either.
    card: Option<Card>,
    /// Where the answers given in it arrive.
    answers: (Sender<Command>, Receiver<Command>),
    started: Instant,
    /// What the file that is being chosen is for.
    picking: Option<(Pick, Receiver<Option<PathBuf>>)>,
    /// What to do once everything here has ended.
    removing: Rc<Cell<Option<Removal>>>,
}

/// Taking Ackwatch out of this computer.
#[derive(Clone, Copy)]
struct Removal {
    /// Also what was saved.
    data: bool,
    lang: Lang,
}

enum Pick {
    Rows(Query),
    Packets,
    /// To open it, not to save it.
    Capture,
    /// For long captures.
    Folder,
    /// Of simplewall.
    Profile,
}

struct Overlay {
    /// What it shows. The main window is redrawn far more often.
    status: Poll<Lang, Arc<Status>>,
    scale: Scale,
    /// Where it is, in pixels.
    rect: Option<Rect>,
    /// How it was last drawn, and whether it was being edited.
    drawn: (Style, bool),
    hand: Arc<Mutex<Hand>>,
}

/// What the mouse does with the overlay.
#[derive(Default)]
struct Hand {
    /// Whether clicks go through it. Nothing until it is asked for.
    through: Option<bool>,
    /// Windows is moving it.
    dragging: bool,
    /// Where it was let go, in pixels, until the main window finds out.
    dropped: Option<Pos2>,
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
            Some(Action::Reopen) => match self.window.updates.open() {
                Ok(()) => {
                    self.desk.quit = true;
                    ui.send_viewport_cmd(ViewportCommand::Close);
                }
                Err(why) => {
                    let text = lang.t().update_failed.replace("{why}", &why.to_string());
                    self.window.message = Told::Failed(text);
                }
            },
            // Another copy does it, once this one has ended: this one may be in the way.
            Some(Action::Install(choice)) if elevation::relaunch(&choice.arguments()).is_ok() => {
                self.desk.quit = true;
                ui.send_viewport_cmd(ViewportCommand::Close);
            }
            Some(Action::OpenAtSignIn(on)) => {
                if let Err(why) = setup::open_at_sign_in(on) {
                    let text = lang.t().opens_failed.replace("{why}", &why.to_string());
                    self.window.message = Told::Failed(text);
                }
                self.window.opens = setup::opens();
            }
            Some(Action::Quit) => {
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
            Some(Action::CaptureFolder) if self.picking.is_none() => {
                let dialog = FileDialog::new();
                let folder = pick_file(dialog, FileDialog::pick_folder, frame, ui.ctx().clone());
                self.picking = Some((Pick::Folder, folder));
            }
            Some(Action::ImportRules) if self.picking.is_none() => {
                let mut dialog = FileDialog::new().add_filter("simplewall", &["xml"]);
                if let Some(folder) = simplewall::folder() {
                    dialog = dialog
                        .set_directory(folder)
                        .set_file_name(simplewall::PROFILE);
                }
                let file = pick_file(dialog, FileDialog::pick_file, frame, ui.ctx().clone());
                self.picking = Some((Pick::Profile, file));
            }
            Some(Action::Service(on)) => {
                self.link.change(match on {
                    true => service::turn_on,
                    false => service::turn_off,
                });
                self.window.service = self.link.service();
                return;
            }
            Some(Action::Remove(data)) => {
                self.removing.set(Some(Removal { data, lang }));
                self.desk.quit = true;
                ui.send_viewport_cmd(ViewportCommand::Close);
            }
            Some(Action::Hear(sound)) => sound.play(),
            Some(Action::Site(address)) => {
                // If it does not open, the address is on the button.
                let _ = desktop::open_site(&address);
            }
            // With the permissions of whoever is looking, and never with those of the service.
            Some(Action::End(process, name)) => {
                let how = process::end(process);
                self.window.ended(process.pid, &name, how, lang.t());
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
            Ok(Some(path)) if matches!(what, Pick::Profile) => {
                self.window.firewall.import(path, ui);
            }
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
                    Pick::Folder => self.window.packets.folder = Some(path),
                    Pick::Profile => {}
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
            rect: None,
            drawn: (self.settings.style, false),
            hand: Arc::default(),
        });
        let editing = self.window.editing && self.desk.open;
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
        let scale = current(&overlay.scale, ui);
        let style = &mut self.settings.style;
        let size = overlay::size(&status, style);
        let hand = overlay.hand.clone();
        let dropped = hand
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .dropped
            .take();
        // With a click it stays where it was, also if that is a corner.
        let before = overlay.rect.map(|rect| rect.min);
        let dropped = dropped.filter(|at| before.is_none_or(|before| at.distance(before) > 1.0));
        if let Some(at) = dropped {
            let middle = Rect::from_min_size(at, size * scale).center();
            let screen = desktop::work_area_at([middle.x as i32, middle.y as i32]);
            if let Some(area) = screen {
                let at = [at.x.round() as i32, at.y.round() as i32];
                style.at = Some(overlay::inside(area, size * scale, at));
            }
        }
        let style = *style;
        // If that screen is no longer there, back to the corner.
        let dragged = style.at.and_then(|at| {
            let area = desktop::work_area_at(at)?;
            let [x, y] = overlay::inside(area, size * scale, at);
            Some(pos2(x as f32, y as f32) / scale)
        });
        let corner = self.settings.corner;
        let cornered = || Some(overlay::place(desktop::work_area()?, scale, size, corner));
        let at = dragged.or_else(cornered);
        overlay.rect = at.map(|at| Rect::from_min_size(at, size) * scale);
        if std::mem::replace(&mut overlay.drawn, (style, editing)) != (style, editing) {
            ui.request_repaint_of(id);
        }
        if let (Some(at), Some(_)) = (at, dropped) {
            // It may have been left partly out of the screen.
            ui.send_viewport_cmd_to(id, ViewportCommand::OuterPosition(at));
        }
        let own_scale = overlay.scale.clone();
        let builder = small_window(OVERLAY, size, shown, at);
        ui.show_viewport_deferred(id, builder, move |ui, _| {
            *own_scale.lock().unwrap_or_else(PoisonError::into_inner) = Some(ui.pixels_per_point());
            let mut hand = hand.lock().unwrap_or_else(PoisonError::into_inner);
            if hand.through.replace(!editing) != Some(!editing) {
                // Asking for it on creation is not enough: it would not show (egui 2537).
                ui.send_viewport_cmd(ViewportCommand::MousePassthrough(!editing));
            }
            // Shortly after creating it, Windows stretches it to its own minimum size.
            if (ui.available_size() - size).max_elem() > 1.0 {
                ui.send_viewport_cmd(ViewportCommand::InnerSize(size));
            }
            let down = ui.input(|input| input.pointer.any_down());
            // Already let go, it would stick to the mouse until the next click.
            if overlay::show(ui, &status, &style, editing, lang) && down {
                ui.send_viewport_cmd(ViewportCommand::StartDrag);
                hand.dragging = true;
            } else if hand.dragging && !down {
                hand.dragging = false;
                let rect = ui.input(|input| input.viewport().outer_rect);
                hand.dropped = rect.map(|rect| rect.min * ui.pixels_per_point());
                ui.request_repaint_of(ViewportId::ROOT);
            }
        });
        desktop::keep_in_background(OVERLAY, editing);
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
        // If the overlay is showing there, above or below it.
        let overlay = self.overlay.as_ref().filter(|_| self.settings.overlay);
        let other = overlay.and_then(|overlay| overlay.rect);
        let own_scale = card.scale.clone();
        let scale = current(&own_scale, ui);
        let size = notice::size(&card.shown);
        let at = desktop::work_area().map(|area| {
            let at = overlay::place(area, scale, size, corner);
            other.map_or(at, |other| overlay::beside(at, size, other / scale, corner))
        });
        let builder = small_window(NOTICE, size, visible, at);
        let (shown, lang) = (card.shown.clone(), self.settings.lang);
        let answer = self.answers.0.clone();
        ui.show_viewport_deferred(id, builder, move |ui, _| {
            *own_scale.lock().unwrap_or_else(PoisonError::into_inner) = Some(ui.pixels_per_point());
            if let Some(order) = notice::show(ui, &shown, lang, Instant::now()) {
                let _ = answer.send(order);
                ui.request_repaint_of(ViewportId::ROOT);
            }
        });
        desktop::keep_in_background(NOTICE, false);
    }

    /// Asks the engine whether there is anything to notify. For the quotas, asking is also what
    /// keeps them.
    fn guard(&mut self, ctx: &Context) {
        let ask = &mut |command| self.link.ask(command);
        let before = self.notices.shown.clone();
        for order in self.answers.1.try_iter() {
            // Among the answers, only that of "See" leaves it unseen: the list is what shows it.
            if let Command::Alerts(AlertCommand::Told { id }) = order {
                self.window.see_alert(&mut *ask, id);
                self.desk.act(Act::Open, &mut self.settings);
            }
            let answer = ask(order.clone()).pop();
            if let Some(shown) = &mut self.notices.shown {
                shown.failed = matches!(answer, None | Some(Event::Error { .. }));
                if let Some(rest) = shown.news.after(&order).filter(|_| !shown.failed) {
                    let _ = ask(rest);
                }
            }
            self.firewall = Poll::new(FIREWALL_EVERY);
            self.quotas = Poll::new(FIREWALL_EVERY);
            self.alerts = Poll::new(FIREWALL_EVERY);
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
        self.alerts
            .refresh((), time, |()| alerts::status(&mut *ask));
        let alert = self.alerts.value();
        let alert = alert.and_then(|status| status.notice.as_ref());
        let Some(status) = self.firewall.value() else {
            return;
        };
        let notices = &mut self.notices;
        let over = notices.update(status, quota, alert, desktop::fullscreen, now);
        if let Some(order) = over {
            let _ = ask(order);
            self.firewall = Poll::new(FIREWALL_EVERY);
            self.quotas = Poll::new(FIREWALL_EVERY);
            self.alerts = Poll::new(FIREWALL_EVERY);
        }
        if self.notices.shown == before {
            return;
        }
        let which = |shown: &Option<Shown>| shown.as_ref().map(|shown| shown.news.dismiss());
        match &self.notices.shown {
            None => desktop::hush(),
            shown if which(shown) == which(&before) => {}
            Some(shown) => self.settings.sounds.of(&shown.news).play(),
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
            let ask = &mut |command| self.link.ask(command);
            let act = match act == Act::Quit && !self.window.may_quit(ask) {
                true => Act::Open, // it is asked there
                false => act,
            };
            self.desk.act(act, &mut self.settings);
            if act == Act::Edit {
                self.settings.overlay = true; // to see what is being done
                self.window.editing = true;
            }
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
        if let Some(told) = self.window.updates.turn(&mut self.settings, ctx) {
            self.window.message = told;
        }
        self.guard(ctx);
        if ctx.input(|input| input.viewport().close_requested()) && !self.desk.quit {
            // With the firewall on it has to keep going to be able to notify, and with quotas to
            // count, unless there is a service.
            let status = self.firewall.value();
            let guarding = status.is_some_and(|status| status.on && status.available);
            let watching = self.quotas.value().is_some_and(|(watching, _)| *watching);
            let counting = watching && self.link.service() == Service::Off;
            // The next time the computer is turned on it would open again.
            let opens = self.window.opens == Some(true);
            let busy = self.settings.overlay || guarding || counting || opens;
            self.desk.closed(busy, self.tray.is_some());
            if self.desk.quit && !self.window.may_quit(&mut |command| self.link.ask(command)) {
                self.desk = Desk::new(true);
                self.desk.front = true; // it may have been closed from the taskbar
                ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            } else if !self.desk.quit {
                // Nothing is captured or measured without it being in view.
                self.link.rest();
                self.window.editing = false;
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
fn small_window(title: &str, size: Vec2, shown: bool, at: Option<Pos2>) -> ViewportBuilder {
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
    match at {
        Some(at) => builder.with_position(at),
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
        .set_file_name(format!("ackwatch-{name}.{kind}"))
}

fn main() {
    controller_win::only_system_libraries();
    controller_win::no_libraries_of_others();
    if etw::is_elevated() {
        controller_win::only_trusted_folders();
    }
    let argument = std::env::args().nth(1).unwrap_or_default();
    if argument == service::ARGUMENT {
        std::process::exit(service::run().is_err().into());
    }
    if TURN_OFF.contains(&argument.as_str()) {
        let done = match etw::is_elevated() {
            // It would put the filters back.
            true => service::paused(turn_off),
            false => elevation::relaunch(TURN_OFF[0]),
        };
        std::process::exit(done.is_err().into());
    }
    let usual = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        keep_error(&panic.to_string());
        usual(panic);
    }));
    if argument == setup::INSTALL {
        install_and_open(Choice::read(std::env::args().skip(2)));
        return;
    }
    if argument == setup::UNINSTALL {
        if !etw::is_elevated() {
            let done = elevation::relaunch(setup::UNINSTALL);
            std::process::exit(done.is_err().into());
        }
        // If it does not end, it is brought to the front, and it can be removed from there.
        let _ = single::leave(NAME);
    }
    if argument == versions::ARGUMENT {
        versions::take_over();
    }
    if argument.is_empty() && open_installed() {
        return;
    }
    let why = match std::panic::catch_unwind(|| open(&argument)) {
        Ok(Ok(())) => return,
        Ok(Err(error)) => {
            let why = error.to_string();
            keep_error(&why);
            why
        }
        Err(panic) => reason(&*panic),
    };
    // There is no console to say it on.
    MessageDialog::new()
        .set_level(MessageLevel::Error)
        .set_title("Ackwatch")
        .set_description(Settings::default().lang.t().crashed.replace("{why}", &why))
        .show();
    std::process::exit(1);
}

/// Once the ones that are open have ended. If it cannot, this one opens as it was.
fn install_and_open(choice: Choice) {
    let done = single::leave(NAME).and_then(|()| setup::install(choice));
    let program = done.or_else(|error| {
        keep_error(&format!("installing: {error}"));
        let t = Settings::default().lang.t();
        let why = match error.kind() {
            io::ErrorKind::TimedOut => t.install_open.into(),
            _ => error.to_string(),
        };
        let dialog = MessageDialog::new().set_level(MessageLevel::Error);
        let dialog = dialog.set_title("Ackwatch");
        dialog
            .set_description(t.install_failed.replace("{why}", &why))
            .show();
        std::env::current_exe()
    });
    let _ = program.and_then(|program| versions::hand_over(&program));
}

/// With it installed, another copy only serves to update it: two would count the same twice, and an
/// old one would put its version back. `false` if this is the one to open.
fn open_installed() -> bool {
    // The one being developed is not the one that is used.
    let Some(there) = setup::elsewhere().filter(|_| !cfg!(debug_assertions)) else {
        return false;
    };
    if there.older {
        let text = Settings::default().lang.t().install_newer;
        let text = text.replace("{old}", &there.version);
        let dialog = MessageDialog::new()
            .set_title("Ackwatch")
            .set_description(text.replace("{new}", env!("CARGO_PKG_VERSION")))
            .set_buttons(MessageButtons::YesNo);
        let choice = Choice {
            opens: setup::opens() == Some(true),
            desktop: false, // if there was one, it stays
        };
        if dialog.show() == MessageDialogResult::Yes
            && elevation::relaunch(&choice.arguments()).is_ok()
        {
            return true;
        }
    }
    std::process::Command::new(there.program).spawn().is_ok()
}

fn keep_error(why: &str) {
    let text = format!("Ackwatch {}\n{why}\n", env!("CARGO_PKG_VERSION"));
    let _ = desktop::keep_error(&text); // it is also said on the screen
}

/// What a `panic!` said.
fn reason(panic: &(dyn Any + Send)) -> String {
    let fixed = || panic.downcast_ref::<&str>().map(|text| (*text).into());
    let written = panic.downcast_ref::<String>().cloned();
    written.or_else(fixed).unwrap_or_default()
}

fn open(argument: &str) -> eframe::Result {
    let claim = match single::claim(NAME) {
        Ok(Some(claim)) => claim,
        Ok(None) => return Ok(()),
        Err(error) => panic!("could not tell whether Ackwatch is already open: {error}"),
    };
    let roaming = folders::roaming().ok();
    for base in folders::local().ok().iter().chain(&roaming) {
        let _ = folders::move_from_before(base); // what stays is used from where it is
    }
    if etw::is_elevated()
        && let Err(why) = service::move_from_before()
    {
        keep_error(&format!("moving what Net Controller left: {why}"));
    }
    if etw::is_elevated() {
        let _ = setup::say_version(); // it is only what Windows shows
    }
    folders::delete_old_copies();
    pktmon::clean();
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../assets/128x128.png"));
    let viewport = ViewportBuilder::default()
        .with_title("Ackwatch")
        .with_inner_size([1280.0, 800.0])
        .with_min_inner_size(window::MIN_SIZE)
        // The main one is not, but this is what decides whether the overlay can be.
        .with_transparent(true)
        .with_icon(icon.expect("the icon is inside the program"));
    let options = eframe::NativeOptions {
        viewport,
        persistence_path: roaming.map(|base| folders::own(&base).join(r"data\app.ron")),
        ..Default::default()
    };
    let removing = Rc::new(Cell::new(None));
    let asked = removing.clone();
    eframe::run_native(
        "Ackwatch",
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
            let leave = tell.clone();
            claim.on_leave(move || leave(Act::Quit));
            let tray = Tray::new(settings, tell).ok();
            let mut desk = Desk::new(argument != install::BACKGROUND);
            if tray.is_none() {
                desk.open = true; // there would be no other way to open it
                desk.front = true;
            }
            let mut window = Window::new();
            window.elevated = etw::is_elevated();
            window.firewall.importable = simplewall::folder().is_some();
            window.go(settings.view);
            window.opens = setup::opens();
            window.removing = (argument == setup::UNINSTALL).then_some(false);
            let asks = window.opens.is_none() && window.removing.is_none();
            window.installing = (asks && !settings.portable).then_some(Choice::FIRST);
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
                alerts: Poll::new(FIREWALL_EVERY),
                notices: Notices::default(),
                card: None,
                answers: channel(),
                started: Instant::now(),
                picking: None,
                removing,
            }))
        }),
    )?;
    // Not before: on closing, the window saves its settings and the engine what it counted.
    if let Some(Removal { data, lang }) = asked.get() {
        let (level, text) = told_removed(remove(data), data, lang.t());
        let dialog = MessageDialog::new().set_level(level).set_title("Ackwatch");
        dialog.set_description(text).show();
    }
    Ok(())
}

/// What there is to say once it is out of this computer.
fn told_removed(how: io::Result<Left>, data: bool, t: &'static Texts) -> (MessageLevel, String) {
    let left = match how {
        Ok(left) => left,
        Err(why) => {
            let text = t.remove_failed.replace("{why}", &why.to_string());
            return (MessageLevel::Error, text);
        }
    };
    let program = left.program.map(|path| path.display().to_string());
    let program = program.map(|path| t.remove_program.replace("{path}", &path));
    let kept = (!data).then(|| t.remove_kept.into());
    let restart = left.restart.then(|| t.remove_restart.into());
    let all = [Some(t.remove_done.into()), kept, restart, program];
    let all: Vec<String> = all.into_iter().flatten().collect();
    (MessageLevel::Info, all.join("\n\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn says_what_is_left_after_removing_it() {
        let told = |restart, program: Option<&str>, data| {
            let program = program.map(PathBuf::from);
            told_removed(Ok(Left { restart, program }), data, Lang::Es.t()).1
        };
        let own = r"C:\Users\ana\Downloads\ackwatch.exe";
        let all = told(true, Some(own), false);
        assert!(all.contains("siguen guardados") && all.contains("al reiniciar"));
        assert!(all.ends_with(own));
        let least = "Ackwatch ya no está puesto en este equipo.";
        assert_eq!(told(false, None, true), least);

        let why = io::Error::other("the service has ended");
        let (level, text) = told_removed(Err(why), true, Lang::Es.t());
        assert!(matches!(level, MessageLevel::Error));
        assert!(text.contains("the service has ended") && !text.contains(least));
    }

    #[test]
    fn what_a_panic_said_can_be_told() {
        // What `panic!` carries with and without something to write in the text.
        assert_eq!(reason(&String::from("number 3")), "number 3");
        assert_eq!(reason(&"fixed"), "fixed");
        assert_eq!(reason(&3), "");
    }
}
