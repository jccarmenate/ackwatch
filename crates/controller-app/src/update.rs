//! Looking for new versions and changing to them, as the window tells it.

use std::{
    io::{self, ErrorKind},
    mem,
    sync::mpsc::{Receiver, TryRecvError, channel},
    thread,
    time::{Duration, Instant},
};

use controller_win::{
    clock,
    update::{self, Release},
};
use eframe::egui::{
    Align, Button, Checkbox, Context, Frame, Id, Label, Layout, Margin, Modal, Panel, RichText,
    Role, ScrollArea, Ui, WidgetInfo,
};

use crate::{
    look::palette,
    settings::Settings,
    texts::Texts,
    window::{Action, Told, aside},
};

/// When it could not be known. GitHub does not let one address ask too often.
const RETRY: Duration = Duration::from_secs(60 * 60);

/// Opens the one that has been put in place.
type Open = Box<dyn Fn() -> io::Result<()> + Send>;
type Look = fn() -> io::Result<Option<Release>>;
pub type Bring = fn(&str) -> io::Result<Open>;

enum State {
    /// That is known of.
    Nothing,
    Found(Release),
    Bringing(Release),
    Ready(Release, Open),
}

enum Done {
    Looked(io::Result<Option<Release>>),
    Brought(io::Result<Open>),
}

pub struct Updates {
    state: State,
    work: Option<Receiver<Done>>,
    /// Somebody is waiting to be told.
    by_hand: bool,
    /// Why it could not be known the last time.
    problem: Option<String>,
    retry: Instant,
    /// The notice was closed. It comes back when it is looked for again.
    hidden: bool,
    /// The news are being read.
    reading: bool,
    /// It has just been put in place: it is opened without asking again.
    fresh: bool,
    look: Look,
    bring: Bring,
}

impl Updates {
    pub fn new() -> Self {
        Self::with(update::look, |version| {
            let ready = update::bring(version)?;
            Ok(Box::new(move || ready.open()))
        })
    }

    pub fn with(look: Look, bring: Bring) -> Self {
        Self {
            state: State::Nothing,
            work: None,
            by_hand: false,
            problem: None,
            retry: Instant::now(),
            hidden: false,
            reading: false,
            fresh: false,
            look,
            bring,
        }
    }

    /// To be called often: it looks once a day if that was wanted. What there is to say.
    pub fn turn(&mut self, settings: &mut Settings, ctx: &Context) -> Option<Told> {
        let t = settings.lang.t();
        let Some(work) = &self.work else {
            // While there is a new one it is not written down: the next time it is told again.
            let due = settings.looked != clock::day() && Instant::now() >= self.retry;
            if settings.updates == Some(true) && due && matches!(self.state, State::Nothing) {
                self.look(ctx);
            }
            return None;
        };
        let done = match work.try_recv() {
            Err(TryRecvError::Empty) => return None,
            // It broke.
            Err(TryRecvError::Disconnected) => match self.state {
                State::Bringing(_) => Done::Brought(Err(ErrorKind::Interrupted.into())),
                _ => Done::Looked(Err(ErrorKind::Interrupted.into())),
            },
            Ok(done) => done,
        };
        self.work = None;
        let by_hand = mem::take(&mut self.by_hand);
        match done {
            Done::Looked(Ok(found)) => {
                self.problem = None;
                self.hidden = false;
                self.state = State::Nothing;
                if let Some(release) = found {
                    self.state = State::Found(release);
                    return None;
                }
                settings.looked = clock::day();
                by_hand.then(|| Told::Done(with_version(t.update_newest, own())))
            }
            Done::Looked(Err(why)) => {
                self.retry = Instant::now() + RETRY;
                let why = why.to_string();
                let told = t.update_look_failed.replace("{why}", &why);
                self.problem = Some(why);
                by_hand.then_some(Told::Failed(told))
            }
            Done::Brought(how) => {
                let State::Bringing(release) = mem::replace(&mut self.state, State::Nothing) else {
                    return None;
                };
                let why = match how {
                    Ok(open) => {
                        self.state = State::Ready(release, open);
                        self.fresh = true;
                        return None;
                    }
                    Err(why) => why,
                };
                self.state = State::Found(release);
                Some(Told::Failed(match why.kind() {
                    ErrorKind::InvalidData => t.update_unsigned.into(),
                    ErrorKind::PermissionDenied => t.update_denied.into(),
                    _ => t.update_failed.replace("{why}", &why.to_string()),
                }))
            }
        }
    }

    #[cfg(test)]
    pub fn working(&self) -> bool {
        self.work.is_some()
    }

    fn look(&mut self, ctx: &Context) {
        let look = self.look;
        self.start(ctx, move || Done::Looked(look()));
    }

    fn bring(&mut self, release: Release, ctx: &Context) {
        let (bring, version) = (self.bring, release.version.clone());
        self.state = State::Bringing(release);
        self.start(ctx, move || Done::Brought(bring(&version)));
    }

    fn start(&mut self, ctx: &Context, work: impl FnOnce() -> Done + Send + 'static) {
        let (tell, answer) = channel();
        let ctx = ctx.clone();
        thread::spawn(move || {
            let _ = tell.send(work());
            ctx.request_repaint();
        });
        self.work = Some(answer);
    }

    /// Opens the new one, which waits for this one to end.
    pub fn open(&self) -> io::Result<()> {
        match &self.state {
            State::Ready(_, open) => open(),
            _ => Err(ErrorKind::NotFound.into()),
        }
    }

    /// The strip with what there is to decide, if there is anything.
    pub fn notice(&mut self, ui: &mut Ui, settings: &mut Settings) -> Option<Action> {
        let t = settings.lang.t();
        if mem::take(&mut self.fresh) {
            return Some(Action::Reopen);
        }
        self.news(ui, t);
        let (text, buttons): (_, &[&str]) = match &self.state {
            State::Nothing if settings.updates.is_none() => {
                (t.updates_ask.into(), &[t.updates_yes, t.updates_no])
            }
            _ if self.hidden => return None,
            State::Nothing => return None,
            State::Found(release) => (
                with_version(t.update_found, &release.version),
                &[t.update_get, t.update_news],
            ),
            State::Bringing(release) => (with_version(t.update_busy, &release.version), &[]),
            State::Ready(release, _) => (
                with_version(t.update_ready, &release.version),
                &[t.update_reopen],
            ),
        };
        let strip = Frame::new().fill(palette(ui).paper);
        let strip = strip.inner_margin(Margin::symmetric(12, 6));
        let closes = matches!(self.state, State::Found(_) | State::Ready(..));
        let shown = Panel::top("updates").frame(strip).show(ui, |ui| {
            let line = ui.horizontal_wrapped(|ui| {
                ui.label(text);
                let mut chosen = None;
                for name in buttons {
                    if ui.button(*name).clicked() {
                        chosen = Some(*name);
                    }
                }
                if closes {
                    let close = ui.button("×").on_hover_text(t.update_later);
                    close.widget_info(|| WidgetInfo::labeled(Role::Button, true, t.update_later));
                    self.hidden = close.clicked();
                }
                chosen
            });
            line.inner
        });
        if self.hidden && matches!(self.state, State::Found(_)) {
            // Tomorrow it is looked for again: by then there may be a newer one.
            self.state = State::Nothing;
            settings.looked = clock::day();
        }
        let chosen = shown.inner?;
        if chosen == t.updates_yes || chosen == t.updates_no {
            settings.updates = Some(chosen == t.updates_yes);
        } else if chosen == t.update_news {
            self.reading = true;
        } else if chosen == t.update_reopen {
            return Some(Action::Reopen);
        } else if let State::Found(release) = &self.state {
            self.bring(release.clone(), ui.ctx());
        }
        None
    }

    fn news(&mut self, ui: &Ui, t: &'static Texts) {
        let (true, State::Found(release)) = (self.reading, &self.state) else {
            return;
        };
        let frame = Frame::popup(ui.style()).inner_margin(16);
        let modal = Modal::new(Id::unique("news")).frame(frame);
        let modal = modal.show(ui.ctx(), |ui| {
            ui.set_width(460.0);
            ui.spacing_mut().item_spacing.y = 8.0;
            let title = format!("Ackwatch {}", release.version);
            ui.label(RichText::new(title).size(16.0));
            let scroll = ScrollArea::vertical().max_height(360.0);
            scroll.show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.add(Label::new(plain(&release.news)).wrap());
            });
            ui.button(t.close).clicked()
        });
        self.reading = !(modal.inner || modal.should_close());
    }

    /// What the settings have about it.
    pub fn choice(&mut self, ui: &mut Ui, settings: &mut Settings) {
        let t = settings.lang.t();
        let mut on = settings.updates == Some(true);
        ui.horizontal(|ui| {
            let keep = ui.add(Checkbox::new(&mut on, t.updates_keep));
            if keep.changed() {
                settings.updates = Some(on);
                (settings.looked, self.retry) = (0, Instant::now());
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let able = self.work.is_none() && !matches!(self.state, State::Ready(..));
                let now = ui.add_enabled(able, Button::new(t.updates_now));
                if now.clicked() {
                    self.by_hand = true;
                    self.look(ui.ctx());
                }
            });
        });
        aside(ui, with_version(t.updates_help, own()));
        if let Some(why) = &self.problem {
            aside(ui, t.places_problem.replace("{why}", why));
        }
    }
}

fn own() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

fn with_version(text: &str, version: &str) -> String {
    text.replace("{version}", version)
}

/// Without the marks of the changelog. It comes from outside: no more than what somebody would read.
fn plain(news: &str) -> String {
    let lines = news.lines().map(|line| {
        let line = line.trim_start_matches('#').replace(['*', '`'], "");
        match line.strip_prefix("- ") {
            Some(point) => format!("• {point}"),
            None => line.trim().into(),
        }
    });
    let text = lines.collect::<Vec<_>>().join("\n");
    text.chars().take(20_000).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_news_are_read_without_their_marks() {
        let news =
            "## 0.3.6 — 2026-12-30\r\n\r\n- **It updates itself.** With `--updated`, *Look now*.";
        let text = "0.3.6 — 2026-12-30\n\n• It updates itself. With --updated, Look now.";
        assert_eq!(plain(news), text);
        assert_eq!(plain(&"ñ".repeat(30_000)).chars().count(), 20_000);
    }
}
