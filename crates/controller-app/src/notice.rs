//! The notice that a program wants to connect.

use std::time::{Duration, Instant};

use controller_protocol::{Decision, FirewallCommand, FirewallStatus, Notice};
use eframe::egui::{Button, Color32, Frame, Label, Margin, RichText, Ui, Vec2, vec2};

use crate::{look::DARK, texts::Lang, views};

pub const SIZE: Vec2 = vec2(360.0, 162.0);
/// Without an answer, it goes away and the program stays blocked.
const PATIENCE: Duration = Duration::from_secs(60);
/// It cannot be answered right after it appears: the click was meant for something else.
const CARE: Duration = Duration::from_millis(500);

/// Which notice is showing.
#[derive(Default)]
pub struct Notices {
    pub shown: Option<Shown>,
}

#[derive(Clone, PartialEq)]
pub struct Shown {
    pub notice: Notice,
    pub since: Instant,
    /// It was answered and could not be applied.
    pub failed: bool,
}

impl Notices {
    /// What to tell the engine, if time has run out.
    pub fn update(
        &mut self,
        status: &FirewallStatus,
        busy: impl FnOnce() -> bool,
        now: Instant,
    ) -> Option<FirewallCommand> {
        let notice = status.notice.as_ref();
        let notice = notice.filter(|_| status.on && status.available);
        let Some(notice) = notice.filter(|_| !busy()) else {
            self.shown = None;
            return None;
        };
        match &mut self.shown {
            Some(shown) if shown.notice.path == notice.path => {
                if now.duration_since(shown.since) >= PATIENCE {
                    self.shown = None;
                    let path = notice.path.clone();
                    return Some(FirewallCommand::Later { path });
                }
                // The destination does not change while it is being read.
                shown.notice.more = notice.more;
            }
            _ => {
                self.shown = Some(Shown {
                    notice: notice.clone(),
                    since: now,
                    failed: false,
                });
            }
        }
        None
    }
}

pub fn show(ui: &mut Ui, shown: &Shown, lang: Lang, now: Instant) -> Option<FirewallCommand> {
    let t = lang.t();
    let notice = &shown.notice;
    let mut answer = None;
    let back = Frame::new()
        .fill(Color32::from_black_alpha(235))
        .corner_radius(8)
        .inner_margin(Margin::same(14));
    back.show(ui, |ui| {
        ui.set_min_size(ui.available_size());
        ui.spacing_mut().interact_size.y = 0.0;
        ui.spacing_mut().item_spacing = vec2(8.0, 6.0);
        ui.visuals_mut().override_text_color = Some(DARK.ink);
        let line = |ui: &mut Ui, text: String, size: f32, color| {
            let text = RichText::new(text).size(size).color(color);
            ui.add(Label::new(text).truncate());
        };
        let title = if notice.inbound {
            t.fw_wants_in
        } else {
            t.fw_wants_out
        };
        line(
            ui,
            title.replace("{name}", &notice.name),
            16.0,
            Color32::WHITE,
        );
        line(
            ui,
            views::signature(&notice.signature, lang),
            13.0,
            DARK.ink,
        );
        let proto = notice
            .proto
            .map(|proto| format!("{proto:?}").to_uppercase());
        let way = if notice.inbound {
            t.fw_inbound
        } else {
            t.fw_outbound
        };
        let parts = [
            Some(views::endpoint(&notice.remote)),
            proto,
            Some(way.into()),
        ];
        let parts: Vec<String> = parts.into_iter().flatten().collect();
        line(ui, parts.join(", "), 13.0, DARK.ink);
        line(ui, notice.path.clone(), 12.0, DARK.quiet);
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let age = now.duration_since(shown.since);
            let ready = age >= CARE;
            if !ready {
                ui.request_repaint_after(CARE - age);
            }
            let path = || notice.path.clone();
            let decide = |decision| FirewallCommand::Decide {
                path: path(),
                decision,
            };
            for (text, order) in [
                (t.fw_allow, decide(Decision::Allow)),
                (t.fw_block, decide(Decision::Block)),
                (t.fw_later, FirewallCommand::Later { path: path() }),
            ] {
                if ui.add_enabled(ready, Button::new(text)).clicked() {
                    answer = Some(order);
                }
            }
            let more = match (shown.failed, notice.more) {
                (true, _) => t.fw_notice_failed.into(),
                (false, 0) => String::new(),
                (false, more) => t.fw_more.replace("{count}", &more.to_string()),
            };
            line(ui, more, 12.0, DARK.quiet);
        });
    });
    answer
}

#[cfg(test)]
mod tests {
    use controller_protocol::{Endpoint, Event, Signature, SignatureStatus};
    use egui_kittest::{Harness, kittest::Queryable};

    use super::*;
    use crate::fake::canonical;

    fn status(path: &str) -> FirewallStatus {
        let mut events = canonical().into_iter();
        let found = events.find_map(|event| match event {
            Event::Firewall(status) if status.on => Some(*status),
            _ => None,
        });
        let mut status = found.unwrap();
        status.notice.as_mut().unwrap().path = path.into();
        status
    }

    fn after(start: Instant, seconds: f64) -> Instant {
        start + Duration::from_secs_f64(seconds)
    }

    #[test]
    fn one_at_a_time_and_each_with_its_minute() {
        let start = Instant::now();
        let mut notices = Notices::default();
        assert_eq!(notices.update(&status("a"), || false, start), None);
        assert_eq!(
            notices.update(&status("a"), || false, after(start, 59.0)),
            None
        );
        let later = FirewallCommand::Later { path: "a".into() };
        let over = notices.update(&status("a"), || false, after(start, 60.0));
        assert_eq!(over, Some(later));
        assert!(notices.shown.is_none());
        assert_eq!(
            notices.update(&status("b"), || false, after(start, 61.0)),
            None
        );
        assert_eq!(
            notices.update(&status("b"), || false, after(start, 119.0)),
            None
        );
        assert_eq!(notices.shown.as_ref().unwrap().notice.path, "b");
    }

    #[test]
    fn it_does_not_interrupt_a_game_nor_speak_when_off() {
        let start = Instant::now();
        let mut notices = Notices::default();
        assert_eq!(notices.update(&status("a"), || true, start), None);
        assert!(notices.shown.is_none());
        notices.update(&status("a"), || false, start);
        assert!(notices.shown.is_some());
        // Time does not run while a game is on: on return it starts again.
        assert_eq!(
            notices.update(&status("a"), || true, after(start, 70.0)),
            None
        );
        assert_eq!(
            notices.update(&status("a"), || false, after(start, 71.0)),
            None
        );
        assert!(notices.shown.is_some());
        for off in [
            FirewallStatus {
                on: false,
                ..status("a")
            },
            FirewallStatus {
                available: false,
                ..status("a")
            },
            FirewallStatus {
                notice: None,
                ..status("a")
            },
        ] {
            assert_eq!(notices.update(&off, || false, start), None);
            assert!(notices.shown.is_none());
        }
    }

    struct Stage {
        shown: Shown,
        now: Instant,
        answers: Vec<FirewallCommand>,
    }

    fn stage(change: impl FnOnce(&mut Shown), seconds: f64) -> Harness<'static, Stage> {
        let since = Instant::now();
        let mut shown = Shown {
            notice: status(r"C:\Discord\Discord.exe").notice.unwrap(),
            since,
            failed: false,
        };
        change(&mut shown);
        let state = Stage {
            shown,
            now: after(since, seconds),
            answers: Vec::new(),
        };
        let mut harness = Harness::builder()
            .with_size(SIZE)
            .allow_missing_glyphs()
            .with_context_setup(crate::look::install)
            .build_ui_state(
                |ui, stage: &mut Stage| {
                    let answer = show(ui, &stage.shown, Lang::Es, stage.now);
                    stage.answers.extend(answer);
                },
                state,
            );
        harness.run_steps(3);
        harness
    }

    #[test]
    fn it_says_who_and_where() {
        let harness = stage(|_| {}, 1.0);
        harness.get_by_label("Discord.exe quiere conectarse");
        harness.get_by_label_contains("Discord Inc.");
        harness.get_by_label("162.159.135.232:443, TCP, saliente");
        harness.get_by_label("1 más esperan");

        let harness = stage(
            |shown| {
                shown.failed = true;
                let notice = &mut shown.notice;
                (notice.inbound, notice.proto) = (true, None);
                notice.remote = Endpoint {
                    ip: "2001:db8::1".into(),
                    port: 0,
                };
                notice.signature = Signature {
                    status: SignatureStatus::Unsigned,
                    signer: None,
                };
            },
            1.0,
        );
        harness.get_by_label("Alguien quiere conectarse a Discord.exe");
        harness.get_by_label("Sin firma");
        harness.get_by_label("[2001:db8::1]:0, entrante");
        harness.get_by_label_contains("No se pudo");
    }

    #[test]
    fn the_buttons_answer_but_not_in_the_first_half_second() {
        let path = || r"C:\Discord\Discord.exe".to_string();
        let decide = |decision| FirewallCommand::Decide {
            path: path(),
            decision,
        };
        for (button, answer) in [
            ("Permitir", decide(Decision::Allow)),
            ("Bloquear", decide(Decision::Block)),
            ("Más tarde", FirewallCommand::Later { path: path() }),
        ] {
            let mut harness = stage(|_| {}, 0.4);
            harness.get_by_label(button).click();
            harness.run_steps(3);
            assert_eq!(harness.state().answers, []);
            harness.state_mut().now += Duration::from_millis(100);
            harness.run_steps(2);
            harness.get_by_label(button).click();
            harness.run_steps(3);
            assert_eq!(harness.state().answers, [answer]);
        }
    }

    #[test]
    fn everything_fits_with_a_very_long_path() {
        let harness = stage(
            |shown| {
                shown.notice.path = format!(r"C:\{}\a.exe", "long folder".repeat(20));
                shown.notice.name = "very long name".repeat(8);
            },
            1.0,
        );
        for button in ["Permitir", "Bloquear", "Más tarde"] {
            let rect = harness.get_by_label(button).rect();
            assert!(
                rect.right() < SIZE.x && rect.bottom() < SIZE.y - 8.0,
                "{rect}"
            );
        }
    }
}
