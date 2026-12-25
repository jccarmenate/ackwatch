//! The dialog where a program is given the hours when it stays blocked.

use controller_protocol::Hours;
use eframe::egui::{Button, Frame, Id, Key, Label, Modal, Response, RichText, TextEdit, Ui};

use crate::{look::palette, quota::Answer, texts::Lang, views::clock};

/// Two times and the days: also in the user's own rules.
pub struct Edit {
    from: String,
    to: String,
    days: [bool; 7],
}

pub struct Dialog {
    /// File names. More than one if several rows were chosen.
    pub names: Vec<String>,
    edit: Edit,
    /// They already had them, and they can be removed.
    had: bool,
    opened: bool,
}

/// `22:30`, or `22` on the hour.
fn time(text: &str) -> Option<u16> {
    let (hour, minute) = text.trim().split_once(':').unwrap_or((text.trim(), "00"));
    let digits = |part: &str| part.bytes().all(|letter| letter.is_ascii_digit());
    if !digits(hour) || !digits(minute) || hour.len() > 2 || minute.len() != 2 {
        return None;
    }
    let (hour, minute): (u16, u16) = (hour.parse().ok()?, minute.parse().ok()?);
    (hour < 24 && minute < 60).then_some(hour * 60 + minute)
}

impl Edit {
    pub fn new(hours: Option<Hours>) -> Self {
        let now = hours.unwrap_or(Hours {
            days: [true; 7],
            from: 22 * 60,
            to: 8 * 60,
        });
        Self {
            from: clock(now.from),
            to: clock(now.to),
            days: now.days,
        }
    }

    /// `None`: they are not understood, or there is no day.
    pub fn hours(&self) -> Option<Hours> {
        let hours = Hours {
            days: self.days,
            from: time(&self.from)?,
            to: time(&self.to)?,
        };
        hours.valid().then_some(hours)
    }

    /// The first box, and whether Enter was pressed in one.
    pub fn show(&mut self, ui: &mut Ui, lang: Lang) -> (Response, bool) {
        let t = lang.t();
        let mut enter = false;
        let first = ui.horizontal(|ui| {
            let edits = [(t.hours_from, &mut self.from), (t.hours_to, &mut self.to)].map(
                |(label, text)| {
                    ui.label(label);
                    let edit = ui.add(TextEdit::singleline(text).desired_width(56.0));
                    ui.ctx()
                        .accesskit_node_builder(edit.id, |node| node.set_label(label));
                    // Only here: on "Cancel" it has to cancel.
                    enter |= edit.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter));
                    edit
                },
            );
            let both = time(&self.from).zip(time(&self.to));
            if both.is_some_and(|(from, to)| to <= from) {
                ui.colored_label(palette(ui).quiet, t.hours_next_day);
            }
            let [first, _] = edits;
            first
        });
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            let names = t.days.split(' ').zip(t.day_names.split(' '));
            for (on, (short, name)) in self.days.iter_mut().zip(names) {
                let day = ui.toggle_value(on, short).on_hover_text(name);
                ui.ctx()
                    .accesskit_node_builder(day.id, |node| node.set_label(name));
            }
        });
        (first.inner, enter)
    }
}

impl Dialog {
    pub fn new(names: Vec<String>, hours: Option<Hours>) -> Self {
        Self {
            names,
            edit: Edit::new(hours),
            had: hours.is_some(),
            opened: false,
        }
    }

    pub fn show(&mut self, ui: &Ui, lang: Lang) -> Option<Answer<Hours>> {
        let t = lang.t();
        let mut answer = None;
        let modal =
            Modal::new(Id::unique("hours")).frame(Frame::popup(ui.style()).inner_margin(16));
        let modal = modal.show(ui.ctx(), |ui| {
            let quiet = palette(ui).quiet;
            ui.set_width(400.0);
            ui.spacing_mut().item_spacing.y = 8.0;
            let who = match &self.names[..] {
                [name] => name.clone(),
                names => t.hours_several.replace("{count}", &names.len().to_string()),
            };
            let title = t.hours_title.replace("{name}", &who);
            ui.add(Label::new(RichText::new(title).size(16.0)).truncate());
            let (first, enter) = self.edit.show(ui, lang);
            if !std::mem::replace(&mut self.opened, true) {
                first.request_focus();
            }
            ui.add(Label::new(RichText::new(t.hours_help).color(quiet)).wrap());
            ui.horizontal(|ui| {
                let hours = self.edit.hours();
                let save = ui.add_enabled(hours.is_some(), Button::new(t.quota_save));
                if save.clicked() || enter && save.enabled() {
                    answer = Some(Answer::Set(hours));
                }
                if self.had && ui.button(t.hours_remove).clicked() {
                    answer = Some(Answer::Set(None));
                }
                if ui.button(t.cancel).clicked() {
                    answer = Some(Answer::Cancel);
                }
            });
        });
        let closed = modal.should_close().then_some(Answer::Cancel);
        answer.or(closed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_read_as_they_are_written() {
        for (text, minutes) in [
            ("22:30", Some(22 * 60 + 30)),
            (" 8 ", Some(8 * 60)),
            ("08:05", Some(8 * 60 + 5)),
            ("0:00", Some(0)),
            ("24:00", None),
            ("22:60", None),
            ("22:5", None),
            ("+8", None),
            (":30", None),
            ("", None),
        ] {
            assert_eq!(time(text), minutes, "{text:?}");
        }
    }
}
