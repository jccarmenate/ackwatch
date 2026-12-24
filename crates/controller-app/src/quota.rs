//! The dialog where an application is given a quota.

use controller_protocol::{Period, Quota, can_be_cut};
use eframe::egui::{Button, Checkbox, Frame, Id, Key, Label, Modal, RichText, TextEdit, Ui};

use crate::{format::number, look::palette, texts::Lang};

const MB: u64 = 1 << 20;
const GB: u64 = 1 << 30;

pub struct Dialog {
    pub name: String,
    amount: String,
    unit: u64,
    period: Period,
    block: bool,
    /// It already had one, which can be removed.
    had: bool,
    opened: bool,
}

pub enum Answer<T> {
    Set(Option<T>),
    Cancel,
}

/// `None`: it is not an amount. With three decimals it may be a thousand, written as in Spanish.
fn amount(text: &str, unit: u64) -> Option<u64> {
    let text = text.trim().replace(',', ".");
    let (whole, decimals) = text.split_once('.').unwrap_or((&text, "0"));
    let digits = |part: &str, most| {
        (1..=most).contains(&part.len()) && part.bytes().all(|letter| letter.is_ascii_digit())
    };
    if !digits(whole, 6) || !digits(decimals, 2) {
        return None;
    }
    let value: f64 = text.parse().ok()?;
    Some((value * unit as f64).round() as u64).filter(|bytes| *bytes > 0)
}

impl Dialog {
    pub fn new(name: String, quota: Option<Quota>, lang: Lang) -> Self {
        let now = quota.unwrap_or(Quota {
            bytes: 0,
            period: Period::Day,
            block: false,
        });
        // In MB if in GB it would not be exact.
        let unit = match (now.bytes * 100).is_multiple_of(GB) {
            true => GB,
            false => MB,
        };
        let amount = quota.map(|_| number(now.bytes as f64 / unit as f64, 2, lang));
        Self {
            name,
            amount: amount.unwrap_or_default(),
            unit,
            period: now.period,
            block: now.block,
            had: quota.is_some(),
            opened: false,
        }
    }

    /// `firewall`: it is on, so it can block now.
    pub fn show(&mut self, ui: &Ui, firewall: bool, lang: Lang) -> Option<Answer<Quota>> {
        let t = lang.t();
        let mut answer = None;
        let modal =
            Modal::new(Id::unique("quota")).frame(Frame::popup(ui.style()).inner_margin(16));
        let modal = modal.show(ui.ctx(), |ui| {
            let quiet = palette(ui).quiet;
            ui.set_width(360.0);
            ui.spacing_mut().item_spacing.y = 8.0;
            let title = t.quota_title.replace("{name}", &self.name);
            ui.add(Label::new(RichText::new(title).size(16.0)).truncate());
            let mut enter = false;
            ui.horizontal(|ui| {
                let edit = TextEdit::singleline(&mut self.amount).desired_width(90.0);
                let edit = ui.add(edit);
                ui.ctx()
                    .accesskit_node_builder(edit.id, |node| node.set_label(t.quota_amount));
                if !std::mem::replace(&mut self.opened, true) {
                    edit.request_focus();
                }
                // Only here: on "Cancel" it has to cancel.
                enter = edit.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter));
                ui.selectable_value(&mut self.unit, MB, "MB");
                ui.selectable_value(&mut self.unit, GB, "GB");
            });
            ui.radio_value(&mut self.period, Period::Day, t.quota_per_day);
            ui.radio_value(&mut self.period, Period::Month, t.quota_per_month);
            let cut = can_be_cut(&self.name);
            ui.add_enabled(cut, Checkbox::new(&mut self.block, t.quota_block));
            let note = match (cut, self.block, firewall) {
                (false, ..) => t.quota_service,
                (true, true, false) => t.quota_block_off,
                (true, true, true) => t.quota_block_on,
                (true, false, _) => t.quota_only_tells,
            };
            ui.add(Label::new(RichText::new(note).color(quiet)).wrap());
            ui.horizontal(|ui| {
                let bytes = amount(&self.amount, self.unit);
                if enter && bytes.is_none() {
                    self.opened = false; // back to the amount
                }
                let save = ui.add_enabled(bytes.is_some(), Button::new(t.quota_save));
                if let Some(bytes) = bytes.filter(|_| save.clicked() || enter) {
                    answer = Some(Answer::Set(Some(Quota {
                        bytes,
                        period: self.period,
                        block: self.block && cut,
                    })));
                }
                if self.had && ui.button(t.quota_remove).clicked() {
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
    fn amounts_are_read_as_they_are_written() {
        for (text, bytes) in [
            ("2", Some(2 * MB)),
            (" 1,5 ", Some(MB + MB / 2)),
            ("1.5", Some(MB + MB / 2)),
            ("999999", Some(999_999 * MB)),
            // A thousand and a half, or one and a half: better not to guess.
            ("1.500", None),
            ("1.500,5", None),
            ("0", None),
            ("", None),
            ("-2", None),
            ("1e3", None),
            (",5", None),
            ("dos", None),
        ] {
            assert_eq!(amount(text, MB), bytes, "{text}");
        }
    }

    #[test]
    fn it_opens_with_what_there_was() {
        for (bytes, shown, unit) in [(3 * GB / 2, "1,5", GB), (500 * MB, "500", MB)] {
            let quota = Quota {
                bytes,
                period: Period::Month,
                block: true,
            };
            let dialog = Dialog::new("a.exe".into(), Some(quota), Lang::Es);
            assert_eq!((&*dialog.amount, dialog.unit), (shown, unit));
            assert_eq!(amount(&dialog.amount, dialog.unit), Some(bytes));
        }
    }
}
