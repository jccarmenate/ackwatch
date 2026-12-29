//! What each notice sounds like.

use controller_win::desktop;
use eframe::egui::{ComboBox, Frame, Grid, Id, Label, Modal, RichText, Role, Ui, WidgetInfo};
use serde::{Deserialize, Serialize};

use crate::{
    look::palette,
    notice::News,
    texts::{Lang, Texts},
};

/// One for each kind of notice.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Sounds {
    pub connect: Sound,
    pub quota: Sound,
    pub alert: Sound,
}

impl Sounds {
    pub fn of(&self, news: &News) -> Sound {
        match news {
            News::Connect(_) => self.connect,
            News::Quota(_) => self.quota,
            News::Alert(_) => self.alert,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub enum Sound {
    Silence,
    /// The one set in Windows for its own notices.
    #[default]
    Windows,
    Notice,
    Ding,
    Chimes,
    Chord,
    Alarm,
}

impl Sound {
    const ALL: [Self; 7] = [
        Self::Silence,
        Self::Windows,
        Self::Notice,
        Self::Ding,
        Self::Chimes,
        Self::Chord,
        Self::Alarm,
    ];

    fn name(self, t: &'static Texts) -> &'static str {
        match self {
            Self::Silence => t.sound_silence,
            Self::Windows => t.sound_windows,
            Self::Notice => t.sound_notice,
            Self::Ding => t.sound_ding,
            Self::Chimes => t.sound_chimes,
            Self::Chord => t.sound_chord,
            Self::Alarm => t.sound_alarm,
        }
    }

    /// They come with Windows.
    fn file(self) -> Option<&'static str> {
        match self {
            Self::Silence | Self::Windows => None,
            Self::Notice => Some("notify.wav"),
            Self::Ding => Some("ding.wav"),
            Self::Chimes => Some("chimes.wav"),
            Self::Chord => Some("chord.wav"),
            Self::Alarm => Some("Alarm01.wav"),
        }
    }

    pub fn play(self) {
        if self.file().is_some_and(desktop::play) {
            return; // it takes the place of the one before
        }
        desktop::hush();
        // If the file is missing, a notice still has to be heard.
        if self != Self::Silence {
            desktop::chime();
        }
    }
}

/// Whether it stays open, and what to play.
pub fn edit(ui: &Ui, sounds: &mut Sounds, lang: Lang) -> (bool, Option<Sound>) {
    let t = lang.t();
    let (mut open, mut heard) = (true, None);
    let modal = Modal::new(Id::unique("edit the sounds"));
    let modal = modal.frame(Frame::popup(ui.style()).inner_margin(16));
    let modal = modal.show(ui.ctx(), |ui| {
        let quiet = palette(ui).quiet;
        ui.set_width(400.0);
        ui.spacing_mut().item_spacing.y = 8.0;
        ui.label(RichText::new(t.sounds).size(16.0));
        let rows = Grid::new("sounds").num_columns(3).spacing([16.0, 4.0]);
        rows.show(ui, |ui| {
            for (what, sound) in [
                (t.sound_connect, &mut sounds.connect),
                (t.sound_quota, &mut sounds.quota),
                (t.sound_alert, &mut sounds.alert),
            ] {
                ui.colored_label(quiet, what);
                let list = ComboBox::from_id_salt(what).width(130.0);
                let list = list.selected_text(sound.name(t)).show_ui(ui, |ui| {
                    for one in Sound::ALL {
                        if ui.selectable_value(sound, one, one.name(t)).clicked() {
                            heard = Some(one);
                        }
                    }
                });
                ui.ctx()
                    .accesskit_node_builder(list.response.id, |node| node.set_label(what));
                let again = ui.button(t.sound_hear);
                let label = format!("{} {what}", t.sound_hear);
                again.widget_info(|| WidgetInfo::labeled(Role::Button, true, &label));
                if again.clicked() {
                    heard = Some(*sound);
                }
                ui.end_row();
            }
        });
        ui.add(Label::new(RichText::new(t.sounds_help).color(quiet)).wrap());
        open = !ui.button(t.close).clicked();
    });
    (open && !modal.should_close(), heard)
}

#[cfg(test)]
mod tests {
    use controller_protocol::{Event, FirewallStatus};

    use super::*;
    use crate::fake::canonical;

    #[test]
    fn each_notice_has_its_own_and_they_come_with_windows() {
        let sounds = Sounds {
            connect: Sound::Alarm,
            quota: Sound::Ding,
            alert: Sound::Silence,
        };
        let mut heard = Vec::new();
        for event in canonical() {
            heard.extend(match event {
                Event::Firewall(status) => {
                    let FirewallStatus { notice, .. } = *status;
                    notice.map(|notice| sounds.of(&News::Connect(notice)))
                }
                Event::QuotaStatus { notice, .. } => {
                    notice.map(|notice| sounds.of(&News::Quota(notice)))
                }
                Event::Alerts(status) => {
                    status.notice.map(|notice| sounds.of(&News::Alert(notice)))
                }
                _ => None,
            });
        }
        for sound in [Sound::Alarm, Sound::Ding, Sound::Silence] {
            assert!(heard.contains(&sound), "{sound:?} {heard:?}");
        }
    }
}
