//! What the two ends of a conversation said, to read it.

use controller_protocol::{Command, Event, Sealed, TalkPart};
use eframe::egui::{Align, Label, Layout, RichText, ScrollArea, Ui};

use crate::{
    format::bytes,
    look::palette,
    packets::{FONT, LINE, dump},
    table::Ask,
    texts::Lang,
};

/// While it goes on, how often it is asked for again.
const EVERY: f64 = 1.0;
/// Between the text and the scroll bar.
const MARGIN: f32 = 20.0;

pub struct Talk {
    pub id: u32,
    /// How many packets had been captured when it was asked for, and when.
    asked: Option<(u64, f64)>,
    said: Option<Said>,
    /// As bytes, not as text.
    raw: bool,
    lines: Vec<Line>,
    /// What they were made for.
    made: Option<(usize, bool, Lang)>,
}

struct Said {
    parts: Vec<TalkPart>,
    sealed: Option<Sealed>,
    more: bool,
}

#[derive(Debug, PartialEq)]
enum Line {
    /// Not said by anyone.
    Note(String),
    Text {
        sent: bool,
        text: String,
    },
    Bytes {
        part: usize,
        at: usize,
    },
}

impl Talk {
    pub fn new(id: u32) -> Self {
        Self {
            id,
            asked: None,
            said: None,
            raw: false,
            lines: Vec::new(),
            made: None,
        }
    }

    /// `captured`: how many packets there have been so far.
    pub fn refresh(&mut self, captured: u64, now: f64, ask: Ask) {
        let known = |(before, at): (u64, f64)| before == captured || now - at < EVERY;
        if self.asked.is_some_and(known) {
            return;
        }
        self.asked = Some((captured, now));
        self.said = match ask(Command::Conversation { id: self.id }).pop() {
            Some(Event::Conversation {
                parts,
                sealed,
                more,
            }) => Some(Said {
                parts,
                sealed,
                more,
            }),
            _ => None,
        };
        self.made = None;
    }

    /// Next to the tabs, from right to left.
    pub fn bar(&mut self, ui: &mut Ui, lang: Lang) {
        let t = lang.t();
        let Some(said) = &self.said else {
            return;
        };
        if ui.button(t.talk_copy).clicked() {
            ui.copy_text(self.lines.iter().map(|line| self.plain(line)).collect());
        }
        ui.selectable_value(&mut self.raw, true, t.talk_bytes);
        ui.selectable_value(&mut self.raw, false, t.talk_text);
        let sum = |sent| {
            let parts = said.parts.iter().filter(|part| part.sent == sent);
            let count: usize = parts.map(|part| part.data.len()).sum();
            bytes(Some(count as u64), lang)
        };
        if !said.more {
            let text = t.talk_sum.replace("{up}", &sum(true));
            let text = RichText::new(text.replace("{down}", &sum(false)));
            ui.add(Label::new(text.color(palette(ui).quiet)).truncate());
        }
    }

    pub fn show(&mut self, ui: &mut Ui, lang: Lang) {
        let Some(said) = &self.said else {
            ui.colored_label(palette(ui).quiet, lang.t().talk_gone);
            return;
        };
        let (height, wide) =
            ui.fonts_mut(|fonts| (fonts.row_height(&FONT), fonts.glyph_width(&FONT, '0')));
        let columns = ((ui.available_width() - MARGIN) / wide).max(20.0) as usize;
        let made = Some((columns, self.raw, lang));
        if self.made != made {
            self.lines = lines(said, columns, self.raw, lang);
            self.made = made;
        }
        let colors = palette(ui);
        let ink = |sent| if sent { colors.up } else { colors.down };
        ui.spacing_mut().item_spacing.y = 0.0;
        let area = ScrollArea::both().id_salt(("talk", self.id, self.raw));
        let area = area.auto_shrink(false);
        area.show_rows(ui, height, self.lines.len(), |ui, rows| {
            for line in &self.lines[rows] {
                let label = match line {
                    Line::Note(text) => Label::new(RichText::new(text).color(colors.quiet)),
                    Line::Text { sent, text } => {
                        Label::new(RichText::new(text).font(FONT).color(ink(*sent)))
                    }
                    Line::Bytes { part, at } => {
                        let part = &said.parts[*part];
                        Label::new(dump(ui, &part.data, *at, &(0..0), ink(part.sent)))
                    }
                };
                // Each one on its row, however tall its type is.
                let size = [ui.available_width(), height].into();
                ui.allocate_ui_with_layout(size, Layout::left_to_right(Align::Center), |ui| {
                    ui.set_height(height);
                    ui.add(label.extend());
                });
            }
        });
    }

    fn plain(&self, line: &Line) -> String {
        let text = match line {
            Line::Note(text) | Line::Text { text, .. } => text.clone(),
            Line::Bytes { part, at } => {
                let data = self
                    .said
                    .as_ref()
                    .map(|said| &said.parts[*part].data[*at..]);
                let line = data.unwrap_or_default().iter().take(LINE);
                let line: Vec<_> = line.map(|byte| format!("{byte:02x}")).collect();
                format!("{at:04x}  {}", line.join(" "))
            }
        };
        text + "\n"
    }
}

fn lines(said: &Said, columns: usize, raw: bool, lang: Lang) -> Vec<Line> {
    let t = lang.t();
    let mut lines = Vec::new();
    for (n, part) in said.parts.iter().enumerate() {
        if let Some(sealed) = said
            .sealed
            .as_ref()
            .filter(|sealed| sealed.from == n as u32)
        {
            let text = match n {
                0 => t.talk_sealed,
                _ => t.talk_sealed_here,
            };
            lines.push(Line::Note(text.replace("{protocol}", &sealed.protocol)));
            if let Some(host) = &sealed.host {
                lines.push(Line::Note(t.talk_site.replace("{host}", host)));
            }
            if !raw {
                return lines;
            }
        }
        if part.missing > 0 {
            let missing = t.talk_missing.replace("{count}", &part.missing.to_string());
            lines.push(Line::Note(missing));
        }
        // Which side it is, not only by its color.
        let side = if part.sent {
            t.talk_sent
        } else {
            t.talk_received
        };
        let count = bytes(Some(part.data.len() as u64), lang);
        lines.push(Line::Note(side.replace("{count}", &count)));
        if raw {
            let rows = (0..part.data.len()).step_by(LINE);
            lines.extend(rows.map(|at| Line::Bytes { part: n, at }));
            continue;
        }
        let text = String::from_utf8_lossy(&part.data);
        for line in text.lines() {
            let line = line.replace('\t', "    ").replace(char::is_control, "·");
            let mut rest = line.as_str();
            loop {
                let end = rest.char_indices().nth(columns);
                let (now, later) = rest.split_at(end.map_or(rest.len(), |(at, _)| at));
                lines.push(Line::Text {
                    sent: part.sent,
                    text: now.into(),
                });
                rest = later;
                if rest.is_empty() {
                    break;
                }
            }
        }
    }
    if said.parts.is_empty() {
        lines.push(Line::Note(t.talk_silent.into()));
    }
    if said.more {
        lines.push(Line::Note(t.talk_more.into()));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn part(sent: bool, missing: u64, data: &[u8]) -> TalkPart {
        TalkPart {
            sent,
            missing,
            data: data.into(),
        }
    }

    #[test]
    fn in_lines_that_fit() {
        let said = Said {
            parts: vec![
                part(true, 0, "ñandú 12\r\n\r\na\tb\0".as_bytes()),
                part(false, 7, b"ok"),
            ],
            sealed: None,
            more: true,
        };
        let note = |text: &str| Line::Note(text.into());
        let text = |sent, text: &str| Line::Text {
            sent,
            text: text.into(),
        };
        let expected = [
            note("Enviado, 18 B"),
            text(true, "ñandú"),
            text(true, " 12"),
            text(true, ""),
            text(true, "a    "),
            text(true, "b·"),
            note("Faltan 7 bytes que no se capturaron."),
            note("Recibido, 2 B"),
            text(false, "ok"),
            note("Es más larga: se muestra el primer MB."),
        ];
        assert_eq!(lines(&said, 5, false, Lang::Es), expected);
        let bytes = lines(&said, 5, true, Lang::Es);
        assert_eq!(bytes[1], Line::Bytes { part: 0, at: 0 });
    }

    #[test]
    fn what_is_encrypted_is_only_seen_as_bytes() {
        let mut said = Said {
            parts: vec![part(true, 0, b"CONNECT a"), part(true, 0, &[22, 3, 1])],
            sealed: Some(Sealed {
                from: 1,
                protocol: "TLS".into(),
                host: Some("example.com".into()),
            }),
            more: false,
        };
        let shown = lines(&said, 80, false, Lang::Es);
        assert_eq!(shown.len(), 4);
        assert_eq!(shown[3], Line::Note("Sitio: example.com".into()));
        assert_eq!(lines(&said, 80, true, Lang::Es).len(), 6);
        said.parts.clear();
        said.sealed = None;
        assert_eq!(lines(&said, 80, false, Lang::Es).len(), 1);
    }
}
