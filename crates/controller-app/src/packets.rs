//! The packets tab: what is being captured, and what the chosen packet says.

use std::ops::Range;

use controller_protocol::{
    CaptureAdapter, CaptureCommand, CaptureStatus, Command, Event, PacketLayer,
};
use eframe::egui::{
    Button, CentralPanel, ComboBox, FontId, Frame, Label, Margin, Panel, RichText, ScrollArea, Ui,
    text::{LayoutJob, TextFormat},
};

use crate::{
    look::palette,
    poll::Poll,
    table::Ask,
    texts::{Lang, Texts},
    window::Action,
};

const EVERY: f64 = 0.5;
/// How many bytes go in each line.
const LINE: usize = 16;
const FONT: FontId = FontId::monospace(13.0);

pub struct Packets {
    status: Poll<(), CaptureStatus>,
    /// The adapter chosen in the list.
    adapter: Option<String>,
    shown: Option<Shown>,
}

struct Shown {
    id: u64,
    /// `None`: it is no longer kept.
    content: Option<(Vec<u8>, Vec<PacketLayer>)>,
    /// The bytes of what was pointed at, and whether they are still to be brought into view.
    picked: Range<usize>,
    bring: bool,
}

fn status(event: Option<Event>) -> Option<CaptureStatus> {
    match event? {
        Event::Capture(status) => Some(status),
        _ => None,
    }
}

impl Packets {
    pub fn new() -> Self {
        Self {
            status: Poll::new(EVERY),
            adapter: None,
            shown: None,
        }
    }

    pub fn refresh(&mut self, now: f64, ask: Ask) {
        self.status
            .refresh((), now, |()| status(ask(Command::CaptureStatus).pop()));
    }

    #[cfg(test)]
    pub fn picked(&self) -> Option<Range<usize>> {
        Some(self.shown.as_ref()?.picked.clone())
    }

    pub fn running(&self) -> bool {
        self.status.value().is_some_and(|status| status.running)
    }

    /// The strip above the list.
    pub fn bar(&mut self, ui: &mut Ui, ask: Ask, lang: Lang) -> Option<Action> {
        let t = lang.t();
        let quiet = palette(ui).quiet;
        let status = self.status.value()?;
        if !status.available {
            ui.add(Label::new(t.capture_missing).wrap());
            let site = ui.button(t.capture_site).clicked();
            return site.then(|| Action::Site(t.capture_url.into()));
        }
        let usual = |id: &String| status.adapters.iter().any(|adapter| adapter.id == *id);
        let way_out = || status.adapters.iter().find(|adapter| adapter.default_route);
        let mut adapter = self
            .adapter
            .clone()
            .or(status.adapter.clone())
            .filter(usual);
        adapter = adapter.or_else(|| Some(way_out().or(status.adapters.first())?.id.clone()));
        let before = adapter.clone();
        let current = status.adapters.iter();
        let current = current
            .clone()
            .find(|one| Some(&one.id) == adapter.as_ref());
        ui.add_enabled_ui(!status.running, |ui| {
            let text = current.map_or(String::new(), |current| name(current, t));
            let list = ComboBox::from_id_salt("adapter").width(280.0).truncate();
            let list = list.selected_text(text).show_ui(ui, |ui| {
                for one in &status.adapters {
                    ui.selectable_value(&mut adapter, Some(one.id.clone()), name(one, t));
                }
            });
            ui.ctx()
                .accesskit_node_builder(list.response.id, |node| node.set_label(t.capture_adapter));
        });
        if adapter != before {
            self.adapter.clone_from(&adapter);
        }

        let mut order = None;
        let text = match status.running {
            true => t.capture_stop,
            false => t.capture_start,
        };
        let button = ui.add_enabled(adapter.is_some(), Button::new(text));
        if button.on_hover_text(t.capture_help).clicked() {
            order = match (status.running, adapter) {
                (false, Some(adapter)) => Some(CaptureCommand::Start { adapter }),
                _ => Some(CaptureCommand::Stop),
            };
        }
        let some = status.packets > 0;
        if ui.add_enabled(some, Button::new(t.capture_clear)).clicked() {
            order = Some(CaptureCommand::Clear);
            self.shown = None;
        }
        let save = ui.add_enabled(some, Button::new(t.capture_save));
        let save = save.on_hover_text(t.capture_save_help).clicked();

        let count = |text: &str, count: u64| text.replace("{count}", &count.to_string());
        ui.colored_label(quiet, count(t.capture_count, status.packets.into()));
        if status.missed > 0 {
            let missed = ui.label(count(t.capture_missed, status.missed));
            missed.on_hover_text(t.capture_missed_help);
        }
        if status.discarded > 0 {
            let gone = ui.colored_label(quiet, count(t.capture_discarded, status.discarded));
            gone.on_hover_text(t.capture_discarded_help);
        }
        if let Some(why) = &status.problem {
            let text = t.capture_failed.replace("{why}", why);
            ui.add(Label::new(text).truncate());
        }
        if let Some(order) = order {
            // So it shows in the next frame.
            self.status = Poll::new(EVERY);
            let answer = self::status(ask(Command::Capture(order)).pop());
            self.status
                .refresh((), ui.input(|input| input.time), |()| answer);
        }
        save.then_some(Action::SavePackets)
    }

    /// What the chosen one says, and its bytes.
    pub fn content(&mut self, ui: &mut Ui, ask: Ask, id: Option<u64>, lang: Lang) {
        let t = lang.t();
        if let Some(id) = id
            && self.shown.as_ref().is_none_or(|shown| shown.id != id)
        {
            let content = match ask(Command::Packet { id }).pop() {
                Some(Event::Packet { data, layers, .. }) => Some((data, layers)),
                _ => None,
            };
            self.shown = Some(Shown {
                id,
                content,
                picked: 0..0,
                bring: true,
            });
        }
        let inside = Frame::new().inner_margin(Margin::symmetric(12, 6));
        let none = |ui: &mut Ui, text: &str| {
            inside.show(ui, |ui| {
                ui.add(Label::new(RichText::new(text).color(palette(ui).quiet)).wrap());
                ui.take_available_space(); // so the panel keeps its height
            });
        };
        let Some(shown) = self.shown.as_mut().filter(|_| id.is_some()) else {
            return none(ui, t.packet_none);
        };
        let Some((data, layers)) = &shown.content else {
            return none(ui, t.packet_gone);
        };
        Panel::right("bytes")
            .resizable(false)
            .exact_size((ui.available_width() * 0.6).min(556.0))
            .frame(inside)
            .show(ui, |ui| bytes(ui, data, &shown.picked, &mut shown.bring));
        CentralPanel::default().frame(inside).show(ui, |ui| {
            ScrollArea::vertical()
                .id_salt(("layers", shown.id))
                .auto_shrink(false)
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    ui.spacing_mut().interact_size.y = 0.0;
                    ui.spacing_mut().button_padding.y = 1.0;
                    if let Some(picked) = tree(ui, layers, &shown.picked, lang) {
                        shown.picked = picked;
                        shown.bring = true;
                    }
                });
        });
    }
}

fn name(adapter: &CaptureAdapter, t: &'static Texts) -> String {
    match &adapter.name {
        None => t.capture_machine.into(),
        Some(name) if adapter.default_route => format!("{name} ({})", t.capture_way_out),
        Some(name) => name.clone(),
    }
}

/// The bytes of what was pressed.
fn tree(
    ui: &mut Ui,
    layers: &[PacketLayer],
    picked: &Range<usize>,
    lang: Lang,
) -> Option<Range<usize>> {
    let mut pressed = None;
    let mut line = |ui: &mut Ui, text: RichText, start: u32, end: u32| {
        let at = start as usize..end as usize;
        let chosen = *picked == at && !at.is_empty();
        if ui.add(Button::selectable(chosen, text).wrap()).clicked() {
            pressed = Some(at);
        }
    };
    for layer in layers {
        let name = RichText::new(word(&layer.name, lang)).strong();
        line(ui, name, layer.start, layer.end);
        ui.indent(layer.start, |ui| {
            for field in &layer.fields {
                let text = format!("{}: {}", word(&field.name, lang), field.value);
                line(ui, text.into(), field.start, field.end);
            }
        });
    }
    pressed
}

fn bytes(ui: &mut Ui, data: &[u8], picked: &Range<usize>, bring: &mut bool) {
    let height = ui.fonts_mut(|fonts| fonts.row_height(&FONT));
    ui.spacing_mut().item_spacing.y = 0.0;
    let mut area = ScrollArea::both().id_salt("bytes").auto_shrink(false);
    if std::mem::take(bring) {
        let above = (picked.start / LINE).saturating_sub(2);
        area = area.vertical_scroll_offset(above as f32 * height);
    }
    area.show_rows(ui, height, data.len().div_ceil(LINE), |ui, rows| {
        for row in rows {
            let job = dump(ui, data, row * LINE, picked);
            ui.add(Label::new(job).extend());
        }
    });
}

/// Where it is, the bytes and the same as text.
fn dump(ui: &Ui, data: &[u8], start: usize, picked: &Range<usize>) -> LayoutJob {
    let colors = palette(ui);
    let mut job = LayoutJob::default();
    let plain = |color| TextFormat::simple(FONT, color);
    let format = |at: usize| TextFormat {
        background: match picked.contains(&at) {
            true => colors.pick,
            false => eframe::egui::Color32::TRANSPARENT,
        },
        ..plain(colors.ink)
    };
    job.append(&format!("{start:04x}  "), 0.0, plain(colors.quiet));
    for at in start..start + LINE {
        match data.get(at) {
            Some(byte) => job.append(&format!("{byte:02x}"), 0.0, format(at)),
            None => job.append("  ", 0.0, plain(colors.ink)),
        }
        // Between two that are pointed at, also the gap.
        let gap = if at % LINE == LINE / 2 - 1 { "  " } else { " " };
        let joined = picked.contains(&at) && picked.contains(&(at + 1)) && at + 1 < start + LINE;
        let format = if joined {
            format(at)
        } else {
            plain(colors.ink)
        };
        job.append(gap, 0.0, format);
    }
    job.append(" ", 0.0, plain(colors.ink));
    for (at, byte) in data.iter().enumerate().skip(start).take(LINE) {
        let seen = match byte {
            0x20..0x7f => char::from(*byte),
            _ => '·',
        };
        job.append(&seen.to_string(), 0.0, format(at));
    }
    job
}

/// The names of the fields come from the engine in English. Those of the protocols, and the ones
/// that are said the same way, stay.
fn word(name: &str, lang: Lang) -> &str {
    if lang == Lang::En {
        return name;
    }
    match name {
        "Acknowledgment" => "Confirmación",
        "Address" => "Dirección ofrecida",
        "Answer" => "Respuesta",
        "Application protocols" => "Protocolos de aplicación",
        "Cipher" => "Cifrado",
        "Code" => "Código",
        "Data" => "Datos",
        "Destination" => "Destino",
        "Destination ID" => "Identificador de destino",
        "Destination hardware" => "Tarjeta de destino",
        "Destination port" => "Puerto de destino",
        "First line" => "Primera línea",
        "Flags" => "Indicadores",
        "Fragment offset" => "Posición del fragmento",
        "Header" => "Cabecera",
        "Hop limit" => "Límite de saltos",
        "Host name" => "Nombre del equipo",
        "Identification" => "Identificación",
        "Length" => "Longitud",
        "Loopback" => "Este equipo",
        "Network" => "Red",
        "Operation" => "Operación",
        "Protocol" => "Protocolo",
        "Question" => "Pregunta",
        "Record" => "Registro",
        "Sequence" => "Secuencia",
        "Server name" => "Nombre del servidor",
        "Source" => "Origen",
        "Source ID" => "Identificador de origen",
        "Source hardware" => "Tarjeta de origen",
        "Source port" => "Puerto de origen",
        "Time to live" => "Saltos que le quedan",
        "Type" => "Tipo",
        "Version" => "Versión",
        "Versions" => "Versiones",
        "Window" => "Ventana",
        _ => name,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// If the engine reads something new, its name also has to be said in Spanish.
    #[test]
    fn every_field_has_its_name_in_spanish() {
        let sources = [
            include_str!("../../controller-dissect/src/network.rs"),
            include_str!("../../controller-dissect/src/application.rs"),
        ];
        let mut names = Vec::new();
        for source in sources {
            for call in source.split("self.field(").skip(1) {
                let quoted = call.trim_start().strip_prefix('"');
                names.extend(quoted.and_then(|rest| rest.split('"').next()));
            }
        }
        assert!(names.len() > 40, "{}", names.len());
        for name in names
            .into_iter()
            .chain(["Destination ID", "Source ID", "Data"])
        {
            // The same in both.
            assert!(name == "Error" || word(name, Lang::Es) != name, "{name}");
        }
    }
}
