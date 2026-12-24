//! The panel with everything known about a process.

use controller_protocol::{Command, Event, ProcessKey, RowState, View};
use eframe::egui::{
    Align, CollapsingHeader, Key, Label, Layout, Modifiers, Popup, RichText, Role, ScrollArea, Ui,
    WidgetInfo,
    text::{LayoutJob, TextFormat},
    vec2,
};

use crate::{
    chart::Chart,
    format::{UNKNOWN, bytes},
    look::{palette, signs_font},
    poll::Poll,
    table::{Ask, Table, font},
    texts::Lang,
    views::{signature, title},
    window::{tab, view_name},
};

const EVERY: f64 = 0.5;
const LISTS: [View; 2] = [View::Connections, View::Ports];

/// Something known, with its name in front.
pub fn fact(ui: &mut Ui, name: &str, value: String) {
    ui.scope(|ui| {
        ui.spacing_mut().interact_size.y = 18.0;
        ui.horizontal_top(|ui| {
            ui.allocate_ui(vec2(165.0, 18.0), |ui| {
                ui.set_min_width(165.0);
                ui.add(Label::new(RichText::new(name).color(palette(ui).quiet)).truncate());
            });
            ui.add(Label::new(value).wrap());
        });
    });
}

pub struct Detail {
    process: ProcessKey,
    /// Once the engine no longer knows it, the last thing known is still shown.
    last: Poll<(), Event>,
    ended: bool,
    chart: Chart,
    list: usize,
    tables: [Table; 2],
    focus: bool,
}

impl Detail {
    pub fn new(process: ProcessKey) -> Self {
        Self {
            process,
            last: Poll::new(EVERY),
            ended: false,
            chart: Chart::default(),
            list: 0,
            tables: LISTS.map(|view| Table::new(view, Some(process))),
            focus: true,
        }
    }

    /// Another process, without taking the keyboard from the row that was chosen.
    pub fn follow(&mut self, process: ProcessKey) {
        if self.process != process {
            *self = Self {
                list: self.list,
                focus: false,
                ..Self::new(process)
            };
        }
    }

    /// `false` if it is closed.
    pub fn show(&mut self, ui: &mut Ui, ask: Ask, lang: Lang) -> bool {
        let now = ui.input(|input| input.time);
        let (process, ended) = (self.process, &mut self.ended);
        self.last.refresh((), now, |()| {
            let event = ask(Command::ProcessDetail { process }).into_iter().next()?;
            *ended = !matches!(event, Event::ProcessDetail { .. });
            (!*ended).then_some(event)
        });
        let Some(Event::ProcessDetail {
            process: row,
            command_line,
            loopback_bytes,
            down,
            up,
        }) = self.last.value()
        else {
            return false;
        };
        let (t, colors) = (lang.t(), palette(ui));
        let (name, _) = title(&row.name, &row.services);
        let popup = Popup::is_any_open(ui.ctx());
        let mut open =
            popup || !ui.input_mut(|input| input.consume_key(Modifiers::NONE, Key::Escape));

        ui.horizontal(|ui| {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let close = ui.button(t.close);
                if std::mem::take(&mut self.focus) {
                    close.request_focus();
                }
                open &= !close.clicked();
                if self.ended || row.state == RowState::Closed {
                    ui.strong(t.ended);
                }
                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                    let mut heading = LayoutJob::default();
                    let style = TextFormat::simple(signs_font(18.0), colors.ink);
                    heading.append(&name, 0.0, style);
                    let style = TextFormat::simple(font(13.0), colors.quiet);
                    heading.append(&row.key.pid.to_string(), 8.0, style);
                    let heading = ui.add(Label::new(heading).truncate());
                    heading.widget_info(|| {
                        let label = t.details.replace("{name}", &name);
                        WidgetInfo::labeled(Role::Heading, true, label)
                    });
                });
            });
        });
        ui.add_space(4.0);

        let unknown = || UNKNOWN.to_string();
        let mut facts = vec![
            (t.path, row.path.clone().unwrap_or_else(unknown)),
            (t.signature, signature(&row.signature, lang)),
            (t.user, row.user.clone().unwrap_or_else(unknown)),
            (t.down_bytes, bytes(row.down_bytes, lang)),
            (t.up_bytes, bytes(row.up_bytes, lang)),
            (t.loopback_bytes, bytes(*loopback_bytes, lang)),
        ];
        if !row.services.is_empty() {
            facts.insert(3, (t.services, row.services.join(", ")));
        }
        for (name, value) in facts {
            fact(ui, name, value);
        }
        if let Some(command_line) = command_line {
            CollapsingHeader::new(t.command_line).show(ui, |ui| {
                ui.colored_label(colors.quiet, t.command_line_help);
                ScrollArea::vertical().max_height(80.0).show(ui, |ui| {
                    ui.add(Label::new(RichText::new(command_line).monospace()).wrap());
                });
            });
        }
        // When not measuring, the engine sends zeros: showing them would be a lie.
        if row.down_bytes.is_some() {
            ui.add_space(8.0);
            self.chart.show(ui, down, up, lang);
        }

        ui.add_space(4.0);
        ui.allocate_ui(vec2(ui.available_width(), 36.0), |ui| {
            ui.horizontal_centered(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                for (n, view) in LISTS.into_iter().enumerate() {
                    if tab(ui, view_name(view, t), None, n == self.list).clicked() {
                        self.list = n;
                    }
                }
            });
        });
        let table = &mut self.tables[self.list];
        table.measured = row.down_bytes.is_some();
        table.show(ui, ask, "", lang);
        open
    }
}
