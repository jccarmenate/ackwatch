//! The panel with everything known about a process.

use controller_protocol::{
    AppStatus, Command, Decision, Event, FirewallRow, FirewallStatus, ProcessKey, RowState, View,
};
use eframe::egui::{
    Align, Button, CollapsingHeader, Key, Label, Layout, Modifiers, Popup, RichText, Role,
    ScrollArea, Ui, WidgetInfo,
    text::{LayoutJob, TextFormat},
    vec2,
};

use crate::{
    firewall::{rule, shown},
    format::{UNKNOWN, bytes},
    look::{light, palette, signs_font},
    poll::Poll,
    table::{Ask, Chosen, Table, font},
    texts::Lang,
    views::{signature, title},
    window::{tab, view_name},
};

const EVERY: f64 = 0.5;
const LISTS: [View; 2] = [View::Connections, View::Ports];

/// Something known, with its name in front.
pub fn fact(ui: &mut Ui, name: &str, value: String) {
    named(ui, name, |ui| ui.add(Label::new(value).wrap()));
}

/// The same, with something else instead of a text.
pub fn named<R>(ui: &mut Ui, name: &str, value: impl FnOnce(&mut Ui) -> R) -> R {
    let shown = ui.scope(|ui| {
        ui.spacing_mut().interact_size.y = 18.0;
        let row = ui.horizontal_top(|ui| {
            ui.allocate_ui(vec2(165.0, 18.0), |ui| {
                ui.set_min_width(165.0);
                ui.add(Label::new(RichText::new(name).color(palette(ui).quiet)).truncate());
            });
            value(ui)
        });
        row.inner
    });
    shown.inner
}

pub struct Detail {
    process: ProcessKey,
    /// Once the engine no longer knows it, the last thing known is still shown.
    last: Poll<(), Event>,
    ended: bool,
    rule: Poll<String, Option<FirewallRow>>,
    list: usize,
    tables: [Table; 2],
    focus: bool,
    /// There are lists with the place of each address.
    pub placed: bool,
    /// It has administrator.
    pub elevated: bool,
}

/// A part that can be folded.
fn section(ui: &mut Ui, name: &str, contents: impl FnOnce(&mut Ui)) {
    CollapsingHeader::new(name)
        .default_open(true)
        .show(ui, contents);
}

impl Detail {
    /// With `focus` it takes the keyboard from the row that was chosen.
    pub fn new(process: ProcessKey, focus: bool) -> Self {
        Self {
            process,
            last: Poll::new(EVERY),
            ended: false,
            rule: Poll::new(EVERY),
            list: 0,
            tables: LISTS.map(|view| Table::new(view, Some(process))),
            focus,
            placed: false,
            elevated: false,
        }
    }

    /// Another process, in the same list.
    pub fn follow(&mut self, process: ProcessKey) {
        if self.process != process {
            *self = Self {
                list: self.list,
                ..Self::new(process, false)
            };
        }
    }

    /// Its name, download and upload, if they are measured: when they are not, the engine sends
    /// zeros, and showing them would be a lie.
    pub fn traffic(&self) -> Option<(String, &[u32], &[u32])> {
        match self.last.value()? {
            Event::ProcessDetail {
                process, down, up, ..
            } if process.down_bytes.is_some() => {
                Some((title(&process.name, &process.services).0, down, up))
            }
            _ => None,
        }
    }

    pub fn show(
        &mut self,
        ui: &mut Ui,
        ask: Ask,
        firewall: Option<&FirewallStatus>,
        lang: Lang,
    ) -> Option<Chosen> {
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
            ..
        }) = self.last.value()
        else {
            return Some(Chosen::Close);
        };
        let (t, colors) = (lang.t(), palette(ui));
        let (name, _) = title(&row.name, &row.services);
        let popup = Popup::is_any_open(ui.ctx());
        let mut chosen = None;
        if !popup && ui.input_mut(|input| input.consume_key(Modifiers::NONE, Key::Escape)) {
            chosen = Some(Chosen::Close);
        }

        ui.horizontal(|ui| {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let close = ui.button("×").on_hover_text(t.close);
                close.widget_info(|| WidgetInfo::labeled(Role::Button, true, t.close));
                if std::mem::take(&mut self.focus) {
                    close.request_focus();
                }
                if close.clicked() {
                    chosen = Some(Chosen::Close);
                }
                if self.ended || row.state == RowState::Closed {
                    ui.strong(t.ended);
                }
                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                    let mut heading = LayoutJob::default();
                    let style = TextFormat::simple(signs_font(16.0), colors.ink);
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

        let unknown = || UNKNOWN.to_string();
        let mut facts = vec![
            (t.path, row.path.clone().unwrap_or_else(unknown)),
            (t.signature, signature(&row.signature, lang)),
            (t.user, row.user.clone().unwrap_or_else(unknown)),
        ];
        if !row.services.is_empty() {
            facts.push((t.services, row.services.join(", ")));
        }
        if row.down_bytes.is_some() {
            facts.extend([
                (t.down_bytes, bytes(row.down_bytes, lang)),
                (t.up_bytes, bytes(row.up_bytes, lang)),
                (t.loopback_bytes, bytes(*loopback_bytes, lang)),
            ]);
        }
        let room = ui.available_height();
        let area = ScrollArea::vertical().id_salt("about").auto_shrink(false);
        area.show(ui, |ui| {
            let start = ui.cursor().top();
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
            if let (Some(path), Some(firewall)) = (&row.path, firewall) {
                section(ui, t.rules, |ui| {
                    if !firewall.on {
                        ui.colored_label(colors.quiet, t.fw_off);
                        return;
                    }
                    self.rule
                        .refresh(path.clone(), now, |path| Some(rule(&mut *ask, path)));
                    let decided = self.rule.value().and_then(Option::as_ref);
                    let rule = decided.map(|row| row.status);
                    ui.horizontal_wrapped(|ui| {
                        if let Some(row) = decided {
                            light(ui, shown(row));
                        }
                        ui.label(match rule {
                            Some(AppStatus::Allowed) => t.allowed,
                            Some(AppStatus::Blocked) => t.blocked,
                            Some(AppStatus::Pending) => t.pending,
                            Some(AppStatus::OverQuota) => t.over_quota,
                            Some(AppStatus::OffHours) => t.off_hours,
                            Some(AppStatus::Temporary) => t.temporary,
                            None => t.rule_none,
                        });
                        if decided.is_some_and(|row| row.ruled) {
                            let text = ui.colored_label(colors.quiet, t.ruled);
                            text.on_hover_text(t.ruled_help);
                        }
                        use AppStatus::{Allowed, Blocked, OffHours, OverQuota, Temporary};
                        let decide = |decision| Chosen::Decide {
                            path: path.clone(),
                            name: row.name.clone(),
                            decision,
                        };
                        let pass = Chosen::Pass {
                            path: path.clone(),
                            name: row.name.clone(),
                        };
                        // Allowing it again would not give it more quota or more hours.
                        for (done, text, order) in [
                            (
                                &[Allowed, OverQuota, OffHours][..],
                                t.fw_allow,
                                decide(Decision::Allow),
                            ),
                            (&[Allowed, Temporary], t.fw_allow_hour, pass),
                            (&[Blocked], t.fw_block, decide(Decision::Block)),
                        ] {
                            if rule.is_some_and(|rule| done.contains(&rule)) {
                                continue;
                            }
                            let button = ui.add_enabled(firewall.available, Button::new(text));
                            if button.on_disabled_hover_text(t.fw_need_admin).clicked() {
                                chosen = Some(order);
                            }
                        }
                    });
                });
            }
            section(ui, t.tools, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui.button(t.menu_connections).clicked() {
                        chosen = Some(Chosen::Connections {
                            name: row.name.clone(),
                            pid: row.key.pid,
                        });
                    }
                    if let Some(path) = &row.path
                        && ui.button(t.menu_folder).clicked()
                    {
                        chosen = Some(Chosen::Folder(path.clone()));
                    }
                    let over = self.ended || row.state == RowState::Closed;
                    if !over && ui.button(t.menu_end).clicked() {
                        chosen = Some(Chosen::End {
                            process: row.key,
                            name: row.name.clone(),
                            services: row.services.clone(),
                        });
                    }
                });
            });
            ui.allocate_ui(vec2(ui.available_width(), 32.0), |ui| {
                ui.horizontal_centered(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    for (n, view) in LISTS.into_iter().enumerate() {
                        if tab(ui, view_name(view, t), None, n == self.list).clicked() {
                            self.list = n;
                        }
                    }
                });
            });
            // What is left or, if it is too little, enough for a few rows.
            let left = room - (ui.cursor().top() - start) - 4.0;
            let table = &mut self.tables[self.list];
            table.measured = row.down_bytes.is_some();
            table.placed = self.placed;
            table.can_cut = self.elevated;
            let below = vec2(ui.available_width(), left.max(130.0));
            let below = ui.allocate_ui(below, |ui| table.show(ui, ask, "", lang));
            // The rest is about the process, which is already here.
            if let Some(own @ (Chosen::Site(_) | Chosen::Cut { .. })) = below.inner {
                chosen = Some(own);
            }
        });
        chosen
    }
}
