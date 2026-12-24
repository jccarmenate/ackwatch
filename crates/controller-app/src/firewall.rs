//! The firewall tab.

use controller_protocol::{
    AppStatus, Command, Decision, Event, FirewallCommand, FirewallProblem, FirewallRow,
    FirewallStatus, Query, View, WindowsRule,
};
use eframe::egui::{
    Align, Button, CentralPanel, Checkbox, Frame, Layout, Margin, Panel, RichText, ScrollArea, Ui,
};

use crate::{
    hours::Dialog,
    look::palette,
    poll::Poll,
    quota::Answer,
    table::{Ask, Chosen, Table},
    texts::{Lang, Texts},
    window::Action,
};

const EVERY: f64 = 0.5;
/// What a permission for a while lasts, in minutes.
pub const HOUR: u32 = 60;

pub struct Firewall {
    status: Poll<(), FirewallStatus>,
    /// "Turn off" was pressed and is still to be confirmed.
    leaving: bool,
    /// The Windows rules are showing.
    rules: bool,
    hours: Option<Dialog>,
}

/// The command and, if it could not be done, why.
pub fn command(ask: Ask, command: FirewallCommand) -> Result<FirewallStatus, String> {
    match ask(Command::Firewall(command)).into_iter().next() {
        Some(Event::Firewall(status)) => Ok(*status),
        Some(Event::Error { message, .. }) => Err(message),
        _ => Err(String::new()),
    }
}

pub fn status(ask: Ask) -> Option<FirewallStatus> {
    match ask(Command::FirewallStatus).into_iter().next()? {
        Event::Firewall(status) => Some(*status),
        _ => None,
    }
}

/// What was decided about a program. `None`: nothing yet.
pub fn rule(ask: Ask, path: &str) -> Option<AppStatus> {
    let query = Query {
        view: View::Firewall,
        filter: path.into(),
        sort: None,
        process: None,
        active: false,
        reach: None,
        offset: 0,
        limit: 100,
    };
    let Some(Event::FirewallRows { rows, .. }) = ask(Command::Query(query)).into_iter().next()
    else {
        return None;
    };
    let own = |row: &&FirewallRow| row.path.eq_ignore_ascii_case(path);
    rows.iter().find(own).map(|row| row.status)
}

impl Firewall {
    pub fn new() -> Self {
        Self {
            status: Poll::new(EVERY),
            leaving: false,
            rules: false,
            hours: None,
        }
    }

    pub fn refresh(&mut self, now: f64, ask: Ask) {
        self.status.refresh((), now, |()| status(ask));
    }

    pub fn status(&self) -> Option<&FirewallStatus> {
        self.status.value()
    }

    /// It blocks, and can be told what.
    pub fn active(&self) -> bool {
        let status = self.status.value();
        status.is_some_and(|status| status.on && status.available)
    }

    /// How many programs are waiting for an answer, if it is on.
    pub fn waiting(&self) -> Option<u32> {
        let on = self.status.value().filter(|status| status.on);
        on.map(|status| status.waiting)
    }

    pub fn show(
        &mut self,
        ui: &mut Ui,
        ask: Ask,
        table: &mut Table,
        filter: &str,
        message: &mut String,
        lang: Lang,
    ) -> Option<Action> {
        let t = lang.t();
        let status = self.status.value()?.clone();
        let colors = palette(ui);
        let paper = Frame::new().fill(colors.paper);
        let strip = paper.inner_margin(Margin::symmetric(12, 6));
        let mut orders = Vec::new();
        let mut action = None;

        for (n, text) in notices(&status, t).into_iter().enumerate() {
            Panel::top(format!("firewall notice {n}"))
                .frame(strip)
                .show(ui, |ui| ui.label(text));
        }
        if !status.available {
            Panel::top("administrator").frame(strip).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(t.fw_need_admin);
                    if ui.button(t.relaunch).clicked() {
                        action = Some(Action::Elevate);
                    }
                });
            });
        }
        if status.on {
            Panel::top("commands").frame(strip).show(ui, |ui| {
                ui.horizontal(|ui| self.orders(ui, &status, table, t, &mut orders));
            });
            if self.rules {
                let side = paper.inner_margin(12);
                let panel = Panel::right("rules").resizable(false).exact_size(340.0);
                panel.frame(side).show(ui, |ui| {
                    rules(ui, &status, t, &mut orders);
                });
            }
        }
        CentralPanel::default().frame(paper).show(ui, |ui| {
            if status.on {
                if let Some(Chosen::Folder(path)) = table.show(ui, &mut *ask, filter, lang) {
                    action = Some(Action::Folder(path));
                }
                return;
            }
            Frame::new().inner_margin(32).show(ui, |ui| {
                ui.set_max_width(560.0);
                ui.spacing_mut().item_spacing.y = 12.0;
                ui.label(RichText::new(t.fw_off).size(20.0));
                ui.label(t.fw_what);
                ui.label(t.fw_how);
                if ui
                    .add_enabled(status.available, Button::new(t.fw_enable))
                    .clicked()
                {
                    orders.push(FirewallCommand::Enable);
                }
            });
        });

        if let Some(dialog) = &mut self.hours
            && let Some(answer) = dialog.show(ui, lang)
        {
            if let Answer::Set(hours) = answer {
                let names = std::mem::take(&mut dialog.names).into_iter();
                orders.extend(names.map(|name| FirewallCommand::Hours { name, hours }));
            }
            self.hours = None;
            table.take_focus();
        }

        for order in orders {
            message.clear();
            if let Err(why) = command(&mut *ask, order) {
                *message = t.fw_failed.replace("{why}", &why);
                break;
            }
            self.status = Poll::new(EVERY); // so it shows in the next frame
        }
        if self.status.value().is_none() {
            self.refresh(ui.input(|input| input.time), ask);
        }
        action
    }

    fn orders(
        &mut self,
        ui: &mut Ui,
        status: &FirewallStatus,
        table: &Table,
        t: &'static Texts,
        orders: &mut Vec<FirewallCommand>,
    ) {
        let chosen: Vec<_> = table.selected().map(String::from).collect();
        let ready = status.available && !chosen.is_empty();
        let button = |ui: &mut Ui, text| ui.add_enabled(ready, Button::new(text));
        let mut each = |order: &dyn Fn(String) -> FirewallCommand| {
            orders.extend(chosen.iter().cloned().map(order));
        };
        let decide = |decision| move |path| FirewallCommand::Decide { path, decision };
        if button(ui, t.fw_allow).clicked() {
            each(&decide(Decision::Allow));
        }
        let hour = button(ui, t.fw_allow_hour).on_hover_text(t.fw_allow_hour_help);
        if hour.clicked() {
            each(&|path| FirewallCommand::AllowFor {
                path,
                minutes: HOUR,
            });
        }
        if button(ui, t.fw_block).clicked() {
            each(&decide(Decision::Block));
        }
        if button(ui, t.hours_menu).clicked() {
            let name = |path: &String| path.rsplit('\\').next().unwrap_or(path).to_string();
            let mut names: Vec<_> = chosen.iter().map(name).collect();
            names.sort();
            names.dedup();
            // Of several, those of the last one.
            let hours = table.current().and_then(|line| line.hours);
            self.hours = Some(Dialog::new(names, hours));
        }
        let forget = button(ui, t.fw_forget).on_hover_text(t.fw_forget_help);
        if forget.clicked() {
            each(&|path| FirewallCommand::Forget { path });
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if self.leaving {
                if ui.button(t.cancel).clicked() {
                    self.leaving = false;
                }
                if ui.button(t.fw_yes_disable).clicked() {
                    self.leaving = false;
                    orders.push(FirewallCommand::Disable);
                }
                ui.label(t.fw_sure);
                return;
            }
            let disable = Button::new(t.fw_disable);
            self.leaving = ui.add_enabled(status.available, disable).clicked();
            ui.toggle_value(&mut self.rules, t.fw_windows)
                .on_hover_text(t.fw_windows_help);
            ui.colored_label(palette(ui).quiet, t.fw_on);
        });
    }
}

fn notices(status: &FirewallStatus, t: &'static Texts) -> Vec<&'static str> {
    let problem = status.problem.map(|problem| match problem {
        FirewallProblem::Damaged => t.fw_damaged,
        FirewallProblem::Filters => t.fw_filters,
        FirewallProblem::Watch => t.fw_watch,
        FirewallProblem::Autostart => t.fw_autostart,
    });
    let both = status.simplewall.then_some(t.fw_simplewall);
    problem.into_iter().chain(both).collect()
}

fn rules(
    ui: &mut Ui,
    status: &FirewallStatus,
    t: &'static Texts,
    orders: &mut Vec<FirewallCommand>,
) {
    ui.label(RichText::new(t.fw_windows).size(16.0));
    ui.colored_label(palette(ui).quiet, t.fw_windows_help);
    ui.add_space(8.0);
    ScrollArea::vertical().show(ui, |ui| {
        for WindowsRule { id, on } in &status.windows {
            let mut on = *on;
            let check = Checkbox::new(&mut on, rule_name(id, t));
            if ui.add_enabled(status.available, check).changed() {
                orders.push(FirewallCommand::Windows { id: id.clone(), on });
            }
        }
    });
}

fn rule_name<'a>(id: &'a str, t: &'static Texts) -> &'a str {
    match id {
        "dns" => t.rule_dns,
        "dhcp" => t.rule_dhcp,
        "igmp" => t.rule_igmp,
        "llmnr" => t.rule_llmnr,
        "mdns" => t.rule_mdns,
        "netbios" => t.rule_netbios,
        "ntp" => t.rule_ntp,
        "ssdp" => t.rule_ssdp,
        "upnp" => t.rule_upnp,
        "ws_discovery" => t.rule_ws_discovery,
        "ncsi" => t.rule_ncsi,
        "certificates" => t.rule_certificates,
        "lsass" => t.rule_lsass,
        "kms" => t.rule_kms,
        "windows_update" => t.rule_windows_update,
        "microsoft_account" => t.rule_microsoft_account,
        "printers" => t.rule_printers,
        "rdp" => t.rule_rdp,
        "smb" => t.rule_smb,
        "snmp" => t.rule_snmp,
        "ipsec" => t.rule_ipsec,
        _ => id,
    }
}

#[cfg(test)]
mod tests {
    use controller_engine::system::Wall;
    use controller_protocol::{ErrorCode, Hours, View};
    use eframe::egui::{Key, Modifiers, accesskit::Role};
    use egui_kittest::{Harness, kittest::Queryable};

    use super::*;
    use crate::fake::{Fake, canonical};

    struct Stage {
        firewall: Firewall,
        table: Table,
        fake: Fake,
        message: String,
        actions: Vec<Action>,
        lang: Lang,
    }

    /// The canonical state turned on, with some change.
    fn answering(change: impl FnOnce(&mut FirewallStatus)) -> Fake {
        let mut events = canonical().into_iter();
        let mut event = events.find(|event| matches!(event, Event::Firewall(_)));
        if let Some(Event::Firewall(status)) = &mut event {
            change(status);
        }
        Fake {
            answers: event.into_iter().collect(),
            ..Fake::default()
        }
    }

    fn stage(fake: Fake) -> Harness<'static, Stage> {
        sized(fake, [1280.0, 700.0])
    }

    fn sized(fake: Fake, size: [f32; 2]) -> Harness<'static, Stage> {
        let state = Stage {
            firewall: Firewall::new(),
            table: Table::new(View::Firewall, None),
            fake,
            message: String::new(),
            actions: Vec::new(),
            lang: Lang::Es,
        };
        let mut harness = Harness::builder()
            .with_size(size)
            .with_step_dt(0.02)
            .allow_missing_glyphs()
            .with_context_setup(crate::look::install)
            .build_ui_state(
                |ui, stage: &mut Stage| {
                    let fake = &mut stage.fake;
                    let mut ask = |command| fake.ask(command);
                    let now = ui.input(|input| input.time);
                    stage.firewall.refresh(now, &mut ask);
                    let action = stage.firewall.show(
                        ui,
                        &mut ask,
                        &mut stage.table,
                        "",
                        &mut stage.message,
                        stage.lang,
                    );
                    stage.actions.extend(action);
                },
                state,
            );
        harness.run_steps(4);
        harness
    }

    fn click(harness: &mut Harness<Stage>, label: &str) {
        harness.get_by_label(label).click();
        harness.run_steps(4);
    }

    fn orders(harness: &Harness<Stage>) -> Vec<FirewallCommand> {
        let asked = harness.state().fake.asked.iter();
        let orders = asked.filter_map(|command| match command {
            Command::Firewall(order) => Some(order.clone()),
            _ => None,
        });
        orders.collect()
    }

    #[test]
    fn off_it_explains_itself_and_turns_on() {
        let mut harness = stage(answering(|status| status.on = false));
        harness.get_by_label("El cortafuegos está apagado");
        assert!(harness.query_by_label("Permitir").is_none());
        assert_eq!(harness.state().firewall.waiting(), None);
        click(&mut harness, "Activar");
        assert_eq!(orders(&harness), [FirewallCommand::Enable]);
    }

    #[test]
    fn without_admin_it_asks_for_it_and_changes_nothing() {
        for on in [false, true] {
            let mut harness = stage(answering(|status| {
                (status.on, status.available) = (on, false);
            }));
            harness.get_by_label_contains("permisos de administrador");
            click(&mut harness, if on { "Desactivar" } else { "Activar" });
            assert_eq!(orders(&harness), []);
            click(&mut harness, "Reiniciar como administrador");
            assert_eq!(harness.state().actions, [Action::Elevate]);
        }
    }

    #[test]
    fn the_buttons_apply_to_every_chosen_row() {
        let mut harness = stage(answering(|_| {}));
        click(&mut harness, "Permitir");
        assert_eq!(
            orders(&harness),
            [],
            "with nothing selected they do nothing"
        );
        harness
            .get_by_label_contains("Discord.exe Pendiente")
            .click();
        harness.run_steps(4);
        harness
            .get_by_label_contains("rogue.exe Bloqueado")
            .click_modifiers(Modifiers::COMMAND);
        harness.run_steps(4);
        let paths = [r"C:\Discord\Discord.exe", r"C:\rogue.exe"];
        for (button, decision) in [("Permitir", Decision::Allow), ("Bloquear", Decision::Block)] {
            harness.state_mut().fake.asked.clear();
            click(&mut harness, button);
            let expected = paths.map(|path| FirewallCommand::Decide {
                path: path.into(),
                decision,
            });
            assert_eq!(orders(&harness), expected);
        }
        harness.state_mut().fake.asked.clear();
        click(&mut harness, "Olvidar");
        let expected = paths.map(|path| FirewallCommand::Forget { path: path.into() });
        assert_eq!(orders(&harness), expected);
    }

    #[test]
    fn a_program_is_allowed_for_an_hour() {
        let mut harness = stage(answering(|_| {}));
        harness.get_by_label_contains("rogue.exe Bloqueado").click();
        harness.run_steps(4);
        click(&mut harness, "Permitir 1 hora");
        let expected = FirewallCommand::AllowFor {
            path: r"C:\rogue.exe".into(),
            minutes: 60,
        };
        assert_eq!(orders(&harness), [expected]);
    }

    #[test]
    fn hours_are_set_changed_and_removed() {
        let mut harness = stage(answering(|_| {}));
        let set = |harness: &Harness<Stage>| orders(harness).into_iter().last();
        let order = |name: &str, hours| {
            Some(FirewallCommand::Hours {
                name: name.into(),
                hours,
            })
        };
        // It has them, from Monday to Friday.
        let row = "curl.exe Permitido 22:00–08:00 L M X J V";
        harness.get_by_label_contains(row).click();
        harness.run_steps(4);
        click(&mut harness, "Horario…");
        harness.get_by_label("Bloquear curl.exe a ciertas horas");
        harness.get_by_label("del día siguiente");
        for (label, text) in [("Desde", "9"), ("Hasta", "14:30")] {
            let edit = harness.get_by_role_and_label(Role::TextInput, label);
            edit.focus();
            harness.run_steps(2);
            harness.key_press_modifiers(Modifiers::COMMAND, Key::A);
            let edit = harness.get_by_role_and_label(Role::TextInput, label);
            edit.type_text(text);
            harness.run_steps(3);
        }
        assert!(harness.query_by_label("del día siguiente").is_none());
        click(&mut harness, "lunes");
        click(&mut harness, "domingo");
        let to = harness.get_by_role_and_label(Role::TextInput, "Hasta");
        to.focus();
        harness.run_steps(2);
        harness.key_press(Key::Enter);
        harness.run_steps(4);
        let hours = Hours {
            days: [false, true, true, true, true, false, true],
            from: 9 * 60,
            to: 14 * 60 + 30,
        };
        assert_eq!(set(&harness), order("curl.exe", Some(hours)));
        click(&mut harness, "Horario…");
        click(&mut harness, "Quitar el horario");
        assert_eq!(set(&harness), order("curl.exe", None));

        // Without any day it would never do anything.
        let before = orders(&harness).len();
        click(&mut harness, "Horario…");
        for day in ["lunes", "martes", "miércoles", "jueves", "viernes"] {
            click(&mut harness, day);
        }
        click(&mut harness, "Guardar");
        click(&mut harness, "Cancelar");
        assert_eq!(orders(&harness).len(), before);
        assert!(harness.query_by_label("Cancelar").is_none());
    }

    #[test]
    fn turning_it_off_needs_a_second_yes() {
        let mut harness = stage(answering(|_| {}));
        click(&mut harness, "Desactivar");
        harness.get_by_label("¿Dejar que cualquier programa se conecte?");
        click(&mut harness, "Cancelar");
        assert_eq!(orders(&harness), []);
        click(&mut harness, "Desactivar");
        click(&mut harness, "Sí, desactivar");
        assert_eq!(orders(&harness), [FirewallCommand::Disable]);
    }

    #[test]
    fn windows_rules_have_a_box_each() {
        let mut harness = stage(answering(|_| {}));
        assert!(harness.query_by_label("Windows Update").is_none());
        click(&mut harness, "Reglas de Windows");
        click(&mut harness, "Windows Update");
        let expected = FirewallCommand::Windows {
            id: "windows_update".into(),
            on: true,
        };
        assert_eq!(orders(&harness), [expected]);
    }

    #[test]
    fn nothing_overlaps_in_the_smallest_window() {
        for (lang, rules, disable) in [
            (Lang::Es, "Reglas de Windows", "Desactivar"),
            (Lang::En, "Windows rules", "Turn off"),
        ] {
            let fake = answering(|status| status.windows[0].id = "ws_discovery".into());
            let mut harness = sized(fake, crate::window::MIN_SIZE);
            harness.state_mut().lang = lang;
            harness.run_steps(4);
            click(&mut harness, rules);
            click(&mut harness, disable);
            let t = lang.t();
            let rect = |label| harness.get_by_label(label).rect();
            let row = [t.fw_allow, t.fw_allow_hour, t.fw_block, t.hours_menu];
            let row = row.into_iter().chain([t.fw_forget, t.fw_sure]);
            let row = row.chain([t.fw_yes_disable, t.cancel]);
            let row: Vec<_> = row.map(rect).collect();
            for pair in row.windows(2) {
                assert!(pair[0].right() < pair[1].left(), "{pair:?}");
            }
            assert!(row[7].right() < crate::window::MIN_SIZE[0]);
            let longest = harness.get_by_label(t.rule_ws_discovery).rect();
            assert!(longest.right() < crate::window::MIN_SIZE[0], "{longest}");
        }
    }

    #[test]
    fn every_windows_rule_has_a_name() {
        for (id, _) in controller_win::firewall::WindowsWall::new().windows_rules() {
            for lang in [Lang::Es, Lang::En] {
                assert_ne!(rule_name(id, lang.t()), *id);
            }
        }
    }

    #[test]
    fn it_says_what_is_wrong() {
        let harness = stage(answering(|status| {
            status.problem = Some(FirewallProblem::Watch);
        }));
        harness.get_by_label_contains("simplewall también está activo");
        harness.get_by_label_contains("Windows no avisa de qué");

        let mut harness = stage(answering(|status| status.on = false));
        let error = Event::Error {
            code: ErrorCode::Io,
            message: "acceso denegado".into(),
        };
        harness.state_mut().fake.refusal = Some(error);
        click(&mut harness, "Activar");
        let told = "No se pudo cambiar el cortafuegos: acceso denegado";
        assert_eq!(harness.state().message, told);
    }
}
