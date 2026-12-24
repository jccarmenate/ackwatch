//! The icon by the clock and its menu.

use std::sync::Arc;

use tray_icon::{
    Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
    menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu},
};

use crate::settings::{Corner, Settings};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Act {
    Open,
    Overlay,
    Corner(Corner),
    Quit,
}

const CORNERS: [(&str, Corner); 4] = [
    ("top_left", Corner::TopLeft),
    ("top_right", Corner::TopRight),
    ("bottom_left", Corner::BottomLeft),
    ("bottom_right", Corner::BottomRight),
];

pub struct Tray {
    icon: TrayIcon,
    /// The settings the menu was made with.
    shown: Settings,
}

impl Tray {
    pub fn new(
        settings: Settings,
        tell: impl Fn(Act) + Clone + Send + Sync + 'static,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let icon = TrayIconBuilder::new()
            .with_icon(Icon::from_resource(1, None)?)
            .with_tooltip("Net Controller")
            .with_menu(Box::new(menu(&settings)?))
            .with_menu_on_left_click(false)
            .build()?;
        let click = tell.clone();
        TrayIconEvent::set_event_handler(Some(move |event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                click(Act::Open);
            }
        }));
        MenuEvent::set_event_handler(Some(Arc::new(move |event: MenuEvent| {
            if let Some(act) = act(event.id.as_ref()) {
                tell(act);
            }
        })));
        Ok(Self {
            icon,
            shown: settings,
        })
    }

    /// Brings the menu up to date if the settings have changed.
    pub fn update(&mut self, settings: Settings) {
        if self.shown != settings
            && let Ok(menu) = menu(&settings)
        {
            self.icon.set_menu(Some(Box::new(menu)));
            self.shown = settings;
        }
    }
}

fn menu(settings: &Settings) -> tray_icon::menu::Result<Menu> {
    let t = settings.lang.t();
    let corners = Submenu::new(t.corner, true);
    for (id, corner) in CORNERS {
        let name = match corner {
            Corner::TopLeft => t.top_left,
            Corner::TopRight => t.top_right,
            Corner::BottomLeft => t.bottom_left,
            Corner::BottomRight => t.bottom_right,
        };
        let marked = settings.corner == corner;
        corners.append(&CheckMenuItem::with_id(id, name, true, marked, None))?;
    }
    Menu::with_items(&[
        &MenuItem::with_id("open", t.open, true, None),
        &PredefinedMenuItem::separator(),
        &CheckMenuItem::with_id("overlay", t.overlay, true, settings.overlay, None),
        &corners,
        &PredefinedMenuItem::separator(),
        &MenuItem::with_id("quit", t.quit, true, None),
    ])
}

fn act(id: &str) -> Option<Act> {
    match id {
        "open" => Some(Act::Open),
        "overlay" => Some(Act::Overlay),
        "quit" => Some(Act::Quit),
        _ => {
            let (_, corner) = CORNERS.into_iter().find(|(name, _)| *name == id)?;
            Some(Act::Corner(corner))
        }
    }
}

#[cfg(test)]
mod tests {
    use tray_icon::menu::MenuItemKind;

    use super::*;

    /// Text, command and whether it is checked, for every entry.
    fn entries(items: Vec<MenuItemKind>) -> Vec<(String, Option<Act>, bool)> {
        let mut all = Vec::new();
        for item in items {
            match item {
                MenuItemKind::MenuItem(item) => {
                    all.push((item.text(), act(item.id().as_ref()), false));
                }
                MenuItemKind::Check(item) => {
                    let marked = item.is_checked();
                    all.push((item.text(), act(item.id().as_ref()), marked));
                }
                MenuItemKind::Submenu(submenu) => all.extend(entries(submenu.items())),
                _ => {}
            }
        }
        all
    }

    #[test]
    fn every_entry_does_what_it_says() {
        let settings = Settings {
            lang: crate::texts::Lang::Es,
            overlay: true,
            corner: Corner::TopRight,
            ..Settings::default()
        };
        let entries = entries(menu(&settings).unwrap().items());
        let entries: Vec<_> = entries
            .iter()
            .map(|(text, act, marked)| (text.as_str(), act.unwrap(), *marked))
            .collect();
        assert_eq!(
            entries,
            [
                ("Abrir Net Controller", Act::Open, false),
                ("Velocidad en pantalla", Act::Overlay, true),
                ("Arriba a la izquierda", Act::Corner(Corner::TopLeft), false),
                ("Arriba a la derecha", Act::Corner(Corner::TopRight), true),
                (
                    "Abajo a la izquierda",
                    Act::Corner(Corner::BottomLeft),
                    false
                ),
                (
                    "Abajo a la derecha",
                    Act::Corner(Corner::BottomRight),
                    false
                ),
                ("Salir", Act::Quit, false),
            ]
        );
    }
}
