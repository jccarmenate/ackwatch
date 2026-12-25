//! The icon by the clock and its menu.

use std::sync::Arc;

use tray_icon::{
    Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
    menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu},
};

use crate::{
    settings::{Corner, Settings},
    texts::Lang,
};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Act {
    Open,
    Overlay,
    /// Choosing how the overlay looks.
    Edit,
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
    shown: Shown,
}

/// What the menu says: its language, whether the overlay shows and in which corner.
type Shown = (Lang, bool, Option<Corner>);

fn shown(settings: &Settings) -> Shown {
    (settings.lang, settings.overlay, settings.in_corner())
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
            shown: shown(&settings),
        })
    }

    /// Brings the menu up to date if the settings have changed.
    pub fn update(&mut self, settings: Settings) {
        if self.shown != shown(&settings)
            && let Ok(menu) = menu(&settings)
        {
            self.icon.set_menu(Some(Box::new(menu)));
            self.shown = shown(&settings);
        }
    }
}

fn menu(settings: &Settings) -> tray_icon::menu::Result<Menu> {
    let (lang, overlay, placed) = shown(settings);
    let t = lang.t();
    let corners = Submenu::new(t.corner, true);
    for (id, corner) in CORNERS {
        let marked = placed == Some(corner);
        corners.append(&CheckMenuItem::with_id(
            id,
            corner.name(t),
            true,
            marked,
            None,
        ))?;
    }
    Menu::with_items(&[
        &MenuItem::with_id("open", t.open, true, None),
        &PredefinedMenuItem::separator(),
        &CheckMenuItem::with_id("overlay", t.overlay, true, overlay, None),
        &corners,
        &MenuItem::with_id("edit", t.overlay_edit, true, None),
        &PredefinedMenuItem::separator(),
        &MenuItem::with_id("quit", t.quit, true, None),
    ])
}

fn act(id: &str) -> Option<Act> {
    match id {
        "open" => Some(Act::Open),
        "overlay" => Some(Act::Overlay),
        "edit" => Some(Act::Edit),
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
                ("Editar la velocidad en pantalla…", Act::Edit, false),
                ("Salir", Act::Quit, false),
            ]
        );
    }
}
