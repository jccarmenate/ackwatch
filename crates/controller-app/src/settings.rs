//! What is remembered from one time to the next.

use controller_protocol::View;
use eframe::{Storage, egui::ThemePreference};
use serde::{Deserialize, Serialize};

use crate::{
    sounds::Sounds,
    texts::{Lang, Texts},
};

const KEY: &str = "ajustes";

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub lang: Lang,
    pub theme: ThemePreference,
    /// Whether the overlay shows, and where.
    pub overlay: bool,
    pub corner: Corner,
    pub style: Style,
    pub list: List,
    /// The last one that was open.
    pub view: View,
    /// Whether the side panel shows.
    pub side: bool,
    pub sounds: Sounds,
    /// It was chosen to use it without installing it: it is not asked again.
    pub portable: bool,
    /// Whether to look for new versions. Nothing until it is answered.
    pub updates: Option<bool>,
    /// The last day this one was the newest, or the new one was left for later.
    pub looked: u32,
}

/// What the overlay shows, and how.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Style {
    pub down: bool,
    pub up: bool,
    /// The application using the most.
    pub top: bool,
    pub size: Size,
    pub light: bool,
    /// Of the background, out of a hundred.
    pub opacity: u8,
    /// Where it was dragged to, in pixels. Otherwise, in the corner.
    pub at: Option<[i32; 2]>,
}

impl Default for Style {
    fn default() -> Self {
        Self {
            down: true,
            up: true,
            top: true,
            size: Size::Normal,
            light: false,
            opacity: 75,
            at: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum Size {
    Small,
    Normal,
    Large,
}

/// Which processes are shown, and how.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum List {
    /// Those that use the network.
    Network,
    All,
    /// All, each one under the one that started it.
    Tree,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum Corner {
    TopLeft,
    TopRight,
    BottomLeft,
    BottomRight,
}

impl Corner {
    pub fn name(self, t: &'static Texts) -> &'static str {
        match self {
            Self::TopLeft => t.top_left,
            Self::TopRight => t.top_right,
            Self::BottomLeft => t.bottom_left,
            Self::BottomRight => t.bottom_right,
        }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            lang: match controller_win::speaks_spanish() {
                true => Lang::Es,
                false => Lang::En,
            },
            theme: ThemePreference::System,
            overlay: true,
            corner: Corner::BottomRight,
            style: Style::default(),
            list: List::Network,
            view: View::Processes,
            side: true,
            sounds: Sounds::default(),
            portable: false,
            updates: None,
            looked: 0,
        }
    }
}

impl Settings {
    pub fn set_corner(&mut self, corner: Corner) {
        self.corner = corner;
        self.style.at = None;
    }

    /// The one the overlay is in, if it was not dragged out of it.
    pub fn in_corner(&self) -> Option<Corner> {
        self.style.at.is_none().then_some(self.corner)
    }

    /// If nothing is saved, or it cannot be understood, the defaults.
    pub fn load(storage: Option<&dyn Storage>) -> Self {
        storage
            .and_then(|storage| eframe::get_value(storage, KEY))
            .unwrap_or_default()
    }

    pub fn save(&self, storage: &mut dyn Storage) {
        eframe::set_value(storage, KEY, self);
    }
}

#[cfg(test)]
pub mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::sounds::Sound;

    #[derive(Default)]
    pub struct Memory(HashMap<String, String>);

    impl Storage for Memory {
        fn get_string(&self, key: &str) -> Option<String> {
            self.0.get(key).cloned()
        }
        fn set_string(&mut self, key: &str, value: String) {
            self.0.insert(key.into(), value);
        }
        fn remove_string(&mut self, key: &str) {
            self.0.remove(key);
        }
        fn flush(&mut self) {}
    }

    #[test]
    fn remembers_what_was_saved() {
        let mut storage = Memory::default();
        let settings = Settings {
            lang: Lang::En,
            theme: ThemePreference::Dark,
            overlay: false,
            corner: Corner::TopLeft,
            style: Style {
                up: false,
                size: Size::Large,
                light: true,
                opacity: 0,
                at: Some([-300, 40]),
                ..Style::default()
            },
            list: List::Tree,
            view: View::Usage,
            side: false,
            sounds: Sounds {
                quota: Sound::Silence,
                ..Sounds::default()
            },
            portable: true,
            updates: Some(true),
            looked: 155_000,
        };
        settings.save(&mut storage);
        assert_eq!(Settings::load(Some(&storage)), settings);
    }

    #[test]
    fn falls_back_to_the_defaults() {
        let mut storage = Memory::default();
        assert_eq!(Settings::load(Some(&storage)), Settings::default());
        storage.set_string(KEY, "this is nothing".into());
        assert_eq!(Settings::load(Some(&storage)), Settings::default());
        // Saved by a version with fewer settings.
        storage.set_string(KEY, "(lang:En,style:(up:false))".into());
        let settings = Settings::load(Some(&storage));
        assert_eq!(settings.lang, Lang::En);
        assert!(settings.style.down && !settings.style.up);
        assert_eq!(settings.sounds, Sounds::default());
    }
}
