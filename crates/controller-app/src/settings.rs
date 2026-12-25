//! What is remembered from one time to the next.

use controller_protocol::View;
use eframe::{Storage, egui::ThemePreference};
use serde::{Deserialize, Serialize};

use crate::texts::Lang;

const KEY: &str = "ajustes";

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub lang: Lang,
    pub theme: ThemePreference,
    /// Whether the overlay shows, and where.
    pub overlay: bool,
    pub corner: Corner,
    pub list: List,
    /// The last one that was open.
    pub view: View,
    /// Whether the side panel shows.
    pub side: bool,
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
            list: List::Network,
            view: View::Processes,
            side: true,
        }
    }
}

impl Settings {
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
            list: List::Tree,
            view: View::Usage,
            side: false,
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
        storage.set_string(KEY, "(lang:En)".into());
        assert_eq!(Settings::load(Some(&storage)).lang, Lang::En);
    }
}
