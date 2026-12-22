//! Lo que se recuerda de una vez para otra.

use eframe::{Storage, egui::ThemePreference};
use serde::{Deserialize, Serialize};

use crate::texts::Lang;

const KEY: &str = "ajustes";

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub lang: Lang,
    pub theme: ThemePreference,
    /// Si se ve la ventana flotante, y dónde.
    pub overlay: bool,
    pub corner: Corner,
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
            lang: match vigia_win::speaks_spanish() {
                true => Lang::Es,
                false => Lang::En,
            },
            theme: ThemePreference::System,
            overlay: true,
            corner: Corner::BottomRight,
        }
    }
}

impl Settings {
    /// Si no hay nada guardado, o no se entiende, los de fábrica.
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
mod tests {
    use std::collections::HashMap;

    use super::*;

    #[derive(Default)]
    struct Memory(HashMap<String, String>);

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
        };
        settings.save(&mut storage);
        assert_eq!(Settings::load(Some(&storage)), settings);
    }

    #[test]
    fn falls_back_to_the_defaults() {
        let mut storage = Memory::default();
        assert_eq!(Settings::load(Some(&storage)), Settings::default());
        storage.set_string(KEY, "esto no es nada".into());
        assert_eq!(Settings::load(Some(&storage)), Settings::default());
        // Guardado por una versión con menos ajustes.
        storage.set_string(KEY, "(lang:En)".into());
        assert_eq!(Settings::load(Some(&storage)).lang, Lang::En);
    }
}
