//! Qué ventanas hay: abrir, cerrar y salir.

use crate::{settings::Settings, tray::Act};

pub struct Desk {
    /// Si está abierta la ventana principal.
    pub open: bool,
    /// Hay que ponerla delante de las demás.
    pub front: bool,
    pub quit: bool,
}

impl Desk {
    pub fn new(open: bool) -> Self {
        Self {
            open,
            front: false,
            quit: false,
        }
    }

    pub fn act(&mut self, act: Act, settings: &mut Settings) {
        match act {
            Act::Open => {
                self.open = true;
                self.front = true;
            }
            Act::Overlay => settings.overlay = !settings.overlay,
            Act::Corner(corner) => settings.corner = corner,
            Act::Quit => self.quit = true,
        }
    }

    /// Han cerrado la principal. Sin nada más que hacer, o sin icono desde el que volver, se termina.
    pub fn closed(&mut self, busy: bool, tray: bool) {
        self.open = false;
        self.quit |= !(busy && tray);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::Corner;

    #[test]
    fn closing_leaves_the_overlay_running() {
        let mut desk = Desk::new(true);
        desk.closed(true, true);
        assert!(!desk.open && !desk.quit);
    }

    #[test]
    fn closing_without_overlay_ends_the_program() {
        let mut desk = Desk::new(true);
        desk.closed(false, true);
        assert!(desk.quit);
    }

    #[test]
    fn closing_without_a_way_back_ends_the_program() {
        let mut desk = Desk::new(true);
        desk.closed(true, false);
        assert!(desk.quit);
    }

    #[test]
    fn the_icon_opens_again_and_ends() {
        let mut settings = Settings::default();
        let mut desk = Desk::new(true);
        desk.closed(true, true);
        desk.act(Act::Open, &mut settings);
        assert!(desk.open && desk.front && !desk.quit);
        desk.act(Act::Quit, &mut settings);
        assert!(desk.quit);
    }

    #[test]
    fn the_icon_moves_and_hides_the_overlay_without_ending() {
        let mut settings = Settings::default();
        let mut desk = Desk::new(true);
        desk.closed(true, true);
        desk.act(Act::Corner(Corner::TopLeft), &mut settings);
        desk.act(Act::Overlay, &mut settings);
        assert_eq!(settings.corner, Corner::TopLeft);
        assert!(!settings.overlay && !desk.quit);
        desk.act(Act::Overlay, &mut settings);
        assert!(settings.overlay);
    }
}
