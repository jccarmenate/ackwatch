//! Which windows there are: open, close and quit.

use crate::{settings::Settings, tray::Act};

pub struct Desk {
    /// Whether the main window is open.
    pub open: bool,
    /// It has to be brought in front of the others.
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
            Act::Edit => self.act(Act::Open, settings), // it is done there
            Act::Overlay => settings.overlay = !settings.overlay,
            Act::Corner(corner) => settings.set_corner(corner),
            Act::Quit => self.quit = true,
        }
    }

    /// The main window was closed. With nothing else to do, or no icon to come back from, it ends.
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
        settings.style.at = Some([500, 500]);
        let mut desk = Desk::new(true);
        desk.closed(true, true);
        desk.act(Act::Corner(Corner::TopLeft), &mut settings);
        desk.act(Act::Overlay, &mut settings);
        assert_eq!(settings.in_corner(), Some(Corner::TopLeft));
        assert!(!settings.overlay && !desk.quit);
        desk.act(Act::Overlay, &mut settings);
        assert!(settings.overlay);
    }
}
