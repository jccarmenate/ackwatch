//! Where simplewall keeps what was decided in it. It is only read.

use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

use controller_engine::simplewall::{self, Profile};

use crate::{firewall::presence, folders};

pub const PROFILE: &str = "profile.xml";
/// Hundreds of programs are 70 KB.
const MAX_SIZE: u64 = 16 << 20;

/// `None`: it is in neither of the two usual places, or has never been used.
pub fn folder() -> Option<PathBuf> {
    let user = folders::roaming().map(|folder| folder.join(r"Henry++\simplewall"));
    let portable = folders::program_files().map(|folder| folder.join("simplewall"));
    let mut folders = [user, portable].into_iter().flatten();
    folders.find(|folder| folder.join(PROFILE).is_file())
}

/// `None`: it cannot be read, or it is not understood.
pub fn read(path: &Path) -> Option<Profile> {
    let mut text = String::new();
    let file = File::open(path).ok()?;
    file.take(MAX_SIZE).read_to_string(&mut text).ok()?;
    simplewall::read(&text, presence)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "it needs simplewall, and only says how many"]
    fn live_its_profile_is_understood() {
        let folder = folder().expect("simplewall has never been used here");
        let profile = read(&folder.join(PROFILE)).expect("not understood");
        let (allow, block) = (profile.allow.len(), profile.block.len());
        let Profile {
            gone,
            undecided,
            others,
            rules,
            ..
        } = profile;
        println!("allow {allow}, block {block}, gone {gone}, undecided {undecided}");
        println!("others {others}, rules {rules}");
        assert!(allow + block > 0);
    }
}
