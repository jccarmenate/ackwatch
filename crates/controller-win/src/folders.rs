//! Windows folders, asked from the system: anyone can change the environment variables.

use std::{
    ffi::OsString,
    fs, io,
    os::windows::ffi::OsStringExt,
    path::{Path, PathBuf},
};

use windows::{
    Win32::{
        System::Com::CoTaskMemFree,
        UI::Shell::{
            FOLDERID_CommonPrograms, FOLDERID_LocalAppData, FOLDERID_ProgramFiles,
            FOLDERID_PublicDesktop, FOLDERID_RoamingAppData, FOLDERID_System, FOLDERID_Windows,
            KF_FLAG_DEFAULT, SHGetKnownFolderPath,
        },
    },
    core::GUID,
};

const NAME: &str = "Ackwatch";
/// What it was called until 0.3.6.
pub const BEFORE: &str = "Net Controller";
/// The program until then. With it or one of these, what has that name is ours, and not of another
/// program called the same.
pub(crate) const PROGRAM_BEFORE: &str = "net-controller.exe";
const OURS_BEFORE: [&str; 8] = [
    PROGRAM_BEFORE,
    "net-controller.viejo",
    "decisiones.json",
    "decisiones.copia",
    "usage.json",
    "spamhaus-drop.json",
    r"data\app.ron",
    "Wireshark",
];

/// Ours inside one of those below. What there is under the earlier name counts until it is moved.
pub fn own(base: &Path) -> PathBuf {
    let (own, before) = (base.join(NAME), base.join(BEFORE));
    match !own.exists() && was_ours(&before) {
        true => before,
        false => own,
    }
}

fn was_ours(folder: &Path) -> bool {
    let list = |entry: fs::DirEntry| entry.file_name().to_string_lossy().starts_with("dbip-");
    let lists = || fs::read_dir(folder).is_ok_and(|inside| inside.flatten().any(list));
    OURS_BEFORE.iter().any(|name| folder.join(name).exists()) || lists()
}

/// Moves what there is under the earlier name, whole or not at all.
pub fn move_from_before(base: &Path) -> io::Result<()> {
    let there = own(base);
    match there.ends_with(BEFORE) {
        true => fs::rename(there, base.join(NAME)),
        false => Ok(()),
    }
}

pub fn windows() -> io::Result<PathBuf> {
    known(&FOLDERID_Windows)
}

pub fn system() -> io::Result<PathBuf> {
    known(&FOLDERID_System)
}

pub fn program_files() -> io::Result<PathBuf> {
    known(&FOLDERID_ProgramFiles)
}

/// The Start menu and the desktop of all the accounts.
pub(crate) fn shared() -> io::Result<[PathBuf; 2]> {
    Ok([
        known(&FOLDERID_CommonPrograms)?,
        known(&FOLDERID_PublicDesktop)?,
    ])
}

/// Of whoever runs this.
pub fn local() -> io::Result<PathBuf> {
    known(&FOLDERID_LocalAppData)
}

/// The same.
pub fn roaming() -> io::Result<PathBuf> {
    known(&FOLDERID_RoamingAppData)
}

/// Where it is once the redirections are followed, also those that `only_trusted_folders` does not
/// let through. Only to name or read a program: never to write.
pub fn real(path: &Path) -> PathBuf {
    let mut path = path.to_path_buf();
    // No more than Windows follows: they may go round in circles.
    for _ in 0..63 {
        // From the outermost: the inner ones are only reached through it.
        let mut above: Vec<_> = path.ancestors().collect();
        above.reverse();
        let link = above
            .into_iter()
            .find_map(|link| Some((link, fs::read_link(link).ok()?)));
        let Some((link, to)) = link else { break };
        let mut next = link.with_file_name(to);
        next.extend(path.strip_prefix(link).into_iter().flatten());
        path = next;
    }
    path
}

/// Deletes the copies with packets that the versions from 0.2.35 to 0.2.39 left for another program.
/// One that is still open stays until the next time.
pub fn delete_old_copies() {
    if let Ok(local) = local() {
        delete_copies_in(&own(&local).join("Wireshark"));
    }
}

fn delete_copies_in(folder: &Path) {
    for file in fs::read_dir(folder).into_iter().flatten().flatten() {
        if file.file_name().to_string_lossy().starts_with("capture-") {
            let _ = fs::remove_file(file.path());
        }
    }
    let _ = fs::remove_dir(folder); // only if nothing is left
}

fn known(id: &GUID) -> io::Result<PathBuf> {
    // SAFETY: Windows returns a zero-terminated string, which is copied before freeing it.
    unsafe {
        let text = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None)?;
        let path = OsString::from_wide(text.as_wide());
        CoTaskMemFree(Some(text.as_ptr().cast()));
        Ok(path.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_was_kept_under_the_earlier_name_is_not_lost() {
        let base = tempfile::tempdir().unwrap();
        let [new, before] = [NAME, BEFORE].map(|name| base.path().join(name));
        assert_eq!(own(base.path()), new, "the first time ever");
        move_from_before(base.path()).unwrap();
        assert!(!new.exists());

        fs::create_dir_all(before.join("history")).unwrap();
        fs::write(before.join("history").join("a"), "x").unwrap();
        fs::write(before.join("usage.json"), "{}").unwrap();
        // With a file in use Windows does not move the folder: it goes on where it was.
        let held = fs::File::open(before.join("history").join("a")).unwrap();
        assert!(move_from_before(base.path()).is_err());
        assert_eq!(own(base.path()), before);
        drop(held);
        move_from_before(base.path()).unwrap();
        assert_eq!(own(base.path()), new);
        assert_eq!(fs::read(new.join("history").join("a")).unwrap(), b"x");
        assert!(!before.exists());

        // An old copy opened later makes its folder again: what is already here wins.
        fs::create_dir(&before).unwrap();
        move_from_before(base.path()).unwrap();
        assert_eq!(own(base.path()), new);
        assert!(before.exists() && new.join("history").exists());
    }

    #[test]
    fn what_another_program_keeps_under_the_earlier_name_is_left_alone() {
        let ours = OURS_BEFORE
            .into_iter()
            .chain(["dbip-asn-lite-2026-12.csv.gz"]);
        for (name, moves) in ours.map(|name| (name, true)).chain([("other.exe", false)]) {
            let base = tempfile::tempdir().unwrap();
            let [new, before] = [NAME, BEFORE].map(|name| base.path().join(name));
            let file = before.join(name);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, "").unwrap();
            assert_eq!(own(base.path()) == before, moves, "{name}");
            move_from_before(base.path()).unwrap();
            assert_eq!((new.exists(), before.exists()), (moves, !moves), "{name}");
        }
    }

    #[test]
    fn only_its_own_copies_are_deleted() {
        let play = tempfile::tempdir().unwrap();
        let folder = play.path().join("copies");
        fs::create_dir(&folder).unwrap();
        for name in ["capture-1.pcapng", "capture-2.pcapng", "notes.txt"] {
            fs::write(folder.join(name), "x").unwrap();
        }
        delete_copies_in(&folder);
        let left: Vec<_> = fs::read_dir(&folder).unwrap().flatten().collect();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].file_name(), "notes.txt");
        fs::remove_file(folder.join("notes.txt")).unwrap();
        delete_copies_in(&folder);
        assert!(!folder.exists());
    }
}
