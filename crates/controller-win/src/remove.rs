//! Taking Ackwatch out of this computer. Only once its window has ended, which is when it saves.

use std::{
    env, fs, io,
    path::{Path, PathBuf},
};

use windows::{
    Win32::Storage::FileSystem::{MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW},
    core::{HSTRING, PCWSTR},
};

use crate::{archive::gone, firewall, folders, install, service, setup};

/// What does not go yet.
#[derive(Debug)]
pub struct Left {
    /// The copy in Program Files was open: Windows deletes it when it restarts.
    pub restart: bool,
    /// This program, which cannot delete itself.
    pub program: Option<PathBuf>,
}

/// As administrator. With `data`, also what was saved, which goes last: if anything before it fails,
/// it is still there.
pub fn remove(data: bool) -> io::Result<Left> {
    // The service would put the filters back.
    service::turn_off()?;
    firewall::turn_off()?;
    install::disable(install::TASK)?; // it may have been asked for apart from the firewall
    let own = folders::real(&env::current_exe()?);
    let installed = install::folder()?;
    let mut waiting = Vec::new();
    for name in ["ackwatch.exe", "net-controller.exe"] {
        waiting.extend(discard(&installed.join(name), at_restart)?);
    }
    setup::remove()?;
    if data {
        // shortcut: a list of addresses still being downloaded could bring its folder back; wait for
        // it if anyone finds one.
        let except: Vec<_> = waiting.iter().chain([&own]).cloned().collect();
        let [roaming, local] = [folders::roaming()?, folders::local()?];
        let [roaming, local] = [&roaming, &local].map(|base| folders::own(base));
        for folder in [&installed, &roaming, &local] {
            empty(folder, &except)?;
        }
    }
    let _ = fs::remove_dir(&installed); // only if nothing is left
    let restart = !waiting.is_empty();
    if restart {
        let _ = at_restart(&installed); // the same
    }
    let program = own.exists().then_some(own);
    Ok(Left { restart, program })
}

/// Deletes a program. If it is open, it is set aside for `later` and that is where it is.
fn discard(program: &Path, later: impl Fn(&Path) -> io::Result<()>) -> io::Result<Option<PathBuf>> {
    let old = install::aside(program);
    gone(&old)?;
    if gone(program).is_ok() {
        return Ok(None);
    }
    // With its own name, the next one to be installed there would be the one deleted.
    fs::rename(program, &old)?;
    later(&old)?;
    Ok(Some(old))
}

/// Deletes a file, or a folder with nothing inside, when Windows starts. Only for what is where no
/// other program can put something else in its place meanwhile.
fn at_restart(path: &Path) -> io::Result<()> {
    let path = HSTRING::from(path);
    // SAFETY: the path lives during the call.
    unsafe { MoveFileExW(&path, PCWSTR::null(), MOVEFILE_DELAY_UNTIL_REBOOT)? };
    Ok(())
}

/// Deletes what is inside and then the folder, unless one of `except` was in it.
fn empty(folder: &Path, except: &[PathBuf]) -> io::Result<()> {
    let inside = match fs::read_dir(folder) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        inside => inside?,
    };
    for entry in inside {
        let entry = entry?;
        let path = entry.path();
        if except.iter().any(|except| install::same(except, &path)) {
            continue;
        }
        match entry.file_type()?.is_dir() {
            true => fs::remove_dir_all(path)?,
            false => fs::remove_file(path)?,
        }
    }
    match fs::remove_dir(folder) {
        Err(error) if error.kind() == io::ErrorKind::DirectoryNotEmpty => Ok(()),
        removed => removed,
    }
}

#[cfg(test)]
mod tests {
    use std::{
        cell::RefCell,
        process::{Child, Command, Stdio},
    };

    use super::*;

    /// A program that stays open for a while.
    fn open(program: &Path) -> Child {
        let ping = folders::system().unwrap().join("ping.exe");
        fs::copy(ping, program).unwrap();
        let mut program = Command::new(program);
        let program = program.args(["-n", "60", "127.0.0.1"]);
        program.stdout(Stdio::null()).spawn().unwrap()
    }

    #[test]
    fn the_copy_goes_now_or_when_windows_restarts() {
        let folder = tempfile::tempdir().unwrap();
        let program = folder.path().join("ackwatch.exe");
        let old = install::aside(&program);
        let later = RefCell::new(Vec::new());
        let discard = || {
            discard(&program, |path| {
                later.borrow_mut().push(path.to_path_buf());
                Ok(())
            })
        };
        assert_eq!(discard().unwrap(), None, "it was never installed");
        fs::write(&program, "").unwrap();
        fs::write(&old, "").unwrap();
        assert_eq!(discard().unwrap(), None);
        assert!(!program.exists() && !old.exists() && later.borrow().is_empty());

        let mut running = open(&program);
        let waiting = discard();
        let (there, aside) = (program.exists(), old.exists());
        running.kill().unwrap();
        running.wait().unwrap();
        assert_eq!(waiting.unwrap().as_ref(), Some(&old));
        assert!(!there && aside);
        assert_eq!(*later.borrow(), [old]);
    }

    #[test]
    fn everything_in_the_folder_goes_but_what_is_open() {
        let base = tempfile::tempdir().unwrap();
        let folder = base.path().join("Ackwatch");
        let fill = || {
            fs::create_dir_all(folder.join("history")).unwrap();
            fs::write(folder.join("history").join("20816.json"), "").unwrap();
            fs::write(folder.join("usage.json"), "").unwrap();
        };
        fs::write(base.path().join("not ours.txt"), "").unwrap();
        empty(&folder, &[]).unwrap(); // there was none
        fill();
        empty(&folder, &[]).unwrap();
        assert!(!folder.exists());

        fill();
        let own = folder.join("ackwatch.exe");
        fs::write(&own, "").unwrap();
        empty(&folder, &[folder.join("ACKWATCH.exe")]).unwrap();
        let left: Vec<_> = fs::read_dir(&folder).unwrap().flatten().collect();
        assert_eq!(left.len(), 1);
        assert!(own.exists() && base.path().join("not ours.txt").exists());
    }

    /// Whoever put a link in the folder does not lose what it leads to.
    #[test]
    fn what_a_link_leads_to_is_not_deleted() {
        let base = tempfile::tempdir().unwrap();
        let [folder, other] = ["Ackwatch", "other"].map(|name| base.path().join(name));
        fs::create_dir_all(&folder).unwrap();
        fs::create_dir_all(&other).unwrap();
        fs::write(other.join("photo.jpg"), "").unwrap();
        let made = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .args([folder.join("link"), other.clone()])
            .output()
            .unwrap();
        assert!(made.status.success());
        let _ = empty(&folder, &[]);
        assert!(other.join("photo.jpg").exists());
    }
}
