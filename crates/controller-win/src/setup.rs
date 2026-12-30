//! Ackwatch as one of the installed applications of Windows: this same program puts itself in Program
//! Files, says so in the list of applications and leaves its shortcuts. `remove` undoes it.

use std::{
    env, fs,
    io::{self, ErrorKind},
    path::{Path, PathBuf},
};

use windows::{
    Win32::{
        Foundation::ERROR_FILE_NOT_FOUND,
        System::{
            Com::{CLSCTX_INPROC_SERVER, CoCreateInstance, IPersistFile},
            Registry::{
                HKEY, HKEY_LOCAL_MACHINE, REG_DWORD, REG_SZ, REG_VALUE_TYPE, RegDeleteTreeW,
                RegSetKeyValueW,
            },
        },
        UI::Shell::{IShellLinkW, ShellLink},
    },
    core::{HSTRING, Interface},
};

use crate::{
    archive::gone, folders, inbound::Com, install, proxies::text, service, update::number,
};

/// What Windows opens from its list of applications.
pub const UNINSTALL: &str = "--uninstall";
/// As administrator, and with what was chosen after it.
pub const INSTALL: &str = "--install";
const ENTRY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Ackwatch";
const OPENS: &str = "OpensAtSignIn";
const VERSION: &str = "DisplayVersion";

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Choice {
    /// By itself, when an administrator signs in.
    pub opens: bool,
    /// With a shortcut on the desktop.
    pub desktop: bool,
}

impl Choice {
    /// What is offered.
    pub const FIRST: Self = Self {
        opens: true,
        desktop: false,
    };

    pub fn arguments(self) -> String {
        let mut all = INSTALL.to_string();
        for (chosen, name) in [(self.opens, " --opens"), (self.desktop, " --desktop")] {
            all.push_str(if chosen { name } else { "" });
        }
        all
    }

    pub fn read(arguments: impl Iterator<Item = String>) -> Self {
        let mut choice = Self {
            opens: false,
            desktop: false,
        };
        for argument in arguments {
            choice.opens |= argument == "--opens";
            choice.desktop |= argument == "--desktop";
        }
        choice
    }
}

/// The installed one, seen from another copy.
#[derive(Debug)]
pub struct Installed {
    pub program: PathBuf,
    pub version: String,
    /// This copy would bring it up to date.
    pub older: bool,
}

/// `None` if it is not installed.
fn installed() -> Option<Installed> {
    let program = install::folder().ok()?.join("ackwatch.exe");
    let version = text(HKEY_LOCAL_MACHINE, ENTRY, VERSION)?;
    let older = number(&version) < number(env!("CARGO_PKG_VERSION"));
    program.exists().then_some(Installed {
        program,
        version,
        older,
    })
}

/// `None` too if it is this one.
pub fn elsewhere() -> Option<Installed> {
    let own = env::current_exe().ok()?;
    installed().filter(|there| !install::same(&own, &there.program))
}

/// Whether it opens at sign-in because it was asked for, and not for the firewall. `None` if it is
/// not installed.
pub fn opens() -> Option<bool> {
    installed().map(|_| chosen())
}

fn chosen() -> bool {
    text(HKEY_LOCAL_MACHINE, ENTRY, OPENS).as_deref() == Some("1")
}

/// Puts this copy in its place, over the one there was. Where it is.
pub fn install(choice: Choice) -> io::Result<PathBuf> {
    service::move_from_before()?;
    let program = install::copy()?;
    // First of all what lets it be removed, in case the rest fails.
    register(&program)?;
    let [menu, desktop] = shortcuts()?;
    shortcut(&menu, &program)?;
    if choice.desktop {
        shortcut(&desktop, &program)?;
    }
    // The last: an antivirus may not let it, and it is the only one that the settings can do later.
    open_at_sign_in(choice.opens)?;
    Ok(program)
}

/// After it updates itself, Windows has to say the version that there is now.
pub fn say_version() -> io::Result<()> {
    let own = env::current_exe()?;
    match installed() {
        Some(there) if there.older && install::same(&own, &there.program) => {
            set(VERSION, env!("CARGO_PKG_VERSION"))
        }
        _ => Ok(()),
    }
}

/// The firewall needs it: with it on, it goes on opening.
pub fn open_at_sign_in(on: bool) -> io::Result<()> {
    set(OPENS, if on { "1" } else { "0" })?;
    match on {
        true => install::enable(install::TASK),
        false if install::load().is_ok_and(|rules| rules.on) => Ok(()),
        false => install::disable(install::TASK),
    }
}

/// Without the firewall, it only goes on opening if that was asked for.
pub fn close_without_firewall() -> io::Result<()> {
    match chosen() {
        true => Ok(()),
        false => install::disable(install::TASK),
    }
}

/// Everything but the program.
pub(crate) fn remove() -> io::Result<()> {
    for file in shortcuts()? {
        gone(&file)?;
    }
    // SAFETY: the name lives during the call.
    match unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, &HSTRING::from(ENTRY)) } {
        ERROR_FILE_NOT_FOUND => Ok(()),
        done => Ok(done.ok()?),
    }
}

fn register(program: &Path) -> io::Result<()> {
    let path = program.to_string_lossy();
    for (name, value) in [
        ("DisplayName", "Ackwatch"),
        ("Publisher", "jccarmenate"),
        ("URLInfoAbout", "https://github.com/jccarmenate/ackwatch"),
        ("DisplayIcon", &path),
        ("UninstallString", &format!(r#""{path}" {UNINSTALL}"#)),
        (VERSION, env!("CARGO_PKG_VERSION")),
    ] {
        set(name, value)?;
    }
    // So that Windows only offers to remove it.
    for name in ["NoModify", "NoRepair"] {
        put(
            HKEY_LOCAL_MACHINE,
            ENTRY,
            name,
            REG_DWORD,
            &1_u32.to_le_bytes(),
        )?;
    }
    Ok(())
}

fn set(name: &str, value: &str) -> io::Result<()> {
    let units = value.encode_utf16().chain([0]);
    let bytes: Vec<_> = units.flat_map(u16::to_le_bytes).collect();
    put(HKEY_LOCAL_MACHINE, ENTRY, name, REG_SZ, &bytes)
}

/// The key is made if it is missing.
fn put(root: HKEY, key: &str, name: &str, kind: REG_VALUE_TYPE, value: &[u8]) -> io::Result<()> {
    let (key, name) = (HSTRING::from(key), HSTRING::from(name));
    let (value, size) = (value.as_ptr().cast(), value.len() as u32);
    // SAFETY: Windows reads `size` bytes of the value, which lives during the call like the names.
    unsafe { RegSetKeyValueW(root, &key, &name, kind.0, Some(value), size) }.ok()?;
    Ok(())
}

/// In the Start menu and on the desktop, for all the accounts: whoever gives permission may not be
/// who uses it.
fn shortcuts() -> io::Result<[PathBuf; 2]> {
    Ok(folders::shared()?.map(|folder| folder.join("Ackwatch.lnk")))
}

fn shortcut(file: &Path, program: &Path) -> io::Result<()> {
    let _com = Com::start()?;
    // SAFETY: COM has started, and stays so until the link is dropped. The paths live during the calls.
    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
        link.SetPath(&HSTRING::from(program))?;
        let saved: IPersistFile = link.cast()?;
        saved.Save(&HSTRING::from(file), true)?;
    }
    match fs::exists(file)? {
        true => Ok(()),
        false => Err(ErrorKind::NotFound.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_was_chosen_reaches_the_one_that_installs() {
        for (opens, desktop) in [(false, false), (true, false), (false, true), (true, true)] {
            let choice = Choice { opens, desktop };
            let arguments = choice.arguments();
            let mut arguments = arguments.split(' ').map(String::from);
            assert_eq!(arguments.next().as_deref(), Some(INSTALL));
            assert_eq!(Choice::read(arguments), choice);
        }
    }

    #[test]
    fn a_shortcut_opens_the_program() {
        let folder = tempfile::tempdir().unwrap();
        let program = folder.path().join("Año nuevo.exe");
        fs::write(&program, "").unwrap();
        let file = folder.path().join("Ackwatch.lnk");
        for _ in 0..2 {
            shortcut(&file, &program).unwrap(); // also over the one there was
        }
        let units: Vec<_> = "Año nuevo.exe"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let link = fs::read(&file).unwrap();
        assert!(link.windows(units.len()).any(|part| part == units));
        assert!(shortcut(&folder.path().join("none").join("a.lnk"), &program).is_err());
    }
}
