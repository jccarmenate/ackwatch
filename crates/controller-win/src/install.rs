//! Net Controller in Program Files: from there Windows opens it as administrator, and there the decisions
//! are saved. In a user folder, any program of theirs could change them.

use std::{
    fs,
    io::{self, Write},
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
};

use controller_engine::{firewall::Rules, usage::Usage};
use serde::{Serialize, de::DeserializeOwned};
use windows::Win32::System::Threading::CREATE_NO_WINDOW;

use crate::folders;

pub const TASK: &str = "Net Controller";
/// Without opening the main window.
pub const BACKGROUND: &str = "--fondo";

pub fn folder() -> io::Result<PathBuf> {
    Ok(folders::program_files()?.join("Net Controller"))
}

/// With nothing saved, the defaults. What cannot be understood is set aside and gives an error.
pub fn load() -> io::Result<Rules> {
    read(&folder()?.join("decisiones.json"))
}

pub fn save(rules: &Rules) -> io::Result<()> {
    write("decisiones.json", rules)
}

/// What each application has used. The same way.
pub fn load_usage() -> io::Result<Usage> {
    read(&folder()?.join("usage.json"))
}

pub fn save_usage(usage: &Usage) -> io::Result<()> {
    write("usage.json", usage)
}

fn write(name: &str, value: &impl Serialize) -> io::Result<()> {
    let folder = folder()?;
    fs::create_dir_all(&folder)?;
    let text = serde_json::to_vec_pretty(value)?;
    replace(&folder.join(name), |new| new.write_all(&text))
}

pub fn read<T: Default + DeserializeOwned>(file: &Path) -> io::Result<T> {
    let text = match fs::read(file) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(T::default()),
        read => read?,
    };
    serde_json::from_slice(&text).map_err(|error| {
        let _ = fs::rename(file, file.with_extension("dañado"));
        error.into()
    })
}

/// It must never end up half done, not even if the power goes out.
pub fn replace(file: &Path, write: impl FnOnce(&mut fs::File) -> io::Result<()>) -> io::Result<()> {
    let new = file.with_extension("nuevo");
    let written = fs::File::create(&new).and_then(|mut open| {
        write(&mut open)?;
        // Windows may write the change of name before what is inside.
        open.sync_all()
    });
    let done = written.and_then(|()| fs::rename(&new, file));
    if done.is_err() {
        let _ = fs::remove_file(new);
    }
    done
}

/// Copies this program there. Where it is.
pub fn copy() -> io::Result<PathBuf> {
    let folder = folder()?;
    fs::create_dir_all(&folder)?;
    let program = folder.join("net-controller.exe");
    let own = std::env::current_exe()?;
    // Even if opened with different capitals: setting itself aside would leave no copy.
    if !same(&own, &program) {
        put(&own, &program)?;
    }
    Ok(program)
}

/// Either the new one ends up in its place or the one there was.
fn put(own: &Path, program: &Path) -> io::Result<()> {
    let old = program.with_extension("viejo");
    let mut own = fs::File::open(own)?;
    let mut aside = false;
    let done = replace(program, |new| {
        io::copy(&mut own, new)?;
        // One that is open cannot be replaced, but it can be set aside.
        let _ = fs::remove_file(&old);
        aside = fs::rename(program, &old).is_ok();
        Ok(())
    });
    if done.is_err() && aside {
        let _ = fs::rename(old, program);
    }
    done
}

/// Copies this program and has Windows open it at sign-in, as administrator.
pub fn enable(task: &str) -> io::Result<()> {
    let program = copy()?;
    let folder = folder()?;
    let file = folder.join("tarea.xml");
    let units = format!("\u{feff}{}", xml(&program));
    let bytes: Vec<_> = units.encode_utf16().flat_map(u16::to_le_bytes).collect();
    fs::write(&file, bytes)?;
    let made = schtasks(&["/Create", "/F", "/TN", task, "/XML"], Some(&file));
    let _ = fs::remove_file(&file);
    made
}

pub fn disable(task: &str) -> io::Result<()> {
    match schtasks(&["/Query", "/TN", task], None) {
        Ok(()) => schtasks(&["/Delete", "/F", "/TN", task], None),
        Err(_) => Ok(()), // it was not there
    }
}

/// `false` if one is missing.
fn same(one: &Path, other: &Path) -> bool {
    let real = |path| fs::canonicalize(path).ok();
    real(one).is_some_and(|one| real(other) == Some(one))
}

fn schtasks(arguments: &[&str], file: Option<&Path>) -> io::Result<()> {
    let output = Command::new(folders::system()?.join("schtasks.exe"))
        .args(arguments)
        .args(file)
        .creation_flags(CREATE_NO_WINDOW.0)
        .output()?;
    match output.status.success() {
        true => Ok(()),
        false => {
            let why = String::from_utf8_lossy(&output.stderr);
            Err(io::Error::other(why.trim().to_string()))
        }
    }
}

fn xml(program: &Path) -> String {
    let program = program.to_string_lossy();
    let program = program.replace('&', "&amp;").replace('<', "&lt;");
    // S-1-5-32-544: the administrators. Priority 5: normal; the default would be lower.
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>
  <Principals><Principal id="todos">
    <GroupId>S-1-5-32-544</GroupId><RunLevel>HighestAvailable</RunLevel>
  </Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="todos"><Exec>
    <Command>"{program}"</Command><Arguments>{BACKGROUND}</Arguments>
  </Exec></Actions>
</Task>"#
    )
}

#[cfg(test)]
mod tests {
    use controller_protocol::Decision;

    use super::*;

    #[test]
    fn the_task_survives_strange_paths() {
        let xml = xml(Path::new(r"C:\Tom & Jerry\net-controller.exe"));
        let command = r#"<Command>"C:\Tom &amp; Jerry\net-controller.exe"</Command>"#;
        assert!(xml.contains(command), "{xml}");
        assert!(xml.contains("<Arguments>--fondo</Arguments>"));
    }

    #[test]
    fn the_same_program_is_known_however_it_is_written() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("Net-Controller.exe");
        let other = folder.path().join("net-controller.EXE");
        assert!(!same(&file, &other), "not there yet");
        fs::write(&file, "").unwrap();
        assert!(same(&file, &other));
        assert!(!same(&file, folder.path()));
    }

    #[test]
    fn if_it_cannot_be_replaced_the_one_there_was_stays() {
        let folder = tempfile::tempdir().unwrap();
        let program = folder.path().join("net-controller.exe");
        let own = folder.path().join("new.exe");
        fs::write(&program, "old").unwrap();
        assert!(put(&own, &program).is_err(), "there is nothing to copy");
        assert_eq!(fs::read(&program).unwrap(), b"old");
        assert_eq!(fs::read_dir(folder.path()).unwrap().count(), 1);
        fs::write(&own, "new").unwrap();
        put(&own, &program).unwrap();
        assert_eq!(fs::read(&program).unwrap(), b"new");
    }

    #[test]
    fn what_was_saved_is_read_and_what_is_broken_is_kept_apart() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("decisiones.json");
        assert_eq!(read::<Rules>(&file).unwrap(), Rules::default());
        let mut rules = Rules::default();
        rules.decide(r"C:\a.exe", Decision::Allow, None);
        let text = serde_json::to_vec(&rules).unwrap();
        replace(&file, |new| new.write_all(&text)).unwrap();
        assert_eq!(read::<Rules>(&file).unwrap(), rules);
        fs::write(&file, "{\"on\": tr").unwrap();
        assert!(read::<Rules>(&file).is_err());
        assert!(!file.exists() && folder.path().join("decisiones.dañado").exists());
    }
}
