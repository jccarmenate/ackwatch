//! Ackwatch in Program Files: from there Windows opens it as administrator, and there the decisions
//! are saved. In a user folder, any program of theirs could change them.

use std::{
    fs,
    io::{self, Write},
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
};

use controller_engine::{disk::replace, firewall::Rules, usage::Usage};
use serde::{Serialize, de::DeserializeOwned};
use windows::Win32::System::Threading::CREATE_NO_WINDOW;

use crate::folders;

pub const TASK: &str = "Ackwatch";
/// Without opening the main window.
pub const BACKGROUND: &str = "--fondo";

pub fn folder() -> io::Result<PathBuf> {
    Ok(folders::own(&folders::program_files()?))
}

/// With nothing saved, the defaults. What cannot be understood is set aside and gives an error.
pub fn load() -> io::Result<Rules> {
    load_from(&folder()?.join("decisiones.json"))
}

fn load_from(file: &Path) -> io::Result<Rules> {
    let copy = file.with_extension("copia");
    match read(file) {
        Ok(rules) if file.exists() => Ok(rules),
        Ok(_) => read(&copy),
        Err(error) if copy.exists() => read(&copy).map_err(|_| error),
        Err(error) => Err(error),
    }
}

pub fn save(rules: &Rules) -> io::Result<()> {
    save_to(&folder()?.join("decisiones.json"), rules)
}

/// Twice: without them, either nothing connects or everything does.
fn save_to(file: &Path, rules: &Rules) -> io::Result<()> {
    write(file, rules)?;
    let _ = write(&file.with_extension("copia"), rules); // the good one is already in place
    Ok(())
}

/// What each application has used. The same way.
pub fn load_usage() -> io::Result<Usage> {
    read(&folder()?.join("usage.json"))
}

pub fn save_usage(usage: &Usage) -> io::Result<()> {
    write(&folder()?.join("usage.json"), usage)
}

fn write(file: &Path, value: &impl Serialize) -> io::Result<()> {
    if let Some(folder) = file.parent() {
        fs::create_dir_all(folder)?;
    }
    let text = serde_json::to_vec_pretty(value)?;
    replace(file, |new| new.write_all(&text))
}

pub fn read<T: Default + DeserializeOwned>(file: &Path) -> io::Result<T> {
    let text = match fs::read(file) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(T::default()),
        read => read?,
    };
    serde_json::from_slice(&text).map_err(|error| {
        let _ = fs::rename(file, file.with_extension("dañado"));
        // One cut short would otherwise be another kind of error.
        io::Error::new(io::ErrorKind::InvalidData, error)
    })
}

/// Copies this program there. Where it is.
pub fn copy() -> io::Result<PathBuf> {
    let folder = folder()?;
    fs::create_dir_all(&folder)?;
    let program = folder.join("ackwatch.exe");
    let own = folders::real(&std::env::current_exe()?);
    // Even if opened with different capitals: setting itself aside would leave no copy.
    if !same(&own, &program) {
        put(&mut fs::File::open(own)?, &program)?;
    }
    Ok(program)
}

/// Where the one there was is left when it is replaced: while it is open it cannot be deleted.
pub fn aside(program: &Path) -> PathBuf {
    program.with_extension("viejo")
}

/// Either the new one ends up in its place or the one there was.
pub fn put(own: &mut impl io::Read, program: &Path) -> io::Result<()> {
    let old = aside(program);
    let mut moved = false;
    let done = replace(program, |new| {
        io::copy(own, new)?;
        // One that is open cannot be replaced, but it can be set aside.
        let _ = fs::remove_file(&old);
        moved = fs::rename(program, &old).is_ok();
        Ok(())
    });
    if done.is_err() && moved {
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
    let made = schtasks(&["/Create", "/F", "/TN", task, "/XML"], Some(&file)).map(drop);
    let _ = fs::remove_file(&file);
    made
}

pub fn disable(task: &str) -> io::Result<()> {
    match exists(task) {
        true => schtasks(&["/Delete", "/F", "/TN", task], None).map(drop),
        false => Ok(()),
    }
}

/// Whether it is there and opens this program: another one may have a task called the same.
pub fn exists(task: &str) -> bool {
    schtasks(&["/Query", "/XML", "/TN", task], None).is_ok_and(|xml| opens_ours(&xml))
}

fn opens_ours(xml: &str) -> bool {
    let xml = xml.to_lowercase();
    ["ackwatch.exe", folders::PROGRAM_BEFORE]
        .iter()
        .any(|program| xml.contains(program))
}

/// `false` if one is missing.
pub(crate) fn same(one: &Path, other: &Path) -> bool {
    let real = |path| fs::canonicalize(path).ok();
    real(one).is_some_and(|one| real(other) == Some(one))
}

/// What it says.
fn schtasks(arguments: &[&str], file: Option<&Path>) -> io::Result<String> {
    let output = Command::new(folders::system()?.join("schtasks.exe"))
        .args(arguments)
        .args(file)
        .creation_flags(CREATE_NO_WINDOW.0)
        .output()?;
    match output.status.success() {
        true => Ok(String::from_utf8_lossy(&output.stdout).into()),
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
        let xml = xml(Path::new(r"C:\Tom & Jerry\ackwatch.exe"));
        let command = r#"<Command>"C:\Tom &amp; Jerry\ackwatch.exe"</Command>"#;
        assert!(xml.contains(command), "{xml}");
        assert!(xml.contains("<Arguments>--fondo</Arguments>"));
        assert!(opens_ours(&xml));
        assert!(opens_ours(r"<Command>C:\x\Net-Controller.exe</Command>"));
        assert!(!opens_ours(r"<Command>C:\x\other.exe</Command>"));
    }

    #[test]
    fn the_same_program_is_known_however_it_is_written() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("Ackwatch.exe");
        let other = folder.path().join("ackwatch.EXE");
        assert!(!same(&file, &other), "not there yet");
        fs::write(&file, "").unwrap();
        assert!(same(&file, &other));
        assert!(!same(&file, folder.path()));
    }

    #[test]
    fn if_it_cannot_be_replaced_the_one_there_was_stays() {
        let folder = tempfile::tempdir().unwrap();
        let program = folder.path().join("ackwatch.exe");
        let own = folder.path().join("new.exe");
        fs::write(&program, "old").unwrap();
        let mut unreadable = fs::File::create(&own).unwrap();
        assert!(put(&mut unreadable, &program).is_err());
        assert_eq!(fs::read(&program).unwrap(), b"old");
        assert_eq!(fs::read_dir(folder.path()).unwrap().count(), 2);
        put(&mut &b"new"[..], &program).unwrap();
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
        let error = read::<Rules>(&file).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(!file.exists() && folder.path().join("decisiones.dañado").exists());
    }

    #[test]
    fn decisions_survive_a_broken_or_missing_file() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("decisiones.json");
        assert_eq!(load_from(&file).unwrap(), Rules::default());
        let mut rules = Rules::default();
        for path in [r"C:\a.exe", r"C:\b.exe"] {
            rules.decide(path, Decision::Allow, None);
            save_to(&file, &rules).unwrap();
        }
        fs::write(&file, "{\"on\": tr").unwrap();
        assert_eq!(load_from(&file).unwrap(), rules);
        assert!(!file.exists());
        assert_eq!(load_from(&file).unwrap(), rules);
        // With neither, it has to be said.
        fs::write(&file, "").unwrap();
        fs::write(file.with_extension("copia"), "").unwrap();
        assert!(load_from(&file).is_err());
    }
}
