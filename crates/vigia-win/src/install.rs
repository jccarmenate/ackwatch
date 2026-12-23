//! Vigía en Archivos de programa: desde ahí la abre Windows como administrador, y ahí se guardan
//! las decisiones. En una carpeta del usuario, cualquier programa suyo podría cambiarlas.

use std::{
    fs, io,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
};

use vigia_engine::firewall::Rules;
use windows::Win32::System::Threading::CREATE_NO_WINDOW;

use crate::folders;

pub const TASK: &str = "Vigía";
/// Sin abrir la ventana principal.
pub const BACKGROUND: &str = "--fondo";

pub fn folder() -> io::Result<PathBuf> {
    Ok(folders::program_files()?.join("Vigía"))
}

/// Sin nada guardado, las de fábrica. Lo que no se entiende se aparta y da error.
pub fn load() -> io::Result<Rules> {
    read(&folder()?.join("decisiones.json"))
}

pub fn save(rules: &Rules) -> io::Result<()> {
    let folder = folder()?;
    fs::create_dir_all(&folder)?;
    let text = serde_json::to_vec_pretty(rules)?;
    replace(&folder.join("decisiones.json"), |new| fs::write(new, text))
}

fn read(file: &Path) -> io::Result<Rules> {
    let text = match fs::read(file) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Rules::default()),
        read => read?,
    };
    serde_json::from_slice(&text).map_err(|error| {
        let _ = fs::rename(file, file.with_extension("dañado"));
        error.into()
    })
}

/// Que nunca quede a medias.
fn replace(file: &Path, write: impl FnOnce(&Path) -> io::Result<()>) -> io::Result<()> {
    let new = file.with_extension("nuevo");
    write(&new)?;
    fs::rename(new, file)
}

/// Copia este programa y hace que Windows lo abra al iniciar sesión, como administrador.
pub fn enable(task: &str) -> io::Result<()> {
    let folder = folder()?;
    fs::create_dir_all(&folder)?;
    let program = folder.join("vigia.exe");
    let own = std::env::current_exe()?;
    // Aunque se haya abierto con otras mayúsculas: apartarse a sí mismo la dejaría sin copia.
    if !same(&own, &program) {
        // Uno abierto no se puede sustituir, pero sí apartar.
        let old = program.with_extension("viejo");
        let _ = fs::remove_file(&old);
        let _ = fs::rename(&program, &old);
        replace(&program, |new| fs::copy(&own, new).map(drop))?;
    }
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
        Err(_) => Ok(()), // no estaba
    }
}

/// `false` si alguno no está.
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
    // S-1-5-32-544: los administradores. Prioridad 5: la normal; de fábrica sería menor.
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
    use vigia_protocol::Decision;

    use super::*;

    #[test]
    fn the_task_survives_strange_paths() {
        let xml = xml(Path::new(r"C:\Tom & Jerry\vigia.exe"));
        let command = r#"<Command>"C:\Tom &amp; Jerry\vigia.exe"</Command>"#;
        assert!(xml.contains(command), "{xml}");
        assert!(xml.contains("<Arguments>--fondo</Arguments>"));
    }

    #[test]
    fn the_same_program_is_known_however_it_is_written() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("Vigia.exe");
        let other = folder.path().join("vigia.EXE");
        assert!(!same(&file, &other), "aún no está");
        fs::write(&file, "").unwrap();
        assert!(same(&file, &other));
        assert!(!same(&file, folder.path()));
    }

    #[test]
    fn what_was_saved_is_read_and_what_is_broken_is_kept_apart() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("decisiones.json");
        assert_eq!(read(&file).unwrap(), Rules::default());
        let mut rules = Rules::default();
        rules.decide(r"C:\a.exe", Decision::Allow, None);
        let text = serde_json::to_vec(&rules).unwrap();
        replace(&file, |new| fs::write(new, text)).unwrap();
        assert_eq!(read(&file).unwrap(), rules);
        fs::write(&file, "{\"on\": tr").unwrap();
        assert!(read(&file).is_err());
        assert!(!file.exists() && folder.path().join("decisiones.dañado").exists());
    }
}
