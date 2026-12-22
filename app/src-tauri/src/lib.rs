use std::sync::{Mutex, PoisonError};

use tauri::{AppHandle, Manager, RunEvent, State};
use tauri_plugin_dialog::DialogExt;
use vigia_engine::Engine;
use vigia_protocol::{Command, Event};
use vigia_win::WindowsSource;

// `async` para que abrir una captura grande no congele la ventana.
#[tauri::command(async)]
fn engine_command(cmd: Command, engine: State<'_, Mutex<Engine>>) -> Vec<Event> {
    engine
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .handle(cmd)
}

/// La ruta y el separador que espera Excel en este equipo. `None` si se cancela.
#[tauri::command(async)]
fn pick_csv_path(suggested: String, app: AppHandle) -> Option<(String, char)> {
    let dialog = app.dialog().file().add_filter("CSV", &["csv"]);
    let path = dialog.set_file_name(suggested).blocking_save_file()?;
    let path = path.into_path().ok()?.to_string_lossy().into_owned();
    Some((path, vigia_win::list_separator()))
}

/// Si se acepta el aviso de Windows, esta ventana se cierra; si se cancela, no pasa nada.
#[tauri::command(async)]
fn relaunch_elevated(app: AppHandle) -> Result<(), String> {
    vigia_win::elevation::relaunch().map_err(|error| error.to_string())?;
    app.exit(0);
    Ok(())
}

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(Mutex::new(Engine::with_monitor(Box::new(
            WindowsSource::new(),
        ))))
        .invoke_handler(tauri::generate_handler![
            engine_command,
            pick_csv_path,
            relaunch_elevated
        ])
        .build(tauri::generate_context!())
        .expect("no se pudo iniciar la aplicación")
        .run(|app, event| {
            // Tauri acaba el proceso sin soltar el estado, y la sesión ETW se quedaría abierta.
            if let RunEvent::Exit = event {
                let engine = app.state::<Mutex<Engine>>();
                *engine.lock().unwrap_or_else(PoisonError::into_inner) = Engine::new();
            }
        });
}
