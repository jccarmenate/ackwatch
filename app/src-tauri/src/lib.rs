use std::sync::{Mutex, PoisonError};

use tauri::{Manager, RunEvent, State};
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

pub fn run() {
    tauri::Builder::default()
        .manage(Mutex::new(Engine::with_monitor(Box::new(
            WindowsSource::new(),
        ))))
        .invoke_handler(tauri::generate_handler![engine_command])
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
