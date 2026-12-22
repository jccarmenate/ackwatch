use std::sync::{Mutex, PoisonError};

use tauri::State;
use vigia_engine::Engine;
use vigia_protocol::{Command, Event};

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
        .manage(Mutex::new(Engine::new()))
        .invoke_handler(tauri::generate_handler![engine_command])
        .run(tauri::generate_context!())
        .expect("no se pudo iniciar la aplicación");
}
