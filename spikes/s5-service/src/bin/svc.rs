//! S5: servicio que atiende un named pipe con la lista de acceso que se le indique.
//! uso (lo arranca Windows): svc.exe --sddl <SDDL>
//! Con `--console` al final funciona como programa normal, para probar sin instalarlo.

use std::{ffi::OsString, io, time::Duration};

use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::windows::named_pipe::{NamedPipeServer, ServerOptions},
    sync::mpsc,
};
use windows::{
    Win32::{
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        },
        System::WindowsProgramming::GetUserNameW,
    },
    core::{HSTRING, PWSTR},
};
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};

const NAME: &str = "VigiaSpike";
const PIPE: &str = r"\\.\pipe\vigia-spike";

#[derive(Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum Request {
    Ping { seq: u64 },
    Stream { bytes: usize },
}

#[derive(Serialize)]
#[serde(tag = "evt", rename_all = "snake_case")]
enum Response<'a> {
    Pong { seq: u64, user: &'a str },
    BadRequest { message: String },
}

define_windows_service!(ffi_service_main, service_main);

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().next_back().as_deref() == Some("--console") {
        let (_keep, stop) = mpsc::channel(1);
        return Ok(serve(stop)?);
    }
    Ok(service_dispatcher::start(NAME, ffi_service_main)?)
}

fn service_main(_: Vec<OsString>) {
    // Sin consola ni registro: un fallo se ve en el código de salida del servicio.
    let _ = run_service();
}

fn run_service() -> windows_service::Result<()> {
    let (sender, stop) = mpsc::channel(1);
    let handle = service_control_handler::register(NAME, move |control| match control {
        ServiceControl::Stop => {
            let _ = sender.try_send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    let status = |state, accepted, exit| ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accepted,
        exit_code: ServiceExitCode::Win32(exit),
        checkpoint: 0,
        wait_hint: Duration::ZERO,
        process_id: None,
    };
    handle.set_service_status(status(ServiceState::Running, ServiceControlAccept::STOP, 0))?;
    let exit = match serve(stop) {
        Ok(()) => 0,
        Err(error) => error.raw_os_error().unwrap_or(1) as u32,
    };
    handle.set_service_status(status(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        exit,
    ))
}

/// Descriptor de seguridad del pipe. Vive lo mismo que el proceso, por eso no se libera.
struct Security(SECURITY_ATTRIBUTES);

impl Security {
    fn from_args() -> io::Result<Self> {
        let args: Vec<String> = std::env::args().collect();
        let sddl = args
            .iter()
            .position(|a| a == "--sddl")
            .and_then(|i| args.get(i + 1))
            .ok_or_else(|| io::Error::other("falta --sddl"))?;
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &HSTRING::from(sddl),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )?
        };
        Ok(Self(SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: false.into(),
        }))
    }

    /// La primera instancia falla si otro programa ya ha creado un pipe con este nombre.
    fn create(&mut self, first: bool) -> io::Result<NamedPipeServer> {
        let attributes = (&raw mut self.0).cast();
        unsafe {
            ServerOptions::new()
                .first_pipe_instance(first)
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(PIPE, attributes)
        }
    }
}

fn serve(mut stop: mpsc::Receiver<()>) -> io::Result<()> {
    let mut security = Security::from_args()?;
    tokio::runtime::Runtime::new()?.block_on(async {
        let mut server = security.create(true)?;
        loop {
            tokio::select! {
                connected = server.connect() => connected?,
                _ = stop.recv() => return Ok(()),
            }
            let client = std::mem::replace(&mut server, security.create(false)?);
            tokio::spawn(handle(client));
        }
    })
}

async fn handle(pipe: NamedPipeServer) -> io::Result<()> {
    let user = user_name();
    let mut pipe = BufReader::new(pipe);
    let mut line = String::new();
    // shortcut: sin límite de longitud de línea, el servicio de verdad lo necesita.
    while pipe.read_line(&mut line).await? > 0 {
        let response = match serde_json::from_str(&line) {
            Ok(Request::Ping { seq }) => Response::Pong { seq, user: &user },
            Ok(Request::Stream { bytes }) => {
                let chunk = [0u8; 64 * 1024];
                let mut left = bytes;
                while left > 0 {
                    let size = left.min(chunk.len());
                    pipe.write_all(&chunk[..size]).await?;
                    left -= size;
                }
                line.clear();
                continue;
            }
            Err(error) => Response::BadRequest {
                message: error.to_string(),
            },
        };
        let mut text = serde_json::to_vec(&response)?;
        text.push(b'\n');
        pipe.write_all(&text).await?;
        line.clear();
    }
    Ok(())
}

fn user_name() -> String {
    let mut buffer = [0u16; 257];
    let mut size = buffer.len() as u32;
    match unsafe { GetUserNameW(Some(PWSTR(buffer.as_mut_ptr())), &mut size) } {
        Ok(()) => String::from_utf16_lossy(&buffer[..size as usize - 1]),
        Err(error) => error.to_string(),
    }
}
