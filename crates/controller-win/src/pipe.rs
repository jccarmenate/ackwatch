//! The channel between the window and the service: a named pipe with the protocol's messages, each
//! one its length and its JSON.

use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle},
    },
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

use controller_protocol::{Command, ErrorCode, Event};
use serde::{Serialize, de::DeserializeOwned};
use windows::{
    Win32::{
        Foundation::{ERROR_PIPE_CONNECTED, HANDLE},
        Storage::FileSystem::{
            FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAGS_AND_ATTRIBUTES, PIPE_ACCESS_DUPLEX,
            SECURITY_IDENTIFICATION,
        },
        System::Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeServerProcessId,
            PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
        },
    },
    core::HSTRING,
};

use crate::security;

/// The longest message of a client. The largest it needs, its own firewall rules, is far shorter.
const LONGEST: u32 = 1 << 20;
const BUFFER: u32 = 64 << 10;

fn path(name: &str) -> String {
    format!(r"\\.\pipe\{name}")
}

/// Answers as many clients at once as `places`, until the process ends: that way nobody else can
/// ever take the name. It fails if somebody already has it. `answer` is told whether the client has
/// administrator, and those without it can only take half of the places.
pub fn serve(
    name: &str,
    rules: &str,
    places: u32,
    answer: impl Fn(bool, Command) -> Vec<Event> + Send + Sync + 'static,
) -> io::Result<()> {
    let name = HSTRING::from(path(name));
    let create = |first| {
        let first = match first {
            true => FILE_FLAG_FIRST_PIPE_INSTANCE,
            false => FILE_FLAGS_AND_ATTRIBUTES(0),
        };
        security::with(rules, |security| {
            // SAFETY: the name and the permissions live during the call, and the handle is ours.
            unsafe {
                let pipe = CreateNamedPipeW(
                    &name,
                    PIPE_ACCESS_DUPLEX | first,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    places,
                    BUFFER,
                    BUFFER,
                    0,
                    Some(security),
                );
                match pipe.is_invalid() {
                    true => Err(io::Error::last_os_error()),
                    false => Ok(File::from_raw_handle(pipe.0)),
                }
            }
        })?
    };
    // All of them before answering anyone: either it works or it says why.
    let pipes: Vec<_> = (0..places)
        .map(|n| create(n == 0))
        .collect::<io::Result<_>>()?;
    let shared = Arc::new((answer, AtomicU32::new(0)));
    for mut pipe in pipes {
        let shared = shared.clone();
        thread::spawn(move || {
            let (answer, ordinary) = &*shared;
            loop {
                let handle = HANDLE(pipe.as_raw_handle());
                // SAFETY: `pipe` is not closed until the thread ends.
                let come = unsafe { ConnectNamedPipe(handle, None) };
                let there = ERROR_PIPE_CONNECTED.to_hresult();
                // It is asked before listening: one that says nothing also takes a place.
                match security::is_administrator(handle) {
                    _ if come.is_err_and(|error| error.code() != there) => {
                        thread::sleep(Duration::from_millis(100)); // it left before being answered
                    }
                    // They end when the client leaves or says something that cannot be followed.
                    Ok(true) => drop(talk(&mut pipe, |command| answer(true, command))),
                    Ok(false) => {
                        if ordinary.fetch_add(1, Ordering::Relaxed) < places / 2 {
                            let _ = talk(&mut pipe, |command| answer(false, command));
                        }
                        ordinary.fetch_sub(1, Ordering::Relaxed);
                    }
                    Err(_) => {}
                }
                // SAFETY: the same.
                let _ = unsafe { DisconnectNamedPipe(handle) };
            }
        });
    }
    Ok(())
}

fn talk(pipe: &mut File, answer: impl Fn(Command) -> Vec<Event>) -> io::Result<()> {
    let mut greeted = false;
    loop {
        let events = match serde_json::from_slice(&read(pipe, LONGEST)?) {
            Ok(command) => {
                let hello = matches!(command, Command::Hello { .. });
                if !hello && !greeted {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let events = answer(command);
                greeted |= hello && matches!(events[..], [Event::Welcome { .. }]);
                events
            }
            Err(error) => vec![Event::Error {
                code: ErrorCode::BadRequest,
                message: error.to_string(),
            }],
        };
        send(pipe, &events)?;
    }
}

fn read(pipe: &mut File, longest: u32) -> io::Result<Vec<u8>> {
    let mut length = [0; 4];
    pipe.read_exact(&mut length)?;
    let length = u32::from_le_bytes(length);
    if length > longest {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // It grows as it arrives: a length is only what the other side says.
    let mut message = Vec::new();
    pipe.take(length.into()).read_to_end(&mut message)?;
    match message.len() == length as usize {
        true => Ok(message),
        false => Err(io::ErrorKind::UnexpectedEof.into()),
    }
}

fn send(pipe: &mut File, value: &impl Serialize) -> io::Result<()> {
    let mut message = vec![0; 4];
    serde_json::to_writer(&mut message, value)?;
    let length = u32::try_from(message.len() - 4).map_err(io::Error::other)?;
    message[..4].copy_from_slice(&length.to_le_bytes());
    pipe.write_all(&message)
}

/// The window's side. It is on its own thread because the other side may stop answering.
pub struct Client {
    ask: mpsc::Sender<Command>,
    answers: mpsc::Receiver<Vec<Event>>,
}

impl Client {
    /// `server` is the process that has to be on the other side: anyone can create a pipe with
    /// this name while the service is stopped.
    pub fn open(name: &str, server: u32) -> io::Result<Self> {
        let mut pipe = connect(name)?;
        let mut pid = 0;
        // SAFETY: `pipe` is open and `pid` lives during the call.
        unsafe { GetNamedPipeServerProcessId(HANDLE(pipe.as_raw_handle()), &mut pid)? };
        if pid != server {
            return Err(io::Error::other("it is not the service"));
        }
        let (ask, asked) = mpsc::channel::<Command>();
        let (tell, answers) = mpsc::channel();
        thread::spawn(move || {
            for command in asked {
                let Ok(events) = exchange(&mut pipe, &command) else {
                    break;
                };
                if tell.send(events).is_err() {
                    break;
                }
            }
        });
        Ok(Self { ask, answers })
    }

    /// `None`: it has left, or takes too long. Then this client is no longer useful, because the
    /// answer may still arrive.
    pub fn ask(&self, command: Command, patience: Duration) -> Option<Vec<Event>> {
        self.ask.send(command).ok()?;
        self.answers.recv_timeout(patience).ok()
    }
}

fn connect(name: &str) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        // Whoever answers can know who we are, not act in our name.
        .security_qos_flags(SECURITY_IDENTIFICATION.0)
        .open(path(name))
}

fn exchange<T: DeserializeOwned>(pipe: &mut File, command: &Command) -> io::Result<T> {
    send(pipe, command)?;
    Ok(serde_json::from_slice(&read(pipe, u32::MAX)?)?)
}

#[cfg(test)]
mod tests {
    use controller_protocol::PROTOCOL_VERSION;

    use super::*;

    const ANYONE: &str = "D:P(A;;GA;;;WD)";
    const SOON: Duration = Duration::from_secs(5);

    fn name(test: &str) -> String {
        format!("net-controller-test-{test}-{}", std::process::id())
    }

    fn hello() -> Command {
        Command::Hello {
            protocol: PROTOCOL_VERSION,
        }
    }

    /// Answers with the port it is asked about.
    fn echo(_: bool, command: Command) -> Vec<Event> {
        match command {
            Command::Hello { protocol } => vec![Event::Welcome {
                protocol,
                engine_version: String::new(),
            }],
            Command::PortCheck { port } => vec![Event::Exported { rows: port.into() }],
            _ => {
                thread::sleep(Duration::from_secs(30));
                Vec::new()
            }
        }
    }

    fn check(client: &Client, port: u16) {
        let answer = client.ask(Command::PortCheck { port }, SOON);
        assert_eq!(answer, Some(vec![Event::Exported { rows: port.into() }]));
    }

    #[test]
    fn several_clients_ask_at_once_and_the_places_are_used_again() {
        let name = name("several");
        serve(&name, ANYONE, 4, echo).unwrap();
        for _ in 0..5 {
            let open = || {
                // The place of the one that has just left takes a moment.
                let client = (0..100).find_map(|_| {
                    thread::sleep(Duration::from_millis(10));
                    let client = Client::open(&name, std::process::id()).ok()?;
                    client.ask(hello(), SOON).map(|_| client)
                });
                client.expect("a free place")
            };
            let (one, other) = (open(), open());
            check(&one, 1);
            check(&other, 2);
            check(&one, 3);
            // The others are for those with administrator.
            if !crate::etw::is_elevated() {
                let third = Client::open(&name, std::process::id());
                let told = third.ok().and_then(|client| client.ask(hello(), SOON));
                assert_eq!(told, None);
            }
        }
    }

    #[test]
    fn what_cannot_be_understood_does_not_stop_it() {
        let name = name("nonsense");
        serve(&name, ANYONE, 8, echo).unwrap();
        let open = || {
            let tries = (0..100).find_map(|_| {
                thread::sleep(Duration::from_millis(10));
                connect(&name).ok()
            });
            tries.expect("a free place")
        };
        // The first thing is saying hello.
        let port = exchange::<Vec<Event>>(&mut open(), &Command::PortCheck { port: 4 });
        assert!(port.is_err());
        let mut pipe = open();
        exchange::<Vec<Event>>(&mut pipe, &hello()).unwrap();
        pipe.write_all(b"\x04\0\0\0nope").unwrap();
        let events: Vec<Event> =
            serde_json::from_slice(&read(&mut pipe, LONGEST).unwrap()).unwrap();
        let bad = ErrorCode::BadRequest;
        assert!(matches!(&events[..], [Event::Error { code, .. }] if *code == bad));
        // The same client can go on.
        let port = exchange::<Vec<Event>>(&mut pipe, &Command::PortCheck { port: 5 }).unwrap();
        assert_eq!(port, [Event::Exported { rows: 5 }]);
        drop(pipe);
        // Half a message.
        open().write_all(b"\x40\0\0\0{\"cmd\"").unwrap();
        // Too long: it hangs up without reading it.
        let mut pipe = open();
        pipe.write_all(&(2 * LONGEST).to_le_bytes()).unwrap();
        assert!(read(&mut pipe, LONGEST).is_err());
        drop(pipe);
        assert!(exchange::<Vec<Event>>(&mut open(), &hello()).is_ok());
    }

    #[test]
    fn it_does_not_wait_forever() {
        let name = name("slow");
        serve(&name, ANYONE, 2, echo).unwrap();
        let client = Client::open(&name, std::process::id()).unwrap();
        assert!(client.ask(hello(), SOON).is_some());
        let start = std::time::Instant::now();
        let answer = client.ask(Command::MonitorStatus, Duration::from_millis(200));
        assert_eq!(answer, None);
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn it_knows_whether_the_client_has_administrator() {
        let name = name("who");
        serve(&name, ANYONE, 2, |administrator, _| {
            vec![Event::Exported {
                rows: administrator.into(),
            }]
        })
        .unwrap();
        let client = Client::open(&name, std::process::id()).unwrap();
        let rows = crate::etw::is_elevated().into();
        let told = client.ask(hello(), SOON);
        assert_eq!(told, Some(vec![Event::Exported { rows }]));
    }

    #[test]
    fn only_who_is_on_the_list_comes_in() {
        let name = name("closed");
        serve(&name, "D:P(A;;GA;;;SY)", 1, echo).unwrap();
        let error = Client::open(&name, std::process::id()).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn another_program_cannot_pass_for_the_service() {
        let name = name("false");
        serve(&name, ANYONE, 2, echo).unwrap();
        assert!(Client::open(&name, std::process::id() + 1).is_err());
        // Nor get there first without being noticed.
        assert!(serve(&name, ANYONE, 2, echo).is_err());
    }
}
