//! Who answers the window: an engine of its own or, if it is installed, the Windows service.

use std::{
    io,
    sync::mpsc::{Receiver, TryRecvError, channel},
    thread,
    time::{Duration, Instant},
};

use controller_engine::Engine;
use controller_protocol::{CaptureCommand, Command, ErrorCode, Event, PROTOCOL_VERSION};
use controller_win::{WindowsSource, pipe::Client, service};

const PATIENCE: Duration = Duration::from_secs(2);
/// An export may be a whole year.
const LONG_PATIENCE: Duration = Duration::from_secs(60);
const RETRY: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    /// Not installed, or not for this account: the window counts by itself.
    Off,
    On,
    /// Installed, but it does not answer.
    Silent,
    /// Of another version of the program.
    Other,
    /// Being installed or removed.
    Moving,
}

/// What came of looking for it.
pub enum Found {
    Nothing,
    Silent,
    Other,
    Here(Client),
}

pub struct Link {
    /// The one that measures, without a service.
    own: Option<Engine>,
    /// With a service, the one for what it does not do. Only if it is needed.
    looks: Option<Engine>,
    client: Option<Client>,
    service: Service,
    /// Looking for the service takes time, and installing it more. With what came of the change.
    work: Option<Receiver<(Option<io::Result<()>>, Found)>>,
    retry: Instant,
    find: fn() -> Found,
    measure: fn() -> Engine,
}

impl Link {
    pub fn new(find: fn() -> Found, measure: fn() -> Engine) -> Self {
        let mut link = Self {
            own: None,
            looks: None,
            client: None,
            service: Service::Silent,
            work: None,
            retry: Instant::now(),
            find,
            measure,
        };
        link.settle(find());
        link
    }

    pub fn service(&self) -> Service {
        self.service
    }

    pub fn ask(&mut self, command: Command) -> Vec<Event> {
        if let Some(engine) = &mut self.own {
            return engine.handle(command);
        }
        if service::leaves_out(&command) {
            let looks = || Engine::with_monitor(Box::new(WindowsSource::only_looking()));
            return self.looks.get_or_insert_with(looks).handle(command);
        }
        let patience = match command {
            Command::ExportCsv { .. } => LONG_PATIENCE,
            _ => PATIENCE,
        };
        if let Some(client) = &self.client {
            if let Some(events) = client.ask(command, patience) {
                return events;
            }
            self.settle(Found::Silent);
        }
        vec![Event::Error {
            code: ErrorCode::Unavailable,
            message: "the service does not answer".into(),
        }]
    }

    /// What only makes sense while somebody looks at it.
    pub fn rest(&mut self) {
        if let Some(engine) = self.own.as_mut().or(self.looks.as_mut()) {
            engine.handle(Command::Capture(CaptureCommand::Stop));
            engine.handle(Command::StopTrace);
        }
    }

    /// Installs, updates or removes it. This window stops counting first: only one can measure, and
    /// what it has must be saved.
    pub fn change(&mut self, change: fn() -> io::Result<()>) {
        (self.own, self.looks, self.client) = (None, None, None);
        self.service = Service::Moving;
        self.start(Some(change));
    }

    /// To be called often. What came of the last change, when it ends.
    pub fn turn(&mut self) -> Option<io::Result<()>> {
        let Some(work) = &self.work else {
            let lost = matches!(self.service, Service::Silent | Service::Other);
            if lost && Instant::now() >= self.retry {
                self.start(None);
            }
            return None;
        };
        let (done, found) = match work.try_recv() {
            Err(TryRecvError::Empty) => return None,
            Err(TryRecvError::Disconnected) => (None, Found::Silent),
            Ok(ended) => ended,
        };
        self.work = None;
        self.settle(found);
        done
    }

    fn start(&mut self, change: Option<fn() -> io::Result<()>>) {
        let (tell, work) = channel();
        let find = self.find;
        thread::spawn(move || {
            let done = change.map(|change| change());
            let _ = tell.send((done, find()));
        });
        self.work = Some(work);
    }

    fn settle(&mut self, found: Found) {
        self.client = None;
        self.retry = Instant::now() + RETRY;
        self.service = match found {
            Found::Nothing => {
                self.looks = None;
                self.own.get_or_insert_with(self.measure);
                Service::Off
            }
            Found::Silent => Service::Silent,
            Found::Other => Service::Other,
            Found::Here(client) => {
                self.client = Some(client);
                Service::On
            }
        };
    }
}

pub fn find() -> Found {
    look(service::PIPE, service::process())
}

fn look(pipe: &str, process: io::Result<Option<u32>>) -> Found {
    let process = match process {
        Ok(None) => return Found::Nothing,
        Ok(Some(process)) if process != 0 => process,
        _ => return Found::Silent,
    };
    let client = match Client::open(pipe, process) {
        Ok(client) => client,
        // Another account turned it on: for this one it is as if it were not there.
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return Found::Nothing,
        Err(_) => return Found::Silent,
    };
    let hello = Command::Hello {
        protocol: PROTOCOL_VERSION,
    };
    let answer = client.ask(hello, PATIENCE);
    match answer.as_deref() {
        Some([Event::Welcome { engine_version, .. }])
            if engine_version == env!("CARGO_PKG_VERSION") =>
        {
            Found::Here(client)
        }
        Some([Event::Welcome { .. } | Event::Error { .. }]) => Found::Other,
        _ => Found::Silent,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use controller_win::pipe;

    use super::*;

    const ANYONE: &str = "D:P(A;;GA;;;WD)";

    fn name(test: &str) -> String {
        format!("net-controller-link-{test}-{}", std::process::id())
    }

    fn here(test: &str) -> Found {
        look(&name(test), Ok(Some(std::process::id())))
    }

    fn serve(test: &str, version: &'static str, slow: bool) {
        let answer = move |_, command| match command {
            Command::Hello { protocol } => vec![Event::Welcome {
                protocol,
                engine_version: version.into(),
            }],
            _ => {
                thread::sleep(Duration::from_secs(if slow { 60 } else { 0 }));
                vec![Event::Exported { rows: 7 }]
            }
        };
        pipe::serve(&name(test), ANYONE, 4, answer).unwrap();
    }

    fn unavailable(events: &[Event]) -> bool {
        let code = ErrorCode::Unavailable;
        matches!(events, [Event::Error { code: is, .. }] if *is == code)
    }

    /// Until the thread that looks for it ends.
    fn wait(link: &mut Link) -> Option<io::Result<()>> {
        let start = Instant::now();
        loop {
            let done = link.turn();
            if link.work.is_none() {
                return done;
            }
            assert!(start.elapsed() < Duration::from_secs(10));
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn without_a_service_the_window_counts_by_itself() {
        let link = Link::new(|| look("nobody", Ok(None)), Engine::new);
        assert_eq!(link.service(), Service::Off);
        assert!(link.own.is_some());
    }

    #[test]
    fn with_a_service_it_only_does_what_the_service_does_not() {
        serve("both", env!("CARGO_PKG_VERSION"), false);
        let mut link = Link::new(|| here("both"), || panic!("only one can measure"));
        assert_eq!(link.service(), Service::On);
        assert_eq!(
            link.ask(Command::MonitorStatus),
            [Event::Exported { rows: 7 }]
        );
        assert!(link.looks.is_none(), "not until it is needed");
        let events = link.ask(Command::CaptureStatus);
        assert!(matches!(events[..], [Event::Capture(_)]));
        assert!(link.looks.is_some());
    }

    #[test]
    fn one_that_does_not_answer_is_said_and_looked_for_again() {
        assert!(matches!(look("x", Ok(Some(0))), Found::Silent), "stopped");
        assert!(matches!(look("x", Ok(Some(1))), Found::Silent), "no pipe");
        serve("slow", env!("CARGO_PKG_VERSION"), true);
        let mut link = Link::new(|| here("slow"), || panic!("only one can measure"));
        assert!(unavailable(&link.ask(Command::MonitorStatus)));
        assert_eq!(link.service(), Service::Silent);
        // It does not wait again.
        let start = Instant::now();
        assert!(unavailable(&link.ask(Command::MonitorStatus)));
        assert!(start.elapsed() < Duration::from_millis(500));
        link.retry = Instant::now();
        assert!(link.turn().is_none() && link.work.is_some());
        assert!(wait(&mut link).is_none());
        assert_eq!(link.service(), Service::On);
    }

    #[test]
    fn one_of_another_version_is_not_used() {
        serve("other", "0.0.1", false);
        let mut link = Link::new(|| here("other"), || panic!("only one can measure"));
        assert_eq!(link.service(), Service::Other);
        assert!(unavailable(&link.ask(Command::MonitorStatus)));
    }

    #[test]
    fn if_it_cannot_be_installed_the_window_goes_on_counting() {
        static MEASURING: AtomicU32 = AtomicU32::new(0);
        let measure = || {
            MEASURING.fetch_add(1, Ordering::Relaxed);
            Engine::new()
        };
        let mut link = Link::new(|| look("nobody", Ok(None)), measure);
        link.change(|| Err(io::Error::other("no")));
        assert!(link.own.is_none());
        assert_eq!(link.service(), Service::Moving);
        assert!(unavailable(&link.ask(Command::MonitorStatus)));
        let done = wait(&mut link).expect("what came of it");
        assert_eq!(done.unwrap_err().to_string(), "no");
        assert_eq!(link.service(), Service::Off);
        assert_eq!(MEASURING.load(Ordering::Relaxed), 2);
    }
}
