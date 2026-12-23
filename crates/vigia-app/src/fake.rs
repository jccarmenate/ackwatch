//! Un motor de mentira para las pruebas: responde con los mensajes canónicos del protocolo.

use vigia_protocol::{Command, ErrorCode, Event, ProcessKey, View};

#[derive(Default)]
pub struct Fake {
    pub asked: Vec<Command>,
    /// Lo que se dice en lugar del mensaje canónico.
    pub answers: Vec<Event>,
    /// Con un número, `proceso0`, `proceso1`… en vez de los procesos canónicos.
    pub many: Option<u32>,
    pub unknown_process: bool,
    /// Lo que contesta a cualquier orden del cortafuegos.
    pub refusal: Option<Event>,
}

pub fn canonical() -> Vec<Event> {
    let text = include_str!("../../vigia-protocol/tests/fixtures/messages.json");
    let mut messages: serde_json::Value = serde_json::from_str(text).unwrap();
    serde_json::from_value(messages["events"].take()).unwrap()
}

pub fn key(pid: u32) -> ProcessKey {
    ProcessKey { pid, started_ms: 1 }
}

impl Fake {
    pub fn ask(&mut self, command: Command) -> Vec<Event> {
        self.asked.push(command.clone());
        if self.unknown_process && matches!(command, Command::ProcessDetail { .. }) {
            return vec![Event::Error {
                code: ErrorCode::NotFound,
                message: String::new(),
            }];
        }
        if let (Command::Firewall(_), Some(refusal)) = (&command, &self.refusal) {
            return vec![refusal.clone()];
        }
        let fits = |event: &&Event| match &command {
            Command::FirewallStatus | Command::Firewall(_) => {
                matches!(event, Event::Firewall(_))
            }
            Command::MonitorStatus => matches!(event, Event::MonitorStatus { .. }),
            Command::ProcessDetail { .. } => matches!(event, Event::ProcessDetail { .. }),
            Command::ExportCsv { .. } => matches!(event, Event::Exported { .. }),
            Command::Query(query) => match query.view {
                View::Processes => matches!(event, Event::ProcessRows { .. }),
                View::Connections => matches!(event, Event::ConnectionRows { .. }),
                View::Ports => matches!(event, Event::PortRows { .. }),
                View::Firewall => matches!(event, Event::FirewallRows { .. }),
            },
            _ => false,
        };
        let events = canonical();
        let event = self.answers.iter().chain(&events).find(fits).unwrap();
        vec![match (self.many, &command, event) {
            (Some(count), Command::Query(query), Event::ProcessRows { rows, .. }) => {
                let mut pids: Vec<_> = (0..count).collect();
                if query.sort.is_some_and(|sort| sort.desc) {
                    pids.reverse();
                }
                let shown = pids.into_iter().skip(query.offset as usize);
                let rows = shown.take(query.limit as usize).map(|pid| {
                    let mut row = rows[0].clone();
                    (row.key, row.name) = (key(pid), format!("proceso{pid}"));
                    row
                });
                Event::ProcessRows {
                    total: count,
                    offset: query.offset,
                    rows: rows.collect(),
                }
            }
            _ => event.clone(),
        }]
    }

    pub fn last_query(&self) -> &vigia_protocol::Query {
        let mut latest = self.asked.iter().rev();
        let query = latest.find_map(|command| match command {
            Command::Query(query) => Some(query),
            _ => None,
        });
        query.unwrap()
    }
}
