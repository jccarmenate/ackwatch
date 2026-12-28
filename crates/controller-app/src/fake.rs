//! A fake engine for the tests: it answers with the protocol's canonical messages.

use controller_protocol::{
    CaptureCommand, Column, Command, ErrorCode, Event, ProcessKey, Traffic, View,
};

#[derive(Default)]
pub struct Fake {
    pub asked: Vec<Command>,
    /// What is said instead of the canonical message.
    pub answers: Vec<Event>,
    /// With a number, `process0`, `process1`… instead of the canonical processes.
    pub many: Option<u32>,
    pub unknown_process: bool,
    /// Nothing has been used and nobody has connected.
    pub no_history: bool,
    /// Saving the packets takes long.
    pub saving: bool,
    /// What it answers when asked for a packet.
    pub no_packet: Option<Event>,
    /// What it answers to any firewall or alert command, to any quota, and to opening or saving packets.
    pub refusal: Option<Event>,
}

pub fn canonical() -> Vec<Event> {
    let text = include_str!("../../controller-protocol/tests/fixtures/messages.json");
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
        if let Command::Query(query) = &command {
            // The engine's own tests say when.
            for (filter, code) in [
                ("país:", ErrorCode::NoField),
                ("pid:abc", ErrorCode::BadValue),
            ] {
                if query.filter == filter {
                    let message = filter.into();
                    return vec![Event::Error { code, message }];
                }
            }
        }
        if let (Command::Packet { .. }, Some(gone)) = (&command, &self.no_packet) {
            return vec![gone.clone()];
        }
        if let (
            Command::Firewall(_)
            | Command::SetQuota { .. }
            | Command::Ignore { .. }
            | Command::KeepHistory { .. }
            | Command::ClearHistory
            | Command::Alerts(_)
            | Command::CloseConnection { .. }
            | Command::Capture(CaptureCommand::Open { .. })
            | Command::SaveCapture { .. }
            | Command::CaptureSaved,
            Some(refusal),
        ) = (&command, &self.refusal)
        {
            return vec![refusal.clone()];
        }
        let fits = |event: &&Event| match &command {
            Command::FirewallStatus | Command::Firewall(_) => {
                matches!(event, Event::Firewall(_))
            }
            Command::QuotaStatus
            | Command::SetQuota { .. }
            | Command::QuotaSeen { .. }
            | Command::Ignore { .. }
            | Command::KeepHistory { .. }
            | Command::ClearHistory => {
                matches!(event, Event::QuotaStatus { .. })
            }
            Command::AlertStatus | Command::Alerts(_) => matches!(event, Event::Alerts(_)),
            Command::Places | Command::UpdatePlaces | Command::KeepListed { .. } => {
                matches!(event, Event::Places { .. })
            }
            Command::Network
            | Command::ProxyFor { .. }
            | Command::FindProxies
            | Command::CheckNetwork
            | Command::Trace { .. }
            | Command::StopTrace
            | Command::FindWifi => matches!(event, Event::Network(_)),
            Command::CloseConnection { .. } => matches!(event, Event::ConnectionClosed),
            Command::PortCheck { .. } => matches!(event, Event::PortCheck { .. }),
            Command::CaptureStatus | Command::Capture(_) => matches!(event, Event::Capture(_)),
            Command::Packet { .. } => matches!(event, Event::Packet { .. }),
            Command::Timeline(_) => matches!(event, Event::Timeline { .. }),
            Command::Next { .. } => matches!(event, Event::Next { .. }),
            Command::Conversation { .. } => matches!(event, Event::Conversation { .. }),
            Command::SaveCapture { .. } | Command::CaptureSaved => match self.saving {
                true => matches!(event, Event::Saving),
                false => matches!(event, Event::Exported { .. }),
            },
            Command::MonitorStatus => matches!(event, Event::MonitorStatus { .. }),
            Command::ProcessDetail { .. } => matches!(event, Event::ProcessDetail { .. }),
            Command::ExportCsv { .. } => matches!(event, Event::Csv { .. }),
            Command::Query(query) => match query.view {
                View::Processes => matches!(event, Event::ProcessRows { .. }),
                View::Connections => matches!(event, Event::ConnectionRows { .. }),
                View::Ports => matches!(event, Event::PortRows { .. }),
                View::Packets => match query.traffic {
                    None | Some(Traffic::Conversation(_)) => {
                        matches!(event, Event::PacketRows { .. })
                    }
                    Some(_) => matches!(event, Event::TrafficRows { .. }),
                },
                View::Usage => matches!(event, Event::UsageRows { .. }),
                View::History => matches!(event, Event::HistoryRows { .. }),
                View::Firewall => matches!(event, Event::FirewallRows { .. }),
                View::Network => false,
                View::Alerts => matches!(event, Event::AlertRows { .. }),
            },
            _ => false,
        };
        let events = canonical();
        let event = self.answers.iter().chain(&events).find(fits).unwrap();
        let mut event = event.clone();
        if self.no_history {
            match &mut event {
                Event::UsageRows { total, rows, .. } => (*total, *rows) = (0, Vec::new()),
                Event::HistoryRows { total, rows, .. } => (*total, *rows) = (0, Vec::new()),
                Event::AlertRows { total, rows, .. } => (*total, *rows) = (0, Vec::new()),
                _ => {}
            }
        }
        vec![match (self.many, &command, &event) {
            (Some(count), Command::Query(query), Event::ProcessRows { rows, .. }) => {
                let mut pids: Vec<_> = (0..count).collect();
                // By use, as it comes: which one is first is up to the engine.
                let reversed =
                    |sort: controller_protocol::Sort| sort.desc && sort.column != Column::Recent;
                if query.sort.is_some_and(reversed) {
                    pids.reverse();
                }
                let shown = pids.into_iter().skip(query.offset as usize);
                let rows = shown.take(query.limit as usize).map(|pid| {
                    let mut row = rows[0].clone();
                    (row.key, row.name) = (key(pid), format!("process{pid}"));
                    row
                });
                Event::ProcessRows {
                    total: count,
                    offset: query.offset,
                    rows: rows.collect(),
                }
            }
            (Some(count), Command::Query(query), Event::PacketRows { rows, .. }) => {
                let shown = (1..=u64::from(count)).skip(query.offset as usize);
                let rows = shown.take(query.limit as usize).map(|id| {
                    let mut row = rows[0].clone();
                    (row.id, row.info) = (id, format!("packet {id}."));
                    row
                });
                Event::PacketRows {
                    total: count,
                    offset: query.offset,
                    rows: rows.collect(),
                }
            }
            _ => event.clone(),
        }]
    }

    pub fn last_query(&self) -> &controller_protocol::Query {
        let mut latest = self.asked.iter().rev();
        let query = latest.find_map(|command| match command {
            Command::Query(query) => Some(query),
            _ => None,
        });
        query.unwrap()
    }
}
