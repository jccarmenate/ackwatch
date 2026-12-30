//! A capture that somebody sends, opened and looked at in every way there is.
#![no_main]

use controller_dissect::dissect;
use controller_engine::{packets::Packets, places::Atlas, replay::PcapFileSource};
use controller_protocol::{Event, Query, Traffic, View};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(mut source) = PcapFileSource::from_reader(data) else {
        return;
    };
    let mut packets = Packets::default();
    while let Ok(Some(saved)) = source.next_saved() {
        let read = dissect(saved.link, &saved.raw.data);
        packets.restore(saved, read);
    }
    let atlas = Atlas::default();
    let mut query = Query {
        view: View::Packets,
        filter: String::new(),
        sort: None,
        process: None,
        active: false,
        reach: None,
        past: None,
        traffic: None,
        severity: None,
        marks: vec!["port:443".into()],
        spanish: false,
        offset: 0,
        limit: 500,
    };
    packets.timeline(&query);
    packets.next(&query, "ip:0.0.0.0/0", Some(1));
    if let Event::PacketRows { rows, .. } = packets.query(&query, &atlas) {
        for row in rows.iter().take(20) {
            packets.packet(row.id);
        }
    }
    let _ = packets.csv(&query, ',', &atlas);
    for by in [
        Traffic::Conversations,
        Traffic::Applications,
        Traffic::Protocols,
    ] {
        query.traffic = Some(by);
        if let Event::TrafficRows { rows, .. } = packets.query(&query, &atlas) {
            for id in rows.iter().filter_map(|row| row.conversation).take(20) {
                packets.conversation(id);
            }
        }
    }
});
