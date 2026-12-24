mod common;

use std::{fs, path::Path};

use common::{THREE, pcap_bytes};
use controller_engine::Engine;
use controller_protocol::{Command, ErrorCode, Event};

fn open(path: &Path) -> Vec<Event> {
    let path = path.to_str().unwrap().to_owned();
    Engine::new().handle(Command::OpenCapture { path })
}

fn open_bytes(bytes: &[u8]) -> Vec<Event> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.pcap");
    fs::write(&path, bytes).unwrap();
    open(&path)
}

fn three_summary() -> Event {
    Event::CaptureSummary {
        packets: 3,
        bytes: 1616,
        first_ts_us: Some(1_000_000),
        last_ts_us: Some(2_250_000),
    }
}

#[track_caller]
fn assert_error(event: &Event, expected: ErrorCode) {
    assert!(
        matches!(event, Event::Error { code, .. } if *code == expected),
        "{event:?}"
    );
}

#[test]
fn hello_with_matching_protocol_is_welcomed() {
    assert_eq!(
        Engine::new().handle(Command::Hello { protocol: 10 }),
        [Event::Welcome {
            protocol: 10,
            engine_version: env!("CARGO_PKG_VERSION").into()
        }]
    );
}

#[test]
fn hello_with_other_protocol_is_a_mismatch() {
    let events = Engine::new().handle(Command::Hello { protocol: 99 });
    assert_eq!(events.len(), 1);
    assert_error(&events[0], ErrorCode::ProtocolMismatch);
}

#[test]
fn open_capture_summarizes() {
    assert_eq!(open_bytes(&pcap_bytes(THREE)), [three_summary()]);
}

#[test]
fn open_empty_capture_has_null_timestamps() {
    assert_eq!(
        open_bytes(&pcap_bytes(&[])),
        [Event::CaptureSummary {
            packets: 0,
            bytes: 0,
            first_ts_us: None,
            last_ts_us: None
        }]
    );
}

#[test]
fn open_missing_file_is_not_found() {
    let dir = tempfile::tempdir().unwrap();
    let events = open(&dir.path().join("missing.pcap"));
    assert_eq!(events.len(), 1);
    assert_error(&events[0], ErrorCode::NotFound);
}

#[test]
fn open_truncated_capture_reports_summary_then_truncated() {
    let bytes = pcap_bytes(THREE);
    let events = open_bytes(&bytes[..bytes.len() - 10]);
    assert_eq!(events.len(), 2);
    assert_eq!(
        events[0],
        Event::CaptureSummary {
            packets: 2,
            bytes: 1574,
            first_ts_us: Some(1_000_000),
            last_ts_us: Some(1_000_500)
        }
    );
    assert_error(&events[1], ErrorCode::Truncated);
}

#[test]
fn open_path_with_spaces_and_accents() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("My captures ñ");
    fs::create_dir(&folder).unwrap();
    let path = folder.join("José's capture.pcap");
    fs::write(&path, pcap_bytes(THREE)).unwrap();
    assert_eq!(open(&path), [three_summary()]);
}
