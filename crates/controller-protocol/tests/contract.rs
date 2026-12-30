//! Contract between the engine and the interface: the canonical form of each message.

use controller_protocol::{Command, Event, Hours};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;

fn assert_roundtrips<T: Serialize + DeserializeOwned>(kind: &str) {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/messages.json")).unwrap();
    let messages = fixture[kind].as_array().unwrap();
    assert!(!messages.is_empty());
    for message in messages {
        let parsed: T = serde_json::from_value(message.clone()).unwrap();
        assert_eq!(&serde_json::to_value(parsed).unwrap(), message);
    }
}

#[test]
fn every_fixture_command_roundtrips() {
    assert_roundtrips::<Command>("commands");
}

#[test]
fn every_fixture_event_roundtrips() {
    assert_roundtrips::<Event>("events");
}

#[test]
fn unknown_command_is_rejected() {
    assert!(serde_json::from_str::<Command>(r#"{"cmd":"nope"}"#).is_err());
}

#[test]
fn hello_serializes_exactly() {
    assert_eq!(
        serde_json::to_string(&Command::Hello { protocol: 16 }).unwrap(),
        r#"{"cmd":"hello","protocol":16}"#
    );
}

#[test]
fn hours_may_end_the_next_day() {
    let days = [true, false, false, false, false, false, false]; // Monday
    let night = Hours {
        days,
        from: 22 * 60,
        to: 8 * 60,
    };
    for (day, hour, covered) in [
        (0, 21, false),
        (0, 22, true),
        (0, 7, false), // that night started on Sunday
        (1, 7, true),
        (1, 8, false),
        (1, 23, false),
    ] {
        assert_eq!(night.covers(day, hour * 60), covered, "{day} {hour}");
    }
    let morning = Hours {
        from: 8 * 60,
        to: 12 * 60,
        ..night
    };
    let covered = [7, 8, 11, 12].map(|hour| morning.covers(0, hour * 60));
    assert_eq!(covered, [false, true, true, false]);
    assert!(!morning.covers(1, 9 * 60));
    // From one time to the same one, a whole day.
    let whole = Hours {
        from: 600,
        to: 600,
        ..night
    };
    assert_eq!(
        [(0, 599), (0, 600), (1, 599), (1, 600)].map(|(day, minute)| whole.covers(day, minute)),
        [false, true, true, false]
    );
}

#[test]
fn query_is_flat_json() {
    let json = r#"{"cmd":"query","view":"ports","filter":"","sort":{"column":"port","desc":false},"process":null,"active":false,"reach":null,"severity":null,"past":null,"traffic":null,"marks":[],"spanish":false,"offset":0,"limit":50}"#;
    let cmd: Command = serde_json::from_str(json).unwrap();
    assert_eq!(serde_json::to_string(&cmd).unwrap(), json);
}

#[test]
fn dates_come_from_the_number_of_the_day() {
    for (day, date) in [
        (0, (1601, 1, 1)),
        (134_774, (1970, 1, 1)),
        (145_790, (2000, 2, 29)),
        (145_791, (2000, 3, 1)),
        (155_585, (2026, 12, 24)),
        (155_592, (2026, 12, 31)),
        (155_593, (2027, 1, 1)),
    ] {
        assert_eq!(controller_protocol::date(day), date);
    }
}
