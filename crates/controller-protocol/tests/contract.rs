//! Contract between the engine and the interface: the canonical form of each message.

use controller_protocol::{Command, Event};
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
        serde_json::to_string(&Command::Hello { protocol: 6 }).unwrap(),
        r#"{"cmd":"hello","protocol":6}"#
    );
}

#[test]
fn query_is_flat_json() {
    let json = r#"{"cmd":"query","view":"ports","filter":"","sort":{"column":"port","desc":false},"process":null,"active":false,"reach":null,"offset":0,"limit":50}"#;
    let cmd: Command = serde_json::from_str(json).unwrap();
    assert_eq!(serde_json::to_string(&cmd).unwrap(), json);
}
