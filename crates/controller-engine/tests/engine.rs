use controller_engine::Engine;
use controller_protocol::{Command, ErrorCode, Event};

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
        Engine::new().handle(Command::Hello { protocol: 33 }),
        [Event::Welcome {
            protocol: 33,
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
