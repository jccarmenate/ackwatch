#[path = "../../vigia-engine/tests/common/mod.rs"]
mod common;

use std::{
    fs,
    io::Write,
    process::{Command, Output, Stdio},
};

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_vigia-cli"))
}

fn summary(bytes: &[u8]) -> Output {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.pcap");
    fs::write(&path, bytes).unwrap();
    cli().arg("summary").arg(path).output().unwrap()
}

fn pipe(input: &[u8]) -> Vec<String> {
    let mut child = cli()
        .arg("pipe")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    text.lines().map(str::to_owned).collect()
}

const WELCOME: &str = r#"{"evt":"welcome","protocol":2,"engine_version":"0.0.0"}"#;

#[test]
fn summary_prints_one_line() {
    let output = summary(&common::pcap_bytes(common::THREE));
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "packets=3 bytes=1616 first=1.000000 last=2.250000\n"
    );
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn summary_of_empty_capture_has_no_times() {
    let output = summary(&common::pcap_bytes(&[]));
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "packets=0 bytes=0 first=- last=-\n"
    );
}

#[test]
fn summary_of_missing_file_exits_1() {
    let output = cli().args(["summary", "no-existe.pcap"]).output().unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.starts_with("error: not_found:"), "{stderr}");
    assert_eq!(output.status.code(), Some(1));
}

#[test]
fn pipe_answers_hello() {
    assert_eq!(pipe(b"{\"cmd\":\"hello\",\"protocol\":2}\n"), [WELCOME]);
}

#[test]
fn pipe_survives_garbage() {
    // La segunda línea ni siquiera es UTF-8.
    let lines = pipe(
        b"esto no es json\n\xff\xfe\n{\"cmd\":\"nope\"}\n{\"cmd\":\"hello\",\"protocol\":2}\n",
    );
    assert_eq!(lines.len(), 4);
    for line in &lines[..3] {
        assert!(line.contains(r#""code":"bad_request""#), "{line}");
    }
    assert_eq!(lines[3], WELCOME);
}
