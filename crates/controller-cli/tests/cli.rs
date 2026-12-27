#[path = "../../controller-engine/tests/common/mod.rs"]
mod common;

use std::{
    fs,
    io::Write,
    process::{Command, Output, Stdio},
};

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_controller-cli"))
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

const WELCOME: &str = concat!(
    r#"{"evt":"welcome","protocol":18,"engine_version":""#,
    env!("CARGO_PKG_VERSION"),
    r#""}"#
);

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
    let output = cli().args(["summary", "missing.pcap"]).output().unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.starts_with("error: not_found:"), "{stderr}");
    assert_eq!(output.status.code(), Some(1));
}

#[test]
fn pipe_answers_hello() {
    assert_eq!(pipe(b"{\"cmd\":\"hello\",\"protocol\":18}\n"), [WELCOME]);
}

#[test]
fn pipe_survives_garbage() {
    // The second line is not even UTF-8.
    let lines = pipe(
        b"this is not json\n\xff\xfe\n{\"cmd\":\"nope\"}\n{\"cmd\":\"hello\",\"protocol\":18}\n",
    );
    assert_eq!(lines.len(), 4);
    for line in &lines[..3] {
        assert!(line.contains(r#""code":"bad_request""#), "{line}");
    }
    assert_eq!(lines[3], WELCOME);
}

/// Against this machine: works with and without administrator.
#[test]
fn monitor_reports_status_and_processes() {
    let args = ["monitor", "--seconds", "2", "--json"];
    let output = cli().args(args).output().unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    let events: Vec<serde_json::Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let last = |evt: &str| events.iter().rfind(|event| event["evt"] == evt).unwrap();
    let status = last("monitor_status");
    assert!(["full", "basic"].contains(&status["level"].as_str().unwrap()));
    assert!(status["processes"].as_u64().unwrap() > 0);
    assert!(!last("process_rows")["rows"].as_array().unwrap().is_empty());
    assert!(last("connection_rows")["total"].is_u64());
}
