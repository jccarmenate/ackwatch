use std::{
    io::Write,
    process::{Command, Stdio},
};

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_controller-cli"))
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
    r#"{"evt":"welcome","protocol":19,"engine_version":""#,
    env!("CARGO_PKG_VERSION"),
    r#""}"#
);

#[test]
fn pipe_answers_hello() {
    assert_eq!(pipe(b"{\"cmd\":\"hello\",\"protocol\":19}\n"), [WELCOME]);
}

#[test]
fn pipe_survives_garbage() {
    // The second line is not even UTF-8.
    let lines = pipe(
        b"this is not json\n\xff\xfe\n{\"cmd\":\"nope\"}\n{\"cmd\":\"hello\",\"protocol\":19}\n",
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
