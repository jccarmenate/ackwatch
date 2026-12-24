use controller_engine::usage::Usage;

fn shown(usage: &Usage, today: u32) -> Vec<(String, Option<u64>, u64)> {
    let rows = usage.rows(today).into_iter();
    rows.map(|row| (row.name, row.today, row.total)).collect()
}

#[test]
fn adds_up_by_day_and_forgets_after_thirty() {
    let mut usage = Usage::default();
    usage.open(100);
    usage.add(100, "a.exe", Some(r"C:\1\a.exe"), (10, 1));
    usage.open(129);
    usage.add(129, "a.exe", Some(r"C:\2\a.exe"), (5, 0));
    usage.add(129, "b.exe", None, (0, 7));
    assert_eq!(
        shown(&usage, 129),
        [("a.exe".into(), Some(5), 16), ("b.exe".into(), Some(7), 7)]
    );
    let row = &usage.rows(129)[0];
    assert_eq!((row.down_bytes, row.up_bytes), (15, 1));
    assert_eq!(row.path.as_deref(), Some(r"C:\2\a.exe"), "the new version");
    // Without measuring, the old day does not count either, and today is not known.
    assert_eq!(
        shown(&usage, 130),
        [("a.exe".into(), None, 5), ("b.exe".into(), None, 7)]
    );
    usage.open(130);
    assert_eq!(shown(&usage, 130)[0], ("a.exe".into(), Some(0), 5));
    assert!(!serde_json::to_string(&usage).unwrap().contains("\"100\""));
}

#[test]
fn what_was_saved_adds_to_what_was_measured_meanwhile() {
    let mut saved = Usage::default();
    saved.open(100);
    saved.add(100, "a.exe", Some(r"C:\old\a.exe"), (10, 1));
    let text = serde_json::to_string(&saved).unwrap();
    let mut usage = Usage::default();
    usage.open(100);
    usage.add(100, "a.exe", Some(r"C:\new\a.exe"), (2, 0));
    usage.merge(serde_json::from_str(&text).unwrap());
    assert_eq!(shown(&usage, 100), [("a.exe".into(), Some(13), 13)]);
    assert_eq!(usage.rows(100)[0].path.as_deref(), Some(r"C:\new\a.exe"));
}
