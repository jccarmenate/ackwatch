use controller_engine::usage::Usage;
use controller_protocol::{Period, Quota};

fn shown(usage: &Usage, today: u32) -> Vec<(String, Option<u64>, u64)> {
    let rows = usage.rows(today).into_iter();
    rows.map(|row| (row.name, row.today, row.total)).collect()
}

#[test]
fn adds_up_the_last_thirty_days() {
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
}

#[test]
fn keeps_thirty_days_and_a_wrong_clock_deletes_none() {
    let mut usage = Usage::default();
    for day in 100..130 {
        usage.open(day);
        usage.add(day, "a.exe", None, (1, 0));
    }
    assert_eq!(shown(&usage, 129)[0].2, 30);
    // Years ahead for a few days, and back.
    for day in 50_000..50_006 {
        usage.open(day);
    }
    assert_eq!(shown(&usage, 129)[0].2, 30);
    usage.open(130);
    assert_eq!(shown(&usage, 130)[0].2, 29);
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

const fn quota(bytes: u64, period: Period, block: bool) -> Option<Quota> {
    Some(Quota {
        bytes,
        period,
        block,
    })
}

fn told(usage: &Usage, today: u32) -> Option<(String, u64)> {
    let notice = usage.notice(today)?;
    Some((notice.name, notice.used))
}

#[test]
fn a_quota_tells_once_and_blocks_until_there_is_room_again() {
    let mut usage = Usage::default();
    usage.open(100);
    usage.set_quota("a.exe", quota(10, Period::Day, true));
    usage.add(100, "a.exe", None, (6, 3));
    assert_eq!((told(&usage, 100), usage.over(100).len()), (None, 0));
    usage.add(100, "a.exe", None, (0, 1));
    assert_eq!(told(&usage, 100), Some(("a.exe".into(), 10)));
    assert!(usage.over(100).contains("a.exe"));
    usage.seen("a.exe", 100);
    assert_eq!(told(&usage, 100), None);
    assert!(usage.over(100).contains("a.exe"), "read, but still over");
    // Another day, from zero: it is free, and it tells again.
    usage.open(101);
    assert!(usage.over(101).is_empty());
    usage.add(101, "a.exe", None, (10, 0));
    assert!(told(&usage, 101).is_some());
    // More room, or no quota at all.
    usage.set_quota("a.exe", quota(11, Period::Day, true));
    assert!(usage.over(101).is_empty());
    usage.set_quota("a.exe", quota(20, Period::Month, false));
    assert_eq!(told(&usage, 101), Some(("a.exe".into(), 20)));
    assert!(usage.over(101).is_empty(), "it only tells");
    usage.set_quota("a.exe", None);
    assert_eq!(told(&usage, 101), None);
}

#[test]
fn a_monthly_quota_does_not_repeat_itself_every_day() {
    let mut usage = Usage::default();
    usage.open(100);
    usage.add(100, "Big.exe", None, (50, 0));
    usage.set_quota("Big.exe", quota(10, Period::Month, true));
    usage.seen("Big.exe", 100);
    for day in [101, 129] {
        usage.open(day);
        assert_eq!(told(&usage, day), None);
        assert!(usage.over(day).contains("big.exe"));
    }
    usage.open(130);
    assert!(usage.over(130).is_empty(), "that day no longer counts");
}

#[test]
fn quotas_are_kept_and_what_was_saved_without_them_still_reads() {
    let mut saved = Usage::default();
    saved.open(100);
    saved.set_quota("a.exe", quota(10, Period::Day, true));
    let text = serde_json::to_string(&saved).unwrap();
    let mut usage = Usage::default();
    usage.open(100);
    usage.merge(serde_json::from_str(&text).unwrap());
    // Even if it has used nothing: otherwise it could not be removed.
    let rows = usage.rows(100);
    assert_eq!((&*rows[0].name, rows[0].total), ("a.exe", 0));
    assert_eq!(rows[0].quota, quota(10, Period::Day, true));

    let old = r#"{"days":{"100":{"a.exe":[10,1]}},"paths":{}}"#;
    let old: Usage = serde_json::from_str(old).unwrap();
    assert_eq!(shown(&old, 100), [("a.exe".into(), Some(11), 11)]);
}

#[test]
fn the_ignored_stay_in_the_list_without_notices_and_are_kept() {
    let mut saved = Usage::default();
    saved.open(100);
    saved.add(100, "vpn.exe", Some(r"C:\vpn.exe"), (10, 0));
    saved.set_quota("vpn.exe", quota(10, Period::Month, true));
    saved.ignored.insert("vpn.exe".into());
    let text = serde_json::to_string(&saved).unwrap();
    let mut usage = Usage::default();
    usage.merge(serde_json::from_str(&text).unwrap());
    assert_eq!(told(&usage, 100), None);
    assert!(usage.over(100).is_empty());
    let row = usage.rows(100).remove(0);
    assert!(row.ignored && row.quota.is_some());
    // Long after, it can still be brought back.
    usage.open(200);
    let row = usage.rows(200).remove(0);
    assert_eq!(row.path.as_deref(), Some(r"C:\vpn.exe"));
    assert!(row.ignored);
    usage.ignored.clear();
    usage.add(200, "vpn.exe", None, (10, 0));
    assert!(told(&usage, 200).is_some(), "its quota is still there");
}

#[test]
fn absurd_amounts_in_a_damaged_file_stay_at_the_most() {
    let most = u64::MAX;
    let days: Vec<_> = (100..105)
        .map(|day| format!(r#""{day}":{{"a.exe":[{most},{most}]}}"#))
        .collect();
    let quota = format!(
        r#"[{{"bytes":{most},"period":"month","block":true}},{}]"#,
        u32::MAX
    );
    let text = format!(
        r#"{{"days":{{{}}},"paths":{{}},"quotas":{{"a.exe":{quota}}}}}"#,
        days.join(",")
    );
    let saved: Usage = serde_json::from_str(&text).unwrap();
    let mut usage = saved.clone();
    usage.merge(saved);
    assert_eq!(shown(&usage, 104), [("a.exe".into(), Some(most), most)]);
    assert_eq!(usage.spikes(104)[0].1, most);
    assert!(usage.over(104).contains("a.exe"));
    assert_eq!(usage.notice(104), None, "read on a day yet to come");
}
