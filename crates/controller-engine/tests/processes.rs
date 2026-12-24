use controller_engine::{processes::Processes, system::ProcessInfo};
use controller_protocol::{ProcessKey, Scope};

fn info(pid: u32, started_ms: u64, parent_pid: u32) -> ProcessInfo {
    ProcessInfo {
        pid,
        started_ms,
        parent_pid,
        name: format!("p{pid}.exe"),
        path: None,
        command_line: None,
        user: None,
    }
}

fn key(pid: u32, started_ms: u64) -> ProcessKey {
    ProcessKey { pid, started_ms }
}

fn with(infos: &[ProcessInfo]) -> Processes {
    let mut processes = Processes::default();
    for info in infos {
        processes.started(info.clone(), 0);
    }
    processes
}

fn tree(processes: &Processes) -> Vec<(u32, u16)> {
    let tree = processes.tree(0);
    tree.into_iter()
        .map(|(key, depth)| (key.pid, depth))
        .collect()
}

#[test]
fn reused_pid_is_another_process() {
    let mut processes = with(&[info(100, 1_000, 0)]);
    let old = processes.current(100).unwrap();
    processes.traffic(old, Scope::Network, true, 500);
    processes.stopped(100, 1_000, 8_000);
    processes.started(info(100, 9_000, 0), 9_000);
    let new = processes.current(100).unwrap();
    processes.traffic(new, Scope::Network, true, 7);
    assert_eq!((old, new), (key(100, 1_000), key(100, 9_000)));
    assert_eq!(processes.get(old).unwrap().down_bytes, 500);
    assert_eq!(processes.get(new).unwrap().down_bytes, 7);
    assert_eq!(processes.get(new).unwrap().stopped_ms, None);
}

#[test]
fn late_traffic_goes_to_the_dead_process() {
    let mut processes = with(&[info(100, 1_000, 0)]);
    processes.stopped(100, 1_000, 8_000);
    assert_eq!(processes.current(100), Some(key(100, 1_000)));
}

#[test]
fn younger_parent_is_not_a_parent() {
    let processes = with(&[info(20, 1_000, 10), info(10, 5_000, 0)]);
    assert_eq!(tree(&processes), [(20, 0), (10, 0)]);
}

#[test]
fn tree_is_depth_first() {
    let processes = with(&[info(1, 1, 0), info(2, 2, 1), info(3, 3, 1), info(4, 4, 2)]);
    assert_eq!(tree(&processes), [(1, 0), (2, 1), (4, 2), (3, 1)]);
}

#[test]
fn parent_cycle_does_not_hang() {
    // 0 is its own parent on Windows.
    let processes = with(&[info(0, 0, 0), info(5, 9, 6), info(6, 9, 5)]);
    let mut pids: Vec<_> = tree(&processes).into_iter().map(|(pid, _)| pid).collect();
    pids.sort_unstable();
    assert_eq!(pids, [0, 5, 6]);
}

#[test]
fn rate_is_mean_of_last_two_samples() {
    let mut processes = with(&[info(1, 1, 0)]);
    processes.sample(0);
    for (bytes, now) in [(9_000, 1_000), (1_000, 2_000), (3_000, 3_000)] {
        processes.traffic(key(1, 1), Scope::Network, true, bytes);
        processes.sample(now);
    }
    // Not closed yet: it does not count.
    processes.traffic(key(1, 1), Scope::Network, true, 50_000);
    processes.sample(3_400);
    let process = processes.get(key(1, 1)).unwrap();
    assert_eq!(process.rates(), (2_000, 0));
    assert_eq!(process.history().0, [9_000, 1_000, 3_000]);
}

#[test]
fn sleep_leaves_a_gap() {
    let mut processes = with(&[info(1, 1, 0)]);
    processes.sample(0);
    processes.traffic(key(1, 1), Scope::Network, false, 5_000);
    processes.sample(60_000);
    let (_, up) = processes.get(key(1, 1)).unwrap().history();
    assert_eq!(up.len(), 60);
    assert_eq!(up[..59], [0; 59]);
    assert_eq!(up[59], 5_000);
    // A whole night does not fill the memory.
    processes.sample(30_000_000);
    assert_eq!(processes.get(key(1, 1)).unwrap().history().0.len(), 300);
}

#[test]
fn loopback_is_separate() {
    let mut processes = with(&[info(1, 1, 0)]);
    processes.sample(0);
    processes.traffic(key(1, 1), Scope::Loopback, true, 100);
    processes.traffic(key(1, 1), Scope::Tunnel, true, 7);
    processes.sample(1_000);
    let process = processes.get(key(1, 1)).unwrap();
    assert_eq!((process.loopback_bytes, process.down_bytes), (100, 7));
    assert_eq!(process.rates(), (7, 0));
    assert_eq!(process.spark(), [7]);
}

#[test]
fn started_twice_fills_gaps() {
    let mut processes = with(&[info(1, 1, 0)]);
    processes.traffic(key(1, 1), Scope::Network, true, 5);
    let path = Some(r"C:\p1.exe".to_owned());
    processes.started(
        ProcessInfo {
            path: path.clone(),
            ..info(1, 1, 0)
        },
        9,
    );
    // And knowing less later does not erase what is known.
    processes.started(info(1, 1, 0), 10);
    let process = processes.get(key(1, 1)).unwrap();
    assert_eq!(
        (
            &process.info.path,
            process.down_bytes,
            process.first_seen_ms
        ),
        (&path, 5, 0)
    );
}

#[test]
fn reconcile_finds_missed_starts_and_stops() {
    let mut processes = with(&[info(1, 1, 0), info(2, 2, 0)]);
    // 3 started while the list was being made: it is not in it, but it is alive.
    processes.started(info(3, 3, 0), 9_900);
    processes.reconcile(vec![info(1, 1, 0), info(4, 4, 0)], 10_000);
    let stopped = |pid: u32| processes.get(key(pid, pid.into())).unwrap().stopped_ms;
    assert_eq!([1, 2, 3, 4].map(stopped), [None, Some(10_000), None, None]);
}

#[test]
fn dead_process_leaves_the_tree_but_is_remembered() {
    let mut processes = with(&[info(1, 1, 0)]);
    processes.stopped(1, 1, 10_000);
    assert_eq!(processes.tree(12_000).len(), 1);
    assert_eq!(processes.tree(12_001).len(), 0);
    processes.expire(69_000, |_| false);
    assert!(processes.get(key(1, 1)).is_some());
    processes.expire(80_000, |_| true); // it still has flows
    assert!(processes.get(key(1, 1)).is_some());
    processes.expire(80_000, |_| false);
    assert!(processes.get(key(1, 1)).is_none());
    assert_eq!(processes.current(1), None);
}

#[test]
fn spark_is_the_last_minute() {
    let mut processes = Processes::default();
    processes.started(info(7, 1, 0), 0);
    processes.sample(0);
    processes.sample(70_000);
    let process = processes.iter().next().unwrap();
    assert_eq!(process.spark().len(), 60);
}
