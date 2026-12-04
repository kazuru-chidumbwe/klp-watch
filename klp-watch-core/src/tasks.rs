//! Which tasks hold up a livepatch transition.
//!
//! During a transition every task reports its own state in `/proc/<pid>/task/<tid>/patch_state`:
//! 0 unpatched, 1 patched, -1 when no transition runs. A task blocks the transition while its
//! state differs from the target (still 0 while patching, still 1 while unpatching). The state is
//! per thread, so every thread of every process is read, not one entry per process.

use std::{fs, path::Path};

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Task {
    pub pid: u32,
    pub tid: u32,
    pub comm: String,
    pub patch_state: i64,
    /// The kernel function the task is sleeping in ("0" when running or unknown).
    pub wchan: String,
    /// Kernel stack, innermost frame first, when requested and readable (root only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack: Option<Vec<String>>,
}

fn numeric_dirs(p: &Path) -> Vec<u32> {
    let Ok(dir) = fs::read_dir(p) else {
        return Vec::new();
    };
    let mut ids: Vec<u32> = dir
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect();
    ids.sort_unstable();
    ids
}

fn read_trim(p: &Path) -> Option<String> {
    fs::read_to_string(p).ok().map(|s| s.trim().to_string())
}

fn read_stack(p: &Path) -> Option<Vec<String>> {
    let text = fs::read_to_string(p).ok()?;
    // Lines look like "[<0>] do_nanosleep+0x6c/0x140"; keep the symbol part.
    let frames: Vec<String> = text
        .lines()
        .map(|l| l.split_once("] ").map_or(l, |(_, f)| f).trim().to_string())
        .filter(|f| !f.is_empty())
        .collect();
    Some(frames)
}

/// Every thread under `proc_root` (normally /proc) that reports a patch state of 0 or 1.
/// Threads that exit while being read are skipped.
pub fn scan(proc_root: &Path, with_stack: bool) -> Vec<Task> {
    let mut out = Vec::new();
    for pid in numeric_dirs(proc_root) {
        let task_dir = proc_root.join(pid.to_string()).join("task");
        for tid in numeric_dirs(&task_dir) {
            let t = task_dir.join(tid.to_string());
            let Some(state) = read_trim(&t.join("patch_state")).and_then(|s| s.parse::<i64>().ok())
            else {
                continue;
            };
            if state < 0 {
                continue;
            }
            out.push(Task {
                pid,
                tid,
                comm: read_trim(&t.join("comm")).unwrap_or_default(),
                patch_state: state,
                wchan: read_trim(&t.join("wchan")).unwrap_or_else(|| "0".to_string()),
                stack: if with_stack {
                    read_stack(&t.join("stack"))
                } else {
                    None
                },
            });
        }
    }
    out
}

/// The tasks whose state is not yet the transition's target.
pub fn blocking(tasks: Vec<Task>, target_state: i64) -> Vec<Task> {
    tasks
        .into_iter()
        .filter(|t| t.patch_state != target_state)
        .collect()
}

/// Spaces the scans of every thread so that scanning takes at most `max_percent` of one CPU. A scan
/// reads each thread's patch_state, so its cost grows with the number of threads: about 20 us per
/// thread on a 4-vCPU guest, 1.27 s at 64,000 threads, which polled every second would keep one CPU
/// busy for as long as a transition is held. After a scan that took `d`, the next one waits at least
/// `d * (100 - max_percent) / max_percent`, and until then the last scan's tasks stand in. The first
/// scan of a transition (a new patch or a new target) is never held back, so a stale list from
/// another transition is never used and a new transition's blockers are not reported late.
pub struct PacedScan {
    max_percent: u64,
    next_ns: u64,
    last: Option<((String, i64), Vec<Task>)>,
}

impl PacedScan {
    pub fn new(max_percent: u64) -> Self {
        Self {
            max_percent: max_percent.clamp(1, 100),
            next_ns: 0,
            last: None,
        }
    }

    /// The tasks during transition `key` (patch, target state): a fresh `scan` when one is due or
    /// the transition is not the one last scanned, else the last scan's tasks. `now` reads a
    /// monotonic clock in ns, before and after the scan.
    pub fn tasks(
        &mut self,
        key: (&str, i64),
        now: impl Fn() -> u64,
        scan: impl FnOnce() -> Vec<Task>,
    ) -> Vec<Task> {
        let start = now();
        if let Some(((patch, target), tasks)) = &self.last
            && patch == key.0
            && *target == key.1
            && start < self.next_ns
        {
            return tasks.clone();
        }
        let tasks = scan();
        let end = now();
        let took = end.saturating_sub(start);
        let wait = took.saturating_mul(100 - self.max_percent) / self.max_percent;
        self.next_ns = end.saturating_add(wait);
        self.last = Some(((key.0.to_string(), key.1), tasks.clone()));
        tasks
    }
}

/// What the tracker wants printed.
#[derive(Debug, PartialEq, Eq)]
pub struct Report {
    pub patch: String,
    pub target_state: i64,
    pub transition_ms: u64,
    pub tasks: Vec<Task>,
}

/// Decides when to report blocking tasks. Every transition starts with most tasks unswitched,
/// so nothing is reported until the transition has run for `grace_ns`. After that a report is
/// due whenever the set of blocking threads changes, and once more, with an empty list, when a
/// transition that had blockers ends. A transition also ends when another takes its place
/// without a poll in between, as when a patch is disabled mid-transition and the kernel reverses
/// it: the empty report then names the direction that ended.
pub struct BlockTracker {
    grace_ns: u64,
    current: Option<(String, i64, u64)>,
    reported: Option<(String, i64, Vec<u32>)>,
}

impl BlockTracker {
    pub fn new(grace_ns: u64) -> Self {
        Self {
            grace_ns,
            current: None,
            reported: None,
        }
    }

    /// Call on every poll. `transition` is the patch in transition and its target state, if
    /// any. `scan` is only called once a report could be due. When one transition ends and
    /// another starts in the same poll, this poll reports the end and the next one the new
    /// transition's blockers.
    pub fn poll(
        &mut self,
        now_ns: u64,
        transition: Option<(&str, i64)>,
        scan: impl FnOnce() -> Vec<Task>,
    ) -> Option<Report> {
        let ended = match (&self.current, transition) {
            (Some((p, t, _)), Some((patch, target))) => p != patch || *t != target,
            (Some(_), None) => true,
            (None, _) => false,
        };
        let mut closing = None;
        if ended {
            self.current = None;
            closing = self
                .reported
                .take()
                .filter(|(_, _, tids)| !tids.is_empty())
                .map(|(patch, target_state, _)| Report {
                    patch,
                    target_state,
                    transition_ms: 0,
                    tasks: Vec::new(),
                });
        }
        let Some((patch, target)) = transition else {
            return closing;
        };
        let started = match &self.current {
            Some((_, _, since)) => *since,
            None => {
                self.current = Some((patch.to_string(), target, now_ns));
                now_ns
            }
        };
        let elapsed = now_ns.saturating_sub(started);
        if closing.is_some() || elapsed < self.grace_ns {
            return closing;
        }
        let tasks = blocking(scan(), target);
        let tids: Vec<u32> = tasks.iter().map(|t| t.tid).collect();
        let previous = match &self.reported {
            Some((p, t, old)) if p == patch && *t == target => Some(old),
            _ => None,
        };
        // Nothing new, or no blockers in a transition that never had any.
        if previous == Some(&tids) || (previous.is_none() && tids.is_empty()) {
            return None;
        }
        self.reported = Some((patch.to_string(), target, tids));
        Some(Report {
            patch: patch.to_string(),
            target_state: target,
            transition_ms: elapsed / 1_000_000,
            tasks,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paced_fixture() -> (std::cell::Cell<u64>, Vec<Task>) {
        let t = Task {
            pid: 1,
            tid: 1,
            comm: "a".into(),
            patch_state: 0,
            wchan: "0".into(),
            stack: None,
        };
        (std::cell::Cell::new(0), vec![t])
    }

    #[test]
    fn paced_scan_takes_at_most_its_share() {
        let (clock, tasks) = paced_fixture();
        let mut p = PacedScan::new(10);
        let scans = std::cell::Cell::new(0);
        let scan = || {
            scans.set(scans.get() + 1);
            clock.set(clock.get() + 1_000_000_000); // every scan takes 1 s
            tasks.clone()
        };
        // First scan at 0 s, ends at 1 s: the next is not due before 1 s + 9 s.
        assert_eq!(p.tasks(("demo", 1), || clock.get(), scan), tasks);
        assert_eq!(scans.get(), 1);
        for at in [2, 5, 9] {
            clock.set(at * 1_000_000_000);
            let got = p.tasks(
                ("demo", 1),
                || clock.get(),
                || unreachable!("scan held back"),
            );
            assert_eq!(got, tasks, "the last scan's tasks stand in at {at} s");
        }
        clock.set(10_000_000_000);
        p.tasks(("demo", 1), || clock.get(), scan);
        assert_eq!(scans.get(), 2, "due again at 10 s");
    }

    #[test]
    fn paced_scan_rescans_for_a_new_transition() {
        let (clock, tasks) = paced_fixture();
        let mut p = PacedScan::new(10);
        let scans = std::cell::Cell::new(0);
        let scan = || {
            scans.set(scans.get() + 1);
            clock.set(clock.get() + 1_000_000_000);
            tasks.clone()
        };
        p.tasks(("demo", 1), || clock.get(), scan);
        clock.set(2_000_000_000);
        p.tasks(("demo", 0), || clock.get(), scan); // the same patch reversed
        p.tasks(("other", 1), || clock.get(), scan); // another patch
        assert_eq!(
            scans.get(),
            3,
            "a new transition is scanned at once, inside the wait"
        );
    }

    #[test]
    fn paced_scan_at_full_share_never_waits() {
        let (clock, tasks) = paced_fixture();
        let mut p = PacedScan::new(100);
        let scans = std::cell::Cell::new(0);
        let scan = || {
            scans.set(scans.get() + 1);
            clock.set(clock.get() + 1_000_000_000);
            tasks.clone()
        };
        for _ in 0..3 {
            p.tasks(("demo", 1), || clock.get(), scan);
        }
        assert_eq!(scans.get(), 3);
    }

    fn thread(root: &Path, pid: u32, tid: u32, comm: &str, state: &str, wchan: &str) {
        let t = root
            .join(pid.to_string())
            .join("task")
            .join(tid.to_string());
        fs::create_dir_all(&t).unwrap();
        fs::write(t.join("patch_state"), format!("{state}\n")).unwrap();
        fs::write(t.join("comm"), format!("{comm}\n")).unwrap();
        fs::write(t.join("wchan"), wchan).unwrap();
        fs::write(
            t.join("stack"),
            "[<0>] busymod_work_func+0x1c/0x40\n[<0>] process_one_work+0x17b/0x330\n",
        )
        .unwrap();
    }

    fn sample_proc() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        thread(d.path(), 1, 1, "systemd", "1", "ep_poll");
        thread(d.path(), 200, 200, "kworker/0:1", "0", "msleep");
        thread(d.path(), 300, 300, "app", "1", "0");
        thread(d.path(), 300, 301, "app-worker", "0", "do_nanosleep");
        thread(d.path(), 400, 400, "idle", "-1", "0");
        fs::create_dir_all(d.path().join("self")).unwrap(); // not numeric, ignored
        d
    }

    #[test]
    fn scan_reads_every_thread_and_skips_minus_one() {
        let d = sample_proc();
        let tasks = scan(d.path(), false);
        let ids: Vec<(u32, u32)> = tasks.iter().map(|t| (t.pid, t.tid)).collect();
        assert_eq!(ids, vec![(1, 1), (200, 200), (300, 300), (300, 301)]);
        assert_eq!(tasks[3].comm, "app-worker");
        assert_eq!(tasks[3].wchan, "do_nanosleep");
        assert!(tasks[0].stack.is_none());
    }

    #[test]
    fn blocking_depends_on_direction() {
        let d = sample_proc();
        let patching: Vec<u32> = blocking(scan(d.path(), false), 1)
            .iter()
            .map(|t| t.tid)
            .collect();
        assert_eq!(patching, vec![200, 301]);
        let unpatching: Vec<u32> = blocking(scan(d.path(), false), 0)
            .iter()
            .map(|t| t.tid)
            .collect();
        assert_eq!(unpatching, vec![1, 300]);
    }

    #[test]
    fn stack_frames_are_parsed() {
        let d = sample_proc();
        let t = scan(d.path(), true)
            .into_iter()
            .find(|t| t.tid == 200)
            .unwrap();
        assert_eq!(
            t.stack.unwrap(),
            vec![
                "busymod_work_func+0x1c/0x40".to_string(),
                "process_one_work+0x17b/0x330".to_string()
            ]
        );
    }

    #[test]
    fn tracker_waits_reports_changes_and_clears() {
        let d = sample_proc();
        let mut tr = BlockTracker::new(2_000_000_000);
        let s = || scan(d.path(), false);
        // Inside the grace period: nothing, and no scan.
        assert!(
            tr.poll(0, Some(("p", 1)), || panic!("scanned too early"))
                .is_none()
        );
        assert!(
            tr.poll(1_000_000_000, Some(("p", 1)), || panic!(
                "scanned too early"
            ))
            .is_none()
        );
        // After it: the two blockers.
        let r = tr.poll(2_500_000_000, Some(("p", 1)), s).unwrap();
        assert_eq!(
            r.tasks.iter().map(|t| t.tid).collect::<Vec<_>>(),
            vec![200, 301]
        );
        assert_eq!(r.transition_ms, 2500);
        // Same set: nothing new.
        assert!(tr.poll(3_500_000_000, Some(("p", 1)), s).is_none());
        // One blocker switched: report again.
        fs::write(d.path().join("200/task/200/patch_state"), "1\n").unwrap();
        let r = tr.poll(4_500_000_000, Some(("p", 1)), s).unwrap();
        assert_eq!(r.tasks.iter().map(|t| t.tid).collect::<Vec<_>>(), vec![301]);
        // Transition over: one empty report, then silence.
        let r = tr.poll(5_500_000_000, None, s).unwrap();
        assert!(r.tasks.is_empty() && r.patch == "p");
        assert!(tr.poll(6_500_000_000, None, s).is_none());
    }

    #[test]
    fn quick_transition_reports_nothing() {
        let mut tr = BlockTracker::new(2_000_000_000);
        assert!(tr.poll(0, Some(("p", 1)), Vec::new).is_none());
        assert!(tr.poll(1_000_000_000, None, Vec::new).is_none());
    }

    #[test]
    fn slow_transition_without_blockers_reports_nothing() {
        let mut tr = BlockTracker::new(2_000_000_000);
        assert!(tr.poll(0, Some(("p", 1)), Vec::new).is_none());
        assert!(tr.poll(3_000_000_000, Some(("p", 1)), Vec::new).is_none());
        assert!(tr.poll(4_000_000_000, None, Vec::new).is_none());
    }

    /// The sequence the kernel test `test-reverse` produces: patching held up by one task, the
    /// patch disabled mid-transition, the kernel reversing to unpatching. The patching report is
    /// closed when the reversal is seen, and the reversal reports its own blockers.
    #[test]
    fn reversal_closes_the_patching_report() {
        let blocked = |state: &'static str| {
            move || {
                vec![Task {
                    pid: 9,
                    tid: 9,
                    comm: "busy".into(),
                    patch_state: state.parse().unwrap(),
                    wchan: "msleep".into(),
                    stack: None,
                }]
            }
        };
        let mut tr = BlockTracker::new(1_000_000_000);
        assert!(tr.poll(0, Some(("p", 1)), Vec::new).is_none());
        let r = tr
            .poll(2_000_000_000, Some(("p", 1)), blocked("0"))
            .unwrap();
        assert_eq!((r.target_state, r.tasks.len()), (1, 1));
        // Reversed: the patching report closes, naming patching.
        let r = tr
            .poll(3_000_000_000, Some(("p", 0)), || {
                panic!("scanned too early")
            })
            .unwrap();
        assert_eq!(
            (r.patch.as_str(), r.target_state, r.tasks.len()),
            ("p", 1, 0)
        );
        // The reversal waits its own grace period, then reports its blocker.
        assert!(
            tr.poll(3_500_000_000, Some(("p", 0)), || panic!(
                "scanned too early"
            ))
            .is_none()
        );
        let r = tr
            .poll(4_500_000_000, Some(("p", 0)), blocked("1"))
            .unwrap();
        assert_eq!((r.target_state, r.tasks.len()), (0, 1));
        // Reversal over: closed with an empty list naming unpatching, then silence.
        let r = tr.poll(5_000_000_000, None, Vec::new).unwrap();
        assert_eq!((r.target_state, r.tasks.len()), (0, 0));
        assert!(tr.poll(6_000_000_000, None, Vec::new).is_none());
    }

    #[test]
    fn new_transition_restarts_the_grace_period() {
        let mut tr = BlockTracker::new(2_000_000_000);
        assert!(tr.poll(0, Some(("p", 1)), Vec::new).is_none());
        // Same patch, now unpatching: a new transition.
        assert!(
            tr.poll(3_000_000_000, Some(("p", 0)), || panic!(
                "scanned too early"
            ))
            .is_none()
        );
    }
}
