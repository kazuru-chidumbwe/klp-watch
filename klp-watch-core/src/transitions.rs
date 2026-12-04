//! Transition metrics for the agent: how long each transition took and how it ended, as a Prometheus histogram,
//! and how many tasks a running transition still waits for.
//!
//! With eBPF a transition opens at `klp_init_transition` (which gives its target) and closes at
//! `klp_complete_transition`. It ends `completed`, or `forced` if `klp_force_transition` ran during it.
//! `klp_reverse_transition` closes it as `reversed` and opens the reverse transition at the same moment;
//! `klp_cancel_transition` (a patch whose enable failed after the transition began) closes it as `cancelled`. A
//! transition still open when the next `klp_init_transition` arrives lost its closing event and ends `lost`. The
//! kernel runs one transition at a time, so one open transition is all there is to track. Durations come from the
//! probes' CLOCK_MONOTONIC timestamps.
//!
//! Without eBPF only sysfs is seen: a transition opens when a patch's `transition` reads 1 and closes, as `ended`,
//! when it reads 0 or the patch is gone; durations are as fine as the poll interval, and how it ended is not known.
//!
//! The probes read scalar arguments only, so the patch's name is not known at `klp_init_transition`; the metrics are
//! labelled by target and result, not by patch.

use std::collections::BTreeMap;

use crate::record::Record;

/// Upper bounds of the duration buckets, in seconds: from a transition that completes at once (about 1 ms on Linux
/// 7.0) to one held for an hour.
pub const BUCKETS: [f64; 10] = [
    0.001, 0.01, 0.1, 1.0, 10.0, 60.0, 300.0, 600.0, 1800.0, 3600.0,
];

#[derive(Clone, Debug, PartialEq)]
struct Open {
    target: String,
    start_ns: u64,
    forced: bool,
    /// The patch whose sysfs `transition` opened it (sysfs only).
    patch: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
struct Hist {
    buckets: [u64; BUCKETS.len()],
    count: u64,
    sum: f64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TransitionMetrics {
    open: Option<Open>,
    done: BTreeMap<(String, String), Hist>,
    /// Tasks not yet in the target state of the running transition, from the last scan; None when none runs.
    pub tasks_pending: Option<u64>,
}

fn reverse(target: &str) -> String {
    match target {
        "patched" => "unpatched",
        "unpatched" => "patched",
        _ => "unknown",
    }
    .to_string()
}

impl TransitionMetrics {
    fn close(&mut self, o: Open, end_ns: u64, result: &str) {
        let secs = end_ns.saturating_sub(o.start_ns) as f64 / 1e9;
        let h = self.done.entry((o.target, result.to_string())).or_default();
        for (i, le) in BUCKETS.iter().enumerate() {
            if secs <= *le {
                h.buckets[i] += 1;
            }
        }
        h.count += 1;
        h.sum += secs;
    }

    fn open(&mut self, target: String, start_ns: u64, patch: Option<String>) {
        if let Some(o) = self.open.take() {
            self.close(o, start_ns, "lost");
        }
        self.open = Some(Open {
            target,
            start_ns,
            forced: false,
            patch,
        });
    }

    /// Take in one record. `ebpf` says where transitions come from: the kernel events, or sysfs.
    pub fn record(&mut self, r: &Record, ebpf: bool) {
        match r {
            Record::Klp {
                function,
                ts_ns,
                target,
                ret,
                ..
            } if ebpf && ret.is_none() => match function.as_str() {
                "klp_init_transition" => self.open(
                    target.clone().unwrap_or_else(|| "unknown".into()),
                    *ts_ns,
                    None,
                ),
                "klp_force_transition" => {
                    if let Some(o) = self.open.as_mut() {
                        o.forced = true;
                    }
                }
                "klp_reverse_transition" => {
                    if let Some(o) = self.open.take() {
                        let next = reverse(&o.target);
                        self.close(o, *ts_ns, "reversed");
                        self.open = Some(Open {
                            target: next,
                            start_ns: *ts_ns,
                            forced: false,
                            patch: None,
                        });
                    }
                }
                "klp_cancel_transition" => {
                    if let Some(o) = self.open.take() {
                        self.close(o, *ts_ns, "cancelled");
                    }
                }
                "klp_complete_transition" => {
                    if let Some(o) = self.open.take() {
                        let result = if o.forced { "forced" } else { "completed" };
                        self.close(o, *ts_ns, result);
                    }
                }
                _ => {}
            },
            Record::Sysfs {
                wall_ns,
                patch,
                present,
                enabled,
                transition,
            } if !ebpf => {
                let running = *present && transition.as_deref() == Some("1");
                let mine = self
                    .open
                    .as_ref()
                    .is_some_and(|o| o.patch.as_deref() == Some(patch.as_str()));
                if running && !mine {
                    let target = if enabled.as_deref() == Some("1") {
                        "patched"
                    } else {
                        "unpatched"
                    };
                    self.open(target.into(), *wall_ns, Some(patch.clone()));
                } else if !running && mine {
                    let o = self.open.take().expect("mine implies open");
                    self.close(o, *wall_ns, "ended");
                }
            }
            _ => {}
        }
    }

    /// The Prometheus text for these metrics.
    pub fn prometheus(&self) -> String {
        let name = "klp_watch_transition_duration_seconds";
        let mut s = format!(
            "# HELP {name} Live patch transitions by target and how they ended (completed, forced, reversed, \
             cancelled, lost; ended without eBPF), from start to end.\n# TYPE {name} histogram\n"
        );
        for ((target, result), h) in &self.done {
            let l = format!("target=\"{target}\",result=\"{result}\"");
            for (i, le) in BUCKETS.iter().enumerate() {
                s.push_str(&format!(
                    "{name}_bucket{{{l},le=\"{le}\"}} {}\n",
                    h.buckets[i]
                ));
            }
            s.push_str(&format!("{name}_bucket{{{l},le=\"+Inf\"}} {}\n", h.count));
            s.push_str(&format!("{name}_sum{{{l}}} {}\n", h.sum));
            s.push_str(&format!("{name}_count{{{l}}} {}\n", h.count));
        }
        let pending = "klp_watch_transition_tasks_pending";
        s.push_str(&format!(
            "# HELP {pending} Tasks the running transition still waits for (0 when none runs).\n\
             # TYPE {pending} gauge\n{pending} {}\n",
            self.tasks_pending.unwrap_or(0)
        ));
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(function: &str, ts_ms: u64, target: Option<&str>) -> Record {
        Record::Klp {
            function: function.into(),
            ts_ns: ts_ms * 1_000_000,
            wall_ns: 0,
            pid: 1,
            tid: 1,
            comm: "x".into(),
            target: target.map(String::from),
            ret: None,
        }
    }

    fn s(patch: &str, ms: u64, enabled: &str, transition: &str, present: bool) -> Record {
        Record::Sysfs {
            wall_ns: ms * 1_000_000,
            patch: patch.into(),
            present,
            enabled: present.then(|| enabled.into()),
            transition: present.then(|| transition.into()),
        }
    }

    fn feed(rs: &[Record], ebpf: bool) -> TransitionMetrics {
        let mut m = TransitionMetrics::default();
        for r in rs {
            m.record(r, ebpf);
        }
        m
    }

    fn count(m: &TransitionMetrics, target: &str, result: &str) -> u64 {
        m.done
            .get(&(target.into(), result.into()))
            .map_or(0, |h| h.count)
    }

    #[test]
    fn completed_forced_reversed_cancelled_lost() {
        let m = feed(
            &[
                k("klp_init_transition", 0, Some("patched")),
                k("klp_start_transition", 1, None),
                k("klp_complete_transition", 5, None),
                k("klp_init_transition", 10, Some("patched")),
                k("klp_force_transition", 2000, None),
                k("klp_complete_transition", 2001, None),
                k("klp_init_transition", 3000, Some("patched")),
                k("klp_reverse_transition", 3500, None),
                k("klp_complete_transition", 3600, None),
                k("klp_init_transition", 4000, Some("patched")),
                k("klp_cancel_transition", 4001, None),
                // A following complete (cancel calls it) finds nothing open.
                k("klp_complete_transition", 4001, None),
                k("klp_init_transition", 5000, Some("unpatched")),
                k("klp_init_transition", 6000, Some("unpatched")),
            ],
            true,
        );
        assert_eq!(count(&m, "patched", "completed"), 1);
        assert_eq!(count(&m, "patched", "forced"), 1);
        assert_eq!(count(&m, "patched", "reversed"), 1);
        assert_eq!(count(&m, "unpatched", "completed"), 1);
        assert_eq!(count(&m, "patched", "cancelled"), 1);
        assert_eq!(count(&m, "unpatched", "lost"), 1);
        let forced = &m.done[&("patched".into(), "forced".into())];
        assert!((forced.sum - 1.991).abs() < 1e-9);
        // 1.991 s: not in the 1 s bucket, in the 10 s one.
        assert_eq!(forced.buckets[3], 0);
        assert_eq!(forced.buckets[4], 1);
        assert!(m.open.is_some());
    }

    #[test]
    fn sysfs_only_in_polling_mode() {
        let rs = [
            s("p", 0, "1", "1", true),
            s("p", 700, "1", "0", true),
            s("q", 1000, "0", "1", true),
            s("q", 1300, "0", "0", false),
        ];
        let m = feed(&rs, false);
        assert_eq!(count(&m, "patched", "ended"), 1);
        assert_eq!(count(&m, "unpatched", "ended"), 1);
        assert!((m.done[&("patched".into(), "ended".into())].sum - 0.7).abs() < 1e-9);
        // With eBPF the sysfs lines do not count, and without it the kernel events do not.
        assert_eq!(feed(&rs, true), TransitionMetrics::default());
        let e = [
            k("klp_init_transition", 0, Some("patched")),
            k("klp_complete_transition", 1, None),
        ];
        assert_eq!(feed(&e, false), TransitionMetrics::default());
    }

    #[test]
    fn return_probes_are_not_transition_steps() {
        let mut r = k("klp_complete_transition", 1, None);
        if let Record::Klp { ret, .. } = &mut r {
            *ret = Some(0);
        }
        let m = feed(&[k("klp_init_transition", 0, Some("patched")), r], true);
        assert!(m.done.is_empty());
    }

    #[test]
    fn prometheus_histogram_is_cumulative() {
        let mut m = feed(
            &[
                k("klp_init_transition", 0, Some("patched")),
                k("klp_complete_transition", 50, None),
            ],
            true,
        );
        m.tasks_pending = Some(3);
        let t = m.prometheus();
        let l = "target=\"patched\",result=\"completed\"";
        assert!(t.contains("# TYPE klp_watch_transition_duration_seconds histogram\n"));
        assert!(t.contains(&format!(
            "klp_watch_transition_duration_seconds_bucket{{{l},le=\"0.01\"}} 0\n"
        )));
        assert!(t.contains(&format!(
            "klp_watch_transition_duration_seconds_bucket{{{l},le=\"0.1\"}} 1\n"
        )));
        assert!(t.contains(&format!(
            "klp_watch_transition_duration_seconds_bucket{{{l},le=\"+Inf\"}} 1\n"
        )));
        assert!(t.contains(&format!(
            "klp_watch_transition_duration_seconds_count{{{l}}} 1\n"
        )));
        assert!(t.contains("klp_watch_transition_tasks_pending 3\n"));
        assert!(
            TransitionMetrics::default()
                .prometheus()
                .contains("klp_watch_transition_tasks_pending 0\n")
        );
    }
}
