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
//! Without eBPF only sysfs is seen, durations are as fine as the poll interval, and how a transition ended is not
//! known. A transition opens when a patch's `transition` reads 1 and closes, as `ended`, when it reads 0, when the
//! patch is gone, or when another patch's transition opens, since the kernel runs one at a time. The patch's
//! `enabled` at that moment does not give the target, because the kernel marks the transition before it changes
//! `enabled` in both directions, so an enable begins with `enabled` 0 and a disable with `enabled` 1. The target is
//! the reverse of the state the patch was last seen settled in, and `patched` for a patch that has just appeared,
//! because the kernel creates a patch's directory only to enable it. Only in the agent's first round, when no earlier
//! state was seen, does `enabled` stand for the target. Once `enabled` has matched the target, a change of `enabled`
//! during the transition is either a reversal or a completed transition followed by a new one between two polls,
//! and in both cases one transition ends and the other opens.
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
    /// Whether the patch's `enabled` has matched the target during this transition (sysfs only).
    agreed: bool,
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
    /// Sysfs only: each present patch's last `enabled`, and whether it was in transition then.
    seen: BTreeMap<String, (bool, bool)>,
    /// Sysfs only: set by the start record and cleared when the first sysfs round after it is over.
    starting: bool,
    /// Sysfs only: the time of that first round, once its first record arrived.
    start_round_ns: Option<u64>,
    /// eBPF only: when the last transition closed (completed, reversed, cancelled or lost).
    last_end_ns: Option<u64>,
}

fn target_of(enabled: bool) -> &'static str {
    if enabled { "patched" } else { "unpatched" }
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
        if o.patch.is_none() {
            self.last_end_ns = Some(end_ns);
        }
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

    /// Open a transition; one still open is closed first with `superseded` (`lost` with eBPF, where its closing
    /// event went missing; `ended` from sysfs, where none is expected).
    fn open(
        &mut self,
        target: String,
        start_ns: u64,
        patch: Option<String>,
        agreed: bool,
        superseded: &str,
    ) {
        if let Some(o) = self.open.take() {
            self.close(o, start_ns, superseded);
        }
        self.open = Some(Open {
            target,
            start_ns,
            forced: false,
            patch,
            agreed,
        });
    }

    /// Whether a sysfs record at `wall_ns` belongs to the agent's first round after its start record.
    fn in_start_round(&mut self, wall_ns: u64) -> bool {
        if !self.starting {
            return false;
        }
        match self.start_round_ns {
            None => {
                self.start_round_ns = Some(wall_ns);
                true
            }
            Some(t) if t == wall_ns => true,
            Some(_) => {
                self.starting = false;
                false
            }
        }
    }

    /// Take in one record. `ebpf` says where transitions come from: the kernel events, or sysfs.
    /// With eBPF, the CLOCK_MONOTONIC time at which the kernel started the transition running now: its
    /// `klp_init_transition`, or the `klp_reverse_transition` that turned it round. None without eBPF, or when no
    /// transition is open.
    pub fn kernel_start_ns(&self) -> Option<u64> {
        self.open
            .as_ref()
            .filter(|o| o.patch.is_none())
            .map(|o| o.start_ns)
    }

    /// With eBPF, the earliest CLOCK_MONOTONIC time from which a kernel record belongs to the transition running now.
    /// That is its start, when the agent saw it; else the end of the last transition it saw close, since the kernel
    /// runs one transition at a time and whatever came after that end is this one (the agent started in the middle
    /// of it, or its start event was dropped); else 0, when the agent has seen no transition at all and every record
    /// it holds, all taken since it attached, is from this one.
    pub fn kernel_window_ns(&self) -> u64 {
        self.kernel_start_ns().or(self.last_end_ns).unwrap_or(0)
    }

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
                    true,
                    "lost",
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
                            agreed: true,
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
                let at_start = self.in_start_round(*wall_ns);
                let on = enabled.as_deref() == Some("1");
                let running = *present && transition.as_deref() == Some("1");
                let prev = if *present {
                    self.seen.insert(patch.clone(), (on, running))
                } else {
                    self.seen.remove(patch)
                };
                let mine = self
                    .open
                    .as_ref()
                    .is_some_and(|o| o.patch.as_deref() == Some(patch.as_str()));
                if running && !mine {
                    let target = match prev {
                        Some((was_on, false)) => target_of(!was_on),
                        Some((_, true)) => target_of(on),
                        None if at_start => target_of(on),
                        None => "patched",
                    };
                    let agreed = target_of(on) == target;
                    self.open(
                        target.into(),
                        *wall_ns,
                        Some(patch.clone()),
                        agreed,
                        "ended",
                    );
                } else if running {
                    let o = self.open.as_mut().expect("mine implies open");
                    if target_of(on) == o.target {
                        o.agreed = true;
                    } else if o.agreed {
                        // A reversal, or a completed transition and a new one between two polls.
                        let o = self.open.take().expect("mine implies open");
                        self.close(o, *wall_ns, "ended");
                        self.open(
                            target_of(on).into(),
                            *wall_ns,
                            Some(patch.clone()),
                            true,
                            "ended",
                        );
                    }
                } else if mine {
                    let o = self.open.take().expect("mine implies open");
                    self.close(o, *wall_ns, "ended");
                }
            }
            Record::Start { .. } => {
                self.starting = true;
                self.start_round_ns = None;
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
    fn kernel_start_is_the_open_transitions_start() {
        // With eBPF: the init event's time, then the reversal's, and none once the transition completes.
        let mut m = feed(&[k("klp_init_transition", 5, Some("patched"))], true);
        assert_eq!(m.kernel_start_ns(), Some(5_000_000));
        m.record(&k("klp_reverse_transition", 9, None), true);
        assert_eq!(m.kernel_start_ns(), Some(9_000_000));
        m.record(&k("klp_complete_transition", 12, None), true);
        assert_eq!(m.kernel_start_ns(), None);
        // Without eBPF the kernel's start is not known.
        let m = feed(&[s("p", 5, "0", "1", true)], false);
        assert_eq!(m.kernel_start_ns(), None);
    }

    #[test]
    fn kernel_window_is_the_running_transitions_start_or_the_last_end() {
        // Nothing seen yet (started in the middle of a transition): every record counts.
        let mut m = TransitionMetrics::default();
        assert_eq!(m.kernel_window_ns(), 0);
        m.record(&k("klp_init_transition", 5, Some("patched")), true);
        assert_eq!(m.kernel_window_ns(), 5_000_000);
        m.record(&k("klp_complete_transition", 8, None), true);
        // Between transitions, and in one whose start was dropped: from the last end.
        assert_eq!(m.kernel_window_ns(), 8_000_000);
        m.record(&k("klp_init_transition", 20, Some("unpatched")), true);
        assert_eq!(m.kernel_window_ns(), 20_000_000);
        m.record(&k("klp_reverse_transition", 25, None), true);
        assert_eq!(m.kernel_window_ns(), 25_000_000);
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
            s("q", 900, "1", "0", true),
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

    fn only(m: &TransitionMetrics, want: &[(&str, &str, u64)]) {
        let got: Vec<(String, String, u64)> = m
            .done
            .iter()
            .map(|((t, r), h)| (t.clone(), r.clone(), h.count))
            .collect();
        let want: Vec<(String, String, u64)> = want
            .iter()
            .map(|(t, r, n)| (t.to_string(), r.to_string(), *n))
            .collect();
        assert_eq!(got, want);
    }

    // The sysfs lines the polling agent printed in the kernel test test-metrics on Debian 13 (6.12) on 4 Dec 2026,
    // times made up: each patch's enable began before `enabled` read 1, and its disable, or the reversal of the held
    // enable, flipped `enabled` while `transition` stayed 1.
    #[test]
    fn sysfs_enable_window_and_flip() {
        let m = feed(
            &[
                s("lp", 0, "0", "1", true),
                s("lp", 100, "1", "1", true),
                s("lp", 200, "0", "1", true),
                s("lp", 300, "", "", false),
                s("demo", 1000, "0", "1", true),
                s("demo", 1100, "1", "1", true),
                s("demo", 2600, "0", "1", true),
                s("demo", 4000, "", "", false),
            ],
            false,
        );
        only(&m, &[("patched", "ended", 2), ("unpatched", "ended", 2)]);
        let p = &m.done[&("patched".into(), "ended".into())];
        // lp's enable 0.2 s, demo's held enable 1.6 s: one over 1 s.
        assert_eq!(p.count - p.buckets[3], 1);
        assert!((p.sum - 1.8).abs() < 1e-9);
    }

    // The same test on Debian 12 (6.1): lp's disable was seen before demo's failed enable in one round (records in
    // name order), demo's directory outlived the failure, and the agent never saw it gone before the next enable.
    #[test]
    fn sysfs_next_patch_ends_the_open_one() {
        let m = feed(
            &[
                s("lp", 0, "1", "1", true),
                s("lp", 100, "0", "1", true),
                s("demo", 200, "0", "1", true),
                s("lp", 200, "", "", false),
                s("demo", 300, "0", "0", true),
                s("demo", 400, "1", "1", true),
                s("demo", 1900, "0", "1", true),
                s("demo", 3000, "", "", false),
            ],
            false,
        );
        only(&m, &[("patched", "ended", 3), ("unpatched", "ended", 2)]);
    }

    #[test]
    fn sysfs_disable_window() {
        let m = feed(
            &[
                s("p", 0, "1", "0", true),
                s("p", 100, "1", "1", true),
                s("p", 200, "0", "1", true),
                s("p", 300, "0", "0", true),
            ],
            false,
        );
        only(&m, &[("unpatched", "ended", 1)]);
        assert!((m.done[&("unpatched".into(), "ended".into())].sum - 0.2).abs() < 1e-9);
    }

    #[test]
    fn sysfs_first_round_takes_enabled() {
        let start = Record::Start {
            version: "x".into(),
            kernel: "x".into(),
            wall_ns: 0,
        };
        // At the start a disable already running reads enabled 0; a patch that appears later is being enabled.
        let m = feed(
            &[
                start.clone(),
                s("p", 10, "0", "1", true),
                s("q", 10, "1", "0", true),
                s("p", 500, "", "", false),
                s("r", 600, "0", "1", true),
                s("r", 700, "1", "0", true),
            ],
            false,
        );
        only(&m, &[("patched", "ended", 1), ("unpatched", "ended", 1)]);
        // Without a start record nothing is the first round.
        let m = feed(
            &[s("p", 10, "0", "1", true), s("p", 500, "", "", false)],
            false,
        );
        only(&m, &[("patched", "ended", 1)]);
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
    fn a_reversed_disable_completes_as_patched() {
        let m = feed(
            &[
                k("klp_init_transition", 0, Some("unpatched")),
                k("klp_reverse_transition", 100, None),
                k("klp_complete_transition", 300, None),
            ],
            true,
        );
        only(
            &m,
            &[("patched", "completed", 1), ("unpatched", "reversed", 1)],
        );
    }

    #[test]
    fn every_record_of_the_first_round_belongs_to_it() {
        let start = Record::Start {
            version: "x".into(),
            kernel: "x".into(),
            wall_ns: 0,
        };
        // Two disables already running at the start, read in the same round: both read enabled 0.
        let m = feed(
            &[
                start,
                s("p", 10, "0", "1", true),
                s("q", 10, "0", "1", true),
                s("p", 500, "", "", false),
                s("q", 500, "", "", false),
            ],
            false,
        );
        only(&m, &[("unpatched", "ended", 2)]);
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
