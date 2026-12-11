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
//!
//! With eBPF each transition also counts its passes, the calls of `klp_try_complete_transition` while it is open: the
//! kernel makes one when the transition starts and, while a task still holds it, retries about once a second. The
//! verdicts the kernel gave on tasks during it come from the cumulative counts the closing step carries
//! (`record::Checks`): the counts at its close less those at the close before. No verdict falls between two
//! transitions, because the kernel checks tasks only while one runs. The counts are read when the closing step is read
//! from the ring buffer, a moment after the kernel took it, so after a reversal the first verdicts of the reversed
//! transition can fall to the one it turned round. Where the closing step of a transition was lost, its verdicts and
//! those of the next transition are not known.
//!
//! Every transition that ends is also kept as a `transition` record (`take_closed`), which the agent prints.

use std::collections::BTreeMap;

use crate::record::{Checks, Record};

/// Upper bounds of the duration buckets, in seconds: from a transition that completes at once (about 1 ms on Linux
/// 7.0) to one held for an hour. 15 s is the interval of the kernel's fake signal to tasks that still hold a
/// transition, so the 15 s bucket counts the transitions that ended before the first signal could be sent.
pub const BUCKETS: [f64; 11] = [
    0.001, 0.01, 0.1, 1.0, 10.0, 15.0, 60.0, 300.0, 600.0, 1800.0, 3600.0,
];

/// Upper bounds of the pass buckets: one pass for a transition that completes at once, about one more for each
/// second a task holds it.
pub const PASS_BUCKETS: [u64; 11] = [1, 2, 5, 10, 15, 30, 60, 300, 600, 1800, 3600];

#[derive(Clone, Debug, PartialEq)]
struct Open {
    target: String,
    start_ns: u64,
    forced: bool,
    /// Calls of `klp_try_complete_transition` so far (eBPF only).
    passes: u64,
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
struct PassHist {
    buckets: [u64; PASS_BUCKETS.len()],
    count: u64,
    sum: u64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TransitionMetrics {
    open: Option<Open>,
    done: BTreeMap<(String, String), Hist>,
    /// eBPF only: passes per transition, by target and result.
    passes: BTreeMap<(String, String), PassHist>,
    /// eBPF only: the cumulative verdict counts at the last close, from which the next transition's are counted.
    checks_base: Checks,
    /// eBPF only: the counts at the last close were not known, so the next transition's are not either.
    checks_base_lost: bool,
    /// eBPF only: the latest cumulative verdict counts, from a closing step or `set_checks`.
    checks_total: Option<Checks>,
    /// Transitions that ended and have not yet been taken (`take_closed`).
    closed: Vec<Record>,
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
    /// Close `o` at `end_ns` (on the clock it was opened on; `end_wall` is the same moment as wall time). `checks` is
    /// the cumulative verdict count read with the closing step (eBPF), None where it was not read or is not known.
    fn close(&mut self, o: Open, end_ns: u64, end_wall: u64, result: &str, checks: Option<Checks>) {
        let ebpf = o.patch.is_none();
        let (passes, during) = if ebpf {
            self.last_end_ns = Some(end_ns);
            let during = match checks {
                Some(c) => {
                    let d = (!self.checks_base_lost)
                        .then(|| c.since(&self.checks_base))
                        .flatten();
                    self.checks_base = c;
                    self.checks_base_lost = false;
                    d
                }
                None => {
                    self.checks_base_lost = true;
                    None
                }
            };
            (Some(o.passes), during)
        } else {
            (None, None)
        };
        let duration_ns = end_ns.saturating_sub(o.start_ns);
        let secs = duration_ns as f64 / 1e9;
        let key = (o.target.clone(), result.to_string());
        let h = self.done.entry(key.clone()).or_default();
        for (i, le) in BUCKETS.iter().enumerate() {
            if secs <= *le {
                h.buckets[i] += 1;
            }
        }
        h.count += 1;
        h.sum += secs;
        if let Some(n) = passes {
            let p = self.passes.entry(key).or_default();
            for (i, le) in PASS_BUCKETS.iter().enumerate() {
                if n <= *le {
                    p.buckets[i] += 1;
                }
            }
            p.count += 1;
            p.sum += n;
        }
        self.closed.push(Record::Transition {
            wall_ns: end_wall,
            target: o.target,
            result: result.to_string(),
            duration_ns,
            passes,
            checks: during,
        });
    }

    /// Open a transition; one still open is closed first with `superseded` (`lost` with eBPF, where its closing
    /// event went missing, so its verdicts are not known; `ended` from sysfs, where none is expected).
    fn open(
        &mut self,
        target: String,
        start_ns: u64,
        start_wall: u64,
        patch: Option<String>,
        agreed: bool,
        superseded: &str,
    ) {
        if let Some(o) = self.open.take() {
            self.close(o, start_ns, start_wall, superseded, None);
        }
        self.open = Some(Open {
            target,
            start_ns,
            forced: false,
            passes: 0,
            patch,
            agreed,
        });
    }

    /// A closing step with no transition open: the next transition's verdicts count from its counts.
    fn rebase(&mut self, checks: Option<Checks>) {
        match checks {
            Some(c) => {
                self.checks_base = c;
                self.checks_base_lost = false;
            }
            None => self.checks_base_lost = true,
        }
    }

    /// The transitions that ended since the last call, as `transition` records, oldest first.
    pub fn take_closed(&mut self) -> Vec<Record> {
        std::mem::take(&mut self.closed)
    }

    /// The cumulative verdict counts read from the kernel now (eBPF with the hold probes). A read lower than the last
    /// one is not of the same counters and is ignored.
    pub fn set_checks(&mut self, c: Checks) {
        if self.checks_total.is_none_or(|t| c.since(&t).is_some()) {
            self.checks_total = Some(c);
        }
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
                wall_ns,
                target,
                ret,
                checks,
                ..
            } if ebpf && ret.is_none() => {
                if let Some(c) = checks {
                    self.set_checks(*c);
                }
                match function.as_str() {
                    "klp_init_transition" => self.open(
                        target.clone().unwrap_or_else(|| "unknown".into()),
                        *ts_ns,
                        *wall_ns,
                        None,
                        true,
                        "lost",
                    ),
                    "klp_try_complete_transition" => {
                        if let Some(o) = self.open.as_mut() {
                            o.passes += 1;
                        }
                    }
                    "klp_force_transition" => {
                        if let Some(o) = self.open.as_mut() {
                            o.forced = true;
                        }
                    }
                    "klp_reverse_transition" => match self.open.take() {
                        Some(o) => {
                            let next = reverse(&o.target);
                            self.close(o, *ts_ns, *wall_ns, "reversed", *checks);
                            self.open = Some(Open {
                                target: next,
                                start_ns: *ts_ns,
                                forced: false,
                                passes: 0,
                                patch: None,
                                agreed: true,
                            });
                        }
                        None => self.rebase(*checks),
                    },
                    "klp_cancel_transition" => match self.open.take() {
                        Some(o) => self.close(o, *ts_ns, *wall_ns, "cancelled", *checks),
                        None => self.rebase(*checks),
                    },
                    "klp_complete_transition" => match self.open.take() {
                        Some(o) => {
                            let result = if o.forced { "forced" } else { "completed" };
                            self.close(o, *ts_ns, *wall_ns, result, *checks);
                        }
                        // The end of a transition the agent did not see open (it started in the middle of it), or the
                        // complete that follows a cancel: the next transition's verdicts count from here.
                        None => self.rebase(*checks),
                    },
                    _ => {}
                }
            }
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
                        self.close(o, *wall_ns, *wall_ns, "ended", None);
                        self.open(
                            target_of(on).into(),
                            *wall_ns,
                            *wall_ns,
                            Some(patch.clone()),
                            true,
                            "ended",
                        );
                    }
                } else if mine {
                    let o = self.open.take().expect("mine implies open");
                    self.close(o, *wall_ns, *wall_ns, "ended", None);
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
        let name = "klp_watch_transition_passes";
        s.push_str(&format!(
            "# HELP {name} Passes the kernel made over the tasks (calls of klp_try_complete_transition) in each live \
             patch transition, by target and how it ended; eBPF only.\n# TYPE {name} histogram\n"
        ));
        for ((target, result), h) in &self.passes {
            let l = format!("target=\"{target}\",result=\"{result}\"");
            for (i, le) in PASS_BUCKETS.iter().enumerate() {
                s.push_str(&format!(
                    "{name}_bucket{{{l},le=\"{le}\"}} {}\n",
                    h.buckets[i]
                ));
            }
            s.push_str(&format!("{name}_bucket{{{l},le=\"+Inf\"}} {}\n", h.count));
            s.push_str(&format!("{name}_sum{{{l}}} {}\n", h.sum));
            s.push_str(&format!("{name}_count{{{l}}} {}\n", h.count));
        }
        if let Some(c) = &self.checks_total {
            let name = "klp_watch_task_checks_total";
            s.push_str(&format!(
                "# HELP {name} The kernel's checks of a task during live patch transitions \
                 (klp_check_and_switch_task), by verdict: switched, running on another CPU, unreliable stack, \
                 sleeping on a function the transition changes, other.\n# TYPE {name} counter\n"
            ));
            for (verdict, v) in c.rows() {
                s.push_str(&format!("{name}{{verdict=\"{verdict}\"}} {v}\n"));
            }
            if let Some(w) = &c.switches {
                let name = "klp_watch_task_switches_total";
                s.push_str(&format!(
                    "# HELP {name} Tasks switched during live patch transitions, by how: check (the kernel's stack \
                     check in a pass over the tasks), self (the stack check on the task itself, from the scheduler), \
                     exit (no stack check, as the task left the kernel or went idle), forced.\n# TYPE {name} counter\n"
                ));
                for (route, v) in w.rows() {
                    s.push_str(&format!("{name}{{route=\"{route}\"}} {v}\n"));
                }
            }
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
    use crate::record::Switches;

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
            replace: None,
            checks: None,
        }
    }

    /// A kernel step that carries cumulative verdict counts [switched, running, unreliable, sleeping, other].
    fn kc(function: &str, ts_ms: u64, counts: [u64; 5]) -> Record {
        let mut r = k(function, ts_ms, None);
        if let Record::Klp {
            checks, wall_ns, ..
        } = &mut r
        {
            *checks = Some(Checks::from_counts(counts));
            *wall_ns = ts_ms * 1_000_000 + 7;
        }
        r
    }

    /// A `transition` record's target, result, duration, passes and verdicts.
    type Summary = (String, String, u64, Option<u64>, Option<Checks>);

    fn summaries(m: &mut TransitionMetrics) -> Vec<Summary> {
        m.take_closed()
            .into_iter()
            .map(|r| match r {
                Record::Transition {
                    target,
                    result,
                    duration_ns,
                    passes,
                    checks,
                    ..
                } => (target, result, duration_ns, passes, checks),
                other => panic!("not a transition record: {other:?}"),
            })
            .collect()
    }

    #[test]
    fn passes_count_the_kernels_tries_while_open() {
        let mut m = feed(
            &[
                // A try before any transition opens belongs to none.
                k("klp_try_complete_transition", 0, None),
                k("klp_init_transition", 10, Some("patched")),
                k("klp_start_transition", 10, None),
                k("klp_try_complete_transition", 11, None),
                k("klp_try_complete_transition", 1011, None),
                k("klp_try_complete_transition", 2011, None),
                k("klp_complete_transition", 2012, None),
                k("klp_init_transition", 3000, Some("unpatched")),
                k("klp_try_complete_transition", 3001, None),
                k("klp_complete_transition", 3002, None),
            ],
            true,
        );
        let s = summaries(&mut m);
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].3, Some(3));
        assert_eq!(s[0].2, 2_002_000_000);
        assert_eq!(s[1].3, Some(1));
        let p = &m.passes[&("patched".into(), "completed".into())];
        // 3 passes: not in the le=2 bucket, in le=5.
        assert_eq!((p.buckets[1], p.buckets[2], p.count, p.sum), (0, 1, 1, 3));
        assert!(m.take_closed().is_empty());
    }

    #[test]
    fn verdicts_of_each_transition_are_the_counts_since_the_last_close() {
        let mut m = feed(
            &[
                k("klp_init_transition", 0, Some("patched")),
                kc("klp_complete_transition", 5, [40, 0, 0, 0, 0]),
                k("klp_init_transition", 100, Some("patched")),
                // Held: the reversal closes the first part, the complete the reversed one.
                kc("klp_reverse_transition", 900, [70, 3, 0, 12, 0]),
                kc("klp_complete_transition", 950, [95, 3, 0, 12, 0]),
            ],
            true,
        );
        let s = summaries(&mut m);
        assert_eq!(s[0].4, Some(Checks::from_counts([40, 0, 0, 0, 0])));
        assert_eq!(
            (s[1].1.as_str(), s[1].4),
            ("reversed", Some(Checks::from_counts([30, 3, 0, 12, 0])))
        );
        assert_eq!(
            (s[2].0.as_str(), s[2].4),
            ("unpatched", Some(Checks::from_counts([25, 0, 0, 0, 0])))
        );
        // The metric shows the latest cumulative counts.
        assert!(
            m.prometheus()
                .contains("klp_watch_task_checks_total{verdict=\"sleeping_on_patched\"} 12\n")
        );
    }

    #[test]
    fn switches_per_transition_and_as_a_metric() {
        let with = |r: Record, w: [u64; 4]| {
            let mut r = r;
            if let Record::Klp {
                checks: Some(c), ..
            } = &mut r
            {
                c.switches = Some(Switches::from_counts(w));
            }
            r
        };
        let mut m = feed(
            &[
                k("klp_init_transition", 0, Some("patched")),
                with(
                    kc("klp_complete_transition", 5, [40, 0, 0, 0, 0]),
                    [30, 10, 2, 0],
                ),
                k("klp_init_transition", 100, Some("unpatched")),
                with(
                    kc("klp_complete_transition", 900, [60, 4, 0, 9, 0]),
                    [35, 25, 3, 7],
                ),
            ],
            true,
        );
        let s = summaries(&mut m);
        // The first transition counts from zero, the second from the first's close.
        assert_eq!(
            s[0].4.and_then(|c| c.switches),
            Some(Switches::from_counts([30, 10, 2, 0]))
        );
        assert_eq!(
            s[1].4.and_then(|c| c.switches),
            Some(Switches::from_counts([5, 15, 1, 7]))
        );
        m.set_checks(Checks {
            switches: Some(Switches::from_counts([35, 25, 3, 7])),
            ..Checks::from_counts([60, 4, 0, 9, 0])
        });
        let t = m.prometheus();
        assert!(t.contains("# TYPE klp_watch_task_switches_total counter\n"));
        assert!(t.contains("klp_watch_task_switches_total{route=\"self\"} 25\n"));
        assert!(t.contains("klp_watch_task_switches_total{route=\"forced\"} 7\n"));
    }

    #[test]
    fn verdicts_are_unknown_after_a_lost_close_or_a_failed_read() {
        let mut m = feed(
            &[
                k("klp_init_transition", 0, Some("patched")),
                // Its complete was lost: the next init closes it as lost, with unknown verdicts.
                k("klp_init_transition", 100, Some("patched")),
                kc("klp_complete_transition", 200, [50, 0, 0, 0, 0]),
                // Known again from that close on.
                k("klp_init_transition", 300, Some("patched")),
                kc("klp_complete_transition", 310, [60, 0, 0, 0, 0]),
                // A close whose counts were not read makes this one and the next unknown.
                k("klp_init_transition", 400, Some("patched")),
                k("klp_complete_transition", 410, None),
                k("klp_init_transition", 500, Some("patched")),
                kc("klp_complete_transition", 510, [80, 0, 0, 0, 0]),
            ],
            true,
        );
        let checks: Vec<Option<Checks>> = summaries(&mut m).into_iter().map(|s| s.4).collect();
        assert_eq!(
            checks,
            vec![
                None,
                None,
                Some(Checks::from_counts([10, 0, 0, 0, 0])),
                None,
                None
            ]
        );
    }

    #[test]
    fn a_close_with_nothing_open_moves_the_base() {
        // The agent started in the middle of a transition: its complete is not a summary, but the next
        // transition's verdicts count from it.
        let mut m = feed(
            &[
                kc("klp_complete_transition", 5, [500, 9, 0, 70, 0]),
                k("klp_init_transition", 100, Some("patched")),
                kc("klp_complete_transition", 101, [520, 9, 0, 70, 0]),
            ],
            true,
        );
        let s = summaries(&mut m);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].4, Some(Checks::from_counts([20, 0, 0, 0, 0])));
    }

    #[test]
    fn a_lower_read_of_the_counters_is_ignored() {
        let mut m = TransitionMetrics::default();
        m.set_checks(Checks::from_counts([10, 1, 0, 2, 0]));
        m.set_checks(Checks::from_counts([9, 1, 0, 2, 0]));
        assert_eq!(m.checks_total, Some(Checks::from_counts([10, 1, 0, 2, 0])));
        m.set_checks(Checks::from_counts([12, 1, 0, 2, 0]));
        assert_eq!(m.checks_total, Some(Checks::from_counts([12, 1, 0, 2, 0])));
    }

    #[test]
    fn sysfs_transitions_have_no_passes_or_verdicts() {
        let mut m = feed(
            &[s("p", 0, "0", "1", true), s("p", 700, "1", "0", true)],
            false,
        );
        let s = summaries(&mut m);
        assert_eq!(
            s,
            vec![("patched".into(), "ended".into(), 700_000_000, None, None)]
        );
        assert!(m.passes.is_empty());
        let t = m.prometheus();
        assert!(t.contains("# TYPE klp_watch_transition_passes histogram\n"));
        assert!(!t.contains("klp_watch_transition_passes_count"));
        assert!(!t.contains("klp_watch_task_checks_total"));
    }

    #[test]
    fn the_15_second_bucket_splits_transitions_at_the_first_fake_signal() {
        let m = feed(
            &[
                k("klp_init_transition", 0, Some("patched")),
                k("klp_complete_transition", 14_000, None),
                k("klp_init_transition", 20_000, Some("patched")),
                k("klp_complete_transition", 36_000, None),
            ],
            true,
        );
        let h = &m.done[&("patched".into(), "completed".into())];
        assert_eq!(BUCKETS[5], 15.0);
        // 14 s is in the 15 s bucket, 16 s is not; both are in the 60 s bucket.
        assert_eq!((h.buckets[4], h.buckets[5], h.buckets[6]), (0, 1, 2));
        assert!(
            m.prometheus().contains(
                "klp_watch_transition_duration_seconds_bucket{target=\"patched\",result=\"completed\",le=\"15\"} 1\n"
            )
        );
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
