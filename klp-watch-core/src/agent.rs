//! Decisions of `klp-watch agent` that need no eBPF and no I/O: which alerts fire and resolve between status
//! rounds, which kernel events are alerts by themselves, the journald priority of every line, and the counters the
//! agent exports to Prometheus.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{
    record::Record,
    status::{Finding, Severity},
    transitions::TransitionMetrics,
};

/// syslog priorities, as journald reads them from a `<N>` prefix on a line of a service's output.
pub mod prio {
    pub const CRIT: u8 = 2;
    pub const ERR: u8 = 3;
    pub const WARNING: u8 = 4;
    pub const NOTICE: u8 = 5;
    pub const INFO: u8 = 6;
    pub const DEBUG: u8 = 7;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertState {
    /// A condition from the status check began (or changed severity).
    Firing,
    /// A condition from the status check ended.
    Resolved,
    /// A one-off kernel event that is an alert by itself (a failed enable, a forced transition).
    Event,
}

/// The journald priority of an alert.
pub fn alert_priority(severity: Severity, state: AlertState) -> u8 {
    match (state, severity) {
        (AlertState::Resolved, _) => prio::NOTICE,
        (_, Severity::Critical) => prio::CRIT,
        (_, Severity::Unknown) => prio::ERR,
        (_, Severity::Warning) => prio::WARNING,
        (_, Severity::Ok) => prio::INFO,
    }
}

/// The journald priority of any record the agent prints.
pub fn record_priority(r: &Record) -> u8 {
    match r {
        // A transition in progress is normal operation; only a stalled one is a warning or worse.
        Record::Alert { code, .. } if code == "in-transition" => prio::NOTICE,
        Record::Alert {
            severity, state, ..
        } => alert_priority(*severity, *state),
        Record::Klp { ret: Some(v), .. } if *v != 0 => prio::ERR,
        Record::Klp { function, .. } if function == "klp_force_transition" => prio::WARNING,
        Record::Blocked { tasks, .. } if !tasks.is_empty() => prio::WARNING,
        Record::Trampoline {
            effect: Some(_), ..
        } => prio::WARNING,
        Record::Probe {
            attached: false, ..
        } => prio::WARNING,
        Record::Probe { .. } => prio::DEBUG,
        // A transition whose closing step went missing: the record of it is incomplete.
        Record::Transition { result, .. } if result == "lost" => prio::WARNING,
        // A replacement that returned functions to their original code.
        Record::Replaced { returned, .. } if !returned.is_empty() => prio::NOTICE,
        // Lost or unreadable events make the run's record incomplete.
        Record::Stop {
            drops,
            drops_unknown,
            malformed,
            ..
        } if *drops > 0 || *drops_unknown || *malformed > 0 => prio::WARNING,
        _ => prio::INFO,
    }
}

/// "kworker/1:2 in msleep", for the first three tasks, then how many more.
fn trampoline_tasks_text(tasks: &[crate::tasks::TrampolineTask]) -> String {
    let mut s: Vec<String> = tasks
        .iter()
        .take(3)
        .map(|t| format!("{} ({}) in {}", t.comm, t.tid, t.traced))
        .collect();
    if tasks.len() > 3 {
        s.push(format!("{} more", tasks.len() - 3));
    }
    s.join(", ")
}

/// A kernel event that is an alert by itself.
pub fn event_alert(r: &Record, wall_ns: u64) -> Option<Record> {
    use crate::tasks::TrampolineEffect;
    let mut patch = None;
    let (severity, code, message) = match r {
        Record::Trampoline {
            patches,
            effect: Some(effect),
            tasks,
            ..
        } if !tasks.is_empty() => {
            patch = Some(patches.join(", "));
            let what = match effect {
                TrampolineEffect::Stall => {
                    "this kernel cannot walk their stacks reliably, so each holds every live patch transition until \
                     it leaves the traced function"
                }
                TrampolineEffect::HiddenCaller => {
                    "this kernel's stack walk skips the caller of the traced function, so a transition can complete \
                     while that caller still runs the code the patch replaces"
                }
            };
            (
                Severity::Warning,
                "trampoline-on-stack",
                format!(
                    "{} task(s) asleep under a BPF trampoline: {}; {what}",
                    tasks.len(),
                    trampoline_tasks_text(tasks)
                ),
            )
        }
        Record::Klp {
            function,
            ret: Some(v),
            ..
        } if function == "klp_enable_patch" && *v != 0 => (
            Severity::Critical,
            "enable-failed",
            format!("a live patch failed to enable: klp_enable_patch returned {v}"),
        ),
        Record::Klp { function, .. } if function == "klp_force_transition" => (
            Severity::Warning,
            "transition-forced",
            "a live patch transition was forced: tasks were switched without the consistency check"
                .to_string(),
        ),
        _ => return None,
    };
    Some(Record::Alert {
        wall_ns,
        severity,
        code: code.to_string(),
        patch,
        message,
        state: AlertState::Event,
        hint: Some(crate::status::hint(code).to_string()),
    })
}

/// Conditions from the status check that are firing, kept between rounds, so each change is reported once.
#[derive(Debug, Default)]
pub struct AlertTracker {
    active: BTreeMap<(String, String), Finding>,
}

impl AlertTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Compare this round's findings with the firing ones: a new condition, or one whose severity changed,
    /// fires; a condition no longer found resolves. A message that only changes (a growing duration) is not
    /// reported again.
    pub fn update(&mut self, findings: &[Finding], wall_ns: u64) -> Vec<Record> {
        let now: BTreeMap<(String, String), Finding> = findings
            .iter()
            .map(|f| {
                (
                    (f.code.to_string(), f.patch.clone().unwrap_or_default()),
                    f.clone(),
                )
            })
            .collect();
        let mut out = Vec::new();
        for (key, f) in &now {
            if self.active.get(key).map(|o| o.severity) != Some(f.severity) {
                out.push(Record::Alert {
                    wall_ns,
                    severity: f.severity,
                    code: f.code.to_string(),
                    patch: f.patch.clone(),
                    message: f.message.clone(),
                    state: AlertState::Firing,
                    hint: Some(f.hint.to_string()).filter(|h| !h.is_empty()),
                });
            }
        }
        for (key, f) in &self.active {
            if !now.contains_key(key) {
                out.push(Record::Alert {
                    wall_ns,
                    severity: f.severity,
                    code: f.code.to_string(),
                    patch: f.patch.clone(),
                    message: format!("resolved: {}", f.message),
                    state: AlertState::Resolved,
                    hint: None,
                });
            }
        }
        self.active = now;
        out
    }
}

/// Every alert the agent can raise, with its severity: the status findings (`status::evaluate`; the agent keeps its
/// own clock, so it never raises `state-unwritable`, which belongs to `klp-watch status`), the kernel event alerts
/// (`event_alert`, which also turns a `trampoline` record into an alert) and `ebpf-unavailable` (klp-watch agent).
/// The agent exports each at 0 from its start, so a dashboard and `increase()` see the first alert of a kind as a
/// change, not as a new series.
pub const ALERT_CODES: [(&str, Severity); 9] = [
    ("in-transition", Severity::Warning),
    ("transition-stalled", Severity::Critical),
    ("disabled", Severity::Warning),
    ("module-without-patch", Severity::Warning),
    ("unreadable", Severity::Unknown),
    ("enable-failed", Severity::Critical),
    ("transition-forced", Severity::Warning),
    ("ebpf-unavailable", Severity::Warning),
    ("trampoline-on-stack", Severity::Warning),
];

/// Counters the agent exports beside the status metrics. They start at zero when the agent starts, as
/// Prometheus counters may; rules use `increase()`.
#[derive(Debug, Default)]
pub struct Counters {
    /// Kernel events by probed function.
    pub kernel_events: BTreeMap<String, u64>,
    pub enable_failures: u64,
    pub transitions_forced: u64,
    /// Alerts by code and severity.
    pub alerts: BTreeMap<(String, String), u64>,
    /// Events the eBPF program could not send (ring buffer full), from the DROPS map.
    pub ring_drops: u64,
    /// Reads of the DROPS map that failed or went backwards (see [`DropCount`]).
    pub ring_drops_read_errors: u64,
    /// Transition durations and results, and the tasks a running transition waits for.
    pub transitions: TransitionMetrics,
    /// Transitions are taken from the kernel events (eBPF) rather than sysfs.
    pub ebpf: bool,
}

/// The ring buffer drop count as klp-watch knows it, merged from each read of the eBPF program's per-CPU counter.
///
/// The kernel's counters only grow, so the count never goes down: a read that fails, or that sums to less than an
/// earlier read, keeps the last good value, is counted in `read_errors` and marks the count `unknown` until the next
/// good read. A failed read is never taken as zero drops.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DropCount {
    /// The highest sum read so far.
    pub value: u64,
    /// Reads that failed or went backwards.
    pub read_errors: u64,
    /// The last read failed or went backwards, so the kernel's count may be higher than `value`.
    pub unknown: bool,
}

impl DropCount {
    /// Merge one read. Returns the read's error, if any, for the caller to log.
    pub fn update<E>(&mut self, read: Result<u64, E>) -> Option<E> {
        match read {
            Ok(v) if v >= self.value => {
                self.value = v;
                self.unknown = false;
                None
            }
            Ok(_) => {
                self.read_errors += 1;
                self.unknown = true;
                None
            }
            Err(e) => {
                self.read_errors += 1;
                self.unknown = true;
                Some(e)
            }
        }
    }
}

impl Counters {
    /// Counters for a starting agent: every alert in [`ALERT_CODES`] at 0.
    pub fn new() -> Self {
        let mut c = Self::default();
        for (code, severity) in ALERT_CODES {
            c.alerts
                .insert((code.to_string(), severity.label().to_lowercase()), 0);
        }
        c
    }

    pub fn count(&mut self, r: &Record) {
        self.transitions.record(r, self.ebpf);
        match r {
            Record::Klp { function, ret, .. } => {
                *self.kernel_events.entry(function.clone()).or_default() += 1;
                if function == "klp_enable_patch" && ret.is_some_and(|v| v != 0) {
                    self.enable_failures += 1;
                }
                if function == "klp_force_transition" {
                    self.transitions_forced += 1;
                }
            }
            Record::Alert {
                code,
                severity,
                state,
                ..
            } if *state != AlertState::Resolved => {
                *self
                    .alerts
                    .entry((code.clone(), severity.label().to_lowercase()))
                    .or_default() += 1;
            }
            _ => {}
        }
    }

    /// Prometheus text for the agent's own series. `source` is "ebpf" or "poll".
    pub fn prometheus(&self, source: &str) -> String {
        let mut s = String::new();
        let mut family = |name: &str, kind: &str, help: &str, rows: Vec<(String, u64)>| {
            s.push_str(&format!("# HELP {name} {help}\n# TYPE {name} {kind}\n"));
            for (labels, v) in rows {
                s.push_str(&format!("{name}{labels} {v}\n"));
            }
        };
        family(
            "klp_watch_agent_up",
            "gauge",
            "1 while klp-watch agent writes this file.",
            vec![(String::new(), 1)],
        );
        family(
            "klp_watch_agent_ebpf",
            "gauge",
            "1 if the agent traces with eBPF, 0 if it only polls sysfs.",
            vec![(String::new(), u64::from(source == "ebpf"))],
        );
        family(
            "klp_watch_kernel_events_total",
            "counter",
            "Probed live patch kernel functions that ran, by function.",
            self.kernel_events
                .iter()
                .map(|(f, v)| (format!("{{function=\"{f}\"}}"), *v))
                .collect(),
        );
        family(
            "klp_watch_enable_failures_total",
            "counter",
            "Calls of klp_enable_patch that returned an error.",
            vec![(String::new(), self.enable_failures)],
        );
        family(
            "klp_watch_transitions_forced_total",
            "counter",
            "Forced live patch transitions (klp_force_transition).",
            vec![(String::new(), self.transitions_forced)],
        );
        family(
            "klp_watch_alerts_total",
            "counter",
            "Alerts raised by the agent, by code and severity.",
            self.alerts
                .iter()
                .map(|((c, sev), v)| (format!("{{code=\"{c}\",severity=\"{sev}\"}}"), *v))
                .collect(),
        );
        family(
            "klp_watch_ring_drops_total",
            "counter",
            "Kernel events lost because the eBPF ring buffer was full.",
            vec![(String::new(), self.ring_drops)],
        );
        family(
            "klp_watch_ring_drops_read_errors_total",
            "counter",
            "Reads of the eBPF drop counter that failed or went backwards; after one, klp_watch_ring_drops_total \
             keeps its last good value until a read succeeds.",
            vec![(String::new(), self.ring_drops_read_errors)],
        );
        s.push_str(&self.transitions.prometheus());
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(severity: Severity, code: &'static str, patch: &str, message: &str) -> Finding {
        Finding {
            severity,
            code,
            patch: Some(patch.to_string()),
            message: message.to_string(),
            hint: crate::status::hint(code),
        }
    }

    fn klp(function: &str, ret: Option<i64>) -> Record {
        Record::Klp {
            function: function.to_string(),
            ts_ns: 1,
            wall_ns: 2,
            pid: 3,
            tid: 3,
            comm: "insmod".to_string(),
            target: None,
            ret,
            replace: None,
            checks: None,
        }
    }

    #[test]
    fn transition_and_replaced_priorities() {
        let t = |result: &str| Record::Transition {
            wall_ns: 1,
            target: "patched".into(),
            result: result.into(),
            duration_ns: 5,
            passes: Some(1),
            checks: None,
        };
        assert_eq!(record_priority(&t("completed")), prio::INFO);
        assert_eq!(record_priority(&t("lost")), prio::WARNING);
        let r = Record::Replaced {
            wall_ns: 1,
            patch: "c2".into(),
            replaced: vec!["c1".into()],
            returned: vec![],
        };
        assert_eq!(record_priority(&r), prio::INFO);
        let r = Record::Replaced {
            wall_ns: 1,
            patch: "c2".into(),
            replaced: vec!["c1".into()],
            returned: vec!["vmlinux/f,1".into()],
        };
        assert_eq!(record_priority(&r), prio::NOTICE);
    }

    fn states(v: &[Record]) -> Vec<(String, AlertState)> {
        v.iter()
            .map(|r| match r {
                Record::Alert { code, state, .. } => (code.clone(), *state),
                other => panic!("not an alert: {other:?}"),
            })
            .collect()
    }

    #[test]
    fn transition_fires_escalates_and_resolves_once_each() {
        let mut t = AlertTracker::new();
        let warn = finding(
            Severity::Warning,
            "in-transition",
            "demo",
            "demo is patching, for 2 s so far",
        );
        assert_eq!(
            states(&t.update(&[warn], 1)),
            vec![("in-transition".into(), AlertState::Firing)]
        );
        // only the duration in the message changed: nothing new
        let warn2 = finding(
            Severity::Warning,
            "in-transition",
            "demo",
            "demo is patching, for 9 s so far",
        );
        assert!(t.update(&[warn2], 2).is_empty());
        // stalled replaces in-transition
        let crit = finding(
            Severity::Critical,
            "transition-stalled",
            "demo",
            "demo has been patching for 700 s",
        );
        let got = states(&t.update(std::slice::from_ref(&crit), 3));
        assert!(got.contains(&("transition-stalled".into(), AlertState::Firing)));
        assert!(got.contains(&("in-transition".into(), AlertState::Resolved)));
        assert!(t.update(&[crit], 4).is_empty());
        assert_eq!(
            states(&t.update(&[], 5)),
            vec![("transition-stalled".into(), AlertState::Resolved)]
        );
        assert!(t.update(&[], 6).is_empty());
    }

    #[test]
    fn failed_enable_and_forced_transition_are_alerts() {
        let a = event_alert(&klp("klp_enable_patch", Some(-22)), 7).unwrap();
        assert_eq!(record_priority(&a), prio::CRIT);
        assert!(
            matches!(a, Record::Alert { ref code, state: AlertState::Event, .. } if code == "enable-failed")
        );
        assert!(event_alert(&klp("klp_enable_patch", Some(0)), 7).is_none());
        let f = event_alert(&klp("klp_force_transition", None), 7).unwrap();
        assert_eq!(record_priority(&f), prio::WARNING);
        assert!(event_alert(&klp("klp_complete_transition", None), 7).is_none());
    }

    #[test]
    fn tasks_under_a_trampoline_are_an_alert_where_the_effect_is_known() {
        use crate::tasks::{TrampolineEffect, TrampolineTask};
        let task = |tid| TrampolineTask {
            pid: tid,
            tid,
            comm: format!("kworker/{tid}"),
            traced: "msleep".into(),
            stack: Vec::new(),
        };
        let rec = |effect, n: u32| Record::Trampoline {
            wall_ns: 1,
            patches: vec!["p".into(), "q".into()],
            effect,
            tasks: (1..=n).map(task).collect(),
        };
        let a = event_alert(&rec(Some(TrampolineEffect::HiddenCaller), 5), 7).unwrap();
        assert_eq!(record_priority(&a), prio::WARNING);
        match a {
            Record::Alert {
                code,
                patch,
                message,
                state: AlertState::Event,
                hint: Some(hint),
                ..
            } => {
                assert_eq!(code, "trampoline-on-stack");
                assert_eq!(patch.as_deref(), Some("p, q"));
                assert!(
                    message.starts_with(
                        "5 task(s) asleep under a BPF trampoline: kworker/1 (1) in msleep, kworker/2 (2) in msleep, \
                         kworker/3 (3) in msleep, 2 more; "
                    ),
                    "{message}"
                );
                assert!(message.contains("skips the caller"), "{message}");
                assert!(hint.contains("bpftool link"), "{hint}");
            }
            other => panic!("{other:?}"),
        }
        // Exactly three tasks: all named, no "more".
        let three = event_alert(&rec(Some(TrampolineEffect::HiddenCaller), 3), 7).unwrap();
        assert!(
            matches!(three, Record::Alert { ref message, .. }
                if message.contains("kworker/3 (3) in msleep; ") && !message.contains("more")),
            "{three:?}"
        );
        let stall = event_alert(&rec(Some(TrampolineEffect::Stall), 1), 7).unwrap();
        assert!(
            matches!(stall, Record::Alert { ref message, .. } if message.contains("cannot walk their stacks")),
            "{stall:?}"
        );
        // No known effect: the record stays, at info, with no alert.
        assert!(event_alert(&rec(None, 1), 7).is_none());
        assert_eq!(record_priority(&rec(None, 1)), prio::INFO);
        assert_eq!(
            record_priority(&rec(Some(TrampolineEffect::Stall), 1)),
            prio::WARNING
        );
        assert!(event_alert(&rec(Some(TrampolineEffect::Stall), 0), 7).is_none());
    }

    #[test]
    fn priorities() {
        assert_eq!(
            record_priority(&klp("klp_enable_patch", Some(-12))),
            prio::ERR
        );
        assert_eq!(
            record_priority(&klp("klp_complete_transition", None)),
            prio::INFO
        );
        assert_eq!(
            alert_priority(Severity::Critical, AlertState::Resolved),
            prio::NOTICE
        );
        assert_eq!(
            alert_priority(Severity::Unknown, AlertState::Firing),
            prio::ERR
        );
        let in_transition = Record::Alert {
            wall_ns: 1,
            severity: Severity::Warning,
            code: "in-transition".into(),
            patch: None,
            message: String::new(),
            state: AlertState::Firing,
            hint: None,
        };
        assert_eq!(record_priority(&in_transition), prio::NOTICE);
        // A probe that did not attach leaves a gap in the record; one that did is detail.
        let probe = |attached| Record::Probe {
            function: "klp_enable_patch".into(),
            program: "on_enable_patch".into(),
            on_return: false,
            attached,
            error: None,
        };
        assert_eq!(record_priority(&probe(false)), prio::WARNING);
        assert_eq!(record_priority(&probe(true)), prio::DEBUG);
    }

    #[test]
    fn counters_and_metrics() {
        let mut c = Counters::default();
        c.count(&klp("klp_enable_patch", Some(-22)));
        c.count(&klp("klp_enable_patch", Some(0)));
        c.count(&klp("klp_force_transition", None));
        let alert = event_alert(&klp("klp_enable_patch", Some(-22)), 1).unwrap();
        c.count(&alert);
        let text = c.prometheus("ebpf");
        assert!(text.contains("klp_watch_enable_failures_total 1\n"));
        assert!(text.contains("klp_watch_transitions_forced_total 1\n"));
        assert!(text.contains("klp_watch_kernel_events_total{function=\"klp_enable_patch\"} 2\n"));
        assert!(
            text.contains(
                "klp_watch_alerts_total{code=\"enable-failed\",severity=\"critical\"} 1\n"
            )
        );
        assert!(text.contains("klp_watch_agent_ebpf 1\n"));
        assert!(c.prometheus("poll").contains("klp_watch_agent_ebpf 0\n"));
    }

    #[test]
    fn every_alert_code_starts_at_zero() {
        let text = Counters::new().prometheus("ebpf");
        for (code, severity) in ALERT_CODES {
            let sev = severity.label().to_lowercase();
            assert!(
                text.contains(&format!(
                    "klp_watch_alerts_total{{code=\"{code}\",severity=\"{sev}\"}} 0
"
                )),
                "{code} missing:
{text}"
            );
            // Each code has an operator hint, so a code added to status or the agent without one fails here.
            assert!(!crate::status::hint(code).is_empty(), "{code} has no hint");
        }
        // A raised alert adds to the series that is already there.
        let mut c = Counters::new();
        c.count(&event_alert(&klp("klp_enable_patch", Some(-22)), 1).unwrap());
        let text = c.prometheus("ebpf");
        assert!(text.contains(
            "klp_watch_alerts_total{code=\"enable-failed\",severity=\"critical\"} 1
"
        ));
        assert_eq!(text.matches("code=\"enable-failed\"").count(), 1);
    }

    /// A failed read of the drop counter is never taken as zero drops: the count keeps its last good value, the
    /// error is counted, and the count is marked unknown until a read succeeds again.
    #[test]
    fn failed_drop_read_keeps_the_count_and_is_counted() {
        let mut d = DropCount::default();
        assert_eq!(d.update::<&str>(Ok(5)), None);
        assert_eq!((d.value, d.read_errors, d.unknown), (5, 0, false));
        assert_eq!(d.update(Err("EBADF")), Some("EBADF"));
        assert_eq!((d.value, d.read_errors, d.unknown), (5, 1, true));
        // A sum below an earlier one cannot come from the kernel's growing counters.
        assert_eq!(d.update::<&str>(Ok(3)), None);
        assert_eq!((d.value, d.read_errors, d.unknown), (5, 2, true));
        assert_eq!(d.update::<&str>(Ok(7)), None);
        assert_eq!((d.value, d.read_errors, d.unknown), (7, 2, false));
        let c = Counters {
            ring_drops: d.value,
            ring_drops_read_errors: d.read_errors,
            ..Counters::default()
        };
        let text = c.prometheus("ebpf");
        assert!(text.contains("klp_watch_ring_drops_total 7\n"));
        assert!(text.contains("# TYPE klp_watch_ring_drops_read_errors_total counter\n"));
        assert!(text.contains("klp_watch_ring_drops_read_errors_total 2\n"));
    }

    /// A run that lost events, or cannot say how many, ends with a warning, not an informational line.
    #[test]
    fn stop_with_lost_events_is_a_warning() {
        let stop = |drops, drops_unknown, malformed| Record::Stop {
            wall_ns: 0,
            events: 1,
            drops,
            drops_unknown,
            malformed,
        };
        assert_eq!(record_priority(&stop(0, false, 0)), prio::INFO);
        assert_eq!(record_priority(&stop(1, false, 0)), prio::WARNING);
        assert_eq!(record_priority(&stop(0, true, 0)), prio::WARNING);
        assert_eq!(record_priority(&stop(0, false, 1)), prio::WARNING);
    }
}
