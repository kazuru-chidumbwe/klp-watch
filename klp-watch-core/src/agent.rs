//! Decisions of `klp-watch agent` that need no eBPF and no I/O: which alerts fire and resolve between status
//! rounds, which kernel events are alerts by themselves, the journald priority of every line, and the counters the
//! agent exports to Prometheus.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{
    record::Record,
    status::{Finding, Severity},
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
        Record::Probe {
            attached: false, ..
        } => prio::WARNING,
        Record::Probe { .. } => prio::DEBUG,
        _ => prio::INFO,
    }
}

/// A kernel event that is an alert by itself.
pub fn event_alert(r: &Record, wall_ns: u64) -> Option<Record> {
    let (severity, code, message) = match r {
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
        patch: None,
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
}

impl Counters {
    pub fn count(&mut self, r: &Record) {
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
        }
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
}
