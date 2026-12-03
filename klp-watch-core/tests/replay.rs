//! Replay of real agent runs through today's decision code. Each fixture is one run of `klp-watch agent` on a lab
//! guest (29 Nov 2026: Ubuntu 22.04 with 5.15, Debian 13 with 6.12, Ubuntu 26.04 with 7.0) through the scenarios of
//! `scripts/check-agent.sh`: its JSON log (`events.jsonl`), the same lines as journald received them (`stdout.txt`)
//! and the metrics file it left (`kw.prom`). The kernel events in the log are fed to the code again, and what it
//! decides must equal what the agent printed and exported at the time.

use std::collections::BTreeMap;

use klp_watch_core::{
    Record,
    agent::{self, AlertState, Counters},
    status::Severity,
};

struct Run {
    kernel: &'static str,
    events: &'static str,
    stdout: &'static str,
    prom: &'static str,
}

const RUNS: [Run; 3] = [
    Run {
        kernel: "5.15.0-204-generic",
        events: include_str!("fixtures/agent-jammy/events.jsonl"),
        stdout: include_str!("fixtures/agent-jammy/stdout.txt"),
        prom: include_str!("fixtures/agent-jammy/kw.prom"),
    },
    Run {
        kernel: "6.12.118+deb13-amd64",
        events: include_str!("fixtures/agent-trixie/events.jsonl"),
        stdout: include_str!("fixtures/agent-trixie/stdout.txt"),
        prom: include_str!("fixtures/agent-trixie/kw.prom"),
    },
    Run {
        kernel: "7.0.0-44-generic",
        events: include_str!("fixtures/agent-resolute/events.jsonl"),
        stdout: include_str!("fixtures/agent-resolute/stdout.txt"),
        prom: include_str!("fixtures/agent-resolute/kw.prom"),
    },
];

fn records(run: &Run) -> Vec<Record> {
    run.events
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{}: {e}: {l}", run.kernel)))
        .collect()
}

/// The fixtures are the runs they claim to be.
#[test]
fn fixtures_are_whole_runs() {
    for run in &RUNS {
        let r = records(run);
        assert!(
            matches!(r.first(), Some(Record::Start { kernel, .. }) if kernel == run.kernel),
            "{}",
            run.kernel
        );
        assert!(
            matches!(r.last(), Some(Record::Stop { .. })),
            "{}",
            run.kernel
        );
        assert!(
            r.iter().any(|x| matches!(x, Record::Klp { .. })),
            "{}",
            run.kernel
        );
    }
}

/// Every logged line reads back into a record and writes out as the same JSON, so logs from this run stay readable.
#[test]
fn every_line_round_trips() {
    for run in &RUNS {
        for line in run.events.lines() {
            let rec: Record = serde_json::from_str(line).unwrap();
            let a: serde_json::Value = serde_json::from_str(line).unwrap();
            let b: serde_json::Value = serde_json::from_str(&rec.to_line()).unwrap();
            assert_eq!(a, b, "{}: {line}", run.kernel);
        }
    }
}

/// The journald priority of every line is the one the code gives that record today.
#[test]
fn journald_priorities_match() {
    for run in &RUNS {
        let lines: Vec<&str> = run.stdout.lines().collect();
        assert_eq!(lines.len(), run.events.lines().count(), "{}", run.kernel);
        for line in lines {
            let (prefix, json) = line.split_at(3);
            let n: u8 = prefix
                .strip_prefix('<')
                .and_then(|p| p.strip_suffix('>'))
                .and_then(|p| p.parse().ok())
                .unwrap_or_else(|| panic!("{}: no priority prefix: {line}", run.kernel));
            let rec: Record = serde_json::from_str(json).unwrap();
            assert_eq!(agent::record_priority(&rec), n, "{}: {line}", run.kernel);
        }
    }
}

/// The kernel events that are alerts by themselves (a failed enable, a forced transition) give exactly the event
/// alerts the agent printed, in the same order.
#[test]
fn event_alerts_match() {
    for run in &RUNS {
        let r = records(run);
        let computed: Vec<(String, Severity, String)> = r
            .iter()
            .filter_map(|x| agent::event_alert(x, 0))
            .map(|a| match a {
                Record::Alert {
                    code,
                    severity,
                    message,
                    ..
                } => (code, severity, message),
                _ => unreachable!(),
            })
            .collect();
        let logged: Vec<(String, Severity, String)> = r
            .iter()
            .filter_map(|x| match x {
                Record::Alert {
                    code,
                    severity,
                    message,
                    state: AlertState::Event,
                    ..
                } => Some((code.clone(), *severity, message.clone())),
                _ => None,
            })
            .collect();
        assert!(
            !computed.is_empty(),
            "{}: the run has a failed enable and a forced transition",
            run.kernel
        );
        assert_eq!(computed, logged, "{}", run.kernel);
    }
}

/// Firing and resolving alternate for each condition: a condition resolves only while firing, fires again while
/// firing only with a new severity, and resolves with the severity it last fired at.
#[test]
fn alert_stream_is_well_formed() {
    for run in &RUNS {
        let mut active: BTreeMap<(String, Option<String>), Severity> = BTreeMap::new();
        let mut resolutions = 0;
        for x in records(run) {
            let Record::Alert {
                code,
                patch,
                severity,
                state,
                message,
                ..
            } = x
            else {
                continue;
            };
            let key = (code.clone(), patch.clone());
            match state {
                AlertState::Firing => {
                    assert_ne!(
                        active.get(&key),
                        Some(&severity),
                        "{}: {code} fired twice",
                        run.kernel
                    );
                    active.insert(key, severity);
                }
                AlertState::Resolved => {
                    assert_eq!(
                        active.remove(&key),
                        Some(severity),
                        "{}: {code} resolved",
                        run.kernel
                    );
                    assert!(
                        message.starts_with("resolved: "),
                        "{}: {message}",
                        run.kernel
                    );
                    resolutions += 1;
                }
                AlertState::Event => {}
            }
        }
        assert!(
            resolutions > 0,
            "{}: the run resolves at least one condition",
            run.kernel
        );
    }
}

/// Every sample of the families the agent's counters make, from the metrics file.
fn agent_samples(prom: &str) -> BTreeMap<String, u64> {
    const FAMILIES: [&str; 5] = [
        "klp_watch_kernel_events_total",
        "klp_watch_enable_failures_total",
        "klp_watch_transitions_forced_total",
        "klp_watch_alerts_total",
        "klp_watch_ring_drops_total",
    ];
    prom.lines()
        .filter(|l| !l.starts_with('#'))
        .filter(|l| {
            FAMILIES
                .iter()
                .any(|f| l.split(['{', ' ']).next() == Some(*f))
        })
        .map(|l| {
            let (series, v) = l.rsplit_once(' ').unwrap();
            (series.to_string(), v.parse().unwrap())
        })
        .collect()
}

/// Counting the logged records again gives the counters the agent exported.
#[test]
fn counters_match_the_metrics_file() {
    for run in &RUNS {
        let r = records(run);
        let mut c = Counters::default();
        for x in &r {
            c.count(x);
        }
        if let Some(Record::Stop { drops, .. }) = r.last() {
            c.ring_drops = *drops;
        }
        assert_eq!(
            agent_samples(&c.prometheus("ebpf")),
            agent_samples(run.prom),
            "{}",
            run.kernel
        );
    }
}
