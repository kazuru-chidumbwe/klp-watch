//! `klp-watch agent`: the always-on service. Traces live patch events with eBPF (or polls sysfs where eBPF is not
//! available), checks status every few seconds, raises alerts when a condition starts or ends, writes every line
//! with a journald priority, and keeps Prometheus metrics in a textfile.

use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, anyhow};
use klp_watch_core::{
    agent::{self, AlertState, AlertTracker, Counters},
    clock,
    record::{self, Record},
    status::{self, Inputs, Severity},
    sysfs::Snapshot,
    tasks::{self, BlockTracker},
};
use tokio::signal::unix::{SignalKind, signal};

use super::{PROC, SYSFS, Tracer, check_sysfs, drain, kernel_release, wall_now};

pub const USAGE: &str = "\
klp-watch agent: always-on live patch monitoring with alerts, for systemd (eBPF needs root; without it the agent
polls sysfs).

Usage: klp-watch agent [--status-every SECS] [--stall-after SECS] [--textfile FILE] [--json-log FILE]
                       [--poll-ms N] [--blocked-after-ms N] [--stacks] [--no-ebpf] [--no-priority]

  --status-every SECS  how often to check status and raise or resolve alerts (default 15)
  --stall-after SECS   a transition seen for longer than this is CRITICAL (default 600)
  --textfile FILE      keep Prometheus metrics in FILE for the node_exporter textfile collector
  --json-log FILE      also append every JSON line to FILE (for Wazuh, Filebeat and similar)
  --poll-ms N          how often to read sysfs and task states (default 1000)
  --blocked-after-ms N report blocking tasks once a transition has run this long (default 2000)
  --stacks             add each blocking task's kernel stack
  --no-ebpf            poll sysfs only
  --no-priority        no <N> journald priority prefix on stdout lines

Every line is one JSON object. Alerts are lines with \"event\":\"alert\" and a state of firing, resolved or event.
Stop with SIGTERM.";

struct Options {
    status_every: u64,
    stall_after: u64,
    textfile: Option<PathBuf>,
    json_log: Option<PathBuf>,
    poll_ms: u64,
    blocked_after_ms: u64,
    stacks: bool,
    ebpf: bool,
    priority: bool,
}

fn parse(args: &[String]) -> anyhow::Result<Option<Options>> {
    let mut o = Options {
        status_every: 15,
        stall_after: 600,
        textfile: None,
        json_log: None,
        poll_ms: 1000,
        blocked_after_ms: 2000,
        stacks: false,
        ebpf: true,
        priority: true,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = |name: &str| -> anyhow::Result<String> {
            it.next()
                .cloned()
                .ok_or_else(|| anyhow!("{name} needs a value"))
        };
        let number = |name: &str, v: String| -> anyhow::Result<u64> {
            v.parse()
                .with_context(|| format!("{name}: not a number: {v}"))
        };
        match a.as_str() {
            "--status-every" => o.status_every = number(a, value(a)?)?.max(1),
            "--stall-after" => o.stall_after = number(a, value(a)?)?,
            "--textfile" => o.textfile = Some(PathBuf::from(value(a)?)),
            "--json-log" => o.json_log = Some(PathBuf::from(value(a)?)),
            "--poll-ms" => o.poll_ms = number(a, value(a)?)?.max(50),
            "--blocked-after-ms" => o.blocked_after_ms = number(a, value(a)?)?,
            "--stacks" => o.stacks = true,
            "--no-ebpf" => o.ebpf = false,
            "--no-priority" => o.priority = false,
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(None);
            }
            other => return Err(anyhow!("unknown argument {other}\n\n{USAGE}")),
        }
    }
    Ok(Some(o))
}

/// Where the agent's lines go: stdout with a journald priority prefix, and optionally a JSON log file.
struct Output {
    priority: bool,
    log: Option<std::fs::File>,
    counters: Counters,
}

impl Output {
    fn emit(&mut self, r: &Record) {
        self.counters.count(r);
        let line = r.to_line();
        {
            let mut out = std::io::stdout().lock();
            let _ = if self.priority {
                writeln!(out, "<{}>{line}", agent::record_priority(r))
            } else {
                writeln!(out, "{line}")
            };
            let _ = out.flush();
        }
        if let Some(f) = self.log.as_mut() {
            let _ = writeln!(f, "{line}");
        }
        // A kernel event that is an alert by itself gets its own alert line right after it.
        if let Some(alert) = agent::event_alert(r, wall_now()) {
            self.emit(&alert);
        }
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// One status round: evaluate, raise or resolve alerts, refresh the textfile.
fn status_round(
    o: &Options,
    out: &mut Output,
    alerts: &mut AlertTracker,
    since: &mut BTreeMap<String, u64>,
    source: &str,
) {
    let now = now_secs();
    let patches = status::read_patches(Path::new(SYSFS));
    if let Ok(Some(list)) = &patches {
        *since = status::transition_since(since, list, now);
    }
    let report = status::evaluate(Inputs {
        kernel: kernel_release(),
        tainted_livepatch: status::tainted_livepatch(Path::new("/proc/sys/kernel/tainted")),
        patches,
        livepatch_modules: status::livepatch_modules(Path::new("/sys/module")),
        transition_since: since.clone(),
        now,
        stall_after: o.stall_after,
    });
    for a in alerts.update(&report.findings, wall_now()) {
        out.emit(&a);
    }
    if let Some(path) = &o.textfile {
        let text = report.prometheus() + &out.counters.prometheus(source);
        if let Err(e) = status::write_atomic(path, &text) {
            // Reported once per round; the stale-metrics alert rule catches a lasting failure.
            log::warn!("write {}: {e}", path.display());
        }
    }
}

pub async fn run(args: &[String]) -> anyhow::Result<()> {
    let Some(o) = parse(args)? else {
        return Ok(());
    };
    let log = match &o.json_log {
        Some(p) => Some(
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)
                .with_context(|| format!("open {}", p.display()))?,
        ),
        None => None,
    };
    let mut out = Output {
        priority: o.priority,
        log,
        counters: Counters::default(),
    };

    let mut probes = Vec::new();
    let tracer = if o.ebpf {
        match Tracer::load(&mut |r: &Record| probes.push(r.clone())) {
            Ok(t) => Some(t),
            Err(e) => {
                probes.push(Record::Alert {
                    wall_ns: wall_now(),
                    severity: Severity::Warning,
                    code: "ebpf-unavailable".to_string(),
                    patch: None,
                    message: format!(
                        "eBPF tracing is not available ({e:#}); polling sysfs only, so failed enables and \
                         forced transitions are not seen"
                    ),
                    state: AlertState::Event,
                });
                None
            }
        }
    } else {
        None
    };
    let source = if tracer.is_some() { "ebpf" } else { "poll" };
    out.emit(&Record::Start {
        version: env!("CARGO_PKG_VERSION").to_string(),
        kernel: kernel_release(),
        wall_ns: wall_now(),
    });
    for p in &probes {
        out.emit(p);
    }
    let mut tracer = tracer;

    let mut snapshot = Snapshot::new();
    check_sysfs(&mut snapshot, &mut |r: &Record| out.emit(r));
    let mut alerts = AlertTracker::new();
    let mut since = BTreeMap::new();
    status_round(&o, &mut out, &mut alerts, &mut since, source);

    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut tick = tokio::time::interval(Duration::from_millis(o.poll_ms));
    let mut status_tick = tokio::time::interval(Duration::from_secs(o.status_every));
    status_tick.tick().await; // the first round already ran
    let mut blocked = BlockTracker::new(o.blocked_after_ms * 1_000_000);
    let (mut events, mut malformed) = (0u64, 0u64);

    loop {
        tokio::select! {
            _ = sigint.recv() => break,
            _ = sigterm.recv() => break,
            guard = async {
                match tracer.as_mut() {
                    Some(t) => t.fd.readable_mut().await,
                    None => std::future::pending().await,
                }
            } => {
                let mut guard = guard?;
                drain(guard.get_inner_mut(), &mut events, &mut malformed, &mut |r: &Record| out.emit(r));
                guard.clear_ready();
                check_sysfs(&mut snapshot, &mut |r: &Record| out.emit(r));
            }
            _ = tick.tick() => {
                check_sysfs(&mut snapshot, &mut |r: &Record| out.emit(r));
                let transition = snapshot
                    .iter()
                    .find(|(_, s)| s.in_transition())
                    .map(|(name, s)| (name.as_str(), s.target_state()));
                let stacks = o.stacks;
                if let Some(rep) = blocked.poll(clock::monotonic_ns(), transition, || tasks::scan(Path::new(PROC), stacks)) {
                    out.emit(&Record::Blocked {
                        wall_ns: wall_now(),
                        patch: rep.patch,
                        target: record::target_name(rep.target_state),
                        transition_ms: rep.transition_ms,
                        tasks: rep.tasks,
                    });
                }
            }
            _ = status_tick.tick() => {
                if let Some(t) = tracer.as_ref() {
                    out.counters.ring_drops = t.dropped();
                }
                status_round(&o, &mut out, &mut alerts, &mut since, source);
            }
        }
    }

    if let Some(t) = tracer.as_mut() {
        drain(
            t.fd.get_mut(),
            &mut events,
            &mut malformed,
            &mut |r: &Record| out.emit(r),
        );
    }
    let drops = tracer.as_ref().map_or(0, |t| t.dropped());
    out.counters.ring_drops = drops;
    status_round(&o, &mut out, &mut alerts, &mut since, source);
    out.emit(&Record::Stop {
        wall_ns: wall_now(),
        events,
        drops,
        malformed,
    });
    Ok(())
}
