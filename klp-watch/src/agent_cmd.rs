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
    jsonlog::JsonLog,
    notify::{self, Alert as NotifyAlert, Notifier, Policy, Target},
    record::{self, Record},
    status::{self, Inputs, ReplaceWatch, Severity, TextfileGate, TextfileNote},
    sysfs::Snapshot,
    tasks::{self, BlockTracker, PacedScan, TrampolineCheck},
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
  --state FILE         keep the transition clock in FILE, so a restarted agent keeps a transition's age
                       (default /run/klp-watch/agent-state.json)
  --no-state           keep no clock: after a restart a transition's age counts from the restart
  --textfile FILE      keep Prometheus metrics in FILE for the node_exporter textfile collector
  --json-log FILE      also append every JSON line to FILE (for Wazuh, Filebeat and similar)
  --poll-ms N          how often to read sysfs and task states (default 1000); reading every thread's
                       state is spaced so it takes at most 10% of one CPU on hosts with many threads
  --blocked-after-ms N report blocking tasks once a transition has run this long (default 2000)
  --stacks             add each blocking task's kernel stack
  --no-ebpf            poll sysfs only
  --no-priority        no <N> journald priority prefix on stdout lines

Notifications (sent with curl and sendmail, off the main loop; a webhook is given up after 15 s, a sendmail
run after 30 s):
  --webhook-file FILE  targets, one per line: `generic URL`, `slack URL` or `teams URL` (a bare URL is generic).
                       URLs carry secrets, so they are read from a file and never logged; under systemd use
                       LoadCredential= and pass ${CREDENTIALS_DIRECTORY}/webhooks
  --mail-to ADDR       mail alerts to ADDR (repeatable), through sendmail -t
  --sendmail PATH      sendmail program (default /usr/sbin/sendmail)
  --curl PATH          curl program (default curl)
  --notify-min LEVEL   warning or critical (default warning)
  --notify-cooldown S  a repeated event of the same kind is sent again only after S seconds (default 600)
  --notify-max-per-hour N  cap on notifications an hour (default 30); the next one says how many were held back
  --notify-test        send one test message to every webhook and mail target, then exit: 0 when every target
                       accepted it, 1 when any did not (each result on its own line, never the URL); no eBPF, no
                       live patch needed

Every line is one JSON object. Alerts are lines with \"event\":\"alert\" and a state of firing, resolved or event.
Stop with SIGTERM.";

struct Options {
    status_every: u64,
    stall_after: u64,
    state: Option<PathBuf>,
    textfile: Option<PathBuf>,
    json_log: Option<PathBuf>,
    poll_ms: u64,
    blocked_after_ms: u64,
    stacks: bool,
    ebpf: bool,
    priority: bool,
    webhook_file: Option<PathBuf>,
    mail_to: Vec<String>,
    sendmail: PathBuf,
    curl: PathBuf,
    policy: Policy,
    notify_test: bool,
}

fn parse(args: &[String]) -> anyhow::Result<Option<Options>> {
    let mut o = Options {
        status_every: 15,
        stall_after: 600,
        state: Some(PathBuf::from("/run/klp-watch/agent-state.json")),
        textfile: None,
        json_log: None,
        poll_ms: 1000,
        blocked_after_ms: 2000,
        stacks: false,
        ebpf: true,
        priority: true,
        webhook_file: None,
        mail_to: Vec::new(),
        sendmail: PathBuf::from("/usr/sbin/sendmail"),
        curl: PathBuf::from("curl"),
        policy: Policy::default(),
        notify_test: false,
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
            "--state" => o.state = Some(PathBuf::from(value(a)?)),
            "--no-state" => o.state = None,
            "--textfile" => o.textfile = Some(PathBuf::from(value(a)?)),
            "--json-log" => o.json_log = Some(PathBuf::from(value(a)?)),
            "--poll-ms" => o.poll_ms = number(a, value(a)?)?.max(50),
            "--blocked-after-ms" => o.blocked_after_ms = number(a, value(a)?)?,
            "--stacks" => o.stacks = true,
            "--no-ebpf" => o.ebpf = false,
            "--no-priority" => o.priority = false,
            "--webhook-file" => o.webhook_file = Some(PathBuf::from(value(a)?)),
            "--mail-to" => o.mail_to.push(value(a)?),
            "--sendmail" => o.sendmail = PathBuf::from(value(a)?),
            "--curl" => o.curl = PathBuf::from(value(a)?),
            "--notify-min" => {
                o.policy.min_severity = match value(a)?.as_str() {
                    "warning" => Severity::Warning,
                    "critical" => Severity::Critical,
                    v => return Err(anyhow!("--notify-min: warning or critical, not {v}")),
                }
            }
            "--notify-cooldown" => o.policy.cooldown_secs = number(a, value(a)?)?,
            "--notify-max-per-hour" => {
                o.policy.max_per_hour = u32::try_from(number(a, value(a)?)?).unwrap_or(u32::MAX)
            }
            "--notify-test" => o.notify_test = true,
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(None);
            }
            other => return Err(anyhow!("unknown argument {other}\n\n{USAGE}")),
        }
    }
    Ok(Some(o))
}

/// Notification targets and the policy that decides what to send.
struct Delivery {
    notifier: Notifier,
    targets: Vec<Target>,
    mail_to: Vec<String>,
    sendmail: PathBuf,
    curl: PathBuf,
    host: String,
}

/// A file only the agent can read, removed when dropped.
struct PrivateFile(PathBuf);

impl PrivateFile {
    fn create(tag: &str, contents: &str) -> std::io::Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("klp-watch-{}-{n}-{tag}", std::process::id()));
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p)?;
        f.write_all(contents.as_bytes())?;
        Ok(Self(p))
    }
}

impl Drop for PrivateFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Quote a value for a curl config file.
fn curl_quote(v: &str) -> String {
    format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\""))
}

/// POST `body` to the target with curl. The URL and the body go in private files, never on the command line.
fn post(curl: &Path, url: &str, body: &str) -> Result<(), String> {
    let data = PrivateFile::create("body", body).map_err(|e| format!("temporary file: {e}"))?;
    let config = format!(
        "url = {}\nheader = \"Content-Type: application/json\"\ndata-binary = {}\nmax-time = 15\nsilent\nshow-error\nfail\n",
        curl_quote(url),
        curl_quote(&format!("@{}", data.0.display()))
    );
    let cfg = PrivateFile::create("curl", &config).map_err(|e| format!("temporary file: {e}"))?;
    let out = std::process::Command::new(curl)
        .arg("--config")
        .arg(&cfg.0)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("run {}: {e}", curl.display()))?;
    if out.status.success() {
        Ok(())
    } else {
        // curl's own message names the failure (status code, timeout); it does not print the URL's path.
        Err(format!(
            "curl exit {}: {}",
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr)
                .trim()
                .replace(url, "<url>")
        ))
    }
}

/// How long one sendmail run may take. A sendmail that hangs (a stuck relay, a full queue) is killed after this, so
/// a notification thread never outlives it and no sendmail process is left behind.
const MAIL_TIMEOUT: Duration = Duration::from_secs(30);

fn mail(sendmail: &Path, message: &str) -> Result<(), String> {
    mail_within(sendmail, message, MAIL_TIMEOUT)
}

fn mail_within(sendmail: &Path, message: &str, timeout: Duration) -> Result<(), String> {
    let mut child = std::process::Command::new(sendmail)
        .arg("-t")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("run {}: {e}", sendmail.display()))?;
    if let Some(mut stdin) = child.stdin.take()
        && let Err(e) = stdin.write_all(message.as_bytes())
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("write to sendmail: {e}"));
    }
    // stdin is closed here (dropped above), so sendmail has the whole message; now wait for it, at most `timeout`.
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(100))
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "sendmail did not finish within {} s; stopped",
                    timeout.as_secs()
                ));
            }
            Err(e) => return Err(format!("wait for sendmail: {e}")),
        }
    };
    if status.success() {
        Ok(())
    } else {
        Err(format!("sendmail exit {}", status.code().unwrap_or(-1)))
    }
}

impl Delivery {
    /// Send one alert to every target, each on its own thread so a slow endpoint never holds the agent up.
    /// Failures are logged with the target's kind and position, never its URL.
    fn send(&mut self, r: &Record) {
        let Some(alert) = NotifyAlert::from_record(r) else {
            return;
        };
        let Some(s) = self.notifier.decide(&alert, now_secs()) else {
            return;
        };
        for (i, t) in self.targets.iter().enumerate() {
            let (curl, url, body) = (
                self.curl.clone(),
                t.url().to_string(),
                notify::webhook_body(t, &s, &self.host),
            );
            let label = format!("{} target {}", t.kind(), i + 1);
            std::thread::spawn(move || {
                if let Err(e) = post(&curl, &url, &body) {
                    eprintln!("<4>klp-watch: notify {label} failed: {e}");
                }
            });
        }
        if !self.mail_to.is_empty() {
            let (sendmail, message) = (
                self.sendmail.clone(),
                notify::mail_message(&self.mail_to, &s, &self.host),
            );
            std::thread::spawn(move || {
                if let Err(e) = mail(&sendmail, &message) {
                    eprintln!("<4>klp-watch: notify mail failed: {e}");
                }
            });
        }
    }
}

/// Where the agent's lines go: stdout with a journald priority prefix, optionally a JSON log file, and the
/// notification targets.
struct Output {
    priority: bool,
    log: Option<JsonLog>,
    counters: Counters,
    delivery: Option<Delivery>,
    /// Which patches a cumulative patch replaced; fed the enable probe's records as they pass.
    replaced: ReplaceWatch,
}

impl Output {
    fn emit(&mut self, r: &Record) {
        self.counters.count(r);
        self.replaced.event(r);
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
            let _ = f.write_line(&line);
        }
        if let Some(d) = self.delivery.as_mut() {
            d.send(r);
        }
        // A kernel event that is an alert by itself gets its own alert line right after it.
        if let Some(alert) = agent::event_alert(r, wall_now()) {
            self.emit(&alert);
        }
        // A transition that this record ended gets its `transition` line next.
        for t in self.counters.transitions.take_closed() {
            self.emit(&t);
        }
    }

    /// A note about the agent's own metrics file, on standard error with a journald priority. It is about the
    /// agent, not about live patches, so it is not a JSON line and is not sent to notification targets.
    fn note(&self, path: &Path, n: &TextfileNote) {
        let dir = path.parent().unwrap_or(path).display();
        let (prio, text) = match n {
            TextfileNote::Missing => (
                agent::prio::WARNING,
                format!(
                    "{dir} does not exist, so metrics are not written (no node_exporter textfile collector here?); \
                     under systemd, restart klp-watch.service once it exists"
                ),
            ),
            TextfileNote::Back => (
                agent::prio::NOTICE,
                format!("{dir} exists again; writing metrics to {}", path.display()),
            ),
            TextfileNote::Failed(e) => (
                agent::prio::WARNING,
                format!(
                    "cannot write {}: {e}; under systemd a folder created after the start stays read-only for the \
                     service until klp-watch.service is restarted",
                    path.display()
                ),
            ),
            TextfileNote::Recovered => (
                agent::prio::NOTICE,
                format!("writing metrics to {} again", path.display()),
            ),
        };
        if self.priority {
            eprintln!("<{prio}>klp-watch: {text}");
        } else {
            eprintln!("klp-watch: {text}");
        }
    }
}

/// When the agent first saw each patch in transition. With a state file it is saved every status round and resumed
/// at start (`status::resume_clock`), so restarting the agent does not reset the age of a transition that is
/// already stalled.
struct Clock {
    since: BTreeMap<String, u64>,
    path: Option<PathBuf>,
    failing: bool,
}

impl Clock {
    fn resume(path: Option<PathBuf>, stall_after: u64) -> Self {
        let since = match &path {
            Some(p) => status::resume_clock(
                status::load_state(p),
                status::saved_at(p),
                now_secs(),
                stall_after,
            ),
            None => BTreeMap::new(),
        };
        Self {
            since,
            path,
            failing: false,
        }
    }

    /// Save the clock. A failure is noted on standard error once when it starts and once when it ends.
    fn save(&mut self, priority: bool) {
        let Some(p) = &self.path else {
            return;
        };
        let note = match status::save_state(p, &self.since) {
            Ok(()) if self.failing => {
                self.failing = false;
                (
                    5,
                    format!("transition clock saved again in {}", p.display()),
                )
            }
            Err(e) if !self.failing => {
                self.failing = true;
                (
                    4,
                    format!(
                        "cannot keep the transition clock in {}: {e}; a restart will count transition ages from the restart",
                        p.display()
                    ),
                )
            }
            _ => return,
        };
        if priority {
            eprintln!("<{}>klp-watch: {}", note.0, note.1);
        } else {
            eprintln!("klp-watch: {}", note.1);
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
    clock: &mut Clock,
    gate: &mut TextfileGate,
    scans: &mut PacedScan,
    source: &str,
) {
    let now = now_secs();
    let patches = status::read_patches(Path::new(SYSFS));
    if let Ok(Some(list)) = &patches {
        // Patches a cumulative patch replaced since the last round, and the functions that returned to original code.
        for r in out.replaced.update(list, wall_now()) {
            out.emit(&r);
        }
        // With eBPF a new transition's age counts from the kernel's start of it, not from this round.
        let kernel_start = out.counters.transitions.kernel_start_ns().map(|start| {
            now.saturating_sub(clock::monotonic_ns().saturating_sub(start) / 1_000_000_000)
        });
        clock.since = status::transition_since_from(&clock.since, list, now, kernel_start);
    }
    // Progress of a running transition: the tasks not yet in its target state.
    out.counters.transitions.tasks_pending = match &patches {
        Ok(Some(list)) => list.iter().find(|p| p.transition == Some(true)).map(|p| {
            let target = i64::from(p.enabled == Some(true));
            let found = scans.tasks((&p.name, target), clock::monotonic_ns, || {
                tasks::scan(Path::new(PROC), o.stacks)
            });
            tasks::blocking(found, target).len() as u64
        }),
        _ => None,
    };
    clock.save(o.priority);
    let report = status::evaluate(Inputs {
        kernel: kernel_release(),
        tainted_livepatch: status::tainted_livepatch(Path::new("/proc/sys/kernel/tainted")),
        patches,
        livepatch_modules: status::livepatch_modules(Path::new("/sys/module")),
        transition_since: clock.since.clone(),
        now,
        stall_after: o.stall_after,
    });
    for a in alerts.update(&report.findings, wall_now()) {
        out.emit(&a);
    }
    if let Some(path) = &o.textfile {
        // A missing folder (no node_exporter on this host) and a write that keeps failing are each reported
        // once, when they start and when they end, not every round; the stale-metrics alert rule catches a
        // lasting failure.
        let (write, note) = gate.check(path);
        if let Some(n) = note {
            out.note(path, &n);
        }
        if write {
            let text = report.prometheus() + &out.counters.prometheus(source);
            let result = status::write_atomic(path, &text).map_err(|e| e.to_string());
            if let Some(n) = gate.written(result) {
                out.note(path, &n);
            }
        }
    }
}

fn host_name() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .unwrap_or_default()
        .trim()
        .to_string()
}

/// The message `--notify-test` sends: an event of its own code, at severity OK, so no receiver mistakes it for an
/// alert about a patch.
fn test_message() -> notify::Send {
    notify::Send {
        alert: NotifyAlert {
            severity: Severity::Ok,
            code: "notify-test".to_string(),
            patch: None,
            message: "klp-watch test notification; no action needed".to_string(),
            state: AlertState::Event,
            wall_ns: wall_now(),
            hint: None,
        },
        suppressed_before: 0,
    }
}

/// `--notify-test`: send the test message to every target, one after the other (each bounded: 15 s for a webhook,
/// 30 s for sendmail), print one line per target, and fail when any target did not accept it.
fn notify_test(o: &Options, targets: &[Target]) -> anyhow::Result<()> {
    if targets.is_empty() && o.mail_to.is_empty() {
        return Err(anyhow!(
            "--notify-test: no targets; give --webhook-file FILE, --mail-to ADDR or both"
        ));
    }
    let (s, host) = (test_message(), host_name());
    let mut results = Vec::new();
    for (i, t) in targets.iter().enumerate() {
        let label = format!("{} target {}", t.kind(), i + 1);
        results.push((
            label,
            post(&o.curl, t.url(), &notify::webhook_body(t, &s, &host)),
        ));
    }
    if !o.mail_to.is_empty() {
        let label = format!("mail to {}", o.mail_to.join(", "));
        results.push((
            label,
            mail(&o.sendmail, &notify::mail_message(&o.mail_to, &s, &host)),
        ));
    }
    let failed = results.iter().filter(|(_, r)| r.is_err()).count();
    for (label, r) in &results {
        match r {
            Ok(()) => println!("notify-test: {label}: sent"),
            Err(e) => println!("notify-test: {label}: failed: {e}"),
        }
    }
    if failed > 0 {
        return Err(anyhow!(
            "{failed} of {} notification target(s) did not accept the test message",
            results.len()
        ));
    }
    println!(
        "notify-test: every target ({}) accepted the test message",
        results.len()
    );
    Ok(())
}

pub async fn run(args: &[String]) -> anyhow::Result<()> {
    let Some(o) = parse(args)? else {
        return Ok(());
    };
    let log = match &o.json_log {
        Some(p) => Some(JsonLog::open(p).with_context(|| format!("open {}", p.display()))?),
        None => None,
    };
    let targets = match &o.webhook_file {
        Some(p) => notify::parse_targets(
            &std::fs::read_to_string(p).with_context(|| format!("read {}", p.display()))?,
        )
        .map_err(|e| anyhow!("{}: {e}", p.display()))?,
        None => Vec::new(),
    };
    if o.notify_test {
        return notify_test(&o, &targets);
    }
    let delivery = (!targets.is_empty() || !o.mail_to.is_empty()).then(|| Delivery {
        notifier: Notifier::new(o.policy.clone()),
        targets,
        mail_to: o.mail_to.clone(),
        sendmail: o.sendmail.clone(),
        curl: o.curl.clone(),
        host: host_name(),
    });
    let mut out = Output {
        priority: o.priority,
        log,
        counters: Counters::new(),
        delivery,
        replaced: ReplaceWatch::default(),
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
                    hint: Some(status::hint("ebpf-unavailable").to_string()),
                });
                None
            }
        }
    } else {
        None
    };
    let source = if tracer.is_some() { "ebpf" } else { "poll" };
    out.counters.ebpf = tracer.is_some();
    out.emit(&Record::Start {
        version: env!("CARGO_PKG_VERSION").to_string(),
        kernel: kernel_release(),
        wall_ns: wall_now(),
    });
    for p in &probes {
        out.emit(p);
    }
    let mut tracer = tracer;
    // Kept beside the tracer, so the verdicts can be read while its ring buffer is borrowed.
    let verdicts = tracer.as_mut().and_then(|t| t.take_verdicts());

    let mut snapshot = Snapshot::new();
    let mut tramp = TrampolineCheck::new(klp_watch_core::doctor::trampoline_effect(Path::new("/")));
    check_sysfs(&mut snapshot, &mut tramp, &mut |_| {}, &mut |r: &Record| {
        out.emit(r)
    });
    let mut alerts = AlertTracker::new();
    let mut clock = Clock::resume(o.state.clone(), o.stall_after);
    let mut gate = TextfileGate::default();
    // Task scans take at most 10% of one CPU, however many threads the host runs (PacedScan).
    let mut scans = PacedScan::new(10);
    status_round(
        &o,
        &mut out,
        &mut alerts,
        &mut clock,
        &mut gate,
        &mut scans,
        source,
    );

    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut tick = tokio::time::interval(Duration::from_millis(o.poll_ms));
    let mut status_tick = tokio::time::interval(Duration::from_secs(o.status_every));
    status_tick.tick().await; // the first round already ran
    let mut blocked = BlockTracker::new(o.blocked_after_ms * 1_000_000);
    let mut refresh = tasks::HoldRefresh::default();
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
                drain(guard.get_inner_mut(), verdicts.as_ref(), &mut events, &mut malformed, &mut |r: &Record| out.emit(r));
                guard.clear_ready();
                let mut waiting = |out: &mut dyn FnMut(&Record)| {
                    if let Some(t) = tracer.as_mut() {
                        drain(t.fd.get_mut(), verdicts.as_ref(), &mut events, &mut malformed, out);
                    }
                };
                check_sysfs(&mut snapshot, &mut tramp, &mut waiting, &mut |r: &Record| out.emit(r));
            }
            _ = tick.tick() => {
                let mut waiting = |out: &mut dyn FnMut(&Record)| {
                    if let Some(t) = tracer.as_mut() {
                        drain(t.fd.get_mut(), verdicts.as_ref(), &mut events, &mut malformed, out);
                    }
                };
                waiting(&mut |r: &Record| out.emit(r));
                check_sysfs(&mut snapshot, &mut tramp, &mut waiting, &mut |r: &Record| out.emit(r));
                let transition = snapshot
                    .iter()
                    .find(|(_, s)| s.in_transition())
                    .map(|(name, s)| (name.as_str(), s.target_state()));
                let stacks = o.stacks;
                let scans = &mut scans;
                let scan = || match transition {
                    Some(key) => scans.tasks(key, clock::monotonic_ns, || tasks::scan(Path::new(PROC), stacks)),
                    None => Vec::new(),
                };
                let now = clock::monotonic_ns();
                let window = out.counters.transitions.kernel_window_ns();
                let report = match blocked.poll(now, transition, scan) {
                    Some(mut rep) => {
                        if let Some(t) = tracer.as_ref() {
                            let since = tasks::holds_since(now, rep.transition_ms, Some(window));
                            t.kernel_holds(&mut rep.tasks, since);
                        }
                        let patched = tasks::patched_functions(Path::new(SYSFS), &rep.patch);
                        tasks::explain_from_proc(Path::new(PROC), &mut rep.tasks, &rep.patch, &patched);
                        refresh.reported(&rep);
                        Some(rep)
                    }
                    // The kernel's reason for a task the last report gave an inferred one.
                    None => match (tracer.as_ref(), blocked.elapsed_ms(now)) {
                        (Some(t), Some(ms)) => {
                            let since = tasks::holds_since(now, ms, Some(window));
                            refresh.refresh(transition, ms, |tasks| t.kernel_holds(tasks, since))
                        }
                        _ => None,
                    },
                };
                if let Some(rep) = report {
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
                if let Some(t) = tracer.as_mut() {
                    // Before the round's scan, so the thread enabling a patch is known (tasks::in_enable).
                    drain(t.fd.get_mut(), verdicts.as_ref(), &mut events, &mut malformed, &mut |r: &Record| out.emit(r));
                    let d = t.dropped();
                    out.counters.ring_drops = d.value;
                    out.counters.ring_drops_read_errors = d.read_errors;
                }
                // The verdict counts grow during a held transition, not only at its close.
                if let Some(c) = verdicts.as_ref().and_then(super::Verdicts::read) {
                    out.counters.transitions.set_checks(c);
                }
                status_round(&o, &mut out, &mut alerts, &mut clock, &mut gate, &mut scans, source);
            }
        }
    }

    if let Some(t) = tracer.as_mut() {
        drain(
            t.fd.get_mut(),
            verdicts.as_ref(),
            &mut events,
            &mut malformed,
            &mut |r: &Record| out.emit(r),
        );
    }
    if let Some(c) = verdicts.as_ref().and_then(super::Verdicts::read) {
        out.counters.transitions.set_checks(c);
    }
    let d = tracer.as_mut().map(|t| t.dropped()).unwrap_or_default();
    out.counters.ring_drops = d.value;
    out.counters.ring_drops_read_errors = d.read_errors;
    status_round(
        &o,
        &mut out,
        &mut alerts,
        &mut clock,
        &mut gate,
        &mut scans,
        source,
    );
    out.emit(&Record::Stop {
        wall_ns: wall_now(),
        events,
        drops: d.value,
        drops_unknown: d.unknown,
        malformed,
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fake sendmail in its own directory: reads the message, writes its pid to `pid`, then runs `tail`.
    fn fake_sendmail(name: &str, tail: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("klpw-mail-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("sendmail.sh");
        let script = dir.join("sendmail");
        std::fs::write(
            &src,
            format!(
                "#!/bin/sh\necho $$ > {}\ncat > /dev/null\n{tail}\n",
                dir.join("pid").display()
            ),
        )
        .unwrap();
        // A child process writes the script: had this process held it open, a test thread forking meanwhile would
        // keep it open for writing until its exec, and running the script would fail with ETXTBSY.
        let st = std::process::Command::new("install")
            .args(["-m", "0755"])
            .arg(&src)
            .arg(&script)
            .status()
            .unwrap();
        assert!(st.success(), "install {}: {st}", script.display());
        (dir, script)
    }

    /// A sendmail that never exits is killed at the time limit, and the send fails with a message saying so.
    #[test]
    fn hung_sendmail_is_stopped() {
        let (dir, script) = fake_sendmail("hung", "exec sleep 60");
        let start = std::time::Instant::now();
        let e = mail_within(&script, "To: x\n\nbody\n", Duration::from_secs(1)).unwrap_err();
        assert!(e.contains("did not finish within 1 s"), "{e}");
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
        // Killed and reaped: its pid is gone (exec keeps the shell's pid for sleep).
        let pid = std::fs::read_to_string(dir.join("pid")).unwrap();
        assert!(!Path::new(&format!("/proc/{}", pid.trim())).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn options(args: &[&str]) -> Options {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        parse(&args).unwrap().unwrap()
    }

    #[test]
    fn notify_test_reports_each_target() {
        let (ok_dir, ok) = fake_sendmail("nt-ok", "exit 0");
        let (bad_dir, bad) = fake_sendmail("nt-bad", "exit 22");
        let hook = [Target::Slack("https://hooks.example.invalid/secret".into())];
        let (ok, bad) = (ok.to_str().unwrap(), bad.to_str().unwrap());
        // Every target accepts: Ok.
        let o = options(&[
            "--notify-test",
            "--curl",
            ok,
            "--sendmail",
            ok,
            "--mail-to",
            "a@example.invalid",
        ]);
        assert!(o.notify_test);
        assert!(notify_test(&o, &hook).is_ok());
        // The webhook fails (curl exit 22), the mail goes: one of two failed.
        let o = options(&[
            "--notify-test",
            "--curl",
            bad,
            "--sendmail",
            ok,
            "--mail-to",
            "a@example.invalid",
        ]);
        let e = notify_test(&o, &hook).unwrap_err().to_string();
        assert!(e.starts_with("1 of 2 notification target(s)"), "{e}");
        assert!(!e.contains("secret"), "{e}");
        // No target at all is an error, not a silent pass.
        let o = options(&["--notify-test"]);
        assert!(
            notify_test(&o, &[])
                .unwrap_err()
                .to_string()
                .contains("no targets")
        );
        std::fs::remove_dir_all(&ok_dir).unwrap();
        std::fs::remove_dir_all(&bad_dir).unwrap();
    }

    #[test]
    fn test_message_is_not_an_alert_about_a_patch() {
        let s = test_message();
        assert_eq!(s.alert.code, "notify-test");
        assert_eq!(s.alert.severity, Severity::Ok);
        assert_eq!(s.alert.patch, None);
        assert!(
            s.alert
                .headline("h")
                .starts_with("[OK] h: klp-watch test notification")
        );
    }

    #[test]
    fn sendmail_exit_status() {
        let (ok_dir, ok) = fake_sendmail("ok", "exit 0");
        assert_eq!(mail_within(&ok, "x", Duration::from_secs(5)), Ok(()));
        let (bad_dir, bad) = fake_sendmail("bad", "exit 75");
        assert_eq!(
            mail_within(&bad, "x", Duration::from_secs(5)),
            Err("sendmail exit 75".to_string())
        );
        std::fs::remove_dir_all(&ok_dir).unwrap();
        std::fs::remove_dir_all(&bad_dir).unwrap();
    }
}
