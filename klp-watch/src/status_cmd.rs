//! `klp-watch status`: one-shot live patch status with monitoring exit codes. No eBPF, no root.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, anyhow};
use klp_watch_core::status::{self, Inputs};

pub const USAGE: &str = "\
klp-watch status: report live patch state once and exit (no root, no eBPF).

Usage: klp-watch status [--json | --nagios] [--stall-after SECS] [--state FILE | --no-state]
                        [--agent-state FILE] [--textfile FILE]

  --json             one JSON object (schema 1) instead of text
  --nagios           one line with performance data, for Nagios, Icinga or Zabbix checks
  --stall-after SECS a transition seen for longer than this is CRITICAL (default 600)
  --state FILE       where the transition clock is kept between runs
                     (default /run/klp-watch/status-state.json; without it a transition is only a WARNING)
  --no-state         keep no clock
  --agent-state FILE the agent's clock, read to date a transition from the agent's earlier start of it when the
                     agent saved it in the last 120 s (default /run/klp-watch/agent-state.json)
  --textfile FILE    also write Prometheus metrics to FILE (atomically), for the node_exporter textfile
                     collector, e.g. /var/lib/prometheus/node-exporter/klp-watch.prom

Exit status: 0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN.";

enum Format {
    Text,
    Json,
    Nagios,
}

/// Run the command and return the exit status.
pub fn run(args: &[String]) -> anyhow::Result<i32> {
    let mut format = Format::Text;
    let mut state = Some(PathBuf::from("/run/klp-watch/status-state.json"));
    let mut agent_state = PathBuf::from("/run/klp-watch/agent-state.json");
    let mut stall_after = 600u64;
    let mut textfile: Option<PathBuf> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json" => format = Format::Json,
            "--nagios" => format = Format::Nagios,
            "--no-state" => state = None,
            "--textfile" => {
                textfile = Some(PathBuf::from(
                    it.next()
                        .ok_or_else(|| anyhow!("--textfile needs a file"))?,
                ))
            }
            "--agent-state" => {
                agent_state = PathBuf::from(
                    it.next()
                        .ok_or_else(|| anyhow!("--agent-state needs a file"))?,
                )
            }
            "--state" => {
                state = Some(PathBuf::from(
                    it.next().ok_or_else(|| anyhow!("--state needs a file"))?,
                ))
            }
            "--stall-after" => {
                let v = it
                    .next()
                    .ok_or_else(|| anyhow!("--stall-after needs a value"))?;
                stall_after = v
                    .parse()
                    .with_context(|| format!("--stall-after: not a number: {v}"))?;
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(0);
            }
            other => return Err(anyhow!("unknown argument {other}\n\n{USAGE}")),
        }
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let patches = status::read_patches(Path::new("/sys/kernel/livepatch"));
    let mut state_err: Option<(PathBuf, String)> = None;
    let since = match (&state, &patches) {
        (Some(path), Ok(Some(list))) => {
            // A running agent may know an earlier start: with eBPF, the kernel's own.
            let next = status::with_agent_clock(
                status::transition_since(&status::load_state(path), list, now),
                &status::load_state(&agent_state),
                status::saved_at(&agent_state),
                now,
            );
            // Not fatal, but not silent: without a writable state file a stalled transition cannot become
            // critical, so the report carries a state-unwritable warning (--no-state turns the clock off on purpose).
            if let Err(e) = status::save_state(path, &next) {
                log::warn!("state file {}: {e}", path.display());
                state_err = Some((path.clone(), e.to_string()));
                BTreeMap::new()
            } else {
                next
            }
        }
        _ => BTreeMap::new(),
    };
    let mut report = status::evaluate(Inputs {
        kernel: std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap_or_default()
            .trim()
            .to_string(),
        tainted_livepatch: status::tainted_livepatch(Path::new("/proc/sys/kernel/tainted")),
        patches,
        livepatch_modules: status::livepatch_modules(Path::new("/sys/module")),
        transition_since: since,
        now,
        stall_after,
    });
    if let Some((path, e)) = &state_err {
        status::add_state_unwritable(&mut report, path, e);
    }
    if let Some(path) = &textfile {
        if let Some(dir) = status::missing_textfile_dir(path) {
            // No textfile collector on this host (node_exporter not installed): say so, but the check itself
            // still reports the live patch state and exits by it.
            eprintln!(
                "klp-watch: {} does not exist, so metrics are not written (no node_exporter textfile collector here?)",
                dir.display()
            );
        } else {
            // A check that cannot write its metrics must say so: the alert rules would go stale silently.
            status::write_atomic(path, &report.prometheus())
                .with_context(|| format!("write {}", path.display()))?;
        }
    }
    match format {
        Format::Text => print!("{}", report.text()),
        Format::Json => println!("{}", report.json()),
        Format::Nagios => println!("{}", report.nagios_line()),
    }
    Ok(report.status.exit_code())
}
