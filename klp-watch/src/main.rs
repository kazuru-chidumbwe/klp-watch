//! klp-watch: print Linux livepatch transition events as JSON lines.

use std::{io::Write, path::Path, time::Duration};

use anyhow::{Context as _, anyhow};
use aya::{
    Ebpf,
    maps::{MapData, PerCpuArray, RingBuf},
    programs::KProbe,
};
use klp_watch_common::{DROPS_INDEX, PROBES};
use klp_watch_core::{
    agent::DropCount,
    clock,
    record::{self, Record},
    sysfs::{self, Snapshot},
    tasks::{self, BlockTracker},
};
use log::{debug, warn};
use tokio::{
    io::unix::AsyncFd,
    signal::unix::{SignalKind, signal},
};

mod agent_cmd;
mod doctor_cmd;
mod status_cmd;

const SYSFS: &str = "/sys/kernel/livepatch";
const PROC: &str = "/proc";

const USAGE: &str = "\
klp-watch: trace Linux livepatch transitions as JSON lines (needs root).

Usage: klp-watch [--poll-ms N] [--blocked-after-ms N] [--stacks]
       klp-watch status [--json | --nagios] ...   one-shot report, no root (see klp-watch status --help)
       klp-watch agent [...]                       always-on service with alerts (see klp-watch agent --help)
       klp-watch doctor [--json]                   what works on this kernel, and why not

  --poll-ms N           how often to read sysfs and task states (default 1000)
  --blocked-after-ms N  report blocking tasks once a transition has run this long (default 2000)
  --stacks              add each blocking task's kernel stack
  --version, --help

Stop with Ctrl-C or SIGTERM.";

struct Options {
    poll_ms: u64,
    blocked_after_ms: u64,
    stacks: bool,
}

fn parse_args() -> anyhow::Result<Option<Options>> {
    let mut o = Options {
        poll_ms: 1000,
        blocked_after_ms: 2000,
        stacks: false,
    };
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut number = |name: &str| -> anyhow::Result<u64> {
            let v = args.next().ok_or_else(|| anyhow!("{name} needs a value"))?;
            v.parse()
                .with_context(|| format!("{name}: not a number: {v}"))
        };
        match a.as_str() {
            "--poll-ms" => o.poll_ms = number("--poll-ms")?.max(50),
            "--blocked-after-ms" => o.blocked_after_ms = number("--blocked-after-ms")?,
            "--stacks" => o.stacks = true,
            "--version" => {
                println!("klp-watch {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(None);
            }
            other => return Err(anyhow!("unknown argument {other}\n\n{USAGE}")),
        }
    }
    Ok(Some(o))
}

/// Print one record and flush, so a reader tailing the output sees it at once.
fn emit(r: &Record) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{}", r.to_line());
    let _ = out.flush();
}

fn wall_now() -> u64 {
    clock::wall_ns(clock::monotonic_ns(), clock::realtime_offset_ns())
}

fn kernel_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .unwrap_or_default()
        .trim()
        .to_string()
}

/// Pass every change under /sys/kernel/livepatch since the last reading to `out`.
fn check_sysfs(last: &mut Snapshot, out: &mut dyn FnMut(&Record)) {
    let now = sysfs::read(Path::new(SYSFS)).unwrap_or_default();
    if now == *last {
        return;
    }
    let wall_ns = wall_now();
    for (patch, state) in sysfs::diff(last, &now) {
        out(&Record::Sysfs {
            wall_ns,
            patch,
            present: state.is_some(),
            enabled: state.as_ref().map(|s| s.enabled.clone()),
            transition: state.map(|s| s.transition),
        });
    }
    *last = now;
}

/// Pass every event waiting in the ring buffer to `out`.
fn drain(
    ring: &mut RingBuf<MapData>,
    events: &mut u64,
    malformed: &mut u64,
    out: &mut dyn FnMut(&Record),
) {
    // One offset per batch: the events in a batch are read within microseconds.
    let offset = clock::realtime_offset_ns();
    while let Some(item) = ring.next() {
        match record::decode(&item) {
            Some(ev) => {
                *events += 1;
                out(&record::from_event(&ev, offset));
            }
            None => *malformed += 1,
        }
    }
}

/// The loaded eBPF object with its probes attached, the ring buffer and the drop counter.
struct Tracer {
    // Keeps the programs attached for as long as the tracer lives.
    _ebpf: Ebpf,
    fd: AsyncFd<RingBuf<MapData>>,
    drops: PerCpuArray<MapData, u64>,
    /// The drop count merged over every read; a failed read never resets it.
    drop_count: DropCount,
}

/// Load the eBPF object, programs not yet loaded into the kernel.
fn load_object() -> anyhow::Result<Ebpf> {
    // Needed on kernels without memcg-based BPF memory accounting.
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    // SAFETY: rlim is a valid rlimit.
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        debug!("remove limit on locked memory failed, ret is: {ret}");
    }
    aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/klp-watch"
    )))
    .context("load the eBPF object (are you root?)")
}

impl Tracer {
    /// Load the eBPF object and attach every probe, passing one Probe record per probe to `out`.
    fn load(out: &mut dyn FnMut(&Record)) -> anyhow::Result<Self> {
        let mut ebpf = load_object()?;
        for probe in PROBES.iter() {
            let program: &mut KProbe = ebpf
                .program_mut(probe.program)
                .ok_or_else(|| anyhow!("program {} missing from the eBPF object", probe.program))?
                .try_into()?;
            program
                .load()
                .with_context(|| format!("load {}", probe.program))?;
            let error = program.attach(probe.function, 0).err().map(|e| {
                warn!("attach {} to {} failed: {e}", probe.program, probe.function);
                e.to_string()
            });
            out(&Record::Probe {
                function: probe.function.to_string(),
                program: probe.program.to_string(),
                on_return: probe.on_return,
                attached: error.is_none(),
                error,
            });
        }
        let drops = PerCpuArray::<_, u64>::try_from(
            ebpf.take_map("DROPS")
                .ok_or_else(|| anyhow!("no DROPS map"))?,
        )?;
        let ring = RingBuf::try_from(
            ebpf.take_map("EVENTS")
                .ok_or_else(|| anyhow!("no EVENTS map"))?,
        )?;
        // SAFETY: the ring buffer owns its file descriptor, which stays open and unchanged
        // while the AsyncFd owns it.
        let fd = unsafe { AsyncFd::register_with_interest(ring, tokio::io::Interest::READABLE) }?;
        Ok(Self {
            _ebpf: ebpf,
            fd,
            drops,
            drop_count: DropCount::default(),
        })
    }

    /// Read the drop counter and merge it into the running count (see `DropCount`).
    fn dropped(&mut self) -> DropCount {
        let read = self.drops.get(&DROPS_INDEX, 0).map(|v| v.iter().sum());
        if let Some(e) = self.drop_count.update(read) {
            warn!("read DROPS failed: {e}");
        }
        self.drop_count
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Warnings show by default (env_logger alone shows errors only unless RUST_LOG is set); RUST_LOG still overrides.
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("status") => {
            // Monitoring checks read the exit status, so an argument error is UNKNOWN (3), not 1.
            let code = status_cmd::run(&args[1..]).unwrap_or_else(|e| {
                eprintln!("klp-watch status: {e}");
                3
            });
            std::process::exit(code);
        }
        Some("agent") => return agent_cmd::run(&args[1..]).await,
        Some("doctor") => {
            let code = doctor_cmd::run(&args[1..]).unwrap_or_else(|e| {
                eprintln!("klp-watch doctor: {e}");
                3
            });
            std::process::exit(code);
        }
        _ => {}
    }
    let Some(opts) = parse_args()? else {
        return Ok(());
    };

    let mut out = |r: &Record| emit(r);
    // The object loads before the first line, so a run without root prints only the error.
    let mut probes = Vec::new();
    let mut tracer = Tracer::load(&mut |r: &Record| probes.push(r.clone()))?;
    out(&Record::Start {
        version: env!("CARGO_PKG_VERSION").to_string(),
        kernel: kernel_release(),
        wall_ns: wall_now(),
    });
    for p in &probes {
        out(p);
    }

    let mut snapshot = Snapshot::new();
    check_sysfs(&mut snapshot, &mut out);

    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut tick = tokio::time::interval(Duration::from_millis(opts.poll_ms));
    let mut tracker = BlockTracker::new(opts.blocked_after_ms * 1_000_000);
    let (mut events, mut malformed) = (0u64, 0u64);

    loop {
        tokio::select! {
            _ = sigint.recv() => break,
            _ = sigterm.recv() => break,
            guard = tracer.fd.readable_mut() => {
                let mut guard = guard?;
                drain(guard.get_inner_mut(), &mut events, &mut malformed, &mut out);
                guard.clear_ready();
                // A transition step changes sysfs; record the change next to the event.
                check_sysfs(&mut snapshot, &mut out);
            }
            _ = tick.tick() => {
                check_sysfs(&mut snapshot, &mut out);
                let transition = snapshot
                    .iter()
                    .find(|(_, s)| s.in_transition())
                    .map(|(name, s)| (name.as_str(), s.target_state()));
                let stacks = opts.stacks;
                if let Some(mut rep) = tracker.poll(clock::monotonic_ns(), transition, || tasks::scan(Path::new(PROC), stacks)) {
                    let patched = tasks::patched_functions(Path::new(SYSFS), &rep.patch);
                    tasks::explain(&mut rep.tasks, &rep.patch, &patched);
                    out(&Record::Blocked {
                        wall_ns: wall_now(),
                        patch: rep.patch,
                        target: record::target_name(rep.target_state),
                        transition_ms: rep.transition_ms,
                        tasks: rep.tasks,
                    });
                }
            }
        }
    }

    // Events that arrived after the last wake-up.
    drain(tracer.fd.get_mut(), &mut events, &mut malformed, &mut out);
    check_sysfs(&mut snapshot, &mut out);
    let d = tracer.dropped();
    out(&Record::Stop {
        wall_ns: wall_now(),
        events,
        drops: d.value,
        drops_unknown: d.unknown,
        malformed,
    });
    Ok(())
}
