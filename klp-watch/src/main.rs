//! klp-watch: print Linux livepatch transition events as JSON lines.

use std::{io::Write, path::Path, time::Duration};

use anyhow::{Context as _, anyhow};
use aya::{
    Ebpf,
    maps::{Array, HashMap, MapData, PerCpuArray, RingBuf},
    programs::KProbe,
};
use klp_watch_common::{
    CLOSE_COUNTS, DROPS_INDEX, HOLD_PROBES, HoldEntry, PROBES, Probe, SWITCH_PROBES, kind, offset,
    switch, verdict,
};
use klp_watch_core::{
    agent::DropCount,
    btf, clock, doctor,
    record::{self, Checks, Record, Switches},
    sysfs::{self, Snapshot},
    tasks::{self, BlockTracker, TrampolineCheck},
    transitions::TransitionMetrics,
};
use log::{debug, warn};
use tokio::{
    io::unix::AsyncFd,
    signal::unix::{SignalKind, signal},
};

mod agent_cmd;
mod cves_cmd;
mod doctor_cmd;
mod status_cmd;

const SYSFS: &str = "/sys/kernel/livepatch";
const VMLINUX_BTF: &str = "/sys/kernel/btf/vmlinux";

// The eBPF programs compare return values with the asm-generic errno values in klp-watch-common.
const _: () = assert!(
    klp_watch_common::EBUSY == libc::EBUSY
        && klp_watch_common::EINVAL == libc::EINVAL
        && klp_watch_common::EADDRINUSE == libc::EADDRINUSE
);
const PROC: &str = "/proc";

const USAGE: &str = "\
klp-watch: trace Linux livepatch transitions as JSON lines (needs root).

Usage: klp-watch [--poll-ms N] [--blocked-after-ms N] [--stacks]
       klp-watch status [--json | --nagios] ...   one-shot report, no root (see klp-watch status --help)
       klp-watch agent [...]                       always-on service with alerts (see klp-watch agent --help)
       klp-watch doctor [--json]                   what works on this kernel, and why not
       klp-watch cves [--json] [--map FILE]        listed CVEs whose patch is in force, no root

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

/// The tasks under a BPF trampoline. Where /proc/kallsyms lists BPF symbols and shows no trampoline, no stack is
/// read, so such a host with no fexit or fmod_ret program pays one read of kallsyms for each change of a patch. Where
/// it lists none (a hardened JIT, as on RHEL 9), every thread's stack is read at each change.
fn under_trampoline() -> Vec<tasks::TrampolineTask> {
    let sysctl = |name: &str| std::fs::read_to_string(format!("/proc/sys/net/core/{name}")).ok();
    let listed = tasks::kallsyms_lists_bpf(
        sysctl("bpf_jit_kallsyms").as_deref(),
        sysctl("bpf_jit_harden").as_deref(),
    );
    if listed && kallsyms_shows_no_trampoline() {
        Vec::new()
    } else {
        tasks::trampoline_tasks(Path::new(PROC))
    }
}

/// True when /proc/kallsyms was read to its end and lists no BPF trampoline. It is read one line at a time, so the
/// check holds one line rather than the whole text (several MiB on a distribution kernel). A file that cannot be
/// opened or read gives false, so the stacks are read instead.
fn kallsyms_shows_no_trampoline() -> bool {
    use std::io::BufRead;
    let Ok(f) = std::fs::File::open("/proc/kallsyms") else {
        return false;
    };
    let mut r = std::io::BufReader::new(f);
    let mut line = String::new();
    loop {
        line.clear();
        match r.read_line(&mut line) {
            Ok(0) => return true,
            Ok(_) if tasks::trampolines_loaded(&line) => return false,
            Ok(_) => {}
            Err(_) => return false,
        }
    }
}

/// Where records go.
type Emit<'a> = &'a mut dyn FnMut(&Record);

/// A record for each patch whose state in sysfs changed since `last`, then one for the tasks under a BPF trampoline
/// at that moment, if any (`tasks::TrampolineCheck`). `events` passes on the probe events that wait: it runs after sysfs
/// was read and before any stack is, so the thread that is enabling a patch seen here is known (`tasks::in_enable`).
fn check_sysfs(
    last: &mut Snapshot,
    tramp: &mut TrampolineCheck,
    events: &mut dyn FnMut(Emit),
    out: &mut dyn FnMut(&Record),
) {
    let now = sysfs::read(Path::new(SYSFS)).unwrap_or_default();
    if now == *last {
        return;
    }
    let wall_ns = wall_now();
    let mut changed = Vec::new();
    for (patch, state) in sysfs::diff(last, &now) {
        changed.push((
            patch.clone(),
            tasks::PatchNow::of(
                state
                    .as_ref()
                    .map(|s| (s.enabled.as_str(), s.transition.as_str())),
            ),
        ));
        out(&Record::Sysfs {
            wall_ns,
            patch,
            present: state.is_some(),
            enabled: state.as_ref().map(|s| s.enabled.clone()),
            transition: state.map(|s| s.transition),
        });
    }
    *last = now;
    events(out);
    if let Some(r) = tramp.check(changed, wall_ns, under_trampoline) {
        out(&r);
    }
}

/// Pass every event waiting in the ring buffer to `out`. A step that closes a transition carries the verdict counts
/// the kernel copied at that step (`record::takes_checks`, `Arg::Close`), when `verdicts` is there.
fn drain(
    ring: &mut RingBuf<MapData>,
    verdicts: Option<&Verdicts>,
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
                match ev.kind {
                    kind::ENABLE_PATCH => tasks::in_enable(ev.tid, true),
                    kind::ENABLE_PATCH_RET => tasks::in_enable(ev.tid, false),
                    _ => {}
                }
                let mut r = record::from_event(&ev, offset);
                if record::takes_checks(ev.kind)
                    && let Record::Klp { checks, .. } = &mut r
                {
                    *checks = verdicts.and_then(|v| v.at_close(ev.arg as u64));
                }
                out(&r);
            }
            None => *malformed += 1,
        }
    }
}

/// The `VERDICTS` map: every return of `klp_check_and_switch_task` by its value; the `SWITCHES` map, how tasks were
/// switched, where the switch probes are attached; and `CLOSES`, both as they stood at each closing step.
struct Verdicts(
    Array<MapData, u64>,
    Option<Array<MapData, u64>>,
    HashMap<MapData, u64, [u64; CLOSE_COUNTS]>,
);

/// Each entry of a counter map; None when any read fails.
fn read_counts<const N: usize>(map: &Array<MapData, u64>, name: &str) -> Option<[u64; N]> {
    let mut c = [0u64; N];
    for (i, slot) in c.iter_mut().enumerate() {
        match map.get(&(i as u32), 0) {
            Ok(v) => *slot = v,
            Err(e) => {
                warn!("read {name} failed: {e}");
                return None;
            }
        }
    }
    Some(c)
}

impl Verdicts {
    /// The counts now; None when any read of `VERDICTS` fails. A failed read of `SWITCHES` leaves the switches out.
    fn read(&self) -> Option<Checks> {
        let c = read_counts::<{ verdict::COUNT as usize }>(&self.0, "VERDICTS")?;
        let switches = self
            .1
            .as_ref()
            .and_then(|m| read_counts::<{ switch::COUNT as usize }>(m, "SWITCHES"))
            .map(Switches::from_counts);
        Some(Checks {
            switches,
            ..Checks::from_counts(c)
        })
    }

    /// The counts the kernel copied at the closing step with this key (`CLOSES`, which drops the oldest when full);
    /// None when the copy is not there, so a transition never gets another's counts.
    fn at_close(&self, key: u64) -> Option<Checks> {
        let c = self.2.get(&key, 0).ok()?;
        let (v, w) = c.split_at(verdict::COUNT as usize);
        Some(Checks {
            switches: self
                .1
                .is_some()
                .then(|| Switches::from_counts(w.try_into().expect("CLOSE_COUNTS splits"))),
            ..Checks::from_counts(v.try_into().expect("CLOSE_COUNTS splits"))
        })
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
    /// The kernel's last verdict on each task it could not switch, when both hold probes are attached.
    holds: Option<HashMap<MapData, u32, HoldEntry>>,
    /// The verdict counts, when both hold probes are attached. Taken out by the caller (`take_verdicts`), so it can
    /// read them while the ring buffer is borrowed.
    verdicts: Option<Verdicts>,
}

/// Load and attach one probe and pass its Probe record to `out`. True if it is attached.
fn attach(ebpf: &mut Ebpf, probe: &Probe, out: &mut dyn FnMut(&Record)) -> anyhow::Result<bool> {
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
    out(&probe_record(probe, error.clone()));
    Ok(error.is_none())
}

fn probe_record(probe: &Probe, error: Option<String>) -> Record {
    Record::Probe {
        function: probe.function.to_string(),
        program: probe.program.to_string(),
        on_return: probe.on_return,
        attached: error.is_none(),
        error,
    }
}

/// The maps the hold probes fill: the last verdict on each task held, and the count of every verdict.
type HoldMaps = (HashMap<MapData, u32, HoldEntry>, Verdicts);

/// Hand the probe on `klp_enable_patch` the offset of `replace` in `struct klp_patch`, read from the kernel's BTF.
/// Without it the enable records carry no `replace` flag, and the agent tells a replacement only from sysfs (Linux
/// 6.11 and later).
fn set_replace_offset(ebpf: &mut Ebpf) -> anyhow::Result<()> {
    let off = match btf::klp_patch_replace_offset(Path::new(VMLINUX_BTF)) {
        Ok(o) => o,
        Err(e) => {
            warn!("no klp_patch.replace offset in {VMLINUX_BTF}: {e}");
            return Ok(());
        }
    };
    let mut offsets = Array::<_, u32>::try_from(
        ebpf.map_mut("OFFSETS")
            .ok_or_else(|| anyhow!("no OFFSETS map"))?,
    )?;
    offsets.set(offset::KLP_PATCH_REPLACE, off, 0)?;
    Ok(())
}

/// The hold probes record why the kernel could not switch a task. They need the offset of the thread id in
/// `struct task_struct`, read from the kernel's BTF. Without it, or when either probe does not attach (kernels
/// before `klp_check_and_switch_task`, such as mainline 5.15), blocked tasks get a reason inferred from /proc.
fn attach_hold_probes(
    ebpf: &mut Ebpf,
    out: &mut dyn FnMut(&Record),
) -> anyhow::Result<Option<HoldMaps>> {
    let pid_offset = match btf::task_pid_offset(Path::new(VMLINUX_BTF)) {
        Ok(o) => o,
        Err(e) => {
            warn!("no task_struct.pid offset in {VMLINUX_BTF}: {e}");
            for probe in HOLD_PROBES.iter().chain(SWITCH_PROBES.iter()) {
                out(&probe_record(
                    probe,
                    Some(format!(
                        "not attached: no task_struct.pid offset in kernel BTF: {e}"
                    )),
                ));
            }
            return Ok(None);
        }
    };
    let mut offsets = Array::<_, u32>::try_from(
        ebpf.map_mut("OFFSETS")
            .ok_or_else(|| anyhow!("no OFFSETS map"))?,
    )?;
    offsets.set(offset::TASK_PID, pid_offset, 0)?;
    let mut all = true;
    for probe in HOLD_PROBES.iter() {
        all &= attach(ebpf, probe, out)?;
    }
    if !all {
        for probe in SWITCH_PROBES.iter() {
            out(&probe_record(
                probe,
                Some("not attached: the hold probes are not attached".to_string()),
            ));
        }
        return Ok(None);
    }
    let switches = attach_switch_probes(ebpf, out)?;
    let holds = ebpf
        .take_map("HOLDS")
        .ok_or_else(|| anyhow!("no HOLDS map"))?;
    let verdicts = ebpf
        .take_map("VERDICTS")
        .ok_or_else(|| anyhow!("no VERDICTS map"))?;
    let closes = ebpf
        .take_map("CLOSES")
        .ok_or_else(|| anyhow!("no CLOSES map"))?;
    Ok(Some((
        HashMap::try_from(holds)?,
        Verdicts(
            Array::try_from(verdicts)?,
            switches,
            HashMap::try_from(closes)?,
        ),
    )))
}

/// The switch probes tell how each task was switched (klp_watch_common::SWITCH_PROBES). They need the offset of
/// `patch_state` in `struct task_struct`, read from the kernel's BTF. Without it, or when either probe does not attach,
/// the verdict counts carry no switches.
fn attach_switch_probes(
    ebpf: &mut Ebpf,
    out: &mut dyn FnMut(&Record),
) -> anyhow::Result<Option<Array<MapData, u64>>> {
    let off = match btf::task_patch_state_offset(Path::new(VMLINUX_BTF)) {
        Ok(o) => o,
        Err(e) => {
            warn!("no task_struct.patch_state offset in {VMLINUX_BTF}: {e}");
            for probe in SWITCH_PROBES.iter() {
                out(&probe_record(
                    probe,
                    Some(format!(
                        "not attached: no task_struct.patch_state offset in kernel BTF: {e}"
                    )),
                ));
            }
            return Ok(None);
        }
    };
    let mut offsets = Array::<_, u32>::try_from(
        ebpf.map_mut("OFFSETS")
            .ok_or_else(|| anyhow!("no OFFSETS map"))?,
    )?;
    offsets.set(offset::TASK_PATCH_STATE, off, 0)?;
    let mut all = true;
    for probe in SWITCH_PROBES.iter() {
        all &= attach(ebpf, probe, out)?;
    }
    if !all {
        return Ok(None);
    }
    let map = ebpf
        .take_map("SWITCHES")
        .ok_or_else(|| anyhow!("no SWITCHES map"))?;
    Ok(Some(Array::try_from(map)?))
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
        set_replace_offset(&mut ebpf)?;
        for probe in PROBES.iter() {
            attach(&mut ebpf, probe, out)?;
        }
        let (holds, verdicts) = attach_hold_probes(&mut ebpf, out)?.unzip();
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
            holds,
            verdicts,
        })
    }

    /// The verdict counts, for the caller to keep beside the tracer (None without the hold probes, or when taken).
    fn take_verdicts(&mut self) -> Option<Verdicts> {
        self.verdicts.take()
    }

    /// Give blocked tasks the reason the kernel recorded for them since `since_ns` (CLOCK_MONOTONIC).
    fn kernel_holds(&self, tasks: &mut [tasks::Task], since_ns: u64) -> usize {
        match &self.holds {
            Some(h) => tasks::apply_kernel_holds(tasks, since_ns, |tid| h.get(&tid, 0).ok()),
            None => 0,
        }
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
        Some("cves") => {
            let code = cves_cmd::run(&args[1..]).unwrap_or_else(|e| {
                eprintln!("klp-watch cves: {e}");
                3
            });
            std::process::exit(code);
        }
        _ => {}
    }
    let Some(opts) = parse_args()? else {
        return Ok(());
    };

    // Every record also passes through the transition tracker, which knows when the kernel started the running
    // transition (for the window of the kernel's hold verdicts, `tasks::holds_since`).
    // A transition that ends also gets its `transition` line, right after the step that ended it.
    let kernel = std::cell::RefCell::new(TransitionMetrics::default());
    let mut out = |r: &Record| {
        kernel.borrow_mut().record(r, true);
        emit(r);
        let closed = kernel.borrow_mut().take_closed();
        for t in &closed {
            emit(t);
        }
    };
    // The object loads before the first line, so a run without root prints only the error.
    let mut probes = Vec::new();
    let mut tracer = Tracer::load(&mut |r: &Record| probes.push(r.clone()))?;
    let verdicts = tracer.take_verdicts();
    out(&Record::Start {
        version: env!("CARGO_PKG_VERSION").to_string(),
        kernel: kernel_release(),
        wall_ns: wall_now(),
    });
    for p in &probes {
        out(p);
    }

    let mut snapshot = Snapshot::new();
    let mut tramp = TrampolineCheck::new(doctor::trampoline_effect(Path::new("/")));
    check_sysfs(&mut snapshot, &mut tramp, &mut |_| {}, &mut out);

    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut tick = tokio::time::interval(Duration::from_millis(opts.poll_ms));
    let mut tracker = BlockTracker::new(opts.blocked_after_ms * 1_000_000);
    let mut refresh = tasks::HoldRefresh::default();
    let (mut events, mut malformed) = (0u64, 0u64);

    loop {
        tokio::select! {
            _ = sigint.recv() => break,
            _ = sigterm.recv() => break,
            guard = tracer.fd.readable_mut() => {
                let mut guard = guard?;
                drain(guard.get_inner_mut(), verdicts.as_ref(), &mut events, &mut malformed, &mut out);
                guard.clear_ready();
                // A transition step changes sysfs; record the change next to the event.
                let mut waiting = |out: &mut dyn FnMut(&Record)| {
                    drain(tracer.fd.get_mut(), verdicts.as_ref(), &mut events, &mut malformed, out);
                };
                check_sysfs(&mut snapshot, &mut tramp, &mut waiting, &mut out);
            }
            _ = tick.tick() => {
                let mut waiting = |out: &mut dyn FnMut(&Record)| {
                    drain(tracer.fd.get_mut(), verdicts.as_ref(), &mut events, &mut malformed, out);
                };
                waiting(&mut out);
                check_sysfs(&mut snapshot, &mut tramp, &mut waiting, &mut out);
                let transition = snapshot
                    .iter()
                    .find(|(_, s)| s.in_transition())
                    .map(|(name, s)| (name.as_str(), s.target_state()));
                let stacks = opts.stacks;
                let now = clock::monotonic_ns();
                let report = match tracker.poll(now, transition, || tasks::scan(Path::new(PROC), stacks)) {
                    Some(mut rep) => {
                        let since =
                            tasks::holds_since(now, rep.transition_ms, Some(kernel.borrow().kernel_window_ns()));
                        tracer.kernel_holds(&mut rep.tasks, since);
                        let patched = tasks::patched_functions(Path::new(SYSFS), &rep.patch);
                        tasks::explain_from_proc(Path::new(PROC), &mut rep.tasks, &rep.patch, &patched);
                        refresh.reported(&rep);
                        Some(rep)
                    }
                    // The kernel's reason for a task the last report gave an inferred one.
                    None => tracker.elapsed_ms(now).and_then(|ms| {
                        let since = tasks::holds_since(now, ms, Some(kernel.borrow().kernel_window_ns()));
                        refresh.refresh(transition, ms, |t| tracer.kernel_holds(t, since))
                    }),
                };
                if let Some(rep) = report {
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
    drain(
        tracer.fd.get_mut(),
        verdicts.as_ref(),
        &mut events,
        &mut malformed,
        &mut out,
    );
    check_sysfs(&mut snapshot, &mut tramp, &mut |_| {}, &mut out);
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
