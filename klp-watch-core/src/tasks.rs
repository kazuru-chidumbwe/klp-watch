//! Which tasks hold up a livepatch transition.
//!
//! During a transition every task reports its own state in `/proc/<pid>/task/<tid>/patch_state`:
//! 0 unpatched, 1 patched, -1 when no transition runs. A task blocks the transition while its
//! state differs from the target (still 0 while patching, still 1 while unpatching). The state is
//! per thread, so every thread of every process is read, not one entry per process.

use std::{fs, path::Path};

use klp_watch_common::{EADDRINUSE, EBUSY, EINVAL, HoldEntry};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Task {
    pub pid: u32,
    pub tid: u32,
    pub comm: String,
    pub patch_state: i64,
    /// The kernel function the task is sleeping in ("0" when running or unknown).
    pub wchan: String,
    /// Kernel stack, innermost frame first, when requested and readable (root only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack: Option<Vec<String>>,
    /// The scheduler state letter from /proc/<pid>/task/<tid>/stat: R running or runnable, S sleeping, D in
    /// uninterruptible sleep, and so on. Empty when it could not be read.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub run_state: String,
    /// Why the task holds the transition, once `explain` has run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold: Option<Hold>,
}

/// Why a task has not switched. The kernel tries to switch each task in `klp_try_switch_task` and gives up on it
/// for one of three reasons: the task is running on another CPU, its stack cannot be walked reliably, or a
/// function the transition changes is on its stack.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldReason {
    Running,
    UnreliableStack,
    /// A function the transition changes is on the task's stack: `function` names it.
    SleepingIn,
    Unknown,
}

/// Where a reason came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldSource {
    /// The kernel's own verdict, read from its last attempt to switch the task.
    Kernel,
    /// Worked out from /proc: the scheduler state, then the stack (or the wait channel without a stack) against
    /// the functions under the patch in sysfs. Never claims an unreliable stack, which only the kernel can tell.
    Inferred,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hold {
    pub reason: HoldReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
    pub source: HoldSource,
}

/// The functions a patch changes, from the `<function>,<sympos>` directories under each of its objects in sysfs
/// (`root` is normally /sys/kernel/livepatch). Empty if the patch is gone or unreadable.
pub fn patched_functions(root: &Path, patch: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(objects) = fs::read_dir(root.join(patch)) else {
        return out;
    };
    for o in objects.flatten() {
        if !o.path().is_dir() {
            continue;
        }
        let Ok(funcs) = fs::read_dir(o.path()) else {
            continue;
        };
        for f in funcs.flatten() {
            if !f.path().is_dir() {
                continue;
            }
            if let Some((name, pos)) = f.file_name().to_str().and_then(|n| n.rsplit_once(','))
                && pos.parse::<u64>().is_ok()
            {
                out.push(name.to_string());
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// A stack frame as /proc/<pid>/stack prints it, "name+0x1c/0x40" or "name+0x1c/0x40 [module]": the function
/// name and the module, if any.
fn frame_parts(frame: &str) -> (&str, Option<&str>) {
    let (sym, module) = match frame.split_once(' ') {
        Some((s, m)) => (
            s,
            m.trim().strip_prefix('[').and_then(|m| m.strip_suffix(']')),
        ),
        None => (frame, None),
    };
    (sym.split('+').next().unwrap_or(sym), module)
}

/// The inferred reason a blocking task holds the transition of `patch`, whose changed functions are `patched`.
/// The order is the kernel's: a task that is running is reported as running before its stack is looked at. A frame
/// counts when it names a changed function or lies in the patch's own module (the replacement functions, which are
/// what a task holds while a patch is being disabled). Without a stack the wait channel stands in for the innermost
/// frame, which tells only whether the task sleeps directly in a changed function.
pub fn infer_hold(t: &Task, patch: &str, patched: &[String]) -> Hold {
    let hold = |reason, function| Hold {
        reason,
        function,
        source: HoldSource::Inferred,
    };
    if t.run_state == "R" {
        return hold(HoldReason::Running, None);
    }
    let hit = |frame: &str| {
        let (name, module) = frame_parts(frame);
        (patched.iter().any(|p| p == name) || module == Some(patch)).then(|| name.to_string())
    };
    let found = match &t.stack {
        Some(frames) => frames.iter().find_map(|f| hit(f)),
        None => hit(&t.wchan).filter(|_| t.wchan != "0"),
    };
    match found {
        Some(f) => hold(HoldReason::SleepingIn, Some(f)),
        None => hold(HoldReason::Unknown, None),
    }
}

/// The reason the kernel gave for not switching a task, from what `klp_check_and_switch_task` returned on its last
/// try, as the hold probes record it. None for a value the kernel does not return there.
pub fn kernel_hold(e: &HoldEntry) -> Option<Hold> {
    let (reason, function) = match -e.ret {
        EBUSY => (HoldReason::Running, None),
        EINVAL => (HoldReason::UnreliableStack, None),
        EADDRINUSE => {
            let end = e
                .function
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(e.function.len());
            let name = String::from_utf8_lossy(&e.function[..end]).into_owned();
            (HoldReason::SleepingIn, (!name.is_empty()).then_some(name))
        }
        _ => return None,
    };
    Some(Hold {
        reason,
        function,
        source: HoldSource::Kernel,
    })
}

/// Give each task the reason the kernel recorded on its last try to switch it, where there is one. `lookup` gives
/// the record for a thread id; a record older than `since_ns` (CLOCK_MONOTONIC, the start of this transition)
/// belongs to an earlier one and is ignored. The kernel tries every unswitched task about once a second, so a task
/// still holding the transition has a fresh record. Returns how many tasks got the kernel's reason.
pub fn apply_kernel_holds(
    tasks: &mut [Task],
    since_ns: u64,
    lookup: impl Fn(u32) -> Option<HoldEntry>,
) -> usize {
    let mut n = 0;
    for t in tasks.iter_mut() {
        if let Some(h) = lookup(t.tid)
            .filter(|e| e.ts_ns >= since_ns)
            .as_ref()
            .and_then(kernel_hold)
        {
            t.hold = Some(h);
            n += 1;
        }
    }
    n
}

/// Where the kernel's verdicts for the running transition begin (CLOCK_MONOTONIC), for [`apply_kernel_holds`].
/// klp-watch sees a transition first at a poll, up to one poll interval after the kernel started it, and the kernel
/// gives its first verdict at once, so a window from klp-watch's first sight (`now - transition_ms`) can miss it,
/// and the next comes only a second later. With eBPF the window is `kernel_window`
/// (`TransitionMetrics::kernel_window_ns`): the kernel's own start of this transition, or the end of the last one,
/// which tells this transition's verdicts from an earlier one's by identity, not by how long klp-watch took to look.
/// A window in the future is not taken.
pub fn holds_since(now_ns: u64, transition_ms: u64, kernel_window: Option<u64>) -> u64 {
    match kernel_window {
        Some(s) if s <= now_ns => s,
        _ => now_ns.saturating_sub(transition_ms.saturating_mul(1_000_000)),
    }
}

/// Give every task without a reason the inferred one. A reason the kernel gave is kept.
pub fn explain(tasks: &mut [Task], patch: &str, patched: &[String]) {
    for t in tasks.iter_mut().filter(|t| t.hold.is_none()) {
        t.hold = Some(infer_hold(t, patch, patched));
    }
}

/// As [`explain`], but a task that needs an inferred reason and was scanned without its stack has its stack read
/// from `proc_root` (normally /proc) for the inference. The wait channel names only the innermost function, so a
/// task asleep in a function called from a changed one would otherwise get `unknown`. Only the tasks that hold the
/// transition and lack the kernel's reason are read, not every thread. The stack read here is not kept: the report
/// carries a stack only when stacks were asked for. A stack that cannot be read leaves the wait channel to decide.
pub fn explain_from_proc(proc_root: &Path, tasks: &mut [Task], patch: &str, patched: &[String]) {
    for t in tasks.iter_mut().filter(|t| t.hold.is_none()) {
        let read = (t.stack.is_none() && t.run_state != "R").then(|| {
            read_stack_unless_running(
                &proc_root
                    .join(t.pid.to_string())
                    .join("task")
                    .join(t.tid.to_string()),
            )
        });
        let hold = match read.flatten() {
            Some(frames) => infer_hold(
                &Task {
                    stack: Some(frames),
                    ..t.clone()
                },
                patch,
                patched,
            ),
            None => infer_hold(t, patch, patched),
        };
        t.hold = Some(hold);
    }
}

/// The scheduler state letter in a /proc stat line: the first field after the command name, which is in
/// parentheses and may itself hold spaces and parentheses.
fn stat_state(stat: &str) -> String {
    stat.rsplit_once(')')
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .unwrap_or_default()
        .to_string()
}

fn numeric_dirs(p: &Path) -> Vec<u32> {
    let Ok(dir) = fs::read_dir(p) else {
        return Vec::new();
    };
    let mut ids: Vec<u32> = dir
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect();
    ids.sort_unstable();
    ids
}

fn read_trim(p: &Path) -> Option<String> {
    fs::read_to_string(p).ok().map(|s| s.trim().to_string())
}

/// The threads inside `klp_enable_patch`, from its two probes (see [`in_enable`]).
static ENABLING: std::sync::Mutex<std::collections::BTreeSet<u32>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// Note that thread `tid` entered `klp_enable_patch` (`inside` true) or returned from it. The stack of a thread inside
/// it is never read: klp-watch's own return probe is on that thread's stack for the whole call, which can take half a
/// second, and the thread sleeps and wakes in it, so a check of its state does not make the read safe
/// ([`read_stack_unless_running`]). When the return event is lost, the thread's stack stays unread, which costs a
/// frame in a report and nothing else.
pub fn in_enable(tid: u32, inside: bool) {
    let mut set = ENABLING.lock().unwrap_or_else(|e| e.into_inner());
    if inside {
        set.insert(tid);
    } else {
        set.remove(&tid);
    }
}

/// The stack of the thread in `dir` (/proc/<pid>/task/<tid>), unless the thread is running or inside
/// `klp_enable_patch` ([`in_enable`]). Reading a running task's stack while it is inside a function with a return probe
/// trips a warning in `rethook_find_ret_addr` (Linux 5.17 to 6.x, RHEL 9's 5.14) and panics a host with `panic_on_warn`;
/// the unwind of a running task is not reliable anyway. The state is read just before the stack, so a task in another
/// function with a return probe that starts running between the two reads can still be read.
fn read_stack_unless_running(dir: &Path) -> Option<Vec<String>> {
    let tid = dir.file_name().and_then(|n| n.to_str()?.parse().ok());
    if tid.is_some_and(|t: u32| {
        ENABLING
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&t)
    }) {
        return None;
    }
    if fs::read_to_string(dir.join("stat")).is_ok_and(|s| stat_state(&s) == "R") {
        return None;
    }
    read_stack(&dir.join("stack"))
}

fn read_stack(p: &Path) -> Option<Vec<String>> {
    let text = fs::read_to_string(p).ok()?;
    // Lines look like "[<0>] do_nanosleep+0x6c/0x140"; keep the symbol part.
    let frames: Vec<String> = text
        .lines()
        .map(|l| l.split_once("] ").map_or(l, |(_, f)| f).trim().to_string())
        .filter(|f| !f.is_empty())
        .collect();
    Some(frames)
}

/// Every thread under `proc_root` (normally /proc) that reports a patch state of 0 or 1.
/// Threads that exit while being read are skipped.
pub fn scan(proc_root: &Path, with_stack: bool) -> Vec<Task> {
    let mut out = Vec::new();
    for pid in numeric_dirs(proc_root) {
        let task_dir = proc_root.join(pid.to_string()).join("task");
        for tid in numeric_dirs(&task_dir) {
            let t = task_dir.join(tid.to_string());
            let Some(state) = read_trim(&t.join("patch_state")).and_then(|s| s.parse::<i64>().ok())
            else {
                continue;
            };
            if state < 0 {
                continue;
            }
            out.push(Task {
                pid,
                tid,
                comm: read_trim(&t.join("comm")).unwrap_or_default(),
                patch_state: state,
                wchan: read_trim(&t.join("wchan")).unwrap_or_else(|| "0".to_string()),
                stack: if with_stack {
                    read_stack_unless_running(&t)
                } else {
                    None
                },
                run_state: fs::read_to_string(t.join("stat"))
                    .map(|s| stat_state(&s))
                    .unwrap_or_default(),
                hold: None,
            });
        }
    }
    out
}

/// What a BPF trampoline on a task's stack does to a live patch transition. An fexit or fmod_ret program runs the
/// function it traces from a trampoline, so a task asleep in that function has the trampoline's frame on its stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrampolineEffect {
    /// x86-64 with the ORC unwinder before Linux 6.19: there is no ORC data for the trampoline, the kernel marks the
    /// stack unreliable, and the task holds every transition until it leaves the trampoline (01bc3b6db18d).
    Stall,
    /// x86-64 with the frame-pointer unwinder, when the traced function calls its trampoline (before the "jmp" mode
    /// of Linux 6.19, 402e44b31e9d, `CONFIG_DYNAMIC_FTRACE_WITH_JMP`): the trampoline pushes one frame where ftrace
    /// pushes two, so the stack walk skips the traced function's caller. The kernel can switch the task, and complete
    /// the transition, while that caller still runs a function the patch replaces.
    HiddenCaller,
}

impl TrampolineEffect {
    /// The effect on this architecture, kernel version (major, minor), unwinder and trampoline entry (`jmp`: the
    /// traced function jumps to its trampoline); None where none is known.
    pub fn of(
        arch: &str,
        version: Option<(u32, u32)>,
        orc: bool,
        frame_pointer: bool,
        jmp: bool,
    ) -> Option<Self> {
        if arch != "x86_64" {
            return None;
        }
        if frame_pointer && !jmp {
            Some(Self::HiddenCaller)
        } else if orc && version.is_some_and(|v| v < (6, 19)) {
            Some(Self::Stall)
        } else {
            None
        }
    }
}

/// A thread with a BPF trampoline frame on its kernel stack.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrampolineTask {
    pub pid: u32,
    pub tid: u32,
    pub comm: String,
    /// The function the trampoline traces ("unknown" when the task is in the trampoline itself).
    pub traced: String,
    pub stack: Vec<String>,
}

/// A trampoline's symbol: `bpf_trampoline_<key>`, or `bpf_trampoline_<key>_<image>` on older kernels such as 5.15
/// (the image index of the trampoline).
fn is_trampoline(name: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    name.strip_prefix("bpf_trampoline_")
        .is_some_and(|k| match k.split_once('_') {
            Some((key, image)) => digits(key) && digits(image),
            None => digits(k),
        })
}

/// The function traced by a BPF trampoline on this stack (innermost frame first), or None without a trampoline
/// frame. The trampoline calls the traced function, so its frame is the one just inside the trampoline's. The frame
/// just outside is not used: it is the traced function's caller when the function jumps to its trampoline, but a
/// return into the traced function itself (`msleep+0x5/0x50`) when it calls it.
pub fn trampoline_traced(stack: &[String]) -> Option<String> {
    let i = stack.iter().position(|f| is_trampoline(frame_parts(f).0))?;
    let inner = i.checked_sub(1).and_then(|j| stack.get(j));
    Some(inner.map_or("unknown", |f| frame_parts(f).0).to_string())
}

/// Whether `/proc/kallsyms` lists BPF symbols at all, from `net.core.bpf_jit_kallsyms` and `net.core.bpf_jit_harden`:
/// the kernel lists them only when the first is 1 and the second 0 (`bpf_jit_kallsyms_enabled`). RHEL 9 hardens the
/// JIT by default, so it lists none, though the stacks in /proc still name the trampoline. A value that cannot be read
/// counts as not listed.
pub fn kallsyms_lists_bpf(jit_kallsyms: Option<&str>, jit_harden: Option<&str>) -> bool {
    jit_kallsyms.map(str::trim) == Some("1") && jit_harden.map(str::trim) == Some("0")
}

/// Whether a `/proc/kallsyms` text lists a BPF trampoline, that is, whether any fentry, fexit or fmod_ret program is
/// attached. Meaningful only where [`kallsyms_lists_bpf`].
pub fn trampolines_loaded(kallsyms: &str) -> bool {
    kallsyms
        .lines()
        .any(|l| l.split_whitespace().nth(2).is_some_and(is_trampoline))
}

/// Every thread under `proc_root` (normally /proc) with a BPF trampoline frame on its stack, whatever its patch state.
/// Stacks that cannot be read are skipped.
pub fn trampoline_tasks(proc_root: &Path) -> Vec<TrampolineTask> {
    let mut out = Vec::new();
    for pid in numeric_dirs(proc_root) {
        let task_dir = proc_root.join(pid.to_string()).join("task");
        for tid in numeric_dirs(&task_dir) {
            let t = task_dir.join(tid.to_string());
            let Some(stack) = read_stack_unless_running(&t) else {
                continue;
            };
            if let Some(traced) = trampoline_traced(&stack) {
                out.push(TrampolineTask {
                    pid,
                    tid,
                    comm: read_trim(&t.join("comm")).unwrap_or_default(),
                    traced,
                    stack,
                });
            }
        }
    }
    out
}

/// How a patch stands in sysfs after a change, for [`TrampolineCheck`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatchNow {
    /// In transition (`transition` 1).
    Moving,
    /// Enabled, with no transition running.
    Applied,
    /// Neither enabled nor in transition, or gone. A patch shows this between its directory appearing and its enable.
    Idle,
}

impl PatchNow {
    /// From a patch's `enabled` and `transition` files, `None` when its directory is gone.
    pub fn of(state: Option<(&str, &str)>) -> Self {
        match state {
            Some((_, "1")) => Self::Moving,
            Some(("1", _)) => Self::Applied,
            _ => Self::Idle,
        }
    }
}

/// Looks for tasks under a BPF trampoline when a patch changes state in sysfs, and reports them at most once for each
/// transition of a patch. A transition runs from the first change that shows the patch moving or applied to the
/// change that shows it no longer moving. A change that shows the patch applied without a transition seen (one
/// shorter than a poll) is checked too, since with frame pointers such a transition can have completed wrongly. A
/// patch that is idle, as one is between its directory appearing and its enable, starts nothing. Until a report is
/// made, each change of the transition is checked again, since a task can enter a trampoline after the transition
/// began. Nothing is reported when no task is under a trampoline.
#[derive(Debug, Default)]
pub struct TrampolineCheck {
    effect: Option<TrampolineEffect>,
    /// The patches whose running transition has been reported.
    reported: std::collections::BTreeSet<String>,
}

impl TrampolineCheck {
    pub fn new(effect: Option<TrampolineEffect>) -> Self {
        Self {
            effect,
            reported: Default::default(),
        }
    }

    /// `changed` holds each patch that changed in one poll and how it now stands. `find` lists the tasks under a
    /// trampoline; it is called only when a report could be due.
    pub fn check(
        &mut self,
        changed: Vec<(String, PatchNow)>,
        wall_ns: u64,
        find: impl FnOnce() -> Vec<TrampolineTask>,
    ) -> Option<crate::record::Record> {
        let due: Vec<String> = changed
            .iter()
            .filter(|(p, now)| *now != PatchNow::Idle && !self.reported.contains(p))
            .map(|(p, _)| p.clone())
            .collect();
        let mut record = None;
        if !due.is_empty() {
            let tasks = find();
            if !tasks.is_empty() {
                self.reported.extend(due.iter().cloned());
                record = Some(crate::record::Record::Trampoline {
                    wall_ns,
                    patches: due,
                    effect: self.effect,
                    tasks,
                });
            }
        }
        for (p, now) in &changed {
            if *now != PatchNow::Moving {
                self.reported.remove(p);
            }
        }
        record
    }
}

/// The tasks whose state is not yet the transition's target.
pub fn blocking(tasks: Vec<Task>, target_state: i64) -> Vec<Task> {
    tasks
        .into_iter()
        .filter(|t| t.patch_state != target_state)
        .collect()
}

/// Spaces the scans of every thread so that scanning takes at most `max_percent` of one CPU. A scan
/// reads each thread's patch_state, so its cost grows with the number of threads: about 20 us per
/// thread on a 4-vCPU guest, 1.27 s at 64,000 threads, which polled every second would keep one CPU
/// busy for as long as a transition is held. After a scan that took `d`, the next one waits at least
/// `d * (100 - max_percent) / max_percent`, and until then the last scan's tasks stand in. The first
/// scan of a transition (a new patch or a new target) is never held back, so a stale list from
/// another transition is never used and a new transition's blockers are not reported late. Only the
/// tasks not yet in the target state are kept and returned, as [`blocking`] gives them: the list that
/// stands in is copied at each call, and a copy of every thread (64,000 on a busy host) would cost more
/// CPU than the pacing saves.
pub struct PacedScan {
    max_percent: u64,
    next_ns: u64,
    last: Option<((String, i64), Vec<Task>)>,
}

impl PacedScan {
    pub fn new(max_percent: u64) -> Self {
        Self {
            max_percent: max_percent.clamp(1, 100),
            next_ns: 0,
            last: None,
        }
    }

    /// The tasks not yet in the target state during transition `key` (patch, target state): from a
    /// fresh `scan` when one is due or the transition is not the one last scanned, else the last
    /// scan's. `now` reads a monotonic clock in ns, before and after the scan.
    pub fn tasks(
        &mut self,
        key: (&str, i64),
        now: impl Fn() -> u64,
        scan: impl FnOnce() -> Vec<Task>,
    ) -> Vec<Task> {
        let start = now();
        if let Some(((patch, target), tasks)) = &self.last
            && patch == key.0
            && *target == key.1
            && start < self.next_ns
        {
            return tasks.clone();
        }
        let tasks = blocking(scan(), key.1);
        let end = now();
        let took = end.saturating_sub(start);
        let wait = took.saturating_mul(100 - self.max_percent) / self.max_percent;
        self.next_ns = end.saturating_add(wait);
        self.last = Some(((key.0.to_string(), key.1), tasks.clone()));
        tasks
    }
}

/// What the tracker wants printed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub patch: String,
    pub target_state: i64,
    pub transition_ms: u64,
    pub tasks: Vec<Task>,
}

/// Decides when to report blocking tasks. Every transition starts with most tasks unswitched,
/// so nothing is reported until the transition has run for `grace_ns`. After that a report is
/// due whenever the set of blocking threads changes, and once more, with an empty list, when a
/// transition that had blockers ends. A transition also ends when another takes its place
/// without a poll in between, as when a patch is disabled mid-transition and the kernel reverses
/// it: the empty report then names the direction that ended.
pub struct BlockTracker {
    grace_ns: u64,
    current: Option<(String, i64, u64)>,
    reported: Option<(String, i64, Vec<u32>)>,
}

impl BlockTracker {
    pub fn new(grace_ns: u64) -> Self {
        Self {
            grace_ns,
            current: None,
            reported: None,
        }
    }

    /// Call on every poll. `transition` is the patch in transition and its target state, if
    /// any. `scan` is only called once a report could be due. When one transition ends and
    /// another starts in the same poll, this poll reports the end and the next one the new
    /// transition's blockers.
    pub fn poll(
        &mut self,
        now_ns: u64,
        transition: Option<(&str, i64)>,
        scan: impl FnOnce() -> Vec<Task>,
    ) -> Option<Report> {
        let ended = match (&self.current, transition) {
            (Some((p, t, _)), Some((patch, target))) => p != patch || *t != target,
            (Some(_), None) => true,
            (None, _) => false,
        };
        let mut closing = None;
        if ended {
            self.current = None;
            closing = self
                .reported
                .take()
                .filter(|(_, _, tids)| !tids.is_empty())
                .map(|(patch, target_state, _)| Report {
                    patch,
                    target_state,
                    transition_ms: 0,
                    tasks: Vec::new(),
                });
        }
        let Some((patch, target)) = transition else {
            return closing;
        };
        let started = match &self.current {
            Some((_, _, since)) => *since,
            None => {
                self.current = Some((patch.to_string(), target, now_ns));
                now_ns
            }
        };
        let elapsed = now_ns.saturating_sub(started);
        if closing.is_some() || elapsed < self.grace_ns {
            return closing;
        }
        let tasks = blocking(scan(), target);
        let tids: Vec<u32> = tasks.iter().map(|t| t.tid).collect();
        let previous = match &self.reported {
            Some((p, t, old)) if p == patch && *t == target => Some(old),
            _ => None,
        };
        // Nothing new, or no blockers in a transition that never had any.
        if previous == Some(&tids) || (previous.is_none() && tids.is_empty()) {
            return None;
        }
        self.reported = Some((patch.to_string(), target, tids));
        Some(Report {
            patch: patch.to_string(),
            target_state: target,
            transition_ms: elapsed / 1_000_000,
            tasks,
        })
    }

    /// How long the running transition has run, as the tracker counts it; None when none runs.
    pub fn elapsed_ms(&self, now_ns: u64) -> Option<u64> {
        self.current
            .as_ref()
            .map(|(_, _, since)| now_ns.saturating_sub(*since) / 1_000_000)
    }
}

/// Repeats a blocked report once the kernel's reason arrives for a task it gave an inferred reason. The kernel
/// tries each unswitched task about once a second, so a report made soon after klp-watch attached (started in the
/// middle of a transition) can come before the kernel's first verdict it can read; without this the report would
/// keep the inferred reason until the set of tasks changed. A task gets the kernel's reason at most once, so a
/// transition adds at most one record per listed task, and usually one in all.
#[derive(Debug, Default)]
pub struct HoldRefresh {
    last: Option<Report>,
}

fn has_inferred(r: &Report) -> bool {
    r.tasks.iter().any(|t| {
        matches!(
            t.hold,
            Some(Hold {
                source: HoldSource::Inferred,
                ..
            })
        )
    })
}

impl HoldRefresh {
    /// Note a report that was printed.
    pub fn reported(&mut self, r: &Report) {
        self.last = (!r.tasks.is_empty() && has_inferred(r)).then(|| r.clone());
    }

    /// Call on a poll that printed no report. `transition` is the patch in transition and its target state, if
    /// any; `apply` gives tasks the kernel's reason where there is one (`apply_kernel_holds` with the window of the
    /// running transition). Returns the last report again, with `transition_ms` now, when a task it gave an inferred
    /// reason now has the kernel's.
    pub fn refresh(
        &mut self,
        transition: Option<(&str, i64)>,
        transition_ms: u64,
        apply: impl FnOnce(&mut [Task]) -> usize,
    ) -> Option<Report> {
        let last = self.last.as_ref()?;
        if transition != Some((last.patch.as_str(), last.target_state)) {
            self.last = None;
            return None;
        }
        let mut tasks = last.tasks.clone();
        let was: Vec<bool> = tasks
            .iter()
            .map(|t| {
                matches!(
                    t.hold,
                    Some(Hold {
                        source: HoldSource::Inferred,
                        ..
                    })
                )
            })
            .collect();
        apply(&mut tasks);
        let gained = tasks.iter().zip(&was).any(|(t, w)| {
            *w && matches!(
                t.hold,
                Some(Hold {
                    source: HoldSource::Kernel,
                    ..
                })
            )
        });
        if !gained {
            return None;
        }
        let r = Report {
            patch: last.patch.clone(),
            target_state: last.target_state,
            transition_ms,
            tasks,
        };
        self.reported(&r);
        Some(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(ts_ns: u64, ret: i32, function: &str) -> HoldEntry {
        let mut e = HoldEntry {
            ts_ns,
            ret,
            _pad: 0,
            function: [0; klp_watch_common::HOLD_FUNCTION_LEN],
        };
        e.function[..function.len()].copy_from_slice(function.as_bytes());
        e
    }

    #[test]
    fn kernel_hold_maps_each_return_value() {
        let h = |ret, f| kernel_hold(&entry(1, ret, f)).map(|h| (h.reason, h.function, h.source));
        assert_eq!(
            h(-16, ""),
            Some((HoldReason::Running, None, HoldSource::Kernel))
        );
        assert_eq!(
            h(-22, ""),
            Some((HoldReason::UnreliableStack, None, HoldSource::Kernel))
        );
        assert_eq!(
            h(-98, "cmdline_proc_show"),
            Some((
                HoldReason::SleepingIn,
                Some("cmdline_proc_show".into()),
                HoldSource::Kernel
            ))
        );
        // The name was not readable: still the kernel's reason, without a name.
        assert_eq!(
            h(-98, ""),
            Some((HoldReason::SleepingIn, None, HoldSource::Kernel))
        );
        assert_eq!(h(0, ""), None);
        assert_eq!(h(-11, ""), None);
        // A name filling the whole buffer, with no NUL, is taken whole.
        let mut e = entry(1, -98, "");
        e.function = [b'f'; klp_watch_common::HOLD_FUNCTION_LEN];
        assert_eq!(
            kernel_hold(&e).unwrap().function.unwrap().len(),
            klp_watch_common::HOLD_FUNCTION_LEN
        );
    }

    /// KW-055b: the kernel gave its verdict 2 ms after it started the transition, klp-watch first saw the transition
    /// about 100 ms later, and a window from that first sight dropped the verdict.
    #[test]
    fn the_window_begins_at_the_kernels_start_of_the_transition() {
        let ms = 1_000_000;
        // Kernel start at 50_521 ms, verdict at 50_523 ms, first sight at 50_621 ms, report at 51_221 ms.
        let since = holds_since(51_221 * ms, 600, Some(50_521 * ms));
        assert_eq!(since, 50_521 * ms);
        let mut tasks = vec![Task {
            pid: 470,
            tid: 470,
            run_state: "I".into(),
            wchan: "0".into(),
            ..Default::default()
        }];
        let n = apply_kernel_holds(&mut tasks, since, |_| {
            Some(entry(50_523 * ms, -98, "busymod_work_func"))
        });
        assert_eq!(n, 1);
        assert_eq!(
            tasks[0].hold.as_ref().unwrap().function.as_deref(),
            Some("busymod_work_func")
        );
        // The old window, from the first sight, dropped it.
        let mut tasks2 = tasks.clone();
        tasks2[0].hold = None;
        assert_eq!(
            apply_kernel_holds(&mut tasks2, 50_621 * ms, |_| Some(entry(
                50_523 * ms,
                -98,
                "busymod_work_func"
            ))),
            0
        );
        // However late klp-watch looked, the window is the kernel's: 0 when it started mid-transition.
        assert_eq!(holds_since(51_221 * ms, 600, Some(0)), 0);
        assert_eq!(
            holds_since(51_221 * ms, 600, Some(40_000 * ms)),
            40_000 * ms
        );
        // Without eBPF, or with a window in the future, it is the first sight.
        assert_eq!(holds_since(51_221 * ms, 600, None), 50_621 * ms);
        assert_eq!(
            holds_since(51_221 * ms, 600, Some(60_000 * ms)),
            50_621 * ms
        );
    }

    /// klp-watch started in the middle of a held transition: its report came before the kernel's first readable
    /// verdict, so the task had an inferred reason; the verdict that follows is reported once, and only once.
    #[test]
    fn a_kernel_reason_after_the_report_is_reported_once() {
        let mut task = Task {
            pid: 470,
            tid: 470,
            run_state: "I".into(),
            wchan: "0".into(),
            ..Default::default()
        };
        task.hold = Some(Hold {
            reason: HoldReason::Unknown,
            function: None,
            source: HoldSource::Inferred,
        });
        let rep = Report {
            patch: "p".into(),
            target_state: 1,
            transition_ms: 600,
            tasks: vec![task],
        };
        let mut r = HoldRefresh::default();
        r.reported(&rep);
        let verdict = |ts: u64| {
            move |tasks: &mut [Task]| {
                apply_kernel_holds(tasks, 0, |_| Some(entry(ts, -98, "busymod_work_func")))
            }
        };
        let none = |_: &mut [Task]| 0;
        // No verdict yet: nothing.
        assert_eq!(r.refresh(Some(("p", 1)), 700, none), None);
        // The verdict arrives: the report again, with the kernel's reason.
        let again = r.refresh(Some(("p", 1)), 1_400, verdict(1)).unwrap();
        assert_eq!(again.transition_ms, 1_400);
        let h = again.tasks[0].hold.clone().unwrap();
        assert_eq!(
            (h.reason, h.function.as_deref(), h.source),
            (
                HoldReason::SleepingIn,
                Some("busymod_work_func"),
                HoldSource::Kernel
            )
        );
        // Later verdicts add nothing: the task already has the kernel's reason.
        assert_eq!(r.refresh(Some(("p", 1)), 2_400, verdict(2)), None);
        // Another transition, or none, forgets the report.
        let mut r = HoldRefresh::default();
        r.reported(&rep);
        assert_eq!(r.refresh(Some(("q", 1)), 700, verdict(1)), None);
        assert_eq!(r.refresh(Some(("p", 1)), 800, verdict(1)), None);
        // A report with every reason from the kernel, or with no tasks, is not watched.
        let mut r = HoldRefresh::default();
        r.reported(&again);
        assert!(r.last.is_none());
        assert_eq!(r.refresh(Some(("p", 1)), 2_400, verdict(3)), None);
    }

    #[test]
    fn apply_kernel_holds_ignores_older_transitions_and_explain_keeps_the_result() {
        let task = |tid, state: &str| Task {
            pid: tid,
            tid,
            run_state: state.into(),
            wchan: "0".into(),
            ..Default::default()
        };
        let mut tasks = vec![task(10, "S"), task(11, "S"), task(12, "R")];
        let n = apply_kernel_holds(&mut tasks, 1_000, |tid| match tid {
            10 => Some(entry(1_500, -98, "meminfo_proc_show")),
            11 => Some(entry(999, -22, "")), // before this transition began
            _ => None,
        });
        assert_eq!(n, 1);
        explain(&mut tasks, "p", &[]);
        let got: Vec<_> = tasks.iter().map(|t| t.hold.clone().unwrap()).collect();
        assert_eq!(got[0].reason, HoldReason::SleepingIn);
        assert_eq!(got[0].function.as_deref(), Some("meminfo_proc_show"));
        assert_eq!(got[0].source, HoldSource::Kernel);
        assert_eq!(
            (got[1].reason.clone(), got[1].source.clone()),
            (HoldReason::Unknown, HoldSource::Inferred)
        );
        assert_eq!(
            (got[2].reason.clone(), got[2].source.clone()),
            (HoldReason::Running, HoldSource::Inferred)
        );
    }

    fn paced_fixture() -> (std::cell::Cell<u64>, Vec<Task>) {
        let t = Task {
            pid: 1,
            tid: 1,
            comm: "a".into(),
            patch_state: 0,
            wchan: "0".into(),
            stack: None,
            ..Default::default()
        };
        (std::cell::Cell::new(0), vec![t])
    }

    #[test]
    fn paced_scan_takes_at_most_its_share() {
        let (clock, tasks) = paced_fixture();
        let mut p = PacedScan::new(10);
        let scans = std::cell::Cell::new(0);
        let scan = || {
            scans.set(scans.get() + 1);
            clock.set(clock.get() + 1_000_000_000); // every scan takes 1 s
            tasks.clone()
        };
        // First scan at 0 s, ends at 1 s: the next is not due before 1 s + 9 s.
        assert_eq!(p.tasks(("demo", 1), || clock.get(), scan), tasks);
        assert_eq!(scans.get(), 1);
        for at in [2, 5, 9] {
            clock.set(at * 1_000_000_000);
            let got = p.tasks(
                ("demo", 1),
                || clock.get(),
                || unreachable!("scan held back"),
            );
            assert_eq!(got, tasks, "the last scan's tasks stand in at {at} s");
        }
        clock.set(10_000_000_000);
        p.tasks(("demo", 1), || clock.get(), scan);
        assert_eq!(scans.get(), 2, "due again at 10 s");
    }

    #[test]
    fn paced_scan_keeps_only_the_tasks_off_target() {
        let (clock, mut tasks) = paced_fixture();
        let off = tasks[0].clone();
        tasks.extend((2..1000).map(|tid| Task {
            tid,
            patch_state: 1,
            ..off.clone()
        }));
        let mut p = PacedScan::new(10);
        let scan = || {
            clock.set(clock.get() + 1_000_000_000);
            tasks.clone()
        };
        assert_eq!(
            p.tasks(("demo", 1), || clock.get(), scan),
            vec![off.clone()]
        );
        clock.set(2_000_000_000);
        let held = p.tasks(
            ("demo", 1),
            || clock.get(),
            || unreachable!("scan held back"),
        );
        assert_eq!(
            held,
            vec![off],
            "the list that stands in holds only the task off target"
        );
    }

    #[test]
    fn paced_scan_rescans_for_a_new_transition() {
        let (clock, tasks) = paced_fixture();
        let mut p = PacedScan::new(10);
        let scans = std::cell::Cell::new(0);
        let scan = || {
            scans.set(scans.get() + 1);
            clock.set(clock.get() + 1_000_000_000);
            tasks.clone()
        };
        p.tasks(("demo", 1), || clock.get(), scan);
        clock.set(2_000_000_000);
        p.tasks(("demo", 0), || clock.get(), scan); // the same patch reversed
        p.tasks(("other", 1), || clock.get(), scan); // another patch
        assert_eq!(
            scans.get(),
            3,
            "a new transition is scanned at once, inside the wait"
        );
    }

    #[test]
    fn paced_scan_at_full_share_never_waits() {
        let (clock, tasks) = paced_fixture();
        let mut p = PacedScan::new(100);
        let scans = std::cell::Cell::new(0);
        let scan = || {
            scans.set(scans.get() + 1);
            clock.set(clock.get() + 1_000_000_000);
            tasks.clone()
        };
        for _ in 0..3 {
            p.tasks(("demo", 1), || clock.get(), scan);
        }
        assert_eq!(scans.get(), 3);
    }

    fn thread(root: &Path, pid: u32, tid: u32, comm: &str, state: &str, wchan: &str) {
        let t = root
            .join(pid.to_string())
            .join("task")
            .join(tid.to_string());
        fs::create_dir_all(&t).unwrap();
        fs::write(t.join("patch_state"), format!("{state}\n")).unwrap();
        fs::write(t.join("comm"), format!("{comm}\n")).unwrap();
        fs::write(t.join("wchan"), wchan).unwrap();
        fs::write(
            t.join("stack"),
            "[<0>] busymod_work_func+0x1c/0x40\n[<0>] process_one_work+0x17b/0x330\n",
        )
        .unwrap();
    }

    fn sample_proc() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        thread(d.path(), 1, 1, "systemd", "1", "ep_poll");
        thread(d.path(), 200, 200, "kworker/0:1", "0", "msleep");
        thread(d.path(), 300, 300, "app", "1", "0");
        thread(d.path(), 300, 301, "app-worker", "0", "do_nanosleep");
        thread(d.path(), 400, 400, "idle", "-1", "0");
        fs::create_dir_all(d.path().join("self")).unwrap(); // not numeric, ignored
        d
    }

    /// A kworker asleep in msleep under an fexit trampoline, as /proc/<pid>/stack shows it on Linux 6.8 (the traced
    /// function calls its trampoline, and the caller, busymod_work_func, is missing) and on 7.0 (it jumps there).
    const UNDER_CALL: &str = "[<0>] msleep+0x2d/0x50\n[<0>] bpf_trampoline_6442586513+0x31/0xdb\n\
                              [<0>] msleep+0x5/0x50\n[<0>] process_one_work+0x184/0x3a0\n";
    const UNDER_JMP: &str = "[<0>] msleep+0x1b/0x30\n[<0>] bpf_trampoline_6442585590+0x31/0xd7\n\
                             [<0>] busymod_work_func+0x52/0x80 [test_klp_callbacks_busy]\n\
                             [<0>] process_one_work+0x1ac/0x3d0\n";

    fn frames(text: &str) -> Vec<String> {
        text.lines()
            .map(|l| l.split_once("] ").unwrap().1.to_string())
            .collect()
    }

    #[test]
    fn the_traced_function_is_the_frame_inside_the_trampoline() {
        assert_eq!(
            trampoline_traced(&frames(UNDER_CALL)).as_deref(),
            Some("msleep")
        );
        assert_eq!(
            trampoline_traced(&frames(UNDER_JMP)).as_deref(),
            Some("msleep")
        );
        // In the trampoline itself, or no trampoline at all.
        let own = frames("[<0>] bpf_trampoline_1+0x31/0xd7\n[<0>] msleep+0x5/0x50\n");
        assert_eq!(trampoline_traced(&own).as_deref(), Some("unknown"));
        let none = frames("[<0>] msleep+0x2d/0x50\n[<0>] busymod_work_func+0x35/0x70 [m]\n");
        assert_eq!(trampoline_traced(&none), None);
        // Linux 5.15 adds the image index.
        let old = frames("[<0>] msleep+0x2d/0x40\n[<0>] bpf_trampoline_6442542235_0+0x23/0x1000\n");
        assert_eq!(trampoline_traced(&old).as_deref(), Some("msleep"));
        // Symbols that only look like a trampoline's.
        for name in [
            "bpf_trampoline_",
            "bpf_trampoline_12x",
            "bpf_trampoline_12_",
            "bpf_trampoline_12_3_4",
            "bpf_trampoline_unlink_prog",
            "__arch_prepare_bpf_trampoline",
        ] {
            let s = vec!["msleep+0x2d/0x50".to_string(), format!("{name}+0x10/0x20")];
            assert_eq!(trampoline_traced(&s), None, "{name}");
        }
    }

    #[test]
    fn trampolines_loaded_reads_the_symbol_column() {
        let base = "ffffffff9defce50 t __arch_prepare_bpf_trampoline\nffffffff9df00fa0 T arch_alloc_bpf_trampoline\n";
        assert!(!trampolines_loaded(base));
        assert!(trampolines_loaded(&format!(
            "{base}ffffffffc0201000 t bpf_trampoline_6442586513\t[bpf]\n"
        )));
        // Without the privilege to see addresses the names are still listed.
        assert!(trampolines_loaded(
            "0000000000000000 t bpf_trampoline_7\t[bpf]\n"
        ));
        assert!(trampolines_loaded(
            "ffffffffc0201000 t bpf_trampoline_6442542235_0\t[bpf]\n"
        ));
        assert!(!trampolines_loaded(
            "ffffffff9c085080 T bpf_trampoline_unlink_prog\n"
        ));
        assert!(!trampolines_loaded(""));
    }

    #[test]
    fn kallsyms_lists_bpf_only_unhardened_with_jit_kallsyms() {
        assert!(kallsyms_lists_bpf(Some("1\n"), Some("0\n")));
        assert!(!kallsyms_lists_bpf(Some("1\n"), Some("1\n")), "RHEL 9");
        assert!(!kallsyms_lists_bpf(Some("0\n"), Some("0\n")));
        assert!(!kallsyms_lists_bpf(Some("2\n"), Some("0\n")));
        assert!(!kallsyms_lists_bpf(None, Some("0\n")));
        assert!(!kallsyms_lists_bpf(Some("1\n"), None));
    }

    #[test]
    fn trampoline_effect_by_unwinder_entry_and_version() {
        use TrampolineEffect::*;
        let of = TrampolineEffect::of;
        assert_eq!(
            of("x86_64", Some((6, 8)), false, true, false),
            Some(HiddenCaller)
        );
        assert_eq!(of("x86_64", Some((7, 0)), false, true, true), None);
        assert_eq!(of("x86_64", Some((6, 12)), true, false, false), Some(Stall));
        assert_eq!(of("x86_64", Some((6, 18)), true, false, false), Some(Stall));
        assert_eq!(of("x86_64", Some((6, 19)), true, false, true), None);
        assert_eq!(of("x86_64", None, true, false, false), None);
        assert_eq!(of("x86_64", Some((6, 8)), false, false, false), None);
        assert_eq!(of("aarch64", Some((6, 8)), false, true, false), None);
    }

    #[test]
    fn trampoline_tasks_reads_every_thread_whatever_its_patch_state() {
        let d = sample_proc();
        let t = d.path().join("400/task/400");
        fs::write(t.join("stack"), UNDER_CALL).unwrap();
        fs::write(d.path().join("300/task/301/stack"), UNDER_JMP).unwrap();
        // A thread whose stack cannot be read is skipped.
        fs::create_dir_all(d.path().join("500/task/500")).unwrap();
        let found = trampoline_tasks(d.path());
        let got: Vec<(u32, u32, &str, &str)> = found
            .iter()
            .map(|t| (t.pid, t.tid, t.comm.as_str(), t.traced.as_str()))
            .collect();
        assert_eq!(
            got,
            vec![
                (300, 301, "app-worker", "msleep"),
                (400, 400, "idle", "msleep")
            ]
        );
        assert_eq!(found[1].stack, frames(UNDER_CALL));
    }

    #[test]
    fn trampoline_check_reports_once_for_each_transition() {
        let task = || TrampolineTask {
            pid: 9,
            tid: 9,
            comm: "kworker/0:1".into(),
            traced: "msleep".into(),
            stack: Vec::new(),
        };
        use PatchNow::{Applied, Idle, Moving};
        let ch = |v: &[(&str, PatchNow)]| {
            v.iter()
                .map(|(p, s)| (p.to_string(), *s))
                .collect::<Vec<_>>()
        };
        let patches = |r: Option<crate::record::Record>| match r {
            Some(crate::record::Record::Trampoline {
                patches,
                effect,
                tasks,
                ..
            }) => {
                assert_eq!(effect, Some(TrampolineEffect::HiddenCaller));
                assert_eq!(tasks, vec![task()]);
                patches
            }
            other => panic!("{other:?}"),
        };
        let mut c = TrampolineCheck::new(Some(TrampolineEffect::HiddenCaller));
        // No change: nothing is read.
        assert!(
            c.check(Vec::new(), 1, || panic!("read without a change"))
                .is_none()
        );
        // An enable as sysfs shows it: the patch appears idle (nothing read), moves, is applied. One report.
        assert!(
            c.check(ch(&[("p", Idle)]), 2, || panic!("read for an idle patch"))
                .is_none()
        );
        assert_eq!(
            patches(c.check(ch(&[("p", Moving)]), 3, || vec![task()])),
            vec!["p"]
        );
        assert!(
            c.check(ch(&[("p", Applied)]), 4, || panic!("checked twice"))
                .is_none()
        );
        // Its disable is a new transition; nothing under a trampoline at its first change, so the next is checked.
        assert!(c.check(ch(&[("p", Moving)]), 5, Vec::new).is_none());
        assert_eq!(
            patches(c.check(ch(&[("p", Moving)]), 6, || vec![task()])),
            vec!["p"]
        );
        assert!(
            c.check(ch(&[("p", Idle)]), 7, || panic!("checked twice"))
                .is_none()
        );
        // A transition shorter than a poll: idle to applied in one change, still checked; and the next one is new.
        assert_eq!(
            patches(c.check(ch(&[("q", Applied)]), 8, || vec![task()])),
            vec!["q"]
        );
        assert_eq!(
            patches(c.check(ch(&[("q", Applied)]), 9, || vec![task()])),
            vec!["q"]
        );
        // Two patches in one poll: only the one not yet reported is named, and an idle one never.
        assert_eq!(
            patches(c.check(ch(&[("r", Moving)]), 10, || vec![task()])),
            vec!["r"]
        );
        assert_eq!(
            patches(c.check(
                ch(&[("r", Moving), ("s", Moving), ("t", Idle)]),
                11,
                || vec![task()]
            )),
            vec!["s"]
        );
    }

    #[test]
    fn patch_now_from_the_sysfs_files() {
        assert_eq!(PatchNow::of(Some(("1", "1"))), PatchNow::Moving);
        assert_eq!(PatchNow::of(Some(("0", "1"))), PatchNow::Moving);
        assert_eq!(PatchNow::of(Some(("1", "0"))), PatchNow::Applied);
        assert_eq!(PatchNow::of(Some(("0", "0"))), PatchNow::Idle);
        assert_eq!(PatchNow::of(Some(("", ""))), PatchNow::Idle);
        assert_eq!(PatchNow::of(None), PatchNow::Idle);
    }

    #[test]
    fn a_running_thread_has_no_stack_read() {
        let d = sample_proc();
        let w = d.path().join("300/task/301");
        fs::write(w.join("stat"), "301 (app-worker) R 1 300 300 0").unwrap();
        fs::write(w.join("stack"), UNDER_JMP).unwrap();
        let tasks = scan(d.path(), true);
        let t = tasks.iter().find(|t| t.tid == 301).unwrap();
        assert_eq!(t.run_state, "R");
        assert!(t.stack.is_none());
        assert!(tasks.iter().find(|t| t.tid == 200).unwrap().stack.is_some());
        assert!(trampoline_tasks(d.path()).iter().all(|t| t.tid != 301));
        // Sleeping again, it is read.
        fs::write(w.join("stat"), "301 (app-worker) S 1 300 300 0").unwrap();
        assert!(trampoline_tasks(d.path()).iter().any(|t| t.tid == 301));
        // Asleep, but inside klp_enable_patch: not read by either scan until it returns.
        in_enable(301, true);
        assert!(trampoline_tasks(d.path()).iter().all(|t| t.tid != 301));
        assert!(
            scan(d.path(), true)
                .iter()
                .all(|t| t.tid != 301 || t.stack.is_none())
        );
        in_enable(301, false);
        assert!(trampoline_tasks(d.path()).iter().any(|t| t.tid == 301));
    }

    #[test]
    fn scan_reads_every_thread_and_skips_minus_one() {
        let d = sample_proc();
        let tasks = scan(d.path(), false);
        let ids: Vec<(u32, u32)> = tasks.iter().map(|t| (t.pid, t.tid)).collect();
        assert_eq!(ids, vec![(1, 1), (200, 200), (300, 300), (300, 301)]);
        assert_eq!(tasks[3].comm, "app-worker");
        assert_eq!(tasks[3].wchan, "do_nanosleep");
        assert!(tasks[0].stack.is_none());
    }

    #[test]
    fn explain_from_proc_reads_the_stack_for_the_inference_but_does_not_keep_it() {
        let d = sample_proc();
        let patched = vec!["busymod_work_func".to_string()];
        // The kworker sleeps in msleep, called from the changed function: the wait channel alone cannot tell.
        let mut by_wchan = blocking(scan(d.path(), false), 1);
        explain(&mut by_wchan, "p", &patched);
        let k = by_wchan.iter().find(|t| t.tid == 200).unwrap();
        assert_eq!(k.hold.as_ref().unwrap().reason, HoldReason::Unknown);

        let mut tasks = blocking(scan(d.path(), false), 1);
        explain_from_proc(d.path(), &mut tasks, "p", &patched);
        let k = tasks.iter().find(|t| t.tid == 200).unwrap();
        let h = k.hold.as_ref().unwrap();
        assert_eq!(h.reason, HoldReason::SleepingIn);
        assert_eq!(h.function.as_deref(), Some("busymod_work_func"));
        assert_eq!(h.source, HoldSource::Inferred);
        assert!(
            k.stack.is_none(),
            "a stack read only for the inference must not be reported"
        );

        // A reason the kernel gave is kept, and its task's stack is not read.
        let mut tasks = blocking(scan(d.path(), false), 1);
        tasks[0].hold = Some(Hold {
            reason: HoldReason::Running,
            function: None,
            source: HoldSource::Kernel,
        });
        let before = tasks[0].hold.clone();
        explain_from_proc(d.path(), &mut tasks, "p", &patched);
        assert_eq!(tasks[0].hold, before);

        // An unreadable stack leaves the wait channel to decide.
        let gone = tempfile::tempdir().unwrap();
        let mut tasks = blocking(scan(d.path(), false), 1);
        explain_from_proc(gone.path(), &mut tasks, "p", &patched);
        let k = tasks.iter().find(|t| t.tid == 200).unwrap();
        assert_eq!(k.hold.as_ref().unwrap().reason, HoldReason::Unknown);
    }

    #[test]
    fn blocking_depends_on_direction() {
        let d = sample_proc();
        let patching: Vec<u32> = blocking(scan(d.path(), false), 1)
            .iter()
            .map(|t| t.tid)
            .collect();
        assert_eq!(patching, vec![200, 301]);
        let unpatching: Vec<u32> = blocking(scan(d.path(), false), 0)
            .iter()
            .map(|t| t.tid)
            .collect();
        assert_eq!(unpatching, vec![1, 300]);
    }

    #[test]
    fn stack_frames_are_parsed() {
        let d = sample_proc();
        let t = scan(d.path(), true)
            .into_iter()
            .find(|t| t.tid == 200)
            .unwrap();
        assert_eq!(
            t.stack.unwrap(),
            vec![
                "busymod_work_func+0x1c/0x40".to_string(),
                "process_one_work+0x17b/0x330".to_string()
            ]
        );
    }

    #[test]
    fn tracker_waits_reports_changes_and_clears() {
        let d = sample_proc();
        let mut tr = BlockTracker::new(2_000_000_000);
        let s = || scan(d.path(), false);
        // Inside the grace period: nothing, and no scan.
        assert!(
            tr.poll(0, Some(("p", 1)), || panic!("scanned too early"))
                .is_none()
        );
        assert!(
            tr.poll(1_000_000_000, Some(("p", 1)), || panic!(
                "scanned too early"
            ))
            .is_none()
        );
        // After it: the two blockers.
        let r = tr.poll(2_500_000_000, Some(("p", 1)), s).unwrap();
        assert_eq!(
            r.tasks.iter().map(|t| t.tid).collect::<Vec<_>>(),
            vec![200, 301]
        );
        assert_eq!(r.transition_ms, 2500);
        // Same set: nothing new.
        assert!(tr.poll(3_500_000_000, Some(("p", 1)), s).is_none());
        // One blocker switched: report again.
        fs::write(d.path().join("200/task/200/patch_state"), "1\n").unwrap();
        let r = tr.poll(4_500_000_000, Some(("p", 1)), s).unwrap();
        assert_eq!(r.tasks.iter().map(|t| t.tid).collect::<Vec<_>>(), vec![301]);
        // Transition over: one empty report, then silence.
        let r = tr.poll(5_500_000_000, None, s).unwrap();
        assert!(r.tasks.is_empty() && r.patch == "p");
        assert!(tr.poll(6_500_000_000, None, s).is_none());
    }

    #[test]
    fn tracker_counts_the_running_transitions_age() {
        let mut tr = BlockTracker::new(2_000_000_000);
        assert_eq!(tr.elapsed_ms(5_000_000_000), None);
        assert!(tr.poll(1_000_000_000, Some(("p", 1)), Vec::new).is_none());
        assert_eq!(tr.elapsed_ms(3_500_000_000), Some(2_500));
        assert!(tr.poll(4_000_000_000, None, Vec::new).is_none());
        assert_eq!(tr.elapsed_ms(5_000_000_000), None);
    }

    #[test]
    fn quick_transition_reports_nothing() {
        let mut tr = BlockTracker::new(2_000_000_000);
        assert!(tr.poll(0, Some(("p", 1)), Vec::new).is_none());
        assert!(tr.poll(1_000_000_000, None, Vec::new).is_none());
    }

    #[test]
    fn slow_transition_without_blockers_reports_nothing() {
        let mut tr = BlockTracker::new(2_000_000_000);
        assert!(tr.poll(0, Some(("p", 1)), Vec::new).is_none());
        assert!(tr.poll(3_000_000_000, Some(("p", 1)), Vec::new).is_none());
        assert!(tr.poll(4_000_000_000, None, Vec::new).is_none());
    }

    /// The sequence the kernel test `test-reverse` produces: patching held up by one task, the
    /// patch disabled mid-transition, the kernel reversing to unpatching. The patching report is
    /// closed when the reversal is seen, and the reversal reports its own blockers.
    #[test]
    fn reversal_closes_the_patching_report() {
        let blocked = |state: &'static str| {
            move || {
                vec![Task {
                    pid: 9,
                    tid: 9,
                    comm: "busy".into(),
                    patch_state: state.parse().unwrap(),
                    wchan: "msleep".into(),
                    stack: None,
                    ..Default::default()
                }]
            }
        };
        let mut tr = BlockTracker::new(1_000_000_000);
        assert!(tr.poll(0, Some(("p", 1)), Vec::new).is_none());
        let r = tr
            .poll(2_000_000_000, Some(("p", 1)), blocked("0"))
            .unwrap();
        assert_eq!((r.target_state, r.tasks.len()), (1, 1));
        // Reversed: the patching report closes, naming patching.
        let r = tr
            .poll(3_000_000_000, Some(("p", 0)), || {
                panic!("scanned too early")
            })
            .unwrap();
        assert_eq!(
            (r.patch.as_str(), r.target_state, r.tasks.len()),
            ("p", 1, 0)
        );
        // The reversal waits its own grace period, then reports its blocker.
        assert!(
            tr.poll(3_500_000_000, Some(("p", 0)), || panic!(
                "scanned too early"
            ))
            .is_none()
        );
        let r = tr
            .poll(4_500_000_000, Some(("p", 0)), blocked("1"))
            .unwrap();
        assert_eq!((r.target_state, r.tasks.len()), (0, 1));
        // Reversal over: closed with an empty list naming unpatching, then silence.
        let r = tr.poll(5_000_000_000, None, Vec::new).unwrap();
        assert_eq!((r.target_state, r.tasks.len()), (0, 0));
        assert!(tr.poll(6_000_000_000, None, Vec::new).is_none());
    }

    #[test]
    fn new_transition_restarts_the_grace_period() {
        let mut tr = BlockTracker::new(2_000_000_000);
        assert!(tr.poll(0, Some(("p", 1)), Vec::new).is_none());
        // Same patch, now unpatching: a new transition.
        assert!(
            tr.poll(3_000_000_000, Some(("p", 0)), || panic!(
                "scanned too early"
            ))
            .is_none()
        );
    }

    #[test]
    fn stat_state_survives_odd_names() {
        assert_eq!(stat_state("42 (cat) S 1 42 42 0"), "S");
        assert_eq!(stat_state("43 (a) b (c)) R 1 43"), "R");
        assert_eq!(stat_state("garbage"), "");
    }

    #[test]
    fn patched_functions_come_from_sysfs() {
        let d = tempfile::tempdir().unwrap();
        for p in [
            "p/vmlinux/cmdline_proc_show,1",
            "p/busymod/busymod_work_func,1",
            "p/vmlinux/meminfo_proc_show,2",
        ] {
            fs::create_dir_all(d.path().join(p)).unwrap();
        }
        fs::write(d.path().join("p/enabled"), "1\n").unwrap();
        fs::write(d.path().join("p/vmlinux/patched"), "1\n").unwrap();
        assert_eq!(
            patched_functions(d.path(), "p"),
            vec![
                "busymod_work_func",
                "cmdline_proc_show",
                "meminfo_proc_show"
            ]
        );
        assert!(patched_functions(d.path(), "gone").is_empty());
    }

    #[test]
    fn hold_is_inferred_in_the_kernels_order() {
        let patched = vec!["busymod_work_func".to_string()];
        let t = |run_state: &str, wchan: &str, stack: Option<Vec<&str>>| Task {
            run_state: run_state.into(),
            wchan: wchan.into(),
            stack: stack.map(|s| s.into_iter().map(String::from).collect()),
            ..Default::default()
        };
        let reason = |t: &Task| {
            let h = infer_hold(t, "livepatch_busy", &patched);
            assert_eq!(h.source, HoldSource::Inferred);
            (h.reason, h.function)
        };
        // Running comes first, whatever the stack shows.
        assert_eq!(
            reason(&t("R", "0", Some(vec!["busymod_work_func+0x1c/0x40"]))),
            (HoldReason::Running, None)
        );
        // A changed function on the stack, below the innermost frame.
        assert_eq!(
            reason(&t(
                "S",
                "msleep",
                Some(vec![
                    "msleep+0x2d/0x40",
                    "busymod_work_func+0x1c/0x40",
                    "process_one_work+0x17b/0x330"
                ])
            )),
            (HoldReason::SleepingIn, Some("busymod_work_func".into()))
        );
        // A replacement function in the patch's own module, as while the patch is being disabled.
        assert_eq!(
            reason(&t(
                "D",
                "0",
                Some(vec![
                    "livepatch_busymod_work_func+0x1c/0x40 [livepatch_busy]"
                ])
            )),
            (
                HoldReason::SleepingIn,
                Some("livepatch_busymod_work_func".into())
            )
        );
        // A stack with nothing changed on it: unknown, never "unreliable stack".
        assert_eq!(
            reason(&t(
                "S",
                "ep_poll",
                Some(vec!["ep_poll+0x1/0x2", "do_epoll_wait+0x1/0x2"])
            )),
            (HoldReason::Unknown, None)
        );
        // Without a stack, the wait channel decides.
        assert_eq!(
            reason(&t("S", "busymod_work_func", None)),
            (HoldReason::SleepingIn, Some("busymod_work_func".into()))
        );
        assert_eq!(reason(&t("S", "msleep", None)), (HoldReason::Unknown, None));
        assert_eq!(reason(&t("", "0", None)), (HoldReason::Unknown, None));
    }

    #[test]
    fn explain_keeps_the_kernels_reason() {
        let kernel = Hold {
            reason: HoldReason::UnreliableStack,
            function: None,
            source: HoldSource::Kernel,
        };
        let mut list = vec![
            Task {
                tid: 1,
                run_state: "R".into(),
                hold: Some(kernel.clone()),
                ..Default::default()
            },
            Task {
                tid: 2,
                run_state: "R".into(),
                ..Default::default()
            },
        ];
        explain(&mut list, "p", &[]);
        assert_eq!(list[0].hold, Some(kernel));
        assert_eq!(
            list[1].hold.as_ref().map(|h| &h.reason),
            Some(&HoldReason::Running)
        );
    }

    #[test]
    fn hold_serializes_plainly() {
        let t = Task {
            tid: 7,
            run_state: "S".into(),
            hold: Some(Hold {
                reason: HoldReason::SleepingIn,
                function: Some("f".into()),
                source: HoldSource::Inferred,
            }),
            ..Default::default()
        };
        let j = serde_json::to_string(&t).unwrap();
        assert!(j.contains(r#""run_state":"S","hold":{"reason":"sleeping_in","function":"f","source":"inferred"}"#), "{j}");
        let old: Task =
            serde_json::from_str(r#"{"pid":1,"tid":1,"comm":"a","patch_state":0,"wchan":"0"}"#)
                .unwrap();
        assert!(old.hold.is_none() && old.run_state.is_empty());
    }
}
