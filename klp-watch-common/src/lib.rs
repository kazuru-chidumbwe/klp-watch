#![no_std]
//! Types shared with the eBPF programs (klp-watch/src/bpf/klp-watch.bpf.c, whose header klp-watch.h defines the
//! same layouts in C; tests/header.rs checks that the two agree). The probe table below is the only list of probed
//! kernel functions; both sides index it by `Event::kind`.

/// Event kinds, one per entry of [`PROBES`], in table order.
pub mod kind {
    pub const ENABLE_PATCH: u32 = 0;
    pub const ENABLE_PATCH_RET: u32 = 1;
    pub const INIT_TRANSITION: u32 = 2;
    pub const START_TRANSITION: u32 = 3;
    pub const TRY_COMPLETE_TRANSITION: u32 = 4;
    pub const COMPLETE_TRANSITION: u32 = 5;
    pub const FORCE_TRANSITION: u32 = 6;
    pub const REVERSE_TRANSITION: u32 = 7;
    pub const CANCEL_TRANSITION: u32 = 8;
}

/// What `Event::arg` holds for a probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arg {
    /// Nothing.
    None,
    /// The patch's `replace` flag: 1 for a cumulative patch, 0 for another, -1 when it could not be read
    /// (`klp_enable_patch`, read at the offset user space puts in `OFFSETS`).
    Replace,
    /// The target state of the transition: 1 patched, 0 unpatched (`klp_init_transition`).
    Target,
    /// The function's return value (a return probe).
    Return,
    /// The key under which the step copied the verdict and switch counts into `CLOSES` (its bpf_ktime_get_ns), so
    /// a transition carries the counts as they stood when it closed, however late user space reads the step.
    Close,
}

/// One probed kernel function.
#[derive(Clone, Copy, Debug)]
pub struct Probe {
    pub kind: u32,
    /// Kernel function to attach to.
    pub function: &'static str,
    /// Name of the eBPF program in the object file.
    pub program: &'static str,
    /// Attach on return instead of on entry.
    pub on_return: bool,
    pub arg: Arg,
}

const fn p(
    kind: u32,
    function: &'static str,
    program: &'static str,
    on_return: bool,
    arg: Arg,
) -> Probe {
    Probe {
        kind,
        function,
        program,
        on_return,
        arg,
    }
}

/// Every probe, in kind order.
pub const PROBES: [Probe; 9] = [
    p(
        kind::ENABLE_PATCH,
        "klp_enable_patch",
        "on_enable_patch",
        false,
        Arg::Replace,
    ),
    p(
        kind::ENABLE_PATCH_RET,
        "klp_enable_patch",
        "on_enable_patch_ret",
        true,
        Arg::Return,
    ),
    p(
        kind::INIT_TRANSITION,
        "klp_init_transition",
        "on_init_transition",
        false,
        Arg::Target,
    ),
    p(
        kind::START_TRANSITION,
        "klp_start_transition",
        "on_start_transition",
        false,
        Arg::None,
    ),
    p(
        kind::TRY_COMPLETE_TRANSITION,
        "klp_try_complete_transition",
        "on_try_complete_transition",
        false,
        Arg::None,
    ),
    p(
        kind::COMPLETE_TRANSITION,
        "klp_complete_transition",
        "on_complete_transition",
        false,
        Arg::Close,
    ),
    p(
        kind::FORCE_TRANSITION,
        "klp_force_transition",
        "on_force_transition",
        false,
        Arg::None,
    ),
    p(
        kind::REVERSE_TRANSITION,
        "klp_reverse_transition",
        "on_reverse_transition",
        false,
        Arg::Close,
    ),
    p(
        kind::CANCEL_TRANSITION,
        "klp_cancel_transition",
        "on_cancel_transition",
        false,
        Arg::Close,
    ),
];

// The table must be in kind order, so `PROBES[kind]` is always the right entry.
const _: () = {
    let mut i = 0;
    while i < PROBES.len() {
        assert!(PROBES[i].kind as usize == i);
        i += 1;
    }
};

/// One event per probe hit, sent through the ring buffer.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    /// CLOCK_MONOTONIC nanoseconds when the probe fired (bpf_ktime_get_ns).
    pub ts_ns: u64,
    /// Probe-specific value, see [`Arg`].
    pub arg: i64,
    /// Index into [`PROBES`].
    pub kind: u32,
    /// Thread group id (process id) of the task that hit the probe.
    pub pid: u32,
    /// Thread id of that task.
    pub tid: u32,
    /// Explicit padding so the layout has no hidden bytes.
    pub _pad: u32,
    /// Task command name, NUL padded.
    pub comm: [u8; 16],
}

/// The record size both sides agree on. A change here is a change of the ring buffer format.
pub const EVENT_SIZE: usize = 48;

/// Bytes in the `EVENTS` ring buffer.
pub const RING_BYTES: usize = 256 * 1024;
const _: () = assert!(core::mem::size_of::<Event>() == EVENT_SIZE);

/// Index of the per-CPU drop counter in the `DROPS` map.
pub const DROPS_INDEX: u32 = 0;

#[cfg(feature = "user")]
unsafe impl aya::Pod for Event {}

/// The probes that record why each task holds a transition. The kernel decides each task in
/// `klp_check_and_switch_task(struct task_struct *task, void *arg)`, which returns 0 when it switched the task,
/// -EBUSY when the task is running on another CPU, -EINVAL when its stack is unreliable, and -EADDRINUSE when a
/// function the transition changes is on its stack, with that function's name left in `*(const char **)arg`.
/// These probes send no events: they keep the kernel's last verdict on each task it could not switch in the
/// `HOLDS` map, keyed by thread id, which user space reads when it reports the blocking tasks, and count every verdict
/// by its value in the `VERDICTS` map ([`verdict`]).
pub const HOLD_PROBES: [Probe; 2] = [
    p(
        NO_EVENT,
        "klp_check_and_switch_task",
        "on_check_and_switch_task",
        false,
        Arg::None,
    ),
    p(
        NO_EVENT,
        "klp_check_and_switch_task",
        "on_check_and_switch_task_ret",
        true,
        Arg::Return,
    ),
];

/// The probes that tell how each task was switched. The kernel switches a task in one of two functions. The stack
/// check `klp_check_and_switch_task` returns 0 when it switched the task, either from a pass over all tasks
/// (`klp_try_complete_transition`, for another task) or from the scheduler (`__klp_sched_try_switch`, Linux 6.4 and
/// later, for the task itself); the hold probes count those returns by whether the task was the one running. And
/// `klp_update_patch_state(struct task_struct *task)` switches a task without a stack check: the task itself when it
/// leaves the kernel or goes idle, or, from `klp_force_transition`, every task left. These two probes read the task's
/// `patch_state` before and after the call and count the call only when it changed, by whether the task was the one
/// running. Counts go to the `SWITCHES` map ([`switch`]). They need the hold probes and the offset of `patch_state`
/// from BTF.
pub const SWITCH_PROBES: [Probe; 2] = [
    p(
        NO_EVENT,
        "klp_update_patch_state",
        "on_update_patch_state",
        false,
        Arg::None,
    ),
    p(
        NO_EVENT,
        "klp_update_patch_state",
        "on_update_patch_state_ret",
        true,
        Arg::None,
    ),
];

/// How a task was switched, as indexes into the `SWITCHES` map, which counts over all CPUs.
pub mod switch {
    /// The stack check, from a pass over the tasks (`klp_check_and_switch_task` on a task other than the caller).
    pub const CHECK: u32 = 0;
    /// The stack check on the task itself, from the scheduler (`__klp_sched_try_switch`, Linux 6.4 and later).
    pub const SELF: u32 = 1;
    /// No stack check: the task left the kernel or went idle (`klp_update_patch_state` on the task itself).
    pub const EXIT: u32 = 2;
    /// No stack check: forced (`klp_update_patch_state` on another task, from `klp_force_transition`).
    pub const FORCED: u32 = 3;
    /// Entries in the `SWITCHES` map.
    pub const COUNT: u32 = 4;
}

/// Entries in the map that carries the task and its old `patch_state` from the entry of `klp_update_patch_state` to
/// its return, keyed by the caller's thread id. Calls by one thread do not nest.
pub const UPDATES_MAX: u32 = 1024;

/// The `kind` of a probe that sends no events.
pub const NO_EVENT: u32 = u32::MAX;

/// The errno values `klp_check_and_switch_task` returns (asm-generic, the same on every Linux architecture
/// klp-watch builds for; user space checks them against libc).
pub const EBUSY: i32 = 16;
pub const EINVAL: i32 = 22;
pub const EADDRINUSE: i32 = 98;

/// Room for the name of the function a task sleeps on, with its NUL. A longer name is cut short.
pub const HOLD_FUNCTION_LEN: usize = 128;

/// Entries in the `HOLDS` map. It evicts the least recently updated, so it never fills.
pub const HOLDS_MAX: u32 = 8192;

/// The kernel's last verdict on one task it could not switch.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HoldEntry {
    /// CLOCK_MONOTONIC nanoseconds of the attempt.
    pub ts_ns: u64,
    /// What `klp_check_and_switch_task` returned, a negative errno.
    pub ret: i32,
    /// Explicit padding so the layout has no hidden bytes.
    pub _pad: u32,
    /// With -EADDRINUSE, the function's name, NUL padded.
    pub function: [u8; HOLD_FUNCTION_LEN],
}

pub const HOLD_ENTRY_SIZE: usize = 144;
const _: () = assert!(core::mem::size_of::<HoldEntry>() == HOLD_ENTRY_SIZE);

/// What `klp_check_and_switch_task` returned, as indexes into the `VERDICTS` map, which counts every call on each
/// CPU. The kernel makes the call for every task it tries to switch in each pass of `klp_try_complete_transition`,
/// and, on kernels where the scheduler switches the task it runs (`__klp_sched_try_switch`), for that task.
pub mod verdict {
    /// 0: the task was switched.
    pub const SWITCHED: u32 = 0;
    /// -EBUSY: the task was running on another CPU.
    pub const RUNNING: u32 = 1;
    /// -EINVAL: the task's stack could not be read reliably.
    pub const UNRELIABLE: u32 = 2;
    /// -EADDRINUSE: a function the transition changes was on the task's stack.
    pub const SLEEPING: u32 = 3;
    /// Any other value.
    pub const OTHER: u32 = 4;
    /// Entries in the `VERDICTS` map.
    pub const COUNT: u32 = 5;
}

/// Entries of a `CLOSES` value: the `VERDICTS` counts, then the `SWITCHES` counts, as they stood at a closing step.
pub const CLOSE_COUNTS: usize = verdict::COUNT as usize + switch::COUNT as usize;

/// Closing steps whose counts the `CLOSES` map keeps until user space takes them. User space takes each as it drains
/// the step, so only a backlog of this many closes in the ring buffer would lose one (its counts are then unknown).
pub const CLOSES_MAX: u32 = 64;

/// The `VERDICTS` index for a return value of `klp_check_and_switch_task`.
pub const fn verdict_index(ret: i32) -> u32 {
    if ret == 0 {
        verdict::SWITCHED
    } else if ret == -EBUSY {
        verdict::RUNNING
    } else if ret == -EINVAL {
        verdict::UNRELIABLE
    } else if ret == -EADDRINUSE {
        verdict::SLEEPING
    } else {
        verdict::OTHER
    }
}

const _: () = {
    assert!(verdict_index(0) == verdict::SWITCHED);
    assert!(verdict_index(-EBUSY) == verdict::RUNNING);
    assert!(verdict_index(-EINVAL) == verdict::UNRELIABLE);
    assert!(verdict_index(-EADDRINUSE) == verdict::SLEEPING);
    assert!(verdict_index(-1) == verdict::OTHER);
    assert!(verdict_index(1) == verdict::OTHER);
};

/// Kernel structure offsets user space reads from BTF and hands to the eBPF program in the `OFFSETS` map. The
/// eBPF programs carry no CO-RE relocations, so they load on a kernel without BTF too, where the entries stay 0.
pub mod offset {
    /// Byte offset of `pid` (the thread id) in `struct task_struct`.
    pub const TASK_PID: u32 = 0;
    /// Byte offset of `replace` in `struct klp_patch`.
    pub const KLP_PATCH_REPLACE: u32 = 1;
    /// Byte offset of `patch_state` in `struct task_struct` (kernels built with CONFIG_LIVEPATCH).
    pub const TASK_PATCH_STATE: u32 = 2;
    /// Entries in the `OFFSETS` map. An entry left at 0 is not known (no such field is at the start).
    pub const COUNT: u32 = 3;
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for HoldEntry {}
