#![no_std]
//! Types shared by the eBPF program and user space. The probe table below is the only list of
//! probed kernel functions; both sides index it by `Event::kind`.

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
    /// The target state of the transition: 1 patched, 0 unpatched (`klp_init_transition`).
    Target,
    /// The function's return value (a return probe).
    Return,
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
        Arg::None,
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
        Arg::None,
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
        Arg::None,
    ),
    p(
        kind::CANCEL_TRANSITION,
        "klp_cancel_transition",
        "on_cancel_transition",
        false,
        Arg::None,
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
const _: () = assert!(core::mem::size_of::<Event>() == EVENT_SIZE);

/// Index of the per-CPU drop counter in the `DROPS` map.
pub const DROPS_INDEX: u32 = 0;

#[cfg(feature = "user")]
unsafe impl aya::Pod for Event {}
