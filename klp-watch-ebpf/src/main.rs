#![no_std]
#![no_main]
// The atomic add (`add_one`): the bpfel target's core has no AtomicU64.
#![feature(core_intrinsics)]
#![allow(internal_features)]

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_task,
        bpf_get_smp_processor_id, bpf_ktime_get_ns, bpf_probe_read_kernel,
        bpf_probe_read_kernel_str_bytes,
    },
    macros::{kprobe, kretprobe, map},
    maps::{Array, LruHashMap, PerCpuArray, RingBuf},
    programs::{ProbeContext, RetProbeContext},
};
use klp_watch_common::{
    CLOSE_COUNTS, CLOSES_MAX, DROPS_INDEX, EADDRINUSE, Event, HOLD_FUNCTION_LEN, HOLDS_MAX,
    HoldEntry, UPDATES_MAX, kind, offset, switch, verdict, verdict_index,
};

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

/// Events that could not be sent because the ring buffer was full, per CPU.
#[map]
static DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

#[inline(always)]
fn emit(kind: u32, arg: i64) -> u32 {
    match EVENTS.reserve::<Event>(0) {
        Some(mut slot) => {
            #[allow(unused_unsafe)]
            let ts_ns = unsafe { bpf_ktime_get_ns() };
            let pid_tgid = bpf_get_current_pid_tgid();
            slot.write(Event {
                ts_ns,
                arg,
                kind,
                pid: (pid_tgid >> 32) as u32,
                tid: pid_tgid as u32,
                _pad: 0,
                comm: bpf_get_current_comm().unwrap_or([0u8; 16]),
            });
            slot.submit(0);
        }
        None => {
            if let Some(count) = DROPS.get_ptr_mut(DROPS_INDEX) {
                // SAFETY: a per-CPU slot is only written by programs running on this CPU.
                unsafe { *count += 1 };
            }
        }
    }
    0
}

// Program names and kinds match klp_watch_common::PROBES.
#[kprobe]
pub fn on_enable_patch(ctx: ProbeContext) -> u32 {
    // int klp_enable_patch(struct klp_patch *patch): patch->replace marks a cumulative patch.
    let off = OFFSETS.get(offset::KLP_PATCH_REPLACE).copied().unwrap_or(0);
    let replace = match ctx.arg::<u64>(0) {
        Some(patch) if patch != 0 && off != 0 => {
            // SAFETY: bpf_probe_read_kernel checks the read; a fault returns an error.
            match unsafe { bpf_probe_read_kernel((patch + u64::from(off)) as *const u8) } {
                Ok(v) => i64::from(v != 0),
                Err(_) => -1,
            }
        }
        _ => -1,
    };
    emit(kind::ENABLE_PATCH, replace)
}

#[kretprobe]
pub fn on_enable_patch_ret(ctx: RetProbeContext) -> u32 {
    // int klp_enable_patch(struct klp_patch *): 0 or a negative errno.
    let ret = ctx.ret::<u64>() as i32 as i64;
    emit(kind::ENABLE_PATCH_RET, ret)
}

#[kprobe]
pub fn on_init_transition(ctx: ProbeContext) -> u32 {
    // void klp_init_transition(struct klp_patch *patch, int state): KLP_PATCHED 1, KLP_UNPATCHED 0.
    let state = ctx.arg::<u64>(1).map(|s| s as i32 as i64).unwrap_or(-1);
    emit(kind::INIT_TRANSITION, state)
}

#[kprobe]
pub fn on_start_transition(_ctx: ProbeContext) -> u32 {
    emit(kind::START_TRANSITION, 0)
}

#[kprobe]
pub fn on_try_complete_transition(_ctx: ProbeContext) -> u32 {
    emit(kind::TRY_COMPLETE_TRANSITION, 0)
}

#[kprobe]
pub fn on_complete_transition(_ctx: ProbeContext) -> u32 {
    close(kind::COMPLETE_TRANSITION)
}

#[kprobe]
pub fn on_force_transition(_ctx: ProbeContext) -> u32 {
    emit(kind::FORCE_TRANSITION, 0)
}

#[kprobe]
pub fn on_reverse_transition(_ctx: ProbeContext) -> u32 {
    close(kind::REVERSE_TRANSITION)
}

#[kprobe]
pub fn on_cancel_transition(_ctx: ProbeContext) -> u32 {
    close(kind::CANCEL_TRANSITION)
}

/// The counts at each closing step, by the key the step sends in its event (klp_watch_common::Arg::Close).
#[map]
static CLOSES: LruHashMap<u64, [u64; CLOSE_COUNTS]> = LruHashMap::with_max_entries(CLOSES_MAX, 0);

/// A step that closes a transition: copy the counts as they stand now, so the transition gets its own counts even
/// when the next one has run before user space reads this step.
#[inline(always)]
fn close(kind: u32) -> u32 {
    let mut counts = [0u64; CLOSE_COUNTS];
    for i in 0..verdict::COUNT {
        counts[i as usize] = VERDICTS.get(i).copied().unwrap_or(0);
    }
    for i in 0..switch::COUNT {
        counts[(verdict::COUNT + i) as usize] = SWITCHES.get(i).copied().unwrap_or(0);
    }
    #[allow(unused_unsafe)]
    let key = unsafe { bpf_ktime_get_ns() };
    let _ = CLOSES.insert(&key, &counts, 0);
    emit(kind, key as i64)
}

/// The kernel's last verdict on each task it could not switch, by thread id (klp_watch_common::HOLD_PROBES).
#[map]
static HOLDS: LruHashMap<u32, HoldEntry> = LruHashMap::with_max_entries(HOLDS_MAX, 0);

/// Structure offsets from user space, indexed by klp_watch_common::offset.
#[map]
static OFFSETS: Array<u32> = Array::with_max_entries(offset::COUNT, 0);

/// The task and argument of the `klp_check_and_switch_task` call running on this CPU. The kernel never makes the call
/// with preemption on: for another task it runs under that task's pi_lock with interrupts off (task_call_func), and
/// where the kernel checks the current task directly, from the scheduler hook, which asserts that preemption is
/// disabled. So on one CPU each call returns before the next one starts.
#[map]
static PENDING: PerCpuArray<[u64; 2]> = PerCpuArray::with_max_entries(1, 0);

/// Every return of `klp_check_and_switch_task` by its value, over all CPUs (klp_watch_common::verdict). One count
/// shared by every CPU, not one per CPU, so a closing step can copy the totals in the kernel (`close`).
#[map]
static VERDICTS: Array<u64> = Array::with_max_entries(verdict::COUNT, 0);

/// How tasks were switched, over all CPUs (klp_watch_common::switch).
#[map]
static SWITCHES: Array<u64> = Array::with_max_entries(switch::COUNT, 0);

/// Add one to a shared count. The result is not used, so the add is the plain atomic add every kernel's verifier
/// accepts, not the fetching one (Linux 5.12 and later).
#[inline(always)]
fn add_one(count: *mut u64) {
    // SAFETY: the pointer is a value of an array map, which lives as long as the program; the add is atomic, so
    // CPUs adding at once lose nothing.
    let _ = unsafe {
        core::intrinsics::atomic_xadd::<u64, u64, { core::intrinsics::AtomicOrdering::Relaxed }>(
            count, 1,
        )
    };
}

#[inline(always)]
fn count_switch(route: u32) {
    if let Some(count) = SWITCHES.get_ptr_mut(route) {
        add_one(count);
    }
}

#[inline(always)]
fn current_task() -> u64 {
    // SAFETY: the helper takes no arguments and returns the running task's address.
    unsafe { bpf_get_current_task() }
}

#[kprobe]
pub fn on_check_and_switch_task(ctx: ProbeContext) -> u32 {
    // int klp_check_and_switch_task(struct task_struct *task, void *arg)
    if let (Some(task), Some(arg), Some(slot)) =
        (ctx.arg::<u64>(0), ctx.arg::<u64>(1), PENDING.get_ptr_mut(0))
    {
        // SAFETY: a per-CPU slot is only written by programs running on this CPU.
        unsafe { *slot = [task, arg] };
    }
    0
}

#[kretprobe]
pub fn on_check_and_switch_task_ret(ctx: RetProbeContext) -> u32 {
    let ret = ctx.ret::<u64>() as i32;
    if let Some(count) = VERDICTS.get_ptr_mut(verdict_index(ret)) {
        add_one(count);
    }
    let Some(slot) = PENDING.get_ptr_mut(0) else {
        return 0;
    };
    // SAFETY: as above; the slot is cleared so a return without its entry is never matched to an older call.
    let [task, arg] = unsafe { core::mem::replace(&mut *slot, [0, 0]) };
    if ret == 0 && task != 0 {
        count_switch(if task == current_task() {
            switch::SELF
        } else {
            switch::CHECK
        });
    }
    let pid_off = OFFSETS.get(offset::TASK_PID).copied().unwrap_or(0);
    if task == 0 || pid_off == 0 {
        return 0;
    }
    // SAFETY: bpf_probe_read_kernel checks the read; a fault returns an error.
    let Ok(tid) = (unsafe { bpf_probe_read_kernel((task + u64::from(pid_off)) as *const i32) })
    else {
        return 0;
    };
    let tid = tid as u32;
    if ret == 0 {
        let _ = HOLDS.remove(&tid);
        return 0;
    }
    let mut entry = HoldEntry {
        #[allow(unused_unsafe)]
        ts_ns: unsafe { bpf_ktime_get_ns() },
        ret,
        _pad: 0,
        function: [0u8; HOLD_FUNCTION_LEN],
    };
    if ret == -EADDRINUSE && arg != 0 {
        // SAFETY: as above, for the pointer the kernel left in *arg and the string it points to.
        if let Ok(name) = unsafe { bpf_probe_read_kernel(arg as *const u64) } {
            let _ =
                unsafe { bpf_probe_read_kernel_str_bytes(name as *const u8, &mut entry.function) };
        }
    }
    let _ = HOLDS.insert(&tid, &entry, 0);
    0
}

/// The task and its `patch_state` at the entry of `klp_update_patch_state`, by [`update_key`].
#[map]
static UPDATES: LruHashMap<u32, [u64; 2]> = LruHashMap::with_max_entries(UPDATES_MAX, 0);

/// The caller's thread id, or for an idle task the CPU with the top bit set: every CPU's idle task has thread id 0,
/// and two leaving idle at once would share one entry. The idle loop calls with preemption off, so entry and return
/// run on one CPU; a thread id never has the top bit set (PID_MAX_LIMIT is 2^22).
#[inline(always)]
fn update_key() -> u32 {
    match bpf_get_current_pid_tgid() as u32 {
        // SAFETY: the helper takes no arguments and only reads the CPU number.
        0 => 0x8000_0000 | unsafe { bpf_get_smp_processor_id() },
        tid => tid,
    }
}

#[inline(always)]
fn patch_state(task: u64) -> Option<i32> {
    let off = OFFSETS.get(offset::TASK_PATCH_STATE).copied().unwrap_or(0);
    if task == 0 || off == 0 {
        return None;
    }
    // SAFETY: bpf_probe_read_kernel checks the read; a fault returns an error.
    unsafe { bpf_probe_read_kernel((task + u64::from(off)) as *const i32) }.ok()
}

#[kprobe]
pub fn on_update_patch_state(ctx: ProbeContext) -> u32 {
    // void klp_update_patch_state(struct task_struct *task)
    let Some(task) = ctx.arg::<u64>(0) else {
        return 0;
    };
    if let Some(state) = patch_state(task) {
        let _ = UPDATES.insert(&update_key(), &[task, state as u32 as u64], 0);
    }
    0
}

#[kretprobe]
pub fn on_update_patch_state_ret(_ctx: RetProbeContext) -> u32 {
    let key = update_key();
    // SAFETY: the value is copied out at once and the entry removed; only this thread (or CPU) writes its own key.
    let Some([task, before]) = (unsafe { UPDATES.get(&key) }).copied() else {
        return 0;
    };
    let _ = UPDATES.remove(&key);
    if let Some(after) = patch_state(task)
        && after as u32 as u64 != before
    {
        count_switch(if task == current_task() {
            switch::EXIT
        } else {
            switch::FORCED
        });
    }
    0
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
