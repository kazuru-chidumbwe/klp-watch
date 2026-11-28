#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_ktime_get_ns},
    macros::{kprobe, kretprobe, map},
    maps::{PerCpuArray, RingBuf},
    programs::{ProbeContext, RetProbeContext},
};
use klp_watch_common::{DROPS_INDEX, Event, kind};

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
pub fn on_enable_patch(_ctx: ProbeContext) -> u32 {
    emit(kind::ENABLE_PATCH, 0)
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
    emit(kind::COMPLETE_TRANSITION, 0)
}

#[kprobe]
pub fn on_force_transition(_ctx: ProbeContext) -> u32 {
    emit(kind::FORCE_TRANSITION, 0)
}

#[kprobe]
pub fn on_reverse_transition(_ctx: ProbeContext) -> u32 {
    emit(kind::REVERSE_TRANSITION, 0)
}

#[kprobe]
pub fn on_cancel_transition(_ctx: ProbeContext) -> u32 {
    emit(kind::CANCEL_TRANSITION, 0)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
