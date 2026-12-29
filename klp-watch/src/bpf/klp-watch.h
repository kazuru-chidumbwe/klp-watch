/* SPDX-License-Identifier: MIT OR GPL-2.0 */
/*
 * Records the eBPF programs share with user space. klp-watch-common defines the same layouts in Rust, and its test
 * tests/header.rs checks every value below against it, so the two sides cannot drift apart.
 */
#ifndef KLPW_H
#define KLPW_H

/* Event kinds, one per entry of klp_watch_common::PROBES, in table order. */
#define KLPW_KIND_ENABLE_PATCH 0
#define KLPW_KIND_ENABLE_PATCH_RET 1
#define KLPW_KIND_INIT_TRANSITION 2
#define KLPW_KIND_START_TRANSITION 3
#define KLPW_KIND_TRY_COMPLETE_TRANSITION 4
#define KLPW_KIND_COMPLETE_TRANSITION 5
#define KLPW_KIND_FORCE_TRANSITION 6
#define KLPW_KIND_REVERSE_TRANSITION 7
#define KLPW_KIND_CANCEL_TRANSITION 8

#define KLPW_EVENT_SIZE 48
#define KLPW_RING_BYTES (256 * 1024)
#define KLPW_DROPS_INDEX 0

/* The value klp_check_and_switch_task returns when a function the transition changes is on the task's stack
 * (asm-generic errno, the same on every architecture klp-watch builds for). */
#define KLPW_EADDRINUSE 98
#define KLPW_HOLD_FUNCTION_LEN 128
#define KLPW_HOLDS_MAX 8192
#define KLPW_HOLD_ENTRY_SIZE 144

#define KLPW_EBUSY 16
#define KLPW_EINVAL 22

/* Indexes of the VERDICTS map (klp_watch_common::verdict). */
#define KLPW_VERDICT_SWITCHED 0
#define KLPW_VERDICT_RUNNING 1
#define KLPW_VERDICT_UNRELIABLE 2
#define KLPW_VERDICT_SLEEPING 3
#define KLPW_VERDICT_OTHER 4
#define KLPW_VERDICT_COUNT 5

/* Indexes of the SWITCHES map (klp_watch_common::switch). */
#define KLPW_SWITCH_CHECK 0
#define KLPW_SWITCH_SELF 1
#define KLPW_SWITCH_EXIT 2
#define KLPW_SWITCH_FORCED 3
#define KLPW_SWITCH_COUNT 4

/* A CLOSES value: the VERDICTS counts, then the SWITCHES counts. */
#define KLPW_CLOSE_COUNTS 9
#define KLPW_CLOSES_MAX 64
#define KLPW_UPDATES_MAX 1024

/* Indexes of the OFFSETS map (klp_watch_common::offset): byte offsets user space reads from the kernel's BTF. */
#define KLPW_OFFSET_TASK_PID 0
#define KLPW_OFFSET_KLP_PATCH_REPLACE 1
#define KLPW_OFFSET_TASK_PATCH_STATE 2
#define KLPW_OFFSET_COUNT 3

/* One event per probe hit, sent through the ring buffer (klp_watch_common::Event). */
struct klpw_event {
	__u64 ts_ns; /* CLOCK_MONOTONIC, bpf_ktime_get_ns */
	__s64 arg;   /* probe-specific, klp_watch_common::Arg */
	__u32 kind;
	__u32 pid; /* thread group id */
	__u32 tid;
	__u32 _pad;
	__u8 comm[16];
};

/* The kernel's last verdict on one task it could not switch (klp_watch_common::HoldEntry). */
struct klpw_hold_entry {
	__u64 ts_ns;
	__s32 ret; /* what klp_check_and_switch_task returned, a negative errno */
	__u32 _pad;
	__u8 function[KLPW_HOLD_FUNCTION_LEN]; /* with -EADDRINUSE, the function's name, NUL padded */
};

_Static_assert(KLPW_CLOSE_COUNTS == KLPW_VERDICT_COUNT + KLPW_SWITCH_COUNT, "close counts");
_Static_assert(sizeof(struct klpw_event) == KLPW_EVENT_SIZE, "event layout");
_Static_assert(sizeof(struct klpw_hold_entry) == KLPW_HOLD_ENTRY_SIZE, "hold entry layout");

#endif
