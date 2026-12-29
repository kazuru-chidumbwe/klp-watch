// SPDX-License-Identifier: MIT OR GPL-2.0
/*
 * klp-watch's eBPF programs: kprobes on the kernel's live patch functions. They only read their arguments and return
 * values, a patch's replace flag, a task's thread id and patch state, and the name of a function; they write only
 * their own maps.
 *
 * Built by klp-watch/build.rs with clang (-target bpf) and libbpf's headers. Program names and the functions they
 * attach to are listed in klp_watch_common::PROBES, HOLD_PROBES and SWITCH_PROBES; user space attaches them.
 */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#include "klp-watch.h"

/*
 * The registers a kprobe sees, in the kernel's order (arch/x86/include/asm/ptrace.h, arch/arm64/include/asm/ptrace.h).
 * On both architectures the part read here is kernel ABI, the same as the structure ptrace hands to user space, so it
 * needs no relocation: the event programs run on kernels without BTF too.
 */
#if defined(__TARGET_ARCH_x86)
struct pt_regs {
	unsigned long r15, r14, r13, r12, bp, bx, r11, r10, r9, r8, ax, cx, dx, si, di, orig_ax, ip, cs, flags, sp, ss;
};
#define ARG1(ctx) ((ctx)->di)
#define ARG2(ctx) ((ctx)->si)
#define RET(ctx) ((ctx)->ax)
#elif defined(__TARGET_ARCH_arm64)
struct pt_regs {
	__u64 regs[31], sp, pc, pstate;
};
#define ARG1(ctx) ((ctx)->regs[0])
#define ARG2(ctx) ((ctx)->regs[1])
#define RET(ctx) ((ctx)->regs[0])
#else
#error "klp-watch's probes read x86-64 or arm64 registers; build with -D__TARGET_ARCH_x86 or -D__TARGET_ARCH_arm64"
#endif

char LICENSE[] SEC("license") = "Dual MIT/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, KLPW_RING_BYTES);
} EVENTS SEC(".maps");

/* Events that could not be sent because the ring buffer was full, per CPU. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} DROPS SEC(".maps");

/* Structure offsets from user space (KLPW_OFFSET_*). An entry left at 0 is not known. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, KLPW_OFFSET_COUNT);
	__type(key, __u32);
	__type(value, __u32);
} OFFSETS SEC(".maps");

/* Every return of klp_check_and_switch_task by its value, over all CPUs. One count shared by every CPU, not one per
 * CPU, so a closing step can copy the totals in the kernel (close_step). */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, KLPW_VERDICT_COUNT);
	__type(key, __u32);
	__type(value, __u64);
} VERDICTS SEC(".maps");

/* How tasks were switched, over all CPUs. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, KLPW_SWITCH_COUNT);
	__type(key, __u32);
	__type(value, __u64);
} SWITCHES SEC(".maps");

/* The counts at each closing step, by the key the step sends in its event. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, KLPW_CLOSES_MAX);
	__type(key, __u64);
	__type(value, __u64[KLPW_CLOSE_COUNTS]);
} CLOSES SEC(".maps");

static __always_inline __u32 offset_of(__u32 field)
{
	__u32 *off = bpf_map_lookup_elem(&OFFSETS, &field);
	return off ? *off : 0;
}

/* The result is not used, so this compiles to the plain atomic add every kernel's verifier accepts, not the fetching
 * one (Linux 5.12 and later). */
static __always_inline void add_one(void *map, __u32 index)
{
	__u64 *count = bpf_map_lookup_elem(map, &index);
	if (count)
		__sync_fetch_and_add(count, 1);
}

static __always_inline __u64 count_of(void *map, __u32 index)
{
	__u64 *count = bpf_map_lookup_elem(map, &index);
	return count ? *count : 0;
}

static __always_inline int emit(__u32 kind, __s64 arg)
{
	struct klpw_event *e = bpf_ringbuf_reserve(&EVENTS, sizeof(*e), 0);
	if (!e) {
		__u32 k = KLPW_DROPS_INDEX;
		__u64 *count = bpf_map_lookup_elem(&DROPS, &k);
		/* A per-CPU slot is only written by programs running on this CPU. */
		if (count)
			*count += 1;
		return 0;
	}
	__u64 id = bpf_get_current_pid_tgid();
	e->ts_ns = bpf_ktime_get_ns();
	e->arg = arg;
	e->kind = kind;
	e->pid = id >> 32;
	e->tid = (__u32)id;
	e->_pad = 0;
	if (bpf_get_current_comm(e->comm, sizeof(e->comm)))
		__builtin_memset(e->comm, 0, sizeof(e->comm));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* A step that closes a transition: copy the counts as they stand now, so the transition gets its own counts even when
 * the next one has run before user space reads this step. */
static __always_inline int close_step(__u32 kind)
{
	__u64 counts[KLPW_CLOSE_COUNTS];
	__u64 key;

	counts[0] = count_of(&VERDICTS, KLPW_VERDICT_SWITCHED);
	counts[1] = count_of(&VERDICTS, KLPW_VERDICT_RUNNING);
	counts[2] = count_of(&VERDICTS, KLPW_VERDICT_UNRELIABLE);
	counts[3] = count_of(&VERDICTS, KLPW_VERDICT_SLEEPING);
	counts[4] = count_of(&VERDICTS, KLPW_VERDICT_OTHER);
	counts[5] = count_of(&SWITCHES, KLPW_SWITCH_CHECK);
	counts[6] = count_of(&SWITCHES, KLPW_SWITCH_SELF);
	counts[7] = count_of(&SWITCHES, KLPW_SWITCH_EXIT);
	counts[8] = count_of(&SWITCHES, KLPW_SWITCH_FORCED);
	key = bpf_ktime_get_ns();
	bpf_map_update_elem(&CLOSES, &key, counts, BPF_ANY);
	return emit(kind, (__s64)key);
}

/* int klp_enable_patch(struct klp_patch *patch): patch->replace marks a cumulative patch. -1 when it is not known. */
SEC("kprobe")
int on_enable_patch(struct pt_regs *ctx)
{
	__u32 off = offset_of(KLPW_OFFSET_KLP_PATCH_REPLACE);
	__u64 patch = ARG1(ctx);
	__u8 replace = 0;

	if (!patch || !off || bpf_probe_read_kernel(&replace, sizeof(replace), (const void *)(patch + off)))
		return emit(KLPW_KIND_ENABLE_PATCH, -1);
	return emit(KLPW_KIND_ENABLE_PATCH, replace != 0);
}

/* int klp_enable_patch(struct klp_patch *): 0 or a negative errno. */
SEC("kretprobe")
int on_enable_patch_ret(struct pt_regs *ctx)
{
	return emit(KLPW_KIND_ENABLE_PATCH_RET, (__s64)(int)RET(ctx));
}

/* void klp_init_transition(struct klp_patch *patch, int state): KLP_PATCHED 1, KLP_UNPATCHED 0. */
SEC("kprobe")
int on_init_transition(struct pt_regs *ctx)
{
	return emit(KLPW_KIND_INIT_TRANSITION, (__s64)(int)ARG2(ctx));
}

SEC("kprobe")
int on_start_transition(struct pt_regs *ctx)
{
	return emit(KLPW_KIND_START_TRANSITION, 0);
}

SEC("kprobe")
int on_try_complete_transition(struct pt_regs *ctx)
{
	return emit(KLPW_KIND_TRY_COMPLETE_TRANSITION, 0);
}

SEC("kprobe")
int on_complete_transition(struct pt_regs *ctx)
{
	return close_step(KLPW_KIND_COMPLETE_TRANSITION);
}

SEC("kprobe")
int on_force_transition(struct pt_regs *ctx)
{
	return emit(KLPW_KIND_FORCE_TRANSITION, 0);
}

SEC("kprobe")
int on_reverse_transition(struct pt_regs *ctx)
{
	return close_step(KLPW_KIND_REVERSE_TRANSITION);
}

SEC("kprobe")
int on_cancel_transition(struct pt_regs *ctx)
{
	return close_step(KLPW_KIND_CANCEL_TRANSITION);
}

/* The kernel's last verdict on each task it could not switch, by thread id (klp_watch_common::HOLD_PROBES). */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, KLPW_HOLDS_MAX);
	__type(key, __u32);
	__type(value, struct klpw_hold_entry);
} HOLDS SEC(".maps");

/*
 * The task and argument of the klp_check_and_switch_task call running on this CPU. The kernel never makes the call
 * with preemption on: for another task it runs under that task's pi_lock with interrupts off (task_call_func), and
 * where the kernel checks the current task directly, from the scheduler hook, which asserts that preemption is
 * disabled. So on one CPU each call returns before the next one starts.
 */
struct pending {
	__u64 task;
	__u64 arg;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct pending);
} PENDING SEC(".maps");

/* int klp_check_and_switch_task(struct task_struct *task, void *arg) */
SEC("kprobe")
int on_check_and_switch_task(struct pt_regs *ctx)
{
	__u32 k = 0;
	struct pending *p = bpf_map_lookup_elem(&PENDING, &k);
	if (p) {
		p->task = ARG1(ctx);
		p->arg = ARG2(ctx);
	}
	return 0;
}

static __always_inline __u32 verdict_index(int ret)
{
	switch (ret) {
	case 0:
		return KLPW_VERDICT_SWITCHED;
	case -KLPW_EBUSY:
		return KLPW_VERDICT_RUNNING;
	case -KLPW_EINVAL:
		return KLPW_VERDICT_UNRELIABLE;
	case -KLPW_EADDRINUSE:
		return KLPW_VERDICT_SLEEPING;
	default:
		return KLPW_VERDICT_OTHER;
	}
}

SEC("kretprobe")
int on_check_and_switch_task_ret(struct pt_regs *ctx)
{
	int ret = (int)RET(ctx);
	__u32 k = 0, tid = 0, off;
	struct pending *p;
	__u64 task, arg;

	add_one(&VERDICTS, verdict_index(ret));
	p = bpf_map_lookup_elem(&PENDING, &k);
	if (!p)
		return 0;
	/* The slot is cleared so a return without its entry is never matched to an older call. */
	task = p->task;
	arg = p->arg;
	p->task = 0;
	p->arg = 0;
	if (ret == 0 && task)
		add_one(&SWITCHES, task == bpf_get_current_task() ? KLPW_SWITCH_SELF : KLPW_SWITCH_CHECK);
	off = offset_of(KLPW_OFFSET_TASK_PID);
	if (!task || !off || bpf_probe_read_kernel(&tid, sizeof(tid), (const void *)(task + off)))
		return 0;
	if (ret == 0) {
		bpf_map_delete_elem(&HOLDS, &tid);
		return 0;
	}
	struct klpw_hold_entry entry = {};
	entry.ts_ns = bpf_ktime_get_ns();
	entry.ret = ret;
	if (ret == -KLPW_EADDRINUSE && arg) {
		/* The kernel left a pointer to the function's name in *arg. */
		const char *name = 0;
		if (!bpf_probe_read_kernel(&name, sizeof(name), (const void *)arg))
			bpf_probe_read_kernel_str(entry.function, sizeof(entry.function), name);
	}
	bpf_map_update_elem(&HOLDS, &tid, &entry, BPF_ANY);
	return 0;
}

/* The task and its patch_state at the entry of klp_update_patch_state, by update_key(). */
struct update {
	__u64 task;
	__u64 state;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, KLPW_UPDATES_MAX);
	__type(key, __u32);
	__type(value, struct update);
} UPDATES SEC(".maps");

/* The caller's thread id, or for an idle task the CPU with the top bit set: every CPU's idle task has thread id 0, and
 * two leaving idle at once would share one entry. The idle loop calls with preemption off, so entry and return run on
 * one CPU; a thread id never has the top bit set (PID_MAX_LIMIT is 2^22). */
static __always_inline __u32 update_key(void)
{
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	return tid ? tid : 0x80000000u | bpf_get_smp_processor_id();
}

/* 0 when the state was read. */
static __always_inline int patch_state(__u64 task, __u32 *state)
{
	__u32 off = offset_of(KLPW_OFFSET_TASK_PATCH_STATE);
	if (!task || !off)
		return -1;
	return bpf_probe_read_kernel(state, sizeof(*state), (const void *)(task + off)) ? -1 : 0;
}

/* void klp_update_patch_state(struct task_struct *task) */
SEC("kprobe")
int on_update_patch_state(struct pt_regs *ctx)
{
	struct update u = { .task = ARG1(ctx) };
	__u32 state = 0, key;

	if (patch_state(u.task, &state))
		return 0;
	u.state = state;
	key = update_key();
	bpf_map_update_elem(&UPDATES, &key, &u, BPF_ANY);
	return 0;
}

SEC("kretprobe")
int on_update_patch_state_ret(struct pt_regs *ctx)
{
	__u32 key = update_key(), after = 0;
	struct update *p = bpf_map_lookup_elem(&UPDATES, &key);
	struct update u;

	if (!p)
		return 0;
	u = *p;
	bpf_map_delete_elem(&UPDATES, &key);
	if (!patch_state(u.task, &after) && after != u.state)
		add_one(&SWITCHES, u.task == bpf_get_current_task() ? KLPW_SWITCH_EXIT : KLPW_SWITCH_FORCED);
	return 0;
}
