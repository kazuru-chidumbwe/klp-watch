# What to do about each alert

Each alert from `klp-watch agent` carries a short hint. This page gives the longer version: what the alert means,
what to collect, and what usually causes it. The codes and their severities are listed in the
[README](../README.md#klp-watch-agent).

## `transition-stalled`

A transition has run longer than `--stall-after` (600 s by default). Until it completes, some tasks still run the
code the patch replaces, so the fix is not yet in force everywhere.

1. Find the tasks that hold it and why: `sudo klp-watch --stacks` prints a `blocked` record for each change of the
   set, with every task's wait channel, stack and reason. The kernel retries about once a second, so the list can
   change.
2. Read the reason of each task:
   - `sleeping_in` with a function name: the task sleeps inside a function the patch changes. It holds the
     transition until it wakes and leaves that function. A kernel thread waiting on a device, a network peer or a
     lock is the usual case; waking it (for example, ending the request it waits for) lets the transition finish.
   - `running`: the task was on a CPU at every try. Busy kernel threads cause this; since Linux 6.4 a task that
     calls `cond_resched()` can switch itself, which helps on newer kernels.
   - `unreliable_stack`: the kernel cannot check the task's stack. Generated code on the stack, such as an eBPF
     trampoline from an fentry or fexit program, causes this on kernels without the fix in Linux 6.19. List the
     loaded eBPF programs (`bpftool prog list`) and the tools that load them.
   - `unknown`: klp-watch could not tell; the stack is in the record.
   A reason marked `"source":"kernel"` is the kernel's own verdict; `"source":"inferred"` is worked out from `/proc`.
3. Keep the `blocked` records and the kernel log (`dmesg`) for the incident.

Forcing the transition (`echo 1 > /sys/kernel/livepatch/<patch>/force`) switches every remaining task without the
check that it is safe, and the patch's module can then not be removed until the next reboot (on kernels before
5.18, no live patch module can). Use it only when the task cannot be released another way and the patch's vendor
says forcing is safe for that patch.

## `enable-failed`

`klp_enable_patch` returned an error, so the patch never applied, and its fixes are not in effect. Without eBPF this
alert cannot be raised; `status` then shows only that the patch is absent from sysfs.

The error code in the alert's message tells the cause (kernel/livepatch/core.c):

| Return | Cause | Kernel log |
| --- | --- | --- |
| -16 (EBUSY) | another patch's transition was still running; the kernel runs one at a time | none |
| -22 (EINVAL) | the patch names a function the kernel does not have, is not compatible with the live patches already installed, or its module is not marked as a live patch | usually a line naming the symbol or the patch, such as `symbol '<name>' not found in symbol table` |
| other | a pre-patch callback failed (the callback's own value), or a function could not be patched | `failed to enable patch '<name>'` |

For -16, wait until `klp-watch status` shows no transition, then load the patch again. For the others, keep the
kernel log and the patch's version for the vendor.

## `transition-forced`

An administrator wrote to a patch's `force` attribute. Confirm the force was intended and who made it. The forced
patch's module cannot be unloaded until the next reboot, and on kernels before 5.18 no live patch module can.

## `module-without-patch`

A live patch module is loaded but its patch is not active. If a newer cumulative patch replaced it, unload it with
`rmmod`. Otherwise find out why it was disabled, because its fixes are not in effect.

## `in-transition`

A patch is being applied or removed. This is normal and is not sent as a notification. It becomes
`transition-stalled` if it lasts longer than `--stall-after`.

## `trampoline-on-stack`

A patch changed state while some tasks slept in a function traced by a BPF fexit or fmod_ret program. Such a
program runs the traced function from a trampoline, so the trampoline's frame is on the task's stack. On x86-64
before Linux 6.19 the kernel's stack check cannot handle that frame, and what goes wrong depends on the unwinder
the kernel was built with (`CONFIG_UNWINDER_ORC` or `CONFIG_UNWINDER_FRAME_POINTER`):

- ORC: the kernel cannot walk the stack reliably, so each such task holds every transition until it leaves the
  traced function. The stall shows as `transition-stalled`, and the kernel's reason for the task is
  `unreliable_stack`. Linux 6.19 changed this (01bc3b6db18d).
- Frame pointers: the walk skips the caller of the traced function. The kernel can switch the task, and report the
  transition complete, while that caller still runs code the patch replaces, until it returns. Linux 6.19 changed
  this by entering trampolines with a jump (402e44b31e9d, `CONFIG_DYNAMIC_FTRACE_WITH_JMP`).

A vendor kernel may carry either change; `sudo klp-watch doctor` names the effect it expects on the running kernel
as a quirk. The `trampoline` record lists each task and the function traced (`traced`).

1. Find the program: `bpftool link` lists the attached fexit and fmod_ret programs and the functions they trace.
2. Detach it, or stop the tool that loaded it, while live patches are applied, and load it again afterwards.
3. With frame pointers, a transition that completed while the alert was firing may have left the listed tasks in
   the old code of the traced function's caller. They switch when that caller returns; a task that never returns
   from it, such as a kernel thread's main loop, runs the old code for as long as it runs.

## `ebpf-unavailable`

The agent polls sysfs only, so it cannot see failed enables, forced transitions or the kernel's reasons. Run
`sudo klp-watch doctor` to see why: the usual causes are kernel lockdown in confidentiality mode, a kernel that
does not allow kprobes, or missing privileges.
