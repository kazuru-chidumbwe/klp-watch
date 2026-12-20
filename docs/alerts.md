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

## `ebpf-unavailable`

The agent polls sysfs only, so it cannot see failed enables, forced transitions or the kernel's reasons. Run
`sudo klp-watch doctor` to see why: the usual causes are kernel lockdown in confidentiality mode, a kernel that
does not allow kprobes, or missing privileges.
