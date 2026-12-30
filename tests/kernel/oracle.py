#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""The kernel tests' oracle: what the kernel itself recorded, compared with what klp-watch reported.

The kernel's record is its own log (the lines the livepatch selftests check, with dynamic debug on for
kernel/livepatch) and sysfs, read here directly. klp-watch is never asked what happened; it is checked against
that record. Every failure names the check that caught it, so a watched failure can be matched to its check.

  oracle.py kmsg-dump [--after MARK]                  the kernel log as "seq usec prio message" lines
  oracle.py transitions --mode M --kmsg F --watch F   kernel transition steps vs klp-watch's events
  oracle.py blocked --mode M --kmsg F --watch F --patch P --function FN
  oracle.py quiet --mode M --kmsg F --watch F         negative control: nothing happened, nothing reported
  oracle.py enable-failed --mode M --kmsg F --watch F --patch P --symbol S
                                                      a patch naming a missing symbol: entry, error return, nothing else
  oracle.py enable-busy --mode M --kmsg F --watch F --patch P --insmod-err F
                                                      a patch refused with -EBUSY during a held transition
  oracle.py probes --mode M --watch F --kprobes-before F --kprobes-during F --kprobes-after F --endbr F
                                                      the kernel's kprobe list against klp-watch's probe records
  oracle.py probe-functions                           the functions klp-watch probes, for lib.sh entry_endbr
  oracle.py ring --watch F --runs N --ring-bytes N    ring overflow: events + counted drops = program runs
  oracle.py reconcile --status F                      klp-watch status against sysfs, read here
  oracle.py clock-steady [--wait S]                   wait until NTP is not slewing CLOCK_MONOTONIC (runner preflight)
  oracle.py self-test                                 the checks above on known-equal and known-different input
"""

import argparse
import difflib
import errno
import json
import os
import re
import sys
import tempfile
import time

# The largest gap allowed between a probe firing and the kernel's log line for the same step, once both are on
# one clock. The probes stamp CLOCK_MONOTONIC; the kernel log stamps the printk clock (local_clock), which runs
# at an offset from it that changes with every boot (408 ms and 563 ms on two boots of one guest). The offset is
# measured independently of klp-watch: `mark` reads CLOCK_MONOTONIC just before and after writing a line into the
# kernel log, at the start and at the end of each test, and the oracle converts between the clocks from those two
# points. The pilot's worst calibrated gap was 0.27 ms (Ubuntu 7.0); the bound leaves room for a vCPU descheduled
# on a busy host.
BOUND_MS = 10.0

# Kernel log lines (kernel/livepatch/core.c and transition.c) and the probed function each one stands for.
STEP_LINES = [
    (re.compile(r"^livepatch: enabling patch '(?P<p>[^']+)'$"), "klp_enable_patch"),
    (re.compile(r"^livepatch: '(?P<p>[^']+)': initializing (?P<t>patching|unpatching) transition$"),
     "klp_init_transition"),
    (re.compile(r"^livepatch: '(?P<p>[^']+)': starting (?:patching|unpatching) transition$"), "klp_start_transition"),
    (re.compile(r"^livepatch: '(?P<p>[^']+)': completing (?:patching|unpatching) transition$"),
     "klp_complete_transition"),
    # "from patching" in mainline; "from patching to unpatching" in some distribution kernels (Ubuntu 7.0).
    (re.compile(r"^livepatch: '(?P<p>[^']+)': reversing transition from (?:patching|unpatching)"
                r"(?: to (?:patching|unpatching))?$"),
     "klp_reverse_transition"),
    (re.compile(r"^livepatch: forcing remaining tasks to the (?:patched|unpatched) state$"), "klp_force_transition"),
    (re.compile(r"^livepatch: '(?P<p>[^']+)': canceling patching transition, going to unpatch$"),
     "klp_cancel_transition"),
]
PATCHED_LINE = re.compile(r"^livepatch: '(?P<p>[^']+)': patching complete$")
FAILED_LINE = re.compile(r"^livepatch: failed to enable patch '(?P<p>[^']+)'$")
# Mainline before 5.16 prints the two stack verdicts from klp_check_stack and "is running" from klp_try_switch_task;
# from 5.16 all three come from klp_try_switch_task. Distribution kernels numbered below 5.16 may carry either form.
SWITCH_LINE = re.compile(
    r"^livepatch: (?:klp_try_switch_task"
    r"|klp_check_stack(?=: .+:\d+ (?:has an unreliable stack|is sleeping on function \S+)$)): "
    r"(?P<comm>.+):(?P<pid>\d+) "
    r"(?P<why>is running|has an unreliable stack|is sleeping on function (?P<fn>\S+))$")
TARGET = {"patching": "patched", "unpatching": "unpatched"}


class Fail(Exception):
    def __init__(self, check, detail):
        super().__init__(f"{check}: {detail}")
        self.check = check


# ---------------------------------------------------------------- reading

def kmsg_dump(after=None):
    """Every record in the kernel's log buffer, oldest first: (seq, usec, prio, message)."""
    fd = os.open("/dev/kmsg", os.O_RDONLY | os.O_NONBLOCK)
    out = []
    try:
        while True:
            try:
                raw = os.read(fd, 8192)
            except OSError as e:
                if e.errno == errno.EAGAIN:
                    break
                if e.errno == errno.EPIPE:  # overwritten while reading: skip ahead
                    continue
                raise
            head, _, rest = raw.decode("utf-8", "replace").partition(";")
            fields = head.split(",")
            msg = rest.split("\n", 1)[0]
            out.append((int(fields[1]), int(fields[2]), int(fields[0]) & 7, msg))
    finally:
        os.close(fd)
    if after is not None:
        idx = [i for i, r in enumerate(out) if r[3] == after]
        if not idx:
            raise SystemExit(f"canary: mark not found in the kernel log: {after}")
        out = out[idx[-1] + 1:]
    return out


# The oldest python3 among the supported distributions is 3.6 (openSUSE Leap 15.6), which has no
# time.clock_gettime_ns (3.7). There the float form is used: below 2^23 s (about 97 days) of uptime a double holds
# CLOCK_MONOTONIC to within 2^-29 s, about 1.9 ns. Python 3.7 and later use the exact integer.
_CLOCK_GETTIME_NS = getattr(time, "clock_gettime_ns", None)


def mono_ns():
    """CLOCK_MONOTONIC in nanoseconds."""
    if _CLOCK_GETTIME_NS is not None:
        return _CLOCK_GETTIME_NS(time.CLOCK_MONOTONIC)
    return int(round(time.clock_gettime(time.CLOCK_MONOTONIC) * 1e9))


def check_clock_source(source=mono_ns, tol_ns=100_000):
    """mono_ns() must read the clock time.monotonic() reads (CLOCK_MONOTONIC on Linux): a reading taken between two
    of time.monotonic()'s must fall between them, within tol_ns for the two clock reads' rounding."""
    a = time.monotonic()
    m = source()
    b = time.monotonic()
    if not a * 1e9 - tol_ns <= m <= b * 1e9 + tol_ns:
        raise Fail("clock-source", f"mono_ns {m} outside time.monotonic {a * 1e9:.0f}..{b * 1e9:.0f}")


def write_mark(text):
    """Write `text` into the kernel log; return (CLOCK_MONOTONIC before, after, the record's printk usec)."""
    fd = os.open("/dev/kmsg", os.O_WRONLY)
    try:
        t0 = mono_ns()
        # The newline ends the record; without it printk may hold the line back as one that could continue.
        os.write(fd, (text + "\n").encode())
        t1 = mono_ns()
    finally:
        os.close(fd)
    found = [r[1] for r in kmsg_dump() if r[3] == text]
    if not found:
        raise SystemExit(f"canary: the mark did not appear in the kernel log: {text}")
    return t0, t1, found[-1]


# While NTP corrects the clock (systemd-timesyncd, chrony), the kernel slews CLOCK_MONOTONIC and the printk clock
# does not follow: on a Debian 13 guest, from about 40 s after boot, MONOTONIC moved 31 ms against printk in 45 s
# while MONOTONIC_RAW stayed within 1 ms. The calibration assumes a steady rate within a test, so the runner waits
# until the drift is below STEADY_PPM before any test, and a test whose own drift is larger fails as `clock`.
STEADY_PPM = 100.0
TEST_DRIFT_MS = 2.0


def drift_ppm(points):
    """Least-squares slope of (printk - MONOTONIC) against MONOTONIC, in parts per million."""
    xs = [a for a, _, _ in points]  # the printk time is taken at the start of the write (see to_mono)
    ys = [u * 1000.0 - x for x, (_, _, u) in zip(xs, points)]
    mx, my = sum(xs) / len(xs), sum(ys) / len(ys)
    sxx = sum((x - mx) ** 2 for x in xs)
    return 0.0 if sxx == 0 else sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sxx * 1e6


def clock_steady(window_s=20.0, samples=11, wait_s=300.0):
    """Wait until the printk clock and CLOCK_MONOTONIC drift apart by less than STEADY_PPM over `window_s`.
    Returns (True, ppm) once steady, or (False, last ppm) when `wait_s` runs out."""
    deadline = time.monotonic() + wait_s
    while True:
        pts = []
        for i in range(samples):
            # The wall time only makes the marker text unique, so the kernel log line can be found again.
            pts.append(write_mark(f"klpw-test: clock check {time.time():.9f} {i}"))
            if i < samples - 1:
                time.sleep(window_s / (samples - 1))
        ppm = drift_ppm(pts)
        if abs(ppm) < STEADY_PPM:
            return True, ppm
        if time.monotonic() > deadline:
            return False, ppm
        print(f"# clock drifting {ppm:.0f} ppm (time sync correcting?); waiting", file=sys.stderr)


# A mark's clock read and its log line can be separated by a vCPU preemption (13 ms once on a Debian 12 guest), which
# moves that one point's offset. `mark` therefore writes MARKS_PER_POINT marks in a row, and each calibration point
# is the mark whose offset is the median of its group, so one delayed mark cannot move the calibration.
MARKS_PER_POINT = 3


def median_point(points):
    """Of (mono_before_ns, mono_after_ns, printk_usec) points, the one whose offset is the median."""
    ranked = sorted(points, key=lambda p: p[2] * 1000.0 - p[0])
    return ranked[len(ranked) // 2]


def read_clock(path):
    """Calibration points (mono_before_ns, mono_after_ns, printk_usec), oldest first: one per group of marks (the
    fourth column names the group), the group's median; a line without a fourth column is a group of its own."""
    if not path or not os.path.exists(path):
        return []
    groups = {}
    with open(path, encoding="utf-8") as f:
        for i, line in enumerate(f):
            v = [int(x) for x in line.split()]
            if v:
                groups.setdefault(v[3] if len(v) > 3 else -1 - i, []).append(tuple(v[:3]))
    return sorted((median_point(g) for g in groups.values()), key=lambda p: p[2])


def to_mono(points):
    """A function from a printk time (usec) to CLOCK_MONOTONIC ns, and its uncertainty in ms. With two points the
    offset is interpolated, so a slow drift between the clocks over a test is taken out too.

    The printk time of a mark is taken at the start of its write, not the middle: vprintk_emit() stores the record,
    and vprintk_store() reads local_clock() for it, before it prints the record to the consoles in the writer's
    context (kernel/printk/printk.c). Where a console prints the line, the write takes milliseconds (about 2.3 ms on
    the Debian 12 and 13 guests, 0.01 ms on the others), and a midpoint put every kernel line about half of that
    late. The time lies between the two reads, nearest the first, so the whole width is the uncertainty."""
    if not points:
        return (lambda usec: usec * 1000.0), 0.0, None
    offs = [(u, u * 1000.0 - a) for a, b, u in points]
    unc = max(b - a for a, b, _ in points) / 1e6
    (u0, o0), (u1, o1) = offs[0], offs[-1]

    def f(usec):
        o = o0 if u1 == u0 else o0 + (o1 - o0) * (usec - u0) / (u1 - u0)
        return usec * 1000.0 - o
    return f, unc, (o0 / 1e6, (o1 - o0) / 1e6)


def read_kmsg(path):
    recs = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            seq, usec, prio, msg = line.rstrip("\n").split(" ", 3)
            recs.append((int(seq), int(usec), int(prio), msg))
    return recs


def read_watch(path):
    recs = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
            except json.JSONDecodeError as e:
                raise Fail("output", f"line {n} is not JSON: {e}")
            if "event" not in r:
                raise Fail("output", f"line {n} has no event field")
            recs.append(r)
    return recs


# ---------------------------------------------------------------- the kernel's steps

def kernel_steps(kmsg):
    """The steps the kernel logged, in order (dicts with function, patch, target, usec), and the outcome of each
    enable in order (0 or "negative"). The return of klp_enable_patch is kept apart: it comes before or after the
    transition completes, depending on whether the first completion attempt inside the enable succeeds."""
    steps, rets = [], []
    insmod = None
    for _, usec, _, msg in kmsg:
        if msg.startswith("klpw-test: insmod"):
            insmod = usec
        for rx, fn in STEP_LINES:
            m = rx.match(msg)
            if m:
                d = m.groupdict()
                steps.append({"function": fn, "patch": d.get("p"), "usec": usec,
                              "target": TARGET.get(d.get("t")) if fn == "klp_init_transition" else None})
                if fn == "klp_enable_patch":
                    # "enabling patch" is printed after klp_init_patch(), which looks up every patched symbol
                    # (a linear kallsyms scan before about Linux 6.2: 19 to 35 ms on 5.15), so the probe on the
                    # function's entry fires before the line by that much. Its window opens at the harness's
                    # own insmod line instead.
                    steps[-1]["after_usec"] = insmod
                if fn == "klp_enable_patch":
                    rets.append([d["p"], 0])
                break
        m = FAILED_LINE.match(msg)
        if m:
            for r in reversed(rets):
                if r[0] == m["p"]:
                    r[1] = "negative"
                    break
    return steps, [r[1] for r in rets]


def common(watch):
    if not watch or watch[0]["event"] != "start":
        raise Fail("output", "first record is not start")
    if watch[-1]["event"] != "stop":
        raise Fail("output", "last record is not stop")
    stop = watch[-1]
    if stop.get("drops", 0) or stop.get("malformed", 0):
        raise Fail("complete", f"stop reports drops={stop.get('drops')} malformed={stop.get('malformed')}")
    # A failed read of the drop counter: the number of lost events is not known.
    if stop.get("drops_unknown"):
        raise Fail("complete", "stop reports the drop count as unknown (the last read of the counter failed)")
    klp = [r for r in watch if r["event"] == "klp"]
    if "events" in stop and stop["events"] != len(klp):
        raise Fail("output", f"stop counts {stop['events']} events, output has {len(klp)}")
    return klp


def check_final(watch, truth):
    """What klp-watch last saw of each patch in sysfs is what sysfs holds now (truth: read_sysfs())."""
    last = {}
    for r in watch:
        if r["event"] == "sysfs":
            last[r["patch"]] = r
    for p, r in last.items():
        t = truth.get(p)
        if t is None:
            if r["present"]:
                raise Fail("sysfs", f"{p}: gone from sysfs, klp-watch last saw it present")
        elif not r["present"] or r.get("enabled") != t["enabled"] or r.get("transition") != t["transition"]:
            raise Fail("sysfs", f"{p}: sysfs has enabled={t['enabled']} transition={t['transition']}, "
                                f"klp-watch last saw {r}")
    unseen = sorted(set(truth) - set(last))
    if unseen:
        raise Fail("sysfs", f"klp-watch never reported {unseen}")


def check_transitions(kmsg, watch, mode, truth, clock=(), bound_ms=BOUND_MS):
    steps, rets = kernel_steps(kmsg)
    # Premise: the kernel logged a transition at all, with dynamic debug on (the init line is pr_debug).
    if not any(s["function"] == "klp_init_transition" for s in steps):
        raise Fail("premise", "no 'initializing ... transition' line in the kernel log (dynamic debug off?)")
    klp = common(watch)
    notes = []
    if mode == "noebpf":
        if klp or any(r["event"] == "probe" for r in watch):
            raise Fail("mode", "polling mode printed probe or kernel event lines")
    else:
        # Every kernel step has its event, in the same order, and no event is left over. try_complete runs on
        # every retry and has no log line; it is checked separately.
        events = [r for r in klp if r["function"] != "klp_try_complete_transition" and r.get("ret") is None]
        want = [(s["function"], s.get("target")) for s in steps]
        got = [(r["function"], r.get("target")) for r in events]
        # Aligned, so a dropped event reads as missing and an added one as extra, not as everything after it
        # being out of order.
        # The same events in another order are an order fault, not a missing and an extra one.
        missing, extra = [], []
        for op, i1, i2, j1, j2 in difflib.SequenceMatcher(a=want, b=got, autojunk=False).get_opcodes():
            if (op == "replace" and i2 - i1 == j2 - j1
                    and [w[0] for w in want[i1:i2]] == [g[0] for g in got[j1:j2]]):
                raise Fail("target", f"kernel logged {want[i1:i2]} at step {i1}, klp-watch reported {got[j1:j2]}")
            if op in ("delete", "replace"):
                missing += [(i, want[i]) for i in range(i1, i2)]
            if op in ("insert", "replace"):
                extra += [(j, got[j]) for j in range(j1, j2)]
        if missing or extra:
            if sorted(w for _, w in missing) == sorted(g for _, g in extra):
                raise Fail("order", f"kernel steps {missing} reported in another order")
            if missing:
                raise Fail("missing", f"kernel steps with no event: {missing}")
            raise Fail("extra", f"events that match no kernel step: {extra}")
        got_rets = [r["ret"] for r in klp if r.get("ret") is not None]
        got_rets = [0 if v == 0 else "negative" if v < 0 else v for v in got_rets]
        if got_rets != rets:
            raise Fail("ret", f"kernel's enable outcomes {rets}, klp-watch's returns {got_rets}")
        # Each transition was attempted at least once between its start and its completion.
        idx = [i for i, r in enumerate(klp) if r["function"] in ("klp_start_transition", "klp_complete_transition")]
        for a, b in zip(idx, idx[1:]):
            if klp[a]["function"] == "klp_start_transition" and klp[b]["function"] == "klp_complete_transition":
                if not any(r["function"] == "klp_try_complete_transition" for r in klp[a:b]):
                    raise Fail("try-complete", f"no completion attempt between events {a} and {b}")
        # Time: each event against the kernel's line for the same step, on one clock.
        mono, unc_ms, cal = to_mono(clock)
        limit = bound_ms + unc_ms
        # The conversion holds only if the clocks kept a steady rate during the test (no NTP slew).
        if cal and abs(cal[1]) > TEST_DRIFT_MS + 2 * unc_ms:
            raise Fail("clock", f"the printk clock and CLOCK_MONOTONIC drifted {cal[1]:.3f} ms apart during the "
                                f"test (time sync correcting?); timing cannot be judged")
        worst = 0.0
        lead = 0.0
        for s, r in zip(steps, events):
            line = mono(s["usec"])
            if s["function"] == "klp_enable_patch" and s.get("after_usec") is not None:
                # Between the harness's insmod line and the kernel's "enabling patch" line (plus the bound).
                start = mono(s["after_usec"])
                if not start - limit * 1e6 <= r["ts_ns"] <= line + limit * 1e6:
                    raise Fail("timing", f"klp_enable_patch for {s['patch']}: outside the window from the insmod "
                                         f"line to the kernel's line ({(r['ts_ns'] - start) / 1e6:.3f} ms after "
                                         f"insmod, {(line - r['ts_ns']) / 1e6:.3f} ms before the line)")
                lead = max(lead, (line - r["ts_ns"]) / 1e6)
                continue
            gap = abs(r["ts_ns"] - line) / 1e6
            worst = max(worst, gap)
            if gap > limit:
                raise Fail("timing", f"{s['function']} for {s['patch']}: {gap:.3f} ms from the kernel's line "
                                     f"(bound {bound_ms} ms + calibration {unc_ms:.3f} ms)")
        notes.append(f"steps={len(steps)} worst_gap_ms={worst:.3f} enable_lead_ms={lead:.3f}"
                     + (f" clock_offset_ms={cal[0]:.3f} drift_ms={cal[1]:.3f}" if cal else ""))
    # Both modes: every patch the kernel finished patching was reported present at least once (an empty end
    # state must not hide a klp-watch that never looked), and its last view of each patch is what sysfs holds now.
    done = {m["p"] for _, _, _, msg in kmsg for m in [PATCHED_LINE.match(msg)] if m}
    seen = {r["patch"] for r in watch if r["event"] == "sysfs" and r["present"]}
    if done - seen:
        raise Fail("sysfs-seen", f"the kernel completed patching {sorted(done - seen)}, klp-watch never saw it present")
    check_final(watch, truth)
    return notes


def check_blocked(kmsg, watch, mode, patch, function, kernel_holds=True):
    """klp-watch named the task the kernel kept finding on `function`, and nothing the kernel never named. With
    kernel_holds False the test has kept klp-watch from attaching its hold probes (no BTF), so every reason must be
    inferred, as on a kernel without them."""
    kernel = {}
    for _, _, _, msg in kmsg:
        m = SWITCH_LINE.match(msg)
        if m:
            kernel.setdefault(int(m["pid"]), set()).add(m["fn"] or m["why"])
    holders = {pid for pid, fns in kernel.items() if function in fns}
    if not holders:
        raise Fail("premise", f"the kernel never logged a task sleeping on {function} (transition not held?)")
    common(watch)
    reports = [r for r in watch if r["event"] == "blocked" and r["patch"] == patch]
    named = [r for r in reports if r["tasks"]]
    if not named:
        raise Fail("blocked-reported", f"no blocked record with tasks for {patch}")
    tids = {t["tid"] for r in named for t in r["tasks"]}
    if not holders & tids:
        raise Fail("blocked-identity", f"kernel's holders {sorted(holders)} not among klp-watch's {sorted(tids)}")
    if not reports[-1]["tasks"] == []:
        raise Fail("blocked-released", "no final blocked record with an empty task list after the release")
    kernel_source = kernel_holds and mode == "ebpf" and kernel_has(HOLD_FUNCTION)
    notes = check_holds(kmsg, named, mode, holders, function, kernel_source)
    # A task klp-watch saw unswitched may switch on its own (on return to user space) before the kernel's next
    # attempt, so the kernel never names it: reported, not failed.
    stray = sorted(tids - set(kernel))
    return [f"holders={sorted(holders)} reported={sorted(tids)}"
            + (f" not-in-kernel-log={stray}" if stray else "")] + notes


# klp_try_switch_task's reasons, as it logs them, in klp-watch's words.
KERNEL_REASON = {"is running": "running", "has an unreliable stack": "unreliable_stack"}
HOLD_REASONS = ("running", "sleeping_in", "unreliable_stack", "unknown")


# lib.sh logs this once klp-watch watches.
WATCHING = "klpw-test: klp-watch is watching"


def since_watching(kmsg):
    """The kernel log from the first moment klp-watch surely watched; all of it when the test logged no such line."""
    at = [i for i, r in enumerate(kmsg) if r[3].startswith(WATCHING)]
    return kmsg[at[0]:] if at else kmsg


def kernel_verdicts(kmsg):
    """Every (reason, function) the kernel logged for each pid when it could not switch it."""
    out = {}
    for _, _, _, msg in kmsg:
        m = SWITCH_LINE.match(msg)
        if m:
            v = ("sleeping_in", m["fn"]) if m["fn"] else (KERNEL_REASON[m["why"]], None)
            out.setdefault(int(m["pid"]), set()).add(v)
    return out


def check_holds(kmsg, named, mode, holders, function, kernel_source):
    """Why each reported task holds the transition. Every task carries a reason from klp-watch's set. A reason
    marked as the kernel's must be one the kernel itself logged for that task. With eBPF on a kernel that has
    klp_check_and_switch_task (kernel_source), a task the kernel found sleeping on `function` must be reported with
    that reason and function, from the kernel; elsewhere every reason is inferred, and how often the inference
    named the function is reported, not failed."""
    verdicts = kernel_verdicts(kmsg)
    tasks = [t for r in named for t in r["tasks"]]
    for t in tasks:
        h = t.get("hold")
        if not h or h.get("reason") not in HOLD_REASONS or h.get("source") not in ("kernel", "inferred"):
            raise Fail("hold-shape", f"task {t['tid']} has no valid hold: {h}")
        if h["source"] == "kernel":
            if not kernel_source:
                raise Fail("hold-source", f"task {t['tid']}: a kernel reason without the kernel probes ({mode})")
            got = (h["reason"], h.get("function"))
            if got not in verdicts.get(t["tid"], set()):
                raise Fail("hold-kernel", f"task {t['tid']}: {got} is not among the kernel's own reasons "
                                          f"{sorted(verdicts.get(t['tid'], set()), key=str)}")
    on_fn = [t for t in tasks if t["tid"] in holders]
    exact = [t for t in on_fn if t["hold"]["reason"] == "sleeping_in" and t["hold"].get("function") == function]
    if kernel_source and not any(t["hold"]["source"] == "kernel" for t in exact):
        raise Fail("hold-reason", f"no report gave the kernel's reason (sleeping in {function}) for "
                                  f"{sorted(holders)}: {[t['hold'] for t in on_fn]}")
    if kernel_source:
        # klp-watch started during a transition infers a reason until the kernel's next attempt on the task. For a
        # task the kernel logged while klp-watch watched, a later report must carry the kernel's reason. A task it
        # never logged, or only in a pass before klp-watch started, switched first, so nothing can confirm it.
        seen = kernel_verdicts(since_watching(kmsg))
        last = {}
        for i, r in enumerate(named):
            for t in r["tasks"]:
                last.setdefault(t["tid"], {})[t["hold"]["source"]] = i
        unconfirmed = sorted(tid for tid, s in last.items()
                             if tid in seen and "inferred" in s and s.get("kernel", -1) < s["inferred"])
        if unconfirmed:
            raise Fail("hold-confirmed", f"tasks {unconfirmed}: an inferred reason no later report confirmed "
                                         f"with the kernel's")
    by_source = {}
    for t in tasks:
        by_source[t["hold"]["source"]] = by_source.get(t["hold"]["source"], 0) + 1
    # How often an inferred reason for a task the kernel found holding names the function, kept apart from the
    # kernel's reasons, so the inference can be measured against the kernel's verdict.
    inferred = [t for t in on_fn if t["hold"]["source"] == "inferred"]
    inferred_exact = [t for t in inferred if t in exact]
    return [f"hold sources {dict(sorted(by_source.items()))}; holder reports naming {function}: "
            f"{len(exact)} of {len(on_fn)}; inferred naming {function}: {len(inferred_exact)} of {len(inferred)}"]


def check_quiet(kmsg, watch, mode):
    klp = common(watch)
    if kernel_steps(kmsg)[0]:
        raise Fail("premise", "the kernel logged live patch steps during a quiet run")
    noise = [r for r in watch if r["event"] in ("sysfs", "blocked", "alert")]
    if klp or noise:
        raise Fail("quiet", f"reported {len(klp)} kernel events and {len(noise)} other records with nothing happening")
    if mode == "ebpf":
        probes = [r for r in watch if r["event"] == "probe"]
        if not probes or not all(p["attached"] for p in probes):
            raise Fail("premise", "not every probe attached, so silence proves nothing")
    return []


# ---------------------------------------------------------------- probes and the ring buffer

# The probes klp-watch attaches (klp-watch-common PROBES), as the kernel lists them: k for a function entry, r for
# a return probe. Written out here, not read from klp-watch, so a probe klp-watch silently stops attaching fails.
EXPECTED_PROBES = sorted([("k", "klp_enable_patch"), ("r", "klp_enable_patch"), ("k", "klp_init_transition"),
                          ("k", "klp_start_transition"), ("k", "klp_try_complete_transition"),
                          ("k", "klp_complete_transition"), ("k", "klp_force_transition"),
                          ("k", "klp_reverse_transition"), ("k", "klp_cancel_transition")])
# The hold probes (klp-watch-common HOLD_PROBES): the entry and return of the function in which the kernel decides
# whether a task can switch. Expected wherever the running kernel has that function (mainline 5.15 and older switch
# tasks without it, and klp-watch infers the reason there).
HOLD_FUNCTION = "klp_check_and_switch_task"
HOLD_PROBES = [("k", HOLD_FUNCTION), ("r", HOLD_FUNCTION)]
# The switch probes (klp-watch-common SWITCH_PROBES): the entry and return of the function that switches a task
# without a stack check. Attached only with the hold probes, so expected where the kernel has both functions.
SWITCH_FUNCTION = "klp_update_patch_state"
SWITCH_PROBES = [("k", SWITCH_FUNCTION), ("r", SWITCH_FUNCTION)]


def kernel_has(function, kallsyms="/proc/kallsyms"):
    """The running kernel has a symbol named `function` (names are listed even where addresses are hidden)."""
    with open(kallsyms, encoding="utf-8", errors="replace") as f:
        return any(line.split()[2:3] == [function] for line in f)


def expected_probes(kallsyms="/proc/kallsyms"):
    hold = kernel_has(HOLD_FUNCTION, kallsyms)
    switch = hold and kernel_has(SWITCH_FUNCTION, kallsyms)
    return sorted(EXPECTED_PROBES + (HOLD_PROBES if hold else []) + (SWITCH_PROBES if switch else []))


# Kernel kprobe flags that mean the probe is registered but does not fire.
DEAD_FLAGS = ("[DISABLED]", "[GONE]")


def read_kprobes(path):
    """lib.sh klp_kprobes output: (type, function+offset, flags) per registered kprobe on a klp_ function."""
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            parts = line.split()
            if len(parts) >= 2:
                out.append((parts[0], parts[1], " ".join(parts[2:])))
    return out


def read_endbr(path):
    """lib.sh entry_endbr output: the probed functions whose entry, in the running kernel, is ENDBR64 or its seal."""
    with open(path, encoding="utf-8") as f:
        return {line.strip() for line in f if line.strip()}


def entry_probe(name, endbr):
    """A kprobe listed as FUNCTION+OFFSET, as the function it probes at entry, or the listing marked with what was
    wrong. x86 arch_adjust_kprobe_addr puts an entry probe after an ENDBR64 or its sealed form (both pass is_endbr),
    so the entry is +0x4 for exactly the functions in endbr and +0x0 for the rest; any other offset is not an entry
    probe."""
    m = re.fullmatch(r"(klp_\w+)\+0x([0-9a-f]+)", name)
    if not m:
        return f"{name} (no offset)"
    want = 4 if m.group(1) in endbr else 0
    if int(m.group(2), 16) != want:
        return f"{name} (entry is +0x{want:x})"
    return m.group(1)


def check_probes(watch, mode, before, during, after, endbr, expected=EXPECTED_PROBES):
    """The kernel's own list of kprobes against what klp-watch said it attached: in eBPF mode exactly the expected
    probes, live, at each function's entry, while klp-watch runs; none in polling mode; none left once it has
    stopped. endbr: the functions whose entry the kernel moves past an ENDBR64 (lib.sh entry_endbr)."""
    if before:
        raise Fail("premise", f"kprobes on live patch functions before klp-watch started: {before}")
    common(watch)
    records = [r for r in watch if r["event"] == "probe"]
    if mode == "noebpf":
        if during or records:
            raise Fail("mode", f"polling mode: kernel kprobes {during}, probe records {len(records)}")
    else:
        got = sorted((t, entry_probe(fn, endbr)) for t, fn, _ in during)
        if got != expected:
            missing = sorted(set(expected) - set(got))
            extra = sorted(set(got) - set(expected)) or [p for p in got if got.count(p) > 1]
            raise Fail("probe-kernel", f"kernel's kprobe list: missing {missing}, extra or repeated {extra}")
        dead = [(t, fn, fl) for t, fn, fl in during if any(d in fl for d in DEAD_FLAGS)]
        if dead:
            raise Fail("probe-state", f"registered but not firing: {dead}")
        said = sorted(("r" if r["on_return"] else "k", r["function"]) for r in records if r["attached"])
        if said != expected or len(records) != len(expected):
            raise Fail("probe-records", f"klp-watch reported {said} attached of {len(records)} probe records; "
                                        f"the kernel lists {got}")
    if after:
        raise Fail("probe-leak", f"kprobes left after klp-watch stopped: {after}")
    return [f"kernel kprobes during the run: {len(during)}"
            + (f" flags {sorted({fl for _, _, fl in during if fl})}" if any(fl for _, _, fl in during) else ""),
            f"entry after ENDBR64 (+0x4): {sorted(endbr) or 'none'}"]


def check_ring(watch, runs, ring_bytes):
    """Ring buffer pressure: klp-watch was stopped while its programs ran more often than the ring holds. Every
    program run is either an event in the output or a counted drop; none is lost silently."""
    if not watch or watch[0]["event"] != "start" or watch[-1]["event"] != "stop":
        raise Fail("output", "the output does not run from a start to a stop record")
    stop = watch[-1]
    klp = [r for r in watch if r["event"] == "klp"]
    if stop.get("drops_unknown"):
        raise Fail("drops-unknown", "the stop record says the drop count is unknown")
    if stop.get("malformed", 0):
        raise Fail("malformed", f"{stop['malformed']} malformed records")
    if stop.get("events") != len(klp):
        raise Fail("output", f"stop counts {stop.get('events')} events, output has {len(klp)}")
    drops = stop.get("drops", 0)
    # Premise: the ring really overflowed (each record is 56 bytes: a 48-byte event and the 8-byte header).
    if runs <= ring_bytes // 56:
        raise Fail("premise", f"the programs ran {runs} times, the ring holds {ring_bytes // 56} records")
    if drops == 0:
        raise Fail("drops-silent", f"{runs} program runs, {len(klp)} events and no drop reported")
    if len(klp) + drops != runs:
        raise Fail("accounting", f"{runs} program runs, but {len(klp)} events + {drops} drops = {len(klp) + drops}")
    return [f"runs={runs} events={len(klp)} drops={drops} ring_records={ring_bytes // 56}"]


# The kernel's line when a live patch names a function that does not exist (kernel/livepatch/core.c,
# klp_find_object_symbol); klp_init_patch() fails before "enabling patch" is printed.
NOSYMBOL_LINE = re.compile(r"^livepatch: symbol '(?P<s>[^']+)' not found in symbol table$")


def check_enable_failed(kmsg, watch, mode, truth, patch, symbol, clock=(), bound_ms=BOUND_MS):
    """A patch whose target symbol does not exist: klp_enable_patch was entered and returned an error, nothing
    else happened, and klp-watch does not leave the patch reported as present."""
    lines = [r for r in kmsg if NOSYMBOL_LINE.match(r[3]) and NOSYMBOL_LINE.match(r[3])["s"] == symbol]
    if not lines:
        raise Fail("premise", f"no 'symbol '{symbol}' not found' line in the kernel log")
    if kernel_steps(kmsg)[0]:
        raise Fail("premise", "the kernel logged transition steps; the enable did not fail at the symbol lookup")
    insmod = [r[1] for r in kmsg if r[3].startswith(f"klpw-test: insmod {patch}")]
    if not insmod:
        raise Fail("premise", f"no insmod line for {patch} in the kernel log")
    klp = common(watch)
    notes = []
    if mode == "noebpf":
        if klp or any(r["event"] == "probe" for r in watch):
            raise Fail("mode", "polling mode printed probe or kernel event lines")
    else:
        got = [(r["function"], "ret" if r.get("ret") is not None else "entry") for r in klp]
        want = [("klp_enable_patch", "entry"), ("klp_enable_patch", "ret")]
        if got != want:
            if [g for g in got if g in want] != want or len(got) < len(want):
                raise Fail("missing", f"kernel events {got}, expected {want}")
            raise Fail("extra", f"kernel events {got}, expected only {want}")
        ret = klp[1]["ret"]
        if ret >= 0:
            raise Fail("ret", f"klp_enable_patch returned {ret}, the kernel logged a failure")
        mono, unc_ms, cal = to_mono(clock)
        limit = (bound_ms + unc_ms) * 1e6
        start, line = mono(insmod[-1]), mono(lines[-1][1])
        if not start - limit <= klp[0]["ts_ns"] <= line + limit:
            raise Fail("timing", f"klp_enable_patch entry {(klp[0]['ts_ns'] - start) / 1e6:.3f} ms after the insmod "
                                 f"line, {(line - klp[0]['ts_ns']) / 1e6:.3f} ms before the kernel's line")
        if klp[1]["ts_ns"] < line - limit:
            raise Fail("timing", f"klp_enable_patch returned {(line - klp[1]['ts_ns']) / 1e6:.3f} ms before the "
                                 f"kernel's 'not found' line")
        notes.append(f"ret={ret} entry_after_insmod_ms={(klp[0]['ts_ns'] - start) / 1e6:.3f} "
                     f"ret_after_line_ms={(klp[1]['ts_ns'] - line) / 1e6:.3f}")
    check_final(watch, truth)
    seen = any(r["event"] == "sysfs" and r["patch"] == patch and r["present"] for r in watch)
    notes.append(f"sysfs: {patch} {'seen briefly' if seen else 'not seen'}")
    return notes


def check_enable_busy(kmsg, watch, mode, truth, patch, insmod_err, clock=(), bound_ms=BOUND_MS):
    """A second patch enabled while another patch's transition is held: __klp_enable_patch returns -EBUSY before
    it prints anything (kernel/livepatch/core.c), so the kernel's log has no line for it. The record of the failure
    is insmod's own error, which the harness keeps. With eBPF klp-watch must report the second patch's
    klp_enable_patch entry and its -EBUSY return, and no new transition; in both modes it must not leave the second
    patch reported as present."""
    if "busy" not in insmod_err.lower():
        raise Fail("premise", f"insmod of {patch} did not fail with EBUSY: {insmod_err.strip()!r}")
    if any(r[3] in (f"livepatch: enabling patch '{patch}'", f"livepatch: failed to enable patch '{patch}'")
           for r in kmsg):
        raise Fail("premise", f"the kernel logged an enable of {patch}: it was not refused as busy")
    insmod = [r[1] for r in kmsg if r[3].startswith(f"klpw-test: insmod {patch}")]
    if not insmod:
        raise Fail("premise", f"no insmod line for {patch} in the kernel log")
    klp = common(watch)
    notes = []
    if mode == "noebpf":
        if klp or any(r["event"] == "probe" for r in watch):
            raise Fail("mode", "polling mode printed probe or kernel event lines")
    else:
        mono, unc_ms, cal = to_mono(clock)
        limit = (bound_ms + unc_ms) * 1e6
        start = mono(insmod[-1])
        after = [r for r in klp if r["ts_ns"] >= start - limit]
        enables = [r for r in after if r["function"] == "klp_enable_patch"]
        got = ["ret" if r.get("ret") is not None else "entry" for r in enables]
        if got != ["entry", "ret"]:
            raise Fail("missing" if len(got) < 2 else "extra",
                       f"klp_enable_patch events after the insmod: {got}, expected entry and return")
        ret = enables[1]["ret"]
        if ret != -errno.EBUSY:
            raise Fail("ret", f"klp_enable_patch returned {ret}, insmod failed with -EBUSY ({-errno.EBUSY})")
        new = [r["function"] for r in after if r["function"] in ("klp_init_transition", "klp_start_transition")]
        if new:
            raise Fail("extra", f"a new transition reported after the refused enable: {new}")
        notes.append(f"ret={ret} entry_after_insmod_ms={(enables[0]['ts_ns'] - start) / 1e6:.3f}")
    check_final(watch, truth)
    seen = any(r["event"] == "sysfs" and r["patch"] == patch and r["present"] for r in watch)
    notes.append(f"sysfs: {patch} {'seen briefly' if seen else 'not seen'}")
    return notes


# ---------------------------------------------------------------- sysfs

def read_sysfs(root="/sys/kernel/livepatch"):
    def val(path):
        try:
            with open(path) as f:
                return f.read().strip()
        except OSError:
            return None
    patches = {}
    if not os.path.isdir(root):
        return None
    for name in sorted(os.listdir(root)):
        d = os.path.join(root, name)
        if not os.path.isdir(d):
            continue
        objs = {}
        for o in sorted(os.listdir(d)):
            od = os.path.join(d, o)
            if os.path.isdir(od):
                objs[o] = {"patched": val(os.path.join(od, "patched")),
                           "functions": sum(os.path.isdir(os.path.join(od, f)) for f in os.listdir(od))}
        patches[name] = {k: val(os.path.join(d, k)) for k in ("enabled", "transition", "replace", "stack_order")}
        patches[name]["objects"] = objs
    return patches


def check_reconcile(status, sysfs):
    def b(v):
        return None if v is None else v == "1"
    got = {p["name"]: p for p in status.get("patches", [])}
    if set(got) != set(sysfs):
        raise Fail("reconcile", f"patches: status {sorted(got)}, sysfs {sorted(sysfs)}")
    for name, s in sysfs.items():
        p = got[name]
        for k in ("enabled", "transition", "replace"):
            if p.get(k) != b(s[k]):
                raise Fail("reconcile", f"{name}.{k}: status {p.get(k)}, sysfs {s[k]}")
        so = None if s["stack_order"] is None else int(s["stack_order"])
        if p.get("stack_order") != so:
            raise Fail("reconcile", f"{name}.stack_order: status {p.get('stack_order')}, sysfs {so}")
        objs = {o["name"]: o for o in p.get("objects", [])}
        if set(objs) != set(s["objects"]):
            raise Fail("reconcile", f"{name} objects: status {sorted(objs)}, sysfs {sorted(s['objects'])}")
        for oname, so_ in s["objects"].items():
            o = objs[oname]
            if o.get("patched") != b(so_["patched"]) or o.get("functions") != so_["functions"]:
                raise Fail("reconcile", f"{name}/{oname}: status {o}, sysfs {so_}")
    return []


# ---------------------------------------------------------------- self-test

def _fixture():
    """A clean enable and disable of one patch, as the kernel logs it and as klp-watch reports it."""
    p = "test_klp_livepatch"
    lines = [(1000, f"livepatch: enabling patch '{p}'"),
             (1010, f"livepatch: '{p}': initializing patching transition"),
             (1020, f"livepatch: '{p}': starting patching transition"),
             (2000, f"livepatch: '{p}': completing patching transition"),
             (2001, f"livepatch: '{p}': patching complete"),
             (5000, f"livepatch: '{p}': initializing unpatching transition"),
             (5010, f"livepatch: '{p}': starting unpatching transition"),
             (6000, f"livepatch: '{p}': completing unpatching transition"),
             (6001, f"livepatch: '{p}': unpatching complete")]
    kmsg = [(i, usec, 5, m) for i, (usec, m) in enumerate(lines)]

    def ev(fn, usec, **kw):
        return {"event": "klp", "function": fn, "ts_ns": usec * 1000 + 50_000, "wall_ns": 0, "pid": 1, "tid": 1,
                "comm": "insmod", **kw}
    watch = [{"event": "start", "version": "t", "kernel": "t", "wall_ns": 0},
             {"event": "probe", "function": "klp_enable_patch", "program": "on_enable_patch", "on_return": False,
              "attached": True},
             ev("klp_enable_patch", 1000), ev("klp_init_transition", 1010, target="patched"),
             ev("klp_start_transition", 1020), ev("klp_try_complete_transition", 1021),
             ev("klp_enable_patch", 1030, ret=0), ev("klp_try_complete_transition", 1990),
             ev("klp_complete_transition", 2000),
             {"event": "sysfs", "wall_ns": 0, "patch": p, "present": True, "enabled": "1", "transition": "0"},
             ev("klp_init_transition", 5000, target="unpatched"), ev("klp_start_transition", 5010),
             ev("klp_try_complete_transition", 5011), ev("klp_complete_transition", 6000),
             {"event": "sysfs", "wall_ns": 0, "patch": p, "present": False}]
    watch.append({"event": "stop", "wall_ns": 0, "events": sum(r["event"] == "klp" for r in watch), "drops": 0,
                  "malformed": 0})
    return kmsg, watch


def k2_cases():
    """(label, call, expected failing check or None) for the probe, ring and failed-enable checks."""
    import copy
    start = {"event": "start", "version": "t", "kernel": "t", "wall_ns": 0}

    def stop(events, drops=0, **kw):
        return {"event": "stop", "wall_ns": 0, "events": events, "drops": drops, "malformed": 0, **kw}

    # Probes: the kernel lists exactly the expected probes while klp-watch runs, and klp-watch says so too.
    prec = [{"event": "probe", "function": fn, "program": "p", "on_return": t == "r", "attached": True}
            for t, fn in EXPECTED_PROBES]
    pw = [start] + prec + [stop(0)]
    during = [(t, fn + "+0x0", "[FTRACE]") for t, fn in EXPECTED_PROBES]
    # As on Debian 13: ENDBR64 (or its seal) at every probed entry but the static klp_complete_transition.
    ibt = sorted({fn for _, fn in EXPECTED_PROBES} - {"klp_complete_transition"})
    during4 = [(t, fn + ("+0x4" if fn in ibt else "+0x0"), "[FTRACE]") for t, fn in EXPECTED_PROBES]

    def probes(w=pw, mode="ebpf", before=(), dur=during, after=(), endbr=()):
        return lambda: check_probes(w, mode, list(before), list(dur), list(after), set(endbr))

    def at(dur, i, off):
        return dur[:i] + [(dur[i][0], dur[i][1].split("+")[0] + off, dur[i][2])] + dur[i + 1:]
    unattached = copy.deepcopy(pw)
    unattached[3]["attached"] = False
    cases = [("probes: clean", probes(), None),
             ("probes: polling, none", probes([start, stop(0)], "noebpf", dur=[]), None),
             ("probes: one before start", probes(before=[during[0]]), "premise"),
             ("probes: one missing in the kernel", probes(dur=during[1:]), "probe-kernel"),
             ("probes: one repeated in the kernel", probes(dur=during + [during[0]]), "probe-kernel"),
             ("probes: one disabled", probes(dur=during[:-1] + [(*during[-1][:2], "[DISABLED][FTRACE]")]),
              "probe-state"),
             ("probes: klp-watch says one is not attached", probes(unattached), "probe-records"),
             ("probes: one left after stop", probes(after=[during[2]]), "probe-leak"),
             ("probes: polling with kprobes", probes([start, stop(0)], "noebpf"), "mode"),
             ("probes: +0x4 after ENDBR, +0x0 elsewhere", probes(dur=during4, endbr=ibt), None),
             ("probes: +0x4 without ENDBR", probes(dur=at(during, 0, "+0x4")), "probe-kernel"),
             ("probes: +0x0 with ENDBR", probes(dur=at(during4, 0, "+0x0"), endbr=ibt), "probe-kernel"),
             ("probes: +0x8 with ENDBR", probes(dur=at(during4, 0, "+0x8"), endbr=ibt), "probe-kernel"),
             ("probes: +0x8 without ENDBR", probes(dur=at(during, 0, "+0x8")), "probe-kernel"),
             ("probes: no offset listed", probes(dur=at(during, 0, "")), "probe-kernel")]

    # Ring: 10,000 program runs into a 256 KiB ring (4681 records).
    def ring(events, drops, runs=10_000, **kw):
        w = [start] + [{"event": "klp", "function": "klp_try_complete_transition", "ts_ns": i} for i in range(events)]
        w.append(stop(events, drops, **kw))
        return lambda: check_ring(w, runs, 262_144)
    cases += [("ring: every run accounted for", ring(4700, 5300), None),
              ("ring: no drop reported", ring(4700, 0), "drops-silent"),
              ("ring: runs missing from both", ring(4700, 5000), "accounting"),
              ("ring: never overflowed", ring(4000, 0, runs=4000), "premise"),
              ("ring: drop count unknown", ring(4700, 5300, drops_unknown=True), "drops-unknown")]

    # A failed enable at the symbol lookup, as the kernel logs it and as klp-watch reports it.
    p, s = "klpw_fail", "klpw_lab_no_such_function"
    kmsg = [(0, 50_000, 6, f"klpw-test: insmod {p}  (expected to fail)"),
            (1, 80_000, 3, f"livepatch: symbol '{s}' not found in symbol table")]

    def ev(usec, **kw):
        return {"event": "klp", "function": "klp_enable_patch", "ts_ns": usec * 1000, "wall_ns": 0, "pid": 1,
                "tid": 1, "comm": "insmod", **kw}
    ew = [start, prec[0], ev(50_200), ev(80_100, ret=-22),
          {"event": "sysfs", "wall_ns": 0, "patch": p, "present": True, "enabled": "0", "transition": "0"},
          {"event": "sysfs", "wall_ns": 0, "patch": p, "present": False}, stop(2)]
    quiet = [start, ew[4], ew[5], stop(0)]

    def failed(w=ew, k=kmsg, mode="ebpf"):
        return lambda: check_enable_failed(k, w, mode, {}, p, s)

    def edit(fn):
        w = copy.deepcopy(ew)
        fn(w)
        w[-1]["events"] = sum(r["event"] == "klp" for r in w)
        return w
    cases += [("enable-failed: clean", failed(), None),
              ("enable-failed: polling, clean", failed(quiet, mode="noebpf"), None),
              ("enable-failed: no kernel line", failed(k=kmsg[:1]), "premise"),
              ("enable-failed: return 0", failed(edit(lambda w: w[3].update(ret=0))), "ret"),
              ("enable-failed: no return event", failed(edit(lambda w: w.pop(3))), "missing"),
              ("enable-failed: a transition event too",
               failed(edit(lambda w: w.insert(3, dict(ev(60_000), function="klp_init_transition")))), "extra"),
              ("enable-failed: entry before insmod", failed(edit(lambda w: w[2].update(ts_ns=20_000_000))), "timing"),
              ("enable-failed: still reported present", failed(edit(lambda w: w.pop(5))), "sysfs"),
              ("enable-failed: polling printed events", failed(ew, mode="noebpf"), "mode")]

    # A second patch refused with -EBUSY while the first one's transition is held: no kernel line for it.
    q = "test_klp_livepatch"
    bk = [(0, 10_000, 6, "klpw-test: insmod test_klp_callbacks_demo "),
          (1, 10_500, 5, "livepatch: enabling patch 'test_klp_callbacks_demo'"),
          (2, 50_000, 6, f"klpw-test: insmod {q}  (expected to fail)")]
    busy_err = f"insmod: ERROR: could not insert module {q}.ko: Device or resource busy\n"
    bw = [start, prec[0], ev(10_100), ev(10_400, ret=0),
          dict(ev(10_450), function="klp_init_transition", arg=1),
          dict(ev(10_470), function="klp_start_transition"),
          dict(ev(49_000), function="klp_try_complete_transition"),
          ev(50_200), ev(50_300, ret=-errno.EBUSY),
          dict(ev(51_000), function="klp_try_complete_transition"),
          {"event": "sysfs", "wall_ns": 0, "patch": q, "present": True, "enabled": "0", "transition": "0"},
          {"event": "sysfs", "wall_ns": 0, "patch": q, "present": False}, stop(8)]
    bquiet = [start, bw[10], bw[11], stop(0)]

    def busy(w=bw, k=bk, mode="ebpf", err=busy_err):
        return lambda: check_enable_busy(k, w, mode, {}, q, err)

    def bedit(fn):
        w = copy.deepcopy(bw)
        fn(w)
        w[-1]["events"] = sum(r["event"] == "klp" for r in w)
        return w
    cases += [("enable-busy: clean", busy(), None),
              ("enable-busy: polling, clean", busy(bquiet, mode="noebpf"), None),
              ("enable-busy: insmod failed otherwise", busy(err="insmod: ERROR: ... Invalid parameters\n"), "premise"),
              ("enable-busy: the kernel logged the enable",
               busy(k=bk + [(3, 50_100, 5, f"livepatch: enabling patch '{q}'")]), "premise"),
              ("enable-busy: return 0", busy(bedit(lambda w: w[8].update(ret=0))), "ret"),
              ("enable-busy: no return event", busy(bedit(lambda w: w.pop(8))), "missing"),
              ("enable-busy: a new transition reported",
               busy(bedit(lambda w: w.insert(8, dict(ev(50_250), function="klp_init_transition", arg=1)))), "extra"),
              ("enable-busy: still reported present", busy(bedit(lambda w: w.pop(11))), "sysfs"),
              ("enable-busy: polling printed events", busy(bw, mode="noebpf"), "mode")]

    # Probes on a kernel with klp_check_and_switch_task: the hold probes are expected too.
    with_hold = sorted(EXPECTED_PROBES + HOLD_PROBES)
    hrec = [{"event": "probe", "function": fn, "program": "p", "on_return": t == "r", "attached": True}
            for t, fn in with_hold]
    hdur = [(t, fn + "+0x0", "[FTRACE]") for t, fn in with_hold]
    cases += [("probes: with hold probes", lambda: check_probes([start] + hrec + [stop(0)], "ebpf", [], hdur, [], set(),
                                                                 with_hold), None),
              ("probes: hold probes expected, not attached",
               lambda: check_probes(pw, "ebpf", [], during, [], set(), with_hold), "probe-kernel")]

    # Why tasks hold the transition: the kernel logged pid 40 sleeping on busymod_work_func, then running.
    fn = "busymod_work_func"
    hk = [(0, 0, 0, f"livepatch: klp_try_switch_task: kworker/0:1:40 is sleeping on function {fn}"),
          (0, 0, 0, "livepatch: klp_try_switch_task: kworker/0:1:40 is running")]

    def task(tid, reason, function=None, source="kernel"):
        h = {"reason": reason, "source": source}
        if function:
            h["function"] = function
        return {"tid": tid, "pid": tid, "comm": "kworker/0:1", "hold": h}

    def holds(tasks, mode="ebpf", kernel_source=True):
        return lambda: check_holds(hk, [{"event": "blocked", "patch": p, "tasks": tasks}], mode, {40}, fn,
                                   kernel_source)
    # The same log as mainline before 5.16 prints it.
    hk_old = [(0, 0, 0, f"livepatch: klp_check_stack: kworker/0:1:40 is sleeping on function {fn}"),
              (0, 0, 0, "livepatch: klp_try_switch_task: kworker/0:1:40 is running")]

    def holds_old(tasks):
        return lambda: check_holds(hk_old, [{"event": "blocked", "patch": p, "tasks": tasks}], "ebpf", {40}, fn, True)
    cases += [("holds: kernel reason matches", holds([task(40, "sleeping_in", fn)]), None),
              ("holds: kernel says running, also logged", holds([task(40, "sleeping_in", fn), task(40, "running")]),
               None),
              ("holds: polling, inferred", holds([task(40, "unknown", source="inferred")], "noebpf", False), None),
              ("holds: kernel source claimed without probes",
               holds([task(40, "sleeping_in", fn)], "noebpf", False), "hold-source"),
              ("holds: wrong function", holds([task(40, "sleeping_in", "other_func")]), "hold-kernel"),
              ("holds: unreliable stack never logged", holds([task(40, "unreliable_stack")]), "hold-kernel"),
              ("holds: only inferred where the kernel could say",
               holds([task(40, "sleeping_in", fn, "inferred")]), "hold-reason"),
              ("holds: no hold", holds([{"tid": 40, "pid": 40, "comm": "k"}]), "hold-shape"),
              ("holds: pre-5.16 log, kernel reason matches", holds_old([task(40, "sleeping_in", fn)]), None),
              ("holds: pre-5.16 log, wrong function", holds_old([task(40, "sleeping_in", "other_func")]),
               "hold-kernel"),
              ("holds: unknown reason word", holds([task(40, "stuck")]), "hold-shape")]

    # Started during the transition: one report per list, in order.
    def series(*reports, log=hk):
        return lambda: check_holds(log, [{"event": "blocked", "patch": p, "tasks": ts} for ts in reports], "ebpf",
                                   {40}, fn, True)
    # The kernel refused task 41 in its first pass, klp-watch started, and task 41 switched in the next one (Debian 12
    # nightly, 26 Dec 2026); or the kernel refused it again, and then klp-watch must say so.
    t41 = (0, 0, 0, "livepatch: klp_try_switch_task: kworker/3:2:41 is running")
    started = [t41, (0, 0, 0, WATCHING)] + hk
    inf41 = task(41, "unknown", source="inferred")
    inf = task(40, "unknown", source="inferred")
    ker = task(40, "sleeping_in", fn)
    cases += [("holds: inferred, then the kernel's", series([inf], [ker]), None),
              ("holds: kernel's, inferred, kernel's again", series([ker], [inf], [ker]), None),
              ("holds: inferred after the kernel's, never confirmed", series([ker], [inf]), "hold-confirmed"),
              ("holds: inferred for a task the kernel never logged",
               series([ker, inf41]), None),
              ("holds: inferred, logged by the kernel only before klp-watch watched",
               series([inf41, inf], [ker], log=started), None),
              ("holds: inferred, logged again while klp-watch watched",
               series([inf41, inf], [ker], log=started + [t41]), "hold-confirmed")]
    return cases


def self_test():
    """Known-equal input must pass; each known-different input must fail at the named check."""
    import copy
    kmsg, watch = _fixture()
    truth = {}  # the fixture ends with the patch disabled and gone from sysfs
    check_transitions(kmsg, watch, "ebpf", truth)

    def klp_index(w, fn, nth=0):
        return [i for i, r in enumerate(w) if r["event"] == "klp" and r["function"] == fn][nth]

    def drop(w):
        del w[klp_index(w, "klp_start_transition", 1)]
        w[-1]["events"] -= 1

    def swap(w):
        a, b = klp_index(w, "klp_init_transition"), klp_index(w, "klp_start_transition")
        w[a], w[b] = w[b], w[a]

    def extra(w):
        e = dict(w[klp_index(w, "klp_complete_transition", 1)])
        w.insert(-1, e)
        w[-1]["events"] += 1

    def late(w):
        w[klp_index(w, "klp_start_transition")]["ts_ns"] += int((BOUND_MS + 1) * 1e6)

    def bad_ret(w):
        w[[i for i, r in enumerate(w) if r.get("ret") == 0][0]]["ret"] = -22

    def wrong_target(w):
        w[klp_index(w, "klp_init_transition")]["target"] = "unpatched"

    def no_try(w):
        i = klp_index(w, "klp_try_complete_transition", 2)
        del w[i]
        w[-1]["events"] -= 1

    def drops(w):
        w[-1]["drops"] = 1

    def drops_unknown(w):
        w[-1]["drops_unknown"] = True

    def stale_sysfs(w):
        # klp-watch missed the removal: its last sysfs line still shows the patch.
        del w[[i for i, r in enumerate(w) if r["event"] == "sysfs"][1]]

    def blind_sysfs(w):
        # klp-watch never read sysfs: the end state (nothing) matches, but the patch was never seen.
        for i in reversed([i for i, r in enumerate(w) if r["event"] == "sysfs"]):
            del w[i]

    cases = [(blind_sysfs, "sysfs-seen"), (drop, "missing"), (swap, "order"), (extra, "extra"), (late, "timing"), (bad_ret, "ret"),
             (wrong_target, "target"), (no_try, "try-complete"), (drops, "complete"),
             (drops_unknown, "complete"), (stale_sysfs, "sysfs")]
    failures = []
    for mutate, check in cases:
        w = copy.deepcopy(watch)
        mutate(w)
        try:
            check_transitions(kmsg, w, "ebpf", truth)
            failures.append(f"{mutate.__name__}: passed, expected {check}")
        except Fail as e:
            if e.check != check:
                failures.append(f"{mutate.__name__}: failed at {e.check}, expected {check}")
    # The kernel side: a failed enable turns the expected return negative.
    k2 = kmsg[:3] + [(99, 1030, 4, "livepatch: failed to enable patch 'test_klp_livepatch'")]
    if kernel_steps(k2)[1] != ["negative"]:
        failures.append("failed-enable line did not set a negative return")
    # Quiet: silence passes, one event fails.
    q = [watch[0], watch[1], {"event": "stop", "wall_ns": 0, "events": 0, "drops": 0, "malformed": 0}]
    check_quiet([], q, "ebpf")
    q2 = [q[0], q[1], dict(watch[2]), {"event": "stop", "wall_ns": 0, "events": 1, "drops": 0, "malformed": 0}]
    try:
        check_quiet([], q2, "ebpf")
        failures.append("quiet: an event passed")
    except Fail as e:
        if e.check != "quiet":
            failures.append(f"quiet: failed at {e.check}")
    # Reconcile: equal passes, one differing attribute fails.
    sysfs = {"p": {"enabled": "1", "transition": "0", "replace": "0", "stack_order": "1",
                   "objects": {"vmlinux": {"patched": "1", "functions": 1}}}}
    status = {"patches": [{"name": "p", "enabled": True, "transition": False, "replace": False, "stack_order": 1,
                           "objects": [{"name": "vmlinux", "patched": True, "functions": 1}]}]}
    check_reconcile(status, sysfs)
    status["patches"][0]["transition"] = True
    try:
        check_reconcile(status, sysfs)
        failures.append("reconcile: a differing transition passed")
    except Fail:
        pass
    # Clocks: the same run with the probe clock 407.7 ms behind the printk clock and drifting 1 ms over the test
    # passes once calibrated, and fails on timing without the calibration.
    def shift(drift_ns):
        w = copy.deepcopy(watch)
        for r in w:
            if r["event"] == "klp":
                usec = (r["ts_ns"] - 50_000) / 1000
                r["ts_ns"] = int(r["ts_ns"] - 407_700_000 - drift_ns * usec / 6000)
        end = 6_000_000 - 407_700_000 - drift_ns
        return w, [(-407_700_000 - 100, -407_700_000 + 100, 0), (end - 100, end + 100, 6000)]
    shifted, clock = shift(1_000_000)
    try:
        check_transitions(kmsg, shifted, "ebpf", truth, clock)
    except Fail as e:
        failures.append(f"clock: calibrated run failed: {e}")
    try:
        check_transitions(kmsg, shifted, "ebpf", truth)
        failures.append("clock: uncalibrated run passed")
    except Fail as e:
        if e.check != "timing":
            failures.append(f"clock: uncalibrated run failed at {e.check}")
    # The clock the marks are stamped with is CLOCK_MONOTONIC, the probes' clock; one 1 ms off is not.
    try:
        check_clock_source()
    except Fail as e:
        failures.append(f"clock-source: {e}")
    try:
        check_clock_source(lambda: mono_ns() + 1_000_000)
        failures.append("clock-source: a reading 1 ms off passed")
    except Fail as e:
        if e.check != "clock-source":
            failures.append(f"clock-source: a reading 1 ms off failed at {e.check}")
    # A test during which the clocks slid 20 ms (NTP slewing) is the instrument's fault: `clock`, not `timing`.
    slid, slid_clock = shift(20_000_000)
    try:
        check_transitions(kmsg, slid, "ebpf", truth, slid_clock)
        failures.append("clock: a 20 ms slide passed")
    except Fail as e:
        if e.check != "clock":
            failures.append(f"clock: a 20 ms slide failed at {e.check}")
    # Median of a group: one of three marks delayed 13 ms between its clock read and its log line (a vCPU preempted)
    # is not the calibration point; a line without a group column is a group of its own (files written before).
    good = [(1_000_000, 1_000_200, 1_400), (2_000_000, 2_000_200, 2_400), (3_000_000, 3_000_200, 16_400)]
    if median_point(good) != good[1]:
        failures.append(f"clock median: {median_point(good)} chosen, expected {good[1]}")
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as tf:
        for pt in good:
            tf.write(f"{pt[0]} {pt[1]} {pt[2]} 1000000\n")
        tf.write("9000000 9000200 9400\n")
    try:
        got = read_clock(tf.name)
    finally:
        os.unlink(tf.name)
    if got != [good[1], (9_000_000, 9_000_200, 9_400)]:
        failures.append(f"read_clock groups: {got}")
    # drift_ppm on known slopes: printk running 100 us per second faster than MONOTONIC is 100 ppm.
    pts = [(t * 1_000_000_000, t * 1_000_000_000, int(t * 1_000_100)) for t in range(11)]
    if abs(drift_ppm(pts) - 100.0) > 0.5:
        failures.append(f"drift_ppm: {drift_ppm(pts):.2f}, expected 100")
    if abs(drift_ppm([(t * 10**9, t * 10**9, t * 10**6) for t in range(11)])) > 0.5:
        failures.append("drift_ppm: steady clocks not 0")
    # The enable window: "enabling patch" printed 30 ms after the probe (klp_init_patch's symbol lookups on 5.15)
    # passes when the probe fired after the harness's insmod line, and fails before it or without the line.
    def with_enable_at(line_usec, insmod_usec):
        k = [(i, (line_usec if "enabling patch" in m else u), p, m) for i, u, p, m in kmsg]
        return ([(-1, insmod_usec, 6, "klpw-test: insmod test_klp_livepatch")] if insmod_usec is not None else []) + k
    for k2_, want_fail, label in ((with_enable_at(31000, 0), False, "inside the window"),
                                  (with_enable_at(31000, None), True, "no insmod line"),
                                  (with_enable_at(31000, 20000), True, "before the insmod line")):
        try:
            check_transitions(k2_, watch, "ebpf", truth)
            if want_fail:
                failures.append(f"enable window, {label}: passed")
        except Fail as e:
            if not want_fail or e.check != "timing":
                failures.append(f"enable window, {label}: {e}")
    # The reversal line in both wordings.
    for line in ("livepatch: 'p': reversing transition from patching",
                 "livepatch: 'p': reversing transition from patching to unpatching"):
        if [s["function"] for s in kernel_steps([(0, 0, 7, line)])[0]] != ["klp_reverse_transition"]:
            failures.append(f"reverse line not recognised: {line}")
    # The three reasons as transition.c prints them from 5.16 ("has" takes no "is"), and the two stack reasons in
    # the form before 5.16, printed from klp_check_stack.
    for line, pid, fn in (("livepatch: klp_try_switch_task: cat:41 is running", "41", None),
                          ("livepatch: klp_try_switch_task: kworker/0:1:7 has an unreliable stack", "7", None),
                          ("livepatch: klp_try_switch_task: sh:99 is sleeping on function cmdline_proc_show", "99",
                           "cmdline_proc_show"),
                          ("livepatch: klp_check_stack: kworker/0:1:7 has an unreliable stack", "7", None),
                          ("livepatch: klp_check_stack: sh:99 is sleeping on function cmdline_proc_show", "99",
                           "cmdline_proc_show")):
        m = SWITCH_LINE.match(line)
        if not m or m["pid"] != pid or m["fn"] != fn:
            failures.append(f"switch line not recognised: {line}")
    # klp_check_stack never reports a running task.
    if SWITCH_LINE.match("livepatch: klp_check_stack: cat:41 is running"):
        failures.append("switch line: 'is running' from klp_check_stack accepted")
    k2 = k2_cases()
    for label, run, want in k2:
        try:
            run()
            if want:
                failures.append(f"{label}: passed, expected {want}")
        except Fail as e:
            if e.check != want:
                failures.append(f"{label}: failed at {e.check}, expected {want or 'a pass'}")
    for f in failures:
        print("FAIL", f)
    # The inline checks above: failed-enable 1, quiet 2, reconcile 2, clock calibration 2, clock source 2, slide 1,
    # median 1, read_clock 1, drift_ppm 2, enable window 3, reversal line 2, switch line 6.
    inline = 25
    n = len(cases) + inline + len(k2)
    print(f"self-test: {n - len(failures)} of {n} cases behave")
    return 1 if failures else 0


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd")
    ap.add_argument("--after")
    ap.add_argument("--mode", choices=["ebpf", "noebpf"])
    ap.add_argument("--kmsg")
    ap.add_argument("--watch")
    ap.add_argument("--status")
    ap.add_argument("--patch")
    ap.add_argument("--function")
    ap.add_argument("--bound-ms", type=float, default=BOUND_MS)
    ap.add_argument("--clock")
    ap.add_argument("--text")
    ap.add_argument("--wait", type=float, default=300.0)
    ap.add_argument("--symbol")
    ap.add_argument("--insmod-err", help="enable-busy: the file holding insmod's error")
    ap.add_argument("--kprobes-before")
    ap.add_argument("--kprobes-during")
    ap.add_argument("--kprobes-after")
    ap.add_argument("--endbr")
    ap.add_argument("--runs", type=int)
    ap.add_argument("--ring-bytes", type=int)
    ap.add_argument("--no-kernel-holds", action="store_true",
                    help="blocked: the hold probes were kept from attaching, so every reason must be inferred")
    a = ap.parse_args()
    if a.cmd == "kmsg-dump":
        for seq, usec, prio, msg in kmsg_dump(a.after):
            print(seq, usec, prio, msg)
        return 0
    if a.cmd == "self-test":
        return self_test()
    if a.cmd == "probe-functions":
        print(" ".join(sorted({fn for _, fn in expected_probes()})))
        return 0
    if a.cmd == "clock-steady":
        ok, ppm = clock_steady(wait_s=a.wait)
        print(f"clock drift {ppm:.1f} ppm" + ("" if ok else f" after waiting {a.wait:.0f} s"))
        return 0 if ok else 1
    if a.cmd == "mark":
        # The calibration marks come first, so the mark with the caller's text is the last line it looks for.
        pts = [write_mark(f"{a.text} (clock {i})") for i in range(1, MARKS_PER_POINT)] + [write_mark(a.text)]
        with open(a.clock, "a", encoding="utf-8") as f:
            for t0, t1, usec in pts:
                f.write(f"{t0} {t1} {usec} {pts[0][0]}\n")
        return 0
    try:
        if a.cmd == "probes":
            if not a.endbr:
                raise SystemExit("probes needs --endbr (lib.sh entry_endbr)")
            notes = check_probes(read_watch(a.watch), a.mode, read_kprobes(a.kprobes_before),
                                 read_kprobes(a.kprobes_during), read_kprobes(a.kprobes_after), read_endbr(a.endbr),
                                 expected_probes())
        elif a.cmd == "ring":
            notes = check_ring(read_watch(a.watch), a.runs, a.ring_bytes)
        elif a.cmd == "reconcile":
            with open(a.status, encoding="utf-8") as f:
                status = json.load(f)
            notes = check_reconcile(status, read_sysfs() or {})
        else:
            kmsg, watch = read_kmsg(a.kmsg), read_watch(a.watch)
            if a.cmd == "transitions":
                notes = check_transitions(kmsg, watch, a.mode, read_sysfs() or {}, read_clock(a.clock), a.bound_ms)
            elif a.cmd == "blocked":
                notes = check_blocked(kmsg, watch, a.mode, a.patch, a.function, not a.no_kernel_holds)
            elif a.cmd == "quiet":
                notes = check_quiet(kmsg, watch, a.mode)
            elif a.cmd == "enable-failed":
                notes = check_enable_failed(kmsg, watch, a.mode, read_sysfs() or {}, a.patch, a.symbol,
                                            read_clock(a.clock), a.bound_ms)
            elif a.cmd == "enable-busy":
                with open(a.insmod_err, encoding="utf-8") as f:
                    insmod_err = f.read()
                notes = check_enable_busy(kmsg, watch, a.mode, read_sysfs() or {}, a.patch, insmod_err,
                                          read_clock(a.clock), a.bound_ms)
            else:
                raise SystemExit(f"unknown command {a.cmd}")
    except Fail as e:
        print(e)
        return 1
    for n in notes:
        print(n)
    return 0


if __name__ == "__main__":
    sys.exit(main())
