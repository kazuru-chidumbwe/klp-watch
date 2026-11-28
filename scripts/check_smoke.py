#!/usr/bin/env python3
"""Check a klp-watch JSONL file from a smoke test. Exits non-zero with the reason on any failure.

  check_smoke.py sample  OUT.jsonl   livepatch-sample: enable, complete, disable, complete, removed
  check_smoke.py blocked OUT.jsonl   a transition held up by a busy kworker, then released
"""

import json
import sys

REQUIRED = {"klp_enable_patch", "klp_init_transition", "klp_start_transition", "klp_complete_transition"}


class Fail(Exception):
    pass


def load(path):
    records = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as e:
                raise Fail(f"line {n} is not JSON: {e}: {line[:120]}")
            if "event" not in records[-1]:
                raise Fail(f"line {n} has no event field")
    return records


def common(records):
    if not records or records[0]["event"] != "start":
        raise Fail("first record is not start")
    if records[-1]["event"] != "stop":
        raise Fail("last record is not stop")
    stop = records[-1]
    if stop["drops"] != 0 or stop["malformed"] != 0:
        raise Fail(f"stop reports drops={stop['drops']} malformed={stop['malformed']}")
    probes = [r for r in records if r["event"] == "probe"]
    missing = sorted({p["function"] for p in probes if not p["attached"]} & REQUIRED)
    if missing:
        raise Fail(f"required probes did not attach: {missing}")
    klp = [r for r in records if r["event"] == "klp"]
    ts = [r["ts_ns"] for r in klp]
    if ts != sorted(ts):
        raise Fail("klp events are not in timestamp order")
    if stop["events"] != len(klp):
        raise Fail(f"stop counts {stop['events']} events, file has {len(klp)}")
    return klp


def find(klp, start, function, **match):
    """Index of the first klp event at or after `start` with that function and fields."""
    for i in range(start, len(klp)):
        r = klp[i]
        if r["function"] == function and all(r.get(k) == v for k, v in match.items()):
            return i
    raise Fail(f"no {function} {match or ''} after event {start}")


def transition(klp, start, target):
    """init(target) -> start -> complete, in that order; returns the index of complete."""
    i = find(klp, start, "klp_init_transition", target=target)
    i = find(klp, i, "klp_start_transition")
    return find(klp, i, "klp_complete_transition")


def check_sample(records):
    klp = common(records)
    e = find(klp, 0, "klp_enable_patch", ret=None)
    done = transition(klp, e, "patched")
    rets = [r["ret"] for r in klp if r.get("ret") is not None]
    if rets[:1] != [0]:
        raise Fail(f"klp_enable_patch returned {rets[:1]}, expected [0]")
    off = transition(klp, done + 1, "unpatched")
    sysfs = [r for r in records if r["event"] == "sysfs" and r["patch"] == "livepatch_sample"]
    settled = [r for r in sysfs if r["present"] and r.get("enabled") == "1" and r.get("transition") == "0"]
    if not settled:
        raise Fail("sysfs never showed livepatch_sample enabled=1 transition=0")
    if not sysfs or sysfs[-1]["present"]:
        raise Fail("last sysfs record does not show livepatch_sample removed")
    # Wall time must be derived from the kernel timestamp: the completion event and the sysfs
    # record that shows it should be close together.
    gap_ms = abs(settled[0]["wall_ns"] - klp[done]["wall_ns"]) / 1e6
    if gap_ms > 3000:
        raise Fail(f"enable completion and sysfs record are {gap_ms:.0f} ms apart")
    enable_s = (klp[done]["ts_ns"] - klp[find(klp, e, "klp_start_transition")]["ts_ns"]) / 1e9
    disable_s = (klp[off]["ts_ns"] - klp[find(klp, done + 1, "klp_start_transition")]["ts_ns"]) / 1e9
    return f"enable: start to complete {secs(enable_s)}; disable: {secs(disable_s)}; sysfs agrees"


def secs(s):
    return f"{s * 1000:.1f} ms" if s < 1 else f"{s:.2f} s"


def check_blocked(records):
    klp = common(records)
    e = find(klp, 0, "klp_enable_patch", ret=None)
    done = transition(klp, e, "patched")
    blocked = [r for r in records if r["event"] == "blocked"]
    if not blocked or not blocked[0]["tasks"]:
        raise Fail("no blocked record with tasks")
    first = blocked[0]
    if first["target"] != "patched":
        raise Fail(f"blocked target is {first['target']}")
    workers = [t for t in first["tasks"] if t["comm"].startswith("kworker")]
    if not workers:
        raise Fail(f"no kworker among the blocking tasks: {[t['comm'] for t in first['tasks']]}")
    stacks = [t.get("stack") for t in workers if t.get("stack")]
    if stacks and not any(any("busymod_work_func" in f for f in s) for s in stacks):
        raise Fail("blocking kworker stack does not show busymod_work_func")
    if blocked[-1]["tasks"]:
        raise Fail("no final empty blocked record after the release")
    retries = sum(1 for r in klp[:done] if r["function"] == "klp_try_complete_transition")
    if retries < 2:
        raise Fail(f"only {retries} completion attempts before completion")
    held_s = (klp[done]["ts_ns"] - klp[find(klp, e, "klp_start_transition")]["ts_ns"]) / 1e9
    return (f"held {held_s:.1f} s by {workers[0]['comm']} (wchan {workers[0]['wchan']}); "
            f"{retries} completion attempts; released and completed")


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("sample", "blocked"):
        print(__doc__, file=sys.stderr)
        return 2
    try:
        records = load(sys.argv[2])
        summary = check_sample(records) if sys.argv[1] == "sample" else check_blocked(records)
    except Fail as e:
        print(f"FAIL: {e}", file=sys.stderr)
        return 1
    kernel = records[0]["kernel"]
    attached = sum(1 for r in records if r["event"] == "probe" and r["attached"])
    total = sum(1 for r in records if r["event"] == "probe")
    print(f"PASS {sys.argv[1]} on {kernel}: {attached} of {total} probes attached; {summary}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
