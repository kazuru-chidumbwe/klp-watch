//! The JSON lines klp-watch prints. Every line is one `Record`, serialized by serde_json, so every
//! line is valid JSON with an `"event"` field naming its type.

use klp_watch_common::{Arg, EVENT_SIZE, Event, PROBES};
use serde::{Deserialize, Serialize};

use crate::clock::wall_ns;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Record {
    /// First line of every run.
    Start {
        version: String,
        kernel: String,
        wall_ns: u64,
    },
    /// One line per probe, after attaching.
    Probe {
        function: String,
        program: String,
        on_return: bool,
        attached: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    /// A probed kernel function ran.
    Klp {
        function: String,
        /// CLOCK_MONOTONIC nanoseconds when the probe fired.
        ts_ns: u64,
        /// The same moment as wall time, nanoseconds since the Unix epoch.
        wall_ns: u64,
        pid: u32,
        tid: u32,
        comm: String,
        /// `klp_init_transition` only: the state the transition moves to.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<String>,
        /// Return probes only: the function's return value.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ret: Option<i64>,
        /// `klp_enable_patch` only: whether the patch is cumulative (its `replace` flag), read from the kernel's
        /// patch structure. Absent when it could not be read.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        replace: Option<bool>,
        /// Steps that close a transition only (`takes_checks`): every verdict of `klp_check_and_switch_task`
        /// since klp-watch attached, as the kernel copied them at the step (`Arg::Close`). Absent without the hold
        /// probes or when the read failed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        checks: Option<Checks>,
    },
    /// A transition ended (`transitions::TransitionMetrics`): its target, how it ended and how long it ran. With eBPF
    /// also how many passes the kernel made over the tasks and the verdicts on them during it.
    Transition {
        /// When it ended.
        wall_ns: u64,
        target: String,
        /// completed, forced, reversed, cancelled or lost; ended without eBPF.
        result: String,
        duration_ns: u64,
        /// Calls of `klp_try_complete_transition` (eBPF only).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        passes: Option<u64>,
        /// Verdicts of `klp_check_and_switch_task` during it (eBPF with the hold probes only).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        checks: Option<Checks>,
    },
    /// Patches that left sysfs while a cumulative patch was present, and the functions they changed that the
    /// cumulative patch does not, which the replacement returned to their original code (`status::replaced`).
    Replaced {
        wall_ns: u64,
        /// The cumulative patch.
        patch: String,
        /// The patches it replaced.
        replaced: Vec<String>,
        /// `<object>/<function>,<sympos>` for each function returned to its original code.
        returned: Vec<String>,
    },
    /// A patch under /sys/kernel/livepatch appeared, changed or disappeared.
    Sysfs {
        wall_ns: u64,
        patch: String,
        present: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        enabled: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        transition: Option<String>,
    },
    /// The tasks holding up a transition changed. An empty list means none hold it up any more.
    Blocked {
        wall_ns: u64,
        patch: String,
        target: String,
        /// How long the transition has run, in milliseconds.
        transition_ms: u64,
        tasks: Vec<crate::tasks::Task>,
    },
    /// Tasks with a BPF trampoline frame on their stacks when `patches` changed state (tasks::TrampolineCheck).
    Trampoline {
        wall_ns: u64,
        patches: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        effect: Option<crate::tasks::TrampolineEffect>,
        tasks: Vec<crate::tasks::TrampolineTask>,
    },
    /// An alert raised by `klp-watch agent`: a status condition firing or resolving, or a kernel event that is
    /// an alert by itself.
    Alert {
        wall_ns: u64,
        severity: crate::status::Severity,
        code: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        patch: Option<String>,
        message: String,
        state: crate::agent::AlertState,
        /// What to do about it (firing and event alerts).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hint: Option<String>,
    },
    /// Last line of every run.
    Stop {
        wall_ns: u64,
        /// Events read from the ring buffer.
        events: u64,
        /// Events the eBPF program could not send because the ring buffer was full.
        drops: u64,
        /// The last read of the drop counter failed, so `drops` is a lower bound (written only when true).
        #[serde(default, skip_serializing_if = "is_false")]
        drops_unknown: bool,
        /// Ring buffer records too short to be an event.
        malformed: u64,
    },
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Calls of `klp_check_and_switch_task` by what they returned (klp_watch_common::verdict).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checks {
    /// 0: switched.
    pub switched: u64,
    /// -EBUSY: running on another CPU.
    pub running: u64,
    /// -EINVAL: unreliable stack.
    pub unreliable: u64,
    /// -EADDRINUSE: a function the transition changes on the stack.
    pub sleeping: u64,
    /// Anything else.
    pub other: u64,
    /// How the switched tasks were switched (eBPF, where the switch probes attach); absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub switches: Option<Switches>,
}

/// Tasks switched, by how (klp_watch_common::switch).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Switches {
    /// By the stack check, in a pass over the tasks.
    pub check: u64,
    /// By the stack check on the task itself, from the scheduler (Linux 6.4 and later).
    #[serde(rename = "self")]
    pub own: u64,
    /// Without a stack check, when the task left the kernel or went idle.
    pub exit: u64,
    /// Without a stack check, by force.
    pub forced: u64,
}

impl Switches {
    /// From the `SWITCHES` map, indexed by klp_watch_common::switch.
    pub fn from_counts(c: [u64; klp_watch_common::switch::COUNT as usize]) -> Self {
        Self {
            check: c[0],
            own: c[1],
            exit: c[2],
            forced: c[3],
        }
    }

    /// The switches since `base`; None if any count went down.
    pub fn since(&self, base: &Switches) -> Option<Switches> {
        Some(Switches {
            check: self.check.checked_sub(base.check)?,
            own: self.own.checked_sub(base.own)?,
            exit: self.exit.checked_sub(base.exit)?,
            forced: self.forced.checked_sub(base.forced)?,
        })
    }

    /// Each count with the label the metrics use.
    pub fn rows(&self) -> [(&'static str, u64); 4] {
        [
            ("check", self.check),
            ("self", self.own),
            ("exit", self.exit),
            ("forced", self.forced),
        ]
    }
}

impl Checks {
    /// From the `VERDICTS` map, indexed by klp_watch_common::verdict.
    pub fn from_counts(c: [u64; klp_watch_common::verdict::COUNT as usize]) -> Self {
        Self {
            switched: c[0],
            running: c[1],
            unreliable: c[2],
            sleeping: c[3],
            other: c[4],
            switches: None,
        }
    }

    /// The verdicts since `base`, an earlier read of the same counters. None if any count went down, which the
    /// kernel's counters never do, so the two reads are not of the same counters. A base without switches is the
    /// zero base before the first read (`Checks::default()`), since one reader gives switches on every read or on
    /// none; a read without switches gives none.
    pub fn since(&self, base: &Checks) -> Option<Checks> {
        let switches = match (&self.switches, &base.switches) {
            (Some(a), Some(b)) => Some(a.since(b)?),
            (Some(a), None) => Some(*a),
            (None, _) => None,
        };
        Some(Checks {
            switched: self.switched.checked_sub(base.switched)?,
            running: self.running.checked_sub(base.running)?,
            unreliable: self.unreliable.checked_sub(base.unreliable)?,
            sleeping: self.sleeping.checked_sub(base.sleeping)?,
            other: self.other.checked_sub(base.other)?,
            switches,
        })
    }

    /// Each count with the label the metrics use.
    pub fn rows(&self) -> [(&'static str, u64); 5] {
        [
            ("switched", self.switched),
            ("running", self.running),
            ("unreliable_stack", self.unreliable),
            ("sleeping_on_patched", self.sleeping),
            ("other", self.other),
        ]
    }
}

/// Whether the record of a kernel step of this kind carries the verdict counts: the steps that close a transition
/// (`klp_complete_transition`, `klp_reverse_transition`, `klp_cancel_transition`). The step that opens one is left
/// out: by the time it is read the kernel has usually made its first pass, so its counts would not mark the start.
pub fn takes_checks(kind: u32) -> bool {
    use klp_watch_common::kind::*;
    matches!(
        kind,
        COMPLETE_TRANSITION | REVERSE_TRANSITION | CANCEL_TRANSITION
    )
}

impl Record {
    pub fn to_line(&self) -> String {
        serde_json::to_string(self).expect("a Record always serializes")
    }
}

/// Name of a transition target state (KLP_PATCHED 1, KLP_UNPATCHED 0).
pub fn target_name(state: i64) -> String {
    match state {
        1 => "patched".to_string(),
        0 => "unpatched".to_string(),
        other => other.to_string(),
    }
}

/// Decode one ring buffer record. Returns None for a record too short to be an event.
pub fn decode(bytes: &[u8]) -> Option<Event> {
    if bytes.len() < EVENT_SIZE {
        return None;
    }
    // SAFETY: the buffer holds at least EVENT_SIZE bytes, Event is repr(C) with no padding, and
    // every bit pattern is a valid Event.
    Some(unsafe { core::ptr::read_unaligned(bytes.as_ptr() as *const Event) })
}

fn comm(raw: &[u8; 16]) -> String {
    let len = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..len]).into_owned()
}

/// The record for one kernel event, with wall time from the realtime offset sampled at read.
pub fn from_event(ev: &Event, offset_ns: i128) -> Record {
    let probe = PROBES.get(ev.kind as usize);
    let (target, ret, replace) = match probe.map(|p| p.arg) {
        Some(Arg::Target) => (Some(target_name(ev.arg)), None, None),
        Some(Arg::Return) => (None, Some(ev.arg), None),
        Some(Arg::Replace) => (None, None, (ev.arg >= 0).then_some(ev.arg == 1)),
        _ => (None, None, None),
    };
    Record::Klp {
        function: probe.map_or_else(
            || format!("unknown kind {}", ev.kind),
            |p| p.function.to_string(),
        ),
        ts_ns: ev.ts_ns,
        wall_ns: wall_ns(ev.ts_ns, offset_ns),
        pid: ev.pid,
        tid: ev.tid,
        comm: comm(&ev.comm),
        target,
        ret,
        replace,
        checks: None,
    }
}

#[cfg(test)]
mod tests {
    use klp_watch_common::kind;

    use super::*;

    fn event(kind: u32, arg: i64, comm_text: &str) -> Event {
        let mut comm = [0u8; 16];
        comm[..comm_text.len()].copy_from_slice(comm_text.as_bytes());
        Event {
            ts_ns: 1_000,
            arg,
            kind,
            pid: 42,
            tid: 43,
            _pad: 0,
            comm,
        }
    }

    fn bytes(ev: &Event) -> Vec<u8> {
        // SAFETY: Event is repr(C), Copy and has no padding.
        unsafe { core::slice::from_raw_parts(ev as *const Event as *const u8, EVENT_SIZE) }.to_vec()
    }

    fn parse(line: &str) -> serde_json::Value {
        serde_json::from_str(line).unwrap_or_else(|e| panic!("not JSON: {line}: {e}"))
    }

    #[test]
    fn decode_round_trip_and_short_records() {
        let ev = event(kind::START_TRANSITION, 0, "insmod");
        assert_eq!(decode(&bytes(&ev)), Some(ev));
        assert_eq!(decode(&bytes(&ev)[..EVENT_SIZE - 1]), None);
    }

    #[test]
    fn klp_line_is_json_with_wall_time() {
        let line = from_event(&event(kind::START_TRANSITION, 0, "insmod"), 5_000_000).to_line();
        let v = parse(&line);
        assert_eq!(v["event"], "klp");
        assert_eq!(v["function"], "klp_start_transition");
        assert_eq!(v["ts_ns"], 1_000);
        assert_eq!(v["wall_ns"], 5_001_000);
        assert_eq!((v["pid"].as_u64(), v["tid"].as_u64()), (Some(42), Some(43)));
        assert_eq!(v["comm"], "insmod");
        assert!(v.get("target").is_none() && v.get("ret").is_none());
    }

    #[test]
    fn init_transition_carries_its_target() {
        let v = parse(&from_event(&event(kind::INIT_TRANSITION, 0, "bash"), 0).to_line());
        assert_eq!(v["target"], "unpatched");
        let v = parse(&from_event(&event(kind::INIT_TRANSITION, 1, "insmod"), 0).to_line());
        assert_eq!(v["target"], "patched");
    }

    #[test]
    fn return_probe_carries_the_return_value() {
        let v = parse(&from_event(&event(kind::ENABLE_PATCH_RET, -22, "insmod"), 0).to_line());
        assert_eq!(v["function"], "klp_enable_patch");
        assert_eq!(v["ret"], -22);
    }

    #[test]
    fn enable_carries_the_replace_flag_when_read() {
        let v = parse(&from_event(&event(kind::ENABLE_PATCH, 1, "insmod"), 0).to_line());
        assert_eq!(v["replace"], true);
        let v = parse(&from_event(&event(kind::ENABLE_PATCH, 0, "insmod"), 0).to_line());
        assert_eq!(v["replace"], false);
        // -1: the probe could not read it, so the line says nothing.
        let v = parse(&from_event(&event(kind::ENABLE_PATCH, -1, "insmod"), 0).to_line());
        assert!(v.get("replace").is_none());
        // Other steps never carry it.
        let v = parse(&from_event(&event(kind::START_TRANSITION, 1, "insmod"), 0).to_line());
        assert!(v.get("replace").is_none());
    }

    #[test]
    fn hostile_comm_is_escaped() {
        let v =
            parse(&from_event(&event(kind::START_TRANSITION, 0, "a\"b\\c\n\u{1}"), 0).to_line());
        assert_eq!(v["comm"], "a\"b\\c\n\u{1}");
    }

    #[test]
    fn invalid_utf8_comm_still_gives_json() {
        let mut ev = event(kind::START_TRANSITION, 0, "");
        ev.comm[..3].copy_from_slice(&[0xff, 0xfe, b'x']);
        let v = parse(&from_event(&ev, 0).to_line());
        assert!(v["comm"].as_str().unwrap().ends_with('x'));
    }

    #[test]
    fn switches_since_an_earlier_read_and_their_names() {
        let base = Switches::from_counts([3, 1, 0, 0]);
        let now = Switches::from_counts([9, 4, 2, 5]);
        assert_eq!(now.since(&base), Some(Switches::from_counts([6, 3, 2, 5])));
        assert_eq!(base.since(&now), None);
        // A read without switches gives none; a base without them is the zero base.
        let mut a = Checks::from_counts([10, 0, 0, 0, 0]);
        let mut b = Checks::from_counts([12, 0, 0, 0, 0]);
        assert_eq!(b.since(&a).unwrap().switches, None);
        a.switches = Some(base);
        assert_eq!(b.since(&a).unwrap().switches, None);
        b.switches = Some(now);
        assert_eq!(b.since(&Checks::default()).unwrap().switches, Some(now));
        assert_eq!(
            b.since(&a).unwrap().switches,
            Some(Switches::from_counts([6, 3, 2, 5]))
        );
        let v = serde_json::to_value(now).unwrap();
        assert_eq!(v["self"], 4);
        assert_eq!(
            now.rows().map(|(l, _)| l),
            ["check", "self", "exit", "forced"]
        );
    }

    #[test]
    fn checks_since_an_earlier_read() {
        let base = Checks::from_counts([10, 1, 0, 4, 0]);
        let now = Checks::from_counts([25, 1, 2, 9, 0]);
        assert_eq!(
            now.since(&base),
            Some(Checks::from_counts([15, 0, 2, 5, 0]))
        );
        // A count that went down is not a later read of the same counters.
        assert_eq!(base.since(&now), None);
        assert_eq!(
            now.rows().map(|(l, _)| l),
            [
                "switched",
                "running",
                "unreliable_stack",
                "sleeping_on_patched",
                "other"
            ]
        );
    }

    #[test]
    fn only_the_steps_that_close_a_transition_take_checks() {
        let with: Vec<u32> = (0..PROBES.len() as u32)
            .filter(|k| takes_checks(*k))
            .collect();
        assert_eq!(
            with,
            vec![
                kind::COMPLETE_TRANSITION,
                kind::REVERSE_TRANSITION,
                kind::CANCEL_TRANSITION
            ]
        );
        // They are the steps whose probe copies the counts in the kernel and sends the key.
        let close: Vec<u32> = PROBES
            .iter()
            .filter(|p| p.arg == Arg::Close)
            .map(|p| p.kind)
            .collect();
        assert_eq!(close, with);
        // A record without them prints no checks field.
        let v = parse(&from_event(&event(kind::COMPLETE_TRANSITION, 0, "x"), 0).to_line());
        assert!(v.get("checks").is_none());
    }

    #[test]
    fn unknown_kind_is_named_not_dropped() {
        let v = parse(&from_event(&event(99, 0, "x"), 0).to_line());
        assert_eq!(v["function"], "unknown kind 99");
    }

    #[test]
    fn every_record_type_round_trips() {
        let records = vec![
            Record::Start {
                version: "0.1.0".into(),
                kernel: "6.12".into(),
                wall_ns: 1,
            },
            Record::Probe {
                function: "klp_enable_patch".into(),
                program: "on_enable_patch".into(),
                on_return: false,
                attached: false,
                error: Some("not found".into()),
            },
            Record::Sysfs {
                wall_ns: 2,
                patch: "p".into(),
                present: true,
                enabled: Some("1".into()),
                transition: Some("0".into()),
            },
            Record::Blocked {
                wall_ns: 3,
                patch: "p".into(),
                target: "patched".into(),
                transition_ms: 4000,
                tasks: vec![],
            },
            Record::Stop {
                wall_ns: 4,
                events: 10,
                drops: 0,
                drops_unknown: false,
                malformed: 0,
            },
            Record::Stop {
                wall_ns: 5,
                events: 10,
                drops: 3,
                drops_unknown: true,
                malformed: 0,
            },
            Record::Klp {
                function: "klp_complete_transition".into(),
                ts_ns: 6,
                wall_ns: 7,
                pid: 1,
                tid: 1,
                comm: "kworker/0:1".into(),
                target: None,
                ret: None,
                replace: None,
                checks: Some(Checks {
                    switched: 120,
                    running: 2,
                    unreliable: 0,
                    sleeping: 31,
                    other: 0,
                    switches: Some(Switches {
                        check: 100,
                        own: 20,
                        exit: 7,
                        forced: 0,
                    }),
                }),
            },
            Record::Transition {
                wall_ns: 8,
                target: "patched".into(),
                result: "completed".into(),
                duration_ns: 31_000_000_000,
                passes: Some(32),
                checks: Some(Checks::default()),
            },
            Record::Transition {
                wall_ns: 9,
                target: "unpatched".into(),
                result: "ended".into(),
                duration_ns: 700_000_000,
                passes: None,
                checks: None,
            },
            Record::Replaced {
                wall_ns: 10,
                patch: "cumulative_2".into(),
                replaced: vec!["cumulative_1".into()],
                returned: vec!["vmlinux/cmdline_proc_show,1".into()],
            },
        ];
        for r in records {
            let back: Record = serde_json::from_str(&r.to_line()).unwrap();
            assert_eq!(back, r);
        }
    }
}
