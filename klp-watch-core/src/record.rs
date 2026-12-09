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
    let (target, ret) = match probe.map(|p| p.arg) {
        Some(Arg::Target) => (Some(target_name(ev.arg)), None),
        Some(Arg::Return) => (None, Some(ev.arg)),
        _ => (None, None),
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
        ];
        for r in records {
            let back: Record = serde_json::from_str(&r.to_line()).unwrap();
            assert_eq!(back, r);
        }
    }
}
