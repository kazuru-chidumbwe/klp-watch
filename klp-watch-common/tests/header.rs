// SPDX-License-Identifier: MIT OR Apache-2.0
//! The C header of the eBPF programs (klp-watch/src/bpf/klp-watch.h) and this crate define the same constants and
//! layouts. This test reads every number the header defines and compares it with the Rust side, both ways.

use std::collections::BTreeMap;

use klp_watch_common::*;

fn header() -> BTreeMap<String, u64> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../klp-watch/src/bpf/klp-watch.h"
    );
    let text = std::fs::read_to_string(path).expect(path);
    text.lines()
        .filter_map(|l| {
            let mut w = l.strip_prefix("#define KLPW_")?.splitn(2, ' ');
            let name = w.next()?.to_string();
            let value = w.next()?.trim().trim_matches(['(', ')']);
            let n = value
                .split('*')
                .map(|v| v.trim().parse::<u64>().expect(l))
                .product();
            Some((name, n))
        })
        .collect()
}

#[test]
fn header_and_crate_agree() {
    let want: BTreeMap<String, u64> = [
        ("KIND_ENABLE_PATCH", kind::ENABLE_PATCH as u64),
        ("KIND_ENABLE_PATCH_RET", kind::ENABLE_PATCH_RET as u64),
        ("KIND_INIT_TRANSITION", kind::INIT_TRANSITION as u64),
        ("KIND_START_TRANSITION", kind::START_TRANSITION as u64),
        (
            "KIND_TRY_COMPLETE_TRANSITION",
            kind::TRY_COMPLETE_TRANSITION as u64,
        ),
        ("KIND_COMPLETE_TRANSITION", kind::COMPLETE_TRANSITION as u64),
        ("KIND_FORCE_TRANSITION", kind::FORCE_TRANSITION as u64),
        ("KIND_REVERSE_TRANSITION", kind::REVERSE_TRANSITION as u64),
        ("KIND_CANCEL_TRANSITION", kind::CANCEL_TRANSITION as u64),
        ("EVENT_SIZE", EVENT_SIZE as u64),
        ("RING_BYTES", 256 * 1024),
        ("DROPS_INDEX", DROPS_INDEX as u64),
        ("EADDRINUSE", EADDRINUSE as u64),
        ("EBUSY", EBUSY as u64),
        ("EINVAL", EINVAL as u64),
        ("HOLD_FUNCTION_LEN", HOLD_FUNCTION_LEN as u64),
        ("HOLDS_MAX", HOLDS_MAX as u64),
        ("HOLD_ENTRY_SIZE", HOLD_ENTRY_SIZE as u64),
        ("VERDICT_SWITCHED", verdict::SWITCHED as u64),
        ("VERDICT_RUNNING", verdict::RUNNING as u64),
        ("VERDICT_UNRELIABLE", verdict::UNRELIABLE as u64),
        ("VERDICT_SLEEPING", verdict::SLEEPING as u64),
        ("VERDICT_OTHER", verdict::OTHER as u64),
        ("VERDICT_COUNT", verdict::COUNT as u64),
        ("SWITCH_CHECK", switch::CHECK as u64),
        ("SWITCH_SELF", switch::SELF as u64),
        ("SWITCH_EXIT", switch::EXIT as u64),
        ("SWITCH_FORCED", switch::FORCED as u64),
        ("SWITCH_COUNT", switch::COUNT as u64),
        ("CLOSE_COUNTS", CLOSE_COUNTS as u64),
        ("CLOSES_MAX", CLOSES_MAX as u64),
        ("UPDATES_MAX", UPDATES_MAX as u64),
        ("OFFSET_TASK_PID", offset::TASK_PID as u64),
        ("OFFSET_KLP_PATCH_REPLACE", offset::KLP_PATCH_REPLACE as u64),
        ("OFFSET_TASK_PATCH_STATE", offset::TASK_PATCH_STATE as u64),
        ("OFFSET_COUNT", offset::COUNT as u64),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    assert_eq!(header(), want);
}
