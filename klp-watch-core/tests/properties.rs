//! Property tests for the parts of klp-watch that decide what to report: the sysfs and /proc parsers, the status
//! decision and its output, the blocking-task tracker and the agent's alert logic. Each property states what the
//! code's documentation promises, for inputs generated at random, so a change that breaks a promise fails here even
//! where no example test covers the case.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use klp_watch_core::{
    Record,
    agent::{self, AlertState, AlertTracker, Counters},
    status::{self, Finding, Inputs, Object, Patch, Severity},
    sysfs::{self, PatchState, Snapshot},
    tasks::{self, BlockTracker, Task},
};
use proptest::{collection, option, prelude::*};

// ---------------------------------------------------------------------------------------------------------------
// Generators

/// A module name, as the kernel allows for live patch modules.
fn name() -> impl Strategy<Value = String> {
    "[a-z_][a-z0-9_]{0,10}"
}

fn object() -> impl Strategy<Value = Object> {
    (name(), option::of(any::<bool>()), 0usize..4).prop_map(|(name, patched, functions)| Object {
        name,
        patched,
        functions,
        function_entries: (0..functions).map(|i| format!("f{i},1")).collect(),
    })
}

/// Patches with distinct names, sorted by name, as `read_patches` returns them.
fn patches() -> impl Strategy<Value = Vec<Patch>> {
    collection::btree_map(
        name(),
        (
            option::of(any::<bool>()),
            option::of(any::<bool>()),
            option::of(any::<bool>()),
            option::of(0u32..5),
            collection::btree_map(name(), object(), 0..3),
        ),
        0..5,
    )
    .prop_map(|m| {
        m.into_iter()
            .map(
                |(name, (enabled, transition, replace, stack_order, objects))| Patch {
                    name,
                    enabled,
                    transition,
                    replace,
                    stack_order,
                    objects: objects
                        .into_iter()
                        .map(|(oname, mut o)| {
                            o.name = oname;
                            o
                        })
                        .collect(),
                },
            )
            .collect()
    })
}

/// Everything `evaluate` needs, built so that the same case can be evaluated more than once.
#[derive(Clone, Debug)]
struct Case {
    patches: Result<Option<Vec<Patch>>, String>,
    modules: Vec<String>,
    since: BTreeMap<String, u64>,
    now: u64,
    stall_after: u64,
}

impl Case {
    fn inputs(&self) -> Inputs {
        Inputs {
            kernel: "test".to_string(),
            tainted_livepatch: Some(true),
            patches: self.patches.clone(),
            livepatch_modules: self.modules.clone(),
            transition_since: self.since.clone(),
            now: self.now,
            stall_after: self.stall_after,
        }
    }

    fn list(&self) -> Vec<Patch> {
        match &self.patches {
            Ok(Some(p)) => p.clone(),
            _ => Vec::new(),
        }
    }
}

fn case() -> impl Strategy<Value = Case> {
    let listed = prop_oneof![
        8 => patches().prop_map(|p| Ok(Some(p))),
        1 => Just(Ok(None)),
        1 => Just(Err("permission denied".to_string())),
    ];
    (
        listed,
        collection::btree_set(name(), 0..4),
        any::<bool>(),
        1_000u64..10_000,
        0u64..2_000,
        1u64..1_000,
    )
        .prop_flat_map(
            |(patches, extra_modules, reuse_names, now, back, stall_after)| {
                let names: Vec<String> = match &patches {
                    Ok(Some(p)) => p.iter().map(|p| p.name.clone()).collect(),
                    _ => Vec::new(),
                };
                // Some loaded modules have a patch directory, some do not.
                let mut modules: BTreeSet<String> = extra_modules;
                if reuse_names {
                    modules.extend(names.iter().take(2).cloned());
                }
                let in_transition: Vec<String> = match &patches {
                    Ok(Some(p)) => p
                        .iter()
                        .filter(|p| p.transition == Some(true))
                        .map(|p| p.name.clone())
                        .collect(),
                    _ => Vec::new(),
                };
                let n = in_transition.len();
                (
                    Just(patches),
                    Just(modules.into_iter().collect::<Vec<_>>()),
                    // Ages on both sides of the stall limit, and often exactly on it.
                    collection::vec(
                        option::of(prop_oneof![
                            Just(stall_after),
                            Just(stall_after - 1),
                            0..=back.min(now),
                        ]),
                        n,
                    ),
                    Just(in_transition),
                    Just(now),
                    Just(stall_after),
                )
            },
        )
        .prop_map(
            |(patches, modules, ages, in_transition, now, stall_after)| {
                let since = in_transition
                    .into_iter()
                    .zip(ages)
                    .filter_map(|(p, age)| age.map(|a| (p, now - a)))
                    .collect();
                Case {
                    patches,
                    modules,
                    since,
                    now,
                    stall_after,
                }
            },
        )
}

// ---------------------------------------------------------------------------------------------------------------
// The status decision

proptest! {
    /// The report's status is the worst finding, OK without findings, and the exit code is the status.
    #[test]
    fn status_is_the_worst_finding(c in case()) {
        let r = status::evaluate(c.inputs());
        let worst = r.findings.iter().map(|f| f.severity).max().unwrap_or(Severity::Ok);
        prop_assert_eq!(r.status, worst);
        prop_assert_eq!(r.status.exit_code(), r.status as i32);
        prop_assert!((0..=3).contains(&r.status.exit_code()));
    }

    /// A sysfs that cannot be read is UNKNOWN, whatever else is found.
    #[test]
    fn unreadable_is_unknown(c in case()) {
        let r = status::evaluate(c.inputs());
        let unreadable = c.patches.is_err();
        prop_assert_eq!(r.status == Severity::Unknown, unreadable);
        prop_assert_eq!(r.findings.iter().any(|f| f.code == "unreadable"), unreadable);
        prop_assert_eq!(r.livepatch_sysfs, !matches!(c.patches, Ok(None)));
    }

    /// Each patch gives exactly the finding its state calls for: in transition, a warning that becomes critical once
    /// it has been seen in transition for `stall_after` seconds; loaded but disabled, a warning; otherwise nothing.
    #[test]
    fn each_patch_gets_the_finding_its_state_calls_for(c in case()) {
        let r = status::evaluate(c.inputs());
        for p in c.list() {
            let mine: Vec<&Finding> = r
                .findings
                .iter()
                .filter(|f| f.patch.as_deref() == Some(p.name.as_str()) && f.code != "module-without-patch")
                .collect();
            if p.transition == Some(true) {
                prop_assert_eq!(mine.len(), 1, "{:?}", mine);
                let stalled = c.since.get(&p.name).is_some_and(|s| c.now - s >= c.stall_after);
                let (code, sev) = if stalled {
                    ("transition-stalled", Severity::Critical)
                } else {
                    ("in-transition", Severity::Warning)
                };
                prop_assert_eq!(mine[0].code, code);
                prop_assert_eq!(mine[0].severity, sev);
                let direction = if p.enabled == Some(false) { "unpatching" } else { "patching" };
                prop_assert!(mine[0].message.contains(direction), "{}", mine[0].message);
            } else if p.enabled == Some(false) {
                prop_assert_eq!(mine.len(), 1);
                prop_assert_eq!(mine[0].code, "disabled");
                prop_assert_eq!(mine[0].severity, Severity::Warning);
            } else {
                prop_assert!(mine.is_empty(), "{:?}", mine);
            }
        }
    }

    /// A loaded live patch module is reported exactly when no patch directory carries its name.
    #[test]
    fn module_without_patch_exactly_when_no_directory(c in case()) {
        let r = status::evaluate(c.inputs());
        let names: BTreeSet<String> = c.list().into_iter().map(|p| p.name).collect();
        let want: Vec<String> = c.modules.iter().filter(|m| !names.contains(*m)).cloned().collect();
        let got: Vec<String> = r
            .findings
            .iter()
            .filter(|f| f.code == "module-without-patch")
            .map(|f| f.patch.clone().unwrap_or_default())
            .collect();
        prop_assert_eq!(got, want);
        prop_assert!(r.findings.iter().all(|f| !f.hint.is_empty()));
    }

    /// Time only makes things worse: the same state seen later never has a better status.
    #[test]
    fn later_is_never_better(c in case(), later in 0u64..5_000) {
        let first = status::evaluate(c.inputs()).status;
        let mut c2 = c.clone();
        c2.now += later;
        prop_assert!(status::evaluate(c2.inputs()).status >= first);
    }

    /// The monitoring line names the status and carries counts that agree with the report.
    #[test]
    fn nagios_line_agrees_with_the_report(c in case()) {
        let r = status::evaluate(c.inputs());
        let line = r.nagios_line();
        let prefix = format!("LIVEPATCH {} - ", r.status.label());
        prop_assert!(line.starts_with(&prefix), "{}", line);
        let enabled = r.patches.iter().filter(|p| p.enabled == Some(true)).count();
        let transition = r.patches.iter().filter(|p| p.transition == Some(true)).count();
        let orphans = r.findings.iter().filter(|f| f.code == "module-without-patch").count();
        let perf = format!(
            " | patches={} enabled={enabled} transition={transition} orphan_modules={orphans}",
            r.patches.len()
        );
        prop_assert!(line.ends_with(&perf), "{}", line);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Prometheus text

/// One sample line of the text format: the metric name, its labels unescaped, and the value.
fn parse_sample(line: &str) -> Result<(String, BTreeMap<String, String>, f64), String> {
    let name_end = line.find(['{', ' ']).ok_or("no value")?;
    let name = &line[..name_end];
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(format!("bad name {name:?}"));
    }
    let mut labels = BTreeMap::new();
    let mut rest = &line[name_end..];
    if let Some(r) = rest.strip_prefix('{') {
        let mut chars = r.char_indices().peekable();
        let close;
        loop {
            let start = chars.peek().ok_or("unterminated labels")?.0;
            if r[start..].starts_with('}') {
                close = start;
                break;
            }
            let eq = r[start..].find("=\"").ok_or("no =\"")? + start;
            let key = r[start..eq].trim_start_matches(',').to_string();
            while chars.peek().is_some_and(|(i, _)| *i < eq + 2) {
                chars.next();
            }
            let mut value = String::new();
            loop {
                let (_, c) = chars.next().ok_or("unterminated value")?;
                match c {
                    '\\' => match chars.next().ok_or("dangling escape")?.1 {
                        '\\' => value.push('\\'),
                        '"' => value.push('"'),
                        'n' => value.push('\n'),
                        other => return Err(format!("bad escape \\{other}")),
                    },
                    '"' => break,
                    '\n' => return Err("raw newline in a value".into()),
                    c => value.push(c),
                }
            }
            labels.insert(key, value);
            if chars.peek().is_some_and(|(_, c)| *c == ',') {
                chars.next();
            }
        }
        rest = &r[close + 1..];
    }
    let value = rest.strip_prefix(' ').ok_or("no space before the value")?;
    let v: f64 = value.parse().map_err(|_| format!("bad value {value:?}"))?;
    Ok((name.to_string(), labels, v))
}

/// Names that need escaping in a label value.
fn awkward_name() -> impl Strategy<Value = String> {
    "[a-z\"\\\\\n {},=]{1,8}"
}

proptest! {
    /// Every sample parses, belongs to a family declared before it, and its labels give back the exact patch and
    /// object names, however awkward.
    #[test]
    fn prometheus_text_parses_and_round_trips_names(
        list in patches(),
        renames in collection::vec(awkward_name(), 0..5),
        modules in collection::vec(awkward_name(), 0..3),
    ) {
        let mut list = list;
        for (p, n) in list.iter_mut().zip(renames) {
            p.name = n;
        }
        list.sort_by(|a, b| a.name.cmp(&b.name));
        list.dedup_by(|a, b| a.name == b.name);
        let names: BTreeSet<String> = list.iter().map(|p| p.name.clone()).collect();
        let modules: Vec<String> = modules.into_iter().filter(|m| !names.contains(m)).collect::<BTreeSet<_>>().into_iter().collect();
        let r = status::evaluate(Inputs {
            kernel: "6.12.0 \"x\"\\".to_string(),
            tainted_livepatch: None,
            patches: Ok(Some(list.clone())),
            livepatch_modules: modules.clone(),
            transition_since: BTreeMap::new(),
            now: 1,
            stall_after: 600,
        });
        let text = r.prometheus();
        let mut declared = BTreeSet::new();
        let mut enabled = BTreeSet::new();
        let mut orphans = BTreeSet::new();
        // A label value may hold an escaped newline but never a raw one, so lines split cleanly.
        for line in text.lines() {
            if let Some(n) = line.strip_prefix("# TYPE ") {
                declared.insert(n.split(' ').next().unwrap().to_string());
                continue;
            }
            if line.starts_with('#') {
                continue;
            }
            let (name, labels, _) = parse_sample(line).map_err(|e| TestCaseError::fail(format!("{e}: {line:?}")))?;
            prop_assert!(declared.contains(&name), "{} before its TYPE", name);
            if name == "klp_watch_kernel_info" {
                prop_assert_eq!(labels.get("release").map(String::as_str), Some("6.12.0 \"x\"\\"));
            }
            if name == "klp_watch_patch_enabled" {
                enabled.insert(labels["patch"].clone());
            }
            if name == "klp_watch_module_without_patch" {
                orphans.insert(labels["module"].clone());
            }
        }
        let want: BTreeSet<String> = list.iter().filter(|p| p.enabled.is_some()).map(|p| p.name.clone()).collect();
        prop_assert_eq!(enabled, want);
        prop_assert_eq!(orphans, modules.into_iter().collect::<BTreeSet<_>>());
        prop_assert!(!text.contains("klp_watch_kernel_tainted_livepatch"), "no series for an unknown taint");
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Parsers that read the host

fn flag_text() -> impl Strategy<Value = String> {
    prop_oneof![
        "[01]",
        "[01][\n ]{0,2}",
        "[ \t]{0,2}[01]\n",
        "[x2-]{1,2}",
        Just(String::new())
    ]
}

fn expected_flag(s: &str) -> Option<bool> {
    match s.trim() {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

/// A sysfs patch as files: each attribute's text, or None when the kernel does not have it.
#[derive(Clone, Debug)]
struct SysPatch {
    enabled: Option<String>,
    transition: Option<String>,
    replace: Option<String>,
    stack_order: Option<String>,
    objects: BTreeMap<String, (Option<String>, usize)>,
}

fn sys_patch() -> impl Strategy<Value = SysPatch> {
    (
        option::of(flag_text()),
        option::of(flag_text()),
        option::of(flag_text()),
        option::of(prop_oneof!["[0-9]{1,3}\n", "x"]),
        // Object names never clash with a patch attribute file.
        collection::btree_map(
            "o_[a-z0-9]{0,6}",
            (option::of(flag_text()), 0usize..3),
            0..3,
        ),
    )
        .prop_map(
            |(enabled, transition, replace, stack_order, objects)| SysPatch {
                enabled,
                transition,
                replace,
                stack_order,
                objects,
            },
        )
}

fn write_opt(p: &Path, v: &Option<String>) {
    if let Some(v) = v {
        fs::write(p, v).unwrap();
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// `read_patches` gives back every patch, attribute and object exactly as the files say; an attribute the
    /// kernel lacks, or one with an unexpected value, is None. A patch without its `enabled` or `transition` file,
    /// which every kernel creates with the patch, is one being removed while it was read, and is left out.
    #[test]
    fn read_patches_matches_the_files(tree in collection::btree_map(name(), sys_patch(), 0..4)) {
        let d = tempfile::tempdir().unwrap();
        for (pname, sp) in &tree {
            let pd = d.path().join(pname);
            fs::create_dir_all(&pd).unwrap();
            write_opt(&pd.join("enabled"), &sp.enabled);
            write_opt(&pd.join("transition"), &sp.transition);
            write_opt(&pd.join("replace"), &sp.replace);
            write_opt(&pd.join("stack_order"), &sp.stack_order);
            for (oname, (patched, functions)) in &sp.objects {
                let od = pd.join(oname);
                fs::create_dir_all(&od).unwrap();
                write_opt(&od.join("patched"), patched);
                for i in 0..*functions {
                    fs::create_dir_all(od.join(format!("func{i},1"))).unwrap();
                }
            }
        }
        fs::write(d.path().join("not_a_patch"), "1\n").unwrap();
        let got = status::read_patches(d.path()).unwrap().unwrap();
        let want: Vec<Patch> = tree
            .iter()
            .filter(|(_, sp)| sp.enabled.is_some() && sp.transition.is_some())
            .map(|(pname, sp)| Patch {
                name: pname.clone(),
                enabled: sp.enabled.as_deref().and_then(expected_flag),
                transition: sp.transition.as_deref().and_then(expected_flag),
                replace: sp.replace.as_deref().and_then(expected_flag),
                stack_order: sp.stack_order.as_deref().and_then(|s| s.trim().parse().ok()),
                objects: sp
                    .objects
                    .iter()
                    .map(|(oname, (patched, functions))| Object {
                        name: oname.clone(),
                        patched: patched.as_deref().and_then(expected_flag),
                        functions: *functions,
                        function_entries: (0..*functions).map(|i| format!("func{i},1")).collect(),
                    })
                    .collect(),
            })
            .collect();
        prop_assert_eq!(got, want);
    }

    /// The agent's own reading of sysfs keeps the trimmed text of `enabled` and `transition`.
    #[test]
    fn sysfs_read_matches_the_files(tree in collection::btree_map(name(), (flag_text(), flag_text()), 0..4)) {
        let d = tempfile::tempdir().unwrap();
        for (pname, (e, t)) in &tree {
            let pd = d.path().join(pname);
            fs::create_dir_all(&pd).unwrap();
            fs::write(pd.join("enabled"), e).unwrap();
            fs::write(pd.join("transition"), t).unwrap();
        }
        let got = sysfs::read(d.path()).unwrap();
        let want: Snapshot = tree
            .iter()
            .map(|(n, (e, t))| (n.clone(), PatchState { enabled: e.trim().to_string(), transition: t.trim().to_string() }))
            .collect();
        prop_assert_eq!(got, want);
    }

    /// Live patch modules are exactly the loaded modules whose taint holds K, in name order.
    #[test]
    fn livepatch_modules_are_the_k_tainted(mods in collection::btree_map(name(), "[OEKPG]{0,4}", 0..6)) {
        let d = tempfile::tempdir().unwrap();
        for (m, taint) in &mods {
            fs::create_dir_all(d.path().join(m)).unwrap();
            fs::write(d.path().join(m).join("taint"), format!("{taint}\n")).unwrap();
        }
        let want: Vec<String> = mods.iter().filter(|(_, t)| t.contains('K')).map(|(m, _)| m.clone()).collect();
        prop_assert_eq!(status::livepatch_modules(d.path()), want);
    }

    /// The transition clock survives a save and a load unchanged, whatever the patch names.
    #[test]
    fn state_round_trips(m in collection::btree_map("\\PC{0,12}", any::<u64>(), 0..6)) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("run/state.json");
        status::save_state(&p, &m).unwrap();
        prop_assert_eq!(status::load_state(&p), m);
    }

    /// Every thread with a patch state of 0 or 1 is found, in pid and tid order; any other state is skipped.
    #[test]
    fn scan_finds_every_switching_thread(
        threads in collection::btree_map((1u32..400, 0u32..3), ("0|1|-1|x|", "[a-z]{1,6}", collection::vec("[a-z_]{1,8}", 0..3)), 0..10)
    ) {
        let d = tempfile::tempdir().unwrap();
        let mut want = Vec::new();
        for ((pid, extra), (state, comm, frames)) in &threads {
            let tid = pid * 10 + extra;
            let t = d.path().join(pid.to_string()).join("task").join(tid.to_string());
            fs::create_dir_all(&t).unwrap();
            fs::write(t.join("patch_state"), format!("{state}\n")).unwrap();
            fs::write(t.join("comm"), format!("{comm}\n")).unwrap();
            fs::write(t.join("wchan"), "do_nanosleep").unwrap();
            let stack: String = frames.iter().map(|f| format!("[<0>] {f}+0x1c/0x40\n")).collect();
            fs::write(t.join("stack"), stack).unwrap();
            if let Ok(s) = state.parse::<i64>() && s >= 0 {
                want.push(Task {
                    pid: *pid,
                    tid,
                    comm: comm.clone(),
                    patch_state: s,
                    wchan: "do_nanosleep".to_string(),
                    stack: Some(frames.iter().map(|f| format!("{f}+0x1c/0x40")).collect()),
                    ..Default::default()
                });
            }
        }
        fs::create_dir_all(d.path().join("self")).unwrap();
        want.sort_by_key(|t| (t.pid, t.tid));
        prop_assert_eq!(tasks::scan(d.path(), true), want);
    }

    /// The live patch taint is bit 15 of the kernel taint, and anything that is not a number is unknown.
    #[test]
    fn taint_is_bit_15(v in any::<u64>(), junk in "[a-z ]{1,4}") {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("tainted");
        fs::write(&p, format!("{v}\n")).unwrap();
        prop_assert_eq!(status::tainted_livepatch(&p), Some(v & (1 << 15) != 0));
        fs::write(&p, &junk).unwrap();
        prop_assert_eq!(status::tainted_livepatch(&p), None);
    }
}

proptest! {
    /// The first sighting of each patch in transition is kept; patches no longer in transition drop out. The
    /// earlier clock holds some of the listed patches (seen before or not) and some patches no longer listed.
    #[test]
    fn transition_since_keeps_first_sightings(
        (list, previous) in patches()
            .prop_flat_map(|list| {
                let n = list.len();
                (Just(list), collection::vec(option::of(0u64..100), n), collection::btree_map(name(), 0u64..100, 0..3))
            })
            .prop_map(|(list, seen, mut previous)| {
                for (p, s) in list.iter().zip(seen) {
                    match s {
                        Some(t) => { previous.insert(p.name.clone(), t); }
                        None => { previous.remove(&p.name); }
                    }
                }
                (list, previous)
            }),
        now in 100u64..200,
    ) {
        let got = status::transition_since(&previous, &list, now);
        let in_transition: BTreeSet<&String> =
            list.iter().filter(|p| p.transition == Some(true)).map(|p| &p.name).collect();
        prop_assert_eq!(got.keys().collect::<BTreeSet<_>>(), in_transition);
        for (name, since) in &got {
            match previous.get(name) {
                Some(first) => prop_assert_eq!(since, first, "{} was seen before", name),
                None => prop_assert_eq!(*since, now, "{} is new", name),
            }
        }
    }

    /// Applying the changes `diff` reports to the old snapshot gives the new one, and a snapshot has no changes
    /// against itself.
    #[test]
    fn sysfs_diff_applies(
        old in collection::btree_map(name(), ("[01]", "[01]"), 0..5),
        new in collection::btree_map(name(), ("[01]", "[01]"), 0..5),
    ) {
        let snap = |m: BTreeMap<String, (String, String)>| -> Snapshot {
            m.into_iter().map(|(n, (e, t))| (n, PatchState { enabled: e, transition: t })).collect()
        };
        let (old, new) = (snap(old), snap(new));
        let mut applied = old.clone();
        for (name, state) in sysfs::diff(&old, &new) {
            match state {
                Some(s) => { applied.insert(name, s); }
                None => { applied.remove(&name); }
            }
        }
        prop_assert_eq!(&applied, &new);
        prop_assert!(sysfs::diff(&new, &new).is_empty());
    }

    /// The blocking tasks are the tasks not yet in the target state, in their original order.
    #[test]
    fn blocking_is_the_tasks_off_target(states in collection::vec(0i64..2, 0..12), target in 0i64..2) {
        let list: Vec<Task> = states
            .iter()
            .enumerate()
            .map(|(i, s)| Task { pid: i as u32, tid: i as u32, comm: String::new(), patch_state: *s, wchan: "0".into(), stack: None, ..Default::default() })
            .collect();
        let want: Vec<u32> = list.iter().filter(|t| t.patch_state != target).map(|t| t.tid).collect();
        let got: Vec<u32> = tasks::blocking(list, target).iter().map(|t| t.tid).collect();
        prop_assert_eq!(got, want);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The blocking-task tracker, against a model written from its documentation:
// "nothing is reported until the transition has run for `grace_ns`. After that a report is due whenever the set of
// blocking threads changes, and once more, with an empty list, when a transition that had blockers ends."

#[derive(Clone, Debug)]
struct Poll {
    advance_ns: u64,
    transition: Option<(u8, i64)>,
    blockers: BTreeSet<u32>,
}

fn polls() -> impl Strategy<Value = Vec<Poll>> {
    collection::vec(
        (
            // Whole and half seconds often, so a transition's age lands exactly on the grace period.
            prop_oneof![
                Just(500_000_000u64),
                Just(1_000_000_000u64),
                0u64..3_000_000_000,
            ],
            option::weighted(0.8, (0u8..2, 0i64..2)),
            collection::btree_set(1u32..6, 0..3),
        )
            .prop_map(|(advance_ns, transition, blockers)| Poll {
                advance_ns,
                transition,
                blockers,
            }),
        1..30,
    )
}

/// The documented behaviour. A report is (patch, target, blocking tids).
#[derive(Default)]
struct Model {
    current: Option<((u8, i64), u64)>,
    reported: Option<((u8, i64), Vec<u32>)>,
}

impl Model {
    fn poll(&mut self, now: u64, grace: u64, p: &Poll) -> Option<((u8, i64), Vec<u32>)> {
        let ended = match (&self.current, p.transition) {
            (Some((k, _)), Some(t)) => *k != t,
            (Some(_), None) => true,
            (None, _) => false,
        };
        let mut out = None;
        if ended {
            self.current = None;
            if let Some((k, tids)) = self.reported.take()
                && !tids.is_empty()
            {
                out = Some((k, Vec::new()));
            }
        }
        let Some(t) = p.transition else {
            return out;
        };
        let started = match self.current {
            Some((k, s)) if k == t => s,
            _ => {
                self.current = Some((t, now));
                now
            }
        };
        if now - started < grace || out.is_some() {
            return out;
        }
        let tids: Vec<u32> = p.blockers.iter().copied().collect();
        let previous = self
            .reported
            .as_ref()
            .filter(|(k, _)| *k == t)
            .map(|(_, v)| v.clone());
        if previous.as_ref() == Some(&tids) || (previous.is_none() && tids.is_empty()) {
            return None;
        }
        self.reported = Some((t, tids.clone()));
        Some((t, tids))
    }
}

fn task(tid: u32, state: i64) -> Task {
    Task {
        pid: tid,
        tid,
        comm: format!("t{tid}"),
        patch_state: state,
        wchan: "0".into(),
        stack: None,
        ..Default::default()
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn block_tracker_follows_its_documentation(seq in polls(), grace_s in 1u64..4) {
        let grace = grace_s * 1_000_000_000;
        let mut tracker = BlockTracker::new(grace);
        let mut model = Model::default();
        let mut now = 0u64;
        let names = ["patch_a", "patch_b"];
        for (i, p) in seq.iter().enumerate() {
            now += p.advance_ns;
            let transition = p.transition.map(|(n, t)| (names[n as usize], t));
            // Blocking threads are off target; every other thread already switched.
            let scan = || {
                let target = p.transition.map_or(1, |(_, t)| t);
                (1u32..6)
                    .map(|tid| task(tid, if p.blockers.contains(&tid) { 1 - target } else { target }))
                    .collect::<Vec<_>>()
            };
            let got = tracker
                .poll(now, transition, scan)
                .map(|r| {
                    let n = names.iter().position(|x| *x == r.patch).unwrap() as u8;
                    ((n, r.target_state), r.tasks.iter().map(|t| t.tid).collect::<Vec<_>>())
                });
            let want = model.poll(now, grace, p);
            prop_assert_eq!(got, want, "poll {} of {:?}", i, seq);
        }
    }

    /// No scan of /proc while the transition is younger than the grace period.
    #[test]
    fn block_tracker_never_scans_inside_the_grace_period(seq in polls(), grace_s in 1u64..4) {
        let grace = grace_s * 1_000_000_000;
        let mut tracker = BlockTracker::new(grace);
        let mut now = 0u64;
        let mut started: Option<((u8, i64), u64)> = None;
        for p in &seq {
            now += p.advance_ns;
            started = match (started, p.transition) {
                (Some((k, s)), Some(t)) if k == t => Some((k, s)),
                (_, Some(t)) => Some((t, now)),
                (_, None) => None,
            };
            let young = started.is_some_and(|(_, s)| now - s < grace);
            let mut scanned = false;
            let transition = p.transition.map(|(n, t)| (["a", "b"][n as usize], t));
            tracker.poll(now, transition, || {
                scanned = true;
                Vec::new()
            });
            prop_assert!(!(young && scanned), "scanned {} ns into a transition", now - started.unwrap().1);
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The agent's alerts and counters

fn finding_set() -> impl Strategy<Value = Vec<Finding>> {
    let code = prop_oneof![
        Just("in-transition"),
        Just("transition-stalled"),
        Just("disabled"),
        Just("module-without-patch"),
    ];
    let sev = prop_oneof![Just(Severity::Warning), Just(Severity::Critical)];
    collection::btree_map((code, 0u8..3), (sev, 0u32..100), 0..5).prop_map(|m| {
        m.into_iter()
            .map(|((code, p), (severity, secs))| Finding {
                severity,
                code,
                patch: Some(format!("p{p}")),
                message: format!("{code} for {secs} s"),
                hint: status::hint(code),
            })
            .collect()
    })
}

proptest! {
    /// Between two rounds, a condition fires when it is new or its severity changed, resolves when it is gone,
    /// and says nothing when only its message changed.
    #[test]
    fn alert_tracker_reports_each_change_once(rounds in collection::vec(finding_set(), 1..12)) {
        let mut tracker = AlertTracker::new();
        let mut active: BTreeMap<(String, String), Severity> = BTreeMap::new();
        for (i, round) in rounds.iter().enumerate() {
            let out = tracker.update(round, i as u64);
            let now: BTreeMap<(String, String), Severity> = round
                .iter()
                .map(|f| ((f.code.to_string(), f.patch.clone().unwrap()), f.severity))
                .collect();
            let mut want_firing: Vec<(String, String, Severity)> = now
                .iter()
                .filter(|(k, s)| active.get(*k) != Some(*s))
                .map(|((c, p), s)| (c.clone(), p.clone(), *s))
                .collect();
            let mut want_resolved: Vec<(String, String, Severity)> = active
                .iter()
                .filter(|(k, _)| !now.contains_key(*k))
                .map(|((c, p), s)| (c.clone(), p.clone(), *s))
                .collect();
            let mut firing = Vec::new();
            let mut resolved = Vec::new();
            for r in &out {
                let Record::Alert { code, patch, severity, state, message, hint, .. } = r else {
                    return Err(TestCaseError::fail(format!("not an alert: {r:?}")));
                };
                let key = (code.clone(), patch.clone().unwrap(), *severity);
                match state {
                    AlertState::Firing => {
                        prop_assert!(hint.is_some());
                        firing.push(key);
                    }
                    AlertState::Resolved => {
                        prop_assert!(message.starts_with("resolved: "));
                        resolved.push(key);
                    }
                    AlertState::Event => return Err(TestCaseError::fail("an event from the status tracker")),
                }
            }
            for v in [&mut firing, &mut resolved, &mut want_firing, &mut want_resolved] {
                v.sort();
            }
            prop_assert_eq!(firing, want_firing, "round {}", i);
            prop_assert_eq!(resolved, want_resolved, "round {}", i);
            active = now;
        }
    }
}

fn klp_record() -> impl Strategy<Value = Record> {
    let function = prop_oneof![
        Just("klp_enable_patch"),
        Just("klp_force_transition"),
        Just("klp_complete_transition"),
        Just("klp_try_complete_transition"),
        Just("klp_init_transition"),
    ];
    (
        function,
        option::of(prop_oneof![Just(0i64), -30i64..0, 1i64..3]),
    )
        .prop_map(|(f, ret)| Record::Klp {
            function: f.to_string(),
            ts_ns: 1,
            wall_ns: 2,
            pid: 3,
            tid: 3,
            comm: "insmod".into(),
            target: None,
            ret,
            replace: None,
            checks: None,
        })
}

proptest! {
    /// The counters equal what the kernel events say, and the agent's event alerts are exactly the failed enables
    /// and forced transitions.
    #[test]
    fn counters_and_event_alerts_follow_the_events(events in collection::vec(klp_record(), 0..40)) {
        let mut c = Counters::default();
        let mut by_function: BTreeMap<String, u64> = BTreeMap::new();
        let (mut failures, mut forced, mut alerts) = (0u64, 0u64, 0usize);
        for r in &events {
            c.count(r);
            let Record::Klp { function, ret, .. } = r else { unreachable!() };
            *by_function.entry(function.clone()).or_default() += 1;
            let failed = function == "klp_enable_patch" && ret.is_some_and(|v| v != 0);
            let force = function == "klp_force_transition";
            failures += u64::from(failed);
            forced += u64::from(force);
            let a = agent::event_alert(r, 9);
            prop_assert_eq!(a.is_some(), failed || force);
            if let Some(a) = a {
                alerts += 1;
                let Record::Alert { code, severity, state, .. } = &a else { unreachable!() };
                prop_assert_eq!(*state, AlertState::Event);
                if failed {
                    prop_assert_eq!((code.as_str(), *severity), ("enable-failed", Severity::Critical));
                } else {
                    prop_assert_eq!((code.as_str(), *severity), ("transition-forced", Severity::Warning));
                }
                c.count(&a);
            }
        }
        prop_assert_eq!(&c.kernel_events, &by_function);
        prop_assert_eq!(c.enable_failures, failures);
        prop_assert_eq!(c.transitions_forced, forced);
        prop_assert_eq!(c.alerts.values().sum::<u64>() as usize, alerts);
        let text = c.prometheus("poll");
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            parse_sample(line).map_err(|e| TestCaseError::fail(format!("{e}: {line:?}")))?;
        }
    }

    /// Every record has a journald priority from 0 to 7; a resolution is always a notice.
    #[test]
    fn priorities_are_in_range(r in klp_record(), sev in prop_oneof![Just(Severity::Ok), Just(Severity::Warning), Just(Severity::Critical), Just(Severity::Unknown)]) {
        prop_assert!(agent::record_priority(&r) <= 7);
        prop_assert_eq!(agent::alert_priority(sev, AlertState::Resolved), agent::prio::NOTICE);
    }
}
