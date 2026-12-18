//! One-shot live patch status for `klp-watch status`: reads `/sys/kernel/livepatch`, `/sys/module` and
//! `/proc/sys/kernel/tainted`. Needs no eBPF and no root, so it runs from cron, a monitoring agent's
//! check command or a node exporter textfile job.
//!
//! The result has a severity with the exit codes monitoring checks use (0 OK, 1 WARNING, 2 CRITICAL,
//! 3 UNKNOWN), a list of findings, and the state of every patch.

use std::{collections::BTreeMap, fs, path::Path};

use serde::{Deserialize, Serialize};

/// Severity of a finding and of the whole report, ordered so that the worst wins.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Ok = 0,
    Warning = 1,
    Critical = 2,
    Unknown = 3,
}

impl Severity {
    pub fn exit_code(self) -> i32 {
        self as i32
    }

    pub fn label(self) -> &'static str {
        match self {
            Severity::Ok => "OK",
            Severity::Warning => "WARNING",
            Severity::Critical => "CRITICAL",
            Severity::Unknown => "UNKNOWN",
        }
    }
}

/// One object a patch changes: `vmlinux` or a module.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Object {
    pub name: String,
    /// `patched` exists from Linux 6.1; None before.
    pub patched: Option<bool>,
    /// Number of `<function>,<sympos>` entries under the object.
    pub functions: usize,
    /// The `<function>,<sympos>` entries themselves, sorted.
    pub function_entries: Vec<String>,
}

/// One patch under `/sys/kernel/livepatch`. Attributes the kernel does not have are None, never false.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Patch {
    pub name: String,
    pub enabled: Option<bool>,
    pub transition: Option<bool>,
    /// `replace` exists from Linux 6.11.
    pub replace: Option<bool>,
    /// `stack_order` exists from Linux 6.14.
    pub stack_order: Option<u32>,
    pub objects: Vec<Object>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub severity: Severity,
    /// Stable identifier for alert rules: in-transition, transition-stalled, disabled,
    /// module-without-patch, unreadable, state-unwritable.
    pub code: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub patch: Option<String>,
    pub message: String,
    /// What an operator can do about it, in one or two sentences.
    pub hint: &'static str,
}

/// The advice for a finding or alert code. Conservative on purpose: it points at evidence to gather and mentions
/// forcing a transition only as a last resort.
pub fn hint(code: &str) -> &'static str {
    match code {
        "in-transition" => {
            "Usually finishes in seconds. If it does not, run `klp-watch --stacks` to see which tasks hold it up."
        }
        "transition-stalled" => {
            "Run `klp-watch --stacks` to see which tasks hold it up and where they sleep; the kernel keeps retrying. \
             Forcing the transition skips the consistency check and is a last resort."
        }
        "disabled" => "The patch is loaded but not active: enable it again or unload it.",
        "module-without-patch" => {
            "If a newer cumulative patch replaced it, unload it with rmmod; otherwise find out why it was \
             disabled, because its fixes are not in effect."
        }
        "unreadable" => "Check that this user can read /sys/kernel/livepatch.",
        "state-unwritable" => {
            "Give this user a writable state file: create its folder at boot (for example the tmpfiles.d line \
             `d /run/klp-watch 0755 nagios nagios -`), or pass `--state FILE` with a path it can write. \
             `--no-state` accepts that a stalled transition is only a warning."
        }
        "enable-failed" => {
            "The fixes it carries are not applied. Check the kernel log (dmesg) for the patch name and the reason; \
             a return of -16 (EBUSY) leaves no line there and means another transition was running: load it again \
             once that one completes. See docs/alerts.md."
        }
        "transition-forced" => {
            "Confirm that the force was intended. A forced patch's module cannot be unloaded until the next reboot."
        }
        "ebpf-unavailable" => {
            "Run as root on a kernel with BTF where kprobes are allowed (kernel lockdown in confidentiality mode \
             blocks them); status alerts still work."
        }
        "trampoline-on-stack" => {
            "Find the fexit or fmod_ret program with `bpftool link` and detach it while live patches are applied. \
             See docs/alerts.md."
        }
        _ => "",
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Report {
    pub schema: u32,
    pub status: Severity,
    pub kernel: String,
    /// Kernel taint bit 15 (K): a live patch was applied since boot. Sticky until reboot.
    pub tainted_livepatch: Option<bool>,
    /// False when `/sys/kernel/livepatch` does not exist: the kernel has no live patch support (the directory is created at
    /// boot whenever CONFIG_LIVEPATCH is set).
    pub livepatch_sysfs: bool,
    pub patches: Vec<Patch>,
    /// Modules whose `/sys/module/<name>/taint` holds K, that is live patch modules, loaded now.
    pub livepatch_modules: Vec<String>,
    pub findings: Vec<Finding>,
    /// Seconds each patch now in transition has been seen in transition (needs the state file).
    pub transition_seconds: BTreeMap<String, u64>,
    /// When the report was made, seconds since the epoch.
    pub time: u64,
}

fn flag(p: &Path) -> Option<bool> {
    match fs::read_to_string(p).ok()?.trim() {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

fn number(p: &Path) -> Option<u32> {
    fs::read_to_string(p).ok()?.trim().parse().ok()
}

fn subdirs(p: &Path) -> Vec<(String, std::path::PathBuf)> {
    let mut v: Vec<_> = fs::read_dir(p)
        .map(|d| {
            d.flatten()
                .filter(|e| e.path().is_dir())
                .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// Every patch under `root` (normally `/sys/kernel/livepatch`), sorted by name. Err when the directory
/// exists but cannot be read; Ok(None) when it does not exist.
pub fn read_patches(root: &Path) -> Result<Option<Vec<Patch>>, String> {
    read_patches_with(root, |_| {})
}

/// [`read_patches`], calling `after_flags` with each patch's directory once its flags are read and before its
/// functions are (tests use it to change sysfs between the two reads).
fn read_patches_with(
    root: &Path,
    mut after_flags: impl FnMut(&Path),
) -> Result<Option<Vec<Patch>>, String> {
    if !root.exists() {
        return Ok(None);
    }
    fs::read_dir(root).map_err(|e| format!("{}: {e}", root.display()))?;
    let mut out = Vec::new();
    for (name, dir) in subdirs(root) {
        // The flags first. When a cumulative patch's transition ends, the kernel discards the patch's no-op functions
        // (named like the functions they return to original code) before it clears its transition flag
        // (klp_complete_transition). Read in this order, a patch whose flag reads 0 has lost its no-ops, and functions
        // read with the no-ops still there belong to a patch read as in transition. The other order could see the
        // patch settled with its no-ops, and a replacement read that way returned nothing.
        let (enabled, transition) = (flag(&dir.join("enabled")), flag(&dir.join("transition")));
        after_flags(&dir);
        let objects = subdirs(&dir)
            .into_iter()
            .map(|(oname, odir)| {
                let function_entries: Vec<String> =
                    subdirs(&odir).into_iter().map(|(f, _)| f).collect();
                Object {
                    name: oname,
                    patched: flag(&odir.join("patched")),
                    functions: function_entries.len(),
                    function_entries,
                }
            })
            .collect();
        // A patch removed while it is being read has lost its attributes (the kernel creates and removes them with
        // the directory). It is left out, so the report never shows a patch that is gone with unknown attributes.
        let gone = !(dir.join("enabled").exists() && dir.join("transition").exists());
        if (enabled.is_none() || transition.is_none()) && gone {
            continue;
        }
        out.push(Patch {
            name,
            enabled,
            transition,
            replace: flag(&dir.join("replace")),
            stack_order: number(&dir.join("stack_order")),
            objects,
        });
    }
    Ok(Some(out))
}

/// Loaded modules that carry taint K (live patch modules), from `root` (normally `/sys/module`). A module still
/// loading or unloading is left out: its `initstate` reads "coming" or "going". The kernel sets taint K and creates
/// `/sys/module/<name>` before the module's init runs, and a live patch module creates its patch directory from that
/// init (klp_enable_patch), so a module caught while "coming" has no patch directory yet without having lost one.
/// Where `initstate` cannot be read, the module counts as loaded, as before.
pub fn livepatch_modules(root: &Path) -> Vec<String> {
    subdirs(root)
        .into_iter()
        .filter(|(_, dir)| {
            fs::read_to_string(dir.join("taint"))
                .map(|t| t.contains('K'))
                .unwrap_or(false)
        })
        .filter(|(_, dir)| {
            fs::read_to_string(dir.join("initstate"))
                .map(|s| s.trim() == "live")
                .unwrap_or(true)
        })
        .map(|(name, _)| name)
        .collect()
}

/// The functions `old` changes that `new` does not, as `<object>/<function>,<sympos>`, sorted: when the cumulative
/// patch `new` replaces `old`, the kernel returns these to their original code.
pub fn returned(old: &Patch, new: &Patch) -> Vec<String> {
    let mut out = Vec::new();
    for o in &old.objects {
        let kept = new.objects.iter().find(|n| n.name == o.name);
        for f in &o.function_entries {
            if !kept.is_some_and(|n| n.function_entries.contains(f)) {
                out.push(format!("{}/{f}", o.name));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// The state of a patch seen before as `old` and now as `new`. The kernel removes a freed patch's object directories
/// before its own, so a round that reads in between finds it with fewer functions: keep those of the round before.
/// A patch in transition may lose functions for good (a cumulative patch's no-ops, discarded when it ends). So may a
/// patch read before its transition began and enabled now: the whole transition, no-ops discarded, fell between the
/// two rounds. A patch being freed is never enabled again, so the rule above still holds for it.
fn settled(old: &Patch, new: &Patch) -> Patch {
    let entries = |p: &Patch| {
        p.objects
            .iter()
            .map(|o| o.function_entries.len())
            .sum::<usize>()
    };
    let enabled_since = old.enabled != Some(true) && new.enabled == Some(true);
    if old.transition != Some(true) && !enabled_since && entries(new) < entries(old) {
        Patch {
            objects: old.objects.clone(),
            ..new.clone()
        }
    } else {
        new.clone()
    }
}

/// The patches the agent saw in earlier status rounds, to tell which ones a cumulative patch replaced.
///
/// The kernel removes a replaced patch from sysfs once the cumulative patch's transition completes. A patch that
/// leaves sysfs is taken as replaced by a cumulative patch still present that is newer than it: first seen in a later
/// round, or in the same round while in transition.
///
/// Whether a patch is cumulative comes from its `replace` attribute (Linux 6.11 and later) or, on any kernel, from
/// the eBPF probe on `klp_enable_patch`, which reads the patch's `replace` flag (`event`). The kernel enables one
/// patch at a time and creates its sysfs directory inside that call, so the flag of each successful enable belongs
/// to the next patch that appears without the attribute. When patches and flags cannot be paired one to one, or
/// differ, no flag is given; a patch gone while a newer patch's flag is still awaited waits a few rounds for it.
/// With neither source nothing is reported; the function entries in `klp-watch status --json` still let two patches
/// be compared.
#[derive(Clone, Debug, Default)]
pub struct ReplaceWatch {
    round: u64,
    /// Each patch present at the last round: the round it was first seen in, whether it was in transition then, and
    /// its last state.
    seen: BTreeMap<String, (u64, bool, Patch)>,
    /// `klp_enable_patch` calls not yet returned, by thread: the flag read at entry.
    entering: BTreeMap<u32, Option<bool>>,
    /// Successful enables not yet paired with a patch: the round of the return, and the flag.
    enabled: Vec<(u64, Option<bool>)>,
    /// Present patches first seen without a `replace` attribute and not yet paired with an enable, and that round.
    unpaired: BTreeMap<String, u64>,
    /// Flags the enable probe gave present patches.
    flags: BTreeMap<String, bool>,
    /// Patches gone while a newer patch's flag was awaited: the round each was first seen in, the patch, and the
    /// round it left.
    waiting: Vec<(u64, Patch, u64)>,
}

/// Rounds an enable, a patch or a gone patch waits to be paired before it is given up.
const PAIR_ROUNDS: u64 = 5;

impl ReplaceWatch {
    /// Take a record of the eBPF probes: the entry and return of `klp_enable_patch` give each successful enable's
    /// flag. Every other record is ignored.
    pub fn event(&mut self, r: &crate::record::Record) {
        let crate::record::Record::Klp {
            function,
            tid,
            ret,
            replace,
            ..
        } = r
        else {
            return;
        };
        if function != "klp_enable_patch" {
            return;
        }
        match ret {
            None => {
                self.entering.insert(*tid, *replace);
            }
            Some(0) => {
                if let Some(flag) = self.entering.remove(tid) {
                    self.enabled.push((self.round, flag));
                }
            }
            Some(_) => {
                self.entering.remove(tid);
            }
        }
    }

    /// Pair new patches without the attribute with the flags of successful enables, when that is unambiguous.
    fn pair(&mut self, now: &[Patch]) {
        let round = self.round;
        let present = |name: &str| now.iter().any(|p| p.name == name);
        self.unpaired
            .retain(|name, r| present(name) && round - *r <= PAIR_ROUNDS);
        self.flags.retain(|name, _| present(name));
        self.enabled.retain(|(r, _)| round - *r <= PAIR_ROUNDS);
        // Where sysfs shows the attribute it is the answer, and the flags are not needed.
        if now.iter().any(|p| p.replace.is_some()) {
            self.enabled.clear();
            self.unpaired.clear();
            return;
        }
        if self.unpaired.is_empty() || self.enabled.is_empty() {
            return;
        }
        let first = self.enabled[0].1;
        let same = self.enabled.iter().all(|(_, f)| *f == first);
        if self.unpaired.len() == self.enabled.len() && (self.enabled.len() == 1 || same) {
            for name in std::mem::take(&mut self.unpaired).into_keys() {
                if let Some(f) = first {
                    self.flags.insert(name, f);
                }
            }
            self.enabled.clear();
        } else if self.unpaired.len() == self.enabled.len() {
            // As many of each but different flags: which is which cannot be told.
            self.unpaired.clear();
            self.enabled.clear();
        }
    }

    /// Take one round's patches; returns a `replaced` record for each cumulative patch that replaced patches since
    /// the last round.
    pub fn update(&mut self, now: &[Patch], wall_ns: u64) -> Vec<crate::record::Record> {
        self.round += 1;
        let round = self.round;
        let mut next = BTreeMap::new();
        for p in now {
            let (first, in_transition, p) = match self.seen.get(&p.name) {
                Some((first, t, old)) => (*first, *t, settled(old, p)),
                None => {
                    if p.replace.is_none() {
                        self.unpaired.insert(p.name.clone(), round);
                    }
                    (round, p.transition == Some(true), p.clone())
                }
            };
            next.insert(p.name.clone(), (first, in_transition, p));
        }
        self.pair(now);
        let mut gone: Vec<(u64, Patch)> = self
            .seen
            .iter()
            .filter(|(name, _)| !next.contains_key(*name))
            .map(|(_, (first, _, p))| (*first, p.clone()))
            .collect();
        let mut left: BTreeMap<String, u64> =
            gone.iter().map(|(_, p)| (p.name.clone(), round)).collect();
        for (first, p, r) in std::mem::take(&mut self.waiting) {
            if !next.contains_key(&p.name) && !left.contains_key(&p.name) {
                left.insert(p.name.clone(), r);
                gone.push((first, p));
            }
        }
        // The newest cumulative patch first, so a patch gone is given to the one that replaced it last.
        let mut cumulative: Vec<&(u64, bool, Patch)> = next
            .values()
            .filter(|(_, _, p)| {
                p.replace.or_else(|| self.flags.get(&p.name).copied()) == Some(true)
            })
            .collect();
        cumulative.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.2.name.cmp(&b.2.name)));
        let newer = |first: u64, in_transition: bool, g_first: u64| {
            first > g_first || (first == g_first && in_transition)
        };
        let mut out = Vec::new();
        let mut held = Vec::new();
        for (first, in_transition, p) in cumulative {
            let (replaced, rest): (Vec<_>, Vec<_>) = gone
                .into_iter()
                .partition(|(g_first, _)| newer(*first, *in_transition, *g_first));
            gone = rest;
            // The replaced patches leave sysfs only after this patch's transition ends: a round that read it still
            // in transition and them gone read it before that, with the no-op functions the kernel then discards.
            // Those wait one round; a patch still in transition then is reported as it is.
            let (wait, replaced): (Vec<_>, Vec<_>) = replaced.into_iter().partition(|(_, g)| {
                p.transition == Some(true) && left.get(&g.name) == Some(&round)
            });
            held.extend(wait);
            if replaced.is_empty() {
                continue;
            }
            let mut returned_fns: Vec<String> =
                replaced.iter().flat_map(|(_, g)| returned(g, p)).collect();
            returned_fns.sort();
            returned_fns.dedup();
            out.push(crate::record::Record::Replaced {
                wall_ns,
                patch: p.name.clone(),
                replaced: replaced.into_iter().map(|(_, g)| g.name).collect(),
                returned: returned_fns,
            });
        }
        // A patch gone with no cumulative patch to give it to waits while a newer patch's flag is awaited.
        for (g_first, g) in gone {
            let r = left.get(&g.name).copied().unwrap_or(round);
            let awaited = next.iter().any(|(name, (first, in_transition, _))| {
                self.unpaired.contains_key(name) && newer(*first, *in_transition, g_first)
            });
            if awaited && round - r < PAIR_ROUNDS {
                self.waiting.push((g_first, g, r));
            }
        }
        for (g_first, g) in held {
            let r = left.get(&g.name).copied().unwrap_or(round);
            if round - r < PAIR_ROUNDS {
                self.waiting.push((g_first, g, r));
            }
        }
        self.seen = next;
        out
    }
}

/// Kernel taint bit 15 from `/proc/sys/kernel/tainted`.
pub fn tainted_livepatch(path: &Path) -> Option<bool> {
    let v: u64 = fs::read_to_string(path).ok()?.trim().parse().ok()?;
    Some(v & (1 << 15) != 0)
}

/// When each patch now in transition was first seen in transition (seconds since the epoch). Patches no
/// longer in transition are dropped, so a later transition of the same patch starts a new clock.
pub fn transition_since(
    previous: &BTreeMap<String, u64>,
    patches: &[Patch],
    now: u64,
) -> BTreeMap<String, u64> {
    transition_since_from(previous, patches, now, None)
}

/// As [`transition_since`], but a transition seen for the first time is dated from `kernel_start` (Unix seconds)
/// when the agent knows when the kernel started it (eBPF), rather than from this check. The kernel runs one
/// transition at a time, so the running one is the patch newly seen in transition. A start later than `now` is
/// not taken.
pub fn transition_since_from(
    previous: &BTreeMap<String, u64>,
    patches: &[Patch],
    now: u64,
    kernel_start: Option<u64>,
) -> BTreeMap<String, u64> {
    let new = kernel_start.filter(|s| *s <= now).unwrap_or(now);
    patches
        .iter()
        .filter(|p| p.transition == Some(true))
        .map(|p| (p.name.clone(), *previous.get(&p.name).unwrap_or(&new)))
        .collect()
}

/// The transition clock a restarted agent starts from: the one it saved, if it saved it at most `max_gap` seconds
/// ago, else an empty clock. Within the gap, a patch in transition at the last save and again now is taken to be in
/// the same transition, so a restart does not reset its age and delay a stall alert by another `--stall-after`. A
/// transition that ended and started again while the agent was down would be dated from the earlier start, so the
/// gap bounds that error; past it the clock starts again at the restart.
pub fn resume_clock(
    saved: BTreeMap<String, u64>,
    saved_at: Option<u64>,
    now: u64,
    max_gap: u64,
) -> BTreeMap<String, u64> {
    match saved_at {
        Some(t) if t <= now && now - t <= max_gap => saved,
        _ => BTreeMap::new(),
    }
}

/// How recently the agent must have saved its clock for `status` to use it ([`with_agent_clock`]). The agent saves
/// it every status round (15 s by default), so an older file is from an agent that stopped or runs rarely.
pub const AGENT_CLOCK_MAX_AGE: u64 = 120;

/// The transition clock `status` keeps, with the agent's where the agent has a start for the same patch. With eBPF the
/// agent dates a transition from the kernel's start of it, and it polls every second, while `status` runs every few
/// minutes and dates a transition from the first run that saw it; the earlier of the two is kept. The agent's clock
/// is used only if it was saved at most [`AGENT_CLOCK_MAX_AGE`] seconds ago (`agent_saved_at`), so a stopped agent's
/// entry for an earlier transition of the same patch cannot date a new one, and only for patches in transition now
/// (the keys of `own`).
pub fn with_agent_clock(
    own: BTreeMap<String, u64>,
    agent: &BTreeMap<String, u64>,
    agent_saved_at: Option<u64>,
    now: u64,
) -> BTreeMap<String, u64> {
    let fresh = matches!(agent_saved_at, Some(t) if t <= now + 5 && now.saturating_sub(t) <= AGENT_CLOCK_MAX_AGE);
    own.into_iter()
        .map(|(patch, since)| {
            let agent_since = agent.get(&patch).copied().filter(|a| fresh && *a <= now);
            (patch, agent_since.map_or(since, |a| a.min(since)))
        })
        .collect()
}

/// When a state file was last written, in seconds since the epoch; None if it cannot be read.
pub fn saved_at(path: &Path) -> Option<u64> {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
}

/// The transition clock kept between runs (a small JSON object, patch name to seconds). A missing or
/// unreadable file is an empty clock.
pub fn load_state(path: &Path) -> BTreeMap<String, u64> {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// Write the clock atomically (temporary file, then rename).
pub fn save_state(path: &Path, state: &BTreeMap<String, u64>) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, serde_json::to_string(state).unwrap_or_default())?;
    fs::rename(tmp, path)
}

/// Adds the finding for a state file that `status` cannot keep. Without it the age of a transition is unknown, so a
/// stalled transition would stay a warning and never become critical; the finding makes that visible.
pub fn add_state_unwritable(r: &mut Report, path: &Path, err: &str) {
    r.findings.push(Finding {
        severity: Severity::Warning,
        code: "state-unwritable",
        hint: hint("state-unwritable"),
        patch: None,
        message: format!(
            "cannot keep the state file {}: {err}; a stalled transition cannot become critical",
            path.display()
        ),
    });
    r.status = r.status.max(Severity::Warning);
}

/// Inputs to [`evaluate`] that come from the host.
pub struct Inputs {
    pub kernel: String,
    pub tainted_livepatch: Option<bool>,
    pub patches: Result<Option<Vec<Patch>>, String>,
    pub livepatch_modules: Vec<String>,
    /// From [`transition_since`]; empty when no state is kept, then a transition is only a warning.
    pub transition_since: BTreeMap<String, u64>,
    pub now: u64,
    /// A transition older than this many seconds is critical.
    pub stall_after: u64,
}

pub fn evaluate(i: Inputs) -> Report {
    let mut findings = Vec::new();
    let (patches, sysfs) = match i.patches {
        Ok(Some(p)) => (p, true),
        Ok(None) => (Vec::new(), false),
        Err(e) => {
            findings.push(Finding {
                severity: Severity::Unknown,
                code: "unreadable",
                hint: hint("unreadable"),
                patch: None,
                message: format!("cannot read live patch state: {e}"),
            });
            (Vec::new(), true)
        }
    };
    for p in &patches {
        if p.transition == Some(true) {
            let target = if p.enabled == Some(false) {
                "unpatching"
            } else {
                "patching"
            };
            match i.transition_since.get(&p.name) {
                Some(&since) if i.now.saturating_sub(since) >= i.stall_after => findings.push(Finding {
                    severity: Severity::Critical,
                    code: "transition-stalled",
                    hint: hint("transition-stalled"),
                    patch: Some(p.name.clone()),
                    message: format!(
                        "{} has been {target} for {} s (limit {} s); some tasks have not switched",
                        p.name,
                        i.now.saturating_sub(since),
                        i.stall_after
                    ),
                }),
                Some(&since) => findings.push(Finding {
                    severity: Severity::Warning,
                    code: "in-transition",
                    hint: hint("in-transition"),
                    patch: Some(p.name.clone()),
                    message: format!("{} is {target}, for {} s so far", p.name, i.now.saturating_sub(since)),
                }),
                None => findings.push(Finding {
                    severity: Severity::Warning,
                    code: "in-transition",
                    hint: hint("in-transition"),
                    patch: Some(p.name.clone()),
                    message: format!("{} is {target}", p.name),
                }),
            }
        } else if p.enabled == Some(false) {
            findings.push(Finding {
                severity: Severity::Warning,
                code: "disabled",
                hint: hint("disabled"),
                patch: Some(p.name.clone()),
                message: format!("{} is loaded but disabled", p.name),
            });
        }
    }
    // A patch directory is named after its module. A live patch module with no patch directory was
    // disabled or replaced by a cumulative patch and never unloaded: its fixes are not in effect.
    for m in &i.livepatch_modules {
        if !patches.iter().any(|p| &p.name == m) {
            findings.push(Finding {
                severity: Severity::Warning,
                code: "module-without-patch",
                hint: hint("module-without-patch"),
                patch: Some(m.clone()),
                message: format!(
                    "live patch module {m} is loaded but has no active patch (disabled or replaced, not unloaded)"
                ),
            });
        }
    }
    let status = findings
        .iter()
        .map(|f| f.severity)
        .max()
        .unwrap_or(Severity::Ok);
    let transition_seconds = i
        .transition_since
        .iter()
        .map(|(p, since)| (p.clone(), i.now.saturating_sub(*since)))
        .collect();
    Report {
        schema: 1,
        status,
        kernel: i.kernel,
        tainted_livepatch: i.tainted_livepatch,
        livepatch_sysfs: sysfs,
        patches,
        livepatch_modules: i.livepatch_modules,
        findings,
        transition_seconds,
        time: i.now,
    }
}

impl Report {
    fn counts(&self) -> (usize, usize, usize) {
        let enabled = self
            .patches
            .iter()
            .filter(|p| p.enabled == Some(true))
            .count();
        let transition = self
            .patches
            .iter()
            .filter(|p| p.transition == Some(true))
            .count();
        let orphans = self
            .findings
            .iter()
            .filter(|f| f.code == "module-without-patch")
            .count();
        (enabled, transition, orphans)
    }

    /// One line for Nagios, Icinga or Zabbix checks, with performance data after the bar.
    pub fn nagios_line(&self) -> String {
        let (enabled, transition, orphans) = self.counts();
        let summary = if self.findings.is_empty() {
            match self.patches.len() {
                0 => "no live patches loaded".to_string(),
                n => format!("{n} live patch(es), {enabled} enabled"),
            }
        } else {
            self.findings
                .iter()
                .filter(|f| f.severity == self.status)
                .map(|f| f.message.as_str())
                .collect::<Vec<_>>()
                .join("; ")
        };
        format!(
            "LIVEPATCH {} - {summary} | patches={} enabled={enabled} transition={transition} orphan_modules={orphans}",
            self.status.label(),
            self.patches.len()
        )
    }

    /// A short report for a person at a terminal.
    pub fn text(&self) -> String {
        let mut s = format!(
            "{}  kernel {}\n",
            self.nagios_line().split(" | ").next().unwrap_or(""),
            self.kernel
        );
        if !self.livepatch_sysfs {
            s.push_str("  /sys/kernel/livepatch is absent: this kernel has no live patch support (CONFIG_LIVEPATCH)\n");
        }
        for p in &self.patches {
            let yn = |v: Option<bool>| match v {
                Some(true) => "yes",
                Some(false) => "no",
                None => "-",
            };
            s.push_str(&format!(
                "  patch {}: enabled {}, in transition {}, replace {}",
                p.name,
                yn(p.enabled),
                yn(p.transition),
                yn(p.replace)
            ));
            if let Some(o) = p.stack_order {
                s.push_str(&format!(", stack order {o}"));
            }
            s.push('\n');
            for o in &p.objects {
                s.push_str(&format!(
                    "    {}: {} function(s), patched {}\n",
                    o.name,
                    o.functions,
                    yn(o.patched)
                ));
            }
        }
        for f in &self.findings {
            s.push_str(&format!("  {}: {}\n", f.severity.label(), f.message));
            if !f.hint.is_empty() {
                s.push_str(&format!("    what to do: {}\n", f.hint));
            }
        }
        if self.tainted_livepatch == Some(true) {
            s.push_str("  kernel taint K is set: a live patch was applied since boot\n");
        }
        s
    }

    pub fn json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// Prometheus text format for the node_exporter textfile collector. Attributes the kernel does
    /// not have produce no series rather than a zero.
    pub fn prometheus(&self) -> String {
        fn esc(v: &str) -> String {
            v.replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n")
        }
        fn b(v: bool) -> u8 {
            u8::from(v)
        }
        let mut s = String::new();
        let mut family = |name: &str, help: &str, rows: Vec<(String, String)>| {
            s.push_str(&format!("# HELP {name} {help}\n# TYPE {name} gauge\n"));
            for (labels, value) in rows {
                s.push_str(&format!("{name}{labels} {value}\n"));
            }
        };
        family(
            "klp_watch_status",
            "Live patch status: 0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN.",
            vec![(String::new(), (self.status as i32).to_string())],
        );
        family(
            "klp_watch_status_time_seconds",
            "When klp-watch status last ran, seconds since the epoch.",
            vec![(String::new(), self.time.to_string())],
        );
        family(
            "klp_watch_kernel_info",
            "The running kernel release.",
            vec![(
                format!("{{release=\"{}\"}}", esc(&self.kernel)),
                "1".to_string(),
            )],
        );
        family(
            "klp_watch_livepatch_sysfs",
            "1 if /sys/kernel/livepatch exists.",
            vec![(String::new(), b(self.livepatch_sysfs).to_string())],
        );
        if let Some(t) = self.tainted_livepatch {
            family(
                "klp_watch_kernel_tainted_livepatch",
                "Kernel taint K: a live patch was applied since boot (sticky until reboot).",
                vec![(String::new(), b(t).to_string())],
            );
        }
        let per_patch = |f: &dyn Fn(&Patch) -> Option<String>| -> Vec<(String, String)> {
            self.patches
                .iter()
                .filter_map(|p| f(p).map(|v| (format!("{{patch=\"{}\"}}", esc(&p.name)), v)))
                .collect()
        };
        family(
            "klp_watch_patch_enabled",
            "1 if the patch is enabled.",
            per_patch(&|p| p.enabled.map(|v| b(v).to_string())),
        );
        family(
            "klp_watch_patch_transition",
            "1 while the patch is in transition.",
            per_patch(&|p| p.transition.map(|v| b(v).to_string())),
        );
        family(
            "klp_watch_patch_transition_seconds",
            "Seconds the patch has been in transition, from the state file.",
            per_patch(&|p| self.transition_seconds.get(&p.name).map(|v| v.to_string())),
        );
        family(
            "klp_watch_patch_replace",
            "1 for a cumulative (replace) patch; absent where the kernel has no replace attribute.",
            per_patch(&|p| p.replace.map(|v| b(v).to_string())),
        );
        let objects = self
            .patches
            .iter()
            .flat_map(|p| {
                p.objects.iter().filter_map(move |o| {
                    o.patched.map(|v| {
                        (
                            format!("{{patch=\"{}\",object=\"{}\"}}", esc(&p.name), esc(&o.name)),
                            b(v).to_string(),
                        )
                    })
                })
            })
            .collect();
        family(
            "klp_watch_object_patched",
            "1 if the object is patched; 0 is normal when the target module is not loaded. Absent before Linux 6.1.",
            objects,
        );
        let orphans = self
            .findings
            .iter()
            .filter(|f| f.code == "module-without-patch")
            .filter_map(|f| f.patch.as_ref())
            .map(|m| (format!("{{module=\"{}\"}}", esc(m)), "1".to_string()))
            .collect();
        family(
            "klp_watch_module_without_patch",
            "A live patch module that is loaded but has no active patch (disabled or replaced, not unloaded).",
            orphans,
        );
        s
    }
}

/// Write `text` to `path` atomically, for the node_exporter textfile collector (which must never read a
/// half-written file).
pub fn write_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    let tmp = path.with_extension("prom.tmp");
    fs::write(&tmp, text)?;
    fs::rename(tmp, path)
}

/// The folder of a textfile path, when that folder does not exist. node_exporter's textfile folder exists only
/// where node_exporter is installed, so a missing folder means the host has no textfile collector: metrics are
/// skipped, not reported as a failed write. Any other write error still counts as one.
pub fn missing_textfile_dir(path: &Path) -> Option<&Path> {
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty())?;
    (!dir.is_dir()).then_some(dir)
}

/// What changed about the textfile since the last round.
#[derive(Debug, PartialEq, Eq)]
pub enum TextfileNote {
    /// The folder is missing (first round, or it was removed): metrics are skipped until it exists.
    Missing,
    /// The folder exists again after being missing: metrics are written from this round on.
    Back,
    /// A write failed, for a reason other than the last failure (the error text).
    Failed(String),
    /// A write succeeded after failures.
    Recovered,
}

/// Decides, round by round, whether the agent writes its textfile, and reports only changes: a host without
/// node_exporter, or a write that keeps failing for the same reason, logs one line instead of one per round.
#[derive(Debug, Default)]
pub struct TextfileGate {
    missing: bool,
    failing: Option<String>,
}

impl TextfileGate {
    /// Before a round's write: whether to write, and a note when the folder went missing or came back.
    pub fn check(&mut self, path: &Path) -> (bool, Option<TextfileNote>) {
        let missing = missing_textfile_dir(path).is_some();
        let note = match (self.missing, missing) {
            (false, true) => Some(TextfileNote::Missing),
            (true, false) => Some(TextfileNote::Back),
            _ => None,
        };
        self.missing = missing;
        (!missing, note)
    }

    /// After a round's write: a note when the write starts failing, fails for a new reason, or works again.
    pub fn written(&mut self, result: Result<(), String>) -> Option<TextfileNote> {
        match (result, self.failing.take()) {
            (Ok(()), None) => None,
            (Ok(()), Some(_)) => Some(TextfileNote::Recovered),
            (Err(e), last) => {
                let note =
                    (last.as_deref() != Some(e.as_str())).then(|| TextfileNote::Failed(e.clone()));
                self.failing = Some(e);
                note
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resume_clock_keeps_a_recent_save_only() {
        let saved: BTreeMap<String, u64> = [("p".to_string(), 1000)].into();
        assert_eq!(resume_clock(saved.clone(), Some(1500), 1510, 600), saved);
        assert_eq!(resume_clock(saved.clone(), Some(1500), 2100, 600), saved);
        assert!(resume_clock(saved.clone(), Some(1500), 2101, 600).is_empty());
        assert!(resume_clock(saved.clone(), None, 1510, 600).is_empty());
        // A save stamped in the future (clock stepped back) is not trusted.
        assert!(resume_clock(saved, Some(1600), 1510, 600).is_empty());
    }

    #[test]
    fn status_takes_the_agents_earlier_start_only_from_a_fresh_clock() {
        let own: BTreeMap<String, u64> = [("p".to_string(), 1300), ("q".to_string(), 1300)].into();
        let agent: BTreeMap<String, u64> =
            [("p".to_string(), 1000), ("old".to_string(), 500)].into();
        // Fresh: the agent's earlier start for p; q has none from the agent; a patch not in transition is not added.
        let got = with_agent_clock(own.clone(), &agent, Some(1290), 1300);
        assert_eq!(
            got,
            [("p".to_string(), 1000), ("q".to_string(), 1300)].into()
        );
        // At the limit, still used; past it, or with no save time, not.
        assert_eq!(
            with_agent_clock(own.clone(), &agent, Some(1300 - AGENT_CLOCK_MAX_AGE), 1300)["p"],
            1000
        );
        assert_eq!(
            with_agent_clock(own.clone(), &agent, Some(1299 - AGENT_CLOCK_MAX_AGE), 1300),
            own
        );
        assert_eq!(with_agent_clock(own.clone(), &agent, None, 1300), own);
        // A later start from the agent, or one in the future, does not move the clock.
        let late: BTreeMap<String, u64> = [("p".to_string(), 1350)].into();
        assert_eq!(with_agent_clock(own.clone(), &late, Some(1300), 1300), own);
        let own_early: BTreeMap<String, u64> = [("p".to_string(), 900)].into();
        assert_eq!(
            with_agent_clock(own_early.clone(), &agent, Some(1300), 1300),
            own_early
        );
        // A save stamped well in the future (clock stepped back) is not trusted.
        assert_eq!(with_agent_clock(own.clone(), &agent, Some(1400), 1300), own);
        // saved_at reads the file's time.
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("agent-state.json");
        assert_eq!(saved_at(&path), None);
        save_state(&path, &agent).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(saved_at(&path).is_some_and(|t| t.abs_diff(now) <= 5));
    }

    #[test]
    fn a_resumed_clock_keeps_the_age_of_a_continuing_transition() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("agent-state.json");
        save_state(&path, &[("p".to_string(), 1000)].into()).unwrap();
        let resumed = resume_clock(load_state(&path), Some(1500), 1505, 600);
        let p = Patch {
            name: "p".into(),
            enabled: Some(true),
            transition: Some(true),
            replace: None,
            stack_order: None,
            objects: vec![],
        };
        assert_eq!(transition_since(&resumed, &[p], 1505)["p"], 1000);
    }

    fn patch_with(
        name: &str,
        replace: Option<bool>,
        transition: bool,
        objects: &[(&str, &[&str])],
    ) -> Patch {
        Patch {
            name: name.into(),
            enabled: Some(true),
            transition: Some(transition),
            replace,
            stack_order: None,
            objects: objects
                .iter()
                .map(|(o, fs)| Object {
                    name: (*o).into(),
                    patched: Some(true),
                    functions: fs.len(),
                    function_entries: fs.iter().map(|f| (*f).to_string()).collect(),
                })
                .collect(),
        }
    }

    fn replaced_records(v: Vec<crate::record::Record>) -> Vec<(String, Vec<String>, Vec<String>)> {
        v.into_iter()
            .map(|r| match r {
                crate::record::Record::Replaced {
                    patch,
                    replaced,
                    returned,
                    ..
                } => (patch, replaced, returned),
                other => panic!("not a replaced record: {other:?}"),
            })
            .collect()
    }

    #[test]
    fn returned_names_what_the_old_patch_changes_and_the_new_one_does_not() {
        let old = patch_with(
            "c1",
            Some(true),
            false,
            &[("vmlinux", &["a,1", "b,1"]), ("ext4", &["c,1"])],
        );
        let new = patch_with("c2", Some(true), false, &[("vmlinux", &["b,1", "d,1"])]);
        assert_eq!(returned(&old, &new), vec!["ext4/c,1", "vmlinux/a,1"]);
        assert!(returned(&new, &new).is_empty());
        // The same function at another position is another function.
        let other = patch_with("c3", Some(true), false, &[("vmlinux", &["a,2", "b,1"])]);
        assert_eq!(returned(&other, &old), vec!["vmlinux/a,2"]);
    }

    #[test]
    fn a_newer_cumulative_patch_replaces_the_patches_that_leave() {
        let c1 = patch_with("c1", Some(true), false, &[("vmlinux", &["a,1", "b,1"])]);
        let c2 = patch_with("c2", Some(true), true, &[("vmlinux", &["b,1"])]);
        let mut w = ReplaceWatch::default();
        assert!(w.update(std::slice::from_ref(&c1), 1).is_empty());
        // c1 is gone and c2 is newer. c2 still reads in transition, so the record waits a round.
        assert!(w.update(std::slice::from_ref(&c2), 2).is_empty());
        assert_eq!(
            replaced_records(w.update(std::slice::from_ref(&c2), 3)),
            vec![("c2".into(), vec!["c1".into()], vec!["vmlinux/a,1".into()])]
        );
        // Reported once.
        assert!(w.update(std::slice::from_ref(&c2), 4).is_empty());
    }

    #[test]
    fn a_patch_seen_with_a_cumulative_patch_in_transition_is_replaced_by_it() {
        // At the agent's first round c2 is replacing c1; a round later c1 is gone.
        let c1 = patch_with("c1", Some(true), false, &[("vmlinux", &["a,1"])]);
        let c2 = patch_with("c2", Some(true), true, &[("vmlinux", &["a,1"])]);
        let mut w = ReplaceWatch::default();
        assert!(w.update(&[c1.clone(), c2.clone()], 1).is_empty());
        assert!(w.update(std::slice::from_ref(&c2), 2).is_empty());
        assert_eq!(
            replaced_records(w.update(std::slice::from_ref(&c2), 3)),
            vec![("c2".into(), vec!["c1".into()], vec![])]
        );
    }

    #[test]
    fn no_replacement_without_a_newer_cumulative_patch() {
        let c1 = patch_with("c1", Some(true), false, &[("vmlinux", &["a,1"])]);
        let p = patch_with("p", Some(false), false, &[("vmlinux", &["z,1"])]);
        // p is newer than c1 and is disabled and removed: c1 did not replace it.
        let mut w = ReplaceWatch::default();
        w.update(std::slice::from_ref(&c1), 1);
        w.update(&[c1.clone(), p.clone()], 2);
        assert!(w.update(std::slice::from_ref(&c1), 3).is_empty());
        // Before Linux 6.11 (no replace attribute) nothing is reported.
        let old1 = patch_with("k1", None, false, &[("vmlinux", &["a,1"])]);
        let old2 = patch_with("k2", None, true, &[("vmlinux", &["b,1"])]);
        let mut w = ReplaceWatch::default();
        w.update(std::slice::from_ref(&old1), 1);
        assert!(w.update(std::slice::from_ref(&old2), 2).is_empty());
    }

    /// The entry and return of `klp_enable_patch` on thread `tid`, as the eBPF probes report them.
    fn enable(w: &mut ReplaceWatch, tid: u32, replace: Option<bool>, ret: i64) {
        let klp = |ret: Option<i64>, replace: Option<bool>| crate::record::Record::Klp {
            function: "klp_enable_patch".into(),
            ts_ns: 1,
            wall_ns: 1,
            pid: tid,
            tid,
            comm: "insmod".into(),
            target: None,
            ret,
            replace,
            checks: None,
        };
        w.event(&klp(None, replace));
        w.event(&klp(Some(ret), None));
    }

    #[test]
    fn the_enable_probes_flag_stands_in_for_the_attribute() {
        // Before Linux 6.11: no replace attribute, but the probe read the flag as k2 was enabled.
        let k1 = patch_with("k1", None, false, &[("vmlinux", &["a,1", "b,1"])]);
        let k2 = patch_with("k2", None, true, &[("vmlinux", &["b,1"])]);
        let mut w = ReplaceWatch::default();
        w.update(std::slice::from_ref(&k1), 1);
        enable(&mut w, 7, Some(true), 0);
        assert!(w.update(std::slice::from_ref(&k2), 2).is_empty());
        assert_eq!(
            replaced_records(w.update(std::slice::from_ref(&k2), 3)),
            vec![("k2".into(), vec!["k1".into()], vec!["vmlinux/a,1".into()])]
        );
        assert!(w.update(std::slice::from_ref(&k2), 4).is_empty());
    }

    #[test]
    fn a_patch_gone_before_the_flag_arrives_waits_for_it() {
        // The round reads sysfs after k2 replaced k1 but before the enable's return was read from the ring.
        let k1 = patch_with("k1", None, false, &[("vmlinux", &["a,1"])]);
        let k2 = patch_with("k2", None, false, &[("vmlinux", &["b,1"])]);
        let mut w = ReplaceWatch::default();
        w.update(std::slice::from_ref(&k1), 1);
        assert!(w.update(std::slice::from_ref(&k2), 2).is_empty());
        enable(&mut w, 7, Some(true), 0);
        assert_eq!(
            replaced_records(w.update(std::slice::from_ref(&k2), 3)),
            vec![("k2".into(), vec!["k1".into()], vec!["vmlinux/a,1".into()])]
        );
        // With no flag at all the gone patch is given up after a few rounds, unreported.
        let mut w = ReplaceWatch::default();
        w.update(std::slice::from_ref(&k1), 1);
        for r in 2..2 + PAIR_ROUNDS + 2 {
            assert!(w.update(std::slice::from_ref(&k2), r).is_empty());
        }
        assert!(w.waiting.is_empty() && w.unpaired.is_empty());
        enable(&mut w, 7, Some(true), 0);
        assert!(w.update(std::slice::from_ref(&k2), 20).is_empty());
    }

    #[test]
    fn a_round_inside_the_kernels_teardown_keeps_the_returned_functions() {
        let k1 = patch_with("k1", Some(false), false, &[("vmlinux", &["a,1"])]);
        let k2 = patch_with("k2", Some(true), false, &[("vmlinux", &["b,1"])]);
        // k1's object directories are gone, its own directory not yet (klp_free_patch_start, then the free work).
        let k1_freed = patch_with("k1", Some(false), false, &[]);
        let mut w = ReplaceWatch::default();
        w.update(std::slice::from_ref(&k1), 1);
        assert!(w.update(&[k1_freed, k2.clone()], 2).is_empty());
        assert_eq!(
            replaced_records(w.update(std::slice::from_ref(&k2), 3)),
            vec![("k2".into(), vec!["k1".into()], vec!["vmlinux/a,1".into()])]
        );
    }

    #[test]
    fn a_round_that_read_the_cumulative_patch_in_transition_waits_for_it_to_end() {
        // One round read k2 in transition, with a no-op for k1's function, and then found k1 already gone.
        let k1 = patch_with("k1", Some(false), false, &[("vmlinux", &["a,1"])]);
        let k2_nops = patch_with("k2", Some(true), true, &[("vmlinux", &["a,1", "b,1"])]);
        let k2 = patch_with("k2", Some(true), false, &[("vmlinux", &["b,1"])]);
        let mut w = ReplaceWatch::default();
        w.update(std::slice::from_ref(&k1), 1);
        assert!(w.update(std::slice::from_ref(&k2_nops), 2).is_empty());
        assert_eq!(
            replaced_records(w.update(std::slice::from_ref(&k2), 3)),
            vec![("k2".into(), vec!["k1".into()], vec!["vmlinux/a,1".into()])]
        );
        assert!(w.update(std::slice::from_ref(&k2), 4).is_empty());
    }

    /// `patch_with`, read before its transition began: enabled and transition both 0.
    fn not_yet_enabled(mut p: Patch) -> Patch {
        p.enabled = Some(false);
        p.transition = Some(false);
        p
    }

    #[test]
    fn a_whole_transition_between_two_rounds_returns_the_functions() {
        // One round reads k2 just created, with its no-op for k1's function, before its transition starts. The
        // transition then runs and ends (no-ops discarded, k1 removed) before the next round.
        let k1 = patch_with("k1", Some(false), false, &[("vmlinux", &["a,1"])]);
        let k2_new = not_yet_enabled(patch_with(
            "k2",
            Some(true),
            false,
            &[("vmlinux", &["a,1", "b,1"])],
        ));
        let k2 = patch_with("k2", Some(true), false, &[("vmlinux", &["b,1"])]);
        let mut w = ReplaceWatch::default();
        w.update(std::slice::from_ref(&k1), 1);
        assert!(w.update(&[k1.clone(), k2_new], 2).is_empty());
        assert_eq!(
            replaced_records(w.update(std::slice::from_ref(&k2), 3)),
            vec![("k2".into(), vec!["k1".into()], vec!["vmlinux/a,1".into()])]
        );
        assert!(w.update(std::slice::from_ref(&k2), 4).is_empty());
    }

    #[test]
    fn a_whole_transition_between_two_rounds_before_linux_6_11() {
        // The census record of 18 Dec (jammy, 5.15): no replace attribute; the enable's return, with the flag, is
        // read after the transition ended.
        let k1 = patch_with("k1", None, false, &[("vmlinux", &["cmdline_proc_show,1"])]);
        let k2_new = not_yet_enabled(patch_with(
            "k2",
            None,
            false,
            &[("vmlinux", &["cmdline_proc_show,1", "meminfo_proc_show,1"])],
        ));
        let k2 = patch_with("k2", None, false, &[("vmlinux", &["meminfo_proc_show,1"])]);
        let mut w = ReplaceWatch::default();
        w.update(std::slice::from_ref(&k1), 1);
        assert!(w.update(&[k1.clone(), k2_new], 2).is_empty());
        enable(&mut w, 7, Some(true), 0);
        assert_eq!(
            replaced_records(w.update(std::slice::from_ref(&k2), 3)),
            vec![(
                "k2".into(),
                vec!["k1".into()],
                vec!["vmlinux/cmdline_proc_show,1".into()]
            )]
        );
    }

    #[test]
    fn no_flag_from_a_failed_enable_or_an_ambiguous_pairing() {
        let k1 = patch_with("k1", None, false, &[("vmlinux", &["a,1"])]);
        let k2 = patch_with("k2", None, false, &[("vmlinux", &["b,1"])]);
        let k3 = patch_with("k3", None, false, &[("vmlinux", &["c,1"])]);
        // A cumulative patch whose enable failed, then a patch that is not cumulative: k1 was disabled, not replaced.
        let mut w = ReplaceWatch::default();
        w.update(std::slice::from_ref(&k1), 1);
        enable(&mut w, 7, Some(true), -16);
        enable(&mut w, 8, Some(false), 0);
        assert!(w.update(std::slice::from_ref(&k2), 2).is_empty());
        // Two new patches, one cumulative and one not, in one round: which is which cannot be told.
        let mut w = ReplaceWatch::default();
        w.update(std::slice::from_ref(&k1), 1);
        enable(&mut w, 7, Some(true), 0);
        enable(&mut w, 8, Some(false), 0);
        for r in 2..10 {
            assert!(w.update(&[k2.clone(), k3.clone()], r).is_empty());
        }
        // A flag the probe could not read gives none.
        let mut w = ReplaceWatch::default();
        w.update(std::slice::from_ref(&k1), 1);
        enable(&mut w, 7, None, 0);
        assert!(w.update(std::slice::from_ref(&k2), 2).is_empty());
    }

    /// Build a sysfs tree from a capture (`capture.sh` format): `D <mode> <path>` for a directory and
    /// `F <mode> <path> = <value>|` for a readable file. Paths are rebased under `root`.
    fn from_capture(root: &Path, capture: &str) {
        for line in capture.lines() {
            let mut parts = line.splitn(3, ' ');
            let (kind, _mode, rest) = (parts.next(), parts.next(), parts.next().unwrap_or(""));
            let rel = |p: &str| {
                root.join(
                    p.trim_start_matches("/sys/kernel/livepatch/")
                        .trim_start_matches('/'),
                )
            };
            match kind {
                Some("D") => fs::create_dir_all(rel(rest)).unwrap(),
                Some("F") => {
                    if let Some((path, value)) = rest.split_once(" = ") {
                        let p = rel(path);
                        fs::create_dir_all(p.parent().unwrap()).unwrap();
                        fs::write(p, format!("{}\n", value.trim_end_matches('|'))).unwrap();
                    }
                }
                _ => {}
            }
        }
    }

    fn module(root: &Path, name: &str, taint: &str) {
        let d = root.join(name);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("taint"), format!("{taint}\n")).unwrap();
    }

    fn inputs(patches: Result<Option<Vec<Patch>>, String>, modules: Vec<String>) -> Inputs {
        Inputs {
            kernel: "test".into(),
            tainted_livepatch: Some(true),
            patches,
            livepatch_modules: modules,
            transition_since: BTreeMap::new(),
            now: 1_000,
            stall_after: 600,
        }
    }

    // Linux 6.12 (Debian 13), state B of the 28 Nov captures: the sample patch settled, the callbacks
    // demo patch held mid-transition by a busy module.
    const TRIXIE_B: &str = include_str!("../tests/fixtures/trixie-6.12-B.txt");
    // Linux 5.15 (Ubuntu 22.04): no `patched` and no `replace` attributes.
    const JAMMY_B: &str = include_str!("../tests/fixtures/jammy-5.15-B.txt");
    // Linux 7.0: adds `stack_order`.
    const RESOLUTE_B: &str = include_str!("../tests/fixtures/resolute-7.0-B.txt");
    // Linux 6.12, state F: the sample patch disabled, its module still loaded.
    const TRIXIE_F: &str = include_str!("../tests/fixtures/trixie-6.12-F.txt");

    #[test]
    fn absent_sysfs_is_ok() {
        let r = evaluate(inputs(
            read_patches(Path::new("/nonexistent/livepatch")),
            vec![],
        ));
        assert_eq!(r.status, Severity::Ok);
        assert!(!r.livepatch_sysfs);
        assert!(
            r.nagios_line()
                .starts_with("LIVEPATCH OK - no live patches loaded")
        );
    }

    #[test]
    fn patch_removed_mid_read_is_left_out() {
        let d = tempfile::tempdir().unwrap();
        from_capture(d.path(), TRIXIE_B);
        let before = read_patches(d.path()).unwrap().unwrap().len();
        // Listed, but its attributes are already gone.
        fs::create_dir(d.path().join("going")).unwrap();
        let patches = read_patches(d.path()).unwrap().unwrap();
        assert_eq!(patches.len(), before);
        assert!(patches.iter().all(|p| p.name != "going"));
        // One attribute read, the other already gone: also left out.
        fs::write(d.path().join("going").join("enabled"), "1\n").unwrap();
        let patches = read_patches(d.path()).unwrap().unwrap();
        assert!(patches.iter().all(|p| p.name != "going"));
    }

    #[test]
    fn a_transition_that_ends_between_the_flags_and_the_functions_reads_as_in_transition() {
        // A cumulative patch replacing another: its no-op for the function it returns, its own function, in transition.
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("replace");
        for f in ["own,1", "cmdline_proc_show,1"] {
            fs::create_dir_all(dir.join("vmlinux").join(f)).unwrap();
        }
        for (a, v) in [
            ("enabled", "1\n"),
            ("transition", "1\n"),
            ("replace", "1\n"),
        ] {
            fs::write(dir.join(a), v).unwrap();
        }
        // The transition ends after the flags are read, in the kernel's order: the no-op goes, then the flag.
        let patches = read_patches_with(d.path(), |p| {
            fs::remove_dir(p.join("vmlinux").join("cmdline_proc_show,1")).unwrap();
            fs::write(p.join("transition"), "0\n").unwrap();
        })
        .unwrap()
        .unwrap();
        assert_eq!(patches[0].transition, Some(true));
        assert_eq!(patches[0].objects[0].function_entries, vec!["own,1"]);
        // Read as in transition, the replacement waits a round and then returns the function.
        let old = patch_with(
            "livepatch",
            Some(false),
            false,
            &[("vmlinux", &["cmdline_proc_show,1"])],
        );
        let busy = patch_with(
            "replace",
            Some(true),
            true,
            &[("vmlinux", &["cmdline_proc_show,1", "own,1"])],
        );
        let mut w = ReplaceWatch::default();
        assert!(w.update(std::slice::from_ref(&old), 1).is_empty());
        assert!(w.update(&[old.clone(), busy], 2).is_empty());
        assert!(w.update(&patches, 3).is_empty());
        let settled = read_patches(d.path()).unwrap().unwrap();
        assert_eq!(
            replaced_records(w.update(&settled, 4)),
            vec![(
                "replace".into(),
                vec!["livepatch".into()],
                vec!["vmlinux/cmdline_proc_show,1".into()]
            )]
        );
    }

    #[test]
    fn kernel_6_12_mid_transition() {
        let d = tempfile::tempdir().unwrap();
        from_capture(d.path(), TRIXIE_B);
        let patches = read_patches(d.path()).unwrap().unwrap();
        let demo = patches
            .iter()
            .find(|p| p.name == "test_klp_callbacks_demo")
            .unwrap();
        assert_eq!(demo.transition, Some(true));
        assert_eq!(demo.replace, Some(false));
        assert_eq!(demo.stack_order, None);
        let busy = demo
            .objects
            .iter()
            .find(|o| o.name == "test_klp_callbacks_busy")
            .unwrap();
        assert_eq!((busy.patched, busy.functions), (Some(true), 1));
        let mods = vec![
            "livepatch_sample".to_string(),
            "test_klp_callbacks_demo".to_string(),
        ];
        let r = evaluate(inputs(Ok(Some(patches)), mods));
        assert_eq!(r.status, Severity::Warning);
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.findings[0].code, "in-transition");
    }

    #[test]
    fn stall_is_critical_after_the_limit() {
        let d = tempfile::tempdir().unwrap();
        from_capture(d.path(), TRIXIE_B);
        let patches = read_patches(d.path()).unwrap().unwrap();
        let first = transition_since(&BTreeMap::new(), &patches, 100);
        assert_eq!(first.get("test_klp_callbacks_demo"), Some(&100));
        assert!(!first.contains_key("livepatch_sample"));
        let later = transition_since(&first, &patches, 900);
        assert_eq!(
            later.get("test_klp_callbacks_demo"),
            Some(&100),
            "the first sighting is kept"
        );
        // With the kernel's start known (eBPF), a new transition is dated from it; a known one keeps its date, and
        // a start after this check is not taken.
        let from_kernel = transition_since_from(&BTreeMap::new(), &patches, 100, Some(70));
        assert_eq!(from_kernel.get("test_klp_callbacks_demo"), Some(&70));
        assert_eq!(
            transition_since_from(&first, &patches, 900, Some(800))["test_klp_callbacks_demo"],
            100
        );
        assert_eq!(
            transition_since_from(&BTreeMap::new(), &patches, 100, Some(101))["test_klp_callbacks_demo"],
            100
        );
        let mut i = inputs(Ok(Some(patches)), vec![]);
        i.transition_since = later;
        i.now = 900;
        let r = evaluate(i);
        assert_eq!(r.status, Severity::Critical);
        assert_eq!(r.findings[0].code, "transition-stalled");
        assert!(
            r.text()
                .contains("    what to do: Run `klp-watch --stacks`"),
            "{}",
            r.text()
        );
        assert!(r.json().contains("\"hint\":\"Run `klp-watch --stacks`"));
        assert_eq!(r.status.exit_code(), 2);
    }

    #[test]
    fn kernel_5_15_has_no_patched_or_replace() {
        let d = tempfile::tempdir().unwrap();
        from_capture(d.path(), JAMMY_B);
        let patches = read_patches(d.path()).unwrap().unwrap();
        assert!(!patches.is_empty());
        for p in &patches {
            assert_eq!(p.replace, None);
            assert!(p.objects.iter().all(|o| o.patched.is_none()));
        }
    }

    #[test]
    fn kernel_7_0_reports_stack_order() {
        let d = tempfile::tempdir().unwrap();
        from_capture(d.path(), RESOLUTE_B);
        let patches = read_patches(d.path()).unwrap().unwrap();
        assert!(patches.iter().all(|p| p.stack_order.is_some()));
    }

    #[test]
    fn kernel_without_replace_or_stack_order() {
        // The livepatching tree for 7.5 removes both attributes (b2cd7c8ee5dc, b7f86f8909b3).
        let capture: String = RESOLUTE_B
            .lines()
            .filter(|l| !l.contains("/replace ") && !l.contains("/stack_order "))
            .map(|l| format!("{l}\n"))
            .collect();
        let d = tempfile::tempdir().unwrap();
        from_capture(d.path(), &capture);
        let patches = read_patches(d.path()).unwrap().unwrap();
        assert!(!patches.is_empty());
        assert!(
            patches
                .iter()
                .all(|p| p.replace.is_none() && p.stack_order.is_none())
        );
        let r = evaluate(inputs(Ok(Some(patches)), vec![]));
        assert!(r.text().contains(", replace -\n"), "{}", r.text());
        assert!(!r.prometheus().contains("klp_watch_patch_replace{"));
    }

    #[test]
    fn disabled_patch_with_module_loaded_is_a_warning() {
        let sys = tempfile::tempdir().unwrap();
        let lp = sys.path().join("livepatch");
        let modules = sys.path().join("module");
        fs::create_dir_all(&lp).unwrap();
        from_capture(&lp, TRIXIE_F);
        module(&modules, "livepatch_sample", "OEK");
        module(&modules, "test_klp_callbacks_demo", "OEK");
        module(&modules, "ext4", "");
        let mods = livepatch_modules(&modules);
        assert_eq!(mods, vec!["livepatch_sample", "test_klp_callbacks_demo"]);
        let r = evaluate(inputs(read_patches(&lp), mods));
        assert_eq!(r.status, Severity::Warning);
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.findings[0].code, "module-without-patch");
        assert_eq!(r.findings[0].patch.as_deref(), Some("livepatch_sample"));
        assert!(r.nagios_line().contains("orphan_modules=1"));
    }

    // Seen on a vendor live patch at boot (Ubuntu 6.8.0-136, 6 Dec 2026): a status round fell between the module
    // appearing in /sys/module with taint K and its init enabling the patch, and reported module-without-patch for
    // one round. A module that is still coming or already going is not loaded yet, or no longer.
    #[test]
    fn a_module_still_loading_or_unloading_is_not_an_orphan() {
        let sys = tempfile::tempdir().unwrap();
        let lp = sys.path().join("livepatch");
        let modules = sys.path().join("module");
        fs::create_dir_all(&lp).unwrap();
        for (name, state) in [
            ("lp_coming", "coming"),
            ("lp_going", "going"),
            ("lp_live", "live"),
        ] {
            module(&modules, name, "OEK");
            fs::write(modules.join(name).join("initstate"), format!("{state}\n")).unwrap();
        }
        let mods = livepatch_modules(&modules);
        assert_eq!(mods, vec!["lp_live"]);
        let r = evaluate(inputs(read_patches(&lp), mods));
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.findings[0].code, "module-without-patch");
        assert_eq!(r.findings[0].patch.as_deref(), Some("lp_live"));
    }

    #[test]
    fn state_unwritable_is_a_warning_and_never_lowers_the_status() {
        let mut r = evaluate(inputs(Ok(Some(vec![])), vec![]));
        assert_eq!(r.status, Severity::Ok);
        add_state_unwritable(
            &mut r,
            Path::new("/run/klp-watch/status-state.json"),
            "permission denied",
        );
        assert_eq!(r.status, Severity::Warning);
        assert_eq!(r.findings[0].code, "state-unwritable");
        assert!(
            r.findings[0]
                .message
                .contains("/run/klp-watch/status-state.json")
        );
        assert!(!r.findings[0].hint.is_empty());
        let mut u = evaluate(inputs(Err("permission denied".into()), vec![]));
        add_state_unwritable(&mut u, Path::new("/x"), "read-only file system");
        assert_eq!(u.status, Severity::Unknown);
    }

    #[test]
    fn unreadable_is_unknown() {
        let r = evaluate(inputs(Err("permission denied".into()), vec![]));
        assert_eq!(r.status, Severity::Unknown);
        assert_eq!(r.status.exit_code(), 3);
    }

    #[test]
    fn json_has_schema_and_lowercase_status() {
        let r = evaluate(inputs(Ok(Some(vec![])), vec![]));
        let v: serde_json::Value = serde_json::from_str(&r.json()).unwrap();
        assert_eq!(v["schema"], 1);
        assert_eq!(v["status"], "ok");
    }

    #[test]
    fn prometheus_text() {
        let d = tempfile::tempdir().unwrap();
        from_capture(d.path(), TRIXIE_B);
        let patches = read_patches(d.path()).unwrap().unwrap();
        let mut i = inputs(Ok(Some(patches)), vec!["old_patch".to_string()]);
        i.transition_since = BTreeMap::from([("test_klp_callbacks_demo".to_string(), 200)]);
        let text = evaluate(i).prometheus();
        assert!(text.contains("klp_watch_status 2\n"), "{text}");
        assert!(text.contains("klp_watch_kernel_info{release=\"test\"} 1\n"));
        assert!(text.contains("klp_watch_patch_transition{patch=\"test_klp_callbacks_demo\"} 1\n"));
        assert!(text.contains("klp_watch_patch_transition{patch=\"livepatch_sample\"} 0\n"));
        assert!(text.contains(
            "klp_watch_patch_transition_seconds{patch=\"test_klp_callbacks_demo\"} 800\n"
        ));
        assert!(text.contains(
            "klp_watch_object_patched{patch=\"livepatch_sample\",object=\"vmlinux\"} 1\n"
        ));
        assert!(text.contains("klp_watch_module_without_patch{module=\"old_patch\"} 1\n"));
        // every sample line belongs to a family declared just before it
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            let name = line.split(['{', ' ']).next().unwrap();
            assert!(text.contains(&format!("# TYPE {name} gauge")), "{line}");
        }

        let d = tempfile::tempdir().unwrap();
        from_capture(d.path(), JAMMY_B);
        let text = evaluate(inputs(read_patches(d.path()), vec![])).prometheus();
        assert!(
            !text.contains("klp_watch_object_patched{"),
            "no series before Linux 6.1"
        );
        assert!(
            !text.contains("klp_watch_patch_replace{"),
            "no series before Linux 6.11"
        );
    }

    #[test]
    fn nagios_names_the_worst_findings_and_text_lists_them_all() {
        let d = tempfile::tempdir().unwrap();
        from_capture(d.path(), TRIXIE_B);
        let mut i = inputs(read_patches(d.path()), vec!["old_patch".to_string()]);
        i.transition_since = BTreeMap::from([("test_klp_callbacks_demo".to_string(), 200)]);
        let r = evaluate(i);
        assert_eq!(r.status, Severity::Critical);
        let of = |sev| -> Vec<&str> {
            r.findings
                .iter()
                .filter(|f| f.severity == sev)
                .map(|f| f.message.as_str())
                .collect()
        };
        let (crit, warn) = (of(Severity::Critical), of(Severity::Warning));
        assert!(!crit.is_empty() && !warn.is_empty());
        let line = r.nagios_line();
        assert!(crit.iter().all(|m| line.contains(m)), "{line}");
        assert!(warn.iter().all(|m| !line.contains(m)), "{line}");
        let text = r.text();
        assert!(crit.iter().chain(&warn).all(|m| text.contains(m)), "{text}");
        assert!(!text.contains("is absent"));
        assert!(text.contains("kernel taint K is set"));
        // Without sysfs the text says so; without taint K it says nothing of it.
        let mut i = inputs(read_patches(Path::new("/nonexistent/livepatch")), vec![]);
        i.tainted_livepatch = Some(false);
        let text = evaluate(i).text();
        assert!(text.contains("/sys/kernel/livepatch is absent"), "{text}");
        assert!(!text.contains("taint K"), "{text}");
    }

    #[test]
    fn write_atomic_replaces_the_file_and_leaves_no_temporary() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("klp_watch.prom");
        write_atomic(&p, "a 1\n").unwrap();
        write_atomic(&p, "a 2\n").unwrap();
        assert_eq!(fs::read_to_string(&p).unwrap(), "a 2\n");
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 1);
    }

    #[test]
    fn state_round_trip() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("run/klp-watch/status-state.json");
        assert!(load_state(&p).is_empty());
        let mut m = BTreeMap::new();
        m.insert("demo".to_string(), 42u64);
        save_state(&p, &m).unwrap();
        assert_eq!(load_state(&p), m);
    }

    #[test]
    fn taint_bit_15() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("tainted");
        fs::write(&p, "32768\n").unwrap();
        assert_eq!(tainted_livepatch(&p), Some(true));
        fs::write(&p, "4096\n").unwrap();
        assert_eq!(tainted_livepatch(&p), Some(false));
    }

    #[test]
    fn missing_textfile_dir_only_for_a_missing_folder() {
        let d = tempfile::tempdir().unwrap();
        let there = d.path().join("klp-watch.prom");
        assert_eq!(missing_textfile_dir(&there), None);
        let gone = d.path().join("node-exporter").join("klp-watch.prom");
        assert_eq!(
            missing_textfile_dir(&gone),
            Some(d.path().join("node-exporter").as_path())
        );
        // A bare file name lives in the working directory, which exists.
        assert_eq!(missing_textfile_dir(Path::new("klp-watch.prom")), None);
        // A file where the folder should be is not a folder.
        let file = d.path().join("plain");
        fs::write(&file, "").unwrap();
        assert_eq!(
            missing_textfile_dir(&file.join("klp-watch.prom")),
            Some(file.as_path())
        );
    }

    #[test]
    fn textfile_gate_reports_changes_once() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("node-exporter");
        let path = dir.join("klp-watch.prom");
        let mut g = TextfileGate::default();
        assert_eq!(g.check(&path), (false, Some(TextfileNote::Missing)));
        assert_eq!(g.check(&path), (false, None));
        fs::create_dir(&dir).unwrap();
        assert_eq!(g.check(&path), (true, Some(TextfileNote::Back)));
        assert_eq!(g.check(&path), (true, None));
        fs::remove_dir(&dir).unwrap();
        assert_eq!(g.check(&path), (false, Some(TextfileNote::Missing)));
        // A folder that exists from the start needs no note.
        let mut h = TextfileGate::default();
        fs::create_dir(&dir).unwrap();
        assert_eq!(h.check(&path), (true, None));
    }

    #[test]
    fn textfile_gate_reports_each_write_failure_once() {
        let mut g = TextfileGate::default();
        assert_eq!(g.written(Ok(())), None);
        let rofs = "Read-only file system (os error 30)".to_string();
        assert_eq!(
            g.written(Err(rofs.clone())),
            Some(TextfileNote::Failed(rofs.clone()))
        );
        assert_eq!(g.written(Err(rofs.clone())), None);
        let full = "No space left on device (os error 28)".to_string();
        assert_eq!(
            g.written(Err(full.clone())),
            Some(TextfileNote::Failed(full))
        );
        assert_eq!(g.written(Ok(())), Some(TextfileNote::Recovered));
        assert_eq!(g.written(Ok(())), None);
        assert_eq!(
            g.written(Err(rofs.clone())),
            Some(TextfileNote::Failed(rofs))
        );
    }
}
