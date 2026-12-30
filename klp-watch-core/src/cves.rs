//! Which CVE fixes of the live patches on this host are in force, for `klp-watch cves`.
//!
//! Two statements are joined and kept apart. That a patch fixes a CVE is its vendor's statement, read from the package
//! that installed the module or from a mapping file. Whether that patch is in force is the kernel's, read from
//! `/sys/kernel/livepatch`. klp-watch does not check that a patch's code is the fix, so nothing here says "fixed".

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::status::Patch;

/// What the kernel says about the patch that carries a CVE's fix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum State {
    /// Enabled, and its transition has completed: every task runs the patch's code.
    InForce,
    /// Enabled, with its transition still running: some tasks may run the old code.
    Applying,
    /// Being disabled, with that transition still running.
    Withdrawing,
    /// The module is loaded, but its patch is disabled: tasks run the old code. The kernel removes a disabled patch
    /// from sysfs, so this is most often a loaded live patch module that has no patch there.
    Disabled,
    /// Installed or listed, but neither the patch nor its module is in the kernel.
    NotLoaded,
    /// The kernel has the patch, but its flags could not be read.
    Unknown,
}

impl State {
    pub fn of(patch: Option<&Patch>, module_loaded: bool) -> State {
        match patch.map(|p| (p.enabled, p.transition)) {
            None if module_loaded => State::Disabled,
            None => State::NotLoaded,
            Some((Some(true), Some(false))) => State::InForce,
            Some((Some(true), Some(true))) => State::Applying,
            Some((Some(false), Some(true))) => State::Withdrawing,
            Some((Some(false), Some(false))) => State::Disabled,
            Some(_) => State::Unknown,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            State::InForce => "in force",
            State::Applying => "applying, not in force yet",
            State::Withdrawing => "being withdrawn",
            State::Disabled => "loaded but disabled",
            State::NotLoaded => "not loaded",
            State::Unknown => "unknown",
        }
    }
}

/// The CVEs one patch module is said to fix, and who says so.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    pub module: String,
    pub source: String,
    pub cves: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Row {
    pub cve: String,
    pub patch: String,
    pub state: State,
    /// Where the statement that this patch fixes this CVE comes from.
    pub claimed_by: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Report {
    pub schema: u32,
    pub kernel: String,
    pub time: u64,
    pub rows: Vec<Row>,
    /// CVEs with no patch in force that is said to fix them.
    pub not_in_force: Vec<String>,
    /// Patches the kernel has for which no source lists CVEs.
    pub patches_without_cves: Vec<String>,
}

/// A module's name as the kernel spells it: a file `a-b.ko` is loaded as `a_b`.
pub fn module_name(name: &str) -> String {
    name.replace('-', "_")
}

/// Every CVE id in a text, such as a package changelog. An id has a four-digit year and at least four more digits.
pub fn ids(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for (i, _) in text.match_indices("CVE-") {
        if text[..i].ends_with(|c: char| c.is_ascii_alphanumeric()) {
            continue;
        }
        let rest = &text[i + 4..];
        let year = rest.bytes().take_while(u8::is_ascii_digit).count();
        if year != 4 || rest.as_bytes().get(4) != Some(&b'-') {
            continue;
        }
        let digits = rest[5..].bytes().take_while(u8::is_ascii_digit).count();
        if digits >= 4 {
            out.insert(text[i..i + 9 + digits].to_string());
        }
    }
    out
}

/// A mapping file: on each line a patch module's name, then the CVEs it is said to fix, separated by spaces or
/// commas. `#` starts a comment. Err names the first line that is not in this form.
pub fn parse_map(text: &str, source: &str) -> Result<Vec<Claim>, String> {
    let mut by_module: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("");
        let mut words = line
            .split(|c: char| c.is_whitespace() || c == ',')
            .filter(|w| !w.is_empty());
        let Some(module) = words.next() else {
            continue;
        };
        let set = by_module.entry(module_name(module)).or_default();
        for w in words {
            if ids(w).first().map(String::as_str) != Some(w) {
                return Err(format!("line {}: not a CVE id: {w}", n + 1));
            }
            set.insert(w.to_string());
        }
    }
    Ok(by_module
        .into_iter()
        .map(|(module, cves)| Claim {
            module,
            source: source.to_string(),
            cves,
        })
        .collect())
}

/// The version of a changelog entry as a module name spells it: `* DATE AUTHOR [1-2.el9]` or `... - 1-2.el9` gives
/// `1_2`. The distribution's suffix, from the first dot after the release number, is dropped.
fn entry_version(header: &str) -> Option<String> {
    let word = header.split_whitespace().last()?;
    let word = word.trim_start_matches('[').trim_end_matches(']');
    let (version, release) = word.rsplit_once('-')?;
    let release = release.split('.').next()?;
    let ok = |s: &str| !s.is_empty() && s.starts_with(|c: char| c.is_ascii_digit());
    (ok(version) && ok(release))
        .then(|| module_name(&format!("{version}_{release}").replace('.', "_")))
}

/// What a package's changelog says: first the claim for the module the package installs, with every CVE in it, then
/// one for each earlier version of that module. An upgrade can leave the earlier version running, and by then its own
/// package is gone; the changelog, newest entry first, still says what each version fixed. The earlier versions are
/// found only when the module's name ends in the version of an entry, as on RHEL.
pub fn changelog_claims(module: &str, package: &str, log: &str) -> Vec<Claim> {
    let mut entries: Vec<(Option<String>, BTreeSet<String>)> = Vec::new();
    for line in log.lines() {
        if let Some(header) = line.strip_prefix("* ") {
            entries.push((entry_version(header), BTreeSet::new()));
        } else if let Some((_, cves)) = entries.last_mut() {
            cves.extend(ids(line));
        }
    }
    let mut out = vec![Claim {
        module: module.to_string(),
        source: format!("changelog of {package}"),
        cves: ids(log),
    }];
    let Some((at, stem)) = entries.iter().enumerate().find_map(|(i, (v, _))| {
        let stem = module.strip_suffix(v.as_deref()?)?;
        stem.ends_with('_').then_some((i, stem))
    }) else {
        return out;
    };
    for (i, (version, _)) in entries.iter().enumerate().skip(at + 1) {
        let Some(version) = version else { continue };
        let cves: BTreeSet<String> = entries[i..].iter().flat_map(|(_, c)| c.clone()).collect();
        let name = format!("{stem}{version}");
        if !cves.is_empty() && out.iter().all(|c| c.module != name) {
            out.push(Claim {
                module: name,
                source: format!("changelog of {package}, entries up to that version"),
                cves,
            });
        }
    }
    out
}

/// Join the claims with the kernel's patches and the live patch modules it has loaded. Rows are sorted by CVE, then
/// patch.
pub fn join(
    kernel: String,
    time: u64,
    claims: &[Claim],
    patches: &[Patch],
    modules: &[String],
) -> Report {
    let mut rows: Vec<Row> = claims
        .iter()
        .flat_map(|c| {
            let state = State::of(
                patches.iter().find(|p| p.name == c.module),
                modules.contains(&c.module),
            );
            c.cves.iter().map(move |cve| Row {
                cve: cve.clone(),
                patch: c.module.clone(),
                state,
                claimed_by: c.source.clone(),
            })
        })
        .collect();
    rows.sort_by(|a, b| (&a.cve, &a.patch, &a.claimed_by).cmp(&(&b.cve, &b.patch, &b.claimed_by)));
    let all: BTreeSet<&String> = rows.iter().map(|r| &r.cve).collect();
    let held: BTreeSet<&String> = rows
        .iter()
        .filter(|r| r.state == State::InForce)
        .map(|r| &r.cve)
        .collect();
    let not_in_force = all.difference(&held).map(|c| c.to_string()).collect();
    let patches_without_cves = patches
        .iter()
        .filter(|p| {
            !claims
                .iter()
                .any(|c| c.module == p.name && !c.cves.is_empty())
        })
        .map(|p| p.name.clone())
        .collect();
    Report {
        schema: 1,
        kernel,
        time,
        rows,
        not_in_force,
        patches_without_cves,
    }
}

impl Report {
    /// 0 when every listed CVE has a patch in force, 1 when one has none, 3 when no source lists any CVE.
    pub fn exit_code(&self) -> i32 {
        if self.rows.is_empty() {
            3
        } else {
            i32::from(!self.not_in_force.is_empty())
        }
    }

    pub fn json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    pub fn text(&self) -> String {
        let mut s = String::new();
        for r in &self.rows {
            s += &format!(
                "{}  {}  {} (listed by {})\n",
                r.cve,
                r.patch,
                r.state.label(),
                r.claimed_by
            );
        }
        if self.rows.is_empty() {
            s += "No source on this host lists the CVEs of a live patch. Give a mapping with --map FILE.\n";
        } else {
            let all: BTreeSet<&String> = self.rows.iter().map(|r| &r.cve).collect();
            s += &format!(
                "{} of {} listed CVEs have a patch in force.\n",
                all.len() - self.not_in_force.len(),
                all.len()
            );
        }
        for p in &self.patches_without_cves {
            s += &format!("{p}: no source lists its CVEs.\n");
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn patch(name: &str, enabled: Option<bool>, transition: Option<bool>) -> Patch {
        Patch {
            name: name.into(),
            enabled,
            transition,
            replace: None,
            stack_order: None,
            objects: Vec::new(),
        }
    }

    #[test]
    fn states_follow_the_kernels_two_flags() {
        let s = |e, t| State::of(Some(&patch("p", e, t)), true);
        assert_eq!(s(Some(true), Some(false)), State::InForce);
        assert_eq!(s(Some(true), Some(true)), State::Applying);
        assert_eq!(s(Some(false), Some(true)), State::Withdrawing);
        assert_eq!(s(Some(false), Some(false)), State::Disabled);
        assert_eq!(s(None, Some(false)), State::Unknown);
        assert_eq!(s(Some(true), None), State::Unknown);
        assert_eq!(State::of(None, false), State::NotLoaded);
        // A disabled patch leaves sysfs while its module stays loaded.
        assert_eq!(State::of(None, true), State::Disabled);
    }

    #[test]
    fn ids_are_whole_and_well_formed() {
        let t = "- fix {CVE-0000-0001} (CVE-0000-12345), XCVE-0000-0002 CVE-00-0003 CVE-0000-004 CVE-0000-0005é";
        let got: Vec<String> = ids(t).into_iter().collect();
        assert_eq!(got, ["CVE-0000-0001", "CVE-0000-0005", "CVE-0000-12345"]);
        assert!(
            ids("CVE-").is_empty() && ids("CVE-0000").is_empty() && ids("CVE-0000-").is_empty()
        );
    }

    #[test]
    fn map_joins_lines_and_names_a_bad_one() {
        let m = parse_map(
            "# c\na-b CVE-0000-0001\n\na_b CVE-0000-0002,CVE-0000-0001 # x\n",
            "f",
        )
        .unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!((m[0].module.as_str(), m[0].cves.len()), ("a_b", 2));
        assert_eq!(
            parse_map("a CVE-0000-0001\nb CVE-0000-0001x\n", "f"),
            Err("line 2: not a CVE id: CVE-0000-0001x".into())
        );
    }

    const LOG: &str = "* Tue Dec 01 2026 A B <a@example.org> [1-3.el9_8]\n- x {CVE-0000-0003}\n\n\
        * Tue Nov 03 2026 A B <a@example.org> [1-2.el9_8]\n- x {CVE-0000-0002}\n- y {CVE-0000-0004}\n\n\
        * Mon Nov 02 2026 A B <a@example.org> [1-1.el9_8]\n- x {CVE-0000-0001}\n\n\
        * Mon Nov 02 2026 A B <a@example.org> [0-0.el9]\n- Initial kpatch-patch\n";

    #[test]
    fn a_changelog_gives_each_version_its_own_cves() {
        let c = changelog_claims("kpatch_5_1_1_3", "pkg-1-3", LOG);
        let got: Vec<(&str, usize)> = c
            .iter()
            .map(|c| (c.module.as_str(), c.cves.len()))
            .collect();
        // 0-0 lists none and gets no claim.
        assert_eq!(
            got,
            [
                ("kpatch_5_1_1_3", 4),
                ("kpatch_5_1_1_2", 3),
                ("kpatch_5_1_1_1", 1)
            ]
        );
        assert!(!c[1].cves.contains("CVE-0000-0003"));
        // Version 1-3 was installed and withdrawn; 1-2 still runs, and its package is gone.
        let r = join(
            "k".into(),
            0,
            &c[..2],
            &[patch("kpatch_5_1_1_2", Some(true), Some(false))],
            &["kpatch_5_1_1_2".into()],
        );
        assert_eq!(r.not_in_force, ["CVE-0000-0003"]);
        assert!(r.patches_without_cves.is_empty());
    }

    #[test]
    fn a_changelog_without_matching_versions_gives_one_claim() {
        // The module's name does not end in a version of the log, or only by accident (11_3 is not 1_3).
        for m in ["livepatch_1_150600_2_63", "kpatch_5_11_3", "kpatch"] {
            assert_eq!(changelog_claims(m, "p", LOG).len(), 1, "{m}");
        }
        let suse = "* Tue Dec 01 2026 a@example.org\n- fix CVE-0000-0001\n";
        let c = changelog_claims("livepatch_1_150600_2_63", "p", suse);
        assert_eq!((c.len(), c[0].cves.len()), (1, 1));
        assert!(changelog_claims("m_1_2", "p", "")[0].cves.is_empty());
    }

    #[test]
    fn entry_versions_are_spelled_as_in_module_names() {
        let v = |h| entry_version(h);
        assert_eq!(v("Tue Dec 01 2026 A <a@b> [1-3.el9_8]"), Some("1_3".into()));
        assert_eq!(
            v("Tue Dec 01 2026 A <a@b> - 1.2-10.fc45"),
            Some("1_2_10".into())
        );
        assert_eq!(v("Tue Dec 01 2026 a-b@example.org"), None);
        assert_eq!(v("Tue Dec 01 2026 A <a@b>"), None);
        assert_eq!(v(""), None);
    }

    #[test]
    fn a_cve_counts_only_when_a_patch_with_it_is_in_force() {
        let claims = parse_map(
            "old CVE-0000-0001 CVE-0000-0002\nnew CVE-0000-0001\ngone CVE-0000-0003\n",
            "f",
        )
        .unwrap();
        let on = Some(true);
        let off = Some(false);
        // A cumulative upgrade that dropped CVE-0000-0002: its only patch is now disabled.
        let r = join(
            "k".into(),
            0,
            &claims,
            &[
                patch("old", off, off),
                patch("new", on, off),
                patch("other", on, off),
            ],
            &["old".into(), "new".into(), "other".into()],
        );
        assert_eq!(r.not_in_force, ["CVE-0000-0002", "CVE-0000-0003"]);
        assert_eq!(r.patches_without_cves, ["other"]);
        assert_eq!(r.exit_code(), 1);
        assert!(
            r.text()
                .contains("1 of 3 listed CVEs have a patch in force.")
        );
        // The same patch while its transition runs.
        let r = join("k".into(), 0, &claims[1..2], &[patch("new", on, on)], &[]);
        assert_eq!((r.rows[0].state, r.exit_code()), (State::Applying, 1));
        let r = join("k".into(), 0, &claims[1..2], &[patch("new", on, off)], &[]);
        assert_eq!(r.exit_code(), 0);
        // Withdrawn, with its module left behind.
        let r = join("k".into(), 0, &claims[1..2], &[], &["new".into()]);
        assert_eq!((r.rows[0].state, r.exit_code()), (State::Disabled, 1));
        assert_eq!(join("k".into(), 0, &[], &[], &[]).exit_code(), 3);
        assert!(!r.text().to_lowercase().contains("fixed"));
    }
}
