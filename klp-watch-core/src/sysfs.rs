//! State of every patch under /sys/kernel/livepatch, and the changes between two readings.

use std::{collections::BTreeMap, fs, path::Path};

/// What sysfs says about one patch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatchState {
    pub enabled: String,
    pub transition: String,
}

impl PatchState {
    pub fn in_transition(&self) -> bool {
        self.transition == "1"
    }

    /// The state a running transition moves to. During a transition `enabled` already holds
    /// the target: 1 while patching, 0 while unpatching.
    pub fn target_state(&self) -> i64 {
        if self.enabled == "1" { 1 } else { 0 }
    }
}

pub type Snapshot = BTreeMap<String, PatchState>;

fn read_trim(p: &Path) -> Option<String> {
    fs::read_to_string(p).ok().map(|s| s.trim().to_string())
}

/// Read every patch under `root` (normally /sys/kernel/livepatch). None if the directory is
/// missing, which means the kernel has no livepatch support or no patch has ever been loaded.
pub fn read(root: &Path) -> Option<Snapshot> {
    let dir = fs::read_dir(root).ok()?;
    let mut out = Snapshot::new();
    for entry in dir.flatten() {
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
        // A patch removed while it is being read has lost its attributes. It is left out of this reading, so the
        // next one reports it gone, instead of this one reporting it with empty attributes.
        let (Some(enabled), Some(transition)) = (
            read_trim(&p.join("enabled")),
            read_trim(&p.join("transition")),
        ) else {
            continue;
        };
        out.insert(
            entry.file_name().to_string_lossy().into_owned(),
            PatchState {
                enabled,
                transition,
            },
        );
    }
    Some(out)
}

/// One change between two snapshots: Some(state) for a new or changed patch, None for a patch
/// that disappeared.
pub fn diff(old: &Snapshot, new: &Snapshot) -> Vec<(String, Option<PatchState>)> {
    let mut out = Vec::new();
    for (name, state) in new {
        if old.get(name) != Some(state) {
            out.push((name.clone(), Some(state.clone())));
        }
    }
    for name in old.keys() {
        if !new.contains_key(name) {
            out.push((name.clone(), None));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn patch(root: &Path, name: &str, enabled: &str, transition: &str) {
        let d = root.join(name);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("enabled"), format!("{enabled}\n")).unwrap();
        fs::write(d.join("transition"), format!("{transition}\n")).unwrap();
    }

    #[test]
    fn missing_directory_is_none() {
        assert!(read(Path::new("/nonexistent/livepatch")).is_none());
    }

    #[test]
    fn read_and_diff() {
        let dir = tempfile::tempdir().unwrap();
        let empty = read(dir.path()).unwrap();
        patch(dir.path(), "livepatch_sample", "1", "1");
        let during = read(dir.path()).unwrap();
        assert_eq!(
            during["livepatch_sample"],
            PatchState {
                enabled: "1".into(),
                transition: "1".into()
            }
        );
        assert!(during["livepatch_sample"].in_transition());
        assert_eq!(during["livepatch_sample"].target_state(), 1);
        assert_eq!(diff(&empty, &during).len(), 1);
        assert!(diff(&during, &during).is_empty());

        patch(dir.path(), "livepatch_sample", "1", "0");
        let after = read(dir.path()).unwrap();
        assert!(!after["livepatch_sample"].in_transition());
        let changes = diff(&during, &after);
        assert_eq!(
            changes,
            vec![(
                "livepatch_sample".to_string(),
                Some(after["livepatch_sample"].clone())
            )]
        );

        fs::remove_dir_all(dir.path().join("livepatch_sample")).unwrap();
        let gone = read(dir.path()).unwrap();
        assert_eq!(
            diff(&after, &gone),
            vec![("livepatch_sample".to_string(), None)]
        );
    }

    #[test]
    fn patch_removed_mid_read_is_left_out() {
        let dir = tempfile::tempdir().unwrap();
        patch(dir.path(), "steady", "1", "0");
        // The directory is still listed, but its attributes are gone (removed between the listing and the read).
        fs::create_dir(dir.path().join("going")).unwrap();
        let s = read(dir.path()).unwrap();
        assert_eq!(s.keys().collect::<Vec<_>>(), vec!["steady"]);
        // Only one attribute left: also left out, never reported with an empty value.
        fs::write(dir.path().join("going").join("enabled"), "1\n").unwrap();
        let s = read(dir.path()).unwrap();
        assert!(!s.contains_key("going"));
        assert!(
            s.values()
                .all(|p| !p.enabled.is_empty() && !p.transition.is_empty())
        );
    }

    #[test]
    fn unpatching_target_is_zero() {
        let s = PatchState {
            enabled: "0".into(),
            transition: "1".into(),
        };
        assert_eq!(s.target_state(), 0);
    }
}
