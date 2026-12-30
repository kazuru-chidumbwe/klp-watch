//! `klp-watch cves`: which CVE fixes of the live patches on this host are in force. No eBPF, no root, no network.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, anyhow};
use klp_watch_core::{
    cves::{self, Claim},
    status,
};

pub const USAGE: &str = "\
klp-watch cves: list the CVEs the live patches on this host are said to fix, and whether each patch is in force.

Usage: klp-watch cves [--json] [--map FILE] [--no-rpm]

  --json       one JSON object (schema 1) instead of text
  --map FILE   which patch module fixes which CVEs: on each line a module name, then its CVE ids
  --no-rpm     do not read the changelogs of the RPM packages that installed the live patch modules

The list of CVEs is the vendor's or the mapping file's statement; klp-watch does not check it. \"In force\" means that
the patch is enabled and its transition has completed. A transition that was forced also reads as completed here; the
agent reports it.

Exit status: 0 every listed CVE has a patch in force, 1 at least one has none, 3 no source lists a CVE.";

/// Where distributions install live patch modules for one kernel release.
fn module_dirs(release: &str) -> [PathBuf; 3] {
    [
        Path::new("/var/lib/kpatch").join(release),
        Path::new("/usr/lib/kpatch").join(release),
        Path::new("/lib/modules").join(release).join("livepatch"),
    ]
}

/// The installed live patch modules by kernel name, loaded or not, each with every file that holds it. On RHEL the
/// package owns the file in /usr/lib/kpatch, and `kpatch install` puts a copy that no package owns in /var/lib/kpatch.
fn installed(release: &str) -> BTreeMap<String, Vec<PathBuf>> {
    let mut out: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    for dir in module_dirs(release) {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = e.path();
            let file = e.file_name().to_string_lossy().into_owned();
            if let Some((stem, _)) = file.split_once(".ko") {
                out.entry(cves::module_name(stem)).or_default().push(path);
            }
        }
    }
    out
}

fn rpm(args: &[&std::ffi::OsStr]) -> Option<String> {
    let o = Command::new("rpm")
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .ok()?;
    o.status
        .success()
        .then(|| String::from_utf8_lossy(&o.stdout).into_owned())
}

/// The CVEs in the changelog of the package that owns one of `paths`, for the module and its earlier versions.
fn rpm_claims(module: &str, paths: &[PathBuf]) -> Vec<Claim> {
    let owner = paths
        .iter()
        .find_map(|p| rpm(&["-qf".as_ref(), p.as_os_str()]));
    let Some(package) = owner.as_deref().and_then(|o| o.lines().next()) else {
        return Vec::new();
    };
    let package = package.trim();
    match rpm(&["-q".as_ref(), "--changelog".as_ref(), package.as_ref()]) {
        Some(log) => cves::changelog_claims(module, package, &log),
        None => Vec::new(),
    }
}

pub fn run(args: &[String]) -> anyhow::Result<i32> {
    let (mut json, mut use_rpm, mut map) = (false, true, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json" => json = true,
            "--no-rpm" => use_rpm = false,
            "--map" => map = Some(it.next().ok_or_else(|| anyhow!("--map needs a file"))?),
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(0);
            }
            other => return Err(anyhow!("unknown argument {other}\n\n{USAGE}")),
        }
    }
    let kernel = crate::kernel_release();
    let mut claims = Vec::new();
    if let Some(path) = map {
        let text = std::fs::read_to_string(path).with_context(|| format!("read {path}"))?;
        claims = cves::parse_map(&text, path).map_err(|e| anyhow!("{path}: {e}"))?;
    }
    let mut earlier = Vec::new();
    if use_rpm {
        for (m, paths) in installed(&kernel) {
            let mut c = rpm_claims(&m, &paths).into_iter();
            claims.extend(c.next());
            earlier.extend(c);
        }
    }
    // The kernel last, because rpm takes most of the time and the state should be as fresh as the answer. The modules
    // before the patches: a patch that is enabled between the two reads is then seen as it is, never as disabled.
    let modules = status::livepatch_modules(Path::new("/sys/module"));
    let patches = status::read_patches(Path::new(crate::SYSFS))
        .map_err(|e| anyhow!(e))?
        .unwrap_or_default();
    // An earlier version counts only while the kernel has it and no package or mapping speaks for it.
    for c in earlier {
        let here = modules.contains(&c.module) || patches.iter().any(|p| p.name == c.module);
        if here && claims.iter().all(|k| k.module != c.module) {
            claims.push(c);
        }
    }
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let r = cves::join(kernel, time, &claims, &patches, &modules);
    if json {
        println!("{}", r.json());
    } else {
        print!("{}", r.text());
    }
    Ok(r.exit_code())
}
