use anyhow::{Context as _, anyhow};
use aya_build::Toolchain;

fn main() -> anyhow::Result<()> {
    let cargo_metadata::Metadata { packages, .. } = cargo_metadata::MetadataCommand::new()
        .no_deps()
        .exec()
        .context("MetadataCommand::exec")?;
    let ebpf_package = packages
        .into_iter()
        .find(|cargo_metadata::Package { name, .. }| name.as_str() == "klp-watch-ebpf")
        .ok_or_else(|| anyhow!("klp-watch-ebpf package not found"))?;
    let cargo_metadata::Package {
        name,
        manifest_path,
        ..
    } = ebpf_package;
    let ebpf_package = aya_build::Package {
        name: name.as_str(),
        root_dir: manifest_path
            .parent()
            .ok_or_else(|| anyhow!("no parent for {manifest_path}"))?
            .as_str(),
        ..Default::default()
    };
    let nightly = ebpf_toolchain()?;
    // The eBPF object's BTF line information names its source files, so a plain build carries this checkout's
    // absolute path and two builds of one commit in two folders differ. Cargo's trim-paths (unstable, and the eBPF
    // build runs on the pinned nightly) records paths relative to the package, the registry and the sysroot
    // instead. aya-build passes its own rustflags but keeps the environment, so the setting goes through it.
    // SAFETY: the build script has a single thread at this point.
    unsafe {
        std::env::set_var("CARGO_UNSTABLE_TRIM_PATHS", "true");
        std::env::set_var("CARGO_PROFILE_RELEASE_TRIM_PATHS", "all");
    }
    aya_build::build_ebpf([ebpf_package], Toolchain::Custom(&nightly))
}

/// The nightly that builds the eBPF object: RUST_EBPF_NIGHTLY in scripts/toolchain.env, so every build uses the
/// pinned one. KLPW_EBPF_TOOLCHAIN overrides it for a one-off build with another nightly.
fn ebpf_toolchain() -> anyhow::Result<String> {
    println!("cargo:rerun-if-env-changed=KLPW_EBPF_TOOLCHAIN");
    if let Ok(t) = std::env::var("KLPW_EBPF_TOOLCHAIN") {
        return Ok(t);
    }
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../scripts/toolchain.env");
    println!("cargo:rerun-if-changed={path}");
    let text = std::fs::read_to_string(path).with_context(|| format!("read {path}"))?;
    text.lines()
        .find_map(|l| l.strip_prefix("RUST_EBPF_NIGHTLY="))
        .map(|v| v.trim().to_string())
        .ok_or_else(|| anyhow!("no RUST_EBPF_NIGHTLY in {path}"))
}
