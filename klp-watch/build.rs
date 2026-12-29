//! Compile the eBPF programs (src/bpf/klp-watch.bpf.c) with clang into $OUT_DIR/klp-watch, which main.rs embeds.
//!
//! Needs clang with the BPF target, libbpf's headers (<bpf/bpf_helpers.h>, from libbpf-dev or libbpf-devel), and the
//! kernel's UAPI headers (<linux/bpf.h>, from linux-libc-dev or kernel-headers). KLPW_CLANG names another clang;
//! scripts/toolchain.env pins the one releases use.

use std::{env, path::PathBuf, process::Command};

fn main() {
    let dir =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR")).join("src/bpf");
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR")).join("klp-watch");
    let clang = env::var("KLPW_CLANG").unwrap_or_else(|_| "clang".to_string());
    println!("cargo:rerun-if-env-changed=KLPW_CLANG");
    for f in ["klp-watch.bpf.c", "klp-watch.h"] {
        println!("cargo:rerun-if-changed={}", dir.join(f).display());
    }

    let arch = env::var("CARGO_CFG_TARGET_ARCH").expect("CARGO_CFG_TARGET_ARCH");
    let regs = match arch.as_str() {
        "x86_64" => "x86",
        "aarch64" => "arm64",
        _ => panic!("klp-watch's probes read x86-64 or arm64 registers, not those of {arch}"),
    };

    let mut cmd = Command::new(&clang);
    cmd.args([
        "-O2",
        "-g",
        "-mcpu=v2",
        "-Wall",
        "-Werror",
        "-target",
        "bpf",
    ])
    // The registers the probes read are those of the machine the binary is for.
    .arg(format!("-D__TARGET_ARCH_{regs}"))
    // The object, and so the binary, must not depend on where the source was checked out.
    .arg(format!("-ffile-prefix-map={}=.", dir.display()))
    .arg("-I")
    .arg(&dir);
    // Debian and Ubuntu keep <asm/types.h>, which <linux/bpf.h> includes, in the multiarch directory, which clang
    // does not search for the BPF target. It is the building machine's; the types are the same on both.
    let multiarch = ["x86_64", "aarch64"]
        .map(|a| PathBuf::from(format!("/usr/include/{a}-linux-gnu")))
        .into_iter()
        .find(|d| d.is_dir());
    if let Some(multiarch) = multiarch {
        cmd.arg("-idirafter").arg(&multiarch);
    }
    cmd.arg("-c")
        .arg(dir.join("klp-watch.bpf.c"))
        .arg("-o")
        .arg(&out);

    let status = cmd.status().unwrap_or_else(|e| {
        panic!(
            "cannot run {clang} to build the eBPF programs ({e}); install clang or set KLPW_CLANG"
        )
    });
    assert!(
        status.success(),
        "{clang} failed to build src/bpf/klp-watch.bpf.c; it needs libbpf's headers (libbpf-dev or libbpf-devel)"
    );
}
