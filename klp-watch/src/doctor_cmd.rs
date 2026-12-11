//! `klp-watch doctor`: say what klp-watch can do on this host and why not. As root it attaches every probe and
//! detaches it again; otherwise it looks the probe functions up in /proc/kallsyms.

use std::path::Path;

use anyhow::anyhow;
use aya::programs::KProbe;
use klp_watch_common::{HOLD_PROBES, PROBES, SWITCH_PROBES};
use klp_watch_core::doctor::{self, Attach};

pub const USAGE: &str = "\
klp-watch doctor: check what klp-watch can do on this kernel, and why not.

Usage: klp-watch doctor [--json] [--no-attach]

  --json        one JSON object (schema 1) instead of text
  --no-attach   do not load the eBPF object even when allowed to; look the probes up in /proc/kallsyms

Run it as root to attach the probes (each is detached again at once); without root the probes are only
looked up. Exit status: 0 the eBPF agent works and nothing needs attention, 1 something needs attention
(see the report), 2 this kernel has no live patch support, 3 doctor itself failed.";

/// Load the eBPF object and attach every probe, the hold and switch probes too, once; the probes go away when the object is
/// dropped.
fn attach_all() -> Vec<Attach> {
    let failed = |error: String| -> Vec<Attach> {
        PROBES
            .iter()
            .chain(HOLD_PROBES.iter())
            .chain(SWITCH_PROBES.iter())
            .map(|p| Attach {
                program: p.program.to_string(),
                function: p.function.to_string(),
                attached: false,
                error: Some(error.clone()),
            })
            .collect()
    };
    let mut ebpf = match crate::load_object() {
        Ok(e) => e,
        Err(e) => return failed(format!("{e:#}")),
    };
    PROBES
        .iter()
        .chain(HOLD_PROBES.iter())
        .chain(SWITCH_PROBES.iter())
        .map(|p| {
            let result = (|| -> anyhow::Result<()> {
                let program: &mut KProbe = ebpf
                    .program_mut(p.program)
                    .ok_or_else(|| anyhow!("program {} missing from the eBPF object", p.program))?
                    .try_into()?;
                program.load()?;
                program.attach(p.function, 0)?;
                Ok(())
            })();
            Attach {
                program: p.program.to_string(),
                function: p.function.to_string(),
                attached: result.is_ok(),
                error: result.err().map(|e| format!("{e:#}")),
            }
        })
        .collect()
}

/// Run the command and return the exit status.
pub fn run(args: &[String]) -> anyhow::Result<i32> {
    let (mut json, mut attach) = (false, true);
    for a in args {
        match a.as_str() {
            "--json" => json = true,
            "--no-attach" => attach = false,
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(0);
            }
            other => return Err(anyhow!("unknown argument {other}\n\n{USAGE}")),
        }
    }
    let mut facts = doctor::gather(Path::new("/"));
    if attach && facts.ebpf_privileged() {
        facts.attach = Some(attach_all());
    }
    let report = doctor::evaluate(&facts);
    if json {
        println!("{}", report.json());
    } else {
        print!("{}", report.text());
    }
    Ok(report.exit)
}
