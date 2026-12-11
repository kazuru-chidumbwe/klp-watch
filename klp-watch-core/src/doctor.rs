//! `klp-watch doctor`: what klp-watch can do on this host, and why not.
//!
//! [`gather`] reads the facts from a filesystem root (`/` on a host, a fixture tree in tests). The caller adds
//! the result of attaching each probe when it can load eBPF ([`Facts::attach`]); without it the probes are
//! only looked up in `/proc/kallsyms`. [`evaluate`] turns the facts into checks, known quirks, the modes that
//! work and the one to use. The modes assume the agent runs as root, as its systemd unit does.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::Path,
};

use klp_watch_common::{HOLD_PROBES, PROBES, SWITCH_PROBES};
use serde::Serialize;

use crate::tasks::TrampolineEffect;

pub const SCHEMA: u32 = 1;

/// Without these the eBPF agent cannot follow a transition: where it starts and ends, and whether enabling
/// the patch succeeded.
const REQUIRED: [&str; 3] = [
    "klp_enable_patch",
    "klp_init_transition",
    "klp_complete_transition",
];

const CAP_DAC_OVERRIDE: u32 = 1;
const CAP_DAC_READ_SEARCH: u32 = 2;
const CAP_SYS_ADMIN: u32 = 21;
const CAP_PERFMON: u32 = 38;
const CAP_BPF: u32 = 39;

/// The result of loading and attaching one probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attach {
    pub program: String,
    pub function: String,
    pub attached: bool,
    pub error: Option<String>,
}

/// Everything the evaluation looks at, read once.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    pub kernel: String,
    /// The machine, as the build of klp-watch running on it names it ("x86_64", "aarch64").
    pub arch: String,
    pub livepatch_sysfs: bool,
    /// The kernel configuration and the file it came from.
    pub config: Option<(String, BTreeMap<String, String>)>,
    pub btf: bool,
    /// The active lockdown level; None without the lockdown LSM.
    pub lockdown: Option<String>,
    pub kprobe_pmu: bool,
    /// Where tracefs is mounted, if it is.
    pub tracefs: Option<String>,
    /// The probe functions found in `/proc/kallsyms`; None when it cannot be read.
    pub kallsyms: Option<BTreeSet<String>>,
    /// `/proc/<pid>/task/<tid>/patch_state` exists for this process.
    pub patch_state: bool,
    pub euid: Option<u32>,
    /// Effective capability set.
    pub caps: u64,
    /// Ksplice modules loaded or the Uptrack client installed.
    pub ksplice: bool,
    /// Attach results, when the caller could load eBPF and tried.
    pub attach: Option<Vec<Attach>>,
    /// The byte offset of the thread id in `struct task_struct`, from the kernel's BTF, which the hold probes need.
    pub task_pid_offset: Option<Result<u32, String>>,
}

impl Facts {
    fn cap(&self, n: u32) -> bool {
        (self.caps >> n) & 1 == 1
    }

    /// May load the eBPF object and attach kprobes.
    pub fn ebpf_privileged(&self) -> bool {
        self.cap(CAP_SYS_ADMIN) || (self.cap(CAP_BPF) && self.cap(CAP_PERFMON))
    }

    /// May read `patch_state` of every task, not only its own (the file is mode 0400).
    fn reads_all_tasks(&self) -> bool {
        self.euid == Some(0) || self.cap(CAP_DAC_OVERRIDE) || self.cap(CAP_DAC_READ_SEARCH)
    }

    fn config(&self, key: &str) -> Option<&str> {
        self.config
            .as_ref()
            .and_then(|(_, v)| v.get(key))
            .map(String::as_str)
    }

    /// (major, minor) of the running kernel.
    pub fn version(&self) -> Option<(u32, u32)> {
        let mut it = self.kernel.split(['.', '-']);
        Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?))
    }

    /// What a task under a BPF trampoline does to a transition on this kernel, by its unwinder.
    pub fn trampoline_effect(&self) -> Option<TrampolineEffect> {
        TrampolineEffect::of(
            &self.arch,
            self.version(),
            self.config("CONFIG_UNWINDER_ORC") == Some("y"),
            self.config("CONFIG_UNWINDER_FRAME_POINTER") == Some("y"),
            self.config("CONFIG_DYNAMIC_FTRACE_WITH_JMP") == Some("y"),
        )
    }
}

/// [`Facts::trampoline_effect`] for the kernel under `root` (normally /), reading only its release and
/// configuration.
pub fn trampoline_effect(root: &Path) -> Option<TrampolineEffect> {
    let kernel = fs::read_to_string(root.join("proc/sys/kernel/osrelease")).ok()?;
    let kernel = kernel.trim().to_string();
    Facts {
        config: read_config(root, &kernel),
        kernel,
        arch: std::env::consts::ARCH.to_string(),
        ..Default::default()
    }
    .trampoline_effect()
}

/// Parse a kernel configuration: `CONFIG_X=value` lines; "is not set" lines and comments are left out.
pub fn parse_config(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|l| l.split_once('='))
        .filter(|(k, _)| k.starts_with("CONFIG_"))
        .map(|(k, v)| (k.to_string(), v.trim().to_string()))
        .collect()
}

fn read_config(root: &Path, release: &str) -> Option<(String, BTreeMap<String, String>)> {
    let boot = format!("boot/config-{release}");
    if let Ok(t) = fs::read_to_string(root.join(&boot)) {
        return Some((format!("/{boot}"), parse_config(&t)));
    }
    let gz = fs::File::open(root.join("proc/config.gz")).ok()?;
    let mut t = String::new();
    flate2::read::GzDecoder::new(gz)
        .read_to_string(&mut t)
        .ok()?;
    Some(("/proc/config.gz".to_string(), parse_config(&t)))
}

/// The level in brackets, as in `none [integrity] confidentiality`.
pub fn parse_lockdown(text: &str) -> Option<String> {
    let start = text.find('[')? + 1;
    let end = start + text[start..].find(']')?;
    Some(text[start..end].to_string())
}

/// The probe functions that appear in a `/proc/kallsyms` text.
pub fn probe_symbols(kallsyms: &str) -> BTreeSet<String> {
    let wanted: BTreeSet<&str> = PROBES
        .iter()
        .chain(HOLD_PROBES.iter())
        .chain(SWITCH_PROBES.iter())
        .map(|p| p.function)
        .collect();
    kallsyms
        .lines()
        .filter_map(|l| l.split_whitespace().nth(2))
        .filter(|name| wanted.contains(name))
        .map(str::to_string)
        .collect()
}

fn status_field<'a>(status: &'a str, key: &str) -> Option<&'a str> {
    status
        .lines()
        .find_map(|l| l.strip_prefix(key))
        .map(str::trim)
}

/// Read every fact except the attach results from a filesystem root.
pub fn gather(root: &Path) -> Facts {
    let read = |p: &str| fs::read_to_string(root.join(p)).ok();
    let kernel = read("proc/sys/kernel/osrelease")
        .unwrap_or_default()
        .trim()
        .to_string();
    let status = read("proc/self/status").unwrap_or_default();
    let tracefs = read("proc/self/mounts").and_then(|m| {
        m.lines()
            .map(|l| l.split_whitespace().collect::<Vec<_>>())
            .filter(|f| f.len() > 2 && f[2] == "tracefs")
            .map(|f| f[1].to_string())
            .min_by_key(|p| p.as_str() != "/sys/kernel/tracing")
    });
    let patch_state = fs::read_dir(root.join("proc/self/task"))
        .ok()
        .and_then(|mut d| d.next())
        .and_then(|e| e.ok())
        .map(|e| e.path().join("patch_state").exists())
        .unwrap_or(false);
    let ksplice = read("proc/modules")
        .map(|m| m.lines().any(|l| l.starts_with("ksplice")))
        .unwrap_or(false)
        || root.join("usr/sbin/uptrack-upgrade").exists();
    Facts {
        config: read_config(root, &kernel),
        livepatch_sysfs: root.join("sys/kernel/livepatch").is_dir(),
        btf: root.join("sys/kernel/btf/vmlinux").exists(),
        lockdown: read("sys/kernel/security/lockdown").and_then(|t| parse_lockdown(&t)),
        kprobe_pmu: root
            .join("sys/bus/event_source/devices/kprobe/type")
            .exists(),
        tracefs,
        kallsyms: read("proc/kallsyms").map(|t| probe_symbols(&t)),
        patch_state,
        euid: status_field(&status, "Uid:")
            .and_then(|v| v.split_whitespace().nth(1))
            .and_then(|v| v.parse().ok()),
        caps: status_field(&status, "CapEff:")
            .and_then(|v| u64::from_str_radix(v, 16).ok())
            .unwrap_or(0),
        ksplice,
        kernel,
        arch: std::env::consts::ARCH.to_string(),
        attach: None,
        task_pid_offset: root
            .join("sys/kernel/btf/vmlinux")
            .exists()
            .then(|| crate::btf::task_pid_offset(&root.join("sys/kernel/btf/vmlinux"))),
    }
}

/// Whether blocked tasks get the kernel's own reason for holding the transition (the hold probes on
/// `klp_check_and_switch_task`, which need the thread id offset from BTF) or one inferred from /proc. Information
/// only: the inferred reason still names running tasks and patched functions on the stack.
fn hold_reason(f: &Facts) -> Check {
    let usable: Vec<Option<bool>> = HOLD_PROBES
        .iter()
        .map(|p| {
            let attached = f
                .attach
                .as_ref()
                .and_then(|v| v.iter().find(|a| a.program == p.program))
                .map(|a| a.attached);
            attached.or_else(|| f.kallsyms.as_ref().map(|k| k.contains(p.function)))
        })
        .collect();
    let inferred = |why: String| {
        check(
            "hold-reason",
            Level::Info,
            format!("inferred from /proc: {why}"),
            None,
        )
    };
    match (&f.task_pid_offset, usable.iter().all(|u| *u == Some(true))) {
        (None, _) => inferred("no kernel BTF (/sys/kernel/btf/vmlinux)".to_string()),
        (Some(Err(e)), _) => inferred(format!("no task_struct.pid offset in the kernel BTF ({e})")),
        (Some(Ok(_)), false) if usable.contains(&Some(false)) => {
            inferred("klp_check_and_switch_task cannot be probed on this kernel".to_string())
        }
        (Some(Ok(_)), false) => inferred("klp_check_and_switch_task was not looked up".to_string()),
        (Some(Ok(off)), true) => check(
            "hold-reason",
            Level::Ok,
            format!("from the kernel (klp_check_and_switch_task; task_struct.pid at byte {off})"),
            None,
        ),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Ok,
    Info,
    Warning,
    Fail,
}

impl Level {
    fn label(self) -> &'static str {
        match self {
            Level::Ok => "ok",
            Level::Info => "info",
            Level::Warning => "warn",
            Level::Fail => "fail",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Check {
    pub id: &'static str,
    pub level: Level,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Probe {
    pub function: String,
    pub program: String,
    pub on_return: bool,
    pub required: bool,
    /// Found in `/proc/kallsyms`; None when it could not be read.
    pub in_kallsyms: Option<bool>,
    /// None when no attach was tried.
    pub attached: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Probe {
    /// Attached when tried, else found in kallsyms; None when neither is known.
    fn usable(&self) -> Option<bool> {
        self.attached.or(self.in_kallsyms)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Quirk {
    pub code: &'static str,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Mode {
    pub works: bool,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Modes {
    pub ebpf_agent: Mode,
    pub no_ebpf_agent: Mode,
    pub status: Mode,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Report {
    pub schema: u32,
    pub kernel: String,
    /// The probes were attached, not only looked up.
    pub verified: bool,
    pub checks: Vec<Check>,
    pub probes: Vec<Probe>,
    pub quirks: Vec<Quirk>,
    pub modes: Modes,
    /// ebpf-agent, no-ebpf-agent or none.
    pub recommended: &'static str,
    /// 0 the eBPF agent works and nothing needs attention, 1 something does, 2 nothing to watch here.
    pub exit: i32,
}

fn check(id: &'static str, level: Level, message: impl Into<String>, hint: Option<&str>) -> Check {
    Check {
        id,
        level,
        message: message.into(),
        hint: hint.map(str::to_string),
    }
}

fn probes(f: &Facts) -> Vec<Probe> {
    PROBES
        .iter()
        .map(|p| {
            let a = f
                .attach
                .as_ref()
                .and_then(|v| v.iter().find(|a| a.program == p.program));
            Probe {
                function: p.function.to_string(),
                program: p.program.to_string(),
                on_return: p.on_return,
                required: REQUIRED.contains(&p.function),
                in_kallsyms: f.kallsyms.as_ref().map(|k| k.contains(p.function)),
                attached: a.map(|a| a.attached),
                error: a.and_then(|a| a.error.clone()),
            }
        })
        .collect()
}

pub fn evaluate(f: &Facts) -> Report {
    let probes = probes(f);
    let verified = f.attach.is_some();
    let mut checks = Vec::new();

    let livepatch = f.livepatch_sysfs;
    checks.push(if livepatch {
        check("livepatch", Level::Ok, "/sys/kernel/livepatch present", None)
    } else {
        check(
            "livepatch",
            Level::Fail,
            "/sys/kernel/livepatch absent: this kernel has no live patch support (CONFIG_LIVEPATCH)",
            Some("klp-watch has nothing to watch on this kernel."),
        )
    });

    let confidentiality = f.lockdown.as_deref() == Some("confidentiality");
    checks.push(match f.lockdown.as_deref() {
        None => check("lockdown", Level::Ok, "no lockdown LSM", None),
        Some("none") => check("lockdown", Level::Ok, "none", None),
        Some("integrity") => check(
            "lockdown",
            Level::Ok,
            "integrity: kprobes and BPF tracing are still allowed",
            None,
        ),
        Some(level) if confidentiality => check(
            "lockdown",
            Level::Fail,
            format!("{level}: the kernel refuses kprobes, perf and BPF reads of kernel memory"),
            Some(
                "Use `klp-watch agent --no-ebpf`. Lockdown can be raised at run time but never lowered; \
                 the level comes from the kernel command line (lockdown=) or the distribution's Secure Boot policy.",
            ),
        ),
        Some(level) => check("lockdown", Level::Info, format!("{level} (unknown level)"), None),
    });

    // In a configuration, an option that is not set has no line at all.
    let kprobes_off = f.config.is_some() && f.config("CONFIG_KPROBES") != Some("y");
    let kprobe_path = !kprobes_off && (f.kprobe_pmu || f.tracefs.is_some());
    checks.push(if kprobes_off {
        check(
            "kprobes",
            Level::Fail,
            "the kernel is built without kprobes (CONFIG_KPROBES)",
            Some("Use `klp-watch agent --no-ebpf`."),
        )
    } else if f.kprobe_pmu {
        check("kprobes", Level::Ok, "perf kprobe PMU present", None)
    } else if let Some(t) = &f.tracefs {
        check(
            "kprobes",
            Level::Warning,
            format!("no perf kprobe PMU; probes attach through {t}/kprobe_events"),
            None,
        )
    } else {
        check(
            "kprobes",
            Level::Fail,
            "no perf kprobe PMU and tracefs is not mounted, so no probe can attach",
            Some("Mount tracefs (mount -t tracefs nodev /sys/kernel/tracing) or use `klp-watch agent --no-ebpf`."),
        )
    });

    checks.push(match &f.tracefs {
        Some(t) => check("tracefs", Level::Info, format!("mounted at {t}"), None),
        None => check(
            "tracefs",
            Level::Info,
            "not mounted (needed only without the kprobe PMU)",
            None,
        ),
    });
    checks.push(check(
        "btf",
        Level::Info,
        if f.btf {
            "/sys/kernel/btf/vmlinux present (not needed by this version)"
        } else {
            "/sys/kernel/btf/vmlinux absent (not needed by this version)"
        },
        None,
    ));
    checks.push(match &f.config {
        Some((src, _)) => check("config", Level::Info, format!("kernel configuration read from {src}"), None),
        None => check(
            "config",
            Level::Info,
            format!(
                "no kernel configuration found (/boot/config-{}, /proc/config.gz): build checks skipped",
                f.kernel
            ),
            None,
        ),
    });

    checks.push(if f.ebpf_privileged() {
        check(
            "privileges",
            Level::Ok,
            if f.euid == Some(0) {
                "root"
            } else {
                "may load eBPF (CAP_BPF and CAP_PERFMON, or CAP_SYS_ADMIN)"
            },
            None,
        )
    } else {
        check(
            "privileges",
            Level::Warning,
            "not root: probes were looked up in /proc/kallsyms, not attached",
            Some("Run `sudo klp-watch doctor` to attach them."),
        )
    });

    let missing = |required: bool| -> Vec<String> {
        probes
            .iter()
            .filter(|p| p.required == required && p.usable() == Some(false))
            .map(|p| p.program.clone())
            .collect()
    };
    let (missing_required, missing_optional) = (missing(true), missing(false));
    let unknown = probes.iter().all(|p| p.usable().is_none());
    let usable = probes.iter().filter(|p| p.usable() == Some(true)).count();
    let how = if verified {
        "attached"
    } else {
        "found in /proc/kallsyms"
    };
    checks.push(if unknown {
        check(
            "probes",
            Level::Warning,
            "not checked: /proc/kallsyms could not be read",
            Some("Run `sudo klp-watch doctor` to attach them."),
        )
    } else if !missing_required.is_empty() {
        check(
            "probes",
            Level::Fail,
            format!(
                "{usable} of {} {how}; missing the ones every transition needs: {}",
                probes.len(),
                missing_required.join(", ")
            ),
            Some("Use `klp-watch agent --no-ebpf`; see the probe list for the errors."),
        )
    } else if !missing_optional.is_empty() {
        check(
            "probes",
            Level::Warning,
            format!(
                "{usable} of {} {how}; events from {} will be missing",
                probes.len(),
                missing_optional.join(", ")
            ),
            None,
        )
    } else {
        check(
            "probes",
            Level::Ok,
            format!("{usable} of {} {how}", probes.len()),
            None,
        )
    });
    checks.push(hold_reason(f));

    if livepatch {
        checks.push(if !f.patch_state {
            check(
                "tasks",
                Level::Warning,
                "no /proc/<pid>/task/<tid>/patch_state: tasks that hold up a transition cannot be found",
                None,
            )
        } else if f.reads_all_tasks() {
            check("tasks", Level::Ok, "patch_state readable for every task", None)
        } else {
            check(
                "tasks",
                Level::Info,
                "patch_state readable for this user's tasks only (root sees every task)",
                None,
            )
        });
    }

    let mut quirks = Vec::new();
    if f.ksplice {
        quirks.push(Quirk {
            code: "ksplice",
            message: "Ksplice found: its updates do not use /sys/kernel/livepatch, so klp-watch cannot see them"
                .into(),
        });
    }
    if livepatch && f.version().is_some_and(|v| v < (5, 18)) {
        quirks.push(Quirk {
            code: "force-marks-all",
            message: "before Linux 5.18, forcing a transition marks every loaded patch as forced, and the module of \
                      a forced patch can never be unloaded (changed in 5.18 by 2957308343fa; a vendor kernel may \
                      carry the change)"
                .into(),
        });
    }
    if livepatch && let Some(effect) = f.trampoline_effect() {
        quirks.push(Quirk {
            code: "bpf-trampoline",
            message: match effect {
                TrampolineEffect::Stall => {
                    "a task asleep in a function traced by a BPF fexit or fmod_ret program holds every transition: \
                     before Linux 6.19 the ORC unwinder cannot walk the trampoline reliably (changed by \
                     01bc3b6db18d; a vendor kernel may carry the change)"
                }
                TrampolineEffect::HiddenCaller => {
                    "with the frame-pointer unwinder, the stack of a task asleep in a function traced by a BPF fexit \
                     or fmod_ret program lacks that function's caller, so a transition can complete while the \
                     caller still runs code the patch replaces (changed in 6.19 by 402e44b31e9d, \
                     CONFIG_DYNAMIC_FTRACE_WITH_JMP)"
                }
            }
            .into(),
        });
    }
    let refused: Vec<&str> = [
        "CONFIG_X86_KERNEL_IBT",
        "CONFIG_GCC_PLUGIN_LATENT_ENTROPY",
        "CONFIG_GCC_PLUGIN_RANDSTRUCT",
    ]
    .into_iter()
    .filter(|k| f.config(k) == Some("y"))
    .collect();
    if !refused.is_empty() {
        quirks.push(Quirk {
            code: "kpatch-build-refuses",
            message: format!(
                "kpatch-build refuses this kernel ({} \"not supported\"); its patches come from klp-build or the \
                 vendor",
                refused.join(", ")
            ),
        });
    }

    let ebpf_reason = if !livepatch {
        "no live patch support".to_string()
    } else if confidentiality {
        "lockdown confidentiality refuses kprobes".to_string()
    } else if !kprobe_path {
        "no way to attach kprobes".to_string()
    } else if unknown {
        "probes not checked".to_string()
    } else if !missing_required.is_empty() {
        format!("probes missing: {}", missing_required.join(", "))
    } else if verified {
        "all required probes attached".to_string()
    } else {
        "required probes found in /proc/kallsyms (not attached)".to_string()
    };
    let ebpf_works =
        livepatch && !confidentiality && kprobe_path && !unknown && missing_required.is_empty();
    let lp = |ok: &str| Mode {
        works: livepatch,
        reason: if livepatch {
            ok.to_string()
        } else {
            "no live patch support".to_string()
        },
    };
    let modes = Modes {
        ebpf_agent: Mode {
            works: ebpf_works,
            reason: ebpf_reason,
        },
        no_ebpf_agent: lp("polls /sys/kernel/livepatch and patch_state; root sees every task"),
        status: lp("reads /sys/kernel/livepatch; no root"),
    };
    let recommended = if ebpf_works {
        "ebpf-agent"
    } else if livepatch {
        "no-ebpf-agent"
    } else {
        "none"
    };
    let attention = checks.iter().any(|c| c.level >= Level::Warning);
    let exit = match (recommended, attention) {
        ("none", _) => 2,
        (_, true) => 1,
        _ => 0,
    };
    Report {
        schema: SCHEMA,
        kernel: f.kernel.clone(),
        verified,
        checks,
        probes,
        quirks,
        modes,
        recommended,
        exit,
    }
}

impl Report {
    pub fn json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// A short report for a person at a terminal.
    pub fn text(&self) -> String {
        let mut s = format!("klp-watch doctor: kernel {}\n\n", self.kernel);
        for c in &self.checks {
            s.push_str(&format!(
                "  {:<5} {:<11} {}\n",
                c.level.label(),
                c.id,
                c.message
            ));
            if let Some(h) = &c.hint {
                s.push_str(&format!("{:<20}what to do: {h}\n", ""));
            }
        }
        let bad: Vec<&Probe> = self
            .probes
            .iter()
            .filter(|p| p.usable() == Some(false))
            .collect();
        if !bad.is_empty() {
            s.push_str("\nProbes not available:\n");
            for p in bad {
                s.push_str(&format!(
                    "  {} on {}{}{}\n",
                    p.program,
                    p.function,
                    if p.required { " (required)" } else { "" },
                    p.error
                        .as_ref()
                        .map(|e| format!(": {e}"))
                        .unwrap_or_default()
                ));
            }
        }
        if !self.quirks.is_empty() {
            s.push_str("\nKnown quirks:\n");
            for q in &self.quirks {
                s.push_str(&format!("  - {}\n", q.message));
            }
        }
        let yn = |m: &Mode| if m.works { "yes" } else { "no " };
        s.push_str(&format!(
            "\nModes:\n  eBPF agent        {}  {}\n  --no-ebpf agent   {}  {}\n  status            {}  {}\n",
            yn(&self.modes.ebpf_agent),
            self.modes.ebpf_agent.reason,
            yn(&self.modes.no_ebpf_agent),
            self.modes.no_ebpf_agent.reason,
            yn(&self.modes.status),
            self.modes.status.reason
        ));
        s.push_str(match self.recommended {
            "ebpf-agent" => "\nRecommended: klp-watch agent\n",
            "no-ebpf-agent" => "\nRecommended: klp-watch agent --no-ebpf\n",
            _ => "\nRecommended: nothing to run on this kernel\n",
        });
        s
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    const ALL: u64 = (1 << 40) - 1;

    /// A host on which everything works: root, Linux 6.8, livepatch, kprobe PMU, tracefs, every probe in
    /// kallsyms, a kernel config, no lockdown LSM.
    fn host(root: &Path) {
        let w = |p: &str, t: &str| {
            let p = root.join(p);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, t).unwrap();
        };
        w("proc/sys/kernel/osrelease", "6.8.0-49-generic\n");
        fs::create_dir_all(root.join("sys/kernel/livepatch")).unwrap();
        w("sys/bus/event_source/devices/kprobe/type", "8\n");
        w("sys/kernel/btf/vmlinux", "");
        w(
            "proc/self/mounts",
            "sysfs /sys sysfs rw 0 0\ntracefs /sys/kernel/tracing tracefs rw 0 0\n",
        );
        let syms: String = PROBES
            .iter()
            .map(|p| format!("0000000000000000 T {}\n", p.function))
            .collect();
        w(
            "proc/kallsyms",
            &format!("0000000000000000 T _stext\n{syms}"),
        );
        w("proc/self/task/42/patch_state", "-1\n");
        w(
            "proc/self/status",
            &format!("Name:\tklp-watch\nUid:\t0\t0\t0\t0\nCapEff:\t{ALL:016x}\n"),
        );
        w(
            "boot/config-6.8.0-49-generic",
            "CONFIG_LIVEPATCH=y\nCONFIG_KPROBES=y\n# CONFIG_X86_KERNEL_IBT is not set\n",
        );
        w("proc/modules", "ext4 1 0 - Live 0x0\n");
    }

    fn attached_all() -> Vec<Attach> {
        PROBES
            .iter()
            .map(|p| Attach {
                program: p.program.into(),
                function: p.function.into(),
                attached: true,
                error: None,
            })
            .collect()
    }

    fn facts(edit: impl FnOnce(&Path)) -> Facts {
        let d = tempfile::tempdir().unwrap();
        host(d.path());
        edit(d.path());
        gather(d.path())
    }

    fn level(r: &Report, id: &str) -> Level {
        r.checks.iter().find(|c| c.id == id).unwrap().level
    }

    #[test]
    fn healthy_root_host_recommends_the_ebpf_agent() {
        let mut f = facts(|_| {});
        // Premise: the fixture reads as intended.
        assert_eq!(f.version(), Some((6, 8)));
        assert!(f.livepatch_sysfs && f.kprobe_pmu && f.patch_state && f.ebpf_privileged());
        let functions: BTreeSet<&str> = PROBES.iter().map(|p| p.function).collect();
        assert_eq!(f.kallsyms.as_ref().unwrap().len(), functions.len());
        assert_eq!(f.tracefs.as_deref(), Some("/sys/kernel/tracing"));
        f.attach = Some(attached_all());
        let r = evaluate(&f);
        assert!(r.verified);
        assert_eq!(r.recommended, "ebpf-agent");
        assert_eq!(r.exit, 0, "{}", r.text());
        assert!(r.quirks.is_empty());
        assert!(r.checks.iter().all(|c| c.level <= Level::Info));
    }

    #[test]
    fn hold_reason_says_where_the_reason_comes_from() {
        let msg = |f: &Facts| {
            let r = evaluate(f);
            let c = r.checks.iter().find(|c| c.id == "hold-reason").unwrap();
            (c.level, c.message.clone())
        };
        // The fixture's BTF file is a placeholder the parser refuses, and its kallsyms has no
        // klp_check_and_switch_task.
        let mut f = facts(|_| {});
        assert!(matches!(f.task_pid_offset, Some(Err(_))));
        f.task_pid_offset = None;
        assert_eq!(
            msg(&f),
            (
                Level::Info,
                "inferred from /proc: no kernel BTF (/sys/kernel/btf/vmlinux)".into()
            )
        );
        f.task_pid_offset = Some(Err("no member pid".into()));
        assert!(
            msg(&f)
                .1
                .contains("no task_struct.pid offset in the kernel BTF (no member pid)")
        );
        f.task_pid_offset = Some(Ok(2432));
        assert!(msg(&f).1.contains("cannot be probed"));
        f.kallsyms
            .as_mut()
            .unwrap()
            .insert("klp_check_and_switch_task".into());
        assert_eq!(
            msg(&f),
            (
                Level::Ok,
                "from the kernel (klp_check_and_switch_task; task_struct.pid at byte 2432)".into()
            )
        );
        // An attach result outranks kallsyms: found but not attachable is inferred.
        let mut attach = attached_all();
        for p in HOLD_PROBES.iter() {
            attach.push(Attach {
                program: p.program.to_string(),
                function: p.function.to_string(),
                attached: p.on_return,
                error: None,
            });
        }
        f.attach = Some(attach);
        assert!(msg(&f).1.contains("cannot be probed"));
        // Information only: the exit status does not change.
        assert_eq!(evaluate(&f).exit, 0);
        // Real BTF on a test host gives the kernel's offset.
        let real = Path::new("/sys/kernel/btf/vmlinux");
        if real.exists() {
            let g = gather(Path::new("/"));
            assert!(matches!(g.task_pid_offset, Some(Ok(o)) if o > 0));
        }
    }

    #[test]
    fn unprivileged_run_predicts_but_says_so() {
        let f = facts(|r| {
            fs::write(
                r.join("proc/self/status"),
                "Uid:\t1000\t1000\t1000\t1000\nCapEff:\t0000000000000000\n",
            )
            .unwrap()
        });
        assert!(!f.ebpf_privileged());
        let r = evaluate(&f);
        assert!(!r.verified);
        assert_eq!(r.recommended, "ebpf-agent");
        assert_eq!(level(&r, "privileges"), Level::Warning);
        assert_eq!(level(&r, "tasks"), Level::Info);
        assert_eq!(r.exit, 1);
        assert!(r.modes.ebpf_agent.reason.contains("not attached"));
    }

    #[test]
    fn bpf_and_perfmon_without_root_may_load() {
        let f = facts(|r| {
            let caps = (1u64 << CAP_BPF) | (1 << CAP_PERFMON);
            fs::write(
                r.join("proc/self/status"),
                format!("Uid:\t998\t998\t998\t998\nCapEff:\t{caps:016x}\n"),
            )
            .unwrap()
        });
        assert!(f.ebpf_privileged());
        assert!(!f.reads_all_tasks());
        // Either one alone is not enough.
        let mut only_bpf = f.clone();
        only_bpf.caps = 1 << CAP_BPF;
        assert!(!only_bpf.ebpf_privileged());
    }

    #[test]
    fn lockdown_levels() {
        assert_eq!(
            parse_lockdown("[none] integrity confidentiality\n").as_deref(),
            Some("none")
        );
        assert_eq!(
            parse_lockdown("none integrity [confidentiality]\n").as_deref(),
            Some("confidentiality")
        );
        assert_eq!(parse_lockdown("garbage"), None);
        for (lvl, want, rec) in [
            ("[none] integrity confidentiality", Level::Ok, "ebpf-agent"),
            ("none [integrity] confidentiality", Level::Ok, "ebpf-agent"),
            (
                "none integrity [confidentiality]",
                Level::Fail,
                "no-ebpf-agent",
            ),
        ] {
            let mut f = facts(|r| {
                let p = r.join("sys/kernel/security/lockdown");
                fs::create_dir_all(p.parent().unwrap()).unwrap();
                fs::write(p, lvl).unwrap();
            });
            f.attach = Some(attached_all());
            let r = evaluate(&f);
            assert_eq!(level(&r, "lockdown"), want, "{lvl}");
            assert_eq!(r.recommended, rec, "{lvl}");
        }
    }

    #[test]
    fn no_livepatch_means_nothing_to_watch() {
        let f = facts(|r| fs::remove_dir(r.join("sys/kernel/livepatch")).unwrap());
        let r = evaluate(&f);
        assert_eq!(r.recommended, "none");
        assert_eq!(r.exit, 2);
        assert!(!r.modes.status.works && !r.modes.no_ebpf_agent.works && !r.modes.ebpf_agent.works);
        assert!(r.checks.iter().all(|c| c.id != "tasks"));
    }

    #[test]
    fn required_probe_missing_falls_back_to_polling() {
        let mut f = facts(|_| {});
        let mut a = attached_all();
        let i = a
            .iter()
            .position(|x| x.function == "klp_complete_transition")
            .unwrap();
        a[i].attached = false;
        a[i].error = Some("No such file or directory".into());
        f.attach = Some(a);
        let r = evaluate(&f);
        assert_eq!(r.recommended, "no-ebpf-agent");
        assert_eq!(level(&r, "probes"), Level::Fail);
        assert!(r.text().contains(
            "on_complete_transition on klp_complete_transition (required): No such file"
        ));
    }

    #[test]
    fn optional_probe_missing_keeps_the_ebpf_agent_with_a_warning() {
        let mut f = facts(|_| {});
        let mut a = attached_all();
        let i = a
            .iter()
            .position(|x| x.function == "klp_cancel_transition")
            .unwrap();
        a[i].attached = false;
        f.attach = Some(a);
        let r = evaluate(&f);
        assert_eq!(r.recommended, "ebpf-agent");
        assert_eq!(level(&r, "probes"), Level::Warning);
        assert_eq!(r.exit, 1);
    }

    #[test]
    fn attach_result_wins_over_kallsyms() {
        // In kallsyms but refused at attach (blacklisted, or the object failed to load): the attach counts.
        let mut f = facts(|_| {});
        f.attach = Some(
            attached_all()
                .into_iter()
                .map(|mut a| {
                    a.attached = false;
                    a.error = Some("load the eBPF object: Operation not permitted".into());
                    a
                })
                .collect(),
        );
        let r = evaluate(&f);
        assert_eq!(r.recommended, "no-ebpf-agent");
        assert!(
            r.probes
                .iter()
                .all(|p| p.in_kallsyms == Some(true) && p.attached == Some(false))
        );
    }

    #[test]
    fn kallsyms_missing_a_required_function_is_predicted() {
        let f = facts(|r| {
            let t = fs::read_to_string(r.join("proc/kallsyms")).unwrap();
            fs::write(
                r.join("proc/kallsyms"),
                t.replace(" T klp_init_transition\n", " T klp_init_transition.cold\n"),
            )
            .unwrap()
        });
        let r = evaluate(&f);
        assert_eq!(r.recommended, "no-ebpf-agent");
        assert!(r.modes.ebpf_agent.reason.contains("on_init_transition"));
    }

    #[test]
    fn force_quirk_up_to_5_17_only() {
        for (rel, quirk) in [
            ("5.14.0-503.el9.x86_64", true),
            ("5.15.0-203-generic", true),
            ("5.17.15", true),
            ("5.18.0", false),
            ("6.12.118+deb13-amd64", false),
        ] {
            let f = facts(|r| {
                fs::write(r.join("proc/sys/kernel/osrelease"), format!("{rel}\n")).unwrap()
            });
            let has = evaluate(&f)
                .quirks
                .iter()
                .any(|q| q.code == "force-marks-all");
            assert_eq!(has, quirk, "{rel}");
        }
    }

    #[test]
    fn bpf_trampoline_quirk_by_unwinder() {
        let with = |config: &str, release: &str| {
            let mut f = facts(|r| {
                fs::write(r.join("proc/sys/kernel/osrelease"), format!("{release}\n")).unwrap();
                fs::write(r.join(format!("boot/config-{release}")), config).unwrap();
            });
            f.arch = "x86_64".into();
            evaluate(&f)
                .quirks
                .iter()
                .find(|q| q.code == "bpf-trampoline")
                .map(|q| q.message.clone())
        };
        let fp = "CONFIG_LIVEPATCH=y\nCONFIG_UNWINDER_FRAME_POINTER=y\n";
        let orc = "CONFIG_LIVEPATCH=y\nCONFIG_UNWINDER_ORC=y\n";
        let jmp = "CONFIG_DYNAMIC_FTRACE_WITH_JMP=y\n";
        let m = with(fp, "6.8.0-147-generic").unwrap();
        assert!(m.contains("lacks that function's caller"), "{m}");
        assert_eq!(with(&format!("{fp}{jmp}"), "7.0.0-44-generic"), None);
        let m = with(orc, "6.12.118+deb13-amd64").unwrap();
        assert!(m.contains("before Linux 6.19"), "{m}");
        assert_eq!(with(&format!("{orc}{jmp}"), "6.19.1"), None);
        // On another machine, nothing.
        let mut f = facts(|r| fs::write(r.join("boot/config-6.8.0-49-generic"), fp).unwrap());
        f.arch = "aarch64".into();
        assert!(
            evaluate(&f)
                .quirks
                .iter()
                .all(|q| q.code != "bpf-trampoline")
        );
    }

    #[test]
    fn trampoline_effect_reads_release_and_config_from_the_root() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(trampoline_effect(d.path()), None);
        host(d.path());
        fs::write(
            d.path().join("boot/config-6.8.0-49-generic"),
            "CONFIG_UNWINDER_FRAME_POINTER=y\n",
        )
        .unwrap();
        let want = (std::env::consts::ARCH == "x86_64").then_some(TrampolineEffect::HiddenCaller);
        assert_eq!(trampoline_effect(d.path()), want);
        // ORC needs the release: 6.8 is before the change in 6.19.
        fs::write(
            d.path().join("boot/config-6.8.0-49-generic"),
            "CONFIG_UNWINDER_ORC=y\n",
        )
        .unwrap();
        let want = (std::env::consts::ARCH == "x86_64").then_some(TrampolineEffect::Stall);
        assert_eq!(trampoline_effect(d.path()), want);
    }

    #[test]
    fn kpatch_build_quirk_from_boot_config_and_config_gz() {
        let f = facts(|r| {
            fs::write(
                r.join("boot/config-6.8.0-49-generic"),
                "CONFIG_LIVEPATCH=y\nCONFIG_X86_KERNEL_IBT=y\n",
            )
            .unwrap()
        });
        let r = evaluate(&f);
        let q = r
            .quirks
            .iter()
            .find(|q| q.code == "kpatch-build-refuses")
            .unwrap();
        assert!(q.message.contains("CONFIG_X86_KERNEL_IBT"));

        // No /boot config: /proc/config.gz is read instead.
        let f = facts(|r| {
            fs::remove_file(r.join("boot/config-6.8.0-49-generic")).unwrap();
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            gz.write_all(b"CONFIG_GCC_PLUGIN_RANDSTRUCT=y\n").unwrap();
            fs::write(r.join("proc/config.gz"), gz.finish().unwrap()).unwrap();
        });
        assert_eq!(f.config.as_ref().unwrap().0, "/proc/config.gz");
        assert!(
            evaluate(&f)
                .quirks
                .iter()
                .any(|q| q.code == "kpatch-build-refuses" && q.message.contains("RANDSTRUCT"))
        );

        // Neither: no quirk, and the report says the checks were skipped.
        let f = facts(|r| fs::remove_file(r.join("boot/config-6.8.0-49-generic")).unwrap());
        let r = evaluate(&f);
        assert!(f.config.is_none());
        assert!(r.quirks.is_empty());
        assert!(
            r.checks
                .iter()
                .any(|c| c.id == "config" && c.message.contains("skipped"))
        );
    }

    #[test]
    fn ksplice_is_named() {
        let f = facts(|r| {
            fs::write(
                r.join("proc/modules"),
                "ksplice_abc123_vmlinux_new 1 0 - Live 0x0\n",
            )
            .unwrap()
        });
        assert!(evaluate(&f).quirks.iter().any(|q| q.code == "ksplice"));
        let f = facts(|r| {
            fs::create_dir_all(r.join("usr/sbin")).unwrap();
            fs::write(r.join("usr/sbin/uptrack-upgrade"), "").unwrap();
        });
        assert!(evaluate(&f).quirks.iter().any(|q| q.code == "ksplice"));
    }

    #[test]
    fn kprobes_paths() {
        // No PMU but tracefs: attach through kprobe_events, with a warning.
        let f =
            facts(|r| fs::remove_dir_all(r.join("sys/bus/event_source/devices/kprobe")).unwrap());
        let r = evaluate(&f);
        assert_eq!(level(&r, "kprobes"), Level::Warning);
        assert_eq!(r.recommended, "ebpf-agent");
        // Neither: no way to attach.
        let f = facts(|r| {
            fs::remove_dir_all(r.join("sys/bus/event_source/devices/kprobe")).unwrap();
            fs::write(r.join("proc/self/mounts"), "sysfs /sys sysfs rw 0 0\n").unwrap();
        });
        let r = evaluate(&f);
        assert_eq!(level(&r, "kprobes"), Level::Fail);
        assert_eq!(r.recommended, "no-ebpf-agent");
        // Built without kprobes: the PMU is irrelevant.
        let f = facts(|r| {
            fs::write(
                r.join("boot/config-6.8.0-49-generic"),
                "CONFIG_LIVEPATCH=y\n# CONFIG_KPROBES is not set\n",
            )
            .unwrap()
        });
        assert_eq!(evaluate(&f).recommended, "no-ebpf-agent");
    }

    #[test]
    fn reading_every_task_needs_root_or_a_dac_capability() {
        let mut f = facts(|_| {});
        f.caps = 0;
        assert!(f.reads_all_tasks(), "root");
        f.euid = Some(1000);
        assert!(!f.reads_all_tasks());
        f.caps = 1 << CAP_DAC_OVERRIDE;
        assert!(f.reads_all_tasks());
        f.caps = 1 << CAP_DAC_READ_SEARCH;
        assert!(f.reads_all_tasks());
        f.caps = 0;
        assert_eq!(level(&evaluate(&f), "tasks"), Level::Info);
        f.euid = Some(0);
        assert_eq!(level(&evaluate(&f), "tasks"), Level::Ok);
    }

    #[test]
    fn tracefs_prefers_its_own_mount_and_skips_short_lines() {
        let mounts = |text: &'static str| {
            facts(move |r| fs::write(r.join("proc/self/mounts"), text).unwrap())
        };
        let f = mounts(
            "none\ntracefs /sys/kernel/debug/tracing tracefs rw 0 0\nshort line\ntracefs /sys/kernel/tracing tracefs rw 0 0\n",
        );
        assert_eq!(f.tracefs.as_deref(), Some("/sys/kernel/tracing"));
        let f = mounts("tracefs /sys/kernel/debug/tracing tracefs rw 0 0\n");
        assert_eq!(f.tracefs.as_deref(), Some("/sys/kernel/debug/tracing"));
    }

    #[test]
    fn hold_reason_without_a_lookup_and_unknown_lockdown() {
        let mut f = facts(|_| {});
        f.kallsyms = None;
        f.task_pid_offset = Some(Ok(2432));
        let r = evaluate(&f);
        let c = r.checks.iter().find(|c| c.id == "hold-reason").unwrap();
        assert_eq!(
            c.message,
            "inferred from /proc: klp_check_and_switch_task was not looked up"
        );
        let mut f = facts(|_| {});
        f.lockdown = Some("newlevel".into());
        assert_eq!(level(&evaluate(&f), "lockdown"), Level::Info);
    }

    #[test]
    fn text_report_and_messages() {
        let msg = |r: &Report, id: &str| {
            r.checks
                .iter()
                .find(|c| c.id == id)
                .unwrap()
                .message
                .clone()
        };
        let mut f = facts(|_| {});
        f.attach = Some(attached_all());
        let r = evaluate(&f);
        assert_eq!(msg(&r, "privileges"), "root");
        let n = PROBES.len();
        assert_eq!(msg(&r, "probes"), format!("{n} of {n} attached"));
        let text = r.text();
        assert!(
            text.contains("  ok    livepatch   /sys/kernel/livepatch present\n"),
            "{text}"
        );
        assert!(!text.contains("Known quirks"), "{text}");
        assert!(text.ends_with("\nRecommended: klp-watch agent\n"), "{text}");
        // Not root, but allowed to load eBPF.
        let mut g = f.clone();
        g.euid = Some(998);
        assert!(msg(&evaluate(&g), "privileges").starts_with("may load eBPF"));
        // A quirk is listed.
        let mut g = f.clone();
        g.ksplice = true;
        let text = evaluate(&g).text();
        assert!(
            text.contains("\nKnown quirks:\n  - Ksplice found"),
            "{text}"
        );
        // Polling, and nothing at all.
        let mut g = f.clone();
        g.lockdown = Some("confidentiality".into());
        assert!(
            evaluate(&g)
                .text()
                .ends_with("\nRecommended: klp-watch agent --no-ebpf\n")
        );
        let mut g = f.clone();
        g.livepatch_sysfs = false;
        assert!(
            evaluate(&g)
                .text()
                .ends_with("\nRecommended: nothing to run on this kernel\n")
        );
    }

    #[test]
    fn json_has_schema_and_modes() {
        let mut f = facts(|_| {});
        f.attach = Some(attached_all());
        let v: serde_json::Value = serde_json::from_str(&evaluate(&f).json()).unwrap();
        assert_eq!(v["schema"], 1);
        assert_eq!(v["recommended"], "ebpf-agent");
        assert_eq!(v["modes"]["ebpf_agent"]["works"], true);
        assert_eq!(v["probes"].as_array().unwrap().len(), PROBES.len());
        assert_eq!(v["exit"], 0);
    }
}
