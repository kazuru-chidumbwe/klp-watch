//! Everything klp-watch does that needs no eBPF: the JSON records it prints, decoding ring buffer
//! events, turning kernel timestamps into wall time, reading `/sys/kernel/livepatch`, and finding
//! the tasks that hold up a transition from `/proc/<pid>/task/<tid>/patch_state`.

pub mod agent;
pub mod btf;
pub mod clock;
pub mod cves;
pub mod doctor;
pub mod jsonlog;
pub mod notify;
pub mod record;
pub mod status;
pub mod sysfs;
pub mod tasks;
pub mod transitions;

pub use record::Record;
