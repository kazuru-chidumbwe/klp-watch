//! Kernel timestamps are CLOCK_MONOTONIC (bpf_ktime_get_ns). Wall time for an event is its
//! monotonic timestamp plus the realtime-minus-monotonic offset, sampled when the event is read.
//! Sampling at every read, not once at start, keeps wall time right across NTP steps on long runs.

/// CLOCK_REALTIME minus CLOCK_MONOTONIC, in nanoseconds, sampled now.
#[cfg(target_os = "linux")]
pub fn realtime_offset_ns() -> i128 {
    // Read monotonic on both sides of realtime and use the midpoint, so the offset error is at
    // most half the time the three calls take.
    let m1 = read(libc::CLOCK_MONOTONIC);
    let r = read(libc::CLOCK_REALTIME);
    let m2 = read(libc::CLOCK_MONOTONIC);
    offset_from(m1, r, m2)
}

/// `r` minus the midpoint of `m1` and `m2`, the monotonic reads taken before and after it.
#[cfg(any(target_os = "linux", test))]
fn offset_from(m1: i128, r: i128, m2: i128) -> i128 {
    r - (m1 + (m2 - m1) / 2)
}

#[cfg(target_os = "linux")]
fn read(clock: libc::clockid_t) -> i128 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is a valid timespec and both clocks always exist on Linux.
    unsafe { libc::clock_gettime(clock, &mut ts) };
    ts.tv_sec as i128 * 1_000_000_000 + ts.tv_nsec as i128
}

/// CLOCK_MONOTONIC now, in nanoseconds (for records that have no kernel timestamp).
#[cfg(target_os = "linux")]
pub fn monotonic_ns() -> u64 {
    read(libc::CLOCK_MONOTONIC) as u64
}

/// Wall time in nanoseconds since the Unix epoch for a monotonic timestamp.
pub fn wall_ns(ts_ns: u64, offset_ns: i128) -> u64 {
    (ts_ns as i128 + offset_ns).max(0) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wall_is_monotonic_plus_offset() {
        assert_eq!(wall_ns(5_000, 1_000_000), 1_005_000);
        assert_eq!(wall_ns(5_000, -10_000), 0);
    }

    #[test]
    fn offset_is_taken_at_the_midpoint_of_the_monotonic_reads() {
        assert_eq!(offset_from(1_000, 50_000, 1_400), 48_800);
        assert_eq!(offset_from(1_000, 50_000, 1_000), 49_000);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn offset_points_at_now() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as i128;
        let derived = wall_ns(monotonic_ns(), realtime_offset_ns()) as i128;
        assert!(
            (derived - now).abs() < 50_000_000,
            "derived {derived}, now {now}"
        );
    }
}
