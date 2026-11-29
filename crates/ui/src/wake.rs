//! Noticing that the monitor was suspended and has woken up.
//!
//! On Linux, `CLOCK_BOOTTIME` counts time spent suspended and
//! `CLOCK_MONOTONIC` doesn't, so the difference between them is the total
//! time suspended since boot. It only ever grows, and only across a
//! suspend: comparing it from one tick to the next says when, and for how
//! long, the system slept.

use std::time::Duration;

/// Sleeps shorter than this aren't reported: nothing has really been
/// missed, and the two clocks are read one after the other.
pub const MIN_SLEEP: Duration = Duration::from_secs(2);

/// Time spent suspended since boot, or `None` where that can't be told.
pub fn suspended() -> Option<Duration> {
    #[cfg(target_os = "linux")]
    {
        let read = |clock| {
            let mut ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: `ts` is a valid, writable timespec.
            let ok = unsafe { libc::clock_gettime(clock, &mut ts) } == 0;
            ok.then(|| Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32))
        };
        let boot = read(libc::CLOCK_BOOTTIME)?;
        let mono = read(libc::CLOCK_MONOTONIC)?;
        Some(boot.saturating_sub(mono))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Turns successive [`suspended`] readings into "just woke up after N".
#[derive(Debug, Default)]
pub struct Detector {
    last: Option<Duration>,
}

impl Detector {
    /// Feed the latest reading; how long the system slept since the last
    /// one, if it slept for at least [`MIN_SLEEP`].
    pub fn check(&mut self, suspended: Duration) -> Option<Duration> {
        let before = self.last.replace(suspended)?;
        let slept = suspended.saturating_sub(before);
        (slept >= MIN_SLEEP).then_some(slept)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_each_sleep_once() {
        let s = Duration::from_secs;
        let mut d = Detector::default();
        assert_eq!(d.check(s(100)), None, "the first reading is the baseline");
        assert_eq!(d.check(s(100)), None);
        // Jitter from reading two clocks isn't a sleep.
        assert_eq!(d.check(s(100) + Duration::from_millis(1)), None);
        assert_eq!(d.check(s(3700)), Some(s(3600) - Duration::from_millis(1)));
        assert_eq!(d.check(s(3700)), None, "reported once");
        assert_eq!(d.check(s(3701)), None, "too short to matter");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reads_the_clocks() {
        assert!(suspended().is_some(), "both clocks on Linux");
    }
}
