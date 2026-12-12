//! Writing out the recording before the system sleeps.
//!
//! The recorder buffers up to 10 s of data. A machine that runs out of
//! battery while suspended never wakes to write it, so before sleeping,
//! logind is asked to wait (a "delay" inhibitor lock) while it is written
//! out. logind waits at most `InhibitDelayMaxSec` (5 s by default) for that.
//!
//! Without logind (no system bus, another init system, a container) this
//! does nothing, and sleeping just loses what was buffered, as before.

use std::time::Duration;

use futures_lite::StreamExt;
use zbus::{Connection, OwnedFd, Proxy, block_on};

use crate::pipeline::RecorderHandle;

/// Longest to hold up sleeping while the recording is written.
const FLUSH_TIMEOUT: Duration = Duration::from_secs(2);

/// Hold off sleep while `recorder` writes out, from a thread of its own.
pub fn flush_before_sleep(recorder: RecorderHandle) {
    let spawned = std::thread::Builder::new()
        .name("sysmon-sleep".into())
        .spawn(move || {
            if let Err(e) = run(&recorder) {
                tracing::info!(error = %e, "not writing out the recording before sleep");
            }
        });
    if let Err(e) = spawned {
        tracing::warn!(error = %e, "couldn't watch for sleep");
    }
}

// Each call to zbus is driven with `block_on` on this thread, one at a time,
// so that writing out and taking the lock again stay plain function calls.
// Nothing reads the bus in between; what logind sends meanwhile waits for
// the next call.
fn run(recorder: &RecorderHandle) -> zbus::Result<()> {
    let bus = block_on(Connection::system())?;
    let logind = block_on(Proxy::new(
        &bus,
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    ))?;
    // Listen first, so no PrepareForSleep can slip by after the lock is taken.
    let mut signals = block_on(logind.receive_signal("PrepareForSleep"))?;
    let mut gate = Gate {
        lock: Some(block_on(inhibit(&logind))?),
    };
    tracing::debug!("holding off sleep to write out the recording");
    while let Some(signal) = block_on(signals.next()) {
        let starting: bool = signal.body().deserialize()?;
        gate.prepare_for_sleep(
            starting,
            || recorder.flush(FLUSH_TIMEOUT),
            || {
                block_on(inhibit(&logind))
                    .inspect_err(|e| tracing::warn!(error = %e, "couldn't hold off sleep again"))
                    .ok()
            },
        );
    }
    Ok(())
}

/// Take a lock that makes logind wait before sleeping, until it is dropped.
async fn inhibit(logind: &Proxy<'_>) -> zbus::Result<OwnedFd> {
    logind
        .call(
            "Inhibit",
            &("sleep", "sysmon", "Writing out the recording", "delay"),
        )
        .await
}

/// The lock, and what to do with it as the system goes to sleep and wakes.
struct Gate<L> {
    lock: Option<L>,
}

impl<L> Gate<L> {
    /// On `PrepareForSleep(starting)`: before sleeping, write out, then let
    /// go so the system can sleep; on waking, take the lock again.
    fn prepare_for_sleep(
        &mut self,
        starting: bool,
        write_out: impl FnOnce(),
        take: impl FnOnce() -> Option<L>,
    ) {
        if starting {
            write_out();
            self.lock = None;
        } else if self.lock.is_none() {
            self.lock = take();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Gate;
    use std::cell::Cell;
    use std::rc::Rc;

    /// A lock that counts how many of its kind are held.
    struct Lock(Rc<Cell<u32>>);
    impl Drop for Lock {
        fn drop(&mut self) {
            self.0.set(self.0.get() - 1);
        }
    }

    #[test]
    fn writes_out_then_lets_go_and_locks_again_on_waking() {
        let held = Rc::new(Cell::new(0));
        let take = || {
            held.set(held.get() + 1);
            Some(Lock(held.clone()))
        };
        let mut gate = Gate { lock: take() };
        let written = Cell::new(0);
        gate.prepare_for_sleep(
            true,
            || {
                assert_eq!(held.get(), 1, "still holding sleep off while writing");
                written.set(written.get() + 1);
            },
            take,
        );
        assert_eq!((written.get(), held.get()), (1, 0), "written, then let go");
        gate.prepare_for_sleep(false, || unreachable!(), take);
        assert_eq!(held.get(), 1, "locked again on waking");
        // A wake without a sleep before it doesn't take a second lock.
        gate.prepare_for_sleep(false, || unreachable!(), take);
        assert_eq!(held.get(), 1);
    }

    /// Against the real logind: run with `--ignored` on a systemd machine,
    /// and `systemd-inhibit --list` shows sysmon meanwhile.
    #[test]
    #[ignore]
    fn takes_a_delay_lock_from_logind() {
        let bus = zbus::block_on(zbus::Connection::system()).unwrap();
        let logind = zbus::block_on(zbus::Proxy::new(
            &bus,
            "org.freedesktop.login1",
            "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager",
        ))
        .unwrap();
        let _lock = zbus::block_on(super::inhibit(&logind)).unwrap();
        let out = std::process::Command::new("systemd-inhibit")
            .args(["--list", "--no-pager"])
            .output()
            .unwrap();
        let list = String::from_utf8_lossy(&out.stdout);
        assert!(
            list.lines()
                .any(|l| l.contains("sysmon") && l.contains("delay")),
            "{list}"
        );
    }
}
