//! Background threads feeding the UI: ingest plus recorder for live data, and
//! the model's replay engine for recordings.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use sysmon_ingest::{Event, RawDatagram, Rejections, Sinks};
use sysmon_model::{ReplayHandle, ReplaySource};
use sysmon_store::{Recorder, Retention};

const EVENT_QUEUE: usize = 4096;
const RAW_QUEUE: usize = 16 * 1024;
const FLUSH_EVERY: Duration = Duration::from_secs(10);
const PRUNE_EVERY: Duration = Duration::from_secs(600);

pub struct Recording {
    pub dir: PathBuf,
    pub retention: Retention,
}

/// Writes out what the recorder has buffered, and stops it. Cheap to clone.
#[derive(Clone)]
pub struct RecorderHandle {
    control: flume::Sender<Control>,
}

/// A request to the recorder thread, answered on the sender once done.
enum Control {
    /// Write everything out and keep recording.
    Flush(flume::Sender<()>),
    /// Write everything out and stop.
    Stop(flume::Sender<()>),
}

impl RecorderHandle {
    /// Write everything received so far to disk and stop recording. Returns
    /// once that's done (or after `timeout`, if the disk is stuck).
    pub fn stop(&self, timeout: Duration) {
        self.ask(Control::Stop, timeout);
    }

    /// Write everything received so far to disk, and carry on recording:
    /// before the system sleeps, which it may not wake from. Returns once
    /// that's done (or after `timeout`).
    pub fn flush(&self, timeout: Duration) {
        self.ask(Control::Flush, timeout);
    }

    fn ask(&self, request: fn(flume::Sender<()>) -> Control, timeout: Duration) {
        let (done_tx, done_rx) = flume::bounded(1);
        if self.control.send_timeout(request(done_tx), timeout).is_ok() {
            let _ = done_rx.recv_timeout(timeout);
        }
    }
}

/// What the UI gets from a running receiver.
pub struct Live {
    /// The address it listens on, to tell agents where to send.
    pub listen: SocketAddr,
    /// Whether it only accepts data encrypted with a key.
    pub keyed: bool,
    /// Datagrams it turned away, to say why an agent isn't showing up.
    pub rejections: Arc<Rejections>,
    /// The receiver started with it. Taken by the app.
    pub running: Option<Running>,
    /// Starts another receiver, like the first, once that one has stopped.
    pub restarter: Restarter,
}

/// One receive thread and its events.
pub struct Running {
    pub events: flume::Receiver<Event>,
    /// Joined once `events` closes, to say why it stopped.
    pub thread: std::thread::JoinHandle<sysmon_ingest::Stopped>,
}

/// Everything needed to start a receiver: the socket's address and key,
/// and where its datagrams go. It holds a sender to the recorder, so the
/// recorder keeps running between one receiver stopping and the next.
pub struct Restarter {
    listen: SocketAddr,
    opener: sysmon_proto::Opener,
    raw: Option<flume::Sender<RawDatagram>>,
    rejections: Arc<Rejections>,
}

impl Restarter {
    /// Bind the socket and start receiving, with a fresh events channel.
    /// Only once the last receiver has stopped: it holds the port till then.
    pub fn start(&self) -> std::io::Result<Running> {
        let (events_tx, events) = flume::bounded(EVENT_QUEUE);
        let thread = sysmon_ingest::spawn(
            self.listen,
            self.opener.clone(),
            Sinks {
                events: events_tx,
                raw: self.raw.clone(),
                rejections: self.rejections.clone(),
            },
        )?;
        Ok(Running { events, thread })
    }
}

/// Why the receive thread ended, for the UI; `None` if it ended because
/// the UI stopped reading, which needs no saying.
pub fn stopped_reason(joined: std::thread::Result<sysmon_ingest::Stopped>) -> Option<String> {
    match joined {
        Ok(Some(e)) => Some(e.to_string()),
        Ok(None) => None,
        Err(panic) => Some(
            panic
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| panic.downcast_ref::<String>().cloned())
                .map_or_else(|| "it crashed".into(), |m| format!("it crashed: {m}")),
        ),
    }
}

pub fn start_live(
    listen: SocketAddr,
    opener: sysmon_proto::Opener,
    recording: Option<Recording>,
) -> anyhow::Result<(Live, Option<RecorderHandle>)> {
    let (raw, handle) = match recording {
        Some(rec) => {
            let (tx, rx) = flume::bounded(RAW_QUEUE);
            let (control, control_rx) = flume::bounded(4);
            std::thread::Builder::new()
                .name("sysmon-recorder".into())
                .spawn(move || record(rec, rx, control_rx))?;
            (Some(tx), Some(RecorderHandle { control }))
        }
        None => (None, None),
    };
    let rejections = Arc::new(Rejections::default());
    let keyed = opener.has_key();
    let restarter = Restarter {
        listen,
        opener,
        raw,
        rejections: rejections.clone(),
    };
    let running = restarter
        .start()
        .with_context(|| format!("listening on {listen}"))?;
    let live = Live {
        listen,
        keyed,
        rejections,
        running: Some(running),
        restarter,
    };
    Ok((live, handle))
}

/// A live receiver on a free localhost port, already stopped (as if its
/// socket had failed), so it can be restarted.
#[cfg(test)]
pub(crate) fn stopped_live() -> Live {
    let addr = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let (mut live, _) = start_live(addr, sysmon_proto::Opener::new(None), None).unwrap();
    let Running { events, thread } = live.running.take().unwrap();
    // With nobody reading, the next event it has makes it stop.
    drop(events);
    send_sample(addr, 0);
    assert!(thread.join().unwrap().is_none());
    live
}

/// Send `addr` one complete sample, numbered `seq`.
#[cfg(test)]
pub(crate) fn send_sample(addr: SocketAddr, seq: u32) {
    let system = sysmon_proto::SystemSample {
        ts_unix_ns: 1 + seq as u64,
        ..Default::default()
    };
    let agent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    for d in sysmon_proto::encode_sample(1, 2, seq, &system, &[], &[]).unwrap() {
        agent.send_to(&d, addr).unwrap();
    }
}

fn record(rec: Recording, rx: flume::Receiver<RawDatagram>, control: flume::Receiver<Control>) {
    tracing::info!(dir = %rec.dir.display(), ?rec.retention, "recording");
    let mut recorder = Recorder::new(&rec.dir);
    let mut last_flush = Instant::now();
    let mut last_prune: Option<Instant> = None;
    let append = |recorder: &mut Recorder, raw: RawDatagram| {
        // Stored decompressed: blocks of plain datagrams compress together
        // to about half the size of datagrams the agent compressed one by
        // one (11 vs 20 MB per host-hour). Decoding needs it anyway.
        let Ok(plain) = sysmon_proto::seal::decompressed(&raw.bytes) else {
            return;
        };
        // The header says which host and boot the datagram belongs to.
        // Blocks with error log lines are marked, so opening a recording
        // finds them for the timeline without reading all of it.
        if let Ok((h, msg)) = sysmon_proto::decode(&plain)
            && let Err(e) = recorder.append_marked(
                h.host_id,
                h.boot_id,
                raw.recv_ts_ns,
                &plain,
                sysmon_model::logs::has_errors(&msg),
            )
        {
            tracing::error!(error = %e, "recording failed");
        }
    };
    loop {
        if let Ok(request) = control.try_recv() {
            // Take what's already queued, then write it all out.
            for raw in rx.try_iter() {
                append(&mut recorder, raw);
            }
            match request {
                Control::Stop(done) => {
                    write_out(&mut recorder);
                    let _ = done.send(());
                    return;
                }
                Control::Flush(done) => {
                    match recorder.maintain(sysmon_ingest::unix_now_ns()) {
                        Ok(()) => tracing::debug!("recording flushed"),
                        Err(e) => tracing::error!(error = %e, "flushing recording failed"),
                    }
                    last_flush = Instant::now();
                    let _ = done.send(());
                }
            }
        }
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(raw) => append(&mut recorder, raw),
            Err(flume::RecvTimeoutError::Timeout) => {}
            Err(flume::RecvTimeoutError::Disconnected) => break,
        }
        if last_flush.elapsed() >= FLUSH_EVERY {
            if let Err(e) = recorder.maintain(sysmon_ingest::unix_now_ns()) {
                tracing::error!(error = %e, "flushing recording failed");
            }
            last_flush = Instant::now();
        }
        let has_policy = rec.retention.max_age.is_some() || rec.retention.max_bytes.is_some();
        if has_policy && last_prune.is_none_or(|t| t.elapsed() >= PRUNE_EVERY) {
            match sysmon_store::prune(&rec.dir, &rec.retention, sysmon_ingest::unix_now_ns()) {
                Ok(r) if r.removed_segments > 0 => tracing::info!(
                    removed = r.removed_segments,
                    freed_bytes = r.removed_bytes,
                    kept_bytes = r.kept_bytes,
                    "pruned recordings"
                ),
                Ok(_) => {}
                Err(e) => tracing::error!(error = %e, "pruning recordings failed"),
            }
            last_prune = Some(Instant::now());
        }
    }
    write_out(&mut recorder);
}

/// Write out what the recorder still holds, saying whether that worked.
fn write_out(recorder: &mut Recorder) {
    match recorder.flush() {
        Ok(()) => tracing::info!("recording written"),
        Err(e) => tracing::error!(error = %e, "writing the recording failed"),
    }
}

/// Open a recording and start playing it.
pub fn open_replay(path: &Path, speed: f64) -> anyhow::Result<ReplayHandle> {
    let source = ReplaySource::open(path).with_context(|| format!("reading {}", path.display()))?;
    if source.time_range().is_none() {
        anyhow::bail!("no recorded data under {}", path.display());
    }
    Ok(sysmon_model::replay::spawn(source, speed)?)
}

#[cfg(test)]
mod tests {
    // Explicit imports: the gpui glob elsewhere would shadow `#[test]`.
    use super::{RecorderHandle, Recording, start_live};
    use std::net::{SocketAddr, UdpSocket};
    use std::path::PathBuf;
    use std::time::Duration;
    use sysmon_ingest::Event;
    use sysmon_model::ReplaySource;

    /// A receiver recording to its own directory, and an agent's socket to
    /// send it datagrams. The directory goes when it's dropped.
    struct Rig {
        dir: PathBuf,
        addr: SocketAddr,
        agent: UdpSocket,
        recorder: RecorderHandle,
        _live: super::Live,
    }

    #[test]
    fn a_stopped_receiver_can_be_started_again() {
        let live = super::stopped_live();
        // The port is free again: a new receiver binds it and gets data.
        let running = live.restarter.start().expect("rebinds the port");
        super::send_sample(live.listen, 1);
        let event = running
            .events
            .recv_timeout(Duration::from_secs(5))
            .expect("data from the new receiver");
        assert!(matches!(event, Event::Frame(f) if f.seq == 1));
        // While it runs, it holds the port.
        assert!(live.restarter.start().is_err());
    }

    #[test]
    fn why_the_receiver_stopped() {
        use super::stopped_reason;
        let failed = Ok(Some(std::io::Error::other("socket gone")));
        assert_eq!(stopped_reason(failed).as_deref(), Some("socket gone"));
        // The UI went away first: nothing to say.
        assert_eq!(stopped_reason(Ok(None)), None);
        let panicked = std::thread::spawn(|| -> sysmon_ingest::Stopped { panic!("oops") }).join();
        assert_eq!(
            stopped_reason(panicked).as_deref(),
            Some("it crashed: oops")
        );
    }

    impl Rig {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("sysmon-ui-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            // A free port for the receiver.
            let addr = UdpSocket::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap();
            let (live, recorder) = start_live(
                addr,
                sysmon_proto::Opener::new(None),
                Some(Recording {
                    dir: dir.clone(),
                    retention: Default::default(),
                }),
            )
            .unwrap();
            Self {
                dir,
                addr,
                agent: UdpSocket::bind("127.0.0.1:0").unwrap(),
                recorder: recorder.unwrap(),
                _live: live,
            }
        }

        fn send<D: AsRef<[u8]>>(&self, datagrams: impl IntoIterator<Item = D>) {
            for d in datagrams {
                self.agent.send_to(d.as_ref(), self.addr).unwrap();
            }
        }

        /// Give the receiver time to take what was sent, then stop recording.
        fn stop(&self) {
            std::thread::sleep(Duration::from_millis(300));
            self.recorder.stop(Duration::from_secs(2));
        }

        fn first_segment(&self) -> PathBuf {
            sysmon_store::list_segments(&self.dir).unwrap()[0]
                .path
                .clone()
        }
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn stopping_writes_out_everything_received() {
        let rig = Rig::new("stop");
        // Three small samples: far less than a block, so nothing is written
        // until the recorder is stopped.
        let now = sysmon_ingest::unix_now_ns();
        for seq in 0..3u32 {
            let system = sysmon_proto::SystemSample {
                ts_unix_ns: now + seq as u64 * 1_000_000_000,
                ..Default::default()
            };
            rig.send(sysmon_proto::encode_sample(1, 2, seq, &system, &[], &[]).unwrap());
        }
        rig.stop();
        let mut src = ReplaySource::open(&rig.dir).unwrap();
        let frames = std::iter::from_fn(|| src.next_event())
            .filter(|e| matches!(e, Event::Frame(_)))
            .count();
        assert_eq!(frames, 3, "all samples on disk right after stop()");
    }

    #[test]
    fn flushing_writes_out_and_keeps_recording() {
        let rig = Rig::new("flush");
        let now = sysmon_ingest::unix_now_ns();
        let sample = |seq: u32| {
            let system = sysmon_proto::SystemSample {
                ts_unix_ns: now + seq as u64 * 1_000_000_000,
                ..Default::default()
            };
            sysmon_proto::encode_sample(1, 2, seq, &system, &[], &[]).unwrap()
        };
        let frames = |dir: &std::path::Path| {
            let mut src = ReplaySource::open(dir).unwrap();
            std::iter::from_fn(|| src.next_event())
                .filter(|e| matches!(e, Event::Frame(_)))
                .count()
        };
        rig.send(sample(0));
        rig.send(sample(1));
        std::thread::sleep(Duration::from_millis(300));
        rig.recorder.flush(Duration::from_secs(2));
        assert_eq!(frames(&rig.dir), 2, "on disk without stopping");
        // Still recording.
        rig.send(sample(2));
        rig.stop();
        assert_eq!(frames(&rig.dir), 3);
    }

    #[test]
    fn compressed_datagrams_are_recorded_decompressed() {
        let rig = Rig::new("plain");
        let sealer = sysmon_proto::Sealer::new(None, true);
        let system = sysmon_proto::SystemSample {
            ts_unix_ns: 1,
            cpus: vec![sysmon_proto::CpuCounters::default(); 32],
            ..Default::default()
        };
        let sent: Vec<Vec<u8>> = sysmon_proto::encode_sample(1, 2, 0, &system, &[], &[])
            .unwrap()
            .into_iter()
            .map(|d| sealer.seal(d).unwrap())
            .collect();
        assert!(
            sent.iter()
                .all(|d| d[3] & sysmon_proto::flags::COMPRESSED != 0)
        );
        rig.send(&sent);
        rig.stop();

        let stored: Vec<_> = sysmon_store::SegmentReader::open(&rig.first_segment())
            .unwrap()
            .map(|r| r.unwrap().datagram)
            .collect();
        assert_eq!(stored.len(), sent.len());
        for (s, d) in stored.iter().zip(&sent) {
            assert_eq!(s[3] & sysmon_proto::flags::COMPRESSED, 0, "stored plain");
            assert_eq!(
                sysmon_proto::decode(s).unwrap(),
                sysmon_proto::decode(d).unwrap()
            );
        }
    }

    #[test]
    fn error_log_lines_are_marked_as_they_are_recorded() {
        let rig = Rig::new("marks");
        let line = |first_seq, priority| sysmon_proto::LogBatch {
            run: 1,
            first_seq,
            dropped: 0,
            entries: vec![sysmon_proto::LogEntry {
                ts_unix_ns: 1,
                priority,
                unit: None,
                ident: "t".into(),
                pid: None,
                message: "m".into(),
                truncated: false,
            }],
        };
        for (seq, priority) in [(0, 4), (1, 3)] {
            rig.send(sysmon_proto::encode_logs(1, 2, 0, &line(seq, priority)).unwrap());
        }
        rig.stop();
        let seg = rig.first_segment();
        assert_eq!(sysmon_store::marks::load(&seg).map(|m| m.len()), Some(1));
        assert_eq!(
            sysmon_model::logs::error_marks(&rig.dir).unwrap().len(),
            1,
            "the err line"
        );
    }
}
