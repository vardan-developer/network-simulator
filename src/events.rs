//! Structured monotonic JSONL event bus with bounded ring history and non-blocking file sink.
//!
//! Feeds both the GUI Server-Sent Events (`/api/events`) stream with `Last-Event-ID` replay and
//! optional `--events-log <path>` durable append-only audit logging.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::VecDeque;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::os::fd::FromRawFd;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use serde_json::{Value, json};

use crate::Res;
use crate::port::MonoTime;

pub const HISTORY_CAP: usize = 256;
pub const FILE_QUEUE_CAP: usize = 4096;
#[cfg(target_os = "linux")]
pub const SSE_BROADCAST_CAP: usize = 256;

#[derive(Debug, Clone)]
pub struct PendingSimEvent {
    pub event: &'static str,
    pub at: MonoTime,
    pub data: Value,
}

pub fn mono_now_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64)
}

pub fn mono_now() -> MonoTime {
    MonoTime(mono_now_ns())
}

pub fn realtime_now_ns() -> i128 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) };
    (ts.tv_sec as i128) * 1_000_000_000 + (ts.tv_nsec as i128)
}

pub fn calibrate_wall_offset_ns() -> i128 {
    let m1 = mono_now_ns() as i128;
    let r = realtime_now_ns();
    let m2 = mono_now_ns() as i128;
    r - (m1 + (m2 - m1) / 2)
}

pub fn compute_ts_wall_ns(at: MonoTime, wall_offset_ns: i128) -> u64 {
    let sum = (at.0 as i128) + wall_offset_ns;
    if sum <= 0 {
        0
    } else if sum > u64::MAX as i128 {
        u64::MAX
    } else {
        sum as u64
    }
}

pub fn open_events_log(path: &Path) -> Res<File> {
    let raw_bytes = path.as_os_str().as_encoded_bytes();
    if raw_bytes.is_empty() {
        return Err("events_log path cannot be empty".into());
    }
    let c_path = std::ffi::CString::new(raw_bytes)
        .map_err(|_| "events_log path contains NUL byte".to_string())?;
    let flags = libc::O_CREAT | libc::O_APPEND | libc::O_WRONLY | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let fd = unsafe { libc::open(c_path.as_ptr(), flags, 0o600 as libc::c_int) };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        return Err(format!("open events_log {}: {e}", path.display()));
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(format!("fstat events_log {}: {e}", path.display()));
    }
    if (st.st_mode as u32 & libc::S_IFMT as u32) != libc::S_IFREG as u32 {
        unsafe { libc::close(fd) };
        return Err(format!("events_log must be a regular file: {}", path.display()));
    }
    let cur_fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if cur_fl < 0 {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(format!("fcntl(F_GETFL) {}: {e}", path.display()));
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, cur_fl & !libc::O_NONBLOCK) } != 0 {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(format!("fcntl(F_SETFL) {}: {e}", path.display()));
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub struct EventWriterHandle {
    join_handle: JoinHandle<Res<()>>,
}

struct EventBusInner {
    next_seq: u64,
    history: VecDeque<(u64, Arc<String>)>,
    #[cfg(target_os = "linux")]
    sse_tx: tokio::sync::broadcast::Sender<(u64, Arc<String>)>,
    file_tx: Option<SyncSender<String>>,
    closed: bool,
}

#[cfg(target_os = "linux")]
pub struct EventSubscription {
    pub run_id: String,
    pub snapshot: Vec<(u64, Arc<String>)>,
    pub gap_missed_through: Option<u64>,
    pub high_water_seq: u64,
    pub live_rx: tokio::sync::broadcast::Receiver<(u64, Arc<String>)>,
    pub closed: bool,
}

pub struct EventBus {
    sim: String,
    run_id: String,
    wall_offset_ns: i128,
    dropped: AtomicU64,
    inner: Mutex<EventBusInner>,
}

impl EventBus {
    pub fn new(
        sim: String,
        run_id: String,
        wall_offset_ns: i128,
        log_file: Option<File>,
    ) -> (Arc<Self>, Option<EventWriterHandle>) {
        let (file_tx, writer_handle) = match log_file {
            Some(file) => {
                let (tx, rx) = sync_channel::<String>(FILE_QUEUE_CAP);
                let jh = std::thread::Builder::new()
                    .name("event-writer".into())
                    .spawn(move || -> Res<()> {
                        let mut w = BufWriter::new(file);
                        while let Ok(line) = rx.recv() {
                            w.write_all(line.as_bytes())
                                .and_then(|_| w.write_all(b"\n"))
                                .map_err(|e| format!("events_log write: {e}"))?;
                            while let Ok(more) = rx.try_recv() {
                                w.write_all(more.as_bytes())
                                    .and_then(|_| w.write_all(b"\n"))
                                    .map_err(|e| format!("events_log write: {e}"))?;
                            }
                            w.flush().map_err(|e| format!("events_log flush: {e}"))?;
                        }
                        w.flush().map_err(|e| format!("events_log flush: {e}"))?;
                        Ok(())
                    })
                    .expect("spawn event-writer");
                (Some(tx), Some(EventWriterHandle { join_handle: jh }))
            }
            None => (None, None),
        };

        #[cfg(target_os = "linux")]
        let (sse_tx, _) = tokio::sync::broadcast::channel(SSE_BROADCAST_CAP);

        let bus = Arc::new(EventBus {
            sim,
            run_id,
            wall_offset_ns,
            dropped: AtomicU64::new(0),
            inner: Mutex::new(EventBusInner {
                next_seq: 1,
                history: VecDeque::with_capacity(HISTORY_CAP),
                #[cfg(target_os = "linux")]
                sse_tx,
                file_tx,
                closed: false,
            }),
        });
        (bus, writer_handle)
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    fn format_line(&self, seq: u64, at: MonoTime, event: &str, data: Value) -> Arc<String> {
        let ts_wall_ns = compute_ts_wall_ns(at, self.wall_offset_ns);
        let obj = json!({
            "seq": seq,
            "ts_wall_ns": ts_wall_ns,
            "ts_mono_ns": at.0,
            "sim": self.sim,
            "run_id": self.run_id,
            "event": event,
            "data": data,
        });
        Arc::new(serde_json::to_string(&obj).unwrap())
    }

    pub fn emit(&self, event: &str, at: MonoTime, data: Value) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.closed {
            return;
        }
        let seq = inner.next_seq;
        inner.next_seq += 1;
        let line = self.format_line(seq, at, event, data);
        if inner.history.len() == HISTORY_CAP {
            inner.history.pop_front();
        }
        inner.history.push_back((seq, line.clone()));
        #[cfg(target_os = "linux")]
        let _ = inner.sse_tx.send((seq, line.clone()));
        if let Some(ref tx) = inner.file_tx {
            match tx.try_send((*line).clone()) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    pub fn emit_batch(&self, events: Vec<PendingSimEvent>) {
        for ev in events {
            self.emit(ev.event, ev.at, ev.data);
        }
    }

    #[cfg(target_os = "linux")]
    pub fn subscribe_and_snapshot(&self, last_event_id: Option<&str>) -> EventSubscription {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let live_rx = inner.sse_tx.subscribe();
        let last_seq = last_event_id
            .and_then(|raw| raw.rsplit_once(':'))
            .filter(|(rid, _)| *rid == self.run_id)
            .and_then(|(_, s)| s.parse::<u64>().ok())
            .unwrap_or(0);
        let gap_missed_through = if let Some(&(first_seq, _)) = inner.history.front() {
            if first_seq > last_seq.saturating_add(1) {
                Some(first_seq - 1)
            } else {
                None
            }
        } else if inner.next_seq > last_seq.saturating_add(1) {
            Some(inner.next_seq - 1)
        } else {
            None
        };
        let snapshot: Vec<(u64, Arc<String>)> = inner
            .history
            .iter()
            .filter(|(s, _)| *s > last_seq)
            .cloned()
            .collect();
        let high_water_seq = inner.next_seq.saturating_sub(1);
        EventSubscription {
            run_id: self.run_id.clone(),
            snapshot,
            gap_missed_through,
            high_water_seq,
            live_rx,
            closed: inner.closed,
        }
    }

    pub fn finish_and_join(
        &self,
        writer: Option<EventWriterHandle>,
        at: MonoTime,
        data: Value,
    ) -> Res<()> {
        let (line, file_tx) = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.closed {
                (None, inner.file_tx.take())
            } else {
                inner.closed = true;
                let seq = inner.next_seq;
                inner.next_seq += 1;
                let line = self.format_line(seq, at, "sim_down", data);
                if inner.history.len() == HISTORY_CAP {
                    inner.history.pop_front();
                }
                inner.history.push_back((seq, line.clone()));
                #[cfg(target_os = "linux")]
                let _ = inner.sse_tx.send((seq, line.clone()));
                (Some(line), inner.file_tx.take())
            }
        };
        if let Some(tx) = file_tx {
            if let Some(l) = line {
                let _ = tx.send((*l).clone());
            }
            drop(tx);
        }
        if let Some(w) = writer {
            match w.join_handle.join() {
                Ok(res) => res?,
                Err(_) => return Err("event-writer thread panicked".into()),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn wall_clock_offset_uses_i128_math_without_overflow() {
        let offset = 1_700_000_000_000_000_000i128 - 5_000_000_000i128;
        let ts = compute_ts_wall_ns(MonoTime(12_000_000_000), offset);
        assert_eq!(ts, 1_700_000_007_000_000_000);
        // Negative sum clamps cleanly to 0 instead of wrapping.
        assert_eq!(compute_ts_wall_ns(MonoTime(100), -1000), 0);
    }

    #[test]
    fn concurrent_emit_assigns_strict_monotonic_seq_and_bounds_history() {
        let (bus, _) = EventBus::new("s".into(), "rid".into(), 0, None);
        let mut handles = Vec::new();
        for t in 0..4 {
            let b = Arc::clone(&bus);
            handles.push(std::thread::spawn(move || {
                for i in 0..100 {
                    b.emit("tick", MonoTime((t * 100 + i) as u64), json!({ "t": t, "i": i }));
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let inner = bus.inner.lock().unwrap();
        assert_eq!(inner.next_seq, 401);
        assert_eq!(inner.history.len(), HISTORY_CAP);
        let seqs: Vec<u64> = inner.history.iter().map(|(s, _)| *s).collect();
        let expected: Vec<u64> = ((401 - HISTORY_CAP as u64)..=400).collect();
        assert_eq!(seqs, expected);
    }

    #[test]
    fn open_events_log_rejects_fifo_without_blocking_and_enforces_0600() {
        let dir = std::env::temp_dir().join(format!("netsim-ev-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let fifo = dir.join("pipe.fifo");
        let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        // Without a reader, O_WRONLY | O_NONBLOCK returns ENXIO immediately without blocking.
        assert!(open_events_log(&fifo).is_err());
        // With a reader open, O_WRONLY | O_NONBLOCK succeeds and fstat S_ISREG rejects it immediately.
        let rd_fd = unsafe { libc::open(c_fifo.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK) };
        assert!(rd_fd >= 0);
        let err = open_events_log(&fifo).unwrap_err();
        unsafe { libc::close(rd_fd) };
        assert!(err.contains("regular file"), "unexpected err: {err}");

        let reg = dir.join("events.jsonl");
        let f = open_events_log(&reg).unwrap();
        drop(f);
        let mode = std::fs::metadata(&reg).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn full_file_queue_increments_dropped_without_blocking_and_preserves_history() {
        let (tx, rx) = sync_channel::<String>(2);
        #[cfg(target_os = "linux")]
        let (sse_tx, mut sse_rx) = tokio::sync::broadcast::channel(SSE_BROADCAST_CAP);
        let bus = Arc::new(EventBus {
            sim: "s".into(),
            run_id: "r".into(),
            wall_offset_ns: 0,
            dropped: AtomicU64::new(0),
            inner: Mutex::new(EventBusInner {
                next_seq: 1,
                history: VecDeque::with_capacity(HISTORY_CAP),
                #[cfg(target_os = "linux")]
                sse_tx,
                file_tx: Some(tx),
                closed: false,
            }),
        });
        for i in 0..5 {
            bus.emit("ev", MonoTime(i), json!({ "i": i }));
        }
        assert_eq!(bus.dropped_count(), 3);
        assert_eq!(bus.inner.lock().unwrap().history.len(), 5);
        #[cfg(target_os = "linux")]
        for _ in 0..5 {
            assert!(sse_rx.try_recv().is_ok());
        }
        drop(rx);
    }

    #[test]
    fn durable_sim_down_flushes_even_after_full_queue_drops() {
        let dir = std::env::temp_dir().join(format!("netsim-ev-flush-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.jsonl");
        let f = open_events_log(&path).unwrap();
        let (bus, writer) = EventBus::new("sim1".into(), "r1".into(), 1000, Some(f));
        for i in 0..10_000u64 {
            bus.emit("burst", MonoTime(i), json!({ "i": i }));
        }
        bus.finish_and_join(writer, MonoTime(99_999), json!({ "ok": true }))
            .unwrap();

        let contents = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = contents.lines().collect();
        assert!(!lines.is_empty());
        let last: Value = serde_json::from_str(lines.last().unwrap()).unwrap();
        assert_eq!(last["event"], "sim_down");
        assert_eq!(last["seq"], 10_001);
        assert_eq!(last["ts_mono_ns"], 99_999);
        assert_eq!(last["ts_wall_ns"], 100_999);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
