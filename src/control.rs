use std::ffi::{CString, OsStr};
use std::io::{Error, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest};
use tokio::net::UnixStream;
use tokio::sync::{Notify, Semaphore, oneshot, watch};

use crate::events::EventBus;
use crate::gui::server::{
    GuiAppState, GuiFrame, GuiSnapshot, MetricsAppState, run_http_server, run_metrics_http_server,
    run_sampler,
};
use crate::gui::{RawStatsSample, StatsSamplerState, TopologyJson, format_watch_frame};
use crate::metrics::MetricsSnapshot;
use crate::service::ServiceSharedState;
use crate::service::linux::{ServiceAttachErr, ServiceAttachOk};
use crate::ns::{reexec, signal_pending};
use crate::pcap::{
    BufferedReader, ExactRead, PCAP_CHAN_CAP, PCAP_DEFAULT_SNAPLEN, PCAP_GLOBAL_HDR_LEN,
    PCAP_MAX_TAP_BYTES, PCAP_REC_HDR_LEN, PcapSink, TokioPcapSink, decode_global_header,
    decode_record_header, encode_global_header, encode_record_into, validate_snaplen,
};
use crate::scenario::{FaultSpec, ScenarioEvent, parse_scenario_file};
use crate::topo::valid_sim;
use crate::{Res, base_dir, io_err, run_dir_of, write_all};

pub(crate) enum CtrlReq {
    Info,
    Stats { reset: bool },
    ExecBegin { machine: String },
    ExecAttach { machine: String, run_id: String, machine_epoch: u64, pid: i32 },
    FaultDown { a: String, b: String, index: Option<usize>, duration_ns: Option<u64> },
    FaultApply { spec: FaultSpec, duration_ns: Option<u64> },
    FaultResume { machine: String },
    FaultRestart { machine: String },
    FaultLs,
    FaultClear { id: Option<u64> },
    ScenarioRun { events: Vec<ScenarioEvent> },
    ScenarioClear,
    Services,
}

pub(crate) enum CtrlMsg {
    Rpc {
        req: CtrlReq,
        rsp_tx: oneshot::Sender<CtrlRsp>,
    },
    GuiSnapshot {
        rsp_tx: oneshot::Sender<GuiSnapshot>,
    },
    MetricsSnapshot {
        rsp_tx: oneshot::Sender<MetricsSnapshot>,
    },
    ServiceAttach {
        machine_id: usize,
        run_id: String,
        expected_epoch: Option<u64>,
        pid: i32,
        rsp_tx: std::sync::mpsc::SyncSender<Result<ServiceAttachOk, ServiceAttachErr>>,
    },
    PcapStart {
        a: String,
        b: String,
        index: Option<usize>,
        snaplen: u32,
        sink: Box<dyn PcapSink>,
        rsp_tx: oneshot::Sender<Result<(u64, String, u32), String>>,
    },
    PcapStop {
        tap_id: u64,
    },
}

fn default_snaplen() -> u32 {
    PCAP_DEFAULT_SNAPLEN
}

#[derive(Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case", deny_unknown_fields)]
enum RawCtrlReq {
    Info {},
    Stats {
        #[serde(default)]
        reset: bool,
    },
    ExecBegin {
        machine: String,
    },
    ExecAttach {
        machine: String,
        run_id: String,
        machine_epoch: u64,
    },
    PcapStart {
        a: String,
        b: String,
        #[serde(default)]
        index: Option<usize>,
        #[serde(default = "default_snaplen")]
        snaplen: u32,
    },
    FaultDown {
        a: String,
        b: String,
        #[serde(default)]
        index: Option<usize>,
        #[serde(default)]
        duration_ns: Option<u64>,
    },
    FaultApply {
        spec: FaultSpec,
        #[serde(default)]
        duration_ns: Option<u64>,
    },
    FaultResume {
        machine: String,
    },
    FaultRestart {
        machine: String,
    },
    FaultLs {},
    FaultClear {
        #[serde(default)]
        id: Option<u64>,
    },
    ScenarioRun {
        events: Vec<ScenarioEvent>,
    },
    ScenarioClear {},
    Services {},
}

pub(crate) struct StatsCgroupTarget {
    pub machine: String,
    pub gen_dir: PathBuf,
    pub read_cpu: bool,
    pub read_memory: bool,
}

pub(crate) struct CtrlRsp {
    pub line: String,
    pub fds: Vec<OwnedFd>,
    pub stats_enrich: Option<(Value, Vec<StatsCgroupTarget>)>,
}

impl CtrlRsp {
    pub(crate) fn json(v: &Value) -> Self {
        CtrlRsp {
            line: format!("{}\n", serde_json::to_string(v).unwrap()),
            fds: Vec::new(),
            stats_enrich: None,
        }
    }

    pub(crate) fn err(msg: impl Into<String>) -> Self {
        CtrlRsp {
            line: err_line(&msg.into()),
            fds: Vec::new(),
            stats_enrich: None,
        }
    }

    pub(crate) fn fds(v: Value, fds: Vec<OwnedFd>) -> Self {
        CtrlRsp {
            line: format!("{}\n", serde_json::to_string(&v).unwrap()),
            fds,
            stats_enrich: None,
        }
    }

    pub(crate) fn stats(stats: Value, targets: Vec<StatsCgroupTarget>) -> Self {
        CtrlRsp {
            line: String::new(),
            fds: Vec::new(),
            stats_enrich: Some((stats, targets)),
        }
    }
}

const REQ_DEADLINE: Duration = Duration::from_secs(2);
const RSP_DEADLINE: Duration = Duration::from_secs(2);
const PCAP_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);
const CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(15);
const PROBE_TIMEOUT: Duration = Duration::from_millis(1000);
const PROBE_MAX_LINE: usize = 4096;
const MAX_REQ_BYTES: usize = 4 * 1024 * 1024;
const MAX_REPLY_BYTES: usize = 32 * 1024 * 1024;
#[cfg_attr(not(test), allow(dead_code))]
const MAX_CONCURRENT_CLIENTS: usize = crate::topo::DEFAULT_MAX_CLIENTS;

#[derive(Debug, Clone, Copy)]
pub(crate) struct ControlLimits {
    pub max_clients: usize,
    pub max_http_conns: usize,
    pub max_sse_clients: usize,
}

impl Default for ControlLimits {
    fn default() -> Self {
        ControlLimits {
            max_clients: crate::topo::DEFAULT_MAX_CLIENTS,
            max_http_conns: crate::topo::DEFAULT_MAX_HTTP_CONNS,
            max_sse_clients: crate::topo::DEFAULT_MAX_SSE_CLIENTS,
        }
    }
}

#[repr(C, align(8))]
struct CmsgBuf([u8; 64]);

// ---------------------------------------------------------------- control thread (tokio)

#[allow(clippy::too_many_arguments)]
pub(crate) fn serve(
    listen_fd: i32,
    gui_listener: Option<(std::net::TcpListener, u16)>,
    metrics_listener: Option<(std::net::TcpListener, u16)>,
    mut shutdown_rx: watch::Receiver<bool>,
    ctrl_efd: i32,
    req_tx: Sender<CtrlMsg>,
    topo_json: Option<Arc<TopologyJson>>,
    service_shared: ServiceSharedState,
    event_bus: Arc<EventBus>,
    limits: ControlLimits,
    ready_tx: std::sync::mpsc::SyncSender<Res<()>>,
) {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            unsafe { libc::close(listen_fd) };
            drop(gui_listener);
            drop(metrics_listener);
            let _ = ready_tx.send(Err(format!("tokio runtime: {e}")));
            return;
        }
    };

    rt.block_on(async move {
        let std_unix = unsafe { std::os::unix::net::UnixListener::from_raw_fd(listen_fd) };
        if let Err(e) = std_unix.set_nonblocking(true) {
            let _ = ready_tx.send(Err(format!("unix listener nonblocking: {e}")));
            return;
        }
        let unix_listener = match tokio::net::UnixListener::from_std(std_unix) {
            Ok(l) => l,
            Err(e) => {
                let _ = ready_tx.send(Err(format!("tokio unix listener: {e}")));
                return;
            }
        };

        let tokio_gui = match gui_listener {
            Some((std_tcp, _port)) => match tokio::net::TcpListener::from_std(std_tcp) {
                Ok(tl) => Some(tl),
                Err(e) => {
                    let _ = ready_tx.send(Err(format!("tokio tcp listener: {e}")));
                    return;
                }
            },
            None => None,
        };
        let tokio_metrics = match metrics_listener {
            Some((std_tcp, _port)) => match tokio::net::TcpListener::from_std(std_tcp) {
                Ok(tl) => Some(tl),
                Err(e) => {
                    let _ = ready_tx.send(Err(format!("tokio metrics listener: {e}")));
                    return;
                }
            },
            None => None,
        };

        let (frame_tx, frame_rx) = watch::channel::<Option<Arc<GuiFrame>>>(None);
        let active_sse = Arc::new(AtomicUsize::new(0));
        let wake_sampler = Arc::new(Notify::new());
        let metrics_sem = Arc::new(Semaphore::new(4));

        let mut sampler_handle = None;
        let mut http_handle = None;
        let mut metrics_http_handle = None;
        if let Some(tcp_listener) = tokio_gui {
            let s_req_tx = req_tx.clone();
            let s_active = Arc::clone(&active_sse);
            let s_wake = Arc::clone(&wake_sampler);
            let s_shutdown = shutdown_rx.clone();
            sampler_handle = Some(tokio::spawn(async move {
                run_sampler(s_req_tx, ctrl_efd, s_active, s_wake, frame_tx, s_shutdown).await;
            }));

            let topo_str = Arc::new(
                topo_json
                    .as_deref()
                    .and_then(|t| serde_json::to_string(t).ok())
                    .unwrap_or_else(|| "{}".to_string()),
            );
            let app_state = GuiAppState {
                topo_json: topo_str,
                sse_sem: Arc::new(Semaphore::new(limits.max_sse_clients)),
                metrics_sem: Arc::clone(&metrics_sem),
                active_sse,
                wake_sampler,
                frame_rx,
                shutdown_rx: shutdown_rx.clone(),
                req_tx: req_tx.clone(),
                ctrl_efd,
                service_shared: service_shared.clone(),
                event_bus: Arc::clone(&event_bus),
            };
            let h_shutdown = shutdown_rx.clone();
            let max_http_conns = limits.max_http_conns;
            http_handle = Some(tokio::spawn(async move {
                run_http_server(tcp_listener, app_state, max_http_conns, h_shutdown).await;
            }));
        }

        if let Some(tcp_listener) = tokio_metrics {
            let m_state = MetricsAppState {
                metrics_sem: Arc::clone(&metrics_sem),
                shutdown_rx: shutdown_rx.clone(),
                req_tx: req_tx.clone(),
                ctrl_efd,
                service_shared: service_shared.clone(),
            };
            let m_shutdown = shutdown_rx.clone();
            let max_http_conns = limits.max_http_conns;
            metrics_http_handle = Some(tokio::spawn(async move {
                run_metrics_http_server(tcp_listener, m_state, max_http_conns, m_shutdown).await;
            }));
        }

        // Listeners are registered on tokio's reactor; ready banner may now be printed.
        let _ = ready_tx.send(Ok(()));

        let ctrl_sem = Arc::new(Semaphore::new(limits.max_clients));
        let mut tasks = tokio::task::JoinSet::new();

        loop {
            while tasks.try_join_next().is_some() {}
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => break,
                res = unix_listener.accept() => {
                    match res {
                        Ok((stream, _)) => match ctrl_sem.clone().try_acquire_owned() {
                            Ok(permit) => {
                                let s_rx = shutdown_rx.clone();
                                let r_tx = req_tx.clone();
                                tasks.spawn(async move {
                                    let _permit = permit;
                                    handle_unix_client(stream, s_rx, ctrl_efd, r_tx).await;
                                });
                            }
                            Err(_) => {
                                let msg = b"{\"ok\":false,\"error\":\"too many concurrent control connections\"}\n";
                                let _ = unsafe {
                                    libc::send(
                                        stream.as_raw_fd(),
                                        msg.as_ptr().cast(),
                                        msg.len(),
                                        libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                                    )
                                };
                                drop(stream);
                            }
                        },
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    }
                }
            }
        }

        // Stop accepting new connections immediately.
        drop(unix_listener);

        let drain_all = async {
            while tasks.join_next().await.is_some() {}
            if let Some(ref mut h) = http_handle {
                let _ = h.await;
            }
            if let Some(ref mut h) = metrics_http_handle {
                let _ = h.await;
            }
            if let Some(ref mut h) = sampler_handle {
                let _ = h.await;
            }
        };
        if tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, drain_all)
            .await
            .is_err()
        {
            tasks.abort_all();
            if let Some(h) = http_handle {
                h.abort();
            }
            if let Some(h) = metrics_http_handle {
                h.abort();
            }
            if let Some(h) = sampler_handle {
                h.abort();
            }
        }
    });
}

async fn handle_unix_client(
    mut stream: UnixStream,
    mut shutdown_rx: watch::Receiver<bool>,
    ctrl_efd: i32,
    req_tx: Sender<CtrlMsg>,
) {
    let mut pending_machine: Option<String> = None;
    loop {
        if *shutdown_rx.borrow() {
            return;
        }
        let req_deadline = tokio::time::Instant::now() + REQ_DEADLINE;
        let Some(line) = read_line_async(&mut stream, &mut shutdown_rx, req_deadline).await else {
            return;
        };
        let raw: RawCtrlReq = match serde_json::from_slice(&line) {
            Ok(v) => v,
            Err(e) => {
                bad_async(&stream, &mut shutdown_rx, &format!("bad request: {e}")).await;
                return;
            }
        };
        if let RawCtrlReq::PcapStart { a, b, index, snaplen } = raw {
            if pending_machine.is_some() {
                bad_async(&stream, &mut shutdown_rx, "unexpected pcap_start during exec").await;
                return;
            }
            handle_pcap_start(stream, shutdown_rx, ctrl_efd, req_tx, a, b, index, snaplen).await;
            return;
        }

        let req = match raw {
            RawCtrlReq::Info {} => CtrlReq::Info,
            RawCtrlReq::Stats { reset } => CtrlReq::Stats { reset },
            RawCtrlReq::ExecBegin { machine } => CtrlReq::ExecBegin { machine },
            RawCtrlReq::ExecAttach { machine, run_id, machine_epoch } => {
                let Some(expected) = pending_machine.take() else {
                    bad_async(
                        &stream,
                        &mut shutdown_rx,
                        "exec_attach requires prior exec_begin",
                    )
                    .await;
                    return;
                };
                if machine != expected {
                    bad_async(
                        &stream,
                        &mut shutdown_rx,
                        "exec_attach machine does not match exec_begin",
                    )
                    .await;
                    return;
                }
                let pid = stream
                    .peer_cred()
                    .ok()
                    .and_then(|c| c.pid())
                    .filter(|&p| p > 0);
                match pid {
                    Some(pid) => CtrlReq::ExecAttach { machine, run_id, machine_epoch, pid },
                    None => {
                        bad_async(&stream, &mut shutdown_rx, "SO_PEERCRED failed").await;
                        return;
                    }
                }
            }
            RawCtrlReq::PcapStart { .. } => unreachable!(),
            RawCtrlReq::FaultDown { a, b, index, duration_ns } => {
                CtrlReq::FaultDown { a, b, index, duration_ns }
            }
            RawCtrlReq::FaultApply { spec, duration_ns } => {
                CtrlReq::FaultApply { spec, duration_ns }
            }
            RawCtrlReq::FaultResume { machine } => CtrlReq::FaultResume { machine },
            RawCtrlReq::FaultRestart { machine } => CtrlReq::FaultRestart { machine },
            RawCtrlReq::FaultLs {} => CtrlReq::FaultLs,
            RawCtrlReq::FaultClear { id } => CtrlReq::FaultClear { id },
            RawCtrlReq::ScenarioRun { events } => CtrlReq::ScenarioRun { events },
            RawCtrlReq::ScenarioClear {} => CtrlReq::ScenarioClear,
            RawCtrlReq::Services {} => CtrlReq::Services,
        };

        let begin_machine = match &req {
            CtrlReq::ExecBegin { machine } => Some(machine.clone()),
            _ => None,
        };
        let last = !matches!(req, CtrlReq::ExecBegin { .. });
        let (rsp_tx, rsp_rx) = oneshot::channel();
        if req_tx.send(CtrlMsg::Rpc { req, rsp_tx }).is_err() {
            bad_async(&stream, &mut shutdown_rx, "sim is shutting down").await;
            return;
        }
        if write_all(ctrl_efd, &1u64.to_ne_bytes()).is_err() {
            bad_async(&stream, &mut shutdown_rx, "cannot wake the engine").await;
            return;
        }
        let mut rsp = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                bad_async(&stream, &mut shutdown_rx, "sim is shutting down").await;
                return;
            }
            r = rsp_rx => match r {
                Ok(rsp) => rsp,
                Err(_) => {
                    bad_async(&stream, &mut shutdown_rx, "sim is shutting down").await;
                    return;
                }
            }
        };
        if let Some((mut stats, targets)) = rsp.stats_enrich.take() {
            if !targets.is_empty() {
                let readings = tokio::task::spawn_blocking(move || {
                    targets
                        .into_iter()
                        .map(|t| {
                            let cpu = if t.read_cpu {
                                crate::ns::cgroup_read_cpu_usage_usec(&t.gen_dir)
                            } else {
                                None
                            };
                            let mem = if t.read_memory {
                                crate::ns::cgroup_read_memory_current(&t.gen_dir)
                            } else {
                                None
                            };
                            (t.machine, cpu, mem)
                        })
                        .collect::<Vec<_>>()
                })
                .await
                .unwrap_or_default();
                if let Some(machines_obj) = stats.get_mut("machines").and_then(|v| v.as_object_mut())
                {
                    for (name, cpu, mem) in readings {
                        if let Some(m) =
                            machines_obj.get_mut(&name).and_then(|v| v.as_object_mut())
                        {
                            m.insert("cpu_usage_usec".into(), json!(cpu));
                            m.insert("memory_current_bytes".into(), json!(mem));
                        }
                    }
                }
            }
            rsp.line = format!(
                "{}\n",
                serde_json::to_string(&json!({ "ok": true, "stats": stats })).unwrap()
            );
        }
        if let Some(m) = begin_machine {
            if rsp.line.contains("\"ok\":true") {
                pending_machine = Some(m);
            }
        }
        let rsp_deadline = tokio::time::Instant::now() + RSP_DEADLINE;
        let ok = send_frame_async(&stream, &mut shutdown_rx, rsp_deadline, &rsp.line, &rsp.fds)
            .await
            .is_ok();
        drop(rsp);
        if last || !ok {
            return;
        }
    }
}

struct PcapTapGuard {
    tap_id: u64,
    req_tx: Sender<CtrlMsg>,
    ctrl_efd: i32,
}

impl Drop for PcapTapGuard {
    fn drop(&mut self) {
        let _ = self.req_tx.send(CtrlMsg::PcapStop { tap_id: self.tap_id });
        let _ = write_all(self.ctrl_efd, &1u64.to_ne_bytes());
    }
}

async fn peer_closed(stream: &UnixStream) {
    let mut tmp = [0u8; 1];
    loop {
        if stream.readable().await.is_err() {
            return;
        }
        match stream.try_read(&mut tmp) {
            Ok(0) => return,
            Ok(_) => return,
            Err(ref e) if e.kind() == ErrorKind::WouldBlock => continue,
            Err(_) => return,
        }
    }
}

async fn handle_pcap_start(
    mut stream: UnixStream,
    mut shutdown_rx: watch::Receiver<bool>,
    ctrl_efd: i32,
    req_tx: Sender<CtrlMsg>,
    a: String,
    b: String,
    index: Option<usize>,
    snaplen: u32,
) {
    if let Err(e) = validate_snaplen(snaplen) {
        bad_async(&stream, &mut shutdown_rx, &e).await;
        return;
    }
    let (sink, mut rx, _budget) = TokioPcapSink::channel(PCAP_CHAN_CAP, PCAP_MAX_TAP_BYTES);
    let (rsp_tx, rsp_rx) = oneshot::channel();
    if req_tx
        .send(CtrlMsg::PcapStart {
            a,
            b,
            index,
            snaplen,
            sink: Box::new(sink),
            rsp_tx,
        })
        .is_err()
    {
        bad_async(&stream, &mut shutdown_rx, "sim is shutting down").await;
        return;
    }
    if write_all(ctrl_efd, &1u64.to_ne_bytes()).is_err() {
        bad_async(&stream, &mut shutdown_rx, "cannot wake the engine").await;
        return;
    }

    let start_res = tokio::select! {
        biased;
        _ = shutdown_rx.changed() => return,
        r = rsp_rx => match r {
            Ok(res) => res,
            Err(_) => {
                bad_async(&stream, &mut shutdown_rx, "sim is shutting down").await;
                return;
            }
        }
    };
    let (tap_id, port_name, neg_snaplen) = match start_res {
        Ok(v) => v,
        Err(e) => {
            bad_async(&stream, &mut shutdown_rx, &e).await;
            return;
        }
    };

    // Install RAII guard BEFORE writing the JSON ack so any write error or cancel removes the tap!
    let _guard = PcapTapGuard {
        tap_id,
        req_tx: req_tx.clone(),
        ctrl_efd,
    };

    let ack = format!(
        "{}\n",
        serde_json::to_string(&json!({
            "ok": true,
            "tap_id": tap_id,
            "port": port_name,
            "snaplen": neg_snaplen,
        }))
        .unwrap()
    );
    let mut init_buf = Vec::with_capacity(ack.len() + PCAP_GLOBAL_HDR_LEN);
    init_buf.extend_from_slice(ack.as_bytes());
    init_buf.extend_from_slice(&encode_global_header(neg_snaplen));

    let init_res = tokio::select! {
        biased;
        _ = shutdown_rx.changed() => return,
        r = tokio::time::timeout(PCAP_WRITE_TIMEOUT, stream.write_all(&init_buf)) => r,
    };
    if !matches!(init_res, Ok(Ok(()))) {
        return;
    }

    let mut out_buf = Vec::with_capacity(PCAP_REC_HDR_LEN + neg_snaplen as usize);
    loop {
        let tracked = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => break,
            _ = peer_closed(&stream) => break,
            item = rx.recv() => match item {
                Some(f) => f,
                None => break,
            },
        };
        encode_record_into(&mut out_buf, &tracked.frame);
        drop(tracked);
        let write_res = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => break,
            r = tokio::time::timeout(PCAP_WRITE_TIMEOUT, stream.write_all(&out_buf)) => r,
        };
        match write_res {
            Ok(Ok(())) => {}
            _ => break,
        }
    }
}

async fn bad_async(stream: &UnixStream, shutdown_rx: &mut watch::Receiver<bool>, msg: &str) {
    let deadline = tokio::time::Instant::now() + RSP_DEADLINE;
    let _ = send_frame_async(stream, shutdown_rx, deadline, &err_line(msg), &[]).await;
}

fn err_line(msg: &str) -> String {
    format!(
        "{}\n",
        serde_json::to_string(&json!({ "ok": false, "error": msg })).unwrap()
    )
}

async fn read_line_async(
    stream: &mut UnixStream,
    shutdown_rx: &mut watch::Receiver<bool>,
    deadline: tokio::time::Instant,
) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 16_384];
    loop {
        if *shutdown_rx.borrow() || buf.len() > MAX_REQ_BYTES {
            return None;
        }
        let cap = (MAX_REQ_BYTES + 1 - buf.len()).min(tmp.len());
        let r = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => return None,
            _ = tokio::time::sleep_until(deadline) => return None,
            res = stream.read(&mut tmp[..cap]) => res,
        };
        let n = match r {
            Ok(0) | Err(_) => return None,
            Ok(n) => n,
        };
        let prev_len = buf.len();
        buf.extend_from_slice(&tmp[..n]);
        if let Some(rel) = buf[prev_len..].iter().position(|&b| b == b'\n') {
            return Some(buf[..prev_len + rel].to_vec());
        }
    }
}

fn sendmsg_once(fd: i32, bytes: &[u8], fds: &[OwnedFd]) -> std::io::Result<usize> {
    if !fds.is_empty() {
        let raw_fds: Vec<i32> = fds.iter().map(|f| f.as_raw_fd()).collect();
        let data_len = (raw_fds.len() * std::mem::size_of::<i32>()) as u32;
        let mut cbuf = CmsgBuf([0u8; 64]);
        let space = unsafe { libc::CMSG_SPACE(data_len) as usize };
        assert!(space <= cbuf.0.len());
        let w = unsafe {
            let mut iov = libc::iovec {
                iov_base: bytes.as_ptr().cast::<std::ffi::c_void>() as *mut std::ffi::c_void,
                iov_len: bytes.len(),
            };
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf.0.as_mut_ptr().cast::<std::ffi::c_void>();
            msg.msg_controllen = space;
            let hc = libc::CMSG_FIRSTHDR(&msg);
            (*hc).cmsg_level = libc::SOL_SOCKET;
            (*hc).cmsg_type = libc::SCM_RIGHTS;
            (*hc).cmsg_len = libc::CMSG_LEN(data_len) as _;
            std::ptr::copy_nonoverlapping(
                raw_fds.as_ptr().cast::<u8>(),
                libc::CMSG_DATA(hc),
                data_len as usize,
            );
            libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL)
        };
        if w < 0 {
            return Err(Error::last_os_error());
        }
        if w == 0 {
            return Err(Error::from(ErrorKind::WriteZero));
        }
        Ok(w as usize)
    } else {
        let n = unsafe {
            libc::send(
                fd,
                bytes.as_ptr().cast::<std::ffi::c_void>(),
                bytes.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        if n < 0 {
            return Err(Error::last_os_error());
        }
        if n == 0 {
            return Err(Error::from(ErrorKind::WriteZero));
        }
        Ok(n as usize)
    }
}

async fn send_frame_async(
    stream: &UnixStream,
    shutdown_rx: &mut watch::Receiver<bool>,
    deadline: tokio::time::Instant,
    line: &str,
    fds: &[OwnedFd],
) -> std::io::Result<()> {
    let b = line.as_bytes();
    let mut sent = 0usize;
    while sent < b.len() {
        if *shutdown_rx.borrow() {
            return Err(Error::new(ErrorKind::TimedOut, "shutdown"));
        }
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => return Err(Error::new(ErrorKind::TimedOut, "shutdown")),
            _ = tokio::time::sleep_until(deadline) => return Err(Error::new(ErrorKind::TimedOut, "write deadline")),
            r = stream.writable() => r?,
        }
        let attach = if sent == 0 { fds } else { &[] };
        match stream.try_io(Interest::WRITABLE, || {
            sendmsg_once(stream.as_raw_fd(), &b[sent..], attach)
        }) {
            Ok(0) => return Err(Error::from(ErrorKind::WriteZero)),
            Ok(n) => sent += n,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- sim discovery & ls (read-only)

struct SimInfo {
    sim: String,
    run_id: String,
    machines: u64,
    switches: u64,
    links: u64,
    gui_url: Option<String>,
    metrics_url: Option<String>,
}

fn poll_fd(fd: i32, events: i16, deadline: Instant) -> bool {
    loop {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return false;
        };
        let ms = rem.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
        let mut pfd = libc::pollfd { fd, events, revents: 0 };
        let n = unsafe { libc::poll(&mut pfd, 1, ms) };
        if n < 0 {
            if Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return false;
        }
        return n > 0 && pfd.revents != 0;
    }
}

fn probe_sim(sim_dir: &Path) -> Option<SimInfo> {
    let meta = std::fs::symlink_metadata(sim_dir).ok()?;
    if !meta.file_type().is_dir() {
        return None;
    }
    let sock_path = sim_dir.join("control.sock");
    let smeta = std::fs::symlink_metadata(&sock_path).ok()?;
    if !smeta.file_type().is_socket() {
        return None;
    }
    let path_str = sock_path.to_str()?;
    let p = CString::new(path_str).ok()?;
    if p.as_bytes().len() >= 108 {
        return None;
    }

    let deadline = Instant::now() + PROBE_TIMEOUT;
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if fd < 0 {
        return None;
    }
    let sock = unsafe { OwnedFd::from_raw_fd(fd) };

    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    unsafe {
        std::ptr::copy_nonoverlapping(
            p.as_bytes().as_ptr().cast::<u8>(),
            addr.sun_path.as_mut_ptr().cast::<u8>(),
            p.as_bytes().len(),
        );
    }
    let rc = unsafe {
        libc::connect(
            sock.as_raw_fd(),
            &addr as *const libc::sockaddr_un as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        let e = Error::last_os_error();
        if e.raw_os_error() != Some(libc::EINPROGRESS) && e.kind() != ErrorKind::WouldBlock {
            return None;
        }
        if !poll_fd(sock.as_raw_fd(), libc::POLLOUT, deadline) {
            return None;
        }
        let mut so_err: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let grc = unsafe {
            libc::getsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&mut so_err as *mut libc::c_int).cast(),
                &mut len,
            )
        };
        if grc != 0 || so_err != 0 {
            return None;
        }
    }

    let req = b"{\"cmd\":\"info\"}\n";
    let mut off = 0;
    while off < req.len() {
        if !poll_fd(sock.as_raw_fd(), libc::POLLOUT, deadline) {
            return None;
        }
        let w = unsafe {
            libc::send(
                sock.as_raw_fd(),
                req[off..].as_ptr().cast::<std::ffi::c_void>(),
                req.len() - off,
                libc::MSG_NOSIGNAL,
            )
        };
        if w < 0 {
            let e = Error::last_os_error();
            if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock) {
                continue;
            }
            return None;
        }
        if w == 0 {
            return None;
        }
        off += w as usize;
    }

    let mut buf = Vec::new();
    loop {
        if let Some(nl) = buf.iter().position(|&b| b == b'\n') {
            let v: Value = serde_json::from_slice(&buf[..nl]).ok()?;
            if !v.get("ok").and_then(|o| o.as_bool()).unwrap_or(false) {
                return None;
            }
            return Some(SimInfo {
                sim: v.get("sim")?.as_str()?.to_string(),
                run_id: v.get("run_id")?.as_str()?.to_string(),
                machines: v.get("machines")?.as_u64()?,
                switches: v.get("switches")?.as_u64()?,
                links: v.get("links")?.as_u64()?,
                gui_url: v
                    .get("gui_url")
                    .and_then(|g| g.as_str())
                    .map(str::to_string),
                metrics_url: v
                    .get("metrics_url")
                    .and_then(|g| g.as_str())
                    .map(str::to_string),
            });
        }
        if buf.len() >= PROBE_MAX_LINE {
            return None;
        }
        if !poll_fd(sock.as_raw_fd(), libc::POLLIN, deadline) {
            return None;
        }
        let mut tmp = [0u8; 512];
        let r = unsafe {
            libc::recv(
                sock.as_raw_fd(),
                tmp.as_mut_ptr().cast::<std::ffi::c_void>(),
                tmp.len(),
                0,
            )
        };
        if r < 0 {
            let e = Error::last_os_error();
            if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock) {
                continue;
            }
            return None;
        }
        if r == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..r as usize]);
    }
}

fn discover_live_sims() -> Vec<SimInfo> {
    let base = base_dir();
    let Ok(meta) = std::fs::symlink_metadata(&base) else {
        return Vec::new();
    };
    if !meta.file_type().is_dir() {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(&base) else {
        return Vec::new();
    };
    let mut live = Vec::new();
    for entry in entries.flatten() {
        if let Some(info) = probe_sim(&entry.path()) {
            live.push(info);
        }
    }
    live.sort_by(|a, b| a.sim.cmp(&b.sim));
    live
}

fn write_stdout_line(s: &str) -> Res<bool> {
    let mut out = std::io::stdout().lock();
    match out
        .write_all(s.as_bytes())
        .and_then(|_| out.write_all(b"\n"))
        .and_then(|_| out.flush())
    {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == ErrorKind::BrokenPipe => Ok(false),
        Err(e) => Err(format!("stdout: {e}")),
    }
}

fn resolve_sim(sim: Option<&str>) -> Res<String> {
    if let Some(s) = sim {
        if !valid_sim(s) {
            return Err(format!(
                "--sim must be 1..=32 chars of [A-Za-z0-9._-], got '{s}'"
            ));
        }
        return Ok(s.to_string());
    }
    let live = discover_live_sims();
    if live.len() == 1 {
        return Ok(live[0].sim.clone());
    }
    if live.is_empty() {
        return Err("no running sims found (start one with `netsim up` or pass --sim)".into());
    }
    let names: Vec<&str> = live.iter().map(|s| s.sim.as_str()).collect();
    Err(format!(
        "multiple sims running ({}); specify --sim <name>",
        names.join(", ")
    ))
}

pub fn ls_client() -> Res<()> {
    let live = discover_live_sims();
    if live.is_empty() {
        let _ = write_stdout_line("no running sims")?;
    } else {
        for s in live {
            let gui = s.gui_url.as_deref().unwrap_or("disabled");
            let line = if s.gui_url.is_none() {
                if let Some(ref murl) = s.metrics_url {
                    format!(
                        "{}\trun_id={}\tmachines={}\tswitches={}\tlinks={}\tgui={}\tmetrics={}",
                        s.sim, s.run_id, s.machines, s.switches, s.links, gui, murl
                    )
                } else {
                    format!(
                        "{}\trun_id={}\tmachines={}\tswitches={}\tlinks={}\tgui={}",
                        s.sim, s.run_id, s.machines, s.switches, s.links, gui
                    )
                }
            } else {
                format!(
                    "{}\trun_id={}\tmachines={}\tswitches={}\tlinks={}\tgui={}",
                    s.sim, s.run_id, s.machines, s.switches, s.links, gui
                )
            };
            if !write_stdout_line(&line)? {
                return Ok(());
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- clients

fn setup_client_sigfd() -> Res<OwnedFd> {
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
    let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut mask);
        libc::sigaddset(&mut mask, libc::SIGINT);
        libc::sigaddset(&mut mask, libc::SIGTERM);
        libc::sigaddset(&mut mask, libc::SIGHUP);
        libc::sigaddset(&mut mask, libc::SIGQUIT);
        libc::pthread_sigmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut());
    }
    let sig_fd = unsafe { libc::signalfd(-1, &mask, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC) };
    if sig_fd < 0 {
        return Err(format!(
            "signalfd: {}",
            io_err(&Error::last_os_error())
        ));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(sig_fd) })
}

enum ConnectErr {
    Unavailable(String),
    Other(String),
}

impl ConnectErr {
    fn into_msg(self) -> String {
        match self {
            ConnectErr::Unavailable(s) | ConnectErr::Other(s) => s,
        }
    }
}

fn connect_detailed(sim: &str) -> Result<OwnedFd, ConnectErr> {
    let path = format!("{}/control.sock", run_dir_of(sim));
    let p = CString::new(path.clone())
        .map_err(|_| ConnectErr::Other(format!("bad socket path {path}")))?;
    if p.as_bytes().len() >= 108 {
        return Err(ConnectErr::Other(format!("socket path {path} is too long")));
    }
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(ConnectErr::Other(format!(
            "socket: {}",
            io_err(&Error::last_os_error())
        )));
    }
    let sock = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    unsafe {
        std::ptr::copy_nonoverlapping(
            p.as_bytes().as_ptr().cast::<u8>(),
            addr.sun_path.as_mut_ptr().cast::<u8>(),
            p.as_bytes().len(),
        );
    }
    let rc = unsafe {
        libc::connect(
            sock.as_raw_fd(),
            &addr as *const libc::sockaddr_un as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        let e = Error::last_os_error();
        let msg = format!(
            "cannot reach {path}: {} (is `netsim up --sim {sim}` running?)",
            io_err(&e)
        );
        if matches!(
            e.kind(),
            ErrorKind::NotFound | ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset
        ) {
            return Err(ConnectErr::Unavailable(msg));
        }
        return Err(ConnectErr::Other(msg));
    }
    Ok(sock)
}

fn connect(sim: &str) -> Res<OwnedFd> {
    connect_detailed(sim).map_err(ConnectErr::into_msg)
}

fn send_cmd(fd: i32, v: &Value) -> Res<()> {
    write_all(fd, format!("{}\n", serde_json::to_string(v).unwrap()).as_bytes())
        .map_err(|e| format!("write: {e}"))
}

fn read_frame(fd: i32) -> Res<(Value, Vec<OwnedFd>)> {
    let deadline = Instant::now() + CLIENT_READ_TIMEOUT;
    let mut fds: Vec<OwnedFd> = Vec::new();
    let mut buf = Vec::new();
    loop {
        if !poll_fd(fd, libc::POLLIN, deadline) {
            return Err("read timed out".into());
        }
        let mut tmp = [0u8; 8192];
        let mut cbuf = CmsgBuf([0u8; 64]);
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: tmp.as_mut_ptr().cast::<std::ffi::c_void>(),
            iov_len: tmp.len(),
        };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.0.as_mut_ptr().cast::<std::ffi::c_void>();
        msg.msg_controllen = cbuf.0.len();
        let r = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if r < 0 {
            let e = Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(format!("read: {e}"));
        }
        let mut unexpected_cmsg = false;
        unsafe {
            let mut hc = libc::CMSG_FIRSTHDR(&msg);
            while !hc.is_null() {
                if (*hc).cmsg_level == libc::SOL_SOCKET && (*hc).cmsg_type == libc::SCM_RIGHTS {
                    let hdr_len = libc::CMSG_LEN(0) as usize;
                    let data_bytes = ((*hc).cmsg_len as usize).saturating_sub(hdr_len);
                    let count = data_bytes / std::mem::size_of::<i32>();
                    let data = libc::CMSG_DATA(hc);
                    for i in 0..count {
                        let mut raw: i32 = 0;
                        std::ptr::copy_nonoverlapping(
                            data.add(i * std::mem::size_of::<i32>()),
                            (&mut raw as *mut i32).cast::<u8>(),
                            std::mem::size_of::<i32>(),
                        );
                        fds.push(OwnedFd::from_raw_fd(raw));
                    }
                } else {
                    unexpected_cmsg = true;
                }
                hc = libc::CMSG_NXTHDR(&msg, hc);
            }
        }
        if unexpected_cmsg {
            return Err("unexpected control message".into());
        }
        if msg.msg_flags & libc::MSG_CTRUNC != 0 {
            return Err("truncated control message (MSG_CTRUNC)".into());
        }
        if r == 0 {
            return Err("sim closed the connection".into());
        }
        let prev_len = buf.len();
        buf.extend_from_slice(&tmp[..r as usize]);
        if let Some(rel) = buf[prev_len..].iter().position(|&b| b == b'\n') {
            let nl = prev_len + rel;
            if nl > MAX_REPLY_BYTES {
                return Err("reply too large".into());
            }
            let v: Value =
                serde_json::from_slice(&buf[..nl]).map_err(|e| format!("bad reply: {e}"))?;
            if !v.get("ok").and_then(|o| o.as_bool()).unwrap_or(false) {
                return Err(v
                    .get("error")
                    .and_then(|e| e.as_str())
                    .unwrap_or("unknown error")
                    .to_string());
            }
            return Ok((v, fds));
        }
        if buf.len() > MAX_REPLY_BYTES {
            return Err("reply too large".into());
        }
    }
}

fn run_simple_cmd(sim: Option<&str>, req: &Value) -> Res<Value> {
    let sim = resolve_sim(sim)?;
    let sock = connect(&sim)?;
    send_cmd(sock.as_raw_fd(), req)?;
    let (v, fds) = read_frame(sock.as_raw_fd())?;
    if !fds.is_empty() {
        return Err(format!("unexpected {} fds in reply", fds.len()));
    }
    Ok(v)
}

pub fn stats_client(sim: Option<&str>, reset: bool) -> Res<()> {
    let v = run_simple_cmd(sim, &json!({ "cmd": "stats", "reset": reset }))?;
    let _ = write_stdout_line(&serde_json::to_string_pretty(v.get("stats").unwrap_or(&v)).unwrap())?;
    Ok(())
}

pub fn stats_watch_client(
    sim: Option<&str>,
    interval_ns: u64,
    count: Option<usize>,
) -> Res<()> {
    let sim = resolve_sim(sim)?;
    let sig_fd = setup_client_sigfd()?;
    let is_tty = unsafe { libc::isatty(libc::STDOUT_FILENO) == 1 };
    let interval = Duration::from_nanos(interval_ns);
    let mut sampler = StatsSamplerState::new();
    let mut out = std::io::BufWriter::new(std::io::stdout());

    let mut frame_idx = 0usize;
    loop {
        let fetched: Result<Value, (bool, String)> = match connect_detailed(&sim) {
            Err(ConnectErr::Unavailable(msg)) => Err((true, msg)),
            Err(ConnectErr::Other(msg)) => Err((false, msg)),
            Ok(sock) => {
                if let Err(e) = send_cmd(sock.as_raw_fd(), &json!({ "cmd": "stats", "reset": false })) {
                    let is_stop = e.contains("Broken pipe") || e.contains("Connection reset");
                    Err((is_stop, e))
                } else {
                    match read_frame(sock.as_raw_fd()) {
                        Ok((v, fds)) => {
                            if !fds.is_empty() {
                                Err((false, format!("unexpected {} fds in reply", fds.len())))
                            } else {
                                Ok(v)
                            }
                        }
                        Err(e) => {
                            let is_stop = e == "sim closed the connection"
                                || e.contains("Connection reset");
                            Err((is_stop, e))
                        }
                    }
                }
            }
        };
        let v = match fetched {
            Ok(v) => v,
            Err((is_stop, e)) => {
                if frame_idx == 0 || !is_stop {
                    return Err(e);
                }
                eprintln!("netsim: sim '{sim}' stopped");
                return Ok(());
            }
        };

        let stats_val = v.get("stats").unwrap_or(&v);
        let (raw, port_names) = RawStatsSample::from_stats_json(stats_val)?;
        let computed = sampler.step(&raw);
        let text = format_watch_frame(&sim, &computed, &port_names, is_tty);
        match out.write_all(text.as_bytes()).and_then(|_| out.flush()) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::BrokenPipe => return Ok(()),
            Err(e) => return Err(format!("stdout: {e}")),
        }

        frame_idx += 1;
        if count.is_some_and(|c| frame_idx >= c) {
            return Ok(());
        }

        let wake_at = Instant::now() + interval;
        loop {
            if signal_pending(sig_fd.as_raw_fd()) {
                return Ok(());
            }
            let Some(rem) = wake_at.checked_duration_since(Instant::now()) else {
                break;
            };
            let ms = rem.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
            let mut pfd = libc::pollfd {
                fd: sig_fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let n = unsafe { libc::poll(&mut pfd, 1, ms) };
            if n < 0 && Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            if n > 0 && (pfd.revents & libc::POLLIN) != 0 {
                return Ok(());
            }
            if n == 0 {
                break;
            }
        }
    }
}

struct FdRecvReader {
    fd: i32,
    sig_fd: i32,
    deadline: Option<Instant>,
}

impl FdRecvReader {
    fn check_stop(&self) -> std::io::Result<()> {
        if signal_pending(self.sig_fd) {
            return Err(Error::new(ErrorKind::Interrupted, "signal"));
        }
        if self.deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(Error::new(ErrorKind::TimedOut, "duration elapsed"));
        }
        Ok(())
    }
}

impl Read for FdRecvReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            self.check_stop()?;
            let ms: libc::c_int = match self.deadline {
                Some(d) => match d.checked_duration_since(Instant::now()) {
                    Some(rem) => rem.as_millis().clamp(1, i32::MAX as u128) as libc::c_int,
                    None => return Err(Error::new(ErrorKind::TimedOut, "duration elapsed")),
                },
                None => -1,
            };
            let mut pfds = [
                libc::pollfd { fd: self.fd, events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: self.sig_fd, events: libc::POLLIN, revents: 0 },
            ];
            let n = unsafe { libc::poll(pfds.as_mut_ptr(), 2, ms) };
            if n < 0 {
                let e = Error::last_os_error();
                if e.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(e);
            }
            if pfds[1].revents & libc::POLLIN != 0 {
                return Err(Error::new(ErrorKind::Interrupted, "signal"));
            }
            if n == 0 {
                return Err(Error::new(ErrorKind::TimedOut, "duration elapsed"));
            }
            if pfds[0].revents == 0 {
                continue;
            }
            let mut cbuf = CmsgBuf([0u8; 64]);
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr().cast::<std::ffi::c_void>(),
                iov_len: buf.len(),
            };
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf.0.as_mut_ptr().cast::<std::ffi::c_void>();
            msg.msg_controllen = cbuf.0.len();
            let r = unsafe { libc::recvmsg(self.fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
            if r < 0 {
                let e = Error::last_os_error();
                if e.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(e);
            }
            unsafe {
                let mut hc = libc::CMSG_FIRSTHDR(&msg);
                let mut had_cmsg = false;
                while !hc.is_null() {
                    had_cmsg = true;
                    if (*hc).cmsg_level == libc::SOL_SOCKET && (*hc).cmsg_type == libc::SCM_RIGHTS
                    {
                        let hdr_len = libc::CMSG_LEN(0) as usize;
                        let data_bytes = ((*hc).cmsg_len as usize).saturating_sub(hdr_len);
                        let count = data_bytes / std::mem::size_of::<i32>();
                        let data = libc::CMSG_DATA(hc);
                        for i in 0..count {
                            let mut raw: i32 = 0;
                            std::ptr::copy_nonoverlapping(
                                data.add(i * std::mem::size_of::<i32>()),
                                (&mut raw as *mut i32).cast::<u8>(),
                                std::mem::size_of::<i32>(),
                            );
                            libc::close(raw);
                        }
                    }
                    hc = libc::CMSG_NXTHDR(&msg, hc);
                }
                if had_cmsg {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "unexpected control message on pcap stream",
                    ));
                }
            }
            if msg.msg_flags & libc::MSG_CTRUNC != 0 {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "truncated control message on pcap stream",
                ));
            }
            return Ok(r as usize);
        }
    }
}

pub fn pcap_client(
    sim: Option<&str>,
    a: &str,
    b: &str,
    index: Option<usize>,
    snaplen: u32,
    duration_ns: Option<u64>,
    count: Option<u64>,
) -> Res<()> {
    let snaplen = validate_snaplen(snaplen)?;
    if count == Some(0) {
        return Err("--count must be >= 1".into());
    }
    if duration_ns == Some(0) {
        return Err("--duration must be > 0".into());
    }
    let sim = resolve_sim(sim)?;
    let sig_fd = setup_client_sigfd()?;
    let sock = connect(&sim)?;

    send_cmd(
        sock.as_raw_fd(),
        &json!({
            "cmd": "pcap_start",
            "a": a,
            "b": b,
            "index": index,
            "snaplen": snaplen,
        }),
    )?;

    let mut br = BufferedReader::new(FdRecvReader {
        fd: sock.as_raw_fd(),
        sig_fd: sig_fd.as_raw_fd(),
        deadline: Some(Instant::now() + CLIENT_READ_TIMEOUT),
    });

    let line = br
        .read_line_nl(PROBE_MAX_LINE)
        .map_err(|e| format!("pcap handshake: {e}"))?;
    let v: Value = serde_json::from_slice(&line).map_err(|e| format!("bad reply: {e}"))?;
    if !v.get("ok").and_then(|o| o.as_bool()).unwrap_or(false) {
        return Err(v
            .get("error")
            .and_then(|e| e.as_str())
            .unwrap_or("unknown error")
            .to_string());
    }
    let neg_snaplen = v
        .get("snaplen")
        .and_then(|s| s.as_u64())
        .ok_or_else(|| "missing snaplen in pcap_start ack".to_string())?
        as u32;

    br.reader_mut().deadline = duration_ns.map(|d| Instant::now() + Duration::from_nanos(d));

    let mut gh = [0u8; PCAP_GLOBAL_HDR_LEN];
    match br.read_exact_strict(&mut gh) {
        Ok(()) => {}
        Err(e) if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::TimedOut) => return Ok(()),
        Err(e) => return Err(format!("pcap global header: {e}")),
    }
    decode_global_header(&gh, Some(neg_snaplen))?;

    let mut out = std::io::BufWriter::new(std::io::stdout());
    if let Err(e) = out.write_all(&gh).and_then(|_| out.flush()) {
        if e.kind() == ErrorKind::BrokenPipe {
            return Ok(());
        }
        return Err(format!("stdout: {e}"));
    }

    let mut written = 0u64;
    let mut rh = [0u8; PCAP_REC_HDR_LEN];
    let mut body = Vec::new();
    loop {
        if count.is_some_and(|c| written >= c) {
            break;
        }
        if br.reader().check_stop().is_err() {
            break;
        }
        match br.read_exact_or_clean_eof(&mut rh) {
            Ok(ExactRead::CleanEof) => break,
            Ok(ExactRead::Complete) => {}
            Err(e) if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::TimedOut) => break,
            Err(e) => return Err(format!("pcap record header: {e}")),
        }
        let (_ts_sec, _ts_usec, incl_len, _orig_len) =
            decode_record_header(&rh, neg_snaplen)?;
        body.resize(incl_len as usize, 0);
        match br.read_exact_strict(&mut body) {
            Ok(()) => {}
            Err(e) if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::TimedOut) => {
                // Discard unfinished input record; already-written stdout stays a valid pcap file.
                break;
            }
            Err(e) => return Err(format!("pcap record payload: {e}")),
        }
        if let Err(e) = out
            .write_all(&rh)
            .and_then(|_| out.write_all(&body))
            .and_then(|_| out.flush())
        {
            if e.kind() == ErrorKind::BrokenPipe {
                return Ok(());
            }
            return Err(format!("stdout: {e}"));
        }
        written += 1;
    }

    if let Err(e) = out.flush() {
        if e.kind() != ErrorKind::BrokenPipe {
            return Err(format!("stdout flush: {e}"));
        }
    }
    Ok(())
}

pub fn fault_down_client(
    sim: Option<&str>,
    a: &str,
    b: &str,
    index: Option<usize>,
    duration_ns: Option<u64>,
) -> Res<()> {
    let v = run_simple_cmd(
        sim,
        &json!({ "cmd": "fault_down", "a": a, "b": b, "index": index, "duration_ns": duration_ns }),
    )?;
    let _ = write_stdout_line(&serde_json::to_string(&v).unwrap())?;
    Ok(())
}

pub fn fault_apply_client(
    sim: Option<&str>,
    spec: FaultSpec,
    duration_ns: Option<u64>,
) -> Res<()> {
    let v = run_simple_cmd(
        sim,
        &json!({ "cmd": "fault_apply", "spec": spec, "duration_ns": duration_ns }),
    )?;
    let _ = write_stdout_line(&serde_json::to_string(&v).unwrap())?;
    Ok(())
}

pub fn fault_resume_client(sim: Option<&str>, machine: &str) -> Res<()> {
    let v = run_simple_cmd(sim, &json!({ "cmd": "fault_resume", "machine": machine }))?;
    let _ = write_stdout_line(&serde_json::to_string(&v).unwrap())?;
    Ok(())
}

pub fn fault_restart_client(sim: Option<&str>, machine: &str) -> Res<()> {
    let v = run_simple_cmd(sim, &json!({ "cmd": "fault_restart", "machine": machine }))?;
    let _ = write_stdout_line(&serde_json::to_string(&v).unwrap())?;
    Ok(())
}

pub fn fault_ls_client(sim: Option<&str>) -> Res<()> {
    let v = run_simple_cmd(sim, &json!({ "cmd": "fault_ls" }))?;
    let _ = write_stdout_line(&serde_json::to_string(&v).unwrap())?;
    Ok(())
}

pub fn fault_clear_client(sim: Option<&str>, id: Option<u64>) -> Res<()> {
    let v = run_simple_cmd(sim, &json!({ "cmd": "fault_clear", "id": id }))?;
    let _ = write_stdout_line(&serde_json::to_string(&v).unwrap())?;
    Ok(())
}

pub fn scenario_run_client(sim: Option<&str>, path: &Path) -> Res<()> {
    let events = parse_scenario_file(path)?;
    let v = run_simple_cmd(sim, &json!({ "cmd": "scenario_run", "events": events }))?;
    let _ = write_stdout_line(&serde_json::to_string(&v).unwrap())?;
    Ok(())
}

pub fn scenario_clear_client(sim: Option<&str>) -> Res<()> {
    let v = run_simple_cmd(sim, &json!({ "cmd": "scenario_clear" }))?;
    let _ = write_stdout_line(&serde_json::to_string(&v).unwrap())?;
    Ok(())
}

pub fn services_client(sim: Option<&str>, json_out: bool) -> Res<()> {
    let v = run_simple_cmd(sim, &json!({ "cmd": "services" }))?;
    if json_out {
        let _ = write_stdout_line(&serde_json::to_string_pretty(&v).unwrap())?;
        return Ok(());
    }
    let list = v
        .get("services")
        .and_then(|s| s.as_array())
        .ok_or_else(|| "missing services array in reply".to_string())?;
    if list.is_empty() {
        let _ = write_stdout_line("no services configured")?;
        return Ok(());
    }
    let w_name = list
        .iter()
        .filter_map(|x| x.get("name").and_then(|s| s.as_str()).map(str::len))
        .max()
        .unwrap_or(4)
        .max(4);
    let w_mach = list
        .iter()
        .filter_map(|x| x.get("machine").and_then(|s| s.as_str()).map(str::len))
        .max()
        .unwrap_or(7)
        .max(7);
    if !write_stdout_line(&format!(
        "{:<w_name$}  {:<w_mach$}  {:<10}  {:<5}  {:>7}  {:>8}  {:>5}  LOG",
        "NAME", "MACHINE", "STATE", "READY", "PID", "RESTARTS", "EXIT"
    ))? {
        return Ok(());
    }
    for item in list {
        let name = item.get("name").and_then(|x| x.as_str()).unwrap_or("?");
        let machine = item.get("machine").and_then(|x| x.as_str()).unwrap_or("?");
        let state = item.get("state").and_then(|x| x.as_str()).unwrap_or("?");
        let ready = item.get("ready").and_then(|x| x.as_bool()).unwrap_or(false);
        let pid = item
            .get("pid")
            .and_then(|x| x.as_u64())
            .map_or_else(|| "-".to_string(), |p| p.to_string());
        let restarts = item.get("restarts").and_then(|x| x.as_u64()).unwrap_or(0);
        let exit_code = item
            .get("last_exit_code")
            .and_then(|x| x.as_i64())
            .map_or_else(|| "-".to_string(), |c| c.to_string());
        let log_path = item.get("log_path").and_then(|x| x.as_str()).unwrap_or("-");
        if !write_stdout_line(&format!(
            "{name:<w_name$}  {machine:<w_mach$}  {state:<10}  {:<5}  {pid:>7}  {restarts:>8}  {exit_code:>5}  {log_path}",
            if ready { "true" } else { "false" }
        ))? {
            return Ok(());
        }
    }
    Ok(())
}

pub fn logs_client(sim: Option<&str>, service: &str, tail: usize) -> Res<()> {
    let sim_name = resolve_sim(sim)?;
    let sock = connect(&sim_name)?;
    send_cmd(sock.as_raw_fd(), &json!({ "cmd": "services" }))?;
    let (v, fds) = read_frame(sock.as_raw_fd())?;
    if !fds.is_empty() {
        return Err(format!("unexpected {} fds in reply", fds.len()));
    }
    let list = v
        .get("services")
        .and_then(|s| s.as_array())
        .ok_or_else(|| "missing services array in reply".to_string())?;
    let matched_name = list
        .iter()
        .filter_map(|x| x.get("name").and_then(|s| s.as_str()))
        .find(|&n| n == service)
        .or_else(|| {
            list.iter()
                .filter_map(|x| x.get("name").and_then(|s| s.as_str()))
                .find(|&n| n.eq_ignore_ascii_case(service))
        })
        .ok_or_else(|| format!("unknown service '{service}'"))?
        .to_string();

    let services_dir = PathBuf::from(run_dir_of(&sim_name)).join("services");
    let dir_c = CString::new(services_dir.as_os_str().as_encoded_bytes())
        .map_err(|_| "invalid services dir path".to_string())?;
    let dir_fd = unsafe {
        libc::open(
            dir_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if dir_fd < 0 {
        return Err(format!(
            "open {}: {}",
            services_dir.display(),
            io_err(&Error::last_os_error())
        ));
    }
    let _dir_guard = unsafe { OwnedFd::from_raw_fd(dir_fd) };

    let log_fname = format!("{matched_name}.log");
    let log_c = CString::new(log_fname.as_str()).map_err(|_| "invalid log filename".to_string())?;
    let log_fd = unsafe {
        libc::openat(
            dir_fd,
            log_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if log_fd < 0 {
        return Err(format!(
            "open {}/{log_fname}: {}",
            services_dir.display(),
            io_err(&Error::last_os_error())
        ));
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(log_fd, &mut st) } != 0 {
        let e = Error::last_os_error();
        unsafe { libc::close(log_fd) };
        return Err(format!("fstat {log_fname}: {e}"));
    }
    if (st.st_mode as u32 & libc::S_IFMT as u32) != libc::S_IFREG as u32 {
        unsafe { libc::close(log_fd) };
        return Err(format!("{log_fname} is not a regular file"));
    }
    let mut file = unsafe { std::fs::File::from_raw_fd(log_fd) };
    let mut out = std::io::stdout().lock();

    if tail == 0 {
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = file.read(&mut buf).map_err(|e| format!("read {log_fname}: {e}"))?;
            if n == 0 {
                break;
            }
            if let Err(e) = out.write_all(&buf[..n]) {
                if e.kind() == ErrorKind::BrokenPipe {
                    return Ok(());
                }
                return Err(format!("stdout: {e}"));
            }
        }
        let _ = out.flush();
    } else {
        let data = crate::service::read_tail_lines_from_file(
            &mut file,
            tail,
            crate::service::MAX_TAIL_BYTES,
        )
        .map_err(|e| format!("read {log_fname}: {e}"))?;
        if let Err(e) = out.write_all(&data).and_then(|_| out.flush()) {
            if e.kind() != ErrorKind::BrokenPipe {
                return Err(format!("stdout: {e}"));
            }
        }
    }
    Ok(())
}

pub fn exec_client(
    sim: Option<&str>,
    machine: &str,
    workdir: Option<&str>,
    cmd: Vec<String>,
) -> Res<()> {
    let sim = resolve_sim(sim)?;
    let sock = connect(&sim)?;
    send_cmd(sock.as_raw_fd(), &json!({ "cmd": "exec_begin", "machine": machine }))?;
    let (v, fds1) = read_frame(sock.as_raw_fd())?;
    if !fds1.is_empty() {
        return Err(format!("unexpected {} fds in exec_begin reply", fds1.len()));
    }
    let run_id = v.get("run_id").and_then(|r| r.as_str()).unwrap_or("").to_string();
    let machine_epoch = v
        .get("machine_epoch")
        .and_then(|e| e.as_u64())
        .ok_or_else(|| "missing machine_epoch in exec_begin reply".to_string())?;
    let cgroup_dir = v.get("cgroup_dir").and_then(|c| c.as_str()).map(str::to_string);

    if let Some(dir) = cgroup_dir {
        let procs = Path::new(&dir).join("cgroup.procs");
        let moved = std::fs::OpenOptions::new()
            .append(true)
            .open(&procs)
            .and_then(|mut f| f.write_all(format!("{}\n", std::process::id()).as_bytes()));
        if let Err(e) = moved {
            let denied = matches!(e.raw_os_error(), Some(libc::EACCES) | Some(libc::EPERM));
            let already = std::env::var_os("NETSIM_EXEC_SCOPED")
                .map(|v| v == "1")
                .unwrap_or(false);
            drop(sock);
            if !denied || already {
                return Err(format!("{}: {e}", procs.display()));
            }
            std::env::set_var("NETSIM_EXEC_SCOPED", "1");
            let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
            let mut argv: Vec<&OsStr> = vec![
                OsStr::new("systemd-run"),
                OsStr::new("--user"),
                OsStr::new("--scope"),
                OsStr::new("--quiet"),
                OsStr::new("--"),
                exe.as_os_str(),
            ];
            let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
            argv.extend(args.iter().map(std::ffi::OsString::as_os_str));
            reexec(&argv);
        }
    }

    let orig_cwd = std::env::current_dir().ok();
    send_cmd(
        sock.as_raw_fd(),
        &json!({
            "cmd": "exec_attach",
            "machine": machine,
            "run_id": run_id,
            "machine_epoch": machine_epoch,
        }),
    )?;
    let (v, fds) = read_frame(sock.as_raw_fd())?;
    drop(sock);
    if fds.len() != 3 && fds.len() != 4 {
        return Err(format!("expected 3 or 4 namespace fds, got {}", fds.len()));
    }
    let hosts = v.get("hosts_path").and_then(|p| p.as_str()).unwrap_or("").to_string();
    let resolv = v
        .get("resolv_path")
        .and_then(|p| p.as_str())
        .unwrap_or("")
        .to_string();
    let private_tmp = v
        .get("private_tmp_path")
        .and_then(|p| p.as_str())
        .map(|s| s.to_string());
    let private_run = v
        .get("private_run_path")
        .and_then(|p| p.as_str())
        .map(|s| s.to_string());

    setns_or_err(fds[0].as_raw_fd(), libc::CLONE_NEWUSER, "user")?;
    let has_mnt = fds.len() == 4;
    if has_mnt {
        setns_or_err(fds[3].as_raw_fd(), libc::CLONE_NEWNS, "mnt")?;
    }
    setns_or_err(fds[1].as_raw_fd(), libc::CLONE_NEWNET, "net")?;
    setns_or_err(fds[2].as_raw_fd(), libc::CLONE_NEWUTS, "uts")?;
    drop(fds);

    if has_mnt {
        apply_cwd(orig_cwd.as_deref(), workdir)?;
    } else {
        enter_private_mounts_and_cwd(
            &hosts,
            &resolv,
            private_tmp.as_deref(),
            private_run.as_deref(),
            orig_cwd.as_deref(),
            workdir,
            false,
        )?;
    }

    std::env::remove_var("NETSIM_EXEC_SCOPED");
    // Reset Rust's default SIG_IGN on SIGPIPE and any blocked signals so the
    // exec'd command sees clean POSIX default signal behavior (matches services).
    unsafe {
        for sig in [
            libc::SIGPIPE,
            libc::SIGINT,
            libc::SIGTERM,
            libc::SIGHUP,
            libc::SIGQUIT,
        ] {
            libc::signal(sig, libc::SIG_DFL);
        }
        let mut empty: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut empty);
        libc::pthread_sigmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
    }
    let c: Vec<CString> = cmd
        .iter()
        .map(|s| CString::new(s.as_str()).unwrap_or_else(|_| CString::new("").unwrap()))
        .collect();
    let mut ptrs: Vec<*const libc::c_char> = c.iter().map(|s| s.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    unsafe { libc::execvp(c[0].as_ptr(), ptrs.as_ptr()) };
    Err(format!("execvp {}: {}", cmd[0], io_err(&Error::last_os_error())))
}

pub(crate) fn enter_private_mounts_and_cwd(
    hosts: &str,
    resolv: &str,
    private_tmp: Option<&str>,
    private_run: Option<&str>,
    orig_cwd: Option<&Path>,
    workdir: Option<&str>,
    mount_proc: bool,
) -> Res<()> {
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        return Err(format!(
            "unshare(CLONE_NEWNS): {}",
            io_err(&Error::last_os_error())
        ));
    }
    mount_path(None, "/", libc::MS_REC | libc::MS_PRIVATE)?;

    // Pin all source directory FDs AFTER unshare(CLONE_NEWNS)+MS_PRIVATE and BEFORE overlaying /tmp or /run.
    let (hosts_dir_fd, hosts_name) = split_parent_and_name(hosts)?;
    let (resolv_dir_fd, resolv_name) = split_parent_and_name(resolv)?;
    let fd_tmp = private_tmp.map(|p| open_dir_fd(Path::new(p))).transpose()?;
    let fd_run = private_run.map(|p| open_dir_fd(Path::new(p))).transpose()?;

    if let Some(ref fd) = fd_tmp {
        fchdir_fd(fd.as_raw_fd(), "private /tmp")?;
        mount_path(Some("."), "/tmp", libc::MS_BIND)?;
    }
    if let Some(ref fd) = fd_run {
        let target = if Path::new("/var/run").exists() {
            "/var/run"
        } else {
            "/run"
        };
        fchdir_fd(fd.as_raw_fd(), "private /var/run")?;
        mount_path(Some("."), target, libc::MS_BIND)?;
    }

    prepare_bind_file_target("/etc/hosts")?;
    prepare_bind_file_target("/etc/resolv.conf")?;
    fchdir_fd(hosts_dir_fd.as_raw_fd(), "hosts parent")?;
    mount_path(Some(&hosts_name), "/etc/hosts", libc::MS_BIND)?;
    fchdir_fd(resolv_dir_fd.as_raw_fd(), "resolv parent")?;
    mount_path(Some(&resolv_name), "/etc/resolv.conf", libc::MS_BIND)?;

    drop((hosts_dir_fd, resolv_dir_fd, fd_tmp, fd_run));
    if mount_proc {
        mount_procfs()?;
    }
    apply_cwd(orig_cwd, workdir)
}

pub(crate) fn mount_procfs() -> Res<()> {
    let src = CString::new("proc").unwrap();
    let dst = CString::new("/proc").unwrap();
    let fstype = CString::new("proc").unwrap();
    let flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    if unsafe {
        libc::mount(
            src.as_ptr(),
            dst.as_ptr(),
            fstype.as_ptr(),
            flags,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(format!(
            "mount procfs /proc: {}",
            io_err(&Error::last_os_error())
        ));
    }
    Ok(())
}

pub(crate) fn apply_cwd(orig_cwd: Option<&Path>, workdir: Option<&str>) -> Res<()> {
    if let Some(cwd) = orig_cwd {
        if std::env::set_current_dir(cwd).is_err() {
            let _ = std::env::set_current_dir("/");
        }
    } else {
        let _ = std::env::set_current_dir("/");
    }
    if let Some(wd) = workdir {
        std::env::set_current_dir(wd).map_err(|e| format!("chdir {wd}: {e}"))?;
    }
    Ok(())
}

pub(crate) fn send_msg_with_fds(fd: i32, bytes: &[u8], fds: &[i32]) -> Res<()> {
    #[repr(C, align(8))]
    struct LargeCmsg([u8; 256]);
    let mut cbuf = LargeCmsg([0u8; 256]);
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr().cast::<std::ffi::c_void>() as *mut std::ffi::c_void,
        iov_len: bytes.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if !fds.is_empty() {
        let data_len = std::mem::size_of_val(fds);
        let space = unsafe { libc::CMSG_SPACE(data_len as _) } as usize;
        if space > cbuf.0.len() {
            return Err(format!("too many fds ({}) for SCM_RIGHTS", fds.len()));
        }
        msg.msg_control = cbuf.0.as_mut_ptr().cast::<std::ffi::c_void>();
        msg.msg_controllen = space as _;
        unsafe {
            let hc = libc::CMSG_FIRSTHDR(&msg);
            (*hc).cmsg_level = libc::SOL_SOCKET;
            (*hc).cmsg_type = libc::SCM_RIGHTS;
            (*hc).cmsg_len = libc::CMSG_LEN(data_len as _) as _;
            std::ptr::copy_nonoverlapping(
                fds.as_ptr().cast::<u8>(),
                libc::CMSG_DATA(hc),
                data_len,
            );
        }
    }
    loop {
        let w = unsafe { libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL) };
        if w < 0 {
            let e = Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(format!("sendmsg: {}", io_err(&e)));
        }
        return Ok(());
    }
}

pub(crate) fn recv_msg_with_fds(fd: i32, max_fds: usize) -> Res<(Vec<u8>, Vec<OwnedFd>)> {
    #[repr(C, align(8))]
    struct LargeCmsg([u8; 256]);
    let mut cbuf = LargeCmsg([0u8; 256]);
    let mut buf = vec![0u8; 64 * 1024];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast::<std::ffi::c_void>(),
        iov_len: buf.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    let cmsg_len = unsafe { libc::CMSG_SPACE((max_fds * std::mem::size_of::<i32>()) as _) } as usize;
    msg.msg_control = cbuf.0.as_mut_ptr().cast::<std::ffi::c_void>();
    msg.msg_controllen = cmsg_len.min(cbuf.0.len()) as _;
    loop {
        let r = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if r < 0 {
            let e = Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(format!("recvmsg: {}", io_err(&e)));
        }
        // Adopt all received SCM_RIGHTS FDs into OwnedFd BEFORE validating truncation flags
        // so truncated payload or cmsg buffers never leak descriptors.
        let mut fds = Vec::new();
        unsafe {
            let mut hc = libc::CMSG_FIRSTHDR(&msg);
            while !hc.is_null() {
                if (*hc).cmsg_level == libc::SOL_SOCKET && (*hc).cmsg_type == libc::SCM_RIGHTS {
                    let hdr_len = libc::CMSG_LEN(0) as usize;
                    let data_bytes = ((*hc).cmsg_len as usize).saturating_sub(hdr_len);
                    let count = data_bytes / std::mem::size_of::<i32>();
                    let data = libc::CMSG_DATA(hc);
                    for i in 0..count {
                        let mut raw: i32 = 0;
                        std::ptr::copy_nonoverlapping(
                            data.add(i * std::mem::size_of::<i32>()),
                            (&mut raw as *mut i32).cast::<u8>(),
                            std::mem::size_of::<i32>(),
                        );
                        fds.push(OwnedFd::from_raw_fd(raw));
                    }
                }
                hc = libc::CMSG_NXTHDR(&msg, hc);
            }
        }
        if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
            drop(fds);
            return Err("truncated seqpacket control message".into());
        }
        buf.truncate(r as usize);
        return Ok((buf, fds));
    }
}

fn open_dir_fd(dir: &Path) -> Res<OwnedFd> {
    let c = CString::new(dir.as_os_str().as_encoded_bytes())
        .map_err(|_| format!("bad path {}", dir.display()))?;
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        Err(format!("open dir {}: {}", dir.display(), io_err(&Error::last_os_error())))
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

fn split_parent_and_name(path: &str) -> Res<(OwnedFd, String)> {
    let p = Path::new(path);
    let parent = p.parent().ok_or_else(|| format!("path {path} has no parent"))?;
    let name = p
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("path {path} has invalid filename"))?
        .to_string();
    Ok((open_dir_fd(parent)?, name))
}

fn fchdir_fd(fd: i32, what: &str) -> Res<()> {
    if unsafe { libc::fchdir(fd) } == 0 {
        Ok(())
    } else {
        Err(format!("fchdir({what}): {}", io_err(&Error::last_os_error())))
    }
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    // Do not pop past root.
                }
            }
            Component::Normal(s) => out.push(s),
        }
    }
    out
}

fn prepare_bind_file_target(path: &str) -> Res<()> {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Ok(());
    };
    if !meta.file_type().is_symlink() {
        return Ok(());
    }
    let raw_target = std::fs::read_link(path)
        .map_err(|e| format!("readlink {path}: {e}"))?;
    let joined = if raw_target.is_absolute() {
        raw_target
    } else {
        Path::new(path).parent().unwrap_or_else(|| Path::new("/")).join(raw_target)
    };
    let resolved = normalize_lexical(&joined);
    if !(resolved.starts_with("/run") || resolved.starts_with("/var/run") || resolved.starts_with("/tmp")) {
        return Ok(());
    }
    if let Some(parent) = resolved.parent() {
        std::fs::DirBuilder::new()
            .mode(0o755)
            .recursive(true)
            .create(parent)
            .map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o644)
        .open(&resolved)
    {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(format!("create {}: {e}", resolved.display())),
    }
}

pub(crate) fn setns_or_err(fd: i32, flags: libc::c_int, what: &str) -> Res<()> {
    let rc = unsafe { libc::setns(fd, flags) };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!("setns({what}): {}", io_err(&Error::last_os_error())))
    }
}

fn mount_path(source: Option<&str>, target: &str, flags: libc::c_ulong) -> Res<()> {
    let s = match source {
        Some(s) => Some(CString::new(s).map_err(|_| format!("bad path {s}"))?),
        None => None,
    };
    let t = CString::new(target).map_err(|_| format!("bad path {target}"))?;
    let rc = unsafe {
        libc::mount(
            s.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
            t.as_ptr(),
            std::ptr::null(),
            flags,
            std::ptr::null_mut(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!(
            "mount({} -> {target}): {}",
            source.unwrap_or("none"),
            io_err(&Error::last_os_error())
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;
    use crate::gui::server::MAX_SSE_CLIENTS;

    #[test]
    fn read_frame_handles_over_64kib_reply() {
        let _fd_guard = crate::test_fd_lock();
        let mut fds = [0i32; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) },
            0
        );
        let rfd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let wfd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let payload = "x".repeat(128 * 1024);
        let line = format!("{{\"ok\":true,\"data\":\"{payload}\"}}\n");
        let writer = std::thread::spawn(move || {
            write_all(wfd.as_raw_fd(), line.as_bytes()).unwrap();
        });
        let (v, rec_fds) = read_frame(rfd.as_raw_fd()).unwrap();
        writer.join().unwrap();
        assert!(rec_fds.is_empty());
        assert_eq!(v["data"].as_str().unwrap().len(), 128 * 1024);
    }

    #[test]
    fn read_line_async_exact_and_over_limit_with_concurrent_writer() {
        let _fd_guard = crate::test_fd_lock();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            let (_stx, mut srx) = watch::channel(false);

            // 1. > 64 KiB request succeeds
            let (mut r1, w1) = UnixStream::pair().unwrap();
            let big = vec![b'a'; 128 * 1024];
            let mut big_line = big.clone();
            big_line.push(b'\n');
            tokio::spawn(async move {
                let mut w1 = w1;
                w1.write_all(&big_line).await.unwrap();
            });
            let got = read_line_async(
                &mut r1,
                &mut srx,
                tokio::time::Instant::now() + Duration::from_secs(5),
            )
            .await
            .unwrap();
            assert_eq!(got.len(), 128 * 1024);

            // 2. Exact MAX_REQ_BYTES (excluding '\n') succeeds
            let (mut r2, w2) = UnixStream::pair().unwrap();
            tokio::spawn(async move {
                let mut w2 = w2;
                let mut msg = vec![b'b'; MAX_REQ_BYTES];
                msg.push(b'\n');
                w2.write_all(&msg).await.unwrap();
            });
            let got2 = read_line_async(
                &mut r2,
                &mut srx,
                tokio::time::Instant::now() + Duration::from_secs(5),
            )
            .await
            .unwrap();
            assert_eq!(got2.len(), MAX_REQ_BYTES);

            // 3. MAX_REQ_BYTES + 1 without '\n' rejected cleanly
            let (mut r3, w3) = UnixStream::pair().unwrap();
            tokio::spawn(async move {
                let mut w3 = w3;
                let mut msg = vec![b'c'; MAX_REQ_BYTES + 1];
                msg.push(b'\n');
                let _ = w3.write_all(&msg).await;
            });
            let got3 = read_line_async(
                &mut r3,
                &mut srx,
                tokio::time::Instant::now() + Duration::from_secs(5),
            )
            .await;
            assert!(got3.is_none());
        });
    }

    #[test]
    fn send_frame_async_short_write_scm_rights_and_abandoned_no_fd_leak() {
        let _fd_guard = crate::test_fd_lock();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        let mut read_ends = Vec::new();
        rt.block_on(async {
            let (_stx, mut srx) = watch::channel(false);

            // 1. Forced short-write (tiny SO_SNDBUF) + SCM_RIGHTS with 3 fds + 256 KiB payload
            let (s_srv, s_cli) = UnixStream::pair().unwrap();
            let small_buf: libc::c_int = 4096;
            unsafe {
                libc::setsockopt(
                    s_srv.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&small_buf as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }

            let mut fds = Vec::new();
            for _ in 0..3 {
                let mut p = [-1i32; 2];
                assert_eq!(
                    unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) },
                    0
                );
                read_ends.push(unsafe { OwnedFd::from_raw_fd(p[0]) });
                fds.push(unsafe { OwnedFd::from_raw_fd(p[1]) });
            }
            let payload = "y".repeat(256 * 1024);
            let line = format!("{{\"ok\":true,\"data\":\"{payload}\"}}\n");
            let std_cli = s_cli.into_std().unwrap();
            std_cli.set_nonblocking(false).unwrap();
            let reader = std::thread::spawn(move || {
                let res = read_frame(std_cli.as_raw_fd());
                drop(std_cli);
                res
            });
            send_frame_async(
                &s_srv,
                &mut srx,
                tokio::time::Instant::now() + Duration::from_secs(5),
                &line,
                &fds,
            )
            .await
            .unwrap();
            drop(fds);
            drop(s_srv);
            let (v, rec_fds) = reader.join().unwrap().unwrap();
            assert_eq!(rec_fds.len(), 3);
            assert_eq!(v["data"].as_str().unwrap().len(), 256 * 1024);
            drop(rec_fds);

            // 2. Abandoned reply mid-short-write must NOT leak fds
            let (s_srv2, s_cli2) = UnixStream::pair().unwrap();
            unsafe {
                libc::setsockopt(
                    s_srv2.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&small_buf as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
            let (stx2, mut srx2) = watch::channel(false);
            let mut fds2 = Vec::new();
            for _ in 0..3 {
                let mut p = [-1i32; 2];
                assert_eq!(
                    unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) },
                    0
                );
                read_ends.push(unsafe { OwnedFd::from_raw_fd(p[0]) });
                fds2.push(unsafe { OwnedFd::from_raw_fd(p[1]) });
            }
            let line2 = format!("{{\"ok\":true,\"data\":\"{}\"}}\n", "z".repeat(256 * 1024));
            let send_task = tokio::spawn(async move {
                let _ = send_frame_async(
                    &s_srv2,
                    &mut srx2,
                    tokio::time::Instant::now() + Duration::from_secs(5),
                    &line2,
                    &fds2,
                )
                .await;
            });
            tokio::task::yield_now().await;
            let _ = stx2.send(true);
            let _ = send_task.await;
            drop(s_cli2);
        });
        for (i, pr) in read_ends.iter().enumerate() {
            let mut b = [0u8; 1];
            let n = unsafe { libc::read(pr.as_raw_fd(), b.as_mut_ptr().cast(), 1) };
            assert_eq!(n, 0, "fd #{i} leaked after SCM_RIGHTS send/abort");
        }
    }

    #[test]
    fn recv_msg_with_fds_adopts_and_closes_fds_on_truncation() {
        let mut sv = [-1i32; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                    0,
                    sv.as_mut_ptr(),
                )
            },
            0
        );
        let s0 = unsafe { OwnedFd::from_raw_fd(sv[0]) };
        let s1 = unsafe { OwnedFd::from_raw_fd(sv[1]) };
        // Send 3 pipe write ends with a normal payload, then receive with max_fds=1 so MSG_CTRUNC fires.
        let mut read_ends = Vec::new();
        let mut write_ends = Vec::new();
        for _ in 0..3 {
            let mut p = [-1i32; 2];
            assert_eq!(
                unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) },
                0
            );
            read_ends.push(unsafe { OwnedFd::from_raw_fd(p[0]) });
            write_ends.push(unsafe { OwnedFd::from_raw_fd(p[1]) });
        }
        let raw_fds: Vec<i32> = write_ends.iter().map(|f| f.as_raw_fd()).collect();
        send_msg_with_fds(s0.as_raw_fd(), b"hello", &raw_fds).unwrap();
        drop(write_ends);

        let err = recv_msg_with_fds(s1.as_raw_fd(), 1).unwrap_err();
        assert!(err.contains("truncated"), "expected truncation error, got: {err}");

        // Every pipe read end must immediately report EOF (0), proving zero received FDs leaked.
        for (i, pr) in read_ends.iter().enumerate() {
            let mut b = [0u8; 1];
            let n = unsafe { libc::read(pr.as_raw_fd(), b.as_mut_ptr().cast(), 1) };
            assert_eq!(
                n, 0,
                "FD #{i} leaked when recv_msg_with_fds rejected truncated control message"
            );
        }
    }

    #[test]
    fn pcap_16_idle_disconnects_then_17th_capture_succeeds_and_bounded_shutdown() {
        let _fd_guard = crate::test_fd_lock();
        use crate::port::{Framing, JitterDist, LossModel, MonoTime, PortConfig};
        use crate::sim::{Sim, StepOutcome, WriteOutcome};
        use crate::topo::Topology;

        let dir = std::env::temp_dir().join(format!("netsim-ctrl-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("control.sock");
        let listen_fd = {
            let p = CString::new(sock_path.to_str().unwrap()).unwrap();
            let fd = unsafe {
                libc::socket(
                    libc::AF_UNIX,
                    libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                    0,
                )
            };
            assert!(fd >= 0);
            let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
            addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
            unsafe {
                std::ptr::copy_nonoverlapping(
                    p.as_ptr().cast::<u8>(),
                    addr.sun_path.as_mut_ptr().cast::<u8>(),
                    p.as_bytes().len(),
                );
            }
            assert_eq!(
                unsafe {
                    libc::bind(
                        fd,
                        &addr as *const libc::sockaddr_un as *const libc::sockaddr,
                        std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
                    )
                },
                0
            );
            assert_eq!(unsafe { libc::listen(fd, 64) }, 0);
            fd
        };

        let cfg = PortConfig {
            mtu: 1500,
            blackhole: false,
            bw_bps: Some(1_000_000_000),
            delay_ns: 0,
            fwd_delay_ns: 0,
            jitter_mean_ns: 0,
            jitter_dist: JitterDist::Exp,
            jitter_corr: 0.0,
            buffer_bytes: 512_000,
            ecn_k_bytes: None,
            framing: Framing::None,
            loss: LossModel::None,
            corrupt_p: 0.0,
            duplicate_p: 0.0,
            reorder_p: 0.0,
            reorder_delay_ns: 0,
        };
        let topo = Topology::two_machine("t".into(), 0, None, 0, 1500, [cfg.clone(), cfg]);
        let topo_json = Arc::new(TopologyJson::from_topology(&topo, "rid", None));

        let ctrl_efd_raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        assert!(ctrl_efd_raw >= 0);
        let ctrl_efd = unsafe { OwnedFd::from_raw_fd(ctrl_efd_raw) };
        let (req_tx, req_rx) = std::sync::mpsc::channel::<CtrlMsg>();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let inject_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let inject_flag2 = Arc::clone(&inject_flag);
        let stop_eng = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_eng2 = Arc::clone(&stop_eng);
        let efd_val = ctrl_efd.as_raw_fd();

        let eng_thread = std::thread::spawn(move || {
            let mut sim: Sim<()> = Sim::new(topo, 64 * 1024 * 1024);
            loop {
                if stop_eng2.load(Ordering::Acquire) {
                    break;
                }
                let mut b = [0u8; 8];
                let _ = unsafe { libc::read(efd_val, b.as_mut_ptr().cast(), 8) };
                while let Ok(msg) = req_rx.try_recv() {
                    match msg {
                        CtrlMsg::PcapStart { a, b, index, snaplen, sink, rsp_tx } => {
                            let _ = rsp_tx.send(sim.pcap_start(&a, &b, index, snaplen, sink));
                        }
                        CtrlMsg::PcapStop { tap_id } => sim.pcap_stop(tap_id),
                        CtrlMsg::Rpc { req: CtrlReq::Info, rsp_tx } => {
                            let _ = rsp_tx.send(CtrlRsp::json(&json!({
                                "ok": true,
                                "active_taps": sim.active_pcap_taps(),
                            })));
                        }
                        _ => {}
                    }
                }
                if inject_flag2.swap(false, Ordering::AcqRel) {
                    let mut p = vec![0u8; 28];
                    p[0] = 0x45;
                    p[2..4].copy_from_slice(&28u16.to_be_bytes());
                    p[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
                    p[8] = 64;
                    p[9] = 17;
                    p[12..16].copy_from_slice(&[10, 0, 0, 1]);
                    p[16..20].copy_from_slice(&[10, 0, 0, 2]);
                    let c = crate::packet::checksum(&p[..20]);
                    p[10..12].copy_from_slice(&c.to_be_bytes());
                    sim.enqueue_ingress(0, 0, p, MonoTime(1_000));
                    while let Some(item) = sim.pop_event() {
                        if let StepOutcome::DeliverTun { mid, kind, pkt, .. } = sim.process_item(item) {
                            sim.record_tun_write(mid, kind, WriteOutcome::Ok(pkt.len()));
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });

        let ctrl_thread = std::thread::spawn(move || {
            let (eb, _) = EventBus::new("test".into(), "r".into(), 0, None);
            serve(
                listen_fd,
                None,
                None,
                shutdown_rx,
                efd_val,
                req_tx,
                Some(topo_json),
                ServiceSharedState::default(),
                eb,
                ControlLimits::default(),
                ready_tx,
            );
        });
        ready_rx.recv().unwrap().unwrap();

        let connect_path = |p: &Path| -> std::os::unix::net::UnixStream {
            std::os::unix::net::UnixStream::connect(p).unwrap()
        };

        // 16 idle disconnects (no packets sent, immediate close after ack+global header)
        for _ in 0..MAX_CONCURRENT_CLIENTS.min(16) {
            let mut s = connect_path(&sock_path);
            s.write_all(br#"{"cmd":"pcap_start","a":"a","b":"b"}"#).unwrap();
            s.write_all(b"\n").unwrap();
            let mut br = BufferedReader::new(&mut s);
            let line = br.read_line_nl(4096).unwrap();
            let ack: Value = serde_json::from_slice(&line).unwrap();
            assert_eq!(ack["ok"], true);
            let mut gh = [0u8; 24];
            br.read_exact_strict(&mut gh).unwrap();
            decode_global_header(&gh, Some(65535)).unwrap();
            drop(s);
        }

        // Wait until taps are swept / stopped
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let mut s = connect_path(&sock_path);
            s.write_all(b"{\"cmd\":\"info\"}\n").unwrap();
            let mut br = BufferedReader::new(&mut s);
            let line = br.read_line_nl(4096).unwrap();
            let v: Value = serde_json::from_slice(&line).unwrap();
            if v["active_taps"] == 0 {
                break;
            }
            assert!(Instant::now() < deadline, "idle pcap taps leaked: {v}");
            std::thread::sleep(Duration::from_millis(10));
        }

        // 17th capture succeeds and receives live frame
        let mut s17 = connect_path(&sock_path);
        s17.write_all(b"{\"cmd\":\"pcap_start\",\"a\":\"a\",\"b\":\"b\"}\n").unwrap();
        let mut br17 = BufferedReader::new(&mut s17);
        let line17 = br17.read_line_nl(4096).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&line17).unwrap()["ok"], true);
        let mut gh17 = [0u8; 24];
        br17.read_exact_strict(&mut gh17).unwrap();
        decode_global_header(&gh17, Some(65535)).unwrap();

        inject_flag.store(true, Ordering::Release);
        let mut rh = [0u8; 16];
        br17.read_exact_strict(&mut rh).unwrap();
        let (_, _, incl, orig) = decode_record_header(&rh, 65535).unwrap();
        assert_eq!((incl, orig), (28, 28));
        let mut body = vec![0u8; 28];
        br17.read_exact_strict(&mut body).unwrap();
        drop(s17);

        let t0 = Instant::now();
        let _ = shutdown_tx.send(true);
        ctrl_thread.join().unwrap();
        assert!(t0.elapsed() < Duration::from_millis(750));
        stop_eng.store(true, Ordering::Release);
        eng_thread.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn watch_sse_permit_release_shared_sampling_and_zero_idle_rpcs() {
        let _fd_guard = crate::test_fd_lock();
        use std::sync::atomic::AtomicU64;
        use crate::gui::{HistSummaryJson, PcapSummaryJson};
        use crate::gui::server::bind_gui_listener;
        use crate::port::{Framing, JitterDist, LossModel, PortConfig};
        use crate::topo::Topology;

        let (std_tcp, port) = bind_gui_listener(None, false).unwrap().unwrap();
        let cfg = PortConfig {
            mtu: 1500,
            blackhole: false,
            bw_bps: Some(1_000_000_000),
            delay_ns: 0,
            fwd_delay_ns: 0,
            jitter_mean_ns: 0,
            jitter_dist: JitterDist::Exp,
            jitter_corr: 0.0,
            buffer_bytes: 512_000,
            ecn_k_bytes: None,
            framing: Framing::None,
            loss: LossModel::None,
            corrupt_p: 0.0,
            duplicate_p: 0.0,
            reorder_p: 0.0,
            reorder_delay_ns: 0,
        };
        let topo = Topology::two_machine("sse-t".into(), 0, None, 0, 1500, [cfg.clone(), cfg]);
        let topo_json = Arc::new(TopologyJson::from_topology(&topo, "sse-rid", Some(port)));

        let dir = std::env::temp_dir().join(format!("netsim-sse-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("control.sock");
        let listen_fd = {
            let p = CString::new(sock_path.to_str().unwrap()).unwrap();
            let fd = unsafe {
                libc::socket(
                    libc::AF_UNIX,
                    libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                    0,
                )
            };
            let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
            addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
            unsafe {
                std::ptr::copy_nonoverlapping(
                    p.as_ptr().cast::<u8>(),
                    addr.sun_path.as_mut_ptr().cast::<u8>(),
                    p.as_bytes().len(),
                );
            }
            assert_eq!(
                unsafe {
                    libc::bind(
                        fd,
                        &addr as *const libc::sockaddr_un as *const libc::sockaddr,
                        std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
                    )
                },
                0
            );
            assert_eq!(unsafe { libc::listen(fd, 16) }, 0);
            fd
        };

        let ctrl_efd_raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        let ctrl_efd = unsafe { OwnedFd::from_raw_fd(ctrl_efd_raw) };
        let (req_tx, req_rx) = std::sync::mpsc::channel::<CtrlMsg>();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);

        let snap_count = Arc::new(AtomicU64::new(0));
        let snap_count2 = Arc::clone(&snap_count);
        let stop_eng = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_eng2 = Arc::clone(&stop_eng);
        let efd_val = ctrl_efd.as_raw_fd();

        let eng_thread = std::thread::spawn(move || {
            let start = Instant::now();
            while !stop_eng2.load(Ordering::Acquire) {
                let mut b = [0u8; 8];
                let _ = unsafe { libc::read(efd_val, b.as_mut_ptr().cast(), 8) };
                while let Ok(msg) = req_rx.try_recv() {
                    if let CtrlMsg::GuiSnapshot { rsp_tx } = msg {
                        snap_count2.fetch_add(1, Ordering::AcqRel);
                        let _ = rsp_tx.send(GuiSnapshot {
                            run_id: "sse-rid".into(),
                            reset_gen: 0,
                            elapsed_ns: start.elapsed().as_nanos() as u64,
                            ports: Vec::new(),
                            machines: vec!["running".into(), "running".into()],
                            services: Vec::new(),
                            active_faults: Vec::new(),
                            lateness: HistSummaryJson { samples: 0, p50_ns: None, p99_ns: None, max_ns: None },
                            tun_write: HistSummaryJson { samples: 0, p50_ns: None, p99_ns: None, max_ns: None },
                            pcap: PcapSummaryJson { active_taps: 0, dropped: 0 },
                            inflight_pkts: 0,
                            inflight_bytes: 0,
                        });
                    }
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });

        let ctrl_thread = std::thread::spawn(move || {
            let (eb, _) = EventBus::new("test".into(), "r".into(), 0, None);
            serve(
                listen_fd,
                Some((std_tcp, port)),
                None,
                shutdown_rx,
                efd_val,
                req_tx,
                Some(topo_json),
                ServiceSharedState::default(),
                eb,
                ControlLimits::default(),
                ready_tx,
            );
        });
        ready_rx.recv().unwrap().unwrap();

        // 1. Zero idle RPCs before any SSE client connects
        std::thread::sleep(Duration::from_millis(350));
        assert_eq!(snap_count.load(Ordering::Acquire), 0);

        let open_sse = || -> std::net::TcpStream {
            let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            s.write_all(b"GET /api/stats HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
            s
        };

        // 2. Open 2 concurrent SSE clients -> shared sampling + immediate initial frame
        let mut s1 = open_sse();
        let mut s2 = open_sse();
        let mut buf = [0u8; 4096];
        let n1 = s1.read(&mut buf).unwrap();
        assert!(std::str::from_utf8(&buf[..n1]).unwrap().contains("200 OK"));
        let n2 = s2.read(&mut buf).unwrap();
        assert!(std::str::from_utf8(&buf[..n2]).unwrap().contains("200 OK"));
        std::thread::sleep(Duration::from_millis(350));
        let snaps_2 = snap_count.load(Ordering::Acquire);
        assert!((1..=4).contains(&snaps_2), "expected shared sampling, got {snaps_2}");

        // 3. Fill up to MAX_SSE_CLIENTS (32) -> 33rd gets 503
        let mut extra = Vec::new();
        for _ in 0..(MAX_SSE_CLIENTS - 2) {
            let mut sc = open_sse();
            let n = sc.read(&mut buf).unwrap();
            assert!(std::str::from_utf8(&buf[..n]).unwrap().contains("200 OK"));
            extra.push(sc);
        }
        let mut s33 = open_sse();
        let n33 = s33.read(&mut buf).unwrap();
        assert!(std::str::from_utf8(&buf[..n33]).unwrap().contains("503"));
        drop(s33);

        // 4. Drop all 32 SSE clients -> permits released + zero RPCs while idle
        drop(s1);
        drop(s2);
        drop(extra);
        std::thread::sleep(Duration::from_millis(150));
        let after_drop = snap_count.load(Ordering::Acquire);
        std::thread::sleep(Duration::from_millis(400));
        assert_eq!(snap_count.load(Ordering::Acquire), after_drop, "sampler kept polling when idle");

        // 5. Reconnect after idle -> permit available & fresh sample published immediately
        let mut s_new = open_sse();
        let mut acc = String::new();
        for _ in 0..5 {
            let n = s_new.read(&mut buf).unwrap();
            acc.push_str(std::str::from_utf8(&buf[..n]).unwrap());
            if acc.contains("data:") {
                break;
            }
        }
        assert!(acc.contains("data:"), "expected fresh SSE data frame on reconnect, got {acc}");
        assert!(snap_count.load(Ordering::Acquire) > after_drop);
        drop(s_new);

        // 6. Simultaneous partial HTTP request during shutdown completes within bounded timeout
        let mut partial = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        partial.write_all(b"GET / HTTP/1.1\r\n").unwrap();

        let t0 = Instant::now();
        let _ = shutdown_tx.send(true);
        ctrl_thread.join().unwrap();
        assert!(t0.elapsed() < Duration::from_millis(750));
        drop(partial);

        stop_eng.store(true, Ordering::Release);
        eng_thread.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn raw_ctrl_req_rejects_unknown_nested_fields() {
        assert!(serde_json::from_slice::<RawCtrlReq>(br#"{"cmd":"fault_clear","idd":7}"#).is_err());
        assert!(
            serde_json::from_slice::<RawCtrlReq>(
                br#"{"cmd":"fault_down","a":"x","b":"y","index":"bad"}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_slice::<RawCtrlReq>(
                br#"{"cmd":"pcap_start","a":"a","b":"b","extra":1}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_slice::<RawCtrlReq>(
                br#"{"cmd":"fault_apply","spec":{"kind":"corrupt","a":"a","b":"b","p":0.1,"extra":1}}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_slice::<RawCtrlReq>(
                br#"{"cmd":"fault_apply","spec":{"kind":"loss","a":"a","b":"b","model":{"type":"bernoulli","p":0.1,"extra":1}}}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_slice::<RawCtrlReq>(
                br#"{"cmd":"scenario_run","events":[{"at_ns":0,"action":{"action":"clear"},"bogus":1}]}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_slice::<RawCtrlReq>(
                br#"{"cmd":"scenario_run","events":[{"at_ns":0,"action":{"action":"clear","duration_ns":100}}]}"#
            )
            .is_err()
        );
        let parsed = serde_json::from_slice::<RawCtrlReq>(
            br#"{"cmd":"fault_apply","spec":{"kind":"throttle","a":"a","b":"b","bw_bps":0}}"#,
        )
        .unwrap();
        if let RawCtrlReq::FaultApply { spec, duration_ns } = parsed {
            assert!(crate::scenario::validate_fault_spec(&spec, duration_ns).is_err());
        } else {
            panic!("expected FaultApply");
        }
        assert!(matches!(
            serde_json::from_slice::<RawCtrlReq>(br#"{"cmd":"fault_clear","id":7}"#).unwrap(),
            RawCtrlReq::FaultClear { id: Some(7) }
        ));
    }

    #[test]
    fn lowered_max_clients_rejects_with_valid_json_and_recovers() {
        let _fd_guard = crate::test_fd_lock();
        let dir = std::env::temp_dir().join(format!("netsim-maxcli-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("control.sock");
        let listen_fd = {
            let p = CString::new(sock_path.to_str().unwrap()).unwrap();
            let fd = unsafe {
                libc::socket(
                    libc::AF_UNIX,
                    libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                    0,
                )
            };
            assert!(fd >= 0);
            let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
            addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
            unsafe {
                std::ptr::copy_nonoverlapping(
                    p.as_ptr().cast::<u8>(),
                    addr.sun_path.as_mut_ptr().cast::<u8>(),
                    p.as_bytes().len(),
                );
            }
            assert_eq!(
                unsafe {
                    libc::bind(
                        fd,
                        &addr as *const libc::sockaddr_un as *const libc::sockaddr,
                        std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
                    )
                },
                0
            );
            assert_eq!(unsafe { libc::listen(fd, 16) }, 0);
            fd
        };

        let ctrl_efd_raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        let ctrl_efd = unsafe { OwnedFd::from_raw_fd(ctrl_efd_raw) };
        let (req_tx, req_rx) = std::sync::mpsc::channel::<CtrlMsg>();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let stop_eng = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_eng2 = Arc::clone(&stop_eng);
        let efd_val = ctrl_efd.as_raw_fd();

        let eng_thread = std::thread::spawn(move || {
            while !stop_eng2.load(Ordering::Acquire) {
                let mut b = [0u8; 8];
                let _ = unsafe { libc::read(efd_val, b.as_mut_ptr().cast(), 8) };
                while let Ok(msg) = req_rx.try_recv() {
                    match msg {
                        CtrlMsg::Rpc { req: CtrlReq::Info, rsp_tx } => {
                            let _ = rsp_tx.send(CtrlRsp::json(&json!({ "ok": true })));
                        }
                        CtrlMsg::Rpc { req: CtrlReq::ExecBegin { .. }, rsp_tx } => {
                            let _ = rsp_tx.send(CtrlRsp::json(&json!({
                                "ok": true,
                                "run_id": "rid",
                                "machine_epoch": 0,
                            })));
                        }
                        _ => {}
                    }
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });

        let limits = ControlLimits { max_clients: 2, max_http_conns: 4, max_sse_clients: 2 };
        let ctrl_thread = std::thread::spawn(move || {
            let (eb, _) = EventBus::new("test".into(), "r".into(), 0, None);
            serve(
                listen_fd,
                None,
                None,
                shutdown_rx,
                efd_val,
                req_tx,
                None,
                ServiceSharedState::default(),
                eb,
                limits,
                ready_tx,
            );
        });
        ready_rx.recv().unwrap().unwrap();

        // Hold 2 concurrent clients open via exec_begin (stays in handle_unix_client for exec_attach)
        let mut c1 = std::os::unix::net::UnixStream::connect(&sock_path).unwrap();
        let mut c2 = std::os::unix::net::UnixStream::connect(&sock_path).unwrap();
        c1.write_all(b"{\"cmd\":\"exec_begin\",\"machine\":\"a\"}\n").unwrap();
        c2.write_all(b"{\"cmd\":\"exec_begin\",\"machine\":\"a\"}\n").unwrap();
        let mut br1 = BufferedReader::new(&mut c1);
        let mut br2 = BufferedReader::new(&mut c2);
        let l1 = br1.read_line_nl(4096).unwrap();
        let l2 = br2.read_line_nl(4096).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&l1).unwrap()["ok"], true);
        assert_eq!(serde_json::from_slice::<Value>(&l2).unwrap()["ok"], true);

        // 3rd concurrent client is rejected with newline-terminated JSON error
        let mut c3 = std::os::unix::net::UnixStream::connect(&sock_path).unwrap();
        c3.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut raw = Vec::new();
        c3.read_to_end(&mut raw).unwrap();
        assert!(raw.ends_with(b"\n"), "missing newline terminator: {:?}", String::from_utf8_lossy(&raw));
        let v3: Value = serde_json::from_slice(&raw[..raw.len() - 1]).unwrap();
        assert_eq!(v3["ok"], false);
        assert!(v3["error"].as_str().unwrap().contains("too many concurrent"));
        drop(c3);

        // Drop c1 -> permit recovers -> new client succeeds
        drop(c1);
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let mut c4 = std::os::unix::net::UnixStream::connect(&sock_path).unwrap();
            c4.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let _ = c4.write_all(b"{\"cmd\":\"info\"}\n");
            let mut br4 = BufferedReader::new(&mut c4);
            if let Ok(line4) = br4.read_line_nl(4096) {
                let v4: Value = serde_json::from_slice(&line4).unwrap();
                if v4["ok"] == true {
                    break;
                }
            }
            assert!(Instant::now() < deadline, "permit did not recover");
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(c2);

        let _ = shutdown_tx.send(true);
        ctrl_thread.join().unwrap();
        stop_eng.store(true, Ordering::Release);
        eng_thread.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_frame_enforces_exact_max_reply_bytes_boundary() {
        let _fd_guard = crate::test_fd_lock();
        let prefix = b"{\"ok\":true,\"data\":\"";
        let suffix = b"\"}\n";

        // 1. Exact MAX_REPLY_BYTES (excluding '\n') succeeds
        let exact_fill = MAX_REPLY_BYTES - prefix.len() - (suffix.len() - 1);
        let mut fds = [0i32; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) },
            0
        );
        let rfd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let wfd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let writer = std::thread::spawn(move || {
            let mut msg = Vec::with_capacity(MAX_REPLY_BYTES + 1);
            msg.extend_from_slice(prefix);
            msg.resize(prefix.len() + exact_fill, b'a');
            msg.extend_from_slice(suffix);
            assert_eq!(msg.len(), MAX_REPLY_BYTES + 1);
            write_all(wfd.as_raw_fd(), &msg).unwrap();
        });
        let (v, _) = read_frame(rfd.as_raw_fd()).unwrap();
        writer.join().unwrap();
        assert_eq!(v["data"].as_str().unwrap().len(), exact_fill);

        // 2. MAX_REPLY_BYTES + 1 (excluding '\n') with newline is rejected as reply too large
        let over_fill = exact_fill + 1;
        let mut fds2 = [0i32; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds2.as_mut_ptr()) },
            0
        );
        let rfd2 = unsafe { OwnedFd::from_raw_fd(fds2[0]) };
        let wfd2 = unsafe { OwnedFd::from_raw_fd(fds2[1]) };
        let writer2 = std::thread::spawn(move || {
            let mut msg = Vec::with_capacity(MAX_REPLY_BYTES + 2);
            msg.extend_from_slice(prefix);
            msg.resize(prefix.len() + over_fill, b'b');
            msg.extend_from_slice(suffix);
            assert_eq!(msg.len(), MAX_REPLY_BYTES + 2);
            let _ = write_all(wfd2.as_raw_fd(), &msg);
        });
        let err = read_frame(rfd2.as_raw_fd()).unwrap_err();
        writer2.join().unwrap();
        assert!(err.contains("reply too large"), "{err}");
    }
}
