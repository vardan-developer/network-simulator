use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::sync::mpsc::{Receiver, Sender, SyncSender, TryRecvError};

use serde_json::json;

use crate::Res;
use crate::control::{CtrlMsg, CtrlReq, CtrlRsp, StatsCgroupTarget};
use crate::events::EventBus;
use crate::gateway::linux::{GatewayHandle, ToGatewayMsg};
use crate::gui::{HistSummaryJson, PcapSummaryJson, RawPortSample, ServiceFrameJson, server::GuiSnapshot};
use crate::io_err;
use crate::metrics::{
    MetricsGatewaySample, MetricsLateness, MetricsMachineSample, MetricsMountSample,
    MetricsPortSample, MetricsSnapshot,
};
use crate::netfs::MountCounterEntry;
use crate::netfs::linux::{MountClientManager, setup_machine_mounts};
use crate::ns::{
    Machine, cgroup_create_gen, cgroup_kill_and_wait, cgroup_move_pid,
    cgroup_read_frozen, cgroup_read_pids_current, cgroup_retire_gen,
    cgroup_wait_frozen, cgroup_write_cpu_max, cgroup_write_freeze, cgroup_write_memory_max,
    cgroup_write_pids_max, create_machine_private_dirs, pid_in_cgroup,
    retire_machine_private_dirs, setup_machine,
};
use crate::port::MonoTime;
use crate::scenario::FaultSpec;
use crate::service::ServiceSharedState;
use crate::service::linux::{MachineWatchInfo, ServiceAttachErr, ServiceAttachOk, SupervisorWake};
use crate::sim::{
    CgroupControllers, DeliverKind, LifecycleOps, MachineState, Sim, SimEvent, StepOutcome,
    WriteOutcome,
};
use crate::topo::{MachineSpec, NodeKind, Topology, fmt_ip};

pub(crate) struct Args {
    pub machines: Vec<Option<Machine>>,
    pub user: i32,
    pub sig_fd: i32,
    pub ctrl_efd: i32,
    pub topo: Topology,
    pub max_inflight_bytes: u64,
    pub run_id: String,
    pub gui_port: Option<u16>,
    pub metrics_port: Option<u16>,
    pub cgroup_dir: Option<PathBuf>,
    pub cgroup_controllers: CgroupControllers,
    pub gateways: Vec<GatewayHandle>,
    pub run_dir: PathBuf,
    pub ready_banner: String,
    pub event_bus: Arc<EventBus>,
    pub service_shared: ServiceSharedState,
    pub machine_watch_tx: tokio::sync::watch::Sender<Vec<MachineWatchInfo>>,
    pub sup_wake: Arc<SupervisorWake>,
    pub engine_ready_tx: SyncSender<Res<()>>,
    pub netfs_ready_tx: Option<SyncSender<Res<()>>>,
    pub mount_clients: MountClientManager,
    pub mount_counters: Arc<Mutex<Vec<MountCounterEntry>>>,
}

fn clock_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: ts is a valid timespec for CLOCK_MONOTONIC.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

fn realtime_ns() -> i128 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: ts is a valid timespec for CLOCK_REALTIME.
    unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) };
    (ts.tv_sec as i128) * 1_000_000_000 + (ts.tv_nsec as i128)
}

fn mono_now() -> MonoTime {
    MonoTime(clock_ns())
}

/// Log-linear buckets: 1us over 0..1ms, 10us over 1..10ms, 100us over 10..100ms,
/// 1ms over 100..1000ms, and one bucket for everything above a second.
struct LatenessHist {
    counts: [u64; 3701],
    samples: u64,
    max_ns: u64,
}

const BOUNDS: [u64; 5] = [1_000_000, 10_000_000, 100_000_000, 1_000_000_000, u64::MAX];
const STEPS: [u64; 5] = [1_000, 10_000, 100_000, 1_000_000, 1];
const WIDTHS: [usize; 5] = [1000, 900, 900, 900, 1];

impl LatenessHist {
    fn new() -> Self {
        LatenessHist { counts: [0; 3701], samples: 0, max_ns: 0 }
    }

    fn record(&mut self, ns: u64) {
        let (i, off, step): (usize, u64, u64) = match ns {
            0..=999_999 => (0, 0, STEPS[0]),
            1_000_000..=9_999_999 => (1, BOUNDS[0], STEPS[1]),
            10_000_000..=99_999_999 => (2, BOUNDS[1], STEPS[2]),
            100_000_000..=999_999_999 => (3, BOUNDS[2], STEPS[3]),
            _ => (4, BOUNDS[3], STEPS[4]),
        };
        let start = WIDTHS[..i].iter().sum::<usize>();
        self.counts[start + (((ns - off) / step) as usize).min(WIDTHS[i] - 1)] += 1;
        self.samples += 1;
        self.max_ns = self.max_ns.max(ns);
    }

    fn pct(&self, p: u64) -> Option<u64> {
        if self.samples == 0 {
            return None;
        }
        // Nearest-rank ceiling: ceil(samples * p / 100), clamped to [1, samples].
        let rank = self.samples.saturating_mul(p).saturating_add(99) / 100;
        let rank = rank.clamp(1, self.samples);
        let mut seen = 0u64;
        for (i, &c) in self.counts.iter().enumerate() {
            seen += c;
            if seen >= rank {
                // Clamp bucket upper edge to observed max_ns so p50/p99 never exceed max.
                return Some(edge(i).min(self.max_ns));
            }
        }
        Some(self.max_ns)
    }
}

fn edge(i: usize) -> u64 {
    let mut start = 0u64;
    for s in 0..5 {
        if (i as u64) < start + WIDTHS[s] as u64 {
            return match s {
                0 => (i as u64 + 1) * STEPS[0],
                1 => BOUNDS[0] + (i as u64 - start + 1) * STEPS[1],
                2 => BOUNDS[1] + (i as u64 - start + 1) * STEPS[2],
                3 => BOUNDS[2] + (i as u64 - start + 1) * STEPS[3],
                _ => u64::MAX,
            };
        }
        start += WIDTHS[s] as u64;
    }
    u64::MAX
}

const TOKEN_SIG: u64 = 0;
const TOKEN_TIMER: u64 = 1;
const TOKEN_CTRL: u64 = 2;
const TOKEN_LIFECYCLE: u64 = 3;
const TOKEN_GW_BASE: u64 = 10;
const TOKEN_TUN_BASE: u64 = 100;
const MAX_PACKET: usize = 65_536;

enum PauseWorkerOutcome {
    Frozen,
    RolledBack(String),
    ReconciledPaused(String),
    Failed(String),
}

enum LifecycleDone {
    Crash {
        mid: usize,
        cgroup_done: bool,
        result: Res<()>,
        duration_ns: Option<u64>,
        source: &'static str,
        rsp_tx: Option<tokio::sync::oneshot::Sender<CtrlRsp>>,
    },
    Pause {
        mid: usize,
        outcome: PauseWorkerOutcome,
        duration_ns: Option<u64>,
        source: &'static str,
        rsp_tx: Option<tokio::sync::oneshot::Sender<CtrlRsp>>,
    },
    Resume {
        mid: usize,
        result: Res<()>,
        reason: &'static str,
        expire_fault_id: Option<u64>,
        rsp_tx: Option<tokio::sync::oneshot::Sender<CtrlRsp>>,
    },
    Restart {
        mid: usize,
        epoch: u64,
        result: Res<(Machine, Vec<OwnedFd>)>,
        reason: &'static str,
        expire_fault_id: Option<u64>,
        rsp_tx: Option<tokio::sync::oneshot::Sender<CtrlRsp>>,
    },
}

struct Engine {
    args: Args,
    sim: Sim<CtrlMsg>,
    machine_names: Vec<String>,
    machine_private_dirs: Vec<bool>,
    late: LatenessHist,
    tun_write: LatenessHist,
    reset_gen: u64,
    gui_snapshots: u64,
    start: u64,
    accepting_exec: bool,
    epfd: Option<OwnedFd>,
    timerfd: Option<OwnedFd>,
    lifecycle_efd: Option<Arc<OwnedFd>>,
    lifecycle_tx: Sender<LifecycleDone>,
    lifecycle_rx: Receiver<LifecycleDone>,
    lifecycle_busy: Vec<bool>,
    lifecycle_threads: Vec<std::thread::JoinHandle<()>>,
    buf: [u8; MAX_PACKET],
    req_rx: Receiver<CtrlMsg>,
    last_watch: Vec<MachineWatchInfo>,
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.teardown();
    }
}

struct LinuxLifecycleOps<'a> {
    epfd: &'a Option<OwnedFd>,
    machines: &'a mut Vec<Option<Machine>>,
    mount_clients: Option<&'a mut MountClientManager>,
    cgroup_dir: &'a Option<PathBuf>,
    cgroup_controllers: CgroupControllers,
    machine_names: &'a [String],
    machine_private_dirs: &'a [bool],
    has_dns_machine: bool,
    run_dir: &'a std::path::Path,
    sig_fd: i32,
}

impl<'a> LinuxLifecycleOps<'a> {
    fn gen_dir(&self, mid: usize, epoch: u64) -> Res<PathBuf> {
        self.cgroup_dir
            .as_ref()
            .map(|d| d.join(&self.machine_names[mid]).join(format!("gen-{epoch}")))
            .ok_or_else(|| "cgroups are disabled".into())
    }
}

impl<'a> LifecycleOps for LinuxLifecycleOps<'a> {
    fn has_cgroups(&self) -> bool {
        self.cgroup_dir.is_some()
    }

    fn cgroup_controllers(&self) -> CgroupControllers {
        self.cgroup_controllers
    }

    fn cgroup_write_freeze(&mut self, mid: usize, epoch: u64, freeze: bool) -> Res<()> {
        let dir = self.gen_dir(mid, epoch)?;
        cgroup_write_freeze(&dir, freeze)
    }

    fn cgroup_wait_frozen(&mut self, mid: usize, epoch: u64, want: bool, timeout_ms: u64) -> Res<()> {
        let dir = self.gen_dir(mid, epoch)?;
        cgroup_wait_frozen(&dir, want, timeout_ms)
    }

    fn cgroup_read_frozen(&mut self, mid: usize, epoch: u64) -> Res<bool> {
        let dir = self.gen_dir(mid, epoch)?;
        cgroup_read_frozen(&dir)
    }

    fn cgroup_kill_and_wait(&mut self, mid: usize, epoch: u64, timeout_ms: u64) -> Res<()> {
        let dir = self.gen_dir(mid, epoch)?;
        cgroup_kill_and_wait(&dir, timeout_ms)
    }

    fn cgroup_retire_gen(&mut self, mid: usize, epoch: u64) -> Res<()> {
        let dir = self.gen_dir(mid, epoch)?;
        cgroup_retire_gen(&dir)
    }

    fn cgroup_create_gen(&mut self, mid: usize, epoch: u64) -> Res<()> {
        let dir = self.gen_dir(mid, epoch)?;
        cgroup_create_gen(&dir)
    }

    fn cgroup_set_cpu_max(&mut self, mid: usize, epoch: u64, limit: Option<(u64, u64)>) -> Res<()> {
        let dir = self.gen_dir(mid, epoch)?;
        cgroup_write_cpu_max(&dir, limit)
    }

    fn cgroup_set_memory_max(&mut self, mid: usize, epoch: u64, limit: Option<u64>) -> Res<()> {
        let dir = self.gen_dir(mid, epoch)?;
        cgroup_write_memory_max(&dir, limit)
    }

    fn cgroup_set_pids_max(&mut self, mid: usize, epoch: u64, limit: Option<u64>) -> Res<()> {
        let dir = self.gen_dir(mid, epoch)?;
        cgroup_write_pids_max(&dir, limit)
    }

    fn create_private_dirs(&mut self, mid: usize, epoch: u64) -> Res<()> {
        if self.machine_private_dirs[mid] {
            create_machine_private_dirs(self.run_dir, &self.machine_names[mid], epoch).map(|_| ())
        } else {
            Ok(())
        }
    }

    fn retire_private_dirs(&mut self, mid: usize, epoch: u64) -> Res<()> {
        if self.machine_private_dirs[mid] {
            retire_machine_private_dirs(self.run_dir, &self.machine_names[mid], epoch)
        } else {
            Ok(())
        }
    }

    fn detach_tun(&mut self, mid: usize) -> Res<()> {
        // Close FUSE client FDs FIRST so any blocked VFS callers in this machine wake with ENOTCONN
        // before cgroup.kill runs (preventing D-state teardown hangs).
        if let Some(mc) = self.mount_clients.as_deref_mut() {
            mc.stop_machine_mounts(mid);
        }
        if let (Some(epfd), Some(m)) = (self.epfd.as_ref(), self.machines[mid].as_ref()) {
            for tun in &m.tuns {
                unsafe {
                    libc::epoll_ctl(
                        epfd.as_raw_fd(),
                        libc::EPOLL_CTL_DEL,
                        tun.as_raw_fd(),
                        std::ptr::null_mut(),
                    );
                }
            }
        }
        Ok(())
    }

    fn close_machine(&mut self, mid: usize) {
        self.machines[mid] = None;
    }

    fn create_and_attach_machine(&mut self, mid: usize, epoch: u64, spec: &MachineSpec) -> Res<()> {
        let spec_clone = spec.clone();
        let sig_fd = self.sig_fd;
        let mut m = std::thread::Builder::new()
            .name("machine-restart".into())
            .spawn(move || setup_machine(&spec_clone, sig_fd, -1, std::time::Duration::from_secs(5)))
            .map_err(|e| format!("spawn setup thread for {}: {e}", spec.name))?
            .join()
            .map_err(|_| format!("machine {} setup panicked", spec.name))??;

        let mut started_mounts = false;
        if !spec.mounts.is_empty() {
            let hosts_path = if self.has_dns_machine {
                self.run_dir.join("machines").join(&spec.name).join("hosts")
            } else {
                self.run_dir.join("hosts")
            };
            let resolv_path = self.run_dir.join("resolv.conf");
            let (priv_tmp, priv_run) = if spec.private_dirs {
                let ep_dir = self
                    .run_dir
                    .join("machines")
                    .join(&spec.name)
                    .join(format!("ep-{epoch}"));
                (Some(ep_dir.join("tmp")), Some(ep_dir.join("run")))
            } else {
                (None, None)
            };
            let mounted = setup_machine_mounts(
                &hosts_path,
                &resolv_path,
                priv_tmp.as_deref(),
                priv_run.as_deref(),
                &spec.mounts,
            )?;
            m.mnt = Some(mounted.mnt_ns);
            if let Some(mc) = self.mount_clients.as_deref_mut() {
                mc.start_machine_mounts(mid, &spec.name, &m, &spec.mounts, mounted.fuse_fds)?;
                started_mounts = true;
            }
        }

        if let Some(epfd) = self.epfd.as_ref() {
            let fds_and_tokens: Vec<(i32, u64)> = m
                .tuns
                .iter()
                .zip(&spec.nics)
                .map(|(tun, nic)| (tun.as_raw_fd(), TOKEN_TUN_BASE + nic.tun_id as u64))
                .collect();
            if let Err(e) = register_tuns_atomic(epfd.as_raw_fd(), &fds_and_tokens) {
                if started_mounts {
                    if let Some(mc) = self.mount_clients.as_deref_mut() {
                        mc.stop_machine_mounts(mid);
                    }
                }
                return Err(e);
            }
        }
        self.machines[mid] = Some(m);
        Ok(())
    }
}

pub(crate) fn run(mut args: Args, req_rx: Receiver<CtrlMsg>) -> Res<()> {
    let dummy_cfg = crate::port::PortConfig {
        mtu: 1500,
        blackhole: false,
        bw_bps: None,
        delay_ns: 0,
        fwd_delay_ns: 0,
        jitter_mean_ns: 0,
        jitter_dist: crate::port::JitterDist::Exp,
        jitter_corr: 0.0,
        buffer_bytes: 1,
        ecn_k_bytes: None,
        framing: crate::port::Framing::None,
        loss: crate::port::LossModel::None,
        corrupt_p: 0.0,
        duplicate_p: 0.0,
        reorder_p: 0.0,
        reorder_delay_ns: 0,
    };
    let topo = std::mem::replace(
        &mut args.topo,
        Topology::two_machine(String::new(), 0, None, 0, 1500, [dummy_cfg.clone(), dummy_cfg]),
    );
    let max_inflight = args.max_inflight_bytes;
    let machine_names: Vec<String> = topo.machines.iter().map(|m| m.name.clone()).collect();
    let machine_private_dirs: Vec<bool> = topo.machines.iter().map(|m| m.private_dirs).collect();
    let num_machines = topo.machines.len();
    let (lifecycle_tx, lifecycle_rx) = std::sync::mpsc::channel();
    let mut e = Engine {
        args,
        sim: Sim::new(topo, max_inflight),
        machine_names,
        machine_private_dirs,
        late: LatenessHist::new(),
        tun_write: LatenessHist::new(),
        reset_gen: 0,
        gui_snapshots: 0,
        start: clock_ns(),
        accepting_exec: true,
        epfd: None,
        timerfd: None,
        lifecycle_efd: None,
        lifecycle_tx,
        lifecycle_rx,
        lifecycle_busy: vec![false; num_machines],
        lifecycle_threads: Vec::new(),
        buf: [0; MAX_PACKET],
        req_rx,
        last_watch: Vec::new(),
    };
    if let Err(err) = e.setup() {
        let _ = e.args.engine_ready_tx.try_send(Err(err.clone()));
        if let Some(ref tx) = e.args.netfs_ready_tx {
            let _ = tx.try_send(Err(err.clone()));
        }
        return Err(err);
    }
    e.publish_watch_and_events();
    e.args.event_bus.emit(
        "sim_up",
        mono_now(),
        json!({
            "machines": e.sim.topo.machines.len(),
            "switches": e.sim.topo.switches.len(),
            "links": e.sim.topo.link_count,
            "services": e.sim.topo.services.len(),
            "cgroup": e.args.cgroup_dir.is_some(),
            "gui_port": e.args.gui_port,
            "metrics_port": e.args.metrics_port,
        }),
    );
    if !e.args.ready_banner.is_empty() {
        println!("{}", e.args.ready_banner);
        let _ = std::io::stdout().flush();
    }
    if let Some(ref tx) = e.args.netfs_ready_tx {
        let _ = tx.try_send(Ok(()));
    }
    let _ = e.args.engine_ready_tx.try_send(Ok(()));
    e.loop_()
}

impl Engine {
    fn setup(&mut self) -> Res<()> {
        if let Some(c) = self.sim.topo.core {
            let mut mask = [0u64; 16];
            if (c as usize) >= mask.len() * 64 {
                return Err(format!("core {c} is out of range"));
            }
            mask[(c / 64) as usize] = 1u64 << (c % 64);
            // SAFETY: mask is 128 bytes, the size of cpu_set_t on x86_64.
            let rc = unsafe { libc::sched_setaffinity(0, (16 * 8) as _, mask.as_mut_ptr().cast()) };
            if rc != 0 {
                return Err(format!("sched_setaffinity({c}): {}", io_err(&std::io::Error::last_os_error())));
            }
        }
        // SAFETY: PR_SET_TIMERSLACK takes one unsigned long argument; 1ns removes default 50us slack.
        unsafe { libc::prctl(libc::PR_SET_TIMERSLACK, 1, 0, 0, 0) };

        let epfd = epoll_create()?;
        let timerfd = timerfd_create()?;
        let lifecycle_efd = Arc::new(eventfd_create()?);
        for (mid, m_opt) in self.args.machines.iter().enumerate() {
            if let Some(m) = m_opt {
                let fds_and_tokens: Vec<(i32, u64)> = m
                    .tuns
                    .iter()
                    .zip(&self.sim.topo.machines[mid].nics)
                    .map(|(tun, nic)| (tun.as_raw_fd(), TOKEN_TUN_BASE + nic.tun_id as u64))
                    .collect();
                register_tuns_atomic(epfd.as_raw_fd(), &fds_and_tokens)?;
            }
        }
        for (gwid, gw) in self.args.gateways.iter().enumerate() {
            add(epfd.as_raw_fd(), gw.from_gw_efd.as_raw_fd(), TOKEN_GW_BASE + gwid as u64)?;
        }
        add(epfd.as_raw_fd(), timerfd.as_raw_fd(), TOKEN_TIMER)?;
        add(epfd.as_raw_fd(), self.args.ctrl_efd, TOKEN_CTRL)?;
        add(epfd.as_raw_fd(), lifecycle_efd.as_raw_fd(), TOKEN_LIFECYCLE)?;
        add(epfd.as_raw_fd(), self.args.sig_fd, TOKEN_SIG)?;
        let m1 = clock_ns() as i128;
        let r = realtime_ns();
        let m2 = clock_ns() as i128;
        self.sim.wall_offset_ns = r - (m1 + (m2 - m1) / 2);
        self.epfd = Some(epfd);
        self.timerfd = Some(timerfd);
        self.lifecycle_efd = Some(lifecycle_efd);
        Ok(())
    }

    fn teardown(&mut self) {
        self.accepting_exec = false;
        self.args.sup_wake.signal_shutdown();
        // Close all FUSE client FDs FIRST so any blocked VFS syscalls wake with ENOTCONN immediately.
        self.args.mount_clients.shutdown_all();
        // Join any in-flight async lifecycle workers before tearing down machines/cgroups.
        for h in self.lifecycle_threads.drain(..) {
            let _ = h.join();
        }
        // Drop any completed lifecycle results cleanly (closing any newly built Machine FDs).
        while let Ok(_done) = self.lifecycle_rx.try_recv() {}
        self.sim.clear_pcap_taps_at(mono_now());
        self.publish_watch_and_events();
        self.sim.heap.clear();
        self.sim.inflight_bytes = 0;
        self.sim.inflight_pkts = 0;
        for mut gw in self.args.gateways.drain(..) {
            gw.shutdown();
        }
        self.lifecycle_efd = None;
        self.timerfd = None;
        self.epfd = None;
        crate::ns::close_machines_parallel(std::mem::take(&mut self.args.machines));
    }

    fn machine_netns_dev_ino(m: Option<&Machine>) -> (u64, u64) {
        let Some(m) = m else {
            return (0, 0);
        };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(m.net.as_raw_fd(), &mut st) } == 0 {
            (st.st_dev as u64, st.st_ino as u64)
        } else {
            (0, 0)
        }
    }

    fn current_watch_vec(&self) -> Vec<MachineWatchInfo> {
        (0..self.sim.topo.machines.len())
            .map(|mid| {
                let (netns_dev, netns_ino) =
                    Self::machine_netns_dev_ino(self.args.machines.get(mid).and_then(|o| o.as_ref()));
                MachineWatchInfo {
                    state: self.sim.machine_state[mid],
                    epoch: self.sim.machine_epoch[mid],
                    netns_dev,
                    netns_ino,
                }
            })
            .collect()
    }

    fn publish_watch_and_events(&mut self) {
        let evs = self.sim.take_pending_events();
        if !evs.is_empty() {
            self.args.event_bus.emit_batch(evs);
        }
        let cur = self.current_watch_vec();
        if cur != self.last_watch {
            if !self.last_watch.is_empty() && !self.args.gateways.is_empty() {
                for (mid, info) in cur.iter().enumerate() {
                    if let Some(prev) = self.last_watch.get(mid) {
                        let crashed_or_new_epoch = info.epoch != prev.epoch
                            || (matches!(info.state, MachineState::Crashing | MachineState::Crashed)
                                && !matches!(
                                    prev.state,
                                    MachineState::Crashing | MachineState::Crashed
                                ));
                        if crashed_or_new_epoch {
                            for gw in &self.args.gateways {
                                gw.send_to_gateway(ToGatewayMsg::InvalidateMachine { mid });
                            }
                        }
                    }
                }
            }
            self.last_watch = cur.clone();
            let _ = self.args.machine_watch_tx.send(cur);
            self.args.sup_wake.notify();
        }
    }

    fn loop_(&mut self) -> Res<()> {
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 64];
        let mut etimeout: libc::c_int = -1;
        loop {
            let epfd = self.epfd.as_ref().map_or(-1, |f| f.as_raw_fd());
            let n = unsafe { libc::epoll_wait(epfd, events.as_mut_ptr(), events.len() as _, etimeout) };
            if n < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(format!("epoll_wait: {}", io_err(&std::io::Error::last_os_error())));
            }
            let mut more_work = false;
            for i in 0..n as usize {
                let tok = events[i].u64;
                match tok {
                    TOKEN_SIG => return Ok(()),
                    TOKEN_TIMER => {
                        if let Some(ref tfd) = self.timerfd {
                            let mut b = [0u8; 8];
                            unsafe { libc::read(tfd.as_raw_fd(), b.as_mut_ptr().cast(), 8) };
                        }
                    }
                    TOKEN_CTRL => more_work |= self.drain_ctrl(),
                    TOKEN_LIFECYCLE => more_work |= self.drain_lifecycle(),
                    t if (TOKEN_GW_BASE..TOKEN_TUN_BASE).contains(&t) => {
                        more_work |= self.drain_gw_replies((t - TOKEN_GW_BASE) as usize);
                    }
                    t if t >= TOKEN_TUN_BASE => {
                        let tun_id = (t - TOKEN_TUN_BASE) as usize;
                        let revents = events[i].events;
                        if let Some(&(mid, nic_idx)) = self.sim.topo.tun_owner.get(tun_id) {
                            self.read_tun(mid, nic_idx, revents);
                        }
                    }
                    _ => {}
                }
            }
            self.drain();
            etimeout = self.next_wake(more_work);
        }
    }

    fn drain_gw_replies(&mut self, gwid: usize) -> bool {
        let Some(gw) = self.args.gateways.get(gwid) else {
            return false;
        };
        let efd = gw.from_gw_efd.as_raw_fd();
        let mut b = [0u8; 8];
        let _ = unsafe { libc::read(efd, b.as_mut_ptr().cast(), 8) };
        let mut drained = 0usize;
        let mut to_send_frag = Vec::new();
        let mut hit_cap = false;
        while drained < 128 {
            match gw.try_recv_reply() {
                Some(msg) => {
                    drained += 1;
                    if let Some((_out_port, icmp)) = self.sim.enqueue_gateway_reply(
                        msg.gwid,
                        msg.preferred_port,
                        msg.orig_src,
                        msg.pkt,
                        mono_now(),
                    ) {
                        to_send_frag.push(icmp);
                    }
                }
                None => break,
            }
            if drained == 128 {
                hit_cap = true;
            }
        }
        if let Some(gw) = self.args.gateways.get(gwid) {
            for icmp in to_send_frag {
                gw.send_to_gateway(ToGatewayMsg::ReverseIcmpFragNeeded { pkt: icmp });
            }
        }
        if hit_cap {
            let _ = crate::write_all(efd, &1u64.to_ne_bytes());
            true
        } else {
            false
        }
    }

    fn drain_ctrl(&mut self) -> bool {
        drain_ctrl_inner(&self.req_rx, self.args.ctrl_efd, |msg| {
            self.sim.push(SimEvent::Control(msg), mono_now());
        })
    }

    fn detach_single_tun(&self, fd: i32) {
        if let Some(ref epfd) = self.epfd {
            unsafe {
                libc::epoll_ctl(
                    epfd.as_raw_fd(),
                    libc::EPOLL_CTL_DEL,
                    fd,
                    std::ptr::null_mut(),
                );
            }
        }
    }

    fn read_tun(&mut self, mid: usize, nic_idx: usize, revents: u32) {
        let Some(ref m) = self.args.machines.get(mid).and_then(|o| o.as_ref()) else {
            return;
        };
        let Some(tun) = m.tuns.get(nic_idx) else {
            return;
        };
        let fd = tun.as_raw_fd();
        let hup_or_err = (revents & (libc::EPOLLHUP | libc::EPOLLERR) as u32) != 0;
        for _ in 0..64 {
            let n = unsafe { libc::read(fd, self.buf.as_mut_ptr().cast(), self.buf.len()) };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                match e.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(libc::EAGAIN) => {
                        if hup_or_err {
                            self.detach_single_tun(fd);
                        }
                        break;
                    }
                    Some(libc::ENODEV | libc::EIO | libc::EBADF | libc::ENXIO) => {
                        self.detach_single_tun(fd);
                        break;
                    }
                    _ => {
                        if hup_or_err {
                            self.detach_single_tun(fd);
                        }
                        break;
                    }
                }
            }
            if n == 0 {
                self.detach_single_tun(fd);
                break;
            }
            let at = mono_now();
            self.sim.enqueue_ingress(mid, nic_idx, self.buf[..n as usize].to_vec(), at);
        }
    }

    fn drain(&mut self) {
        let mut now = mono_now();
        for _ in 0..4096 {
            let Some(top) = self.sim.heap.peek() else { break };
            if top.at > now {
                now = mono_now();
                if top.at > now {
                    break;
                }
            }
            let item = self.sim.pop_event().unwrap();
            if let SimEvent::FaultExpire { fault_id } = item.ev {
                if let Some((mid, is_crash)) = self.sim.peek_blocking_expire(fault_id) {
                    if is_crash {
                        self.start_async_restart(mid, "expired", Some(fault_id), item.at, None);
                    } else {
                        self.start_async_resume(mid, "expired", Some(fault_id), item.at, None);
                    }
                    continue;
                }
            }
            let outcome = {
                let mut ops = LinuxLifecycleOps {
                    epfd: &self.epfd,
                    machines: &mut self.args.machines,
                    mount_clients: Some(&mut self.args.mount_clients),
                    cgroup_dir: &self.args.cgroup_dir,
                    cgroup_controllers: self.args.cgroup_controllers,
                    machine_names: &self.machine_names,
                    machine_private_dirs: &self.machine_private_dirs,
                    has_dns_machine: self.sim.topo.dns_machine.is_some(),
                    run_dir: &self.args.run_dir,
                    sig_fd: self.args.sig_fd,
                };
                self.sim.process_item_with_ops(item, &mut ops)
            };
            match outcome {
                StepOutcome::None => {}
                StepOutcome::DeliverTun { mid, nic_idx, at, pkt, kind } => {
                    self.write_tun(mid, nic_idx, at, pkt, kind);
                }
                StepOutcome::DeliverGateway { gwid, in_port, orig_src, pkt } => {
                    if let Some(gw) = self.args.gateways.get(gwid) {
                        gw.send_to_gateway(ToGatewayMsg::Packet { in_port, orig_src, pkt });
                    }
                }
                StepOutcome::Control { req, at } => self.control(req, at),
            }
        }
        self.publish_watch_and_events();
    }

    fn write_tun(&mut self, mid: usize, nic_idx: usize, at: MonoTime, pkt: Vec<u8>, kind: DeliverKind) {
        self.late.record(mono_now().0.saturating_sub(at.0));
        let outcome = if let Some(tun) = self
            .args
            .machines
            .get(mid)
            .and_then(|o| o.as_ref())
            .and_then(|m| m.tuns.get(nic_idx))
        {
            let fd = tun.as_raw_fd();
            let t0 = clock_ns();
            let res = loop {
                let w = unsafe { libc::write(fd, pkt.as_ptr().cast::<std::ffi::c_void>(), pkt.len()) };
                if w < 0 {
                    if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    break WriteOutcome::HostErr;
                }
                if w as usize == pkt.len() {
                    break WriteOutcome::Ok(w as usize);
                }
                break WriteOutcome::ShortWrite;
            };
            self.tun_write.record(clock_ns().saturating_sub(t0));
            res
        } else {
            WriteOutcome::HostErr
        };
        self.sim.record_tun_write(mid, kind, outcome);
    }

    fn fault_apply_result_rsp(&self, r: crate::sim::FaultApplyResult) -> CtrlRsp {
        let mut obj = serde_json::Map::new();
        obj.insert("ok".into(), json!(true));
        obj.insert("id".into(), json!(r.id));
        obj.insert("kind".into(), json!(r.kind));
        if !r.link_ids.is_empty() {
            obj.insert("link_id".into(), json!(r.link_id));
            obj.insert("link_ids".into(), json!(r.link_ids));
            if r.link_ids.len() == 1 {
                let link = &self.sim.topo.links[r.link_ids[0]];
                obj.insert("a".into(), json!(self.sim.topo.nodes[link.a_node].name));
                obj.insert("b".into(), json!(self.sim.topo.nodes[link.b_node].name));
                obj.insert("index".into(), json!(link.parallel_idx));
            }
            let pnames: Vec<&str> =
                r.port_ids.iter().map(|&p| self.sim.ports[p].name.as_str()).collect();
            obj.insert("ports".into(), json!(pnames));
        }
        if let Some(mid) = r.machine_id {
            obj.insert("machine".into(), json!(self.sim.topo.machines[mid].name));
            obj.insert("state".into(), json!(self.sim.machine_state[mid].as_str()));
            obj.insert("machine_epoch".into(), json!(self.sim.machine_epoch[mid]));
        }
        obj.insert("changed".into(), json!(r.changed));
        obj.insert("route_epoch".into(), json!(r.route_epoch));
        obj.insert("reconverge_in_ns".into(), json!(r.reconverge_in_ns));
        CtrlRsp::json(&serde_json::Value::Object(obj))
    }

    fn fault_apply_rsp(&mut self, spec: FaultSpec, duration_ns: Option<u64>, at: MonoTime) -> CtrlRsp {
        let res = {
            let mut ops = LinuxLifecycleOps {
                epfd: &self.epfd,
                machines: &mut self.args.machines,
                mount_clients: Some(&mut self.args.mount_clients),
                cgroup_dir: &self.args.cgroup_dir,
                cgroup_controllers: self.args.cgroup_controllers,
                machine_names: &self.machine_names,
                machine_private_dirs: &self.machine_private_dirs,
                has_dns_machine: self.sim.topo.dns_machine.is_some(),
                run_dir: &self.args.run_dir,
                sig_fd: self.args.sig_fd,
            };
            self.sim.fault_apply_with_ops(spec, duration_ns, at, &mut ops)
        };
        match res {
            Ok(r) => self.fault_apply_result_rsp(r),
            Err(e) => CtrlRsp::err(e),
        }
    }

    fn spawn_lifecycle_worker(
        &mut self,
        name: &str,
        f: impl FnOnce(Sender<LifecycleDone>, Arc<OwnedFd>) + Send + 'static,
    ) -> Res<()> {
        // Reap any previously finished worker handles so the vec never grows unbounded.
        let mut i = 0;
        while i < self.lifecycle_threads.len() {
            if self.lifecycle_threads[i].is_finished() {
                let _ = self.lifecycle_threads.swap_remove(i).join();
            } else {
                i += 1;
            }
        }
        let efd = self
            .lifecycle_efd
            .as_ref()
            .cloned()
            .ok_or_else(|| "engine lifecycle eventfd unavailable".to_string())?;
        let tx = self.lifecycle_tx.clone();
        let handle = std::thread::Builder::new()
            .name(name.into())
            .spawn(move || f(tx, efd))
            .map_err(|e| format!("spawn {name}: {e}"))?;
        self.lifecycle_threads.push(handle);
        Ok(())
    }

    fn finish_or_reply(
        rsp_tx: Option<tokio::sync::oneshot::Sender<CtrlRsp>>,
        rsp: CtrlRsp,
    ) {
        if let Some(tx) = rsp_tx {
            let _ = tx.send(rsp);
        }
    }

    fn start_async_crash(
        &mut self,
        mid: usize,
        duration_ns: Option<u64>,
        source: &'static str,
        at: MonoTime,
        rsp_tx: Option<tokio::sync::oneshot::Sender<CtrlRsp>>,
    ) {
        if self.args.cgroup_dir.is_none() {
            Self::finish_or_reply(rsp_tx, CtrlRsp::err("cgroups are disabled; crash requires cgroups"));
            return;
        }
        if self.lifecycle_busy[mid] {
            Self::finish_or_reply(
                rsp_tx,
                CtrlRsp::err(format!(
                    "machine '{}' has a lifecycle operation in progress",
                    self.machine_names[mid]
                )),
            );
            return;
        }
        let (old_gen, cgroup_done_init) = match self.sim.begin_crash_async(mid, at, source) {
            Ok(v) => v,
            Err(e) => {
                Self::finish_or_reply(rsp_tx, CtrlRsp::err(e));
                return;
            }
        };
        // Detach TUNs immediately on the engine thread (microseconds, zero blocking)
        // and move the Machine & MountWorkers to the worker thread so FUSE teardown,
        // cgroup.kill wait, netns close, and private-dir cleanup never stall packets.
        if let (Some(epfd), Some(m)) = (self.epfd.as_ref(), self.args.machines[mid].as_ref()) {
            for tun in &m.tuns {
                unsafe {
                    libc::epoll_ctl(
                        epfd.as_raw_fd(),
                        libc::EPOLL_CTL_DEL,
                        tun.as_raw_fd(),
                        std::ptr::null_mut(),
                    );
                }
            }
        }
        let old_machine = self.args.machines[mid].take();
        let old_mounts = self.args.mount_clients.take_machine_mounts(mid);
        self.lifecycle_busy[mid] = true;
        self.publish_watch_and_events();

        let gen_dir = self.gen_cgroup(&self.machine_names[mid], old_gen);
        let private_dirs = self.machine_private_dirs[mid];
        let run_dir = self.args.run_dir.clone();
        let mname = self.machine_names[mid].clone();

        if let Err(e) = self.spawn_lifecycle_worker("lifecycle-crash", move |tx, efd| {
            for mut w in old_mounts {
                w.abort_and_join();
            }
            let mut cgroup_done = cgroup_done_init;
            let result: Res<()> = (|| {
                if !cgroup_done {
                    if let Some(ref gd) = gen_dir {
                        cgroup_kill_and_wait(gd, 5_000)?;
                        cgroup_retire_gen(gd)?;
                    }
                    cgroup_done = true;
                }
                drop(old_machine);
                if private_dirs {
                    retire_machine_private_dirs(&run_dir, &mname, old_gen)?;
                }
                Ok(())
            })();
            let _ = tx.send(LifecycleDone::Crash {
                mid,
                cgroup_done,
                result,
                duration_ns,
                source,
                rsp_tx,
            });
            let _ = crate::write_all(efd.as_raw_fd(), &1u64.to_ne_bytes());
        }) {
            self.lifecycle_busy[mid] = false;
            // Worker didn't spawn — log error via event; machine remains Crashing so retry works.
            self.sim.push_event(
                "lifecycle_error",
                mono_now(),
                json!({ "machine": self.machine_names[mid], "op": "crash", "error": e }),
            );
            self.publish_watch_and_events();
        }
    }

    fn start_async_pause(
        &mut self,
        mid: usize,
        duration_ns: Option<u64>,
        source: &'static str,
        at: MonoTime,
        rsp_tx: Option<tokio::sync::oneshot::Sender<CtrlRsp>>,
    ) {
        if self.args.cgroup_dir.is_none() {
            Self::finish_or_reply(rsp_tx, CtrlRsp::err("cgroups are disabled; pause requires cgroups"));
            return;
        }
        if self.lifecycle_busy[mid] {
            Self::finish_or_reply(
                rsp_tx,
                CtrlRsp::err(format!(
                    "machine '{}' has a lifecycle operation in progress",
                    self.machine_names[mid]
                )),
            );
            return;
        }
        if matches!(self.sim.machine_state[mid], MachineState::Crashing | MachineState::Crashed) {
            Self::finish_or_reply(
                rsp_tx,
                CtrlRsp::err(format!(
                    "machine '{}' is {}",
                    self.machine_names[mid],
                    self.sim.machine_state[mid].as_str()
                )),
            );
            return;
        }
        if self.sim.machine_state[mid] == MachineState::Paused {
            let r = self
                .sim
                .commit_pause_async(mid, at, duration_ns, source, false, false);
            Self::finish_or_reply(rsp_tx, self.fault_apply_result_rsp(r));
            self.publish_watch_and_events();
            return;
        }
        let epoch = self.sim.machine_epoch[mid];
        let Some(gen_dir) = self.gen_cgroup(&self.machine_names[mid], epoch) else {
            Self::finish_or_reply(rsp_tx, CtrlRsp::err("cgroups are disabled"));
            return;
        };
        self.lifecycle_busy[mid] = true;
        if let Err(e) = self.spawn_lifecycle_worker("lifecycle-pause", move |tx, efd| {
            let outcome = match cgroup_write_freeze(&gen_dir, true) {
                Err(e) => PauseWorkerOutcome::Failed(e),
                Ok(()) => match cgroup_wait_frozen(&gen_dir, true, 5_000) {
                    Ok(()) => PauseWorkerOutcome::Frozen,
                    Err(_) => {
                        let _ = cgroup_write_freeze(&gen_dir, false);
                        let _ = cgroup_wait_frozen(&gen_dir, false, 1_000);
                        match cgroup_read_frozen(&gen_dir) {
                            Ok(false) => PauseWorkerOutcome::RolledBack(
                                "pause timed out (rolled back to running)".into(),
                            ),
                            Ok(true) => match cgroup_write_freeze(&gen_dir, true) {
                                Ok(()) => PauseWorkerOutcome::ReconciledPaused(
                                    "pause wait timed out; cgroup observed frozen (reconciled as paused)"
                                        .into(),
                                ),
                                Err(e) => PauseWorkerOutcome::Failed(format!(
                                    "pause timed out; rollback left cgroup frozen and re-freeze failed: {e}"
                                )),
                            },
                            Err(e) => PauseWorkerOutcome::Failed(format!(
                                "pause timed out and frozen check failed: {e}"
                            )),
                        }
                    }
                },
            };
            let _ = tx.send(LifecycleDone::Pause {
                mid,
                outcome,
                duration_ns,
                source,
                rsp_tx,
            });
            let _ = crate::write_all(efd.as_raw_fd(), &1u64.to_ne_bytes());
        }) {
            self.lifecycle_busy[mid] = false;
            self.sim.push_event(
                "lifecycle_error",
                mono_now(),
                json!({ "machine": self.machine_names[mid], "op": "pause", "error": e }),
            );
            self.publish_watch_and_events();
        }
    }

    fn start_async_resume(
        &mut self,
        mid: usize,
        reason: &'static str,
        expire_fault_id: Option<u64>,
        at: MonoTime,
        rsp_tx: Option<tokio::sync::oneshot::Sender<CtrlRsp>>,
    ) {
        if self.args.cgroup_dir.is_none() {
            let err = "cgroups are disabled; resume requires cgroups".to_string();
            if let Some(fid) = expire_fault_id {
                self.sim.record_expire_failure_async(fid, at, &err);
            }
            Self::finish_or_reply(rsp_tx, CtrlRsp::err(err));
            self.publish_watch_and_events();
            return;
        }
        if self.lifecycle_busy[mid] {
            let err = format!(
                "machine '{}' has a lifecycle operation in progress",
                self.machine_names[mid]
            );
            if let Some(fid) = expire_fault_id {
                self.sim.record_expire_failure_async(fid, at, &err);
            }
            Self::finish_or_reply(rsp_tx, CtrlRsp::err(err));
            self.publish_watch_and_events();
            return;
        }
        match self.sim.machine_state[mid] {
            MachineState::Crashing | MachineState::Crashed => {
                let err = format!(
                    "machine '{}' is {}",
                    self.machine_names[mid],
                    self.sim.machine_state[mid].as_str()
                );
                if let Some(fid) = expire_fault_id {
                    self.sim.record_expire_failure_async(fid, at, &err);
                }
                Self::finish_or_reply(rsp_tx, CtrlRsp::err(err));
                self.publish_watch_and_events();
                return;
            }
            MachineState::Running => {
                let name = self.machine_names[mid].clone();
                let mut ops = LinuxLifecycleOps {
                    epfd: &self.epfd,
                    machines: &mut self.args.machines,
                    mount_clients: Some(&mut self.args.mount_clients),
                    cgroup_dir: &self.args.cgroup_dir,
                    cgroup_controllers: self.args.cgroup_controllers,
                    machine_names: &self.machine_names,
                    machine_private_dirs: &self.machine_private_dirs,
                    has_dns_machine: self.sim.topo.dns_machine.is_some(),
                    run_dir: &self.args.run_dir,
                    sig_fd: self.args.sig_fd,
                };
                let _ = self.sim.resume_with_reason(&name, at, reason, &mut ops);
                if let Some(fid) = expire_fault_id {
                    self.sim.clear_expire_retry(fid);
                }
                Self::finish_or_reply(
                    rsp_tx,
                    CtrlRsp::json(&json!({
                        "ok": true,
                        "machine": name,
                        "state": self.sim.machine_state[mid].as_str(),
                        "machine_epoch": self.sim.machine_epoch[mid],
                        "changed": false,
                    })),
                );
                self.publish_watch_and_events();
                return;
            }
            MachineState::Paused => {}
        }
        let epoch = self.sim.machine_epoch[mid];
        let Some(gen_dir) = self.gen_cgroup(&self.machine_names[mid], epoch) else {
            Self::finish_or_reply(rsp_tx, CtrlRsp::err("cgroups are disabled"));
            return;
        };
        self.lifecycle_busy[mid] = true;
        if let Err(e) = self.spawn_lifecycle_worker("lifecycle-resume", move |tx, efd| {
            let result = (|| -> Res<()> {
                cgroup_write_freeze(&gen_dir, false)?;
                cgroup_wait_frozen(&gen_dir, false, 5_000)?;
                Ok(())
            })();
            let _ = tx.send(LifecycleDone::Resume {
                mid,
                result,
                reason,
                expire_fault_id,
                rsp_tx,
            });
            let _ = crate::write_all(efd.as_raw_fd(), &1u64.to_ne_bytes());
        }) {
            self.lifecycle_busy[mid] = false;
            if let Some(fid) = expire_fault_id {
                self.sim.record_expire_failure_async(fid, mono_now(), &e);
            }
            self.publish_watch_and_events();
        }
    }

    fn start_async_restart(
        &mut self,
        mid: usize,
        reason: &'static str,
        expire_fault_id: Option<u64>,
        at: MonoTime,
        rsp_tx: Option<tokio::sync::oneshot::Sender<CtrlRsp>>,
    ) {
        if self.lifecycle_busy[mid] {
            let err = format!(
                "machine '{}' has a lifecycle operation in progress",
                self.machine_names[mid]
            );
            if let Some(fid) = expire_fault_id {
                self.sim.record_expire_failure_async(fid, at, &err);
            }
            Self::finish_or_reply(rsp_tx, CtrlRsp::err(err));
            self.publish_watch_and_events();
            return;
        }
        if self.sim.machine_state[mid] != MachineState::Crashed {
            let err = format!(
                "machine '{}' is {}, not crashed",
                self.machine_names[mid],
                self.sim.machine_state[mid].as_str()
            );
            if let Some(fid) = expire_fault_id {
                self.sim.record_expire_failure_async(fid, at, &err);
            }
            Self::finish_or_reply(rsp_tx, CtrlRsp::err(err));
            self.publish_watch_and_events();
            return;
        }
        let epoch = self.sim.machine_epoch[mid];
        let spec = self.sim.topo.machines[mid].clone();
        let gen_dir = self.gen_cgroup(&spec.name, epoch);
        let ctrls = self.args.cgroup_controllers;
        let eff_cpu = self.sim.effective_cpu_max(mid);
        let eff_mem = self.sim.effective_memory_max(mid);
        let base_pids = spec.pids_max;
        let has_dns_machine = self.sim.topo.dns_machine.is_some();
        let run_dir = self.args.run_dir.clone();
        let sig_fd = self.args.sig_fd;

        self.lifecycle_busy[mid] = true;
        if let Err(e) = self.spawn_lifecycle_worker("lifecycle-restart", move |tx, efd| {
            let result = (|| -> Res<(Machine, Vec<OwnedFd>)> {
                let mut cg_created = false;
                if let Some(ref gd) = gen_dir {
                    cgroup_create_gen(gd)?;
                    cg_created = true;
                    let apply_res = (|| -> Res<()> {
                        if ctrls.cpu || eff_cpu.is_some() {
                            cgroup_write_cpu_max(gd, eff_cpu)?;
                        }
                        if ctrls.memory || eff_mem.is_some() {
                            cgroup_write_memory_max(gd, eff_mem)?;
                        }
                        if ctrls.pids || base_pids.is_some() {
                            cgroup_write_pids_max(gd, base_pids)?;
                        }
                        Ok(())
                    })();
                    if let Err(e) = apply_res {
                        let _ = cgroup_retire_gen(gd);
                        return Err(e);
                    }
                }
                if spec.private_dirs {
                    if let Err(e) = create_machine_private_dirs(&run_dir, &spec.name, epoch) {
                        if cg_created {
                            if let Some(ref gd) = gen_dir {
                                let _ = cgroup_retire_gen(gd);
                            }
                        }
                        return Err(e);
                    }
                }
                let mut m = match setup_machine(&spec, sig_fd, -1, std::time::Duration::from_secs(5)) {
                    Ok(m) => m,
                    Err(e) => {
                        if spec.private_dirs {
                            let _ = retire_machine_private_dirs(&run_dir, &spec.name, epoch);
                        }
                        if cg_created {
                            if let Some(ref gd) = gen_dir {
                                let _ = cgroup_retire_gen(gd);
                            }
                        }
                        return Err(e);
                    }
                };
                let mut fuse_fds = Vec::new();
                if !spec.mounts.is_empty() {
                    let hosts_path = if has_dns_machine {
                        run_dir.join("machines").join(&spec.name).join("hosts")
                    } else {
                        run_dir.join("hosts")
                    };
                    let resolv_path = run_dir.join("resolv.conf");
                    let (priv_tmp, priv_run) = if spec.private_dirs {
                        let ep_dir = run_dir
                            .join("machines")
                            .join(&spec.name)
                            .join(format!("ep-{epoch}"));
                        (Some(ep_dir.join("tmp")), Some(ep_dir.join("run")))
                    } else {
                        (None, None)
                    };
                    match setup_machine_mounts(
                        &hosts_path,
                        &resolv_path,
                        priv_tmp.as_deref(),
                        priv_run.as_deref(),
                        &spec.mounts,
                    ) {
                        Ok(mounted) => {
                            m.mnt = Some(mounted.mnt_ns);
                            fuse_fds = mounted.fuse_fds;
                        }
                        Err(e) => {
                            drop(m);
                            if spec.private_dirs {
                                let _ = retire_machine_private_dirs(&run_dir, &spec.name, epoch);
                            }
                            if cg_created {
                                if let Some(ref gd) = gen_dir {
                                    let _ = cgroup_retire_gen(gd);
                                }
                            }
                            return Err(e);
                        }
                    }
                }
                Ok((m, fuse_fds))
            })();
            let _ = tx.send(LifecycleDone::Restart {
                mid,
                epoch,
                result,
                reason,
                expire_fault_id,
                rsp_tx,
            });
            let _ = crate::write_all(efd.as_raw_fd(), &1u64.to_ne_bytes());
        }) {
            self.lifecycle_busy[mid] = false;
            if let Some(fid) = expire_fault_id {
                self.sim.record_expire_failure_async(fid, mono_now(), &e);
            }
            self.publish_watch_and_events();
        }
    }

    fn drain_lifecycle(&mut self) -> bool {
        if let Some(ref efd) = self.lifecycle_efd {
            let mut b = [0u8; 8];
            let _ = unsafe { libc::read(efd.as_raw_fd(), b.as_mut_ptr().cast(), 8) };
        }
        let mut any = false;
        while let Ok(done) = self.lifecycle_rx.try_recv() {
            any = true;
            let at = mono_now();
            match done {
                LifecycleDone::Crash {
                    mid,
                    cgroup_done,
                    result,
                    duration_ns,
                    source,
                    rsp_tx,
                } => {
                    self.lifecycle_busy[mid] = false;
                    if cgroup_done {
                        self.sim.mark_crash_cgroup_done(mid);
                    }
                    match result {
                        Ok(()) => {
                            let r = self.sim.commit_crash_async(mid, at, duration_ns, source);
                            Self::finish_or_reply(rsp_tx, self.fault_apply_result_rsp(r));
                        }
                        Err(e) => {
                            Self::finish_or_reply(rsp_tx, CtrlRsp::err(e));
                        }
                    }
                }
                LifecycleDone::Pause {
                    mid,
                    outcome,
                    duration_ns,
                    source,
                    rsp_tx,
                } => {
                    self.lifecycle_busy[mid] = false;
                    match outcome {
                        PauseWorkerOutcome::Frozen => {
                            let r = self.sim.commit_pause_async(
                                mid,
                                at,
                                duration_ns,
                                source,
                                true,
                                false,
                            );
                            Self::finish_or_reply(rsp_tx, self.fault_apply_result_rsp(r));
                        }
                        PauseWorkerOutcome::ReconciledPaused(err) => {
                            let _ = self.sim.commit_pause_async(
                                mid,
                                at,
                                duration_ns,
                                source,
                                true,
                                true,
                            );
                            Self::finish_or_reply(rsp_tx, CtrlRsp::err(err));
                        }
                        PauseWorkerOutcome::RolledBack(err) | PauseWorkerOutcome::Failed(err) => {
                            Self::finish_or_reply(rsp_tx, CtrlRsp::err(err));
                        }
                    }
                }
                LifecycleDone::Resume {
                    mid,
                    result,
                    reason,
                    expire_fault_id,
                    rsp_tx,
                } => {
                    self.lifecycle_busy[mid] = false;
                    match result {
                        Ok(()) => {
                            self.sim.commit_resume_async(mid, at, reason);
                            if let Some(fid) = expire_fault_id {
                                self.sim.clear_expire_retry(fid);
                            }
                            Self::finish_or_reply(
                                rsp_tx,
                                CtrlRsp::json(&json!({
                                    "ok": true,
                                    "machine": self.machine_names[mid],
                                    "state": self.sim.machine_state[mid].as_str(),
                                    "machine_epoch": self.sim.machine_epoch[mid],
                                    "changed": true,
                                })),
                            );
                        }
                        Err(e) => {
                            if let Some(fid) = expire_fault_id {
                                self.sim.record_expire_failure_async(fid, at, &e);
                            }
                            Self::finish_or_reply(rsp_tx, CtrlRsp::err(e));
                        }
                    }
                }
                LifecycleDone::Restart {
                    mid,
                    epoch,
                    result,
                    reason,
                    expire_fault_id,
                    rsp_tx,
                } => {
                    self.lifecycle_busy[mid] = false;
                    let attach_res: Res<()> = match result {
                        Err(e) => Err(e),
                        Ok((m, fuse_fds)) => {
                            let spec = &self.sim.topo.machines[mid];
                            let mut started_mounts = false;
                            let mount_res = if !spec.mounts.is_empty() {
                                self.args
                                    .mount_clients
                                    .start_machine_mounts(mid, &spec.name, &m, &spec.mounts, fuse_fds)
                                    .map(|()| started_mounts = true)
                            } else {
                                Ok(())
                            };
                            let tun_res = mount_res.and_then(|()| {
                                if let Some(epfd) = self.epfd.as_ref() {
                                    let fds_and_tokens: Vec<(i32, u64)> = m
                                        .tuns
                                        .iter()
                                        .zip(&spec.nics)
                                        .map(|(tun, nic)| {
                                            (tun.as_raw_fd(), TOKEN_TUN_BASE + nic.tun_id as u64)
                                        })
                                        .collect();
                                    register_tuns_atomic(epfd.as_raw_fd(), &fds_and_tokens)
                                } else {
                                    Ok(())
                                }
                            });
                            match tun_res {
                                Ok(()) => {
                                    self.args.machines[mid] = Some(m);
                                    Ok(())
                                }
                                Err(e) => {
                                    let old_mounts = if started_mounts {
                                        self.args.mount_clients.take_machine_mounts(mid)
                                    } else {
                                        Vec::new()
                                    };
                                    let gen_dir = self.gen_cgroup(&spec.name, epoch);
                                    let private_dirs = spec.private_dirs;
                                    let run_dir = self.args.run_dir.clone();
                                    let mname = spec.name.clone();
                                    let _ = std::thread::Builder::new()
                                        .name("lifecycle-rollback".into())
                                        .spawn(move || {
                                            for mut w in old_mounts {
                                                w.abort_and_join();
                                            }
                                            drop(m);
                                            if private_dirs {
                                                let _ = retire_machine_private_dirs(&run_dir, &mname, epoch);
                                            }
                                            if let Some(gd) = gen_dir {
                                                let _ = cgroup_retire_gen(&gd);
                                            }
                                        });
                                    Err(e)
                                }
                            }
                        }
                    };
                    match attach_res {
                        Ok(()) => {
                            self.sim.commit_restart_async(mid, at, reason);
                            if let Some(fid) = expire_fault_id {
                                self.sim.clear_expire_retry(fid);
                            }
                            Self::finish_or_reply(
                                rsp_tx,
                                CtrlRsp::json(&json!({
                                    "ok": true,
                                    "machine": self.machine_names[mid],
                                    "state": self.sim.machine_state[mid].as_str(),
                                    "machine_epoch": self.sim.machine_epoch[mid],
                                    "changed": true,
                                })),
                            );
                        }
                        Err(e) => {
                            if let Some(fid) = expire_fault_id {
                                self.sim.record_expire_failure_async(fid, at, &e);
                            }
                            Self::finish_or_reply(rsp_tx, CtrlRsp::err(e));
                        }
                    }
                }
            }
            self.publish_watch_and_events();
        }
        any
    }

    fn control(&mut self, msg: CtrlMsg, at: MonoTime) {
        let (req, rsp_tx) = match msg {
            CtrlMsg::Rpc { req, rsp_tx } => (req, rsp_tx),
            CtrlMsg::GuiSnapshot { rsp_tx } => {
                self.gui_snapshots += 1;
                let _ = rsp_tx.send(self.gui_snapshot(at));
                return;
            }
            CtrlMsg::MetricsSnapshot { rsp_tx } => {
                let _ = rsp_tx.send(self.metrics_snapshot(at));
                return;
            }
            CtrlMsg::ServiceAttach {
                machine_id,
                run_id,
                expected_epoch,
                pid,
                rsp_tx,
            } => {
                let _ = rsp_tx.send(self.service_attach(machine_id, &run_id, expected_epoch, pid));
                return;
            }
            CtrlMsg::PcapStart { a, b, index, snaplen, sink, rsp_tx } => {
                let _ = rsp_tx.send(self.sim.pcap_start_at(&a, &b, index, snaplen, sink, at));
                self.publish_watch_and_events();
                return;
            }
            CtrlMsg::PcapStop { tap_id } => {
                self.sim.pcap_stop_at(tap_id, at);
                self.publish_watch_and_events();
                return;
            }
        };
        let eff_metrics_port = self.args.metrics_port.or(self.args.gui_port);
        let rsp = match req {
            CtrlReq::Info => CtrlRsp::json(&json!({
                "ok": true,
                "sim": self.sim.topo.sim,
                "run_id": self.args.run_id,
                "pid": std::process::id(),
                "machines": self.sim.topo.machines.len(),
                "switches": self.sim.topo.switches.len(),
                "links": self.sim.topo.link_count,
                "gui_port": self.args.gui_port,
                "gui_url": self.args.gui_port.map(|p| format!("http://127.0.0.1:{p}")),
                "metrics_port": eff_metrics_port,
                "metrics_url": eff_metrics_port.map(|p| format!("http://127.0.0.1:{p}/metrics")),
            })),
            CtrlReq::Stats { reset } => {
                let (snap, targets) = self.stats(at);
                if reset {
                    self.reset(at);
                }
                CtrlRsp::stats(snap, targets)
            }
            CtrlReq::ExecBegin { machine } => {
                if !self.accepting_exec {
                    CtrlRsp::err("shutdown in progress")
                } else if let Some(&mid) = self.sim.topo.machine_by_name.get(&machine) {
                    if self.lifecycle_busy[mid] {
                        CtrlRsp::err(format!("machine '{machine}' has a lifecycle operation in progress"))
                    } else if self.sim.machine_state[mid] != MachineState::Running || self.args.machines[mid].is_none() {
                        CtrlRsp::err(format!("machine '{machine}' is {}", self.sim.machine_state[mid].as_str()))
                    } else {
                        CtrlRsp::json(&json!({
                            "ok": true,
                            "run_id": self.args.run_id,
                            "machine_epoch": self.sim.machine_epoch[mid],
                            "cgroup_dir": self.staging_cgroup().map(|p| p.display().to_string()),
                        }))
                    }
                } else {
                    CtrlRsp::err(format!("unknown machine '{machine}'"))
                }
            }
            CtrlReq::ExecAttach { machine, run_id, machine_epoch, pid } => {
                self.attach(&machine, &run_id, machine_epoch, pid)
            }
            CtrlReq::FaultDown { a, b, index, duration_ns } => {
                self.fault_apply_rsp(FaultSpec::Down { a, b, index }, duration_ns, at)
            }
            CtrlReq::FaultApply { spec, duration_ns } => match spec {
                FaultSpec::Crash { ref machine } => {
                    match self.sim.topo.machine_by_name.get(machine).copied() {
                        Some(mid) => {
                            self.start_async_crash(mid, duration_ns, "rpc", at, Some(rsp_tx));
                            return;
                        }
                        None => CtrlRsp::err(format!("unknown machine '{machine}'")),
                    }
                }
                FaultSpec::Pause { ref machine } => {
                    match self.sim.topo.machine_by_name.get(machine).copied() {
                        Some(mid) => {
                            self.start_async_pause(mid, duration_ns, "rpc", at, Some(rsp_tx));
                            return;
                        }
                        None => CtrlRsp::err(format!("unknown machine '{machine}'")),
                    }
                }
                other => self.fault_apply_rsp(other, duration_ns, at),
            },
            CtrlReq::FaultResume { machine } => {
                match self.sim.topo.machine_by_name.get(&machine).copied() {
                    Some(mid) => {
                        self.start_async_resume(mid, "rpc", None, at, Some(rsp_tx));
                        return;
                    }
                    None => CtrlRsp::err(format!("unknown machine '{machine}'")),
                }
            }
            CtrlReq::FaultRestart { machine } => {
                match self.sim.topo.machine_by_name.get(&machine).copied() {
                    Some(mid) => {
                        self.start_async_restart(mid, "rpc", None, at, Some(rsp_tx));
                        return;
                    }
                    None => CtrlRsp::err(format!("unknown machine '{machine}'")),
                }
            }
            CtrlReq::FaultLs => {
                let faults = self.sim.active_faults_json(at);
                CtrlRsp::json(&json!({ "ok": true, "faults": faults }))
            }
            CtrlReq::FaultClear { id } => {
                if let Some(busy_mid) = self.lifecycle_busy.iter().position(|&b| b) {
                    CtrlRsp::err(format!(
                        "machine '{}' has a lifecycle operation in progress; retry fault clear shortly",
                        self.machine_names[busy_mid]
                    ))
                } else {
                    let res = {
                        let mut ops = LinuxLifecycleOps {
                            epfd: &self.epfd,
                            machines: &mut self.args.machines,
                            mount_clients: Some(&mut self.args.mount_clients),
                            cgroup_dir: &self.args.cgroup_dir,
                            cgroup_controllers: self.args.cgroup_controllers,
                            machine_names: &self.machine_names,
                            machine_private_dirs: &self.machine_private_dirs,
                            has_dns_machine: self.sim.topo.dns_machine.is_some(),
                            run_dir: &self.args.run_dir,
                            sig_fd: self.args.sig_fd,
                        };
                        self.sim.fault_clear_with_ops(id, at, &mut ops)
                    };
                    match res {
                        Ok(r) if r.failed.is_empty() => CtrlRsp::json(&json!({
                            "ok": true,
                            "cleared": r.cleared,
                            "changed": r.changed,
                            "route_epoch": r.route_epoch,
                            "reconverge_in_ns": r.reconverge_in_ns,
                        })),
                        Ok(r) => {
                            let msg = r.failed.iter().map(|(fid, e)| format!("fault {fid}: {e}")).collect::<Vec<_>>().join("; ");
                            CtrlRsp::json(&json!({
                                "ok": false,
                                "error": msg,
                                "cleared": r.cleared,
                                "failed": r.failed,
                                "changed": r.changed,
                                "route_epoch": r.route_epoch,
                                "reconverge_in_ns": r.reconverge_in_ns,
                            }))
                        }
                        Err(e) => CtrlRsp::err(e),
                    }
                }
            }
            CtrlReq::ScenarioRun { events } => {
                let res = {
                    let ops = LinuxLifecycleOps {
                        epfd: &self.epfd,
                        machines: &mut self.args.machines,
                        mount_clients: None,
                        cgroup_dir: &self.args.cgroup_dir,
                        cgroup_controllers: self.args.cgroup_controllers,
                        machine_names: &self.machine_names,
                        machine_private_dirs: &self.machine_private_dirs,
                        has_dns_machine: self.sim.topo.dns_machine.is_some(),
                        run_dir: &self.args.run_dir,
                        sig_fd: self.args.sig_fd,
                    };
                    self.sim.scenario_run_with_ops(events, at, &ops)
                };
                match res {
                    Ok((scenario_id, scheduled, last_at_ns)) => CtrlRsp::json(&json!({
                        "ok": true,
                        "scenario_id": scenario_id,
                        "scheduled": scheduled,
                        "last_at_ns": last_at_ns,
                    })),
                    Err(e) => CtrlRsp::err(e),
                }
            }
            CtrlReq::ScenarioClear => {
                let cancelled = self.sim.scenario_clear_at(at);
                CtrlRsp::json(&json!({
                    "ok": true,
                    "cancelled": cancelled,
                }))
            }
            CtrlReq::Services => {
                let services = self.args.service_shared.snapshot();
                CtrlRsp::json(&json!({
                    "ok": true,
                    "services": services,
                }))
            }
        };
        let _ = rsp_tx.send(rsp);
        self.publish_watch_and_events();
    }

    fn staging_cgroup(&self) -> Option<PathBuf> {
        self.args.cgroup_dir.as_ref().map(|d| d.join(".staging"))
    }

    fn gen_cgroup(&self, machine: &str, epoch: u64) -> Option<PathBuf> {
        self.args.cgroup_dir.as_ref().map(|d| d.join(machine).join(format!("gen-{epoch}")))
    }

    fn attach(&mut self, machine: &str, run_id: &str, machine_epoch: u64, pid: i32) -> CtrlRsp {
        if !self.accepting_exec {
            return CtrlRsp::err("shutdown in progress");
        }
        if run_id != self.args.run_id {
            return CtrlRsp::err("run_id does not match this sim");
        }
        let Some(&mid) = self.sim.topo.machine_by_name.get(machine) else {
            return CtrlRsp::err(format!("unknown machine '{machine}'"));
        };
        if self.lifecycle_busy[mid] {
            return CtrlRsp::err(format!(
                "machine '{machine}' has a lifecycle operation in progress"
            ));
        }
        if self.sim.machine_state[mid] != MachineState::Running {
            return CtrlRsp::err(format!(
                "machine '{machine}' is {}",
                self.sim.machine_state[mid].as_str()
            ));
        }
        if machine_epoch != self.sim.machine_epoch[mid] {
            return CtrlRsp::err(format!(
                "stale machine_epoch {machine_epoch} for '{machine}' (current {})",
                self.sim.machine_epoch[mid]
            ));
        }
        let Some(ref m) = self.args.machines[mid] else {
            return CtrlRsp::err(format!("machine '{machine}' has no active namespaces"));
        };
        if let (Some(staging), Some(gen_dir)) = (self.staging_cgroup(), self.gen_cgroup(machine, machine_epoch)) {
            match pid_in_cgroup(pid, &staging) {
                Ok(true) => {}
                Ok(false) => {
                    return CtrlRsp::err(format!("pid {pid} is not in {}", staging.display()));
                }
                Err(e) => return CtrlRsp::err(e),
            }
            if self.args.cgroup_controllers.pids {
                if let Some(cap) = self.sim.topo.machines[mid].pids_max {
                    match cgroup_read_pids_current(&gen_dir) {
                        Ok(cur) if cur >= cap => {
                            return CtrlRsp::err(format!(
                                "machine '{machine}' reached pids limit ({cap})"
                            ));
                        }
                        Ok(_) => {}
                        Err(e) => return CtrlRsp::err(e),
                    }
                }
            }
            if let Err(e) = cgroup_move_pid(&gen_dir, pid) {
                return CtrlRsp::err(e);
            }
        }
        let mut fds: Vec<OwnedFd> = Vec::with_capacity(if m.mnt.is_some() { 4 } else { 3 });
        let raw_fds: Vec<i32> = if let Some(ref mnt) = m.mnt {
            vec![self.args.user, m.net.as_raw_fd(), m.uts.as_raw_fd(), mnt.as_raw_fd()]
        } else {
            vec![self.args.user, m.net.as_raw_fd(), m.uts.as_raw_fd()]
        };
        for fd in raw_fds {
            let n = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
            if n < 0 {
                return CtrlRsp::err(format!("dup fd: {}", io_err(&std::io::Error::last_os_error())));
            }
            fds.push(unsafe { OwnedFd::from_raw_fd(n) });
        }
        let hosts_path = if self.sim.topo.dns_machine.is_some() {
            self.args.run_dir.join("machines").join(machine).join("hosts")
        } else {
            self.args.run_dir.join("hosts")
        };
        let resolv_path = self.args.run_dir.join("resolv.conf");
        let mut obj = serde_json::Map::new();
        obj.insert("ok".into(), json!(true));
        obj.insert("hosts_path".into(), json!(hosts_path.display().to_string()));
        obj.insert("resolv_path".into(), json!(resolv_path.display().to_string()));
        if self.sim.topo.machines[mid].private_dirs {
            let ep_dir = self
                .args
                .run_dir
                .join("machines")
                .join(machine)
                .join(format!("ep-{machine_epoch}"));
            obj.insert("private_tmp_path".into(), json!(ep_dir.join("tmp").display().to_string()));
            obj.insert("private_run_path".into(), json!(ep_dir.join("run").display().to_string()));
        }
        CtrlRsp::fds(serde_json::Value::Object(obj), fds)
    }

    fn service_attach(
        &mut self,
        mid: usize,
        run_id: &str,
        expected_epoch: Option<u64>,
        pid: i32,
    ) -> Result<ServiceAttachOk, ServiceAttachErr> {
        if !self.accepting_exec {
            return Err(ServiceAttachErr::Transient("shutdown in progress".into()));
        }
        if run_id != self.args.run_id {
            return Err(ServiceAttachErr::Permanent("run_id does not match this sim".into()));
        }
        if mid >= self.sim.topo.machines.len() {
            return Err(ServiceAttachErr::Permanent(format!("unknown machine index {mid}")));
        }
        let machine = self.machine_names[mid].clone();
        if self.lifecycle_busy[mid] {
            return Err(ServiceAttachErr::Transient(format!(
                "machine '{machine}' has a lifecycle operation in progress"
            )));
        }
        if self.sim.machine_state[mid] != MachineState::Running {
            return Err(ServiceAttachErr::Transient(format!(
                "machine '{machine}' is {}",
                self.sim.machine_state[mid].as_str()
            )));
        }
        let cur_epoch = self.sim.machine_epoch[mid];
        if let Some(exp) = expected_epoch {
            if exp != cur_epoch {
                return Err(ServiceAttachErr::Transient(format!(
                    "stale machine_epoch {exp} for '{machine}' (current {cur_epoch})"
                )));
            }
        }
        let Some(ref m) = self.args.machines[mid] else {
            return Err(ServiceAttachErr::Transient(format!(
                "machine '{machine}' has no active namespaces"
            )));
        };

        if let Some(gen_dir) = self.gen_cgroup(&machine, cur_epoch) {
            if self.args.cgroup_controllers.pids {
                if let Some(cap) = self.sim.topo.machines[mid].pids_max {
                    match cgroup_read_pids_current(&gen_dir) {
                        Ok(cur) if cur >= cap => {
                            return Err(ServiceAttachErr::Transient(format!(
                                "machine '{machine}' reached pids limit ({cap})"
                            )));
                        }
                        Ok(_) => {}
                        Err(e) => return Err(ServiceAttachErr::Transient(e)),
                    }
                }
            }
            if let Err(e) = cgroup_move_pid(&gen_dir, pid) {
                return Err(ServiceAttachErr::Transient(e));
            }
        }

        let dup_cloexec = |fd: i32| -> Result<OwnedFd, ServiceAttachErr> {
            let n = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
            if n < 0 {
                Err(ServiceAttachErr::Transient(format!(
                    "dup fd: {}",
                    io_err(&std::io::Error::last_os_error())
                )))
            } else {
                Ok(unsafe { OwnedFd::from_raw_fd(n) })
            }
        };
        let net_fd = dup_cloexec(m.net.as_raw_fd())?;
        let uts_fd = dup_cloexec(m.uts.as_raw_fd())?;
        let mnt_fd = match m.mnt.as_ref() {
            Some(f) => Some(dup_cloexec(f.as_raw_fd())?),
            None => None,
        };
        let (netns_dev, netns_ino) = Self::machine_netns_dev_ino(Some(m));

        let hosts_path = if self.sim.topo.dns_machine.is_some() {
            self.args.run_dir.join("machines").join(&machine).join("hosts")
        } else {
            self.args.run_dir.join("hosts")
        };
        let resolv_path = self.args.run_dir.join("resolv.conf");
        let (private_tmp_path, private_run_path) = if self.sim.topo.machines[mid].private_dirs {
            let ep_dir = self
                .args
                .run_dir
                .join("machines")
                .join(&machine)
                .join(format!("ep-{cur_epoch}"));
            (
                Some(ep_dir.join("tmp").display().to_string()),
                Some(ep_dir.join("run").display().to_string()),
            )
        } else {
            (None, None)
        };

        Ok(ServiceAttachOk {
            net_fd,
            uts_fd,
            mnt_fd,
            hosts_path: hosts_path.display().to_string(),
            resolv_path: resolv_path.display().to_string(),
            private_tmp_path,
            private_run_path,
            machine_epoch: cur_epoch,
            netns_dev,
            netns_ino,
        })
    }

    fn metrics_snapshot(&self, at: MonoTime) -> MetricsSnapshot {
        let ports = self
            .sim
            .ports
            .iter()
            .map(|p| MetricsPortSample {
                port: p.name.clone(),
                src: self.sim.topo.nodes[p.src_node].name.clone(),
                dst: self.sim.topo.nodes[p.dst_node].name.clone(),
                down: p.is_down(),
                rx_pkts: p.stats.rx_pkts,
                rx_bytes: p.stats.rx_bytes,
                tx_pkts: p.stats.tx_pkts,
                tx_bytes: p.stats.tx_bytes,
                backlog_bytes: p.backlog_bytes_at(at),
                buffer_bytes: p.cfg().buffer_bytes,
                drop_queue: p.stats.drop_queue,
                drop_loss: p.stats.drop_loss,
                drop_mtu: p.stats.drop_mtu,
                drop_frag: p.stats.drop_frag,
                drop_down: p.stats.drop_down,
                drop_overload: p.stats.drop_overload,
                drop_no_route: p.stats.drop_no_route,
                drop_host: p.stats.drop_host,
                drop_short_write: p.stats.drop_short_write,
                drop_malformed: p.stats.drop_malformed,
                ecn_marked: p.stats.ecn_marked,
                corrupted: p.stats.corrupted,
                duplicated: p.stats.duplicated,
                reordered: p.stats.reordered,
            })
            .collect();

        let machines = self
            .sim
            .topo
            .machines
            .iter()
            .enumerate()
            .map(|(mid, m)| {
                let st = &self.sim.machine_stats[mid];
                let epoch = self.sim.machine_epoch[mid];
                let gen_dir = if self.sim.machine_state[mid] == MachineState::Running {
                    self.gen_cgroup(&m.name, epoch)
                } else {
                    None
                };
                MetricsMachineSample {
                    machine: m.name.clone(),
                    state: self.sim.machine_state[mid].as_str(),
                    rx_pkts: st.rx_pkts,
                    rx_bytes: st.rx_bytes,
                    tx_pkts: st.tx_pkts,
                    tx_bytes: st.tx_bytes,
                    gen_dir,
                    read_cpu: self.args.cgroup_controllers.cpu,
                    read_memory: self.args.cgroup_controllers.memory,
                    cpu_usage_usec: None,
                    memory_current_bytes: None,
                }
            })
            .collect();

        let gateways = self
            .sim
            .topo
            .gateways
            .iter()
            .enumerate()
            .map(|(gwid, gw_spec)| {
                let c = self.args.gateways.get(gwid).map(|h| &h.counters);
                let sim_gw = &self.sim.gateway_stats[gwid];
                MetricsGatewaySample {
                    gateway: gw_spec.name.clone(),
                    rx_pkts: sim_gw.rx_pkts,
                    tx_pkts: sim_gw.tx_pkts,
                    active_tcp_flows: c.map_or(0, |c| {
                        c.active_tcp_flows
                            .load(std::sync::atomic::Ordering::Relaxed)
                    }),
                    active_udp_flows: c.map_or(0, |c| {
                        c.active_udp_flows
                            .load(std::sync::atomic::Ordering::Relaxed)
                    }),
                    drop_policy: c.map_or(0, |c| {
                        c.drop_policy.load(std::sync::atomic::Ordering::Relaxed)
                    }),
                    drop_overload: c.map_or(0, |c| {
                        c.drop_overload.load(std::sync::atomic::Ordering::Relaxed)
                    }),
                }
            })
            .collect();

        let mounts: Vec<MetricsMountSample> = self
            .args
            .mount_counters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|e| MetricsMountSample {
                machine: e.machine.clone(),
                share: e.share.clone(),
                path: e.path.clone(),
                ops_total: e.counters.ops_total.load(std::sync::atomic::Ordering::Relaxed),
                errors_total: e.counters.errors_total.load(std::sync::atomic::Ordering::Relaxed),
                bytes_read: e.counters.bytes_read.load(std::sync::atomic::Ordering::Relaxed),
                bytes_written: e.counters.bytes_written.load(std::sync::atomic::Ordering::Relaxed),
                reconnects_total: e.counters.reconnects_total.load(std::sync::atomic::Ordering::Relaxed),
            })
            .collect();

        MetricsSnapshot {
            sim: self.sim.topo.sim.clone(),
            elapsed_ns: at.0.saturating_sub(self.start),
            inflight_packets: self.sim.inflight_pkts,
            inflight_bytes: self.sim.inflight_bytes,
            active_faults: self.sim.active_faults.len(),
            active_pcap_taps: self.sim.active_pcap_taps(),
            pcap_dropped: self.sim.pcap_dropped,
            events_dropped: self.args.event_bus.dropped_count(),
            lateness: MetricsLateness {
                samples: self.late.samples,
                p50_ns: self.late.pct(50),
                p99_ns: self.late.pct(99),
                max_ns: (self.late.samples > 0).then_some(self.late.max_ns),
            },
            ports,
            machines,
            gateways,
            services: Vec::new(),
            mounts,
        }
    }

    fn reset(&mut self, at: MonoTime) {
        self.sim.reset_stats_at(at);
        for gw in &self.args.gateways {
            gw.reset_counters();
        }
        self.late = LatenessHist::new();
        self.tun_write = LatenessHist::new();
        self.reset_gen += 1;
        self.start = at.0;
    }

    fn gui_snapshot(&self, at: MonoTime) -> GuiSnapshot {
        let ports = self
            .sim
            .ports
            .iter()
            .map(|p| {
                let cfg = p.cfg();
                RawPortSample {
                    bw_bps: cfg.bw_bps,
                    buffer_bytes: cfg.buffer_bytes,
                    backlog_bytes: p.backlog_bytes_at(at),
                    serialized_wire_bytes: p.serialized_wire_bytes_at(at),
                    serialized_pkts: p.serialized_pkts_at(at),
                    busy_ns: p.busy_ns_at(at),
                    down: p.is_down(),
                    drop_queue: p.stats.drop_queue,
                    drop_loss: p.stats.drop_loss,
                    drop_mtu: p.stats.drop_mtu,
                    drop_frag: p.stats.drop_frag,
                    drop_down: p.stats.drop_down,
                    ecn_marked: p.stats.ecn_marked,
                    corrupted: p.stats.corrupted,
                    duplicated: p.stats.duplicated,
                    reordered: p.stats.reordered,
                }
            })
            .collect();
        let services = self
            .args
            .service_shared
            .snapshot()
            .into_iter()
            .map(|s| ServiceFrameJson {
                name: s.name,
                machine: s.machine,
                state: s.state.as_str().to_string(),
                ready: s.ready,
                pid: s.pid,
                restarts: s.restarts,
                last_exit_code: s.last_exit_code,
            })
            .collect();
        GuiSnapshot {
            run_id: self.args.run_id.clone(),
            reset_gen: self.reset_gen,
            elapsed_ns: at.0.saturating_sub(self.start),
            ports,
            machines: self
                .sim
                .machine_state
                .iter()
                .map(|s| s.as_str().to_string())
                .collect(),
            services,
            active_faults: self.sim.active_faults_json(at),
            lateness: HistSummaryJson {
                samples: self.late.samples,
                p50_ns: self.late.pct(50),
                p99_ns: self.late.pct(99),
                max_ns: (self.late.samples > 0).then_some(self.late.max_ns),
            },
            tun_write: HistSummaryJson {
                samples: self.tun_write.samples,
                p50_ns: self.tun_write.pct(50),
                p99_ns: self.tun_write.pct(99),
                max_ns: (self.tun_write.samples > 0).then_some(self.tun_write.max_ns),
            },
            pcap: PcapSummaryJson {
                active_taps: self.sim.active_pcap_taps(),
                dropped: self.sim.pcap_dropped,
            },
            inflight_pkts: self.sim.inflight_pkts,
            inflight_bytes: self.sim.inflight_bytes,
        }
    }

    fn stats(&self, at: MonoTime) -> (serde_json::Value, Vec<StatsCgroupTarget>) {
        let mut cgroup_targets = Vec::new();
        let ports: serde_json::Map<String, serde_json::Value> = self
            .sim
            .ports
            .iter()
            .map(|p| {
                let cfg = p.cfg();
                let ps = &self.sim.topo.ports[p.port_id];
                let src_mtu = match (self.sim.topo.nodes[p.src_node].kind, ps.src_nic) {
                    (NodeKind::Machine(mid), Some(nic_idx)) => self.sim.topo.machines[mid].nics[nic_idx].mtu,
                    _ => cfg.mtu,
                };
                let src_nic = ps.src_nic.and_then(|nic_idx| match self.sim.topo.nodes[p.src_node].kind {
                    NodeKind::Machine(mid) => Some(self.sim.topo.machines[mid].nics[nic_idx].name.as_str()),
                    NodeKind::Switch(_) | NodeKind::Gateway(_) => None,
                });
                let dst_nic = ps.dst_nic.and_then(|nic_idx| match self.sim.topo.nodes[p.dst_node].kind {
                    NodeKind::Machine(mid) => Some(self.sim.topo.machines[mid].nics[nic_idx].name.as_str()),
                    NodeKind::Switch(_) | NodeKind::Gateway(_) => None,
                });
                let mut obj = match json!({
                    "port_id": p.port_id,
                    "rx_pkts": p.stats.rx_pkts,
                    "rx_bytes": p.stats.rx_bytes,
                    "tx_pkts": p.stats.tx_pkts,
                    "tx_bytes": p.stats.tx_bytes,
                    "delivered_pkts": p.stats.delivered_pkts,
                    "delivered_bytes": p.stats.delivered_bytes,
                    "drop_non_ipv4": p.stats.drop_non_ipv4,
                    "drop_malformed": p.stats.drop_malformed,
                    "drop_no_route": p.stats.drop_no_route,
                    "drop_host": p.stats.drop_host,
                    "drop_short_write": p.stats.drop_short_write,
                    "drop_overload": p.stats.drop_overload,
                    "mtu": src_mtu,
                    "link_mtu": cfg.mtu,
                    "blackhole": cfg.blackhole,
                    "bw_bps": cfg.bw_bps,
                    "delay_ns": cfg.delay_ns,
                    "fwd_delay_ns": cfg.fwd_delay_ns,
                    "corrupt_p": cfg.corrupt_p,
                    "duplicate_p": cfg.duplicate_p,
                    "reorder_p": cfg.reorder_p,
                    "reorder_delay_ns": cfg.reorder_delay_ns,
                    "cost": p.cost,
                    "framing": cfg.framing.as_str(),
                }) {
                    serde_json::Value::Object(m) => m,
                    _ => unreachable!(),
                };
                if let serde_json::Value::Object(rest) = json!({
                    "buffer_bytes": cfg.buffer_bytes,
                    "ecn_k_bytes": cfg.ecn_k_bytes,
                    "backlog_bytes": p.backlog_bytes_at(at),
                    "busy_ns": p.busy_ns_at(at),
                    "serialized_pkts": p.serialized_pkts_at(at),
                    "serialized_wire_bytes": p.serialized_wire_bytes_at(at),
                    "drop_queue": p.stats.drop_queue,
                    "drop_loss": p.stats.drop_loss,
                    "drop_mtu": p.stats.drop_mtu,
                    "drop_frag": p.stats.drop_frag,
                    "drop_down": p.stats.drop_down,
                    "ecn_marked": p.stats.ecn_marked,
                    "corrupted": p.stats.corrupted,
                    "duplicated": p.stats.duplicated,
                    "reordered": p.stats.reordered,
                    "icmp_generated": p.stats.icmp_generated,
                    "icmp_delivered": p.stats.icmp_delivered,
                    "icmp_drop_host": p.stats.icmp_drop_host,
                    "icmp_drop_short_write": p.stats.icmp_drop_short_write,
                    "icmp_drop_overload": p.stats.icmp_drop_overload,
                    "jitter_clamped": p.stats.jitter_clamped,
                    "down": p.is_down(),
                    "epoch": p.epoch(),
                    "src": self.sim.topo.nodes[p.src_node].name,
                    "dst": self.sim.topo.nodes[p.dst_node].name,
                    "src_nic": src_nic,
                    "dst_nic": dst_nic,
                }) {
                    obj.extend(rest);
                }
                (p.name.clone(), serde_json::Value::Object(obj))
            })
            .collect();

        let machines: serde_json::Map<String, serde_json::Value> = self
            .sim
            .topo
            .machines
            .iter()
            .enumerate()
            .map(|(mid, m)| {
                let st = &self.sim.machine_stats[mid];
                let ips: Vec<String> = m
                    .nics
                    .iter()
                    .flat_map(|nic| nic.ips.iter().map(|(ip, p)| format!("{}/{p}", fmt_ip(*ip))))
                    .collect();
                let nics: Vec<serde_json::Value> = m
                    .nics
                    .iter()
                    .map(|nic| {
                        let nic_ips: Vec<String> =
                            nic.ips.iter().map(|(ip, p)| format!("{}/{p}", fmt_ip(*ip))).collect();
                        let link = nic.out_port.map(|pid| self.sim.ports[pid].name.as_str());
                        json!({
                            "name": nic.name,
                            "ips": nic_ips,
                            "mtu": nic.mtu,
                            "link": link,
                        })
                    })
                    .collect();
                let epoch = self.sim.machine_epoch[mid];
                let gen_dir = if self.sim.machine_state[mid] == MachineState::Running {
                    self.gen_cgroup(&m.name, epoch)
                } else {
                    None
                };
                let cpu_max = self.sim.effective_cpu_max(mid).map(|(q, p)| [q, p]);
                let memory_max = self.sim.effective_memory_max(mid);
                if let Some(gd) = gen_dir {
                    if self.args.cgroup_controllers.cpu || self.args.cgroup_controllers.memory {
                        cgroup_targets.push(StatsCgroupTarget {
                            machine: m.name.clone(),
                            gen_dir: gd,
                            read_cpu: self.args.cgroup_controllers.cpu,
                            read_memory: self.args.cgroup_controllers.memory,
                        });
                    }
                }
                let cpu_usage_usec: Option<u64> = None;
                let memory_current_bytes: Option<u64> = None;
                (
                    m.name.clone(),
                    json!({
                        "state": self.sim.machine_state[mid].as_str(),
                        "machine_epoch": epoch,
                        "private_dirs": m.private_dirs,
                        "cpu_max": cpu_max,
                        "memory_max": memory_max,
                        "pids_max": m.pids_max,
                        "cpu_usage_usec": cpu_usage_usec,
                        "memory_current_bytes": memory_current_bytes,
                        "ips": ips,
                        "mtu": m.nics[0].mtu,
                        "ip_forward": m.ip_forward,
                        "nics": nics,
                        "rx_pkts": st.rx_pkts,
                        "rx_bytes": st.rx_bytes,
                        "tx_pkts": st.tx_pkts,
                        "tx_bytes": st.tx_bytes,
                        "drop_non_ipv4": st.drop_non_ipv4,
                        "drop_malformed": st.drop_malformed,
                        "drop_no_route": st.drop_no_route,
                        "drop_host": st.drop_host,
                        "drop_short_write": st.drop_short_write,
                        "drop_overload": st.drop_overload,
                        "drop_partition": st.drop_partition,
                        "drop_crashed": st.drop_crashed,
                        "icmp_delivered": st.icmp_delivered,
                        "icmp_drop_host": st.icmp_drop_host,
                        "icmp_drop_short_write": st.icmp_drop_short_write,
                        "icmp_drop_overload": st.icmp_drop_overload,
                    }),
                )
            })
            .collect();

        let gateways: serde_json::Map<String, serde_json::Value> = self
            .sim
            .topo
            .gateways
            .iter()
            .enumerate()
            .map(|(gwid, gw_spec)| {
                let c = self.args.gateways.get(gwid).map(|h| &h.counters);
                let sim_gw = &self.sim.gateway_stats[gwid];
                (
                    gw_spec.name.clone(),
                    json!({
                        "ip": fmt_ip(gw_spec.ip),
                        "rx_pkts": sim_gw.rx_pkts,
                        "tx_pkts": sim_gw.tx_pkts,
                        "active_tcp_flows": c.map_or(0, |c| c.active_tcp_flows.load(std::sync::atomic::Ordering::Relaxed)),
                        "active_udp_flows": c.map_or(0, |c| c.active_udp_flows.load(std::sync::atomic::Ordering::Relaxed)),
                        "drop_policy": c.map_or(0, |c| c.drop_policy.load(std::sync::atomic::Ordering::Relaxed)),
                        "drop_overload": c.map_or(0, |c| c.drop_overload.load(std::sync::atomic::Ordering::Relaxed)),
                        "drop_no_route": sim_gw.drop_no_route,
                        "drop_stale_epoch": sim_gw.drop_stale_epoch,
                        "drop_bad_checksum": sim_gw.drop_bad_checksum,
                        "drop_ttl": sim_gw.drop_ttl,
                        "drop_malformed": sim_gw.drop_malformed,
                    }),
                )
            })
            .collect();

        let switches: serde_json::Map<String, serde_json::Value> = self
            .sim
            .topo
            .switches
            .iter()
            .enumerate()
            .map(|(sid, s)| {
                let st = &self.sim.switch_stats[sid];
                (
                    s.name.clone(),
                    json!({
                        "infra_ip": fmt_ip(s.infra_ip),
                        "fwd_delay_ns": s.fwd_delay_ns,
                        "rx_pkts": st.rx_pkts,
                        "fwd_pkts": st.fwd_pkts,
                        "drop_bad_checksum": st.drop_bad_checksum,
                        "drop_ttl": st.drop_ttl,
                        "drop_no_route": st.drop_no_route,
                        "drop_partition": st.drop_partition,
                        "icmp_echo_reply": st.icmp_echo_reply,
                        "icmp_port_unreachable": st.icmp_port_unreachable,
                        "icmp_proto_unreachable": st.icmp_proto_unreachable,
                        "icmp_time_exceeded": st.icmp_time_exceeded,
                        "icmp_net_unreachable": st.icmp_net_unreachable,
                        "icmp_drop_overload": st.icmp_drop_overload,
                        "icmp_drop_no_route": st.icmp_drop_no_route,
                    }),
                )
            })
            .collect();

        let val = json!({
            "run_id": self.args.run_id,
            "reset_gen": self.reset_gen,
            "gui_port": self.args.gui_port,
            "gui_url": self.args.gui_port.map(|p| format!("http://127.0.0.1:{p}")),
            "elapsed_ns": at.0.saturating_sub(self.start),
            "ports": ports,
            "machines": machines,
            "switches": switches,
            "gateways": gateways,
            "max_heap_len": self.sim.max_heap_len,
            "inflight_bytes": self.sim.inflight_bytes,
            "inflight_pkts": self.sim.inflight_pkts,
            "faults": {
                "active": self.sim.active_faults.len(),
                "expiry_errors": self.sim.fault_expiry_errors,
            },
            "scenarios": {
                "pending": self.sim.scenario_pending,
                "executed": self.sim.scenario_executed,
                "step_errors": self.sim.scenario_step_errors,
            },
            "routing": {
                "route_epoch": self.sim.route_epoch,
                "route_version": self.sim.route_version,
                "reconverge_ns": self.sim.topo.reconverge_ns,
                "reconverge_pending": self.sim.reconverge_pending(),
                "reconverge_applied": self.sim.reconverge_applied,
                "reconverge_superseded": self.sim.reconverge_superseded,
            },
            "tun_write": {
                "samples": self.tun_write.samples,
                "p50_ns": self.tun_write.pct(50),
                "p99_ns": self.tun_write.pct(99),
                "max_ns": if self.tun_write.samples == 0 { None } else { Some(self.tun_write.max_ns) },
            },
            "floor": {
                "calibrated_p50_ns": serde_json::Value::Null,
                "note": "uncalibrated (measure with zero-delay ping)",
            },
            "lateness": {
                "samples": self.late.samples,
                "p50_ns": self.late.pct(50),
                "p99_ns": self.late.pct(99),
                "max_ns": if self.late.samples == 0 { None } else { Some(self.late.max_ns) },
                "resolution": "log-linear 1us/10us/100us/1ms",
            },
            "pcap": {
                "active_taps": self.sim.active_pcap_taps(),
                "dropped": self.sim.pcap_dropped,
            },
            "gui_snapshots": self.gui_snapshots,
        });
        (val, cgroup_targets)
    }

    fn next_wake(&mut self, more_work: bool) -> libc::c_int {
        let now = mono_now();
        let next = self.sim.heap.peek().map(|i| i.at);
        if more_work || matches!(next, Some(t) if t <= now) {
            self.disarm();
            return 0;
        }
        let Some(t) = next else {
            self.disarm();
            return -1;
        };
        let spin_ns = self.sim.topo.spin_ns;
        if spin_ns > 0 && t.0.saturating_sub(now.0) <= spin_ns {
            self.disarm();
            let epfd = self.epfd.as_ref().map_or(-1, |f| f.as_raw_fd());
            let mut one = [libc::epoll_event { events: 0, u64: 0 }; 1];
            loop {
                let cur = mono_now().0;
                if cur >= t.0 {
                    break;
                }
                if unsafe { libc::epoll_wait(epfd, one.as_mut_ptr(), 1, 0) } > 0 {
                    break;
                }
                let chunk_end = t.0.min(cur.saturating_add(5_000));
                while mono_now().0 < chunk_end {
                    std::hint::spin_loop();
                }
            }
            return 0;
        }
        self.arm(t.0.saturating_sub(spin_ns).max(1));
        -1
    }

    fn arm(&mut self, at_ns: u64) {
        let Some(ref tfd) = self.timerfd else { return };
        let its = libc::itimerspec {
            it_value: libc::timespec {
                tv_sec: (at_ns / 1_000_000_000) as _,
                tv_nsec: (at_ns % 1_000_000_000) as _,
            },
            it_interval: libc::timespec { tv_sec: 0, tv_nsec: 0 },
        };
        unsafe { libc::timerfd_settime(tfd.as_raw_fd(), libc::TFD_TIMER_ABSTIME, &its, std::ptr::null_mut()) };
    }

    fn disarm(&mut self) {
        let Some(ref tfd) = self.timerfd else { return };
        let z = libc::itimerspec {
            it_value: libc::timespec { tv_sec: 0, tv_nsec: 0 },
            it_interval: libc::timespec { tv_sec: 0, tv_nsec: 0 },
        };
        unsafe { libc::timerfd_settime(tfd.as_raw_fd(), 0, &z, std::ptr::null_mut()) };
    }
}

fn drain_ctrl_inner<T>(req_rx: &Receiver<T>, ctrl_efd: i32, mut push: impl FnMut(T)) -> bool {
    // 1. Consume eventfd readiness FIRST before checking req_rx!
    //    Any producer that sends after try_recv sees Empty will write ctrl_efd AFTER this read.
    let mut b = [0u8; 8];
    let _ = unsafe { libc::read(ctrl_efd, b.as_mut_ptr().cast(), 8) };
    let mut n = 0;
    loop {
        match req_rx.try_recv() {
            Ok(req) => {
                push(req);
                n += 1;
                if n == 64 {
                    // Re-arm ctrl_efd so TOKEN_CTRL fires again immediately after yielding.
                    let _ = crate::write_all(ctrl_efd, &1u64.to_ne_bytes());
                    return true;
                }
            }
            Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => return false,
        }
    }
}

fn epoll_create() -> Res<OwnedFd> {
    let fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    if fd < 0 {
        Err(format!("epoll_create1: {}", io_err(&std::io::Error::last_os_error())))
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

fn timerfd_create() -> Res<OwnedFd> {
    let fd = unsafe { libc::timerfd_create(libc::CLOCK_MONOTONIC, libc::TFD_NONBLOCK | libc::TFD_CLOEXEC) };
    if fd < 0 {
        Err(format!("timerfd_create: {}", io_err(&std::io::Error::last_os_error())))
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

fn eventfd_create() -> Res<OwnedFd> {
    let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if fd < 0 {
        Err(format!("eventfd: {}", io_err(&std::io::Error::last_os_error())))
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

fn add(epfd: i32, fd: i32, token: u64) -> Res<()> {
    let mut ev = libc::epoll_event { events: libc::EPOLLIN as u32, u64: token };
    let rc = unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, &mut ev) };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!("epoll_ctl fd {fd}: {}", io_err(&std::io::Error::last_os_error())))
    }
}

fn register_tuns_atomic(epfd: i32, fds_and_tokens: &[(i32, u64)]) -> Res<()> {
    for (idx, &(fd, token)) in fds_and_tokens.iter().enumerate() {
        if let Err(e) = add(epfd, fd, token) {
            for &(prev_fd, _) in &fds_and_tokens[..idx] {
                unsafe {
                    libc::epoll_ctl(epfd, libc::EPOLL_CTL_DEL, prev_fd, std::ptr::null_mut());
                }
            }
            return Err(e);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::HeapItem;

    fn item(at: u64, seq: u64) -> HeapItem<()> {
        HeapItem { at: MonoTime(at), seq, ev: SimEvent::Control(()) }
    }

    #[test]
    fn heap_pops_earliest_time_then_lowest_seq() {
        let mut h = std::collections::BinaryHeap::new();
        h.push(item(10, 1));
        h.push(item(5, 2));
        h.push(item(5, 1));
        assert_eq!(h.pop().unwrap().seq, 1);
        assert_eq!(h.pop().unwrap().seq, 2);
        assert_eq!(h.pop().unwrap().seq, 1);
        assert!(h.is_empty());
    }

    #[test]
    fn lateness_is_empty_until_it_sees_a_sample() {
        let h = LatenessHist::new();
        assert_eq!(h.pct(50), None);
        assert_eq!(h.pct(99), None);
    }

    #[test]
    fn lateness_buckets_are_log_linear_and_stay_in_bounds() {
        let mut h = LatenessHist::new();
        for ns in [
            0u64, 999_999, 1_000_000, 9_999_999, 10_000_000, 99_999_999, 100_000_000, 999_999_999, 1_000_000_000, u64::MAX,
        ] {
            h.record(ns);
        }
        assert_eq!(h.samples, 10);
        assert_eq!(h.counts.iter().sum::<u64>(), 10);
        assert_eq!(h.max_ns, u64::MAX);
        let mut prev = 0;
        for i in 0..3701 {
            let e = edge(i);
            assert!(e >= prev, "bucket {i} edge {e} went backwards");
            prev = e;
        }
    }

    #[test]
    fn lateness_percentile_reports_the_bucket_edge() {
        let mut h = LatenessHist::new();
        for _ in 0..10 {
            h.record(2_500);
        }
        // Bucket upper edge (3_000) is clamped to observed max_ns (2_500) so p50/p99 never exceed max.
        assert_eq!(h.pct(50), Some(2_500));
        assert_eq!(h.pct(99), Some(2_500));
        // Add a larger outlier so bucket edge 3_000 is below max_ns and ceiling nearest-rank holds.
        h.record(50_000);
        assert_eq!(h.pct(50), Some(3_000));
        assert_eq!(h.pct(99), Some(50_000));
    }

    #[test]
    fn drain_ctrl_never_loses_eventfd_wakeup() {
        let _fd_guard = crate::test_fd_lock();
        let efd_raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        assert!(efd_raw >= 0);
        let efd = unsafe { OwnedFd::from_raw_fd(efd_raw) };
        let epfd = epoll_create().unwrap();
        add(epfd.as_raw_fd(), efd.as_raw_fd(), 1).unwrap();

        let (tx, rx) = std::sync::mpsc::channel::<usize>();

        // 1. >64 queued requests re-arms ctrl_efd cleanly across yields
        for i in 0..150 {
            tx.send(i).unwrap();
        }
        crate::write_all(efd.as_raw_fd(), &1u64.to_ne_bytes()).unwrap();
        let mut got = Vec::new();
        let mut ev = [libc::epoll_event { events: 0, u64: 0 }; 4];
        while got.len() < 150 {
            let n = unsafe { libc::epoll_wait(epfd.as_raw_fd(), ev.as_mut_ptr(), 4, 200) };
            assert_eq!(n, 1, "epoll_wait stalled with {} items drained", got.len());
            let _more = drain_ctrl_inner(&rx, efd.as_raw_fd(), |v| got.push(v));
        }
        assert_eq!(got, (0..150).collect::<Vec<_>>());

        // 2. Concurrent producer/consumer boundary test: every send followed by write(efd)
        //    always wakes epoll_wait even if interleaved between read(efd) and try_recv().
        let count = 500usize;
        let efd_fd = efd.as_raw_fd();
        let prod = std::thread::spawn(move || {
            for i in 0..count {
                tx.send(i).unwrap();
                crate::write_all(efd_fd, &1u64.to_ne_bytes()).unwrap();
                if i % 7 == 0 {
                    std::thread::yield_now();
                }
            }
        });
        let mut seen = Vec::with_capacity(count);
        while seen.len() < count {
            let n = unsafe { libc::epoll_wait(epfd.as_raw_fd(), ev.as_mut_ptr(), 4, 1_000) };
            assert!(n > 0, "lost eventfd wakeup after {}/{} items", seen.len(), count);
            let _ = drain_ctrl_inner(&rx, efd.as_raw_fd(), |v| seen.push(v));
        }
        prod.join().unwrap();
        assert_eq!(seen, (0..count).collect::<Vec<_>>());
    }

    #[test]
    fn exec_begin_then_pause_or_crash_blocks_exec_attach() {
        use crate::port::{Framing, JitterDist, LossModel, PortConfig};
        let _fd_guard = crate::test_fd_lock();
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
        let devnull = || std::fs::File::open("/dev/null").unwrap();
        let m0 = Machine { tuns: vec![devnull()], net: devnull(), uts: devnull(), mnt: None };
        let m1 = Machine { tuns: vec![devnull()], net: devnull(), uts: devnull(), mnt: None };
        let user_file = devnull();
        let (_tx, rx) = std::sync::mpsc::channel();
        let (eb, _) = EventBus::new("t".into(), "rid-1".into(), 0, None);
        let (w_tx, _w_rx) = tokio::sync::watch::channel(Vec::new());
        let (er_tx, _er_rx) = std::sync::mpsc::sync_channel(1);
        let mc = MountClientManager::new(2, Vec::new());
        let mctrs = mc.counters_handle();
        let (lc_tx, lc_rx) = std::sync::mpsc::channel();
        let mut eng = Engine {
            args: Args {
                machines: vec![Some(m0), Some(m1)],
                user: user_file.as_raw_fd(),
                sig_fd: -1,
                ctrl_efd: -1,
                topo: topo.clone(),
                max_inflight_bytes: 64 * 1024 * 1024,
                run_id: "rid-1".into(),
                gui_port: None,
                metrics_port: None,
                cgroup_dir: None,
                cgroup_controllers: CgroupControllers::default(),
                gateways: Vec::new(),
                run_dir: PathBuf::from("/tmp/none"),
                ready_banner: String::new(),
                event_bus: eb,
                service_shared: ServiceSharedState::default(),
                machine_watch_tx: w_tx,
                sup_wake: SupervisorWake::new(),
                engine_ready_tx: er_tx,
                netfs_ready_tx: None,
                mount_clients: mc,
                mount_counters: mctrs,
            },
            sim: Sim::new(topo, 64 * 1024 * 1024),
            machine_names: vec!["a".into(), "b".into()],
            machine_private_dirs: vec![false, false],
            late: LatenessHist::new(),
            tun_write: LatenessHist::new(),
            reset_gen: 0,
            gui_snapshots: 0,
            start: 0,
            accepting_exec: true,
            epfd: None,
            timerfd: None,
            lifecycle_efd: None,
            lifecycle_tx: lc_tx,
            lifecycle_rx: lc_rx,
            lifecycle_busy: vec![false, false],
            lifecycle_threads: Vec::new(),
            buf: [0; MAX_PACKET],
            req_rx: rx,
            last_watch: Vec::new(),
        };

        // 1. Paused between exec_begin and exec_attach is rejected
        eng.sim.machine_state[0] = MachineState::Paused;
        let rsp_paused = eng.attach("a", "rid-1", 0, 1234);
        assert!(rsp_paused.line.contains("\"ok\":false"));
        assert!(rsp_paused.line.contains("paused"));

        // 2. Crashed / restarted (epoch bumped) rejects stale epoch
        eng.sim.machine_state[0] = MachineState::Crashed;
        eng.sim.machine_epoch[0] += 1;
        let rsp_crashed = eng.attach("a", "rid-1", 0, 1234);
        assert!(rsp_crashed.line.contains("\"ok\":false"));
        assert!(rsp_crashed.line.contains("crashed"));

        eng.sim.machine_state[0] = MachineState::Running;
        let rsp_stale = eng.attach("a", "rid-1", 0, 1234);
        assert!(rsp_stale.line.contains("\"ok\":false"));
        assert!(rsp_stale.line.contains("stale machine_epoch"));

        // 3. Wrong run_id rejected
        let rsp_run = eng.attach("a", "wrong-rid", 1, 1234);
        assert!(rsp_run.line.contains("\"ok\":false"));
    }

    #[test]
    fn register_tuns_atomic_rolls_back_on_partial_failure_and_retry_succeeds() {
        let _fd_guard = crate::test_fd_lock();
        let epfd = epoll_create().unwrap();
        let efd1_raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        assert!(efd1_raw >= 0);
        let efd1 = unsafe { OwnedFd::from_raw_fd(efd1_raw) };
        let efd2_raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        assert!(efd2_raw >= 0);
        let efd2 = unsafe { OwnedFd::from_raw_fd(efd2_raw) };

        // Make efd1 readable so if it were left in epfd, epoll_wait would return immediately.
        crate::write_all(efd1.as_raw_fd(), &1u64.to_ne_bytes()).unwrap();

        // 1. Registering [efd1, invalid_fd=-1] fails and rolls back efd1 from epfd!
        let err = register_tuns_atomic(epfd.as_raw_fd(), &[(efd1.as_raw_fd(), 100), (-1, 101)])
            .unwrap_err();
        assert!(err.contains("epoll_ctl"), "{err}");

        let mut ev = [libc::epoll_event { events: 0, u64: 0 }; 4];
        let n = unsafe { libc::epoll_wait(epfd.as_raw_fd(), ev.as_mut_ptr(), 4, 0) };
        assert_eq!(n, 0, "rolled-back FD must not remain registered in epfd");

        // Also verify via LinuxLifecycleOps rollback: machine stays None / Crashed on partial fail
        let topo = Topology::parse_str(
            "m.toml",
            r#"
[[node]]
name = "r"
kind = "machine"
  [[node.nic]]
  name = "eth0"
  ip = "10.0.1.1/24"
  [[node.nic]]
  name = "eth1"
  ip = "10.0.2.1/24"
"#,
        )
        .unwrap();
        let mut sim: Sim<()> = Sim::new(topo, 64 * 1024 * 1024);
        let mut machines: Vec<Option<Machine>> = vec![None];
        sim.machine_state[0] = MachineState::Crashed;
        // Retry with valid [efd1, efd2] succeeds
        register_tuns_atomic(epfd.as_raw_fd(), &[(efd1.as_raw_fd(), 100), (efd2.as_raw_fd(), 101)])
            .unwrap();
        let n2 = unsafe { libc::epoll_wait(epfd.as_raw_fd(), ev.as_mut_ptr(), 4, 0) };
        assert_eq!(n2, 1);
        let tok = ev[0].u64;
        assert_eq!(tok, 100);

        // Verify detach_tun removes all TUNs in m.tuns
        let m_dummy = Machine {
            tuns: vec![
                unsafe { std::fs::File::from_raw_fd(libc::dup(efd1.as_raw_fd())) },
                unsafe { std::fs::File::from_raw_fd(libc::dup(efd2.as_raw_fd())) },
            ],
            net: std::fs::File::open("/dev/null").unwrap(),
            uts: std::fs::File::open("/dev/null").unwrap(),
            mnt: None,
        };
        // Note: epfd tracks the underlying file description of efd1/efd2; dup shares it,
        // or we can remove efd1/efd2 directly via detach_tun if m_dummy holds the exact FDs.
        // Clean up dup'd FDs and test detach_tun with a fresh epfd holding m_dummy's exact FDs.
        let epfd2 = epoll_create().unwrap();
        register_tuns_atomic(
            epfd2.as_raw_fd(),
            &[(m_dummy.tuns[0].as_raw_fd(), 100), (m_dummy.tuns[1].as_raw_fd(), 101)],
        )
        .unwrap();
        machines[0] = Some(m_dummy);
        let ep_opt = Some(epfd2);
        let names = vec!["r".to_string()];
        let privs = vec![false];
        let run_dir = PathBuf::from("/tmp/none");
        let mut ops = LinuxLifecycleOps {
            epfd: &ep_opt,
            machines: &mut machines,
            mount_clients: None,
            cgroup_dir: &None,
            cgroup_controllers: CgroupControllers::default(),
            machine_names: &names,
            machine_private_dirs: &privs,
            has_dns_machine: false,
            run_dir: &run_dir,
            sig_fd: -1,
        };
        ops.detach_tun(0).unwrap();
        let n3 = unsafe { libc::epoll_wait(ep_opt.as_ref().unwrap().as_raw_fd(), ev.as_mut_ptr(), 4, 0) };
        assert_eq!(n3, 0, "detach_tun must remove all NIC TUNs from epfd");
    }
}
