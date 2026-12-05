use std::os::fd::{FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, TryRecvError};

use serde_json::json;

use crate::Res;
use crate::control::{CtrlReq, CtrlRsp};
use crate::io_err;
use crate::port::MonoTime;
use crate::sim::{DeliverKind, Sim, SimEvent, StepOutcome, WriteOutcome};
use crate::topo::{NodeKind, Topology, fmt_ip};

pub(crate) struct Args {
    pub tun: Vec<i32>,
    pub net: Vec<i32>,
    pub uts: Vec<i32>,
    pub user: i32,
    pub sig_fd: i32,
    pub ctrl_efd: i32,
    pub topo: Topology,
    pub max_inflight_bytes: u64,
    pub run_id: String,
    pub cgroup_dir: Option<PathBuf>,
    pub run_dir: PathBuf,
}

fn clock_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: ts is a valid timespec for CLOCK_MONOTONIC.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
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
        let rank = (self.samples * p / 100).max(1);
        let mut seen = 0u64;
        for (i, &c) in self.counts.iter().enumerate() {
            seen += c;
            if seen >= rank {
                return Some(edge(i));
            }
        }
        Some(u64::MAX)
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
const TOKEN_TUN_BASE: u64 = 100;
const MAX_PACKET: usize = 65_536;

struct Engine {
    args: Args,
    sim: Sim<CtrlReq>,
    late: LatenessHist,
    start: u64,
    accepting_exec: bool,
    epfd: i32,
    timerfd: i32,
    buf: [u8; MAX_PACKET],
    req_rx: Receiver<CtrlReq>,
    rsp_tx: Sender<CtrlRsp>,
}

pub(crate) fn run(mut args: Args, req_rx: Receiver<CtrlReq>, rsp_tx: Sender<CtrlRsp>) -> Res<()> {
    let topo = std::mem::replace(
        &mut args.topo,
        Topology::two_machine(
            String::new(),
            0,
            None,
            0,
            1500,
            [
                crate::port::PortConfig {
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
                },
                crate::port::PortConfig {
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
                },
            ],
        ),
    );
    let max_inflight = args.max_inflight_bytes;
    let mut e = Engine {
        args,
        sim: Sim::new(topo, max_inflight),
        late: LatenessHist::new(),
        start: clock_ns(),
        accepting_exec: true,
        epfd: -1,
        timerfd: -1,
        buf: [0; MAX_PACKET],
        req_rx,
        rsp_tx,
    };
    e.setup()?;
    let r = e.loop_();
    e.teardown();
    r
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

        self.epfd = epoll_create();
        self.timerfd = timerfd_create();
        for (mid, &fd) in self.args.tun.iter().enumerate() {
            add(self.epfd, fd, TOKEN_TUN_BASE + mid as u64)?;
        }
        add(self.epfd, self.timerfd, TOKEN_TIMER)?;
        add(self.epfd, self.args.ctrl_efd, TOKEN_CTRL)?;
        add(self.epfd, self.args.sig_fd, TOKEN_SIG)?;
        Ok(())
    }

    fn teardown(&mut self) {
        self.accepting_exec = false;
        self.sim.heap.clear();
        self.sim.inflight_bytes = 0;
        self.sim.inflight_pkts = 0;
        unsafe {
            libc::close(self.epfd);
            libc::close(self.timerfd);
        }
        self.epfd = -1;
        self.timerfd = -1;
    }

    fn loop_(&mut self) -> Res<()> {
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 64];
        let mut etimeout: libc::c_int = -1;
        loop {
            let n = unsafe { libc::epoll_wait(self.epfd, events.as_mut_ptr(), events.len() as _, etimeout) };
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
                        let mut b = [0u8; 8];
                        unsafe { libc::read(self.timerfd, b.as_mut_ptr().cast(), 8) };
                    }
                    TOKEN_CTRL => more_work |= self.drain_ctrl(),
                    t if t >= TOKEN_TUN_BASE => {
                        let mid = (t - TOKEN_TUN_BASE) as usize;
                        if mid < self.args.tun.len() {
                            self.read_tun(mid);
                        }
                    }
                    _ => {}
                }
            }
            self.drain();
            etimeout = self.next_wake(more_work);
        }
    }

    fn drain_ctrl(&mut self) -> bool {
        let mut n = 0;
        loop {
            match self.req_rx.try_recv() {
                Ok(req) => {
                    self.sim.push(SimEvent::Control(req), mono_now());
                    n += 1;
                    if n == 64 {
                        return true;
                    }
                }
                Err(TryRecvError::Empty) => {
                    let mut b = [0u8; 8];
                    unsafe { libc::read(self.args.ctrl_efd, b.as_mut_ptr().cast(), 8) };
                    return false;
                }
                Err(TryRecvError::Disconnected) => return false,
            }
        }
    }

    fn read_tun(&mut self, mid: usize) {
        let fd = self.args.tun[mid];
        for _ in 0..64 {
            let n = unsafe { libc::read(fd, self.buf.as_mut_ptr().cast(), self.buf.len()) };
            if n <= 0 {
                let e = std::io::Error::last_os_error();
                if n < 0 && e.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
            let at = mono_now();
            self.sim.enqueue_ingress(mid, self.buf[..n as usize].to_vec(), at);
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
            match self.sim.process_item(item) {
                StepOutcome::None => {}
                StepOutcome::DeliverTun { mid, at, pkt, kind } => {
                    self.write_tun(mid, at, pkt, kind);
                }
                StepOutcome::Control { req, at } => self.control(req, at),
            }
        }
    }

    fn write_tun(&mut self, mid: usize, at: MonoTime, pkt: Vec<u8>, kind: DeliverKind) {
        self.late.record(mono_now().0.saturating_sub(at.0));
        let fd = self.args.tun[mid];
        let outcome = loop {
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
        self.sim.record_tun_write(mid, kind, outcome);
    }

    fn control(&mut self, req: CtrlReq, at: MonoTime) {
        let rsp = match req {
            CtrlReq::Info => CtrlRsp::json(&json!({
                "ok": true,
                "sim": self.sim.topo.sim,
                "run_id": self.args.run_id,
                "machines": self.sim.topo.machines.len(),
                "switches": self.sim.topo.switches.len(),
                "links": self.sim.topo.link_count,
            })),
            CtrlReq::Stats { reset } => {
                let snap = self.stats(at);
                if reset {
                    self.reset(at);
                }
                CtrlRsp::json(&json!({ "ok": true, "stats": snap }))
            }
            CtrlReq::ExecBegin { machine } => {
                if !self.accepting_exec {
                    CtrlRsp::err("shutdown in progress")
                } else if self.sim.topo.machine_by_name.contains_key(&machine) {
                    CtrlRsp::json(&json!({
                        "ok": true,
                        "run_id": self.args.run_id,
                        "cgroup_dir": self.machine_cgroup(&machine).map(|p| p.display().to_string()),
                    }))
                } else {
                    CtrlRsp::err(format!("unknown machine '{machine}'"))
                }
            }
            CtrlReq::ExecAttach { machine, run_id, pid } => self.attach(&machine, &run_id, pid),
            CtrlReq::FaultDown { a, b, index } => match self.sim.fault_down(&a, &b, index, at) {
                Ok(res) => {
                    let link = &self.sim.topo.links[res.link_id];
                    CtrlRsp::json(&json!({
                        "ok": true,
                        "id": res.id,
                        "kind": "down",
                        "link_id": res.link_id,
                        "a": self.sim.topo.nodes[link.a_node].name,
                        "b": self.sim.topo.nodes[link.b_node].name,
                        "index": link.parallel_idx,
                        "ports": [
                            self.sim.ports[link.port_ab].name,
                            self.sim.ports[link.port_ba].name,
                        ],
                        "changed": res.changed,
                        "route_epoch": res.route_epoch,
                        "reconverge_in_ns": res.reconverge_in_ns,
                    }))
                }
                Err(e) => CtrlRsp::err(e),
            },
            CtrlReq::FaultLs => {
                let faults: Vec<serde_json::Value> = self
                    .sim
                    .active_faults
                    .iter()
                    .map(|f| {
                        let link = &self.sim.topo.links[f.link_id];
                        json!({
                            "id": f.id,
                            "kind": f.kind.as_str(),
                            "link_id": f.link_id,
                            "a": self.sim.topo.nodes[link.a_node].name,
                            "b": self.sim.topo.nodes[link.b_node].name,
                            "index": link.parallel_idx,
                            "ports": [
                                self.sim.ports[link.port_ab].name,
                                self.sim.ports[link.port_ba].name,
                            ],
                            "age_ns": at.0.saturating_sub(f.created_at.0),
                        })
                    })
                    .collect();
                CtrlRsp::json(&json!({ "ok": true, "faults": faults }))
            }
            CtrlReq::FaultClear { id } => match self.sim.fault_clear(id, at) {
                Ok(res) => CtrlRsp::json(&json!({
                    "ok": true,
                    "cleared": res.cleared,
                    "changed": res.changed,
                    "route_epoch": res.route_epoch,
                    "reconverge_in_ns": res.reconverge_in_ns,
                })),
                Err(e) => CtrlRsp::err(e),
            },
        };
        let _ = self.rsp_tx.send(rsp);
    }

    fn machine_cgroup(&self, machine: &str) -> Option<PathBuf> {
        self.args.cgroup_dir.as_ref().map(|d| d.join(machine))
    }

    fn attach(&mut self, machine: &str, run_id: &str, pid: i32) -> CtrlRsp {
        if !self.accepting_exec {
            return CtrlRsp::err("shutdown in progress");
        }
        if run_id != self.args.run_id {
            return CtrlRsp::err("run_id does not match this sim");
        }
        let Some(&mid) = self.sim.topo.machine_by_name.get(machine) else {
            return CtrlRsp::err(format!("unknown machine '{machine}'"));
        };
        if let Some(dir) = self.machine_cgroup(machine) {
            let want = dir.display().to_string();
            match std::fs::read_to_string(format!("/proc/{pid}/cgroup")) {
                Ok(s) => {
                    let ok = s
                        .lines()
                        .filter_map(|l| l.strip_prefix("0::"))
                        .any(|p| format!("/sys/fs/cgroup/{}", p.trim_start_matches('/')) == want);
                    if !ok {
                        return CtrlRsp::err(format!("pid {pid} is not in {want}"));
                    }
                }
                Err(e) => return CtrlRsp::err(format!("/proc/{pid}/cgroup: {e}")),
            }
        }
        let mut fds: Vec<OwnedFd> = Vec::with_capacity(3);
        for fd in [self.args.user, self.args.net[mid], self.args.uts[mid]] {
            let n = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
            if n < 0 {
                return CtrlRsp::err(format!("dup fd: {}", io_err(&std::io::Error::last_os_error())));
            }
            fds.push(unsafe { OwnedFd::from_raw_fd(n) });
        }
        let rd = self.args.run_dir.join("machines").join(machine);
        CtrlRsp::fds(
            json!({
                "ok": true,
                "hosts_path": rd.join("hosts").display().to_string(),
                "resolv_path": rd.join("resolv.conf").display().to_string(),
            }),
            fds,
        )
    }

    fn reset(&mut self, at: MonoTime) {
        self.sim.reset_stats();
        self.late = LatenessHist::new();
        self.start = at.0;
    }

    fn stats(&self, at: MonoTime) -> serde_json::Value {
        let ports: serde_json::Map<String, serde_json::Value> = self
            .sim
            .ports
            .iter()
            .map(|p| {
                let cfg = p.cfg();
                let src_mtu = match self.sim.topo.nodes[p.src_node].kind {
                    NodeKind::Machine(mid) => self.sim.topo.machines[mid].mtu,
                    NodeKind::Switch(_) => cfg.mtu,
                };
                (
                    p.name.clone(),
                    json!({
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
                        "bw_bps": cfg.bw_bps,
                        "delay_ns": cfg.delay_ns,
                        "fwd_delay_ns": cfg.fwd_delay_ns,
                        "cost": p.cost,
                        "framing": cfg.framing.as_str(),
                        "buffer_bytes": cfg.buffer_bytes,
                        "ecn_k_bytes": cfg.ecn_k_bytes,
                        "backlog_bytes": p.backlog_bytes_at(at),
                        "serialized_pkts": p.stats.serialized_pkts,
                        "serialized_wire_bytes": p.stats.serialized_wire_bytes,
                        "drop_queue": p.stats.drop_queue,
                        "drop_loss": p.stats.drop_loss,
                        "drop_mtu": p.stats.drop_mtu,
                        "drop_frag": p.stats.drop_frag,
                        "drop_down": p.stats.drop_down,
                        "ecn_marked": p.stats.ecn_marked,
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
                    }),
                )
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
                let ips: Vec<String> = m.ips.iter().map(|(ip, p)| format!("{}/{p}", fmt_ip(*ip))).collect();
                (
                    m.name.clone(),
                    json!({
                        "ips": ips,
                        "mtu": m.mtu,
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
                        "icmp_delivered": st.icmp_delivered,
                        "icmp_drop_host": st.icmp_drop_host,
                        "icmp_drop_short_write": st.icmp_drop_short_write,
                        "icmp_drop_overload": st.icmp_drop_overload,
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

        json!({
            "elapsed_ns": at.0.saturating_sub(self.start),
            "ports": ports,
            "machines": machines,
            "switches": switches,
            "max_heap_len": self.sim.max_heap_len,
            "inflight_bytes": self.sim.inflight_bytes,
            "inflight_pkts": self.sim.inflight_pkts,
            "routing": {
                "route_epoch": self.sim.route_epoch,
                "route_version": self.sim.route_version,
                "reconverge_ns": self.sim.topo.reconverge_ns,
                "reconverge_pending": self.sim.reconverge_pending(),
                "reconverge_applied": self.sim.reconverge_applied,
                "reconverge_superseded": self.sim.reconverge_superseded,
            },
            "lateness": {
                "samples": self.late.samples,
                "p50_ns": self.late.pct(50),
                "p99_ns": self.late.pct(99),
                "max_ns": if self.late.samples == 0 { None } else { Some(self.late.max_ns) },
                "resolution": "log-linear 1us/10us/100us/1ms",
            },
        })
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
            let mut one = [libc::epoll_event { events: 0, u64: 0 }; 1];
            loop {
                let cur = mono_now().0;
                if cur >= t.0 {
                    break;
                }
                if unsafe { libc::epoll_wait(self.epfd, one.as_mut_ptr(), 1, 0) } > 0 {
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
        let its = libc::itimerspec {
            it_value: libc::timespec {
                tv_sec: (at_ns / 1_000_000_000) as _,
                tv_nsec: (at_ns % 1_000_000_000) as _,
            },
            it_interval: libc::timespec { tv_sec: 0, tv_nsec: 0 },
        };
        unsafe { libc::timerfd_settime(self.timerfd, libc::TFD_TIMER_ABSTIME, &its, std::ptr::null_mut()) };
    }

    fn disarm(&mut self) {
        let z = libc::itimerspec {
            it_value: libc::timespec { tv_sec: 0, tv_nsec: 0 },
            it_interval: libc::timespec { tv_sec: 0, tv_nsec: 0 },
        };
        unsafe { libc::timerfd_settime(self.timerfd, 0, &z, std::ptr::null_mut()) };
    }
}

fn epoll_create() -> i32 {
    let fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    if fd < 0 {
        panic!("epoll_create1: {}", io_err(&std::io::Error::last_os_error()));
    }
    fd
}

fn timerfd_create() -> i32 {
    let fd = unsafe { libc::timerfd_create(libc::CLOCK_MONOTONIC, libc::TFD_NONBLOCK | libc::TFD_CLOEXEC) };
    if fd < 0 {
        panic!("timerfd_create: {}", io_err(&std::io::Error::last_os_error()));
    }
    fd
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::HeapItem;

    fn item(at: u64, seq: u64) -> HeapItem<CtrlReq> {
        HeapItem { at: MonoTime(at), seq, ev: SimEvent::Control(CtrlReq::Stats { reset: false }) }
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
        assert_eq!(h.pct(50), Some(3_000));
        assert_eq!(h.pct(99), Some(3_000));
    }
}
