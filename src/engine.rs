use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, TryRecvError};

use serde_json::json;

use crate::control::{CtrlReq, CtrlRsp};
use crate::packet::{PktErr, parse_ipv4};
use crate::port::{EnqueueOutcome, MonoTime, Port, PortConfig};
use crate::{IPS, MACHINES, Res, io_err};

const M2_ROUTER_IP: [u8; 4] = [100, 64, 0, 1];
const M2_PREFIX: ([u8; 4], u8) = ([10, 0, 0, 0], 24);

pub(crate) struct Args {
    pub tun: [i32; 2],
    pub net: [i32; 2],
    pub uts: [i32; 2],
    pub user: i32,
    pub sig_fd: i32,
    pub ctrl_efd: i32,
    pub seed: u64,
    pub spin_ns: u64,
    pub mtu: usize,
    pub port_cfgs: [PortConfig; 2],
    pub max_inflight_bytes: u64,
    pub core: Option<u32>,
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

enum Event {
    Ingress { src: usize, pkt: Vec<u8> },
    Deliver { port: usize, dst: usize, at: MonoTime, epoch: u64, pkt: Vec<u8> },
    LocalDeliver { src_port: usize, dst: usize, at: MonoTime, pkt: Vec<u8> },
    Control(CtrlReq),
}

/// Ordered by `(at, seq)` only, so `Event` itself needs no `Ord`. The comparison is
/// reversed because `BinaryHeap` pops the greatest element.
struct HeapItem {
    at: MonoTime,
    seq: u64,
    ev: Event,
}

impl PartialEq for HeapItem {
    fn eq(&self, other: &Self) -> bool {
        self.at == other.at && self.seq == other.seq
    }
}

impl Eq for HeapItem {}

impl PartialOrd for HeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for HeapItem {
    fn cmp(&self, other: &Self) -> Ordering {
        other.at.cmp(&self.at).then(other.seq.cmp(&self.seq))
    }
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

    /// Upper edge of the bucket holding the `p`-th sample, or None with no samples.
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

/// Upper edge (exclusive) of bucket `i`, in ns.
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

const TOKEN_SIG: u64 = 1;
const TOKEN_TIMER: u64 = 2;
const TOKEN_CTRL: u64 = 3;
const TOKEN_TUN_A: u64 = 4;
const TOKEN_TUN_B: u64 = 5;
const MAX_PACKET: usize = 65_536;
const MAX_INFLIGHT_PKTS: u64 = 65_536;

struct Engine {
    args: Args,
    ports: [Port; 2],
    peer: [[u8; 4]; 2],
    icmp_id: u16,
    heap: BinaryHeap<HeapItem>,
    seq: u64,
    inflight_bytes: u64,
    inflight_pkts: u64,
    max_heap_len: usize,
    late: LatenessHist,
    start: u64,
    accepting_exec: bool,
    epfd: i32,
    timerfd: i32,
    buf: [u8; MAX_PACKET],
    req_rx: Receiver<CtrlReq>,
    rsp_tx: Sender<CtrlRsp>,
}

pub(crate) fn run(args: Args, req_rx: Receiver<CtrlReq>, rsp_tx: Sender<CtrlRsp>) -> Res<()> {
    let [cfg_a, cfg_b] = args.port_cfgs.clone();
    let seed = args.seed;
    let mut e = Engine {
        args,
        ports: [
            Port::new("a->b", seed, 0, cfg_a),
            Port::new("b->a", seed, 1, cfg_b),
        ],
        peer: [ip_bytes(1), ip_bytes(0)],
        icmp_id: 0,
        heap: BinaryHeap::new(),
        seq: 0,
        inflight_bytes: 0,
        inflight_pkts: 0,
        max_heap_len: 0,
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

fn ip_bytes(i: usize) -> [u8; 4] {
    let mut o = [0u8; 4];
    for (j, part) in IPS[i].split('.').enumerate() {
        o[j] = part.parse().unwrap();
    }
    o
}

impl Engine {
    fn setup(&mut self) -> Res<()> {
        if let Some(c) = self.args.core {
            let mut mask = [0u64; 16];
            if (c as usize) >= mask.len() * 64 {
                return Err(format!("core {c} is out of range"));
            }
            mask[(c / 64) as usize] = 1u64 << (c % 64);
            // SAFETY: mask is 128 bytes, the size of cpu_set_t on x86_64.
            let rc = unsafe { libc::sched_setaffinity(0, (16 * 8) as _, mask.as_ptr().cast()) };
            if rc != 0 {
                return Err(format!("sched_setaffinity({c}): {}", io_err(&std::io::Error::last_os_error())));
            }
        }
        // SAFETY: PR_SET_TIMERSLACK takes one unsigned long argument; 1ns removes the
        // default 50us slack so the timerfd fires on time.
        unsafe { libc::prctl(libc::PR_SET_TIMERSLACK, 1, 0, 0, 0) };

        self.epfd = epoll_create();
        self.timerfd = timerfd_create();
        add(self.epfd, self.args.tun[0], TOKEN_TUN_A)?;
        add(self.epfd, self.args.tun[1], TOKEN_TUN_B)?;
        add(self.epfd, self.timerfd, TOKEN_TIMER)?;
        add(self.epfd, self.args.ctrl_efd, TOKEN_CTRL)?;
        add(self.epfd, self.args.sig_fd, TOKEN_SIG)?;
        Ok(())
    }

    fn teardown(&mut self) {
        // 1. Stop admitting exec, drop every queued packet and release the channels so
        //    the control thread waiting on a reply unblocks at once.
        self.accepting_exec = false;
        self.heap.clear();
        self.inflight_bytes = 0;
        self.inflight_pkts = 0;
        unsafe {
            libc::close(self.epfd);
            libc::close(self.timerfd);
        }
        self.epfd = -1;
        self.timerfd = -1;
    }

    fn loop_(&mut self) -> Res<()> {
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 16];
        let mut etimeout: libc::c_int = -1;
        loop {
            // SAFETY: events is 16 entries; etimeout is -1 (block) or 0 (poll).
            let n = unsafe { libc::epoll_wait(self.epfd, events.as_mut_ptr(), events.len() as _, etimeout) };
            if n < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(format!("epoll_wait: {}", io_err(&std::io::Error::last_os_error())));
            }
            let mut more_work = false;
            for i in 0..n as usize {
                match events[i].u64 {
                    TOKEN_SIG => return Ok(()),
                    TOKEN_TIMER => {
                        let mut b = [0u8; 8];
                        // SAFETY: b is 8 bytes, one timerfd expiry.
                        unsafe { libc::read(self.timerfd, b.as_mut_ptr().cast(), 8) };
                    }
                    TOKEN_CTRL => more_work |= self.drain_ctrl(),
                    TOKEN_TUN_A => self.read_tun(0),
                    TOKEN_TUN_B => self.read_tun(1),
                    _ => {}
                }
            }
            self.drain();
            etimeout = self.next_wake(more_work);
        }
    }

    /// Pull control requests off the channel, waking the eventfd only once it is empty.
    fn drain_ctrl(&mut self) -> bool {
        let mut n = 0;
        loop {
            match self.req_rx.try_recv() {
                Ok(req) => {
                    self.push(Event::Control(req), mono_now());
                    n += 1;
                    if n == 64 {
                        return true;
                    }
                }
                Err(TryRecvError::Empty) => {
                    let mut b = [0u8; 8];
                    // SAFETY: b is 8 bytes, one eventfd counter.
                    unsafe { libc::read(self.args.ctrl_efd, b.as_mut_ptr().cast(), 8) };
                    return false;
                }
                Err(TryRecvError::Disconnected) => return false,
            }
        }
    }

    fn read_tun(&mut self, mid: usize) {
        for _ in 0..64 {
            // SAFETY: buf is MAX_PACKET bytes, the tun's maximum frame.
            let n = unsafe { libc::read(self.args.tun[mid], self.buf.as_mut_ptr().cast(), self.buf.len()) };
            if n <= 0 {
                let e = std::io::Error::last_os_error();
                if n < 0 && e.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break; // EAGAIN, or a closed tun
            }
            let n = n as usize;
            let at = mono_now();
            self.ports[mid].stats.rx_pkts += 1;
            self.ports[mid].stats.rx_bytes += n as u64;
            if self.inflight_bytes + n as u64 <= self.args.max_inflight_bytes && self.inflight_pkts < MAX_INFLIGHT_PKTS {
                self.push(Event::Ingress { src: mid, pkt: self.buf[..n].to_vec() }, at);
            } else {
                self.ports[mid].stats.drop_overload += 1;
            }
        }
    }

    fn push(&mut self, ev: Event, at: MonoTime) {
        match &ev {
            Event::Ingress { pkt, .. }
            | Event::Deliver { pkt, .. }
            | Event::LocalDeliver { pkt, .. } => {
                self.inflight_bytes += pkt.len() as u64;
                self.inflight_pkts += 1;
            }
            Event::Control(_) => {}
        }
        self.seq += 1;
        self.heap.push(HeapItem { at, seq: self.seq, ev });
        self.max_heap_len = self.max_heap_len.max(self.heap.len());
    }

    fn drain(&mut self) {
        let mut now = mono_now();
        for _ in 0..4096 {
            let Some(top) = self.heap.peek() else { break };
            if top.at > now {
                now = mono_now();
                if top.at > now {
                    break;
                }
            }
            let item = self.heap.pop().unwrap();
            match item.ev {
                Event::Ingress { src, pkt } => {
                    self.inflight_bytes -= pkt.len() as u64;
                    self.inflight_pkts -= 1;
                    self.ingress(src, pkt, item.at);
                }
                Event::Deliver { port, dst, at, epoch, pkt } => {
                    self.inflight_bytes -= pkt.len() as u64;
                    self.inflight_pkts -= 1;
                    self.deliver(port, dst, at, epoch, pkt);
                }
                Event::LocalDeliver { src_port, dst, at, pkt } => {
                    self.inflight_bytes -= pkt.len() as u64;
                    self.inflight_pkts -= 1;
                    self.local_deliver(src_port, dst, at, pkt);
                }
                Event::Control(req) => self.control(req, item.at),
            }
        }
    }

    fn ingress(&mut self, src: usize, mut pkt: Vec<u8>, at: MonoTime) {
        let meta = match parse_ipv4(&pkt) {
            Ok(m) => {
                pkt.truncate(m.total_len);
                m
            }
            Err(PktErr::NonIpv4) => {
                self.ports[src].stats.drop_non_ipv4 += 1;
                return;
            }
            Err(PktErr::Malformed) => {
                self.ports[src].stats.drop_malformed += 1;
                return;
            }
        };
        if meta.dst != self.peer[src] {
            self.ports[src].stats.drop_no_route += 1;
            return;
        }
        match self.ports[src].enqueue(&mut pkt, at, M2_PREFIX, M2_ROUTER_IP, &mut self.icmp_id) {
            EnqueueOutcome::Deliver { arrive, epoch } => {
                let dst = 1 - src;
                self.push(Event::Deliver { port: src, dst, at: arrive, epoch, pkt }, arrive);
            }
            EnqueueOutcome::IcmpError(icmp) => {
                if self.inflight_bytes + icmp.len() as u64 <= self.args.max_inflight_bytes
                    && self.inflight_pkts < MAX_INFLIGHT_PKTS
                {
                    self.push(
                        Event::LocalDeliver { src_port: src, dst: src, at, pkt: icmp },
                        at,
                    );
                } else {
                    self.ports[src].stats.icmp_drop_overload += 1;
                }
            }
            EnqueueOutcome::Drop(_) => {}
        }
    }

    fn deliver(&mut self, port: usize, dst: usize, at: MonoTime, epoch: u64, pkt: Vec<u8>) {
        if self.ports[port].epoch() != epoch {
            self.ports[port].stats.drop_down += 1;
            return;
        }
        // Measure delivery dispatch lateness right before the tun write, not with a stale
        // batch timestamp from before earlier packets in this round were written.
        self.late.record(mono_now().0.saturating_sub(at.0));
        loop {
            // SAFETY: pkt is a valid slice for the duration of the call.
            let w = unsafe { libc::write(self.args.tun[dst], pkt.as_ptr().cast::<std::ffi::c_void>(), pkt.len()) };
            if w < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                self.ports[port].stats.drop_host += 1;
                return;
            }
            if w as usize == pkt.len() {
                self.ports[port].stats.tx_pkts += 1;
                self.ports[port].stats.tx_bytes += w as u64;
            } else {
                self.ports[port].stats.drop_short_write += 1;
            }
            return;
        }
    }

    fn local_deliver(&mut self, src_port: usize, dst: usize, at: MonoTime, pkt: Vec<u8>) {
        self.late.record(mono_now().0.saturating_sub(at.0));
        loop {
            // SAFETY: pkt is a valid slice for the duration of the call.
            let w = unsafe { libc::write(self.args.tun[dst], pkt.as_ptr().cast::<std::ffi::c_void>(), pkt.len()) };
            if w < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                self.ports[src_port].stats.icmp_drop_host += 1;
                return;
            }
            if w as usize == pkt.len() {
                self.ports[src_port].stats.icmp_delivered += 1;
            } else {
                self.ports[src_port].stats.icmp_drop_short_write += 1;
            }
            return;
        }
    }

    fn control(&mut self, req: CtrlReq, at: MonoTime) {
        let rsp = match req {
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
                } else {
                    match MACHINES.get(machine) {
                        Some(_) => CtrlRsp::json(&json!({
                            "ok": true,
                            "run_id": self.args.run_id,
                            "cgroup_dir": self.machine_cgroup(machine).map(|p| p.display().to_string()),
                        })),
                        None => CtrlRsp::err("machine must be 'a' or 'b'"),
                    }
                }
            }
            CtrlReq::ExecAttach { machine, run_id, pid } => self.attach(machine, run_id, pid),
        };
        let _ = self.rsp_tx.send(rsp);
    }

    /// The cgroup a process on `machine` must join; None when cgroups are unavailable.
    fn machine_cgroup(&self, machine: usize) -> Option<PathBuf> {
        self.args.cgroup_dir.as_ref().map(|d| d.join(MACHINES[machine]))
    }

    /// Hand the peer the three namespace fds, but only after proving it is the process
    /// we just admitted and, when cgroups are on, that it really sits in the machine's
    /// cgroup.
    fn attach(&mut self, machine: usize, run_id: String, pid: i32) -> CtrlRsp {
        if !self.accepting_exec {
            return CtrlRsp::err("shutdown in progress");
        }
        if run_id != self.args.run_id {
            return CtrlRsp::err("run_id does not match this sim");
        }
        let Some(m) = MACHINES.get(machine) else {
            return CtrlRsp::err("machine must be 'a' or 'b'");
        };
        if let Some(dir) = self.machine_cgroup(machine) {
            // dir is already absolute under /sys/fs/cgroup; the peer's `0::` line is
            // relative to the cgroup mount, so re-attach the prefix before comparing.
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
        for fd in [self.args.user, self.args.net[machine], self.args.uts[machine]] {
            // SAFETY: F_DUPFD_CLOEXEC dups an open fd into a new OwnedFd.
            let n = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
            if n < 0 {
                return CtrlRsp::err(format!("dup fd: {}", io_err(&std::io::Error::last_os_error())));
            }
            fds.push(unsafe { OwnedFd::from_raw_fd(n) });
        }
        let rd = self.args.run_dir.join("machines").join(m);
        CtrlRsp::fds(
            json!({ "ok": true, "hosts_path": rd.join("hosts").display().to_string(), "resolv_path": rd.join("resolv.conf").display().to_string() }),
            fds,
        )
    }

    fn reset(&mut self, at: MonoTime) {
        self.ports[0].reset_stats();
        self.ports[1].reset_stats();
        self.late = LatenessHist::new();
        self.start = at.0;
        self.max_heap_len = 0;
    }

    fn stats(&self, at: MonoTime) -> serde_json::Value {
        let ports: serde_json::Map<String, serde_json::Value> = self
            .ports
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let cfg = p.cfg();
                (
                    p.id.to_string(),
                    json!({
                        "rx_pkts": p.stats.rx_pkts,
                        "rx_bytes": p.stats.rx_bytes,
                        "tx_pkts": p.stats.tx_pkts,
                        "tx_bytes": p.stats.tx_bytes,
                        "drop_non_ipv4": p.stats.drop_non_ipv4,
                        "drop_malformed": p.stats.drop_malformed,
                        "drop_no_route": p.stats.drop_no_route,
                        "drop_host": p.stats.drop_host,
                        "drop_short_write": p.stats.drop_short_write,
                        "drop_overload": p.stats.drop_overload,
                        "mtu": self.args.mtu,
                        "link_mtu": cfg.mtu,
                        "bw_bps": cfg.bw_bps,
                        "delay_ns": cfg.delay_ns,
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
                        "src": MACHINES[i],
                        "dst": MACHINES[1 - i],
                    }),
                )
            })
            .collect();
        json!({
            "elapsed_ns": at.0.saturating_sub(self.start),
            "ports": ports,
            "max_heap_len": self.max_heap_len,
            "inflight_bytes": self.inflight_bytes,
            "inflight_pkts": self.inflight_pkts,
            "lateness": {
                "samples": self.late.samples,
                "p50_ns": self.late.pct(50),
                "p99_ns": self.late.pct(99),
                "max_ns": if self.late.samples == 0 { None } else { Some(self.late.max_ns) },
                "resolution": "log-linear 1us/10us/100us/1ms",
            },
        })
    }

    /// Disarm and re-poll when work is pending or an event is already due; otherwise
    /// busy-spin in 5us chunks for at most `spin_ns`, or sleep on the timerfd.
    fn next_wake(&mut self, more_work: bool) -> libc::c_int {
        let now = mono_now();
        let next = self.heap.peek().map(|i| i.at);
        if more_work || matches!(next, Some(t) if t <= now) {
            self.disarm();
            return 0;
        }
        let Some(t) = next else {
            self.disarm();
            return -1;
        };
        if self.args.spin_ns > 0 && t.0.saturating_sub(now.0) <= self.args.spin_ns {
            self.disarm();
            let mut one = [libc::epoll_event { events: 0, u64: 0 }; 1];
            loop {
                let cur = mono_now().0;
                if cur >= t.0 {
                    break;
                }
                // Check for signals, control requests or opposite-TUN traffic every ~5us chunk.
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
        self.arm(t.0.saturating_sub(self.args.spin_ns).max(1));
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
        // SAFETY: TFD_TIMER_ABSTIME with a valid CLOCK_MONOTONIC itimerspec.
        unsafe { libc::timerfd_settime(self.timerfd, libc::TFD_TIMER_ABSTIME, &its, std::ptr::null_mut()) };
    }

    fn disarm(&mut self) {
        let z = libc::itimerspec {
            it_value: libc::timespec { tv_sec: 0, tv_nsec: 0 },
            it_interval: libc::timespec { tv_sec: 0, tv_nsec: 0 },
        };
        // SAFETY: a zero it_value disarms the timer.
        unsafe { libc::timerfd_settime(self.timerfd, 0, &z, std::ptr::null_mut()) };
    }
}

fn epoll_create() -> i32 {
    // SAFETY: epoll_create1 takes flags only.
    let fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    if fd < 0 {
        panic!("epoll_create1: {}", io_err(&std::io::Error::last_os_error()));
    }
    fd
}

fn timerfd_create() -> i32 {
    // SAFETY: CLOCK_MONOTONIC with nonblocking, CLOEXEC flags.
    let fd = unsafe { libc::timerfd_create(libc::CLOCK_MONOTONIC, libc::TFD_NONBLOCK | libc::TFD_CLOEXEC) };
    if fd < 0 {
        panic!("timerfd_create: {}", io_err(&std::io::Error::last_os_error()));
    }
    fd
}

fn add(epfd: i32, fd: i32, token: u64) -> Res<()> {
    let mut ev = libc::epoll_event { events: libc::EPOLLIN as u32, u64: token };
    // SAFETY: epfd and fd are open; ev is a valid epoll_event.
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

    fn item(at: u64, seq: u64) -> HeapItem {
        HeapItem { at: MonoTime(at), seq, ev: Event::Control(CtrlReq::Stats { reset: false }) }
    }

    #[test]
    fn heap_pops_earliest_time_then_lowest_seq() {
        let mut h = BinaryHeap::new();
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
            h.record(2_500); // 1us bucket: index 2, upper edge 3_000ns
        }
        assert_eq!(h.pct(50), Some(3_000));
        assert_eq!(h.pct(99), Some(3_000));
    }
}
