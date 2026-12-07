//! Directional link port queue and impairment pipeline.
//!
//! Each simulated link has two independent [`Port`] instances (`a -> b` and `b -> a`). Each port
//! models MTU/fragmentation checks, tail-drop byte/packet buffers, ECN CE marking, exact-rational
//! wire serialization (zero cumulative rounding drift), propagation delay, correlated jitter
//! (Exponential / Pareto / Uniform via Gaussian copula), Bernoulli + Gilbert-Elliott loss,
//! payload corruption, duplication, and bounded reordering.
//!
//! # Example
//!
//! ```rust
//! use ferro_netsim::port::{Framing, JitterDist, LossModel, PortConfig};
//!
//! let cfg = PortConfig {
//!     bw_bps: Some(100_000_000),
//!     delay_ns: 10_000_000,
//!     jitter_mean_ns: 0,
//!     jitter_dist: JitterDist::Exp,
//!     jitter_corr: 0.0,
//!     buffer_bytes: 256 * 1024,
//!     ecn_k_bytes: None,
//!     mtu: 1500,
//!     blackhole: false,
//!     fwd_delay_ns: 0,
//!     framing: Framing::Ethernet,
//!     loss: LossModel::None,
//!     corrupt_p: 0.0,
//!     duplicate_p: 0.0,
//!     reorder_p: 0.0,
//!     reorder_delay_ns: 0,
//! };
//! assert_eq!(cfg.framing.wire_len(1500), 1538);
//! ```

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::{HashSet, VecDeque};

use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::{RngCore, SeedableRng};

use crate::packet::{build_icmp_frag_needed, mark_ecn_ce, parse_ipv4};

pub const MAX_BACKLOG_ENTRIES: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MonoTime(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    Ethernet,
    None,
}

impl Framing {
    pub fn wire_len(self, ip_len: usize) -> u64 {
        match self {
            Framing::Ethernet => (ip_len as u64).saturating_add(38).max(84),
            Framing::None => ip_len as u64,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Framing::Ethernet => "ethernet",
            Framing::None => "none",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JitterDist {
    Uniform,
    Exp,
    Pareto,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum LossModel {
    None,
    Bernoulli(f64),
    GilbertElliott {
        p_bad: f64,
        p_good: f64,
        loss_bad: f64,
        loss_good: f64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    Down,
    Mtu,
    Frag,
    Queue,
    Loss,
    Malformed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnqueueOutcome {
    Deliver {
        arrive: MonoTime,
        epoch: u64,
        dup: Option<(MonoTime, Vec<u8>)>,
    },
    IcmpError(Vec<u8>),
    Drop(DropReason),
}

#[derive(Debug, Clone, PartialEq)]
pub struct PortConfig {
    pub mtu: usize,
    pub blackhole: bool,
    pub bw_bps: Option<u64>,
    pub delay_ns: u64,
    pub fwd_delay_ns: u64,
    pub jitter_mean_ns: u64,
    pub jitter_dist: JitterDist,
    pub jitter_corr: f64,
    pub buffer_bytes: u64,
    pub ecn_k_bytes: Option<u64>,
    pub framing: Framing,
    pub loss: LossModel,
    pub corrupt_p: f64,
    pub duplicate_p: f64,
    pub reorder_p: f64,
    pub reorder_delay_ns: u64,
}

#[derive(Debug, Default, Clone)]
pub struct PortStats {
    pub rx_pkts: u64,
    pub rx_bytes: u64,
    pub tx_pkts: u64,
    pub tx_bytes: u64,
    pub delivered_pkts: u64,
    pub delivered_bytes: u64,
    pub drop_non_ipv4: u64,
    pub drop_malformed: u64,
    pub drop_no_route: u64,
    pub drop_host: u64,
    pub drop_short_write: u64,
    pub drop_overload: u64,
    pub serialized_pkts: u64,
    pub serialized_wire_bytes: u64,
    pub drop_queue: u64,
    pub drop_loss: u64,
    pub drop_mtu: u64,
    pub drop_frag: u64,
    pub drop_down: u64,
    pub ecn_marked: u64,
    pub icmp_generated: u64,
    pub icmp_delivered: u64,
    pub icmp_drop_host: u64,
    pub icmp_drop_short_write: u64,
    pub icmp_drop_overload: u64,
    pub jitter_clamped: u64,
    pub corrupted: u64,
    pub duplicated: u64,
    pub reordered: u64,
}

#[derive(Debug, Clone, Copy)]
struct BacklogEntry {
    depart: MonoTime,
    wire: u64,
}

pub struct Port {
    pub name: String,
    pub port_id: usize,
    pub src_node: usize,
    pub dst_node: usize,
    pub cost: u32,
    pub stats: PortStats,
    base_cfg: PortConfig,
    cfg: PortConfig,
    backlog: VecDeque<BacklogEntry>,
    backlog_bytes: u64,
    busy_until: MonoTime,
    busy_ns_acc: u64,
    wire_bytes_acc: u64,
    wire_pkts_acc: u64,
    tx_rem: u128,
    last_arrive: MonoTime,
    rng: ChaCha8Rng,
    ge_bad: bool,
    jitter_z: Option<f64>,
    epoch: u64,
    down: bool,
}

impl Port {
    pub fn new(
        name: String,
        port_id: usize,
        src_node: usize,
        dst_node: usize,
        cost: u32,
        sim_seed: u64,
        cfg: PortConfig,
    ) -> Self {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&sim_seed.to_le_bytes());
        seed[8..16].copy_from_slice(&(port_id as u64).to_le_bytes());
        Port {
            name,
            port_id,
            src_node,
            dst_node,
            cost,
            stats: PortStats::default(),
            base_cfg: cfg.clone(),
            cfg,
            backlog: VecDeque::new(),
            backlog_bytes: 0,
            busy_until: MonoTime(0),
            busy_ns_acc: 0,
            wire_bytes_acc: 0,
            wire_pkts_acc: 0,
            tx_rem: 0,
            last_arrive: MonoTime(0),
            rng: ChaCha8Rng::from_seed(seed),
            ge_bad: false,
            jitter_z: None,
            epoch: 0,
            down: false,
        }
    }

    pub fn base_cfg(&self) -> &PortConfig {
        &self.base_cfg
    }

    pub fn cfg(&self) -> &PortConfig {
        &self.cfg
    }

    pub fn apply_effective_at(&mut self, cfg: PortConfig, down: bool, at: MonoTime) -> bool {
        if self.cfg.bw_bps != cfg.bw_bps {
            self.set_bw(cfg.bw_bps);
        }
        if cfg.jitter_mean_ns == 0 {
            self.jitter_z = None;
        }
        let was_ge = matches!(self.cfg.loss, LossModel::GilbertElliott { .. });
        let is_ge = matches!(cfg.loss, LossModel::GilbertElliott { .. });
        if was_ge != is_ge {
            self.ge_bad = false;
        }
        self.cfg = cfg;
        let down_changed = self.down != down;
        self.set_down_at(down, at);
        down_changed
    }

    #[cfg(test)]
    pub fn apply_effective(&mut self, cfg: PortConfig, down: bool) -> bool {
        self.apply_effective_at(cfg, down, MonoTime(0))
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn is_down(&self) -> bool {
        self.down
    }

    pub fn set_down_at(&mut self, down: bool, at: MonoTime) {
        if down && !self.down {
            // Clamp accumulators to `at` BEFORE zeroing backlog/busy_until so wire stats never jump or regress.
            self.busy_ns_acc = self.busy_ns_at(at);
            self.wire_bytes_acc = self.serialized_wire_bytes_at(at);
            self.wire_pkts_acc = self.serialized_pkts_at(at);
            self.epoch = self.epoch.wrapping_add(1);
            self.backlog.clear();
            self.backlog_bytes = 0;
            self.busy_until = MonoTime(0);
            self.tx_rem = 0;
            self.last_arrive = MonoTime(0);
        }
        self.down = down;
    }

    #[cfg(test)]
    pub fn set_down(&mut self, down: bool) {
        self.set_down_at(down, MonoTime(0));
    }

    #[allow(dead_code)]
    pub fn set_bw(&mut self, bw_bps: Option<u64>) {
        self.cfg.bw_bps = bw_bps;
        self.tx_rem = 0;
    }

    /// Exact serializer busy nanoseconds elapsed up to model time `t`.
    pub fn busy_ns_at(&self, t: MonoTime) -> u64 {
        self.busy_ns_acc.saturating_sub(self.busy_until.0.saturating_sub(t.0))
    }

    /// Strictly read-only queue depth in bytes at model time `t`.
    pub fn backlog_bytes_at(&self, t: MonoTime) -> u64 {
        if self.backlog.back().is_none_or(|e| e.depart <= t) {
            return 0;
        }
        if self.backlog.front().is_some_and(|e| e.depart > t) {
            return self.backlog_bytes;
        }
        let expired: u64 = self.backlog.iter().take_while(|e| e.depart <= t).map(|e| e.wire).sum();
        self.backlog_bytes.saturating_sub(expired)
    }

    /// Strictly read-only queued packet count at model time `t`.
    pub fn backlog_pkts_at(&self, t: MonoTime) -> u64 {
        if self.backlog.back().is_none_or(|e| e.depart <= t) {
            return 0;
        }
        if self.backlog.front().is_some_and(|e| e.depart > t) {
            return self.backlog.len() as u64;
        }
        let expired = self.backlog.iter().take_while(|e| e.depart <= t).count();
        (self.backlog.len().saturating_sub(expired)) as u64
    }

    /// Monotonic wire bytes actually departed from the serializer by model time `t`.
    pub fn serialized_wire_bytes_at(&self, t: MonoTime) -> u64 {
        self.wire_bytes_acc.saturating_sub(self.backlog_bytes_at(t))
    }

    /// Monotonic packets actually departed from the serializer by model time `t`.
    pub fn serialized_pkts_at(&self, t: MonoTime) -> u64 {
        self.wire_pkts_acc.saturating_sub(self.backlog_pkts_at(t))
    }

    /// Zero counters only and rebase accumulators at `at`; queue, RNG, loss, jitter, and epoch stay intact.
    pub fn reset_stats_at(&mut self, at: MonoTime) {
        self.stats = PortStats::default();
        self.busy_ns_acc = self.busy_until.0.saturating_sub(at.0);
        self.wire_bytes_acc = self.backlog_bytes_at(at);
        self.wire_pkts_acc = self.backlog_pkts_at(at);
    }

    #[cfg(test)]
    pub fn reset_stats(&mut self) {
        self.reset_stats_at(MonoTime(0));
    }

    pub fn enqueue(
        &mut self,
        pkt: &mut Vec<u8>,
        t: MonoTime,
        broadcast_ips: &HashSet<[u8; 4]>,
        router_ip: [u8; 4],
        icmp_id: &mut u16,
    ) -> EnqueueOutcome {
        if self.down {
            self.stats.drop_down += 1;
            return EnqueueOutcome::Drop(DropReason::Down);
        }

        let Ok(meta) = parse_ipv4(pkt) else {
            self.stats.drop_malformed += 1;
            return EnqueueOutcome::Drop(DropReason::Malformed);
        };
        if pkt.len() > meta.total_len {
            pkt.truncate(meta.total_len);
        }

        if pkt.len() > self.cfg.mtu {
            if meta.df && !self.cfg.blackhole {
                self.stats.drop_mtu += 1;
                if let Some(icmp) =
                    build_icmp_frag_needed(pkt, self.cfg.mtu as u16, router_ip, broadcast_ips, icmp_id)
                {
                    self.stats.icmp_generated += 1;
                    return EnqueueOutcome::IcmpError(icmp);
                }
                return EnqueueOutcome::Drop(DropReason::Mtu);
            } else if meta.df && self.cfg.blackhole {
                self.stats.drop_mtu += 1;
                return EnqueueOutcome::Drop(DropReason::Mtu);
            } else {
                self.stats.drop_frag += 1;
                return EnqueueOutcome::Drop(DropReason::Frag);
            }
        }

        let orig_pkt = if self.cfg.duplicate_p > 0.0 { Some(pkt.clone()) } else { None };
        let arrive1 = match self.enqueue_one(pkt, meta.ihl, t) {
            Ok(a) => a,
            Err(r) => return EnqueueOutcome::Drop(r),
        };
        let dup = if let Some(mut copy) = orig_pkt {
            if self.cfg.duplicate_p > 0.0 && rand_f64(&mut self.rng) < self.cfg.duplicate_p {
                self.stats.duplicated += 1;
                self.enqueue_one(&mut copy, meta.ihl, t).ok().map(|a2| (a2, copy))
            } else {
                None
            }
        } else {
            None
        };
        EnqueueOutcome::Deliver { arrive: arrive1, epoch: self.epoch, dup }
    }

    fn enqueue_one(&mut self, pkt: &mut [u8], ihl: usize, t: MonoTime) -> Result<MonoTime, DropReason> {
        let wire = self.cfg.framing.wire_len(pkt.len());

        while let Some(front) = self.backlog.front() {
            if front.depart <= t {
                self.backlog_bytes -= front.wire;
                self.backlog.pop_front();
            } else {
                break;
            }
        }

        let depart = if let Some(bw) = self.cfg.bw_bps {
            if self.backlog_bytes.checked_add(wire).map_or(true, |b| b > self.cfg.buffer_bytes)
                || self.backlog.len() >= MAX_BACKLOG_ENTRIES
            {
                self.stats.drop_queue += 1;
                return Err(DropReason::Queue);
            }
            if let Some(k) = self.cfg.ecn_k_bytes {
                if self.backlog_bytes > k && mark_ecn_ce(pkt) {
                    self.stats.ecn_marked += 1;
                }
            }
            if t > self.busy_until {
                self.busy_until = t;
                self.tx_rem = 0;
            }
            let start = self.busy_until;
            let num = (wire as u128) * 8 * 1_000_000_000 + self.tx_rem;
            let tx_ns = (num / bw as u128) as u64;
            self.tx_rem = num % (bw as u128);
            let depart = MonoTime(self.busy_until.0.saturating_add(tx_ns));
            self.busy_until = depart;
            self.busy_ns_acc = self.busy_ns_acc.saturating_add(depart.0.saturating_sub(start.0));
            self.backlog.push_back(BacklogEntry { depart, wire });
            self.backlog_bytes += wire;
            depart
        } else {
            self.tx_rem = 0;
            t.max(self.busy_until)
        };

        self.stats.serialized_pkts += 1;
        self.stats.serialized_wire_bytes += wire;
        self.wire_pkts_acc += 1;
        self.wire_bytes_acc += wire;

        if self.should_drop_loss() {
            self.stats.drop_loss += 1;
            return Err(DropReason::Loss);
        }

        if self.cfg.corrupt_p > 0.0 && rand_f64(&mut self.rng) < self.cfg.corrupt_p && pkt.len() > ihl {
            let off = ihl + (self.rng.next_u64() as usize % (pkt.len() - ihl));
            pkt[off] ^= 1u8 << (self.rng.next_u64() & 7);
            self.stats.corrupted += 1;
        }

        let jitter_ns = self.sample_jitter_ns();
        let raw_arrive = MonoTime(
            depart
                .0
                .saturating_add(self.cfg.delay_ns)
                .saturating_add(jitter_ns)
                .saturating_add(self.cfg.fwd_delay_ns),
        );
        let is_reordered = self.cfg.reorder_p > 0.0 && rand_f64(&mut self.rng) < self.cfg.reorder_p;
        let arrive = if is_reordered {
            self.stats.reordered += 1;
            MonoTime(raw_arrive.0.saturating_add(self.cfg.reorder_delay_ns))
        } else if raw_arrive < self.last_arrive {
            self.stats.jitter_clamped += 1;
            self.last_arrive
        } else {
            self.last_arrive = raw_arrive;
            raw_arrive
        };

        Ok(arrive)
    }

    fn should_drop_loss(&mut self) -> bool {
        match self.cfg.loss {
            LossModel::None => false,
            LossModel::Bernoulli(p) => p > 0.0 && rand_f64(&mut self.rng) < p,
            LossModel::GilbertElliott { p_bad, p_good, loss_bad, loss_good } => {
                let u1 = rand_f64(&mut self.rng);
                if !self.ge_bad {
                    if u1 < p_bad {
                        self.ge_bad = true;
                    }
                } else if u1 < p_good {
                    self.ge_bad = false;
                }
                let p_drop = if self.ge_bad { loss_bad } else { loss_good };
                p_drop > 0.0 && rand_f64(&mut self.rng) < p_drop
            }
        }
    }

    fn sample_jitter_ns(&mut self) -> u64 {
        if self.cfg.jitter_mean_ns == 0 {
            return 0;
        }
        let u = if self.cfg.jitter_corr == 0.0 {
            rand_f64(&mut self.rng).clamp(1e-12, 1.0 - 1e-12)
        } else {
            let rho = self.cfg.jitter_corr;
            let z0 = match self.jitter_z {
                Some(z) => z,
                None => sample_std_normal(&mut self.rng),
            };
            let z = rho * z0 + (1.0 - rho * rho).sqrt() * sample_std_normal(&mut self.rng);
            self.jitter_z = Some(z);
            (0.5 * (1.0 + erf(z * std::f64::consts::FRAC_1_SQRT_2))).clamp(1e-12, 1.0 - 1e-12)
        };
        let mu = self.cfg.jitter_mean_ns as f64;
        let raw = match self.cfg.jitter_dist {
            JitterDist::Uniform => 2.0 * mu * u,
            JitterDist::Exp => -mu * (1.0 - u).ln(),
            JitterDist::Pareto => 2.0 * mu * ((1.0 - u).powf(-1.0 / 3.0) - 1.0),
        };
        raw.round().clamp(0.0, u64::MAX as f64) as u64
    }
}

fn rand_f64(rng: &mut ChaCha8Rng) -> f64 {
    ((rng.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
}

fn sample_std_normal(rng: &mut ChaCha8Rng) -> f64 {
    let u1 = rand_f64(rng).max(1e-12);
    let u2 = rand_f64(rng);
    (-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos()
}

/// Abramowitz & Stegun 7.1.26 approximation to `erf(x)` (max error < 1.5e-7).
pub fn erf(x: f64) -> f64 {
    let sign = if x < 0.0 { -1.0 } else { 1.0 };
    let ax = x.abs();
    let t = 1.0 / (1.0 + 0.3275911 * ax);
    let y = 1.0
        - (((((1.061405429 * t - 1.453152027) * t) + 1.421413741) * t - 0.284496736) * t
            + 0.254829592)
            * t
            * (-ax * ax).exp();
    sign * y
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::checksum;

    const ROUTER: [u8; 4] = [100, 64, 0, 1];

    fn bcast() -> HashSet<[u8; 4]> {
        HashSet::from([[10, 0, 0, 255]])
    }

    fn new_port(name: &str, seed: u64, port_id: usize, cfg: PortConfig) -> Port {
        Port::new(name.to_string(), port_id, 0, 1, 1, seed, cfg)
    }

    fn default_cfg() -> PortConfig {
        PortConfig {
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
            framing: Framing::Ethernet,
            loss: LossModel::None,
            corrupt_p: 0.0,
            duplicate_p: 0.0,
            reorder_p: 0.0,
            reorder_delay_ns: 0,
        }
    }

    fn pkt(total_len: usize, tos: u8, df: bool) -> Vec<u8> {
        assert!(total_len >= 20);
        let mut p = vec![0u8; total_len];
        p[0] = 0x45;
        p[1] = tos;
        p[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        p[6..8].copy_from_slice(&(if df { 0x4000u16 } else { 0u16 }).to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[10, 0, 0, 2]);
        let c = checksum(&p[..20]);
        p[10..12].copy_from_slice(&c.to_be_bytes());
        p
    }

    #[test]
    fn erf_symmetry_and_values() {
        assert!((erf(0.0) - 0.0).abs() < 1e-7);
        assert!((erf(1.0) - 0.842_700_79).abs() < 1e-6);
        assert!((erf(-1.0) + 0.842_700_79).abs() < 1e-6);
        assert!((erf(3.0) - 0.999_977_91).abs() < 1e-6);
    }

    #[test]
    fn framing_wire_lengths() {
        assert_eq!(Framing::Ethernet.wire_len(20), 84);
        assert_eq!(Framing::Ethernet.wire_len(46), 84);
        assert_eq!(Framing::Ethernet.wire_len(47), 85);
        assert_eq!(Framing::Ethernet.wire_len(1500), 1538);
        assert_eq!(Framing::None.wire_len(20), 20);
        assert_eq!(Framing::None.wire_len(1500), 1500);
    }

    #[test]
    fn exact_rational_accumulator_zero_drift_10k_pkts() {
        let mut cfg = default_cfg();
        cfg.bw_bps = Some(10_000_000_000); // 10 Gbps -> 84B = 67.2 ns exactly
        cfg.buffer_bytes = 10_000_000;
        let mut port = new_port("a->b", 1, 0, cfg);
        let mut id = 0;
        let mut last = MonoTime(0);
        for _ in 0..10_000 {
            let mut p = pkt(46, 0, true); // 84B wire
            match port.enqueue(&mut p, MonoTime(0), &bcast(), ROUTER, &mut id) {
                EnqueueOutcome::Deliver { arrive, .. } => last = arrive,
                other => panic!("unexpected {other:?}"),
            }
        }
        // 10_000 * 67.2 ns = 672_000 ns with zero truncation drift
        assert_eq!(last, MonoTime(672_000));
        assert_eq!(port.stats.serialized_pkts, 10_000);
        assert_eq!(port.stats.serialized_wire_bytes, 840_000);
    }

    #[test]
    fn tail_drop_buffer_and_entry_limit() {
        let mut cfg = default_cfg();
        cfg.bw_bps = Some(1_000_000_000);
        cfg.framing = Framing::None;
        cfg.buffer_bytes = 250; // fits two 100B packets, third drops
        let mut port = new_port("a->b", 0, 0, cfg);
        let mut id = 0;
        let mut p1 = pkt(100, 0, true);
        let mut p2 = pkt(100, 0, true);
        let mut p3 = pkt(100, 0, true);
        assert!(matches!(port.enqueue(&mut p1, MonoTime(0), &bcast(), ROUTER, &mut id), EnqueueOutcome::Deliver { .. }));
        assert!(matches!(port.enqueue(&mut p2, MonoTime(0), &bcast(), ROUTER, &mut id), EnqueueOutcome::Deliver { .. }));
        assert_eq!(port.backlog_bytes_at(MonoTime(0)), 200);
        assert_eq!(port.enqueue(&mut p3, MonoTime(0), &bcast(), ROUTER, &mut id), EnqueueOutcome::Drop(DropReason::Queue));
        assert_eq!(port.stats.drop_queue, 1);

        // Once p1 departs at 800ns, p3 fits at t = 800ns.
        assert_eq!(port.backlog_bytes_at(MonoTime(800)), 100);
        assert!(matches!(port.enqueue(&mut p3, MonoTime(800), &bcast(), ROUTER, &mut id), EnqueueOutcome::Deliver { .. }));

        // MAX_BACKLOG_ENTRIES cap
        let mut cfg2 = default_cfg();
        cfg2.framing = Framing::None;
        cfg2.buffer_bytes = u64::MAX;
        let mut port2 = new_port("a->b", 0, 0, cfg2);
        for _ in 0..MAX_BACKLOG_ENTRIES {
            let mut p = pkt(20, 0, true);
            assert!(matches!(port2.enqueue(&mut p, MonoTime(0), &bcast(), ROUTER, &mut id), EnqueueOutcome::Deliver { .. }));
        }
        let mut extra = pkt(20, 0, true);
        assert_eq!(port2.enqueue(&mut extra, MonoTime(0), &bcast(), ROUTER, &mut id), EnqueueOutcome::Drop(DropReason::Queue));
    }

    #[test]
    fn config_transitions_bw_and_down() {
        let mut cfg = default_cfg();
        cfg.framing = Framing::None;
        cfg.bw_bps = Some(8_000_000_000); // 1 B/ns -> 100B = 100 ns
        let mut port = new_port("a->b", 0, 0, cfg);
        let mut id = 0;

        let mut p1 = pkt(100, 0, true);
        let d1 = match port.enqueue(&mut p1, MonoTime(0), &bcast(), ROUTER, &mut id) {
            EnqueueOutcome::Deliver { arrive, .. } => arrive,
            _ => unreachable!(),
        };
        assert_eq!(d1, MonoTime(100));

        // Finite -> finite throttle (1 B/ns -> 0.5 B/ns = 4Gbps): p1 keeps 100ns, p2 takes 200ns after 100ns -> 300ns.
        port.set_bw(Some(4_000_000_000));
        let mut p2 = pkt(100, 0, true);
        let d2 = match port.enqueue(&mut p2, MonoTime(10), &bcast(), ROUTER, &mut id) {
            EnqueueOutcome::Deliver { arrive, .. } => arrive,
            _ => unreachable!(),
        };
        assert_eq!(d2, MonoTime(300));
        assert_eq!(port.backlog_bytes_at(MonoTime(50)), 200);

        // Finite -> unlimited: honors still-draining busy_until (300ns)
        port.set_bw(None);
        let mut p3 = pkt(100, 0, true);
        let d3 = match port.enqueue(&mut p3, MonoTime(150), &bcast(), ROUTER, &mut id) {
            EnqueueOutcome::Deliver { arrive, .. } => arrive,
            _ => unreachable!(),
        };
        assert_eq!(d3, MonoTime(300));
        assert_eq!(port.backlog_bytes_at(MonoTime(150)), 100); // p2 still draining at t=150

        // Unlimited -> finite at t=200 (p2 still draining until 300ns)
        port.set_bw(Some(8_000_000_000));
        let mut p4 = pkt(100, 0, true);
        let d4 = match port.enqueue(&mut p4, MonoTime(200), &bcast(), ROUTER, &mut id) {
            EnqueueOutcome::Deliver { arrive, .. } => arrive,
            _ => unreachable!(),
        };
        assert_eq!(d4, MonoTime(400));

        // set_down(true) bumps epoch, clears backlog/busy_until/last_arrive
        let old_epoch = port.epoch();
        port.set_down(true);
        assert_ne!(port.epoch(), old_epoch);
        assert_eq!(port.backlog_bytes_at(MonoTime(0)), 0);
        let mut p5 = pkt(100, 0, true);
        assert_eq!(port.enqueue(&mut p5, MonoTime(250), &bcast(), ROUTER, &mut id), EnqueueOutcome::Drop(DropReason::Down));
        assert_eq!(port.stats.drop_down, 1);

        port.set_down(false);
        let mut p6 = pkt(100, 0, true);
        let (d6, ep6) = match port.enqueue(&mut p6, MonoTime(260), &bcast(), ROUTER, &mut id) {
            EnqueueOutcome::Deliver { arrive, epoch, .. } => (arrive, epoch),
            _ => unreachable!(),
        };
        assert_eq!(ep6, port.epoch());
        assert_eq!(d6, MonoTime(360)); // busy_until was cleared on down, so starts at t=260
    }

    #[test]
    fn determinism_unaffected_by_backlog_queries_and_reset_stats() {
        let mut cfg = default_cfg();
        cfg.bw_bps = Some(10_000_000);
        cfg.buffer_bytes = 4_000;
        cfg.ecn_k_bytes = Some(1_500);
        cfg.jitter_mean_ns = 1_000_000;
        cfg.jitter_corr = 0.6;
        cfg.loss = LossModel::GilbertElliott { p_bad: 0.1, p_good: 0.3, loss_bad: 0.8, loss_good: 0.02 };

        let mut a = new_port("a->b", 42, 0, cfg.clone());
        let mut b = new_port("a->b", 42, 0, cfg);
        let mut id_a = 0;
        let mut id_b = 0;

        for i in 0..500u64 {
            let t = MonoTime(i * 400_000);
            let mut pa = pkt(1000, 0b001010_10, true);
            let mut pb = pa.clone();
            let oa = a.enqueue(&mut pa, t, &bcast(), ROUTER, &mut id_a);
            if i % 7 == 0 {
                let _ = b.backlog_bytes_at(t);
            }
            if i % 23 == 0 {
                b.reset_stats();
            }
            let ob = b.enqueue(&mut pb, t, &bcast(), ROUTER, &mut id_b);
            assert_eq!(oa, ob);
            assert_eq!(pa, pb);
        }
    }

    #[test]
    fn ecn_thresholds_and_codepoints() {
        let mut cfg = default_cfg();
        cfg.framing = Framing::None;
        cfg.bw_bps = Some(8_000_000_000); // 1 B/ns
        cfg.buffer_bytes = 200;
        cfg.ecn_k_bytes = Some(100);
        let mut port = new_port("a->b", 0, 0, cfg);
        let mut id = 0;

        // First packet: backlog = 0 <= 100 -> not marked
        let mut p1 = pkt(100, 0b101010_10, true);
        assert!(matches!(port.enqueue(&mut p1, MonoTime(0), &bcast(), ROUTER, &mut id), EnqueueOutcome::Deliver { .. }));
        assert_eq!(p1[1] & 0b11, 0b10);

        // Second packet: backlog = 100 == k (NOT > k!) -> not marked
        let mut p2 = pkt(100, 0b101010_10, true);
        assert!(matches!(port.enqueue(&mut p2, MonoTime(0), &bcast(), ROUTER, &mut id), EnqueueOutcome::Deliver { .. }));
        assert_eq!(p2[1] & 0b11, 0b10);
        assert_eq!(port.stats.ecn_marked, 0);

        // Reset at t=1000ns: queue 101B first so backlog > k (101 > 100), then 50B packet gets marked.
        let mut p3 = pkt(101, 0, true);
        assert!(matches!(port.enqueue(&mut p3, MonoTime(1000), &bcast(), ROUTER, &mut id), EnqueueOutcome::Deliver { .. }));
        // Not-ECT (0b00) when backlog=101 > 100 -> untouched
        let mut p_not_ect = pkt(20, 0b101010_00, true);
        assert!(matches!(port.enqueue(&mut p_not_ect, MonoTime(1000), &bcast(), ROUTER, &mut id), EnqueueOutcome::Deliver { .. }));
        assert_eq!(p_not_ect[1], 0b101010_00);
        // ECT(1) (0b01) -> CE (0b11), DSCP preserved, valid checksum
        let mut p_ect1 = pkt(20, 0b101010_01, true);
        assert!(matches!(port.enqueue(&mut p_ect1, MonoTime(1000), &bcast(), ROUTER, &mut id), EnqueueOutcome::Deliver { .. }));
        assert_eq!(p_ect1[1], 0b101010_11);
        assert_eq!(checksum(&p_ect1[..20]), 0);
        // Already-CE (0b11) -> not recounted
        let mut p_ce = pkt(20, 0b101010_11, true);
        assert!(matches!(port.enqueue(&mut p_ce, MonoTime(1000), &bcast(), ROUTER, &mut id), EnqueueOutcome::Deliver { .. }));
        assert_eq!(port.stats.ecn_marked, 1);

        // k == buffer boundary: nothing can have backlog > buffer without tail-dropping
        let mut cfg_eq = default_cfg();
        cfg_eq.framing = Framing::None;
        cfg_eq.buffer_bytes = 200;
        cfg_eq.ecn_k_bytes = Some(200);
        let mut port_eq = new_port("a->b", 0, 0, cfg_eq);
        for _ in 0..5 {
            let mut p = pkt(50, 0b000000_10, true);
            let _ = port_eq.enqueue(&mut p, MonoTime(0), &bcast(), ROUTER, &mut id);
        }
        assert_eq!(port_eq.stats.ecn_marked, 0);
        assert_eq!(port_eq.stats.drop_queue, 1);
    }

    #[test]
    fn mtu_and_frag_handling_on_port() {
        let mut cfg = default_cfg();
        cfg.mtu = 1200;
        let mut port = new_port("a->b", 0, 0, cfg.clone());
        let mut id = 0;

        let mut big_df = pkt(1300, 0, true);
        assert!(matches!(port.enqueue(&mut big_df, MonoTime(0), &bcast(), ROUTER, &mut id), EnqueueOutcome::IcmpError(_)));
        assert_eq!(port.stats.drop_mtu, 1);
        assert_eq!(port.stats.icmp_generated, 1);

        let mut big_nodf = pkt(1300, 0, false);
        assert_eq!(port.enqueue(&mut big_nodf, MonoTime(0), &bcast(), ROUTER, &mut id), EnqueueOutcome::Drop(DropReason::Frag));
        assert_eq!(port.stats.drop_frag, 1);

        cfg.blackhole = true;
        let mut bh_port = new_port("a->b", 0, 0, cfg);
        let mut big_bh = pkt(1300, 0, true);
        assert_eq!(bh_port.enqueue(&mut big_bh, MonoTime(0), &bcast(), ROUTER, &mut id), EnqueueOutcome::Drop(DropReason::Mtu));
        assert_eq!(bh_port.stats.drop_mtu, 1);
        assert_eq!(bh_port.stats.icmp_generated, 0);
    }

    #[test]
    fn loss_models_100k_and_capacity_and_rng_isolation() {
        // 1. Bernoulli 5% over 100k draws
        let mut cfg = default_cfg();
        cfg.bw_bps = None;
        cfg.loss = LossModel::Bernoulli(0.05);
        let mut p_bern = new_port("a->b", 123, 0, cfg);
        let mut id = 0;
        let mut drops = 0u64;
        for i in 0..100_000u64 {
            let mut pk = pkt(64, 0, true);
            if matches!(p_bern.enqueue(&mut pk, MonoTime(i * 1000), &bcast(), ROUTER, &mut id), EnqueueOutcome::Drop(DropReason::Loss)) {
                drops += 1;
            }
        }
        let rate = drops as f64 / 100_000.0;
        assert!((rate - 0.05).abs() < 0.005, "bernoulli rate {rate}");

        // 2. Gilbert-Elliott (p_bad=0.02, p_good=0.20, loss_bad=1.0, loss_good=0.0)
        // Steady-state loss = 0.02 / 0.22 = 0.0909, mean burst run = 5.0
        let mut cfg_ge = default_cfg();
        cfg_ge.bw_bps = None;
        cfg_ge.loss = LossModel::GilbertElliott { p_bad: 0.02, p_good: 0.20, loss_bad: 1.0, loss_good: 0.0 };
        let mut p_ge = new_port("a->b", 999, 0, cfg_ge);
        let mut drops = 0u64;
        let mut runs = Vec::new();
        let mut cur_run = 0u64;
        for i in 0..100_000u64 {
            let mut pk = pkt(64, 0, true);
            if matches!(p_ge.enqueue(&mut pk, MonoTime(i * 1000), &bcast(), ROUTER, &mut id), EnqueueOutcome::Drop(DropReason::Loss)) {
                drops += 1;
                cur_run += 1;
            } else if cur_run > 0 {
                runs.push(cur_run);
                cur_run = 0;
            }
        }
        if cur_run > 0 {
            runs.push(cur_run);
        }
        let ge_rate = drops as f64 / 100_000.0;
        let mean_run = runs.iter().sum::<u64>() as f64 / runs.len() as f64;
        assert!((ge_rate - (0.02 / 0.22)).abs() < 0.01, "ge rate {ge_rate}");
        assert!((mean_run - 5.0).abs() < 0.5, "ge mean run {mean_run}");

        // 3. Lost packet still consumes capacity, and does NOT advance last_arrive
        let mut cfg_cap = default_cfg();
        cfg_cap.framing = Framing::None;
        cfg_cap.bw_bps = Some(8_000_000_000); // 1 B/ns
        cfg_cap.jitter_mean_ns = 10_000;
        cfg_cap.loss = LossModel::Bernoulli(1.0);
        let mut p_cap = new_port("a->b", 7, 0, cfg_cap);
        let mut pk1 = pkt(100, 0, true);
        assert_eq!(p_cap.enqueue(&mut pk1, MonoTime(0), &bcast(), ROUTER, &mut id), EnqueueOutcome::Drop(DropReason::Loss));
        assert_eq!(p_cap.busy_until, MonoTime(100));
        assert_eq!(p_cap.backlog_bytes_at(MonoTime(0)), 100);
        assert_eq!(p_cap.stats.serialized_wire_bytes, 100);
        assert_eq!(p_cap.last_arrive, MonoTime(0));
        p_cap.cfg.loss = LossModel::None;
        let mut pk2 = pkt(100, 0, true);
        if let EnqueueOutcome::Deliver { arrive, .. } = p_cap.enqueue(&mut pk2, MonoTime(0), &bcast(), ROUTER, &mut id) {
            assert!(arrive >= MonoTime(200));
        } else {
            panic!("expected Deliver");
        }

        // 4. Per-port RNG isolation
        let mut cfg_iso = default_cfg();
        cfg_iso.loss = LossModel::Bernoulli(0.5);
        let mut port0 = new_port("a->b", 77, 0, cfg_iso.clone());
        let mut port1_a = new_port("b->a", 77, 1, cfg_iso.clone());
        let port1_b = new_port("b->a", 77, 1, cfg_iso);
        for i in 0..1000u64 {
            let mut pk = pkt(64, 0, true);
            let _ = port0.enqueue(&mut pk, MonoTime(i * 1000), &bcast(), ROUTER, &mut id);
        }
        let mut port1_b = port1_b;
        for i in 0..100u64 {
            let mut pa = pkt(64, 0, true);
            let mut pb = pkt(64, 0, true);
            assert_eq!(
                port1_a.enqueue(&mut pa, MonoTime(i * 1000), &bcast(), ROUTER, &mut id),
                port1_b.enqueue(&mut pb, MonoTime(i * 1000), &bcast(), ROUTER, &mut id),
            );
        }
    }

    #[test]
    fn jitter_distributions_autocorr_and_fifo_clamp() {
        let mu = 1_000_000.0; // 1 ms
        let n = 50_000;

        for (dist, exp_p50, exp_p90, exp_p99) in [
            (JitterDist::Uniform, mu, 1.8 * mu, 1.98 * mu),
            (JitterDist::Exp, mu * 2.0f64.ln(), mu * 10.0f64.ln(), mu * 100.0f64.ln()),
            (
                JitterDist::Pareto,
                2.0 * mu * (2.0f64.powf(1.0 / 3.0) - 1.0),
                2.0 * mu * (10.0f64.powf(1.0 / 3.0) - 1.0),
                2.0 * mu * (100.0f64.powf(1.0 / 3.0) - 1.0),
            ),
        ] {
            let mut cfg = default_cfg();
            cfg.jitter_mean_ns = mu as u64;
            cfg.jitter_dist = dist;
            cfg.jitter_corr = 0.0;
            let mut port = new_port("a->b", 55, 0, cfg);
            let mut vals = Vec::with_capacity(n);
            for _ in 0..n {
                vals.push(port.sample_jitter_ns() as f64);
            }
            let mean = vals.iter().sum::<f64>() / n as f64;
            vals.sort_by(|a, b| a.total_cmp(b));
            let p50 = vals[n * 50 / 100];
            let p90 = vals[n * 90 / 100];
            let p99 = vals[n * 99 / 100];
            assert!((mean - mu).abs() / mu < 0.04, "{dist:?} mean {mean} vs {mu}");
            assert!((p50 - exp_p50).abs() / exp_p50 < 0.05, "{dist:?} p50 {p50} vs {exp_p50}");
            assert!((p90 - exp_p90).abs() / exp_p90 < 0.05, "{dist:?} p90 {p90} vs {exp_p90}");
            assert!((p99 - exp_p99).abs() / exp_p99 < 0.08, "{dist:?} p99 {p99} vs {exp_p99}");
        }

        // Correlated jitter lag-1 autocorrelation at corr = 0.7
        let mut cfg_corr = default_cfg();
        cfg_corr.jitter_mean_ns = mu as u64;
        cfg_corr.jitter_dist = JitterDist::Exp;
        cfg_corr.jitter_corr = 0.7;
        let mut port_c = new_port("a->b", 88, 0, cfg_corr);
        let samples: Vec<f64> = (0..n).map(|_| port_c.sample_jitter_ns() as f64).collect();
        let mean = samples.iter().sum::<f64>() / n as f64;
        let mut num = 0.0;
        let mut den = 0.0;
        for i in 0..(n - 1) {
            num += (samples[i] - mean) * (samples[i + 1] - mean);
            den += (samples[i] - mean) * (samples[i] - mean);
        }
        let lag1 = num / den;
        assert!(lag1 > 0.55 && lag1 < 0.80, "lag1 autocorr {lag1}");

        // FIFO clamping under heavy bursty jitter
        let mut cfg_fifo = default_cfg();
        cfg_fifo.bw_bps = None;
        cfg_fifo.jitter_mean_ns = 10_000_000;
        cfg_fifo.jitter_dist = JitterDist::Exp;
        let mut port_f = new_port("a->b", 99, 0, cfg_fifo);
        let mut id = 0;
        let mut prev_arrive = MonoTime(0);
        for i in 0..500u64 {
            let mut pk = pkt(64, 0, true);
            if let EnqueueOutcome::Deliver { arrive, .. } =
                port_f.enqueue(&mut pk, MonoTime(i * 100_000), &bcast(), ROUTER, &mut id)
            {
                assert!(arrive >= prev_arrive, "FIFO violated: {arrive:?} < {prev_arrive:?}");
                prev_arrive = arrive;
            }
        }
        assert!(port_f.stats.jitter_clamped > 0);
    }

    #[test]
    fn fwd_delay_added_before_fifo_clamp() {
        let mut cfg = default_cfg();
        cfg.bw_bps = None;
        cfg.delay_ns = 1_000;
        cfg.fwd_delay_ns = 5_000;
        cfg.jitter_mean_ns = 20_000;
        cfg.jitter_dist = JitterDist::Exp;
        let mut port = new_port("a->r1", 11, 0, cfg);
        let mut id = 0;
        let b = bcast();
        let mut prev = MonoTime(0);
        for i in 0..50u64 {
            let mut pk = pkt(64, 0, true);
            let t = MonoTime(i * 1_000);
            if let EnqueueOutcome::Deliver { arrive, .. } = port.enqueue(&mut pk, t, &b, ROUTER, &mut id) {
                assert!(arrive.0 >= t.0 + 1_000 + 5_000);
                assert!(arrive >= prev);
                prev = arrive;
            }
        }
    }

    #[test]
    fn corrupt_flips_payload_only_and_guards_empty_payload() {
        let mut cfg = default_cfg();
        cfg.bw_bps = None;
        cfg.corrupt_p = 1.0;
        let mut port = new_port("a->b", 42, 0, cfg);
        let mut id = 0;

        // 0-byte IPv4 payload (20B header only): guarded against % 0, untouched & not counted
        let orig_empty = pkt(20, 0, true);
        let mut empty = orig_empty.clone();
        assert!(matches!(
            port.enqueue(&mut empty, MonoTime(0), &bcast(), ROUTER, &mut id),
            EnqueueOutcome::Deliver { .. }
        ));
        assert_eq!(empty, orig_empty);
        assert_eq!(port.stats.corrupted, 0);

        // Non-empty payload: IPv4 header checksum stays 0, header untouched, exactly 1 bit in payload flipped
        for i in 0..50u64 {
            let orig = pkt(64, 0, true);
            let mut p = orig.clone();
            assert!(matches!(
                port.enqueue(&mut p, MonoTime(i * 1000), &bcast(), ROUTER, &mut id),
                EnqueueOutcome::Deliver { .. }
            ));
            assert_eq!(checksum(&p[..20]), 0);
            assert_eq!(&p[..20], &orig[..20]);
            let bit_diffs: u32 = p[20..]
                .iter()
                .zip(&orig[20..])
                .map(|(a, b)| (a ^ b).count_ones())
                .sum();
            assert_eq!(bit_diffs, 1);
        }
        assert_eq!(port.stats.corrupted, 50);
    }

    #[test]
    fn duplicate_capacity_queue_slot_and_no_recursion() {
        // 1 remaining queue slot: original delivers, copy hits drop_queue
        let mut cfg = default_cfg();
        cfg.framing = Framing::None;
        cfg.bw_bps = Some(8_000_000_000); // 1 B/ns
        cfg.buffer_bytes = 100;
        cfg.duplicate_p = 1.0;
        let mut port = new_port("a->b", 1, 0, cfg);
        let mut id = 0;
        let mut p = pkt(100, 0, true);
        match port.enqueue(&mut p, MonoTime(0), &bcast(), ROUTER, &mut id) {
            EnqueueOutcome::Deliver { arrive, dup, .. } => {
                assert_eq!(arrive, MonoTime(100));
                assert!(dup.is_none());
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(port.stats.serialized_pkts, 1);
        assert_eq!(port.stats.duplicated, 1);
        assert_eq!(port.stats.drop_queue, 1);

        // Normal case with room for both: serialized_pkts == 2, duplicated == 1, no recursion
        let mut cfg2 = default_cfg();
        cfg2.framing = Framing::None;
        cfg2.bw_bps = Some(8_000_000_000);
        cfg2.buffer_bytes = 1000;
        cfg2.duplicate_p = 1.0;
        cfg2.corrupt_p = 1.0; // copy is cloned pre-corrupt and passes enqueue_one independently
        let mut port2 = new_port("a->b", 2, 0, cfg2);
        let mut p2 = pkt(100, 0, true);
        match port2.enqueue(&mut p2, MonoTime(0), &bcast(), ROUTER, &mut id) {
            EnqueueOutcome::Deliver { arrive, dup: Some((a2, copy)), .. } => {
                assert_eq!(arrive, MonoTime(100));
                assert_eq!(a2, MonoTime(200));
                assert_eq!(copy.len(), 100);
                assert_eq!(checksum(&copy[..20]), 0);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(port2.stats.serialized_pkts, 2);
        assert_eq!(port2.stats.duplicated, 1);
        assert_eq!(port2.stats.corrupted, 2);
    }

    #[test]
    fn reorder_overtakes_without_clamping_last_arrive() {
        let mut cfg = default_cfg();
        cfg.bw_bps = None;
        cfg.delay_ns = 1_000;
        cfg.reorder_p = 1.0;
        cfg.reorder_delay_ns = 50_000;
        let mut port = new_port("a->b", 5, 0, cfg.clone());
        let mut id = 0;

        // First packet is reordered -> arrives at 51_000ns, does NOT advance last_arrive
        let mut p1 = pkt(64, 0, true);
        let a1 = match port.enqueue(&mut p1, MonoTime(0), &bcast(), ROUTER, &mut id) {
            EnqueueOutcome::Deliver { arrive, .. } => arrive,
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(a1, MonoTime(51_000));
        assert_eq!(port.stats.reordered, 1);
        assert_eq!(port.last_arrive, MonoTime(0));

        // Disable reorder; second packet sent at 100ns overtakes p1 (arrives at 1_100ns < 51_000ns)
        let mut cfg2 = cfg;
        cfg2.reorder_p = 0.0;
        port.apply_effective(cfg2, false);
        let mut p2 = pkt(64, 0, true);
        let a2 = match port.enqueue(&mut p2, MonoTime(100), &bcast(), ROUTER, &mut id) {
            EnqueueOutcome::Deliver { arrive, .. } => arrive,
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(a2, MonoTime(1_100));
        assert!(a2 < a1);
        assert_eq!(port.last_arrive, MonoTime(1_100));
    }

    #[test]
    fn loss_composition_bernoulli_plus_ge_and_unrelated_state_preservation() {
        let mut base = default_cfg();
        base.bw_bps = Some(8_000_000_000); // 1 B/ns
        base.framing = Framing::None;
        base.jitter_mean_ns = 10_000;
        base.jitter_corr = 0.5;
        base.loss = LossModel::GilbertElliott {
            p_bad: 0.25,
            p_good: 0.25,
            loss_bad: 0.5,
            loss_good: 0.1,
        };

        let mut p_ref = new_port("a->b", 77, 0, base.clone());
        let mut p_mut = new_port("a->b", 77, 0, base.clone());
        let mut id = 0;

        // Drive both into a correlated jitter + GE state
        for i in 0..50u64 {
            let t = MonoTime(i * 100);
            let mut pa = pkt(100, 0, true);
            let mut pb = pkt(100, 0, true);
            let _ = p_ref.enqueue(&mut pa, t, &bcast(), ROUTER, &mut id);
            let _ = p_mut.enqueue(&mut pb, t, &bcast(), ROUTER, &mut id);
        }
        assert!(p_mut.jitter_z.is_some());

        // GE-to-GE update preserves ge_bad, jitter_z, rng, and queued depart times
        let saved_ge_bad = p_mut.ge_bad;
        let saved_z = p_mut.jitter_z;
        let saved_departs: Vec<MonoTime> = p_mut.backlog.iter().map(|b| b.depart).collect();
        let mut ge2 = base.clone();
        ge2.delay_ns = 5_000;
        ge2.mtu = 1400;
        ge2.blackhole = true;
        ge2.loss = LossModel::GilbertElliott {
            p_bad: 0.3,
            p_good: 0.2,
            loss_bad: 0.6,
            loss_good: 0.2,
        };
        assert!(!p_mut.apply_effective(ge2, false));
        assert_eq!(p_mut.ge_bad, saved_ge_bad);
        assert_eq!(p_mut.jitter_z, saved_z);
        assert_eq!(p_mut.backlog.iter().map(|b| b.depart).collect::<Vec<_>>(), saved_departs);

        // Switching GE -> Bernoulli resets ge_bad = false; Bernoulli -> Bernoulli preserves jitter_z
        let mut bern = base.clone();
        bern.loss = LossModel::Bernoulli(0.1);
        p_mut.ge_bad = true;
        assert!(!p_mut.apply_effective(bern, false));
        assert!(!p_mut.ge_bad);
        assert_eq!(p_mut.jitter_z, saved_z);

        // Setting jitter_mean_ns == 0 clears jitter_z
        let mut no_j = base.clone();
        no_j.jitter_mean_ns = 0;
        assert!(!p_mut.apply_effective(no_j, false));
        assert!(p_mut.jitter_z.is_none());

        // Restoring exact base_cfg works cleanly
        assert!(!p_mut.apply_effective(p_mut.base_cfg().clone(), false));
        assert_eq!(p_mut.cfg(), p_mut.base_cfg());
    }

    #[test]
    fn busy_ns_at_tracks_bursts_throttle_down_and_reset_rebase() {
        let mut cfg = default_cfg();
        cfg.framing = Framing::None;
        cfg.bw_bps = Some(8_000_000_000); // 1 B/ns -> 100 B = 100 ns
        cfg.buffer_bytes = 10_000;
        let mut port = new_port("a->b", 0, 0, cfg);
        let mut id = 0;

        assert_eq!(port.busy_ns_at(MonoTime(0)), 0);
        assert_eq!(port.backlog_bytes_at(MonoTime(0)), 0);

        // Enqueue 2x 100B at t=100 -> busy [100, 300)
        for _ in 0..2 {
            let mut p = pkt(100, 0, true);
            assert!(matches!(port.enqueue(&mut p, MonoTime(100), &bcast(), ROUTER, &mut id), EnqueueOutcome::Deliver { .. }));
        }
        assert_eq!(port.backlog_bytes_at(MonoTime(99)), 200);
        assert_eq!(port.backlog_bytes_at(MonoTime(100)), 200);
        assert_eq!(port.backlog_bytes_at(MonoTime(200)), 100);
        assert_eq!(port.backlog_bytes_at(MonoTime(300)), 0);

        assert_eq!(port.busy_ns_at(MonoTime(100)), 0);
        assert_eq!(port.busy_ns_at(MonoTime(200)), 100);
        assert_eq!(port.busy_ns_at(MonoTime(300)), 200);
        assert_eq!(port.busy_ns_at(MonoTime(500)), 200); // idle after 300

        // Mid-interval throttle at t=250 (0.5 B/ns = 4Gbps): queued 100B takes 200ns -> [300, 500)
        port.set_bw(Some(4_000_000_000));
        let mut p3 = pkt(100, 0, true);
        assert!(matches!(port.enqueue(&mut p3, MonoTime(250), &bcast(), ROUTER, &mut id), EnqueueOutcome::Deliver { .. }));
        assert_eq!(port.busy_ns_at(MonoTime(250)), 150);
        assert_eq!(port.busy_ns_at(MonoTime(400)), 300);
        assert_eq!(port.busy_ns_at(MonoTime(500)), 400);

        // reset_stats_at(350) mid-burst: busy_ns_at(350) == 0, remaining tail [350, 500) = 150ns
        port.reset_stats_at(MonoTime(350));
        assert_eq!(port.busy_ns_at(MonoTime(350)), 0);
        assert_eq!(port.busy_ns_at(MonoTime(400)), 50);
        assert_eq!(port.busy_ns_at(MonoTime(500)), 150);

        // set_down_at(true, 420) mid-burst clamps busy_ns_at at 70ns without jumping or regressing
        port.set_down_at(true, MonoTime(420));
        assert_eq!(port.busy_ns_at(MonoTime(420)), 70);
        assert_eq!(port.busy_ns_at(MonoTime(600)), 70);
        assert_eq!(port.backlog_bytes_at(MonoTime(420)), 0);
    }

    #[test]
    fn sub_ns_shaper_remainder_and_wire_rate_departures() {
        // Above 672 Gbps (1 Tbps, 84 B = 0.672 ns), sub-ns remainder must accumulate rather than reset!
        let mut cfg = default_cfg();
        cfg.framing = Framing::Ethernet;
        cfg.bw_bps = Some(1_000_000_000_000); // 1 Tbps
        cfg.buffer_bytes = 10_000_000;
        let mut port = new_port("a->b", 0, 0, cfg);
        let mut id = 0;
        let mut last_arrive = MonoTime(0);
        for _ in 0..10_000 {
            let mut p = pkt(46, 0, true); // 46+38 = 84 B wire
            match port.enqueue(&mut p, MonoTime(1_000), &bcast(), ROUTER, &mut id) {
                EnqueueOutcome::Deliver { arrive, .. } => last_arrive = arrive,
                other => panic!("unexpected {other:?}"),
            }
        }
        // 10_000 * 84 B * 8 bits / 1 Tbps = 6720 ns -> arrives around 1000 + 6720 = 7720 ns.
        assert_eq!(last_arrive.0, 1_000 + 6_720);

        // serialized_wire_bytes_at tracks departed wire bytes, never bursting above link bandwidth.
        let mut cfg2 = default_cfg();
        cfg2.framing = Framing::None;
        cfg2.bw_bps = Some(8_000_000_000); // 1 B/ns
        cfg2.buffer_bytes = 10_000;
        let mut p2 = new_port("a->b", 0, 0, cfg2);
        for _ in 0..10 {
            let mut pk = pkt(100, 0, true);
            assert!(matches!(p2.enqueue(&mut pk, MonoTime(100), &bcast(), ROUTER, &mut id), EnqueueOutcome::Deliver { .. }));
        }
        assert_eq!(p2.serialized_wire_bytes_at(MonoTime(100)), 0);
        assert_eq!(p2.serialized_wire_bytes_at(MonoTime(600)), 500);
        assert_eq!(p2.serialized_wire_bytes_at(MonoTime(1100)), 1000);
    }
}
