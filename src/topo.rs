#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv4Addr;
use std::path::Path;
use std::str::FromStr;

use ipnet::Ipv4Net;
use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::{RngCore, SeedableRng};
use serde::Deserialize;
use toml::Spanned;

use crate::port::{Framing, JitterDist, LossModel, PortConfig};

pub(crate) const MAX_BW_BPS: u64 = 1_000_000_000_000;
pub(crate) const LEGACY_ROUTER_IP: [u8; 4] = [100, 64, 0, 1];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    Machine(usize),
    Switch(usize),
}

#[derive(Debug, Clone)]
pub struct NodeSpec {
    pub name: String,
    pub kind: NodeKind,
    pub ips: Vec<[u8; 4]>,
}

impl NodeSpec {
    pub fn is_switch(&self) -> bool {
        matches!(self.kind, NodeKind::Switch(_))
    }
}

#[derive(Debug, Clone)]
pub struct MachineSpec {
    pub name: String,
    pub ips: Vec<([u8; 4], u8)>,
    pub mtu: usize,
}

impl MachineSpec {
    pub fn primary_ip(&self) -> [u8; 4] {
        self.ips[0].0
    }

    pub fn has_ip(&self, ip: [u8; 4]) -> bool {
        self.ips.iter().any(|(a, _)| *a == ip)
    }
}

#[derive(Debug, Clone)]
pub struct SwitchSpec {
    pub name: String,
    pub infra_ip: [u8; 4],
    pub fwd_delay_ns: u64,
}

#[derive(Debug, Clone)]
pub struct PortSpec {
    pub id: usize,
    pub name: String,
    pub src_node: usize,
    pub dst_node: usize,
    pub cost: u32,
    pub cfg: PortConfig,
}

#[derive(Debug, Clone)]
pub struct Topology {
    pub sim: String,
    pub seed: u64,
    pub core: Option<u32>,
    pub spin_ns: u64,
    #[allow(dead_code)]
    pub reconverge_ns: u64,
    #[allow(dead_code)]
    pub gui_port: Option<u16>,
    pub dns_machine: Option<usize>,
    pub legacy_banner: bool,
    pub legacy_router_ip: [u8; 4],
    pub nodes: Vec<NodeSpec>,
    pub machines: Vec<MachineSpec>,
    pub switches: Vec<SwitchSpec>,
    pub ports: Vec<PortSpec>,
    pub link_count: usize,
    pub machine_by_name: HashMap<String, usize>,
    pub machine_out_port: Vec<Option<usize>>,
    pub broadcast_ips: HashSet<[u8; 4]>,
}

impl Topology {
    pub fn two_machine(
        sim: String,
        seed: u64,
        core: Option<u32>,
        spin_ns: u64,
        mtu: usize,
        port_cfgs: [PortConfig; 2],
    ) -> Self {
        let m0 = MachineSpec {
            name: "a".into(),
            ips: vec![([10, 0, 0, 1], 24)],
            mtu,
        };
        let m1 = MachineSpec {
            name: "b".into(),
            ips: vec![([10, 0, 0, 2], 24)],
            mtu,
        };
        let [c0, c1] = port_cfgs;
        let ports = vec![
            PortSpec { id: 0, name: "a->b".into(), src_node: 0, dst_node: 1, cost: 1, cfg: c0 },
            PortSpec { id: 1, name: "b->a".into(), src_node: 1, dst_node: 0, cost: 1, cfg: c1 },
        ];
        Topology {
            sim,
            seed,
            core,
            spin_ns,
            reconverge_ns: 50_000_000,
            gui_port: None,
            dns_machine: None,
            legacy_banner: true,
            legacy_router_ip: LEGACY_ROUTER_IP,
            nodes: vec![
                NodeSpec { name: "a".into(), kind: NodeKind::Machine(0), ips: vec![[10, 0, 0, 1]] },
                NodeSpec { name: "b".into(), kind: NodeKind::Machine(1), ips: vec![[10, 0, 0, 2]] },
            ],
            machines: vec![m0, m1],
            switches: Vec::new(),
            ports,
            link_count: 1,
            machine_by_name: HashMap::from([("a".into(), 0), ("b".into(), 1)]),
            machine_out_port: vec![Some(0), Some(1)],
            broadcast_ips: HashSet::from([[10, 0, 0, 255]]),
        }
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        let src = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::parse_str(&path.display().to_string(), &src)
    }

    pub fn parse_str(file: &str, src: &str) -> Result<Self, String> {
        let raw: TopoRaw = toml::from_str(src).map_err(|e| {
            let line = e.span().map_or(1, |s| line_at(src, s.start));
            format!("{file}:{line}: {}", e.message())
        })?;
        build_topology(file, src, raw)
    }

    pub fn hosts_for(&self, mid: usize) -> String {
        let mut out = String::from("127.0.0.1 localhost\n");
        if self.dns_machine.is_some() {
            let m = &self.machines[mid];
            for (ip, _) in &m.ips {
                out.push_str(&format!("{} {}\n", fmt_ip(*ip), m.name));
            }
        } else {
            for m in &self.machines {
                for (ip, _) in &m.ips {
                    out.push_str(&format!("{} {}\n", fmt_ip(*ip), m.name));
                }
            }
            for s in &self.switches {
                out.push_str(&format!("{} {}\n", fmt_ip(s.infra_ip), s.name));
            }
        }
        out
    }

    pub fn resolv_for(&self, _mid: usize) -> String {
        match self.dns_machine {
            Some(dns_mid) => format!("nameserver {}\n", fmt_ip(self.machines[dns_mid].primary_ip())),
            None => "# managed by netsim\n".to_string(),
        }
    }
}

// ---------------------------------------------------------------- raw TOML schema

#[derive(Deserialize)]
#[serde(untagged)]
enum Scalar {
    Str(String),
    Int(i64),
    Float(f64),
}

impl Scalar {
    fn as_str(&self) -> String {
        match self {
            Scalar::Str(s) => s.clone(),
            Scalar::Int(i) => i.to_string(),
            Scalar::Float(f) => f.to_string(),
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ScalarOrBool {
    Bool(bool),
    Str(String),
    Int(i64),
    Float(f64),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TopoRaw {
    name: Option<Spanned<String>>,
    seed: Option<Spanned<u64>>,
    core: Option<Spanned<u32>>,
    spin: Option<Spanned<Scalar>>,
    infra: Option<Spanned<String>>,
    dns: Option<Spanned<String>>,
    reconverge: Option<Spanned<Scalar>>,
    gui_port: Option<Spanned<u16>>,
    ips: Option<Spanned<String>>,
    #[serde(default)]
    profile: BTreeMap<String, Spanned<ProfileRaw>>,
    #[serde(default)]
    node: Vec<Spanned<NodeRaw>>,
    #[serde(default)]
    link: Vec<Spanned<LinkRaw>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileRaw {
    bandwidth: Option<Spanned<Scalar>>,
    latency: Option<Spanned<Scalar>>,
    jitter: Option<Spanned<Scalar>>,
    jitter_dist: Option<Spanned<String>>,
    jitter_corr: Option<Spanned<Scalar>>,
    loss: Option<Spanned<Scalar>>,
    p_bad: Option<Spanned<Scalar>>,
    p_good: Option<Spanned<Scalar>>,
    loss_bad: Option<Spanned<Scalar>>,
    loss_good: Option<Spanned<Scalar>>,
    mtu: Option<Spanned<i64>>,
    buffer: Option<Spanned<String>>,
    ecn_k: Option<Spanned<ScalarOrBool>>,
    framing: Option<Spanned<String>>,
    blackhole: Option<Spanned<bool>>,
    cost: Option<Spanned<i64>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DirOverrideRaw {
    bandwidth: Option<Spanned<Scalar>>,
    latency: Option<Spanned<Scalar>>,
    jitter: Option<Spanned<Scalar>>,
    jitter_dist: Option<Spanned<String>>,
    jitter_corr: Option<Spanned<Scalar>>,
    loss: Option<Spanned<Scalar>>,
    p_bad: Option<Spanned<Scalar>>,
    p_good: Option<Spanned<Scalar>>,
    loss_bad: Option<Spanned<Scalar>>,
    loss_good: Option<Spanned<Scalar>>,
    mtu: Option<Spanned<i64>>,
    buffer: Option<Spanned<String>>,
    ecn_k: Option<Spanned<ScalarOrBool>>,
    framing: Option<Spanned<String>>,
    blackhole: Option<Spanned<bool>>,
    cost: Option<Spanned<i64>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkRaw {
    between: Option<Spanned<Vec<Spanned<String>>>>,
    profile: Option<Spanned<String>>,
    bandwidth: Option<Spanned<Scalar>>,
    latency: Option<Spanned<Scalar>>,
    jitter: Option<Spanned<Scalar>>,
    jitter_dist: Option<Spanned<String>>,
    jitter_corr: Option<Spanned<Scalar>>,
    loss: Option<Spanned<Scalar>>,
    p_bad: Option<Spanned<Scalar>>,
    p_good: Option<Spanned<Scalar>>,
    loss_bad: Option<Spanned<Scalar>>,
    loss_good: Option<Spanned<Scalar>>,
    mtu: Option<Spanned<i64>>,
    buffer: Option<Spanned<String>>,
    ecn_k: Option<Spanned<ScalarOrBool>>,
    framing: Option<Spanned<String>>,
    blackhole: Option<Spanned<bool>>,
    cost: Option<Spanned<i64>>,
    a_to_b: Option<Spanned<DirOverrideRaw>>,
    b_to_a: Option<Spanned<DirOverrideRaw>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeRaw {
    name: Option<Spanned<String>>,
    kind: Option<Spanned<String>>,
    ip: Option<Spanned<String>>,
    ips: Option<Spanned<Vec<Spanned<String>>>>,
    subnet: Option<Spanned<String>>,
    mtu: Option<Spanned<i64>>,
    fwd_delay: Option<Spanned<Scalar>>,
}

// ---------------------------------------------------------------- layer parsing & merge

#[derive(Clone, Default)]
struct PortLayer {
    bw_bps: Option<(Option<u64>, usize)>,
    latency_ns: Option<(u64, usize)>,
    jitter_ns: Option<(u64, usize)>,
    jitter_dist: Option<(JitterDist, usize)>,
    jitter_corr: Option<(f64, usize)>,
    loss: Option<(LossModel, usize)>,
    mtu: Option<(usize, usize)>,
    buffer_bytes: Option<(u64, usize)>,
    ecn_k_bytes: Option<(Option<u64>, usize)>,
    framing: Option<(Framing, usize)>,
    blackhole: Option<(bool, usize)>,
    cost: Option<(u32, usize)>,
}

struct EffectivePort {
    cfg: PortConfig,
    cost: u32,
    ecn_k_span: Option<usize>,
    buffer_span: usize,
}

impl PortLayer {
    fn defaults() -> EffectivePort {
        EffectivePort {
            cfg: PortConfig {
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
            },
            cost: 1,
            ecn_k_span: None,
            buffer_span: 0,
        }
    }

    fn apply_to(&self, eff: &mut EffectivePort) {
        if let Some((v, _)) = self.bw_bps {
            eff.cfg.bw_bps = v;
        }
        if let Some((v, _)) = self.latency_ns {
            eff.cfg.delay_ns = v;
        }
        if let Some((v, _)) = self.jitter_ns {
            eff.cfg.jitter_mean_ns = v;
        }
        if let Some((v, _)) = self.jitter_dist {
            eff.cfg.jitter_dist = v;
        }
        if let Some((v, _)) = self.jitter_corr {
            eff.cfg.jitter_corr = v;
        }
        if let Some((v, _)) = self.loss {
            eff.cfg.loss = v;
        }
        if let Some((v, _)) = self.mtu {
            eff.cfg.mtu = v;
        }
        if let Some((v, sp)) = self.buffer_bytes {
            eff.cfg.buffer_bytes = v;
            eff.buffer_span = sp;
        }
        if let Some((v, sp)) = self.ecn_k_bytes {
            eff.cfg.ecn_k_bytes = v;
            eff.ecn_k_span = v.map(|_| sp);
        }
        if let Some((v, _)) = self.framing {
            eff.cfg.framing = v;
        }
        if let Some((v, _)) = self.blackhole {
            eff.cfg.blackhole = v;
        }
        if let Some((v, _)) = self.cost {
            eff.cost = v;
        }
    }
}

fn validate_effective(file: &str, src: &str, eff: &EffectivePort) -> Result<(), String> {
    if let Some(k) = eff.cfg.ecn_k_bytes {
        if k > eff.cfg.buffer_bytes {
            let offset = eff.ecn_k_span.unwrap_or(eff.buffer_span);
            return Err(at_err(
                file,
                src,
                offset,
                &format!("ecn_k ({k} B) must be <= buffer ({} B)", eff.cfg.buffer_bytes),
            ));
        }
    }
    Ok(())
}

struct PortFields<'a> {
    bandwidth: &'a Option<Spanned<Scalar>>,
    latency: &'a Option<Spanned<Scalar>>,
    jitter: &'a Option<Spanned<Scalar>>,
    jitter_dist: &'a Option<Spanned<String>>,
    jitter_corr: &'a Option<Spanned<Scalar>>,
    loss: &'a Option<Spanned<Scalar>>,
    p_bad: &'a Option<Spanned<Scalar>>,
    p_good: &'a Option<Spanned<Scalar>>,
    loss_bad: &'a Option<Spanned<Scalar>>,
    loss_good: &'a Option<Spanned<Scalar>>,
    mtu: &'a Option<Spanned<i64>>,
    buffer: &'a Option<Spanned<String>>,
    ecn_k: &'a Option<Spanned<ScalarOrBool>>,
    framing: &'a Option<Spanned<String>>,
    blackhole: &'a Option<Spanned<bool>>,
    cost: &'a Option<Spanned<i64>>,
}

macro_rules! as_port_fields {
    ($x:expr) => {
        PortFields {
            bandwidth: &$x.bandwidth,
            latency: &$x.latency,
            jitter: &$x.jitter,
            jitter_dist: &$x.jitter_dist,
            jitter_corr: &$x.jitter_corr,
            loss: &$x.loss,
            p_bad: &$x.p_bad,
            p_good: &$x.p_good,
            loss_bad: &$x.loss_bad,
            loss_good: &$x.loss_good,
            mtu: &$x.mtu,
            buffer: &$x.buffer,
            ecn_k: &$x.ecn_k,
            framing: &$x.framing,
            blackhole: &$x.blackhole,
            cost: &$x.cost,
        }
    };
}

fn parse_port_layer(file: &str, src: &str, f: PortFields<'_>) -> Result<PortLayer, String> {
    let mut layer = PortLayer::default();
    if let Some(sp) = f.bandwidth {
        let s = sp.get_ref().as_str();
        let bw = parse_rate(&s).map_err(|e| at_err(file, src, sp.span().start, &e))?;
        layer.bw_bps = Some((bw, sp.span().start));
    }
    if let Some(sp) = f.latency {
        let s = sp.get_ref().as_str();
        let d = parse_duration(&s).map_err(|e| at_err(file, src, sp.span().start, &e))?;
        layer.latency_ns = Some((d, sp.span().start));
    }
    if let Some(sp) = f.jitter {
        let s = sp.get_ref().as_str();
        let d = parse_duration(&s).map_err(|e| at_err(file, src, sp.span().start, &e))?;
        layer.jitter_ns = Some((d, sp.span().start));
    }
    if let Some(sp) = f.jitter_dist {
        let d = parse_jitter_dist(sp.get_ref()).map_err(|e| at_err(file, src, sp.span().start, &e))?;
        layer.jitter_dist = Some((d, sp.span().start));
    }
    if let Some(sp) = f.jitter_corr {
        let s = sp.get_ref().as_str();
        let r = parse_corr(&s).map_err(|e| at_err(file, src, sp.span().start, &e))?;
        layer.jitter_corr = Some((r, sp.span().start));
    }
    if let Some(sp) = f.mtu {
        let v = *sp.get_ref();
        if !(68..=65535).contains(&v) {
            return Err(at_err(file, src, sp.span().start, &format!("mtu must be in 68..=65535, got {v}")));
        }
        layer.mtu = Some((v as usize, sp.span().start));
    }
    if let Some(sp) = f.buffer {
        let b = parse_size(sp.get_ref()).map_err(|e| at_err(file, src, sp.span().start, &e))?;
        layer.buffer_bytes = Some((b, sp.span().start));
    }
    if let Some(sp) = f.ecn_k {
        let start = sp.span().start;
        let k = match sp.get_ref() {
            ScalarOrBool::Bool(false) | ScalarOrBool::Int(0) => None,
            ScalarOrBool::Float(x) if *x == 0.0 => None,
            ScalarOrBool::Bool(true) => {
                return Err(at_err(file, src, start, "ecn_k cannot be true; specify a size like '100KB' or false"));
            }
            ScalarOrBool::Str(s) => Some(parse_size(s).map_err(|e| at_err(file, src, start, &e))?),
            ScalarOrBool::Int(i) => {
                return Err(at_err(file, src, start, &format!("expected ecn_k size with B/KB/MB/GB or false/0, got {i}")));
            }
            ScalarOrBool::Float(x) => {
                return Err(at_err(file, src, start, &format!("expected ecn_k size with B/KB/MB/GB or false/0, got {x}")));
            }
        };
        layer.ecn_k_bytes = Some((k, start));
    }
    if let Some(sp) = f.framing {
        let fr = parse_framing(sp.get_ref()).map_err(|e| at_err(file, src, sp.span().start, &e))?;
        layer.framing = Some((fr, sp.span().start));
    }
    if let Some(sp) = f.blackhole {
        layer.blackhole = Some((*sp.get_ref(), sp.span().start));
    }
    if let Some(sp) = f.cost {
        let v = *sp.get_ref();
        if v <= 0 || v > u32::MAX as i64 {
            return Err(at_err(file, src, sp.span().start, &format!("cost must be > 0 and <= {}, got {v}", u32::MAX)));
        }
        layer.cost = Some((v as u32, sp.span().start));
    }

    // Loss layer: either explicit loss or complete GE spec (never mixed with non-zero loss).
    let ge_spans = [
        f.p_bad.as_ref().map(|s| s.span().start),
        f.p_good.as_ref().map(|s| s.span().start),
        f.loss_bad.as_ref().map(|s| s.span().start),
        f.loss_good.as_ref().map(|s| s.span().start),
    ];
    let first_ge_span = ge_spans.into_iter().flatten().next();
    let loss_parsed = match f.loss {
        Some(sp) => {
            let s = sp.get_ref().as_str();
            let p = parse_prob(&s).map_err(|e| at_err(file, src, sp.span().start, &e))?;
            Some((p, sp.span().start))
        }
        None => None,
    };
    if let Some(ge_start) = first_ge_span {
        let (Some(pb), Some(pg), Some(lb)) = (f.p_bad, f.p_good, f.loss_bad) else {
            return Err(at_err(
                file,
                src,
                ge_start,
                "p_bad, p_good, and loss_bad must all be specified together",
            ));
        };
        if let Some((p, loss_start)) = loss_parsed {
            if p > 0.0 {
                return Err(at_err(
                    file,
                    src,
                    loss_start,
                    "loss > 0 is mutually exclusive with Gilbert-Elliott (p_bad/p_good/loss_bad)",
                ));
            }
        }
        let p_bad = parse_prob(&pb.get_ref().as_str()).map_err(|e| at_err(file, src, pb.span().start, &e))?;
        let p_good = parse_prob(&pg.get_ref().as_str()).map_err(|e| at_err(file, src, pg.span().start, &e))?;
        let loss_bad = parse_prob(&lb.get_ref().as_str()).map_err(|e| at_err(file, src, lb.span().start, &e))?;
        let loss_good = match f.loss_good {
            Some(lg) => parse_prob(&lg.get_ref().as_str()).map_err(|e| at_err(file, src, lg.span().start, &e))?,
            None => 0.0,
        };
        layer.loss = Some((LossModel::GilbertElliott { p_bad, p_good, loss_bad, loss_good }, ge_start));
    } else if let Some((p, loss_start)) = loss_parsed {
        let model = if p == 0.0 { LossModel::None } else { LossModel::Bernoulli(p) };
        layer.loss = Some((model, loss_start));
    }

    Ok(layer)
}

// ---------------------------------------------------------------- topology builder

#[derive(Clone, Copy)]
enum IpMode {
    Sequential,
    Random,
}

enum PendingMachineIps {
    Explicit(Vec<([u8; 4], u8)>),
    FromSubnet(Ipv4Net),
}

struct PendingNode {
    line_start: usize,
    name: String,
    kind: PendingNodeKind,
}

enum PendingNodeKind {
    Machine {
        ips: PendingMachineIps,
        mtu: Option<usize>,
    },
    Switch {
        explicit_ip: Option<[u8; 4]>,
        fwd_delay_ns: u64,
    },
}

fn build_topology(file: &str, src: &str, raw: TopoRaw) -> Result<Topology, String> {
    let sim = match raw.name {
        Some(sp) => {
            if !valid_sim(sp.get_ref()) {
                return Err(at_err(
                    file,
                    src,
                    sp.span().start,
                    &format!("sim name must be 1..=32 chars of [A-Za-z0-9._-] (not '.' or '..'), got '{}'", sp.get_ref()),
                ));
            }
            sp.into_inner()
        }
        None => "default".to_string(),
    };
    let seed = raw.seed.map(|s| s.into_inner()).unwrap_or(0);
    let core = raw.core.map(|s| s.into_inner());
    let spin_ns = match raw.spin {
        Some(sp) => {
            let ns = parse_duration(&sp.get_ref().as_str()).map_err(|e| at_err(file, src, sp.span().start, &e))?;
            if ns > 500_000 {
                return Err(at_err(file, src, sp.span().start, "spin must be <= 500us"));
            }
            ns
        }
        None => 0,
    };
    let reconverge_ns = match raw.reconverge {
        Some(sp) => parse_duration(&sp.get_ref().as_str()).map_err(|e| at_err(file, src, sp.span().start, &e))?,
        None => 50_000_000,
    };
    let gui_port = raw.gui_port.map(|s| s.into_inner());
    let ip_mode = match raw.ips {
        Some(sp) => match sp.get_ref().as_str() {
            "sequential" => IpMode::Sequential,
            "random" => IpMode::Random,
            other => {
                return Err(at_err(
                    file,
                    src,
                    sp.span().start,
                    &format!("ips must be 'sequential' or 'random', got '{other}'"),
                ));
            }
        },
        None => IpMode::Sequential,
    };

    let infra: Ipv4Net = match raw.infra {
        Some(sp) => Ipv4Net::from_str(sp.get_ref())
            .map_err(|e| at_err(file, src, sp.span().start, &format!("invalid infra CIDR '{}': {e}", sp.get_ref())))?,
        None => Ipv4Net::from_str("100.64.0.0/16").unwrap(),
    };

    // Parse all profiles first (so unused profiles are also parsed & validated).
    let mut profiles: HashMap<String, PortLayer> = HashMap::new();
    for (pname, sp_prof) in &raw.profile {
        let layer = parse_port_layer(file, src, as_port_fields!(sp_prof.get_ref()))?;
        profiles.insert(pname.clone(), layer);
    }

    // Pass 1: parse nodes, validate names, reserve explicit IPs, collect broadcast_ips.
    let mut seen_names: HashMap<String, usize> = HashMap::new();
    let mut reserved_ips: HashMap<[u8; 4], usize> = HashMap::new();
    let mut broadcast_ips: HashSet<[u8; 4]> = HashSet::new();
    let mut pending_nodes: Vec<PendingNode> = Vec::with_capacity(raw.node.len());

    for sp_node in raw.node {
        let node_start = sp_node.span().start;
        let nr = sp_node.into_inner();
        let name_sp = nr.name.ok_or_else(|| at_err(file, src, node_start, "node is missing 'name'"))?;
        let name_start = name_sp.span().start;
        let name = name_sp.into_inner();
        if !valid_node_name(&name) {
            return Err(at_err(
                file,
                src,
                name_start,
                &format!("invalid node name '{name}' (1..=63 [A-Za-z0-9._-], no leading/trailing '.' or '-', not 'localhost')"),
            ));
        }
        let lower = name.to_ascii_lowercase();
        if let Some(&prev_start) = seen_names.get(&lower) {
            return Err(at_err(
                file,
                src,
                name_start,
                &format!("duplicate node name '{name}' (case-insensitive match with line {})", line_at(src, prev_start)),
            ));
        }
        seen_names.insert(lower, name_start);

        let kind_sp = nr.kind.ok_or_else(|| at_err(file, src, node_start, &format!("node '{name}' is missing 'kind'")))?;
        let kind_start = kind_sp.span().start;
        match kind_sp.get_ref().as_str() {
            "machine" => {
                if let Some(fd) = nr.fwd_delay {
                    return Err(at_err(file, src, fd.span().start, "fwd_delay is only valid on switches"));
                }
                if nr.ip.is_some() && nr.ips.is_some() {
                    return Err(at_err(
                        file,
                        src,
                        nr.ips.unwrap().span().start,
                        &format!("machine '{name}' cannot specify both 'ip' and 'ips'"),
                    ));
                }
                let mtu = match nr.mtu {
                    Some(m) => {
                        let v = *m.get_ref();
                        if !(68..=65535).contains(&v) {
                            return Err(at_err(file, src, m.span().start, &format!("mtu must be in 68..=65535, got {v}")));
                        }
                        Some(v as usize)
                    }
                    None => None,
                };
                let subnet = match nr.subnet {
                    Some(sp_sub) => {
                        let sub = Ipv4Net::from_str(sp_sub.get_ref()).map_err(|e| {
                            at_err(file, src, sp_sub.span().start, &format!("invalid subnet '{}': {e}", sp_sub.get_ref()))
                        })?;
                        if sub.prefix_len() == 0 {
                            return Err(at_err(file, src, sp_sub.span().start, "subnet prefix must be 1..=32"));
                        }
                        if is_all_martian_net(sub) {
                            return Err(at_err(file, src, sp_sub.span().start, &format!("martian subnet '{sub}' is not allowed")));
                        }
                        if sub.prefix_len() <= 30 {
                            broadcast_ips.insert(sub.broadcast().octets());
                        }
                        Some((sub, sp_sub.span().start))
                    }
                    None => None,
                };

                let mut raw_ip_list: Vec<(String, usize)> = Vec::new();
                if let Some(sp_ip) = nr.ip {
                    let start = sp_ip.span().start;
                    raw_ip_list.push((sp_ip.into_inner(), start));
                } else if let Some(sp_ips) = nr.ips {
                    let list_start = sp_ips.span().start;
                    let vec = sp_ips.into_inner();
                    if vec.is_empty() {
                        return Err(at_err(file, src, list_start, &format!("machine '{name}' cannot have empty 'ips'")));
                    }
                    for item in vec {
                        let start = item.span().start;
                        raw_ip_list.push((item.into_inner(), start));
                    }
                }

                let ips = if !raw_ip_list.is_empty() {
                    let mut parsed = Vec::with_capacity(raw_ip_list.len());
                    for (ip_str, ip_start) in raw_ip_list {
                        let net = Ipv4Net::from_str(&ip_str).map_err(|e| {
                            at_err(file, src, ip_start, &format!("invalid IP/prefix '{ip_str}' on machine '{name}': {e}"))
                        })?;
                        if net.prefix_len() == 0 {
                            return Err(at_err(file, src, ip_start, "prefix length must be 1..=32"));
                        }
                        if let Some((sub, _)) = subnet {
                            if !sub.contains(&net.addr()) {
                                return Err(at_err(
                                    file,
                                    src,
                                    ip_start,
                                    &format!("IP {} does not lie inside subnet {sub}", net.addr()),
                                ));
                            }
                        }
                        let octs = net.addr().octets();
                        if is_martian(octs) {
                            return Err(at_err(file, src, ip_start, &format!("martian IP {} is not allowed", net.addr())));
                        }
                        if net.prefix_len() <= 30 {
                            let u = u32::from(net.addr());
                            let net_u = u32::from(net.network());
                            let bcast_u = u32::from(net.broadcast());
                            if u == net_u || u == bcast_u {
                                return Err(at_err(
                                    file,
                                    src,
                                    ip_start,
                                    &format!("IP {} is network or broadcast address of {net}", net.addr()),
                                ));
                            }
                            broadcast_ips.insert(net.broadcast().octets());
                        }
                        if let Some(&prev) = reserved_ips.get(&octs) {
                            return Err(at_err(
                                file,
                                src,
                                ip_start,
                                &format!("duplicate IP {} (already used at line {})", net.addr(), line_at(src, prev)),
                            ));
                        }
                        reserved_ips.insert(octs, ip_start);
                        parsed.push((octs, net.prefix_len()));
                    }
                    PendingMachineIps::Explicit(parsed)
                } else if let Some((sub, _)) = subnet {
                    PendingMachineIps::FromSubnet(sub)
                } else {
                    return Err(at_err(
                        file,
                        src,
                        node_start,
                        &format!("machine '{name}' must specify 'ip', 'ips', or 'subnet'"),
                    ));
                };

                pending_nodes.push(PendingNode {
                    line_start: node_start,
                    name,
                    kind: PendingNodeKind::Machine { ips, mtu },
                });
            }
            "switch" => {
                if let Some(s) = nr.subnet {
                    return Err(at_err(file, src, s.span().start, "subnet is only valid on machines"));
                }
                if let Some(s) = nr.ips {
                    return Err(at_err(file, src, s.span().start, "ips is only valid on machines"));
                }
                if let Some(s) = nr.mtu {
                    return Err(at_err(file, src, s.span().start, "mtu is only valid on machines (set link mtu instead)"));
                }
                let fwd_delay_ns = match nr.fwd_delay {
                    Some(sp) => parse_duration(&sp.get_ref().as_str()).map_err(|e| at_err(file, src, sp.span().start, &e))?,
                    None => 1_000,
                };
                let explicit_ip = match nr.ip {
                    Some(sp) => {
                        let start = sp.span().start;
                        let ip = parse_switch_ip(sp.get_ref()).map_err(|e| at_err(file, src, start, &e))?;
                        let octs = ip.octets();
                        if is_martian(octs) {
                            return Err(at_err(file, src, start, &format!("martian IP {ip} is not allowed")));
                        }
                        if let Some(&prev) = reserved_ips.get(&octs) {
                            return Err(at_err(
                                file,
                                src,
                                start,
                                &format!("duplicate IP {ip} (already used at line {})", line_at(src, prev)),
                            ));
                        }
                        reserved_ips.insert(octs, start);
                        Some(octs)
                    }
                    None => None,
                };
                pending_nodes.push(PendingNode {
                    line_start: node_start,
                    name,
                    kind: PendingNodeKind::Switch { explicit_ip, fwd_delay_ns },
                });
            }
            other => {
                return Err(at_err(
                    file,
                    src,
                    kind_start,
                    &format!("node kind must be 'machine' or 'switch', got '{other}'"),
                ));
            }
        }
    }

    // Check Pass 1 reserved IPs against all collected subnet-directed broadcast IPs.
    for (&ip, &ip_start) in &reserved_ips {
        if broadcast_ips.contains(&ip) {
            return Err(at_err(
                file,
                src,
                ip_start,
                &format!("IP {} collides with a configured subnet broadcast address", fmt_ip(ip)),
            ));
        }
    }

    // Pass 2: auto-allocate switch infra IPs and machine subnet IPs in stable declaration order.
    let mut infra_alloc = SubnetCursor::new(infra);
    let mut subnet_cursors: HashMap<(u32, u8), SubnetCursor> = HashMap::new();

    let mut nodes = Vec::with_capacity(pending_nodes.len());
    let mut machines = Vec::new();
    let mut switches = Vec::new();
    let mut node_by_name = HashMap::with_capacity(pending_nodes.len());
    let mut machine_by_name = HashMap::new();
    let mut machine_explicit_mtu: Vec<Option<usize>> = Vec::new();

    for (nid, pn) in pending_nodes.into_iter().enumerate() {
        node_by_name.insert(pn.name.clone(), nid);
        match pn.kind {
            PendingNodeKind::Switch { explicit_ip, fwd_delay_ns } => {
                let sid = switches.len();
                let infra_ip = match explicit_ip {
                    Some(ip) => ip,
                    None => infra_alloc.next_sequential(&reserved_ips, &broadcast_ips).ok_or_else(|| {
                        at_err(
                            file,
                            src,
                            pn.line_start,
                            &format!("infra pool {infra} exhausted while allocating IP for switch '{}'", pn.name),
                        )
                    })?,
                };
                if explicit_ip.is_none() {
                    reserved_ips.insert(infra_ip, pn.line_start);
                }
                switches.push(SwitchSpec {
                    name: pn.name.clone(),
                    infra_ip,
                    fwd_delay_ns,
                });
                nodes.push(NodeSpec { name: pn.name, kind: NodeKind::Switch(sid), ips: vec![infra_ip] });
            }
            PendingNodeKind::Machine { ips, mtu } => {
                let mid = machines.len();
                let resolved_ips = match ips {
                    PendingMachineIps::Explicit(v) => v,
                    PendingMachineIps::FromSubnet(sub) => {
                        let ip = match ip_mode {
                            IpMode::Sequential => {
                                let key = (u32::from(sub.network()), sub.prefix_len());
                                let cur = subnet_cursors.entry(key).or_insert_with(|| SubnetCursor::new(sub));
                                cur.next_sequential(&reserved_ips, &broadcast_ips)
                            }
                            IpMode::Random => alloc_random_host(sub, seed, nid, &reserved_ips, &broadcast_ips),
                        }
                        .ok_or_else(|| {
                            at_err(
                                file,
                                src,
                                pn.line_start,
                                &format!("subnet {sub} exhausted while allocating IP for machine '{}'", pn.name),
                            )
                        })?;
                        reserved_ips.insert(ip, pn.line_start);
                        vec![(ip, sub.prefix_len())]
                    }
                };
                machine_by_name.insert(pn.name.clone(), mid);
                machine_explicit_mtu.push(mtu);
                let plain_ips: Vec<[u8; 4]> = resolved_ips.iter().map(|(ip, _)| *ip).collect();
                machines.push(MachineSpec {
                    name: pn.name.clone(),
                    ips: resolved_ips,
                    mtu: mtu.unwrap_or(1500),
                });
                nodes.push(NodeSpec { name: pn.name, kind: NodeKind::Machine(mid), ips: plain_ips });
            }
        }
    }

    // Validate `dns` target if set.
    let dns_machine = match raw.dns {
        Some(sp_dns) => {
            let start = sp_dns.span().start;
            let target = sp_dns.get_ref();
            let Some(&nid) = node_by_name.get(target) else {
                return Err(at_err(file, src, start, &format!("dns target '{target}' does not exist")));
            };
            match nodes[nid].kind {
                NodeKind::Machine(mid) => {
                    if machines[mid].ips.is_empty() {
                        return Err(at_err(file, src, start, &format!("dns machine '{target}' has no IPs")));
                    }
                    Some(mid)
                }
                NodeKind::Switch(_) => {
                    return Err(at_err(file, src, start, &format!("dns target '{target}' must be a machine, not a switch")));
                }
            }
        }
        None => None,
    };

    // Parse links, compute effective configs, enforce <=1 link per machine, parallel link naming.
    let mut pair_totals: HashMap<(usize, usize), usize> = HashMap::new();
    struct ResolvedLink {
        a_node: usize,
        b_node: usize,
        eff_ab: EffectivePort,
        eff_ba: EffectivePort,
        line_start: usize,
    }
    let mut resolved_links: Vec<ResolvedLink> = Vec::with_capacity(raw.link.len());
    let mut machine_link_count = vec![0usize; machines.len()];
    let mut used_profiles: HashSet<String> = HashSet::new();

    for sp_link in raw.link {
        let link_start = sp_link.span().start;
        let lr = sp_link.into_inner();
        let between_sp = lr.between.ok_or_else(|| at_err(file, src, link_start, "link is missing 'between'"))?;
        let between_start = between_sp.span().start;
        let ends = between_sp.into_inner();
        if ends.len() != 2 {
            return Err(at_err(file, src, between_start, "link 'between' must have exactly 2 node names"));
        }
        let a_name = ends[0].get_ref();
        let b_name = ends[1].get_ref();
        let a_node = *node_by_name.get(a_name).ok_or_else(|| {
            at_err(file, src, ends[0].span().start, &format!("unknown node '{a_name}' in link"))
        })?;
        let b_node = *node_by_name.get(b_name).ok_or_else(|| {
            at_err(file, src, ends[1].span().start, &format!("unknown node '{b_name}' in link"))
        })?;
        if a_node == b_node {
            return Err(at_err(file, src, between_start, &format!("self-link on '{a_name}' is not allowed")));
        }
        for (nid, sp_end) in [(a_node, &ends[0]), (b_node, &ends[1])] {
            if let NodeKind::Machine(mid) = nodes[nid].kind {
                machine_link_count[mid] += 1;
                if machine_link_count[mid] > 1 {
                    return Err(at_err(
                        file,
                        src,
                        sp_end.span().start,
                        &format!("machine '{}' cannot have more than 1 link", nodes[nid].name),
                    ));
                }
            }
        }

        let prof_layer = match lr.profile {
            Some(ref sp_p) => {
                let pname = sp_p.get_ref();
                let pl = profiles.get(pname).ok_or_else(|| {
                    at_err(file, src, sp_p.span().start, &format!("unknown profile '{pname}'"))
                })?;
                used_profiles.insert(pname.clone());
                Some(pl)
            }
            None => None,
        };
        let link_layer = parse_port_layer(file, src, as_port_fields!(lr))?;
        let ab_layer = match lr.a_to_b {
            Some(ref sp) => Some(parse_port_layer(file, src, as_port_fields!(sp.get_ref()))?),
            None => None,
        };
        let ba_layer = match lr.b_to_a {
            Some(ref sp) => Some(parse_port_layer(file, src, as_port_fields!(sp.get_ref()))?),
            None => None,
        };

        let mut base = PortLayer::defaults();
        if let Some(pl) = prof_layer {
            pl.apply_to(&mut base);
        }
        link_layer.apply_to(&mut base);

        let mut eff_ab = EffectivePort {
            cfg: base.cfg.clone(),
            cost: base.cost,
            ecn_k_span: base.ecn_k_span,
            buffer_span: base.buffer_span,
        };
        if let Some(ref ab) = ab_layer {
            ab.apply_to(&mut eff_ab);
        }
        if let NodeKind::Switch(sid) = nodes[b_node].kind {
            eff_ab.cfg.fwd_delay_ns = switches[sid].fwd_delay_ns;
        }
        validate_effective(file, src, &eff_ab)?;

        let mut eff_ba = base;
        if let Some(ref ba) = ba_layer {
            ba.apply_to(&mut eff_ba);
        }
        if let NodeKind::Switch(sid) = nodes[a_node].kind {
            eff_ba.cfg.fwd_delay_ns = switches[sid].fwd_delay_ns;
        }
        validate_effective(file, src, &eff_ba)?;

        let pair = (a_node.min(b_node), a_node.max(b_node));
        *pair_totals.entry(pair).or_insert(0) += 1;
        resolved_links.push(ResolvedLink { a_node, b_node, eff_ab, eff_ba, line_start: link_start });
    }

    // Validate unused profiles against defaults too.
    for (pname, layer) in &profiles {
        if !used_profiles.contains(pname) {
            let mut eff = PortLayer::defaults();
            layer.apply_to(&mut eff);
            validate_effective(file, src, &eff)?;
        }
    }

    // Build ports, machine_out_port, and apply machine default MTU from outgoing port.
    let mut pair_seen: HashMap<(usize, usize), usize> = HashMap::new();
    let mut ports = Vec::with_capacity(resolved_links.len() * 2);
    let link_count = resolved_links.len();
    let mut machine_out_port = vec![None; machines.len()];

    for rl in resolved_links {
        let _ = rl.line_start;
        let pair = (rl.a_node.min(rl.b_node), rl.a_node.max(rl.b_node));
        let total = pair_totals[&pair];
        let idx = *pair_seen.get(&pair).unwrap_or(&0);
        pair_seen.insert(pair, idx + 1);
        let suffix = if total > 1 { format!("#{idx}") } else { String::new() };
        let name_ab = format!("{}->{}{suffix}", nodes[rl.a_node].name, nodes[rl.b_node].name);
        let name_ba = format!("{}->{}{suffix}", nodes[rl.b_node].name, nodes[rl.a_node].name);

        let pid_ab = ports.len();
        ports.push(PortSpec {
            id: pid_ab,
            name: name_ab,
            src_node: rl.a_node,
            dst_node: rl.b_node,
            cost: rl.eff_ab.cost,
            cfg: rl.eff_ab.cfg,
        });
        let pid_ba = ports.len();
        ports.push(PortSpec {
            id: pid_ba,
            name: name_ba,
            src_node: rl.b_node,
            dst_node: rl.a_node,
            cost: rl.eff_ba.cost,
            cfg: rl.eff_ba.cfg,
        });

        if let NodeKind::Machine(mid) = nodes[rl.a_node].kind {
            machine_out_port[mid] = Some(pid_ab);
        }
        if let NodeKind::Machine(mid) = nodes[rl.b_node].kind {
            machine_out_port[mid] = Some(pid_ba);
        }
    }

    for (mid, m) in machines.iter_mut().enumerate() {
        if let Some(mtu) = machine_explicit_mtu[mid] {
            m.mtu = mtu;
        } else if let Some(pid) = machine_out_port[mid] {
            m.mtu = ports[pid].cfg.mtu;
        } else {
            m.mtu = 1500;
        }
    }

    Ok(Topology {
        sim,
        seed,
        core,
        spin_ns,
        reconverge_ns,
        gui_port,
        dns_machine,
        legacy_banner: false,
        legacy_router_ip: LEGACY_ROUTER_IP,
        nodes,
        machines,
        switches,
        ports,
        link_count,
        machine_by_name,
        machine_out_port,
        broadcast_ips,
    })
}

// ---------------------------------------------------------------- IP allocation helpers

struct SubnetCursor {
    start: u32,
    count: u64,
    next_off: u64,
}

impl SubnetCursor {
    fn new(net: Ipv4Net) -> Self {
        let n = u32::from(net.network());
        let b = u32::from(net.broadcast());
        if net.prefix_len() <= 30 {
            let start = n.saturating_add(1);
            let count = if b > start { (b - start) as u64 } else { 0 };
            SubnetCursor { start, count, next_off: 0 }
        } else {
            let count = (b as u64) - (n as u64) + 1;
            SubnetCursor { start: n, count, next_off: 0 }
        }
    }

    fn next_sequential(
        &mut self,
        reserved: &HashMap<[u8; 4], usize>,
        broadcast_ips: &HashSet<[u8; 4]>,
    ) -> Option<[u8; 4]> {
        while self.next_off < self.count {
            let ip_u32 = self.start + self.next_off as u32;
            self.next_off += 1;
            let octs = ip_u32.to_be_bytes();
            if !is_martian(octs) && !reserved.contains_key(&octs) && !broadcast_ips.contains(&octs) {
                return Some(octs);
            }
        }
        None
    }
}

fn alloc_random_host(
    net: Ipv4Net,
    sim_seed: u64,
    node_id: usize,
    reserved: &HashMap<[u8; 4], usize>,
    broadcast_ips: &HashSet<[u8; 4]>,
) -> Option<[u8; 4]> {
    let cur = SubnetCursor::new(net);
    if cur.count == 0 {
        return None;
    }
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&sim_seed.to_le_bytes());
    seed[8..16].copy_from_slice(&(node_id as u64).to_le_bytes());
    seed[16..24].copy_from_slice(b"ip_alloc");
    let mut rng = ChaCha8Rng::from_seed(seed);

    for _ in 0..4096 {
        let off = rng.next_u64() % cur.count;
        let octs = (cur.start + off as u32).to_be_bytes();
        if !is_martian(octs) && !reserved.contains_key(&octs) && !broadcast_ips.contains(&octs) {
            return Some(octs);
        }
    }
    let start_off = rng.next_u64() % cur.count;
    let max_scan = cur.count.min((reserved.len() + broadcast_ips.len() + 1024) as u64);
    for i in 0..max_scan {
        let off = (start_off + i) % cur.count;
        let octs = (cur.start + off as u32).to_be_bytes();
        if !is_martian(octs) && !reserved.contains_key(&octs) && !broadcast_ips.contains(&octs) {
            return Some(octs);
        }
    }
    None
}

fn parse_switch_ip(s: &str) -> Result<Ipv4Addr, String> {
    if let Ok(ip) = Ipv4Addr::from_str(s) {
        return Ok(ip);
    }
    if let Ok(net) = Ipv4Net::from_str(s) {
        if net.prefix_len() == 32 {
            return Ok(net.addr());
        }
        return Err(format!("switch IP '{s}' must be a bare IPv4 or /32"));
    }
    Err(format!("invalid switch IP '{s}'"))
}

fn is_martian(ip: [u8; 4]) -> bool {
    ip[0] == 0 || ip[0] == 127 || (ip[0] & 0xf0) == 0xe0 || ip == [255, 255, 255, 255]
}

fn is_all_martian_net(net: Ipv4Net) -> bool {
    let o = net.network().octets();
    let p = net.prefix_len();
    (p >= 8 && (o[0] == 0 || o[0] == 127))
        || (p >= 4 && (o[0] & 0xf0) == 0xe0)
        || (p == 32 && o == [255, 255, 255, 255])
}

fn line_at(src: &str, offset: usize) -> usize {
    1 + src[..offset.min(src.len())].bytes().filter(|&b| b == b'\n').count()
}

fn at_err(file: &str, src: &str, offset: usize, msg: &str) -> String {
    format!("{file}:{}: {msg}", line_at(src, offset))
}

// ---------------------------------------------------------------- shared parsers & validators

pub(crate) fn fmt_ip(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

pub(crate) fn valid_sim(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name != "."
        && name != ".."
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

pub(crate) fn valid_node_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name != "."
        && name != ".."
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !name.starts_with('-')
        && !name.ends_with('-')
        && !name.eq_ignore_ascii_case("localhost")
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

pub(crate) fn parse_duration(s: &str) -> Result<u64, String> {
    let (digits, mult) = if let Some(d) = s.strip_suffix("ns") {
        (d, 1)
    } else if let Some(d) = s.strip_suffix("us") {
        (d, 1_000)
    } else if let Some(d) = s.strip_suffix("ms") {
        (d, 1_000_000)
    } else if s == "0" {
        ("0", 1)
    } else if let Some(d) = s.strip_suffix('s') {
        (d, 1_000_000_000)
    } else {
        return Err(format!("expected '0' or a number with ns/us/ms/s, got '{s}'"));
    };
    let n: u64 = digits.parse().map_err(|_| format!("number out of range: '{s}'"))?;
    n.checked_mul(mult).ok_or_else(|| format!("duration overflow: '{s}'"))
}

pub(crate) fn parse_rate(s: &str) -> Result<Option<u64>, String> {
    if s == "0" {
        return Ok(None);
    }
    let (num_str, mult) = if let Some(d) = s.strip_suffix("Tbps") {
        (d, 1_000_000_000_000.0)
    } else if let Some(d) = s.strip_suffix("Gbps") {
        (d, 1_000_000_000.0)
    } else if let Some(d) = s.strip_suffix("Mbps") {
        (d, 1_000_000.0)
    } else if let Some(d) = s.strip_suffix("Kbps") {
        (d, 1_000.0)
    } else if let Some(d) = s.strip_suffix("bps") {
        (d, 1.0)
    } else {
        return Err(format!("expected '0' or a number with bps/Kbps/Mbps/Gbps/Tbps, got '{s}'"));
    };
    if num_str.is_empty()
        || num_str.trim() != num_str
        || num_str.starts_with('-')
        || num_str.starts_with('+')
    {
        return Err(format!("invalid rate '{s}'"));
    }
    let val: f64 = num_str.parse().map_err(|_| format!("invalid rate '{s}'"))?;
    if !val.is_finite() || val < 0.0 {
        return Err(format!("rate must be finite and non-negative, got '{s}'"));
    }
    if val == 0.0 {
        return Ok(None);
    }
    let scaled = val * mult;
    if !scaled.is_finite() || scaled > MAX_BW_BPS as f64 {
        return Err(format!("rate exceeds max 1Tbps or overflows: '{s}'"));
    }
    let bps = scaled.round() as u64;
    if bps == 0 {
        return Err(format!("positive rate '{s}' rounds to 0 bps"));
    }
    if bps > MAX_BW_BPS {
        return Err(format!("rate exceeds max 1Tbps: '{s}'"));
    }
    Ok(Some(bps))
}

pub(crate) fn parse_size(s: &str) -> Result<u64, String> {
    let (digits, mult) = if let Some(d) = s.strip_suffix("GB") {
        (d, 1_000_000_000u64)
    } else if let Some(d) = s.strip_suffix("MB") {
        (d, 1_000_000u64)
    } else if let Some(d) = s.strip_suffix("KB") {
        (d, 1_000u64)
    } else if let Some(d) = s.strip_suffix('B') {
        (d, 1u64)
    } else {
        return Err(format!("expected size with B/KB/MB/GB, got '{s}'"));
    };
    let n: u64 = digits.parse().map_err(|_| format!("size out of range: '{s}'"))?;
    let bytes = n.checked_mul(mult).ok_or_else(|| format!("size overflow: '{s}'"))?;
    if bytes == 0 {
        return Err(format!("size must be >= 1 byte, got '{s}'"));
    }
    Ok(bytes)
}

pub(crate) fn parse_prob(s: &str) -> Result<f64, String> {
    let (num_str, div) = if let Some(d) = s.strip_suffix('%') {
        (d, 100.0)
    } else {
        (s, 1.0)
    };
    if num_str.is_empty() || num_str.trim() != num_str {
        return Err(format!("invalid probability '{s}'"));
    }
    let raw: f64 = num_str.parse().map_err(|_| format!("invalid probability '{s}'"))?;
    let p = raw / div;
    if !p.is_finite() || !(0.0..=1.0).contains(&p) {
        return Err(format!("probability must be finite in [0, 1], got '{s}'"));
    }
    Ok(p)
}

pub(crate) fn parse_corr(s: &str) -> Result<f64, String> {
    if s.is_empty() || s.trim() != s {
        return Err(format!("invalid correlation '{s}'"));
    }
    let r: f64 = s.parse().map_err(|_| format!("invalid correlation '{s}'"))?;
    if !r.is_finite() || !(0.0..1.0).contains(&r) {
        return Err(format!("jitter_corr must be finite in [0.0, 1.0), got '{s}'"));
    }
    Ok(r)
}

pub(crate) fn parse_jitter_dist(s: &str) -> Result<JitterDist, String> {
    match s {
        "exp" => Ok(JitterDist::Exp),
        "pareto" => Ok(JitterDist::Pareto),
        "uniform" => Ok(JitterDist::Uniform),
        _ => Err(format!("jitter_dist must be exp, pareto, or uniform, got '{s}'")),
    }
}

pub(crate) fn parse_framing(s: &str) -> Result<Framing, String> {
    match s {
        "ethernet" => Ok(Framing::Ethernet),
        "none" => Ok(Framing::None),
        _ => Err(format!("framing must be ethernet or none, got '{s}'")),
    }
}

pub(crate) fn parse_loss_model(
    loss: &str,
    ge_p_bad: Option<&str>,
    ge_p_good: Option<&str>,
    ge_loss_bad: Option<&str>,
    ge_loss_good: Option<&str>,
) -> Result<LossModel, String> {
    let p_loss = parse_prob(loss)?;
    let any_ge = ge_p_bad.is_some()
        || ge_p_good.is_some()
        || ge_loss_bad.is_some()
        || ge_loss_good.is_some();
    if any_ge {
        let (Some(pb), Some(pg), Some(lb)) = (ge_p_bad, ge_p_good, ge_loss_bad) else {
            return Err(
                "--ge-p-bad, --ge-p-good, and --ge-loss-bad must all be specified together".into(),
            );
        };
        if p_loss > 0.0 {
            return Err("--loss > 0 is mutually exclusive with --ge-*".into());
        }
        Ok(LossModel::GilbertElliott {
            p_bad: parse_prob(pb)?,
            p_good: parse_prob(pg)?,
            loss_bad: parse_prob(lb)?,
            loss_good: match ge_loss_good {
                Some(lg) => parse_prob(lg)?,
                None => 0.0,
            },
        })
    } else if p_loss == 0.0 {
        Ok(LossModel::None)
    } else {
        Ok(LossModel::Bernoulli(p_loss))
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    fn parse_ok(toml_str: &str) -> Topology {
        Topology::parse_str("test.toml", toml_str).unwrap_or_else(|e| panic!("unexpected err: {e}"))
    }

    fn parse_err(toml_str: &str) -> String {
        Topology::parse_str("test.toml", toml_str).unwrap_err()
    }

    #[test]
    fn name_validation_and_case_insensitive_collisions() {
        assert!(valid_sim("lab-1_a.b"));
        assert!(!valid_sim(""));
        assert!(!valid_sim("."));
        assert!(!valid_sim(".."));
        assert!(!valid_sim(&"a".repeat(33)));

        assert!(valid_node_name("web-1.dc_0"));
        assert!(!valid_node_name(""));
        assert!(!valid_node_name("."));
        assert!(!valid_node_name(".."));
        assert!(!valid_node_name(".web"));
        assert!(!valid_node_name("web."));
        assert!(!valid_node_name("-web"));
        assert!(!valid_node_name("web-"));
        assert!(!valid_node_name("localhost"));
        assert!(!valid_node_name("LocalHost"));
        assert!(!valid_node_name(&"x".repeat(64)));

        // Case-insensitive collision between machine and switch
        let err = parse_err(
            r#"
[[node]]
name = "Core1"
kind = "switch"

[[node]]
name = "core1"
kind = "machine"
ip = "10.0.0.1/24"
"#,
        );
        assert!(err.starts_with("test.toml:7:"), "{err}");
    }

    #[test]
    fn toml_line_numbers_unused_profiles_and_unknown_fields() {
        // Unknown field on top level
        let e1 = parse_err("bogus = 1\n");
        assert!(e1.starts_with("test.toml:1:"), "{e1}");

        // Unknown field inside nested a_to_b
        let e2 = parse_err(
            r#"[[node]]
name = "a"
kind = "machine"
ip = "10.0.0.1/24"
[[node]]
name = "b"
kind = "machine"
ip = "10.0.0.2/24"
[[link]]
between = ["a", "b"]
a_to_b = { bogus_field = 1 }
"#,
        );
        assert!(e2.starts_with("test.toml:11:"), "{e2}");

        // Unused profile with invalid ecn_k > default buffer fails on exact line
        let e3 = parse_err(
            r#"
[profile.bad]
bandwidth = "1Gbps"
ecn_k = "1MB"
"#,
        );
        assert!(e3.starts_with("test.toml:4:"), "{e3}");

        // Unused profile with typo/invalid duration fails
        let e4 = parse_err(
            r#"
[profile.bad2]
latency = "5lightyears"
"#,
        );
        assert!(e4.starts_with("test.toml:3:"), "{e4}");
    }

    #[test]
    fn override_merge_and_loss_replacement() {
        let topo = parse_ok(
            r#"
[profile.wan]
bandwidth = "100Mbps"
latency = "20ms"
blackhole = true
ecn_k = "100KB"
p_bad = 0.02
p_good = 0.2
loss_bad = "100%"
loss_good = "1%"
cost = 10

[[node]]
name = "a"
kind = "machine"
ip = "10.0.0.1/24"

[[node]]
name = "b"
kind = "machine"
ip = "10.0.0.2/24"

[[link]]
between = ["a", "b"]
profile = "wan"
a_to_b = { blackhole = false, latency = "0", loss = "0%", ecn_k = false, cost = 2 }
b_to_a = { loss = "5%", bandwidth = 0 }
"#,
        );
        let ab = &topo.ports[0];
        assert_eq!(ab.cfg.bw_bps, Some(100_000_000));
        assert_eq!(ab.cfg.delay_ns, 0);
        assert!(!ab.cfg.blackhole);
        assert_eq!(ab.cfg.loss, LossModel::None);
        assert_eq!(ab.cfg.ecn_k_bytes, None);
        assert_eq!(ab.cost, 2);

        let ba = &topo.ports[1];
        assert_eq!(ba.cfg.bw_bps, None);
        assert_eq!(ba.cfg.delay_ns, 20_000_000);
        assert!(ba.cfg.blackhole);
        assert_eq!(ba.cfg.loss, LossModel::Bernoulli(0.05));
        assert_eq!(ba.cfg.ecn_k_bytes, Some(100_000));
        assert_eq!(ba.cost, 10);

        // Mixing non-zero loss and GE on same layer rejected
        let e = parse_err(
            r#"
[profile.mix]
loss = "1%"
p_bad = 0.1
p_good = 0.2
loss_bad = 0.5
"#,
        );
        assert!(e.starts_with("test.toml:3:"), "{e}");

        // Partial GE rejected
        let e2 = parse_err(
            r#"
[profile.part]
p_bad = 0.1
p_good = 0.2
"#,
        );
        assert!(e2.starts_with("test.toml:3:"), "{e}");
    }

    #[test]
    fn two_pass_ip_allocation_and_validation() {
        let topo = parse_ok(
            r#"
seed = 77
infra = "100.64.0.0/29"
ips = "random"

[[node]]
name = "s1"
kind = "switch"

[[node]]
name = "s2"
kind = "switch"
ip = "100.64.0.1"

[[node]]
name = "m1"
kind = "machine"
subnet = "10.1.0.0/24"

[[node]]
name = "m2"
kind = "machine"
ip = "10.2.0.0/31"

[[node]]
name = "m3"
kind = "machine"
ip = "10.2.0.1/31"

[[node]]
name = "m4"
kind = "machine"
ip = "10.3.0.5/32"
"#,
        );
        // s2 reserved 100.64.0.1 in Pass 1, so s1 got 100.64.0.2 in Pass 2!
        assert_eq!(topo.switches[0].infra_ip, [100, 64, 0, 2]);
        assert_eq!(topo.switches[1].infra_ip, [100, 64, 0, 1]);
        // m1 random IP in 10.1.0.1..=10.1.0.254
        assert_eq!(topo.machines[0].ips[0].1, 24);
        assert_eq!(topo.machines[0].ips[0].0[..2], [10, 1]);
        assert!((1..=254).contains(&topo.machines[0].ips[0].0[3]));
        assert!(topo.broadcast_ips.contains(&[10, 1, 0, 255]));
        // /31 and /32 allowed
        assert_eq!(topo.machines[1].ips[0], ([10, 2, 0, 0], 31));
        assert_eq!(topo.machines[2].ips[0], ([10, 2, 0, 1], 31));
        assert_eq!(topo.machines[3].ips[0], ([10, 3, 0, 5], 32));

        // Switch IP colliding with machine's directed broadcast is rejected
        let eb = parse_err(
            r#"
[[node]]
name = "s1"
kind = "switch"
ip = "10.0.0.255"

[[node]]
name = "m1"
kind = "machine"
ip = "10.0.0.1/24"
"#,
        );
        assert!(eb.contains("broadcast"), "{eb}");

        // Infra pool exhaustion fails with switch line
        let ee = parse_err(
            r#"
infra = "100.64.0.0/30"
[[node]]
name = "s1"
kind = "switch"
[[node]]
name = "s2"
kind = "switch"
[[node]]
name = "s3"
kind = "switch"
"#,
        );
        assert!(ee.starts_with("test.toml:9:"), "{ee}");
    }

    #[test]
    fn machine_mtu_parallel_links_and_hosts_dns() {
        let topo = parse_ok(
            r#"
dns = "dns-1"

[[node]]
name = "r1"
kind = "switch"
fwd_delay = "5us"

[[node]]
name = "r2"
kind = "switch"

[[node]]
name = "web"
kind = "machine"
ips = ["10.0.1.10/24", "10.0.1.11/24"]

[[node]]
name = "dns-1"
kind = "machine"
ip = "10.0.2.53/24"
mtu = 1400

[[node]]
name = "lone"
kind = "machine"
ip = "10.0.3.1/24"

[[link]]
between = ["r1", "web"]
a_to_b = { mtu = 9000 }
b_to_a = { mtu = 1420 }

[[link]]
between = ["r2", "dns-1"]
mtu = 9000

[[link]]
between = ["r1", "r2"]

[[link]]
between = ["r2", "r1"]
"#,
        );
        // web has no explicit mtu -> takes its own outgoing directional port (b_to_a) = 1420
        assert_eq!(topo.machines[0].mtu, 1420);
        // dns-1 has explicit mtu = 1400 overriding link mtu = 9000
        assert_eq!(topo.machines[1].mtu, 1400);
        // lone isolated -> 1500
        assert_eq!(topo.machines[2].mtu, 1500);

        // Parallel links between r1 & r2 regardless of [r1, r2] vs [r2, r1]
        assert_eq!(topo.ports[4].name, "r1->r2#0");
        assert_eq!(topo.ports[5].name, "r2->r1#0");
        assert_eq!(topo.ports[6].name, "r2->r1#1");
        assert_eq!(topo.ports[7].name, "r1->r2#1");

        // fwd_delay propagated to ports arriving at switches
        assert_eq!(topo.ports[1].cfg.fwd_delay_ns, 5_000); // web->r1
        assert_eq!(topo.ports[0].cfg.fwd_delay_ns, 0); // r1->web

        // DNS mode hosts/resolv
        let web_hosts = topo.hosts_for(0);
        assert!(web_hosts.contains("10.0.1.10 web\n"));
        assert!(web_hosts.contains("10.0.1.11 web\n"));
        assert!(!web_hosts.contains("dns-1"));
        assert!(!web_hosts.contains("r1"));
        assert_eq!(topo.resolv_for(0), "nameserver 10.0.2.53\n");

        // Machine with >= 2 links rejected
        let em = parse_err(
            r#"
[[node]]
name = "r1"
kind = "switch"
[[node]]
name = "r2"
kind = "switch"
[[node]]
name = "m"
kind = "machine"
ip = "10.0.0.1/24"
[[link]]
between = ["m", "r1"]
[[link]]
between = ["m", "r2"]
"#,
        );
        assert!(em.starts_with("test.toml:15:"), "{em}");

        // dns pointing to a switch rejected
        let ed = parse_err(
            r#"
dns = "r1"
[[node]]
name = "r1"
kind = "switch"
"#,
        );
        assert!(ed.starts_with("test.toml:2:"), "{ed}");
    }
}
