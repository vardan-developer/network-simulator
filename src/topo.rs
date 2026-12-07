//! Topology TOML parser, validator, IP allocator, and unit parsers.
//!
//! [`Topology::parse_str`] and [`Topology::from_file`] validate the entire simulation
//! specification before any Linux namespace is created: node/switch/gateway/spine-leaf
//! expansion, link profile inheritance, two-pass subnet allocation, resource limits, declarative
//! services, and shared storage exports/mounts.
//!
//! # Example
//!
//! ```rust
//! use ferro_netsim::topo::{Topology, parse_duration, parse_rate};
//!
//! assert_eq!(parse_duration("1500ms").unwrap(), 1_500_000_000);
//! assert!(parse_duration("1.5s").is_err());
//! assert_eq!(parse_rate("250Mbps").unwrap(), Some(250_000_000));
//!
//! let topo = Topology::parse_str(
//!     "two.toml",
//!     "name = \"two\"\n[[node]]\nname = \"a\"\nkind = \"machine\"\nip = \"10.0.0.1/24\"\n[[node]]\nname = \"b\"\nkind = \"machine\"\nip = \"10.0.0.2/24\"\n[[link]]\nbetween = [\"a\", \"b\"]\nlatency = \"10ms\"\n",
//! ).unwrap();
//! assert_eq!(topo.machines.len(), 2);
//! ```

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
pub(crate) const MAX_NICS_PER_MACHINE: usize = 64;
pub(crate) const MAX_NODES: usize = 4_096;
pub(crate) const MAX_SWITCHES: usize = 512;
pub(crate) const MAX_LINKS: usize = 16_384;
pub(crate) const MAX_ROUTE_ENTRIES: usize = 262_144;
pub const MAX_SERVICES: usize = 256;
pub const MAX_SHARES: usize = 64;
pub const MAX_MOUNTS_PER_MACHINE: usize = 16;
pub(crate) const DEFAULT_MAX_INFLIGHT_BYTES: u64 = 67_108_864; // 64 MiB
pub(crate) const DEFAULT_MAX_INFLIGHT_PKTS: u64 = 65_536;
pub(crate) const DEFAULT_MAX_ACTIVE_FAULTS: usize = 4_096;
pub(crate) const DEFAULT_MAX_PCAP_TAPS: usize = 16;
pub(crate) const DEFAULT_MAX_CLIENTS: usize = 64;
pub(crate) const DEFAULT_MAX_HTTP_CONNS: usize = 64;
pub(crate) const DEFAULT_MAX_SSE_CLIENTS: usize = 32;

const ABS_MAX_NODES: i64 = 100_000;
const ABS_MAX_SWITCHES: i64 = 65_535;
const ABS_MAX_LINKS: i64 = 500_000;
const ABS_MAX_ROUTE_ENTRIES: i64 = 10_000_000;
const ABS_MAX_INFLIGHT_BYTES: u64 = 68_719_476_736; // 64 GiB
const ABS_MAX_INFLIGHT_PKTS: i64 = 10_000_000;
const ABS_MAX_ACTIVE_FAULTS: i64 = 65_536;
const ABS_MAX_PCAP_TAPS: i64 = 256;
const ABS_MAX_CLIENTS: i64 = 4_096;
const ABS_MAX_HTTP_CONNS: i64 = 4_096;
const ABS_MAX_SSE_CLIENTS: i64 = 4_096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    pub max_nodes: usize,
    pub max_switches: usize,
    pub max_links: usize,
    pub max_route_entries: usize,
    pub max_inflight_bytes: u64,
    pub max_inflight_pkts: u64,
    pub max_active_faults: usize,
    pub max_pcap_taps: usize,
    pub max_clients: usize,
    pub max_http_conns: usize,
    pub max_sse_clients: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_nodes: MAX_NODES,
            max_switches: MAX_SWITCHES,
            max_links: MAX_LINKS,
            max_route_entries: MAX_ROUTE_ENTRIES,
            max_inflight_bytes: DEFAULT_MAX_INFLIGHT_BYTES,
            max_inflight_pkts: DEFAULT_MAX_INFLIGHT_PKTS,
            max_active_faults: DEFAULT_MAX_ACTIVE_FAULTS,
            max_pcap_taps: DEFAULT_MAX_PCAP_TAPS,
            max_clients: DEFAULT_MAX_CLIENTS,
            max_http_conns: DEFAULT_MAX_HTTP_CONNS,
            max_sse_clients: DEFAULT_MAX_SSE_CLIENTS,
        }
    }
}

pub(crate) fn compute_needed_fds(
    open: usize,
    machines: usize,
    total_nics: usize,
    max_clients: usize,
    max_http_conns: usize,
    http_disabled: bool,
    gw_max_flows: Option<usize>,
    services: usize,
) -> usize {
    let gui_fds = if http_disabled { 0 } else { max_http_conns.saturating_add(16) };
    let gw_fds = gw_max_flows.map_or(0, |mf| 16usize.saturating_add(mf.saturating_mul(2)));
    let svc_fds = if services == 0 {
        0
    } else {
        services.min(16).saturating_mul(4).saturating_add(services)
    };
    // Persistent FDs: 2/machine (netns, utsns) + 1/NIC (tun)
    // + 4 fds/control client (1 unix socket + up to 3 temp dup'd ns fds on exec_attach)
    // + gui_fds (HTTP/SSE/metrics sockets + 16 listener/metrics headroom)
    // + gw_fds (gateway netns, tun_gw, listener, and flow sockets)
    // + svc_fds (bounded active supervisor launch sockets + per-service log FDs)
    // + 128 runtime reserve: covers fixed startup FDs (listen_fd, gui_listener, lock_fd,
    //   sig_fd, user_ns, cancel_efd = ~6), up to 16 parallel setup workers * 2 transient FDs
    //   each (netlink socket + if_nametoindex/sysctl FD = <= 32, ~38 peak during setup),
    //   and later epoll + timerfd + ctrl_efd + tokio reactor + accept transients.
    open.saturating_add(machines.saturating_mul(2))
        .saturating_add(total_nics)
        .saturating_add(max_clients.saturating_mul(4))
        .saturating_add(gui_fds)
        .saturating_add(gw_fds)
        .saturating_add(svc_fds)
        .saturating_add(128)
}

#[allow(dead_code)]
pub(crate) fn netfs_extra_fds(shares: usize, total_mounts: usize, mounted_machines: usize) -> usize {
    // Per mounted machine: 1 persistent mnt_fd.
    // Per mount: 1 /dev/fuse + 1 wake eventfd + 9 pooled TCP RPC sockets (4 data + 1 ctrl + 4 lock) + 1 headroom = 12.
    // Per share: up to 4 supervisor/control socket FDs.
    mounted_machines
        .saturating_add(total_mounts.saturating_mul(12))
        .saturating_add(shares.saturating_mul(4))
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SubuidMode {
    #[default]
    Off,
    Auto,
    Require,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum GatewayDnsMode {
    #[default]
    Auto,
    Off,
    Ip([u8; 4]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    Machine(usize),
    Switch(usize),
    Gateway(usize),
}

#[derive(Debug, Clone)]
pub struct NodeSpec {
    pub name: String,
    pub kind: NodeKind,
    pub ips: Vec<[u8; 4]>,
    #[allow(dead_code)]
    pub tier: Option<u8>,
    pub is_transit: bool,
}

impl NodeSpec {
    pub fn is_switch(&self) -> bool {
        matches!(self.kind, NodeKind::Switch(_))
    }
}

#[derive(Debug, Clone)]
pub struct NicSpec {
    pub name: String,
    pub ips: Vec<([u8; 4], u8)>,
    pub mtu: usize,
    pub out_port: Option<usize>,
    pub link_id: Option<usize>,
    pub tun_id: usize,
    pub default_route: Option<bool>,
}

impl NicSpec {
    pub fn primary_ip(&self) -> [u8; 4] {
        self.ips[0].0
    }

    pub fn has_ip(&self, ip: [u8; 4]) -> bool {
        self.ips.iter().any(|(a, _)| *a == ip)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteSpec {
    pub dst: Option<([u8; 4], u8)>,
    pub gw: Option<[u8; 4]>,
    pub onlink: bool,
    pub nic_idx: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MountMode {
    #[default]
    Hard,
    Soft,
}

impl MountMode {
    pub fn as_str(self) -> &'static str {
        match self {
            MountMode::Hard => "hard",
            MountMode::Soft => "soft",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MountCache {
    #[default]
    None,
    Metadata,
}

impl MountCache {
    pub fn as_str(self) -> &'static str {
        match self {
            MountCache::None => "none",
            MountCache::Metadata => "metadata",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareSpec {
    pub name: String,
    pub server: String,
    pub server_machine_id: usize,
    pub server_ip: [u8; 4],
    pub port: u16,
    pub source: Option<String>,
    pub read_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountSpec {
    pub share: String,
    pub share_id: usize,
    pub path: String,
    pub mode: MountMode,
    pub timeout_ns: u64,
    pub cache: MountCache,
    pub read_only: bool,
}

#[derive(Debug, Clone)]
pub struct MachineSpec {
    pub name: String,
    pub nics: Vec<NicSpec>,
    pub ip_forward: bool,
    pub routes: Vec<RouteSpec>,
    pub private_dirs: bool,
    pub cpu_max: Option<(u64, u64)>,
    pub memory_max: Option<u64>,
    pub pids_max: Option<u64>,
    pub mounts: Vec<MountSpec>,
}

impl MachineSpec {
    pub fn primary_ip(&self) -> [u8; 4] {
        self.nics[0].ips[0].0
    }

    pub fn has_ip(&self, ip: [u8; 4]) -> bool {
        self.nics.iter().any(|n| n.has_ip(ip))
    }

    pub fn nic_by_name(&self, name: &str) -> Option<usize> {
        self.nics.iter().position(|n| n.name == name)
    }
}

#[derive(Debug, Clone)]
pub struct SwitchSpec {
    pub name: String,
    pub infra_ip: [u8; 4],
    pub fwd_delay_ns: u64,
}

#[derive(Debug, Clone)]
pub struct GatewaySpec {
    pub name: String,
    pub ip: [u8; 4],
    pub allow_host: bool,
    pub allow_internet: bool,
    pub dns: GatewayDnsMode,
    pub max_flows: usize,
}

#[derive(Debug, Clone)]
pub struct PortSpec {
    pub id: usize,
    pub name: String,
    pub src_node: usize,
    pub dst_node: usize,
    pub src_nic: Option<usize>,
    pub dst_nic: Option<usize>,
    pub cost: u32,
    pub cfg: PortConfig,
}

#[derive(Debug, Clone)]
pub struct LinkSpec {
    pub id: usize,
    pub a_node: usize,
    pub b_node: usize,
    pub a_nic: Option<usize>,
    pub b_nic: Option<usize>,
    pub port_ab: usize,
    pub port_ba: usize,
    pub parallel_idx: Option<usize>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkDir {
    #[default]
    Both,
    A2b,
    B2a,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RestartPolicy {
    #[default]
    Never,
    OnFailure,
    Always,
}

impl RestartPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            RestartPolicy::Never => "never",
            RestartPolicy::OnFailure => "on-failure",
            RestartPolicy::Always => "always",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSpec {
    pub name: String,
    pub machine: String,
    pub machine_id: usize,
    pub cmd: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub workdir: Option<String>,
    pub restart: RestartPolicy,
    pub restart_delay_ns: u64,
    pub start_after_ns: u64,
    pub ready_tcp: Option<u16>,
    pub ready_timeout_ns: u64,
}

#[derive(Debug, Clone)]
pub struct Topology {
    pub sim: String,
    pub seed: u64,
    pub core: Option<u32>,
    pub spin_ns: u64,
    pub reconverge_ns: u64,
    #[allow(dead_code)]
    pub gui_port: Option<u16>,
    pub events_log: Option<String>,
    pub dns_machine: Option<usize>,
    pub subuid: SubuidMode,
    pub legacy_banner: bool,
    pub legacy_router_ip: [u8; 4],
    pub limits: Limits,
    pub nodes: Vec<NodeSpec>,
    pub machines: Vec<MachineSpec>,
    pub switches: Vec<SwitchSpec>,
    pub gateways: Vec<GatewaySpec>,
    pub ports: Vec<PortSpec>,
    pub links: Vec<LinkSpec>,
    pub services: Vec<ServiceSpec>,
    pub shares: Vec<ShareSpec>,
    pub link_count: usize,
    pub total_nics: usize,
    pub tun_owner: Vec<(usize, usize)>,
    pub node_by_name: HashMap<String, usize>,
    pub machine_by_name: HashMap<String, usize>,
    pub ip_to_nic: HashMap<u32, (usize, usize)>,
    pub known_topo_ips: HashSet<[u8; 4]>,
    pub broadcast_ips: HashSet<[u8; 4]>,
}

impl Topology {
    pub fn is_known_topo_ip(&self, ip: [u8; 4]) -> bool {
        self.known_topo_ips.contains(&ip)
    }

    pub fn ip_to_machine(&self, ip: [u8; 4]) -> Option<usize> {
        self.ip_to_nic.get(&u32::from_be_bytes(ip)).map(|&(mid, _)| mid)
    }

    #[allow(dead_code)]
    pub fn ip_to_nic(&self, ip: [u8; 4]) -> Option<(usize, usize)> {
        self.ip_to_nic.get(&u32::from_be_bytes(ip)).copied()
    }

    pub fn machine_links(&self, mid: usize) -> Vec<usize> {
        self.machines[mid]
            .nics
            .iter()
            .filter_map(|nic| nic.link_id)
            .collect()
    }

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
            nics: vec![NicSpec {
                name: "tun0".into(),
                ips: vec![([10, 0, 0, 1], 24)],
                mtu,
                out_port: Some(0),
                link_id: Some(0),
                tun_id: 0,
                default_route: None,
            }],
            ip_forward: false,
            routes: vec![RouteSpec { dst: None, gw: None, onlink: false, nic_idx: 0 }],
            private_dirs: false,
            cpu_max: None,
            memory_max: None,
            pids_max: None,
            mounts: Vec::new(),
        };
        let m1 = MachineSpec {
            name: "b".into(),
            nics: vec![NicSpec {
                name: "tun0".into(),
                ips: vec![([10, 0, 0, 2], 24)],
                mtu,
                out_port: Some(1),
                link_id: Some(0),
                tun_id: 1,
                default_route: None,
            }],
            ip_forward: false,
            routes: vec![RouteSpec { dst: None, gw: None, onlink: false, nic_idx: 0 }],
            private_dirs: false,
            cpu_max: None,
            memory_max: None,
            pids_max: None,
            mounts: Vec::new(),
        };
        let [c0, c1] = port_cfgs;
        let ports = vec![
            PortSpec {
                id: 0,
                name: "a->b".into(),
                src_node: 0,
                dst_node: 1,
                src_nic: Some(0),
                dst_nic: Some(0),
                cost: 1,
                cfg: c0,
            },
            PortSpec {
                id: 1,
                name: "b->a".into(),
                src_node: 1,
                dst_node: 0,
                src_nic: Some(0),
                dst_nic: Some(0),
                cost: 1,
                cfg: c1,
            },
        ];
        Topology {
            sim,
            seed,
            core,
            spin_ns,
            reconverge_ns: 50_000_000,
            gui_port: None,
            events_log: None,
            dns_machine: None,
            subuid: SubuidMode::Off,
            legacy_banner: true,
            legacy_router_ip: LEGACY_ROUTER_IP,
            limits: Limits::default(),
            nodes: vec![
                NodeSpec {
                    name: "a".into(),
                    kind: NodeKind::Machine(0),
                    ips: vec![[10, 0, 0, 1]],
                    tier: None,
                    is_transit: false,
                },
                NodeSpec {
                    name: "b".into(),
                    kind: NodeKind::Machine(1),
                    ips: vec![[10, 0, 0, 2]],
                    tier: None,
                    is_transit: false,
                },
            ],
            machines: vec![m0, m1],
            switches: Vec::new(),
            gateways: Vec::new(),
            ports,
            links: vec![LinkSpec {
                id: 0,
                a_node: 0,
                b_node: 1,
                a_nic: Some(0),
                b_nic: Some(0),
                port_ab: 0,
                port_ba: 1,
                parallel_idx: None,
            }],
            services: Vec::new(),
            shares: Vec::new(),
            link_count: 1,
            total_nics: 2,
            tun_owner: vec![(0, 0), (1, 0)],
            node_by_name: HashMap::from([("a".into(), 0), ("b".into(), 1)]),
            machine_by_name: HashMap::from([("a".into(), 0), ("b".into(), 1)]),
            ip_to_nic: HashMap::from([
                (u32::from_be_bytes([10, 0, 0, 1]), (0, 0)),
                (u32::from_be_bytes([10, 0, 0, 2]), (1, 0)),
            ]),
            known_topo_ips: HashSet::from([[10, 0, 0, 1], [10, 0, 0, 2]]),
            broadcast_ips: HashSet::from([[10, 0, 0, 255]]),
        }
    }

    pub fn resolve_endpoint(&self, spec: &str) -> Result<(usize, Option<usize>), String> {
        let (node_name, nic_opt) = parse_endpoint(spec);
        let Some(&nid) = self.node_by_name.get(node_name) else {
            return Err(format!("unknown node '{node_name}'"));
        };
        let Some(nic_name) = nic_opt else {
            return Ok((nid, None));
        };
        match self.nodes[nid].kind {
            NodeKind::Switch(_) => Err(format!("switch '{node_name}' does not have NICs")),
            NodeKind::Gateway(_) => Err(format!("gateway '{node_name}' does not have NICs")),
            NodeKind::Machine(mid) => {
                let m = &self.machines[mid];
                match m.nic_by_name(nic_name) {
                    Some(idx) => Ok((nid, Some(idx))),
                    None => {
                        let avail: Vec<&str> = m.nics.iter().map(|n| n.name.as_str()).collect();
                        Err(format!(
                            "unknown NIC '{nic_name}' on machine '{node_name}' (available: {})",
                            avail.join(", ")
                        ))
                    }
                }
            }
        }
    }

    pub fn resolve_link_ports(
        &self,
        a: &str,
        b: &str,
        index: Option<usize>,
        dir: LinkDir,
    ) -> Result<(usize, Vec<usize>), String> {
        let (a_nid, _) = self.resolve_endpoint(a)?;
        let link_id = self.resolve_link(a, b, index)?;
        let link = &self.links[link_id];
        let (ab, ba) = if link.a_node == a_nid {
            (link.port_ab, link.port_ba)
        } else {
            (link.port_ba, link.port_ab)
        };
        let ports = match dir {
            LinkDir::Both => vec![ab, ba],
            LinkDir::A2b => vec![ab],
            LinkDir::B2a => vec![ba],
        };
        Ok((link_id, ports))
    }

    pub fn resolve_link(&self, a: &str, b: &str, index: Option<usize>) -> Result<usize, String> {
        let (a_nid, a_nic) = self.resolve_endpoint(a)?;
        let (b_nid, b_nic) = self.resolve_endpoint(b)?;
        let matches: Vec<&LinkSpec> = self
            .links
            .iter()
            .filter(|l| {
                (l.a_node == a_nid
                    && l.b_node == b_nid
                    && (a_nic.is_none() || l.a_nic == a_nic)
                    && (b_nic.is_none() || l.b_nic == b_nic))
                    || (l.a_node == b_nid
                        && l.b_node == a_nid
                        && (b_nic.is_none() || l.a_nic == b_nic)
                        && (a_nic.is_none() || l.b_nic == a_nic))
            })
            .collect();
        match matches.len() {
            0 => Err(format!("no link between '{a}' and '{b}'")),
            1 => match index {
                None | Some(0) => Ok(matches[0].id),
                Some(i) => Err(format!("link index {i} out of range (only 1 link between '{a}' and '{b}')")),
            },
            k => match index {
                None => Err(format!(
                    "multiple parallel links ({k}) between '{a}' and '{b}'; specify --index 0..{}",
                    k - 1
                )),
                Some(i) if i < k => Ok(matches[i].id),
                Some(i) => Err(format!(
                    "link index {i} out of range (0..{} between '{a}' and '{b}')",
                    k - 1
                )),
            },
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
        let mut used_aliases: HashSet<String> = self
            .node_by_name
            .keys()
            .map(|k| k.to_ascii_lowercase())
            .collect();
        used_aliases.insert("host.netsim".to_string());

        let mut emit_machine = |m: &MachineSpec| {
            let multi = m.nics.len() > 1;
            for nic in &m.nics {
                let alias = if multi {
                    let cand = format!("{}.{}", nic.name, m.name);
                    if used_aliases.insert(cand.to_ascii_lowercase()) {
                        Some(cand)
                    } else {
                        None
                    }
                } else {
                    None
                };
                for &(ip, _) in &nic.ips {
                    out.push_str(&format!("{} {}\n", fmt_ip(ip), m.name));
                    if let Some(ref al) = alias {
                        out.push_str(&format!("{} {}\n", fmt_ip(ip), al));
                    }
                }
            }
        };

        if self.dns_machine.is_some() {
            emit_machine(&self.machines[mid]);
        } else {
            for m in &self.machines {
                emit_machine(m);
            }
            for s in &self.switches {
                out.push_str(&format!("{} {}\n", fmt_ip(s.infra_ip), s.name));
            }
            for gw in &self.gateways {
                out.push_str(&format!("{} {}\n", fmt_ip(gw.ip), gw.name));
                out.push_str(&format!("{} host.netsim\n", fmt_ip(gw.ip)));
            }
        }
        out
    }

    pub fn resolv_for(&self, _mid: usize) -> String {
        if let Some(dns_mid) = self.dns_machine {
            format!("nameserver {}\n", fmt_ip(self.machines[dns_mid].primary_ip()))
        } else if let Some(gw) = self.gateways.first().filter(|g| g.dns != GatewayDnsMode::Off) {
            format!("nameserver {}\n", fmt_ip(gw.ip))
        } else {
            "# managed by netsim\n".to_string()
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
#[serde(untagged)]
enum SubuidRaw {
    Bool(bool),
    Str(String),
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
    events_log: Option<Spanned<String>>,
    ips: Option<Spanned<String>>,
    private_dirs: Option<Spanned<bool>>,
    subuid: Option<Spanned<SubuidRaw>>,
    limits: Option<Spanned<LimitsRaw>>,
    #[serde(default)]
    profile: BTreeMap<String, Spanned<ProfileRaw>>,
    #[serde(default)]
    spine_leaf: Vec<Spanned<SpineLeafRaw>>,
    #[serde(default)]
    node: Vec<Spanned<NodeRaw>>,
    #[serde(default)]
    link: Vec<Spanned<LinkRaw>>,
    #[serde(default)]
    service: Vec<Spanned<ServiceRaw>>,
    #[serde(default)]
    share: Vec<Spanned<ShareRaw>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShareRaw {
    name: Option<Spanned<String>>,
    server: Option<Spanned<String>>,
    port: Option<Spanned<i64>>,
    source: Option<Spanned<String>>,
    read_only: Option<Spanned<bool>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MountRaw {
    share: Option<Spanned<String>>,
    path: Option<Spanned<String>>,
    mode: Option<Spanned<String>>,
    timeout: Option<Spanned<Scalar>>,
    cache: Option<Spanned<String>>,
    read_only: Option<Spanned<bool>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceRaw {
    name: Option<Spanned<String>>,
    machine: Option<Spanned<String>>,
    cmd: Option<Spanned<Vec<Spanned<String>>>>,
    env: Option<Spanned<BTreeMap<String, Spanned<String>>>>,
    workdir: Option<Spanned<String>>,
    restart: Option<Spanned<String>>,
    restart_delay: Option<Spanned<Scalar>>,
    start_after: Option<Spanned<Scalar>>,
    ready_tcp: Option<Spanned<i64>>,
    ready_timeout: Option<Spanned<Scalar>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitsRaw {
    max_nodes: Option<Spanned<i64>>,
    max_switches: Option<Spanned<i64>>,
    max_links: Option<Spanned<i64>>,
    max_route_entries: Option<Spanned<i64>>,
    max_inflight_bytes: Option<Spanned<Scalar>>,
    max_inflight_pkts: Option<Spanned<i64>>,
    max_active_faults: Option<Spanned<i64>>,
    max_pcap_taps: Option<Spanned<i64>>,
    max_clients: Option<Spanned<i64>>,
    max_http_conns: Option<Spanned<i64>>,
    max_sse_clients: Option<Spanned<i64>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpineLeafRaw {
    name: Option<Spanned<String>>,
    spines: Option<Spanned<i64>>,
    leaves: Option<Spanned<i64>>,
    hosts_per_leaf: Option<Spanned<i64>>,
    subnet: Option<Spanned<String>>,
    ips: Option<Spanned<String>>,
    uplink: Option<Spanned<String>>,
    downlink: Option<Spanned<String>>,
    fwd_delay: Option<Spanned<Scalar>>,
    private_dirs: Option<Spanned<bool>>,
    cpu: Option<Spanned<Scalar>>,
    memory: Option<Spanned<String>>,
    pids: Option<Spanned<i64>>,
    host_mtu: Option<Spanned<i64>>,
    mount: Option<Vec<Spanned<MountRaw>>>,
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
struct NicRaw {
    name: Option<Spanned<String>>,
    ip: Option<Spanned<String>>,
    ips: Option<Spanned<Vec<Spanned<String>>>>,
    subnet: Option<Spanned<String>>,
    mtu: Option<Spanned<i64>>,
    default_route: Option<Spanned<bool>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteRaw {
    dst: Option<Spanned<String>>,
    dev: Option<Spanned<String>>,
    gw: Option<Spanned<String>>,
    onlink: Option<Spanned<bool>>,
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
    ip_forward: Option<Spanned<bool>>,
    private_dirs: Option<Spanned<bool>>,
    cpu: Option<Spanned<Scalar>>,
    memory: Option<Spanned<String>>,
    pids: Option<Spanned<i64>>,
    allow_host: Option<Spanned<bool>>,
    allow_internet: Option<Spanned<bool>>,
    dns: Option<Spanned<String>>,
    max_flows: Option<Spanned<i64>>,
    nic: Option<Vec<Spanned<NicRaw>>>,
    route: Option<Vec<Spanned<RouteRaw>>>,
    mount: Option<Vec<Spanned<MountRaw>>>,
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
                corrupt_p: 0.0,
                duplicate_p: 0.0,
                reorder_p: 0.0,
                reorder_delay_ns: 0,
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
    FromSubnet { net: Ipv4Net, mode: IpMode, min_host: u32 },
}

struct PendingNic {
    line_start: usize,
    name: String,
    ips: PendingMachineIps,
    mtu: Option<usize>,
    default_route: Option<bool>,
}

struct PendingRoute {
    line_start: usize,
    dst: Option<([u8; 4], u8)>,
    dst_span: usize,
    nic_idx: usize,
    dev_name: String,
    gw: Option<([u8; 4], usize)>,
    onlink: bool,
}

#[derive(Clone)]
struct PendingMount {
    line_start: usize,
    share_name: String,
    share_span: usize,
    path: String,
    mode: MountMode,
    timeout_ns: u64,
    cache: MountCache,
    read_only: bool,
}

struct PendingNode {
    line_start: usize,
    name: String,
    tier: Option<u8>,
    kind: PendingNodeKind,
}

enum PendingNodeKind {
    Machine {
        nics: Vec<PendingNic>,
        ip_forward: bool,
        explicit_nics: bool,
        routes: Vec<PendingRoute>,
        private_dirs: bool,
        cpu_max: Option<(u64, u64)>,
        memory_max: Option<u64>,
        pids_max: Option<u64>,
        mounts: Vec<PendingMount>,
    },
    Switch {
        explicit_ip: Option<[u8; 4]>,
        fwd_delay_ns: u64,
    },
    Gateway {
        explicit_ip: Option<[u8; 4]>,
        allow_host: bool,
        allow_internet: bool,
        dns: GatewayDnsMode,
        max_flows: usize,
    },
}

struct ValidatedSpineLeaf {
    line_start: usize,
    name_start: usize,
    name: String,
    spines: usize,
    leaves: usize,
    hosts_per_leaf: usize,
    leaf_nets: Vec<Ipv4Net>,
    ip_mode: IpMode,
    uplink: Option<(String, usize)>,
    downlink: Option<(String, usize)>,
    fwd_delay_ns: u64,
    private_dirs: Option<bool>,
    cpu_max: Option<(u64, u64)>,
    memory_max: Option<u64>,
    pids_max: Option<u64>,
    host_mtu: Option<usize>,
    mounts: Vec<PendingMount>,
}

struct PendingGenLink {
    a_name: String,
    b_name: String,
    profile: Option<(String, usize)>,
    line_start: usize,
}

struct ResolvedLink {
    a_node: usize,
    b_node: usize,
    a_nic: Option<usize>,
    b_nic: Option<usize>,
    eff_ab: EffectivePort,
    eff_ba: EffectivePort,
    line_start: usize,
}

fn parse_ip_mode(file: &str, src: &str, sp: Spanned<String>) -> Result<IpMode, String> {
    match sp.get_ref().as_str() {
        "sequential" => Ok(IpMode::Sequential),
        "random" => Ok(IpMode::Random),
        other => Err(at_err(
            file,
            src,
            sp.span().start,
            &format!("ips must be 'sequential' or 'random', got '{other}'"),
        )),
    }
}

fn push_unique_name(
    seen_names: &mut HashMap<String, usize>,
    file: &str,
    src: &str,
    name: &str,
    name_start: usize,
) -> Result<(), String> {
    if !valid_node_name(name) {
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
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn resolve_link_ports(
    file: &str,
    src: &str,
    a_node: usize,
    b_node: usize,
    a_nic: Option<usize>,
    b_nic: Option<usize>,
    a_span: usize,
    b_span: usize,
    between_span: usize,
    link_start: usize,
    prof_spec: Option<&(String, usize)>,
    link_layer: Option<&PortLayer>,
    ab_layer: Option<&PortLayer>,
    ba_layer: Option<&PortLayer>,
    nodes: &[NodeSpec],
    machines: &[MachineSpec],
    machine_explicit_nics: &[bool],
    switches: &[SwitchSpec],
    profiles: &HashMap<String, PortLayer>,
    used_profiles: &mut HashSet<String>,
    nic_link_count: &mut [Vec<usize>],
    pair_totals: &mut HashMap<(usize, usize), usize>,
) -> Result<ResolvedLink, String> {
    if a_node == b_node {
        return Err(at_err(
            file,
            src,
            between_span,
            &format!("self-link on '{}' is not allowed", nodes[a_node].name),
        ));
    }
    for (nid, nic_opt, sp_end) in [(a_node, a_nic, a_span), (b_node, b_nic, b_span)] {
        if let NodeKind::Machine(mid) = nodes[nid].kind {
            let nic_idx = nic_opt.expect("machine link endpoint must resolve to a NIC index");
            nic_link_count[mid][nic_idx] += 1;
            if nic_link_count[mid][nic_idx] > 1 {
                if machines[mid].nics.len() == 1 && !machine_explicit_nics[mid] {
                    return Err(at_err(
                        file,
                        src,
                        sp_end,
                        &format!("machine '{}' cannot have more than 1 link", nodes[nid].name),
                    ));
                }
                return Err(at_err(
                    file,
                    src,
                    sp_end,
                    &format!(
                        "machine '{}' NIC '{}' cannot have more than 1 link",
                        nodes[nid].name, machines[mid].nics[nic_idx].name
                    ),
                ));
            }
        }
    }

    let prof_layer = match prof_spec {
        Some((pname, pspan)) => {
            let pl = profiles.get(pname).ok_or_else(|| {
                at_err(file, src, *pspan, &format!("unknown profile '{pname}'"))
            })?;
            used_profiles.insert(pname.clone());
            Some(pl)
        }
        None => None,
    };

    let mut base = PortLayer::defaults();
    if let Some(pl) = prof_layer {
        pl.apply_to(&mut base);
    }
    if let Some(ll) = link_layer {
        ll.apply_to(&mut base);
    }

    let mut eff_ab = EffectivePort {
        cfg: base.cfg.clone(),
        cost: base.cost,
        ecn_k_span: base.ecn_k_span,
        buffer_span: base.buffer_span,
    };
    if let Some(ab) = ab_layer {
        ab.apply_to(&mut eff_ab);
    }
    if let NodeKind::Switch(sid) = nodes[b_node].kind {
        eff_ab.cfg.fwd_delay_ns = switches[sid].fwd_delay_ns;
    }
    validate_effective(file, src, &eff_ab)?;

    let mut eff_ba = base;
    if let Some(ba) = ba_layer {
        ba.apply_to(&mut eff_ba);
    }
    if let NodeKind::Switch(sid) = nodes[a_node].kind {
        eff_ba.cfg.fwd_delay_ns = switches[sid].fwd_delay_ns;
    }
    validate_effective(file, src, &eff_ba)?;

    let pair = (a_node.min(b_node), a_node.max(b_node));
    *pair_totals.entry(pair).or_insert(0) += 1;
    Ok(ResolvedLink { a_node, b_node, a_nic, b_nic, eff_ab, eff_ba, line_start: link_start })
}

fn parse_limit_usize(
    file: &str,
    src: &str,
    sp: Option<Spanned<i64>>,
    default: usize,
    name: &str,
    min: i64,
    max: i64,
) -> Result<usize, String> {
    let Some(sp) = sp else {
        return Ok(default);
    };
    let start = sp.span().start;
    let v = sp.into_inner();
    if !(min..=max).contains(&v) {
        return Err(at_err(file, src, start, &format!("limits.{name} must be in {min}..={max}, got {v}")));
    }
    usize::try_from(v).map_err(|_| at_err(file, src, start, &format!("limits.{name} out of range: {v}")))
}

fn parse_limit_u64(
    file: &str,
    src: &str,
    sp: Option<Spanned<i64>>,
    default: u64,
    name: &str,
    min: i64,
    max: i64,
) -> Result<u64, String> {
    let Some(sp) = sp else {
        return Ok(default);
    };
    let start = sp.span().start;
    let v = sp.into_inner();
    if !(min..=max).contains(&v) {
        return Err(at_err(file, src, start, &format!("limits.{name} must be in {min}..={max}, got {v}")));
    }
    u64::try_from(v).map_err(|_| at_err(file, src, start, &format!("limits.{name} out of range: {v}")))
}

fn parse_limits(file: &str, src: &str, raw: Option<Spanned<LimitsRaw>>) -> Result<(Limits, Option<usize>), String> {
    let mut lim = Limits::default();
    let Some(sp_raw) = raw else {
        return Ok((lim, None));
    };
    let limits_span = sp_raw.span().start;
    let r = sp_raw.into_inner();
    lim.max_nodes = parse_limit_usize(file, src, r.max_nodes, lim.max_nodes, "max_nodes", 1, ABS_MAX_NODES)?;
    lim.max_switches = parse_limit_usize(file, src, r.max_switches, lim.max_switches, "max_switches", 0, ABS_MAX_SWITCHES)?;
    lim.max_links = parse_limit_usize(file, src, r.max_links, lim.max_links, "max_links", 0, ABS_MAX_LINKS)?;
    lim.max_route_entries = parse_limit_usize(
        file,
        src,
        r.max_route_entries,
        lim.max_route_entries,
        "max_route_entries",
        0,
        ABS_MAX_ROUTE_ENTRIES,
    )?;
    if let Some(sp) = r.max_inflight_bytes {
        let start = sp.span().start;
        let bytes = match sp.get_ref() {
            Scalar::Int(v) => {
                if !(1..=ABS_MAX_INFLIGHT_BYTES as i64).contains(v) {
                    return Err(at_err(
                        file,
                        src,
                        start,
                        &format!("limits.max_inflight_bytes must be in 1..={ABS_MAX_INFLIGHT_BYTES}, got {v}"),
                    ));
                }
                u64::try_from(*v).map_err(|_| at_err(file, src, start, "limits.max_inflight_bytes out of range"))?
            }
            Scalar::Str(s) => {
                let b = parse_size(s).map_err(|e| at_err(file, src, start, &e))?;
                if !(1..=ABS_MAX_INFLIGHT_BYTES).contains(&b) {
                    return Err(at_err(
                        file,
                        src,
                        start,
                        &format!("limits.max_inflight_bytes must be in 1..={ABS_MAX_INFLIGHT_BYTES}, got {b}"),
                    ));
                }
                b
            }
            Scalar::Float(f) => {
                return Err(at_err(
                    file,
                    src,
                    start,
                    &format!("limits.max_inflight_bytes must be an integer or size string (B/KB/MB/GB), got float {f}"),
                ));
            }
        };
        lim.max_inflight_bytes = bytes;
    }
    lim.max_inflight_pkts = parse_limit_u64(
        file,
        src,
        r.max_inflight_pkts,
        lim.max_inflight_pkts,
        "max_inflight_pkts",
        1,
        ABS_MAX_INFLIGHT_PKTS,
    )?;
    lim.max_active_faults = parse_limit_usize(
        file,
        src,
        r.max_active_faults,
        lim.max_active_faults,
        "max_active_faults",
        0,
        ABS_MAX_ACTIVE_FAULTS,
    )?;
    lim.max_pcap_taps = parse_limit_usize(
        file,
        src,
        r.max_pcap_taps,
        lim.max_pcap_taps,
        "max_pcap_taps",
        0,
        ABS_MAX_PCAP_TAPS,
    )?;
    lim.max_clients = parse_limit_usize(file, src, r.max_clients, lim.max_clients, "max_clients", 1, ABS_MAX_CLIENTS)?;
    lim.max_http_conns = parse_limit_usize(
        file,
        src,
        r.max_http_conns,
        lim.max_http_conns,
        "max_http_conns",
        1,
        ABS_MAX_HTTP_CONNS,
    )?;
    lim.max_sse_clients = parse_limit_usize(
        file,
        src,
        r.max_sse_clients,
        lim.max_sse_clients,
        "max_sse_clients",
        1,
        ABS_MAX_SSE_CLIENTS,
    )?;
    Ok((lim, Some(limits_span)))
}

fn build_topology(file: &str, src: &str, raw: TopoRaw) -> Result<Topology, String> {
    let (limits, limits_span) = parse_limits(file, src, raw.limits)?;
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
    let gui_port = match raw.gui_port {
        Some(sp) => {
            let start = sp.span().start;
            let p = sp.into_inner();
            if p == 0 {
                return Err(at_err(file, src, start, "gui_port must be 1..=65535, got 0"));
            }
            Some(p)
        }
        None => None,
    };
    let events_log = match raw.events_log {
        Some(sp) => {
            let start = sp.span().start;
            let p = sp.into_inner();
            if p.is_empty() || p.contains('\0') {
                return Err(at_err(file, src, start, "events_log must be a non-empty path without NUL bytes"));
            }
            Some(p)
        }
        None => None,
    };
    let ip_mode = match raw.ips {
        Some(sp) => parse_ip_mode(file, src, sp)?,
        None => IpMode::Sequential,
    };
    let default_private_dirs = raw.private_dirs.map(|sp| *sp.get_ref()).unwrap_or(false);
    let subuid = match raw.subuid {
        Some(sp) => {
            let start = sp.span().start;
            match sp.get_ref() {
                SubuidRaw::Bool(false) => SubuidMode::Off,
                SubuidRaw::Bool(true) => SubuidMode::Require,
                SubuidRaw::Str(s) => match s.as_str() {
                    "off" => SubuidMode::Off,
                    "auto" => SubuidMode::Auto,
                    "require" => SubuidMode::Require,
                    other => {
                        return Err(at_err(
                            file,
                            src,
                            start,
                            &format!("subuid must be false, true, 'off', 'auto', or 'require', got '{other}'"),
                        ));
                    }
                },
            }
        }
        None => SubuidMode::Off,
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

    // Pre-expansion validation & cumulative bounds across all [[spine_leaf]] + manual nodes/links.
    let mut total_switches: usize = 0;
    let mut total_nodes: usize = 0;
    let mut total_links: usize = 0;
    let mut broadcast_ips: HashSet<[u8; 4]> = HashSet::new();
    let mut used_profiles: HashSet<String> = HashSet::new();
    let mut validated_sl: Vec<ValidatedSpineLeaf> = Vec::with_capacity(raw.spine_leaf.len());
    let mut last_switch_or_node_span: Option<usize> = None;

    for sp_sl in raw.spine_leaf {
        let sl_start = sp_sl.span().start;
        last_switch_or_node_span = Some(sl_start);
        let sl = sp_sl.into_inner();
        let name_sp = sl.name.ok_or_else(|| at_err(file, src, sl_start, "spine_leaf is missing 'name'"))?;
        let name_start = name_sp.span().start;
        let name = name_sp.into_inner();
        if !valid_node_name(&name) {
            return Err(at_err(
                file,
                src,
                name_start,
                &format!("invalid spine_leaf name '{name}' (1..=63 [A-Za-z0-9._-], no leading/trailing '.' or '-', not 'localhost')"),
            ));
        }

        let spines_sp = sl.spines.ok_or_else(|| at_err(file, src, sl_start, &format!("spine_leaf '{name}' is missing 'spines'")))?;
        let spines_val = *spines_sp.get_ref();
        if spines_val < 1 {
            return Err(at_err(file, src, spines_sp.span().start, &format!("spines must be >= 1, got {spines_val}")));
        }
        let spines = usize::try_from(spines_val)
            .map_err(|_| at_err(file, src, spines_sp.span().start, &format!("spines out of range: {spines_val}")))?;
        let leaves_sp = sl.leaves.ok_or_else(|| at_err(file, src, sl_start, &format!("spine_leaf '{name}' is missing 'leaves'")))?;
        let leaves_val = *leaves_sp.get_ref();
        if leaves_val < 1 {
            return Err(at_err(file, src, leaves_sp.span().start, &format!("leaves must be >= 1, got {leaves_val}")));
        }
        let leaves = usize::try_from(leaves_val)
            .map_err(|_| at_err(file, src, leaves_sp.span().start, &format!("leaves out of range: {leaves_val}")))?;
        let hpl_sp = sl.hosts_per_leaf.ok_or_else(|| at_err(file, src, sl_start, &format!("spine_leaf '{name}' is missing 'hosts_per_leaf'")))?;
        let hpl_val = *hpl_sp.get_ref();
        if !(1..=245).contains(&hpl_val) {
            return Err(at_err(file, src, hpl_sp.span().start, &format!("hosts_per_leaf must be in 1..=245, got {hpl_val}")));
        }
        let hosts_per_leaf = usize::try_from(hpl_val)
            .map_err(|_| at_err(file, src, hpl_sp.span().start, &format!("hosts_per_leaf out of range: {hpl_val}")))?;
        let sub_sp = sl.subnet.ok_or_else(|| at_err(file, src, sl_start, &format!("spine_leaf '{name}' is missing 'subnet'")))?;

        let block_switches = spines.checked_add(leaves)
            .ok_or_else(|| at_err(file, src, sl_start, "spine_leaf switch count overflow"))?;
        let block_hosts = leaves.checked_mul(hosts_per_leaf)
            .ok_or_else(|| at_err(file, src, sl_start, "spine_leaf host count overflow"))?;
        let block_nodes = block_switches.checked_add(block_hosts)
            .ok_or_else(|| at_err(file, src, sl_start, "spine_leaf node count overflow"))?;
        let block_links = spines.checked_mul(leaves).and_then(|u| u.checked_add(block_hosts))
            .ok_or_else(|| at_err(file, src, sl_start, "spine_leaf link count overflow"))?;

        total_switches = total_switches.checked_add(block_switches)
            .ok_or_else(|| at_err(file, src, sl_start, "total switch count overflow"))?;
        if total_switches > limits.max_switches {
            return Err(at_err(
                file,
                src,
                sl_start,
                &format!("total switches {total_switches} exceeds max {} (raise [limits].max_switches in TOML)", limits.max_switches),
            ));
        }
        total_nodes = total_nodes.checked_add(block_nodes)
            .ok_or_else(|| at_err(file, src, sl_start, "total node count overflow"))?;
        if total_nodes > limits.max_nodes {
            return Err(at_err(
                file,
                src,
                sl_start,
                &format!("total nodes {total_nodes} exceeds max {} (raise [limits].max_nodes in TOML)", limits.max_nodes),
            ));
        }
        total_links = total_links.checked_add(block_links)
            .ok_or_else(|| at_err(file, src, sl_start, "total link count overflow"))?;
        if total_links > limits.max_links {
            return Err(at_err(
                file,
                src,
                sl_start,
                &format!("total links {total_links} exceeds max {} (raise [limits].max_links in TOML)", limits.max_links),
            ));
        }

        let sub = Ipv4Net::from_str(sub_sp.get_ref()).map_err(|e| {
            at_err(file, src, sub_sp.span().start, &format!("invalid subnet '{}': {e}", sub_sp.get_ref()))
        })?;
        if sub.prefix_len() == 0 || sub.prefix_len() > 24 {
            return Err(at_err(file, src, sub_sp.span().start, "spine_leaf subnet prefix must be 1..=24"));
        }
        if sub.addr() != sub.network() {
            return Err(at_err(
                file,
                src,
                sub_sp.span().start,
                &format!("spine_leaf subnet '{sub}' must use canonical network address '{}'", sub.network()),
            ));
        }
        let cap = 1u64 << (24 - sub.prefix_len());
        if (leaves as u64) > cap {
            return Err(at_err(
                file,
                src,
                sub_sp.span().start,
                &format!("spine_leaf subnet '{sub}' holds at most {cap} /24 leaves, got {leaves}"),
            ));
        }
        let mut leaf_nets = Vec::with_capacity(leaves);
        for idx in 0..leaves {
            let leaf_net = Ipv4Net::new(Ipv4Addr::from(u32::from(sub.network()) + (idx as u32) * 256), 24).unwrap();
            if is_all_martian_net(leaf_net) {
                return Err(at_err(
                    file,
                    src,
                    sub_sp.span().start,
                    &format!("martian subnet '{leaf_net}' in spine_leaf '{name}' is not allowed"),
                ));
            }
            broadcast_ips.insert(leaf_net.broadcast().octets());
            leaf_nets.push(leaf_net);
        }

        let sl_ip_mode = match sl.ips {
            Some(sp) => parse_ip_mode(file, src, sp)?,
            None => ip_mode,
        };
        let uplink = match sl.uplink {
            Some(sp) => {
                let sp_start = sp.span().start;
                let pname = sp.into_inner();
                if !profiles.contains_key(&pname) {
                    return Err(at_err(file, src, sp_start, &format!("unknown profile '{pname}'")));
                }
                used_profiles.insert(pname.clone());
                Some((pname, sp_start))
            }
            None => None,
        };
        let downlink = match sl.downlink {
            Some(sp) => {
                let sp_start = sp.span().start;
                let pname = sp.into_inner();
                if !profiles.contains_key(&pname) {
                    return Err(at_err(file, src, sp_start, &format!("unknown profile '{pname}'")));
                }
                used_profiles.insert(pname.clone());
                Some((pname, sp_start))
            }
            None => None,
        };
        let fwd_delay_ns = match sl.fwd_delay {
            Some(sp) => parse_duration(&sp.get_ref().as_str()).map_err(|e| at_err(file, src, sp.span().start, &e))?,
            None => 1_000,
        };
        let private_dirs = sl.private_dirs.map(|sp| *sp.get_ref());
        let cpu_max = match sl.cpu {
            Some(sp) => parse_cpu_quota(&sp.get_ref().as_str())
                .map_err(|e| at_err(file, src, sp.span().start, &e))?,
            None => None,
        };
        let memory_max = match sl.memory {
            Some(sp) => parse_memory_limit(sp.get_ref())
                .map_err(|e| at_err(file, src, sp.span().start, &e))?,
            None => None,
        };
        let pids_max = match sl.pids {
            Some(sp) => Some(
                parse_pids_limit(*sp.get_ref())
                    .map_err(|e| at_err(file, src, sp.span().start, &e))?,
            ),
            None => None,
        };
        let host_mtu = parse_opt_mtu(file, src, sl.host_mtu)?;
        let mounts = match sl.mount {
            Some(raw_mounts) => parse_mount_list(file, src, &format!("spine_leaf '{name}'"), sl_start, raw_mounts)?,
            None => Vec::new(),
        };

        validated_sl.push(ValidatedSpineLeaf {
            line_start: sl_start,
            name_start,
            name,
            spines,
            leaves,
            hosts_per_leaf,
            leaf_nets,
            ip_mode: sl_ip_mode,
            uplink,
            downlink,
            fwd_delay_ns,
            private_dirs,
            cpu_max,
            memory_max,
            pids_max,
            host_mtu,
            mounts,
        });
    }

    for sp_node in &raw.node {
        last_switch_or_node_span = Some(sp_node.span().start);
        total_nodes = total_nodes.checked_add(1)
            .ok_or_else(|| at_err(file, src, sp_node.span().start, "total node count overflow"))?;
        if total_nodes > limits.max_nodes {
            return Err(at_err(
                file,
                src,
                sp_node.span().start,
                &format!("total nodes {total_nodes} exceeds max {} (raise [limits].max_nodes in TOML)", limits.max_nodes),
            ));
        }
        if sp_node.get_ref().kind.as_ref().map(|k| k.get_ref().as_str()) == Some("switch") {
            total_switches = total_switches.checked_add(1)
                .ok_or_else(|| at_err(file, src, sp_node.span().start, "total switch count overflow"))?;
            if total_switches > limits.max_switches {
                return Err(at_err(
                    file,
                    src,
                    sp_node.span().start,
                    &format!("total switches {total_switches} exceeds max {} (raise [limits].max_switches in TOML)", limits.max_switches),
                ));
            }
        }
    }
    for sp_link in &raw.link {
        total_links = total_links.checked_add(1)
            .ok_or_else(|| at_err(file, src, sp_link.span().start, "total link count overflow"))?;
        if total_links > limits.max_links {
            return Err(at_err(
                file,
                src,
                sp_link.span().start,
                &format!("total links {total_links} exceeds max {} (raise [limits].max_links in TOML)", limits.max_links),
            ));
        }
    }

    // Pass 1: expand [[spine_leaf]] blocks, then manual [[node]] entries.
    let mut seen_names: HashMap<String, usize> = HashMap::with_capacity(total_nodes);
    let mut reserved_ips: HashMap<[u8; 4], usize> = HashMap::new();
    let mut pending_nodes: Vec<PendingNode> = Vec::with_capacity(total_nodes);
    let mut pending_gen_links: Vec<PendingGenLink> = Vec::with_capacity(total_links.saturating_sub(raw.link.len()));

    for sl in validated_sl {
        for s in 1..=sl.spines {
            let node_name = format!("{}.spine-{s}", sl.name);
            push_unique_name(&mut seen_names, file, src, &node_name, sl.name_start)?;
            pending_nodes.push(PendingNode {
                line_start: sl.line_start,
                name: node_name,
                tier: Some(0),
                kind: PendingNodeKind::Switch { explicit_ip: None, fwd_delay_ns: sl.fwd_delay_ns },
            });
        }
        for l in 1..=sl.leaves {
            let node_name = format!("{}.leaf-{l}", sl.name);
            push_unique_name(&mut seen_names, file, src, &node_name, sl.name_start)?;
            pending_nodes.push(PendingNode {
                line_start: sl.line_start,
                name: node_name,
                tier: Some(1),
                kind: PendingNodeKind::Switch { explicit_ip: None, fwd_delay_ns: sl.fwd_delay_ns },
            });
        }
        for l in 1..=sl.leaves {
            let leaf_net = sl.leaf_nets[l - 1];
            for h in 1..=sl.hosts_per_leaf {
                let node_name = format!("{}.leaf-{l}.host-{h}", sl.name);
                push_unique_name(&mut seen_names, file, src, &node_name, sl.name_start)?;
                pending_nodes.push(PendingNode {
                    line_start: sl.line_start,
                    name: node_name,
                    tier: Some(2),
                    kind: PendingNodeKind::Machine {
                        nics: vec![PendingNic {
                            line_start: sl.line_start,
                            name: "tun0".into(),
                            ips: PendingMachineIps::FromSubnet { net: leaf_net, mode: sl.ip_mode, min_host: 10 },
                            mtu: sl.host_mtu,
                            default_route: None,
                        }],
                        ip_forward: false,
                        explicit_nics: false,
                        routes: Vec::new(),
                        private_dirs: sl.private_dirs.unwrap_or(default_private_dirs),
                        cpu_max: sl.cpu_max,
                        memory_max: sl.memory_max,
                        pids_max: sl.pids_max,
                        mounts: sl.mounts.clone(),
                    },
                });
            }
        }
        for l in 1..=sl.leaves {
            let leaf_name = format!("{}.leaf-{l}", sl.name);
            for s in 1..=sl.spines {
                pending_gen_links.push(PendingGenLink {
                    a_name: leaf_name.clone(),
                    b_name: format!("{}.spine-{s}", sl.name),
                    profile: sl.uplink.clone(),
                    line_start: sl.line_start,
                });
            }
        }
        for l in 1..=sl.leaves {
            let leaf_name = format!("{}.leaf-{l}", sl.name);
            for h in 1..=sl.hosts_per_leaf {
                pending_gen_links.push(PendingGenLink {
                    a_name: format!("{leaf_name}.host-{h}"),
                    b_name: leaf_name.clone(),
                    profile: sl.downlink.clone(),
                    line_start: sl.line_start,
                });
            }
        }
    }

    let mut gateway_count = 0usize;
    for sp_node in raw.node {
        let node_start = sp_node.span().start;
        let nr = sp_node.into_inner();
        let name_sp = nr.name.ok_or_else(|| at_err(file, src, node_start, "node is missing 'name'"))?;
        let name_start = name_sp.span().start;
        let name = name_sp.into_inner();
        push_unique_name(&mut seen_names, file, src, &name, name_start)?;

        let kind_sp = nr.kind.ok_or_else(|| at_err(file, src, node_start, &format!("node '{name}' is missing 'kind'")))?;
        let kind_start = kind_sp.span().start;
        match kind_sp.get_ref().as_str() {
            "machine" => {
                if let Some(fd) = nr.fwd_delay {
                    return Err(at_err(file, src, fd.span().start, "fwd_delay is only valid on switches"));
                }
                if let Some(sp) = nr.allow_host {
                    return Err(at_err(file, src, sp.span().start, "allow_host is only valid on gateways"));
                }
                if let Some(sp) = nr.allow_internet {
                    return Err(at_err(file, src, sp.span().start, "allow_internet is only valid on gateways"));
                }
                if let Some(sp) = nr.dns {
                    return Err(at_err(file, src, sp.span().start, "dns is only valid on gateways"));
                }
                if let Some(sp) = nr.max_flows {
                    return Err(at_err(file, src, sp.span().start, "max_flows is only valid on gateways"));
                }
                let private_dirs = nr.private_dirs.map(|sp| *sp.get_ref()).unwrap_or(default_private_dirs);
                let cpu_max = match nr.cpu {
                    Some(sp) => parse_cpu_quota(&sp.get_ref().as_str())
                        .map_err(|e| at_err(file, src, sp.span().start, &e))?,
                    None => None,
                };
                let memory_max = match nr.memory {
                    Some(sp) => parse_memory_limit(sp.get_ref())
                        .map_err(|e| at_err(file, src, sp.span().start, &e))?,
                    None => None,
                };
                let pids_max = match nr.pids {
                    Some(sp) => Some(
                        parse_pids_limit(*sp.get_ref())
                            .map_err(|e| at_err(file, src, sp.span().start, &e))?,
                    ),
                    None => None,
                };
                let ip_forward = nr.ip_forward.map(|sp| *sp.get_ref()).unwrap_or(false);
                let mut default_route_true_span: Option<usize> = None;

                let (nics, explicit_nics) = if let Some(raw_nics) = nr.nic {
                    if raw_nics.is_empty() {
                        return Err(at_err(file, src, node_start, &format!("machine '{name}' cannot have empty 'nic'")));
                    }
                    if raw_nics.len() > MAX_NICS_PER_MACHINE {
                        return Err(at_err(
                            file,
                            src,
                            raw_nics[MAX_NICS_PER_MACHINE].span().start,
                            &format!("machine '{name}' has {} NICs, max is {MAX_NICS_PER_MACHINE}", raw_nics.len()),
                        ));
                    }
                    if let Some(sp) = nr.ip {
                        return Err(at_err(file, src, sp.span().start, &format!("machine '{name}' cannot specify top-level 'ip' when [[node.nic]] is used")));
                    }
                    if let Some(sp) = nr.ips {
                        return Err(at_err(file, src, sp.span().start, &format!("machine '{name}' cannot specify top-level 'ips' when [[node.nic]] is used")));
                    }
                    if let Some(sp) = nr.subnet {
                        return Err(at_err(file, src, sp.span().start, &format!("machine '{name}' cannot specify top-level 'subnet' when [[node.nic]] is used")));
                    }
                    if let Some(sp) = nr.mtu {
                        return Err(at_err(file, src, sp.span().start, &format!("machine '{name}' cannot specify top-level 'mtu' when [[node.nic]] is used")));
                    }

                    let mut seen_nic_names: HashMap<String, usize> = HashMap::new();
                    let mut parsed_nics = Vec::with_capacity(raw_nics.len());
                    for (nic_idx, sp_nic) in raw_nics.into_iter().enumerate() {
                        let nic_start = sp_nic.span().start;
                        let nic_raw = sp_nic.into_inner();
                        let (nic_name, nic_name_span) = match nic_raw.name {
                            Some(sp) => {
                                let st = sp.span().start;
                                (sp.into_inner(), st)
                            }
                            None => (format!("tun{nic_idx}"), nic_start),
                        };
                        if !valid_nic_name(&nic_name) {
                            return Err(at_err(
                                file,
                                src,
                                nic_name_span,
                                &format!("invalid NIC name '{nic_name}' on machine '{name}' (1..=15 [A-Za-z0-9._-], no leading/trailing '.' or '-', not 'lo')"),
                            ));
                        }
                        let lower_nic = nic_name.to_ascii_lowercase();
                        if let Some(&prev) = seen_nic_names.get(&lower_nic) {
                            return Err(at_err(
                                file,
                                src,
                                nic_name_span,
                                &format!("duplicate NIC name '{nic_name}' on machine '{name}' (case-insensitive match with line {})", line_at(src, prev)),
                            ));
                        }
                        seen_nic_names.insert(lower_nic, nic_name_span);

                        let mtu = parse_opt_mtu(file, src, nic_raw.mtu)?;
                        let default_route = match nic_raw.default_route {
                            Some(sp) => {
                                let v = *sp.get_ref();
                                if v {
                                    if let Some(prev) = default_route_true_span {
                                        return Err(at_err(
                                            file,
                                            src,
                                            sp.span().start,
                                            &format!("machine '{name}' cannot set default_route = true on more than one NIC (already set at line {})", line_at(src, prev)),
                                        ));
                                    }
                                    default_route_true_span = Some(sp.span().start);
                                }
                                Some(v)
                            }
                            None => None,
                        };
                        let owner = format!("NIC '{nic_name}' on machine '{name}'");
                        let ips = parse_nic_ips(
                            file,
                            src,
                            nic_start,
                            &owner,
                            nic_raw.ip,
                            nic_raw.ips,
                            nic_raw.subnet,
                            ip_mode,
                            &mut reserved_ips,
                            &mut broadcast_ips,
                        )?;
                        parsed_nics.push(PendingNic {
                            line_start: nic_start,
                            name: nic_name,
                            ips,
                            mtu,
                            default_route,
                        });
                    }
                    (parsed_nics, true)
                } else {
                    let mtu = parse_opt_mtu(file, src, nr.mtu)?;
                    let owner = format!("machine '{name}'");
                    let ips = parse_nic_ips(
                        file,
                        src,
                        node_start,
                        &owner,
                        nr.ip,
                        nr.ips,
                        nr.subnet,
                        ip_mode,
                        &mut reserved_ips,
                        &mut broadcast_ips,
                    )?;
                    (
                        vec![PendingNic {
                            line_start: node_start,
                            name: "tun0".into(),
                            ips,
                            mtu,
                            default_route: None,
                        }],
                        false,
                    )
                };

                let mut parsed_routes: Vec<PendingRoute> = Vec::new();
                if let Some(raw_routes) = nr.route {
                    let mut seen_dsts: HashMap<Option<([u8; 4], u8)>, usize> = HashMap::new();
                    let avail_nics: Vec<&str> = nics.iter().map(|n| n.name.as_str()).collect();
                    for sp_r in raw_routes {
                        let r_start = sp_r.span().start;
                        let rr = sp_r.into_inner();
                        let dst_sp = rr.dst.ok_or_else(|| {
                            at_err(file, src, r_start, &format!("route on machine '{name}' is missing 'dst'"))
                        })?;
                        let dst_span = dst_sp.span().start;
                        let dst_str = dst_sp.get_ref();
                        let dst = if dst_str == "default" {
                            None
                        } else {
                            let net = Ipv4Net::from_str(dst_str).map_err(|e| {
                                at_err(file, src, dst_span, &format!("invalid route dst '{dst_str}' on machine '{name}': {e}"))
                            })?;
                            if net.addr() != net.network() {
                                return Err(at_err(
                                    file,
                                    src,
                                    dst_span,
                                    &format!("route dst '{dst_str}' on machine '{name}' must use canonical network address '{}'", net.network()),
                                ));
                            }
                            if net.prefix_len() == 0 {
                                if net.addr() == Ipv4Addr::UNSPECIFIED {
                                    None
                                } else {
                                    return Err(at_err(
                                        file,
                                        src,
                                        dst_span,
                                        &format!("route dst '{dst_str}' prefix length 0 is only valid for 0.0.0.0/0"),
                                    ));
                                }
                            } else {
                                Some((net.network().octets(), net.prefix_len()))
                            }
                        };
                        if dst.is_none() && default_route_true_span.is_some() {
                            return Err(at_err(
                                file,
                                src,
                                dst_span,
                                &format!("machine '{name}' cannot specify both default_route = true and an explicit default route"),
                            ));
                        }
                        if let Some(&prev) = seen_dsts.get(&dst) {
                            return Err(at_err(
                                file,
                                src,
                                dst_span,
                                &format!("duplicate route dst '{dst_str}' on machine '{name}' (already declared at line {})", line_at(src, prev)),
                            ));
                        }
                        seen_dsts.insert(dst, dst_span);

                        let dev_sp = rr.dev.ok_or_else(|| {
                            at_err(file, src, r_start, &format!("route on machine '{name}' is missing 'dev'"))
                        })?;
                        let dev_span = dev_sp.span().start;
                        let dev_name = dev_sp.into_inner();
                        let nic_idx = nics.iter().position(|n| n.name == dev_name).ok_or_else(|| {
                            at_err(
                                file,
                                src,
                                dev_span,
                                &format!(
                                    "route on machine '{name}' references unknown dev '{dev_name}' (available: {})",
                                    avail_nics.join(", ")
                                ),
                            )
                        })?;

                        let onlink_sp = rr.onlink;
                        let onlink = onlink_sp.as_ref().map(|sp| *sp.get_ref()).unwrap_or(false);
                        let gw = match rr.gw {
                            Some(gw_sp) => {
                                let gw_span = gw_sp.span().start;
                                let ip = Ipv4Addr::from_str(gw_sp.get_ref()).map_err(|e| {
                                    at_err(file, src, gw_span, &format!("invalid route gw '{}' via dev '{dev_name}' on machine '{name}': {e}", gw_sp.get_ref()))
                                })?;
                                let octs = ip.octets();
                                if is_martian(octs) {
                                    return Err(at_err(
                                        file,
                                        src,
                                        gw_span,
                                        &format!("martian route gw {ip} via dev '{dev_name}' on machine '{name}' is not allowed"),
                                    ));
                                }
                                Some((octs, gw_span))
                            }
                            None => {
                                if onlink {
                                    let onlink_span = onlink_sp.map(|sp| sp.span().start).unwrap_or(r_start);
                                    return Err(at_err(
                                        file,
                                        src,
                                        onlink_span,
                                        &format!("route via dev '{dev_name}' on machine '{name}': onlink requires gw"),
                                    ));
                                }
                                None
                            }
                        };

                        parsed_routes.push(PendingRoute {
                            line_start: r_start,
                            dst,
                            dst_span,
                            nic_idx,
                            dev_name,
                            gw,
                            onlink,
                        });
                    }
                }

                let parsed_mounts = match nr.mount {
                    Some(raw_mounts) => parse_mount_list(file, src, &format!("machine '{name}'"), node_start, raw_mounts)?,
                    None => Vec::new(),
                };

                pending_nodes.push(PendingNode {
                    line_start: node_start,
                    name,
                    tier: None,
                    kind: PendingNodeKind::Machine {
                        nics,
                        ip_forward,
                        explicit_nics,
                        routes: parsed_routes,
                        private_dirs,
                        cpu_max,
                        memory_max,
                        pids_max,
                        mounts: parsed_mounts,
                    },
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
                if let Some(s) = nr.ip_forward {
                    return Err(at_err(file, src, s.span().start, "ip_forward is only valid on machines"));
                }
                if let Some(s) = nr.private_dirs {
                    return Err(at_err(file, src, s.span().start, "private_dirs is only valid on machines"));
                }
                if let Some(s) = nr.cpu {
                    return Err(at_err(file, src, s.span().start, "cpu is only valid on machines"));
                }
                if let Some(s) = nr.memory {
                    return Err(at_err(file, src, s.span().start, "memory is only valid on machines"));
                }
                if let Some(s) = nr.pids {
                    return Err(at_err(file, src, s.span().start, "pids is only valid on machines"));
                }
                if let Some(s) = nr.allow_host {
                    return Err(at_err(file, src, s.span().start, "allow_host is only valid on gateways"));
                }
                if let Some(s) = nr.allow_internet {
                    return Err(at_err(file, src, s.span().start, "allow_internet is only valid on gateways"));
                }
                if let Some(s) = nr.dns {
                    return Err(at_err(file, src, s.span().start, "dns is only valid on gateways"));
                }
                if let Some(s) = nr.max_flows {
                    return Err(at_err(file, src, s.span().start, "max_flows is only valid on gateways"));
                }
                if let Some(nics) = nr.nic {
                    let sp = nics.first().map(|s| s.span().start).unwrap_or(node_start);
                    return Err(at_err(file, src, sp, "[[node.nic]] is only valid on machines"));
                }
                if let Some(routes) = nr.route {
                    let sp = routes.first().map(|s| s.span().start).unwrap_or(node_start);
                    return Err(at_err(file, src, sp, "[[node.route]] is only valid on machines"));
                }
                if let Some(mounts) = nr.mount {
                    let sp = mounts.first().map(|s| s.span().start).unwrap_or(node_start);
                    return Err(at_err(file, src, sp, "[[node.mount]] is only valid on machines"));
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
                    tier: None,
                    kind: PendingNodeKind::Switch { explicit_ip, fwd_delay_ns },
                });
            }
            "gateway" => {
                gateway_count += 1;
                if gateway_count > 1 {
                    return Err(at_err(
                        file,
                        src,
                        node_start,
                        "at most one 'gateway' node is allowed per topology",
                    ));
                }
                if let Some(s) = nr.ips {
                    return Err(at_err(file, src, s.span().start, "ips is only valid on machines"));
                }
                if let Some(s) = nr.subnet {
                    return Err(at_err(file, src, s.span().start, "subnet is only valid on machines"));
                }
                if let Some(s) = nr.mtu {
                    return Err(at_err(file, src, s.span().start, "mtu is only valid on machines (set link mtu instead)"));
                }
                if let Some(s) = nr.fwd_delay {
                    return Err(at_err(file, src, s.span().start, "fwd_delay is only valid on switches"));
                }
                if let Some(s) = nr.ip_forward {
                    return Err(at_err(file, src, s.span().start, "ip_forward is only valid on machines"));
                }
                if let Some(s) = nr.private_dirs {
                    return Err(at_err(file, src, s.span().start, "private_dirs is only valid on machines"));
                }
                if let Some(s) = nr.cpu {
                    return Err(at_err(file, src, s.span().start, "cpu is only valid on machines"));
                }
                if let Some(s) = nr.memory {
                    return Err(at_err(file, src, s.span().start, "memory is only valid on machines"));
                }
                if let Some(s) = nr.pids {
                    return Err(at_err(file, src, s.span().start, "pids is only valid on machines"));
                }
                if let Some(nics) = nr.nic {
                    let sp = nics.first().map(|s| s.span().start).unwrap_or(node_start);
                    return Err(at_err(file, src, sp, "[[node.nic]] is only valid on machines"));
                }
                if let Some(routes) = nr.route {
                    let sp = routes.first().map(|s| s.span().start).unwrap_or(node_start);
                    return Err(at_err(file, src, sp, "[[node.route]] is only valid on machines"));
                }
                if let Some(mounts) = nr.mount {
                    let sp = mounts.first().map(|s| s.span().start).unwrap_or(node_start);
                    return Err(at_err(file, src, sp, "[[node.mount]] is only valid on machines"));
                }

                let explicit_ip = match nr.ip {
                    Some(sp) => {
                        let start = sp.span().start;
                        let net = parse_gateway_ip(sp.get_ref()).map_err(|e| at_err(file, src, start, &e))?;
                        let octs = net.addr().octets();
                        if is_martian(octs) {
                            return Err(at_err(file, src, start, &format!("martian IP {} is not allowed", net.addr())));
                        }
                        if net.prefix_len() <= 30 {
                            let u = u32::from(net.addr());
                            if u == u32::from(net.network()) || u == u32::from(net.broadcast()) {
                                return Err(at_err(
                                    file,
                                    src,
                                    start,
                                    &format!("IP {} is network or broadcast address of {net}", net.addr()),
                                ));
                            }
                            broadcast_ips.insert(net.broadcast().octets());
                        }
                        if let Some(&prev) = reserved_ips.get(&octs) {
                            return Err(at_err(
                                file,
                                src,
                                start,
                                &format!("duplicate IP {} (already used at line {})", net.addr(), line_at(src, prev)),
                            ));
                        }
                        reserved_ips.insert(octs, start);
                        Some(octs)
                    }
                    None => None,
                };

                let allow_host = nr.allow_host.map(|sp| *sp.get_ref()).unwrap_or(false);
                let allow_internet = nr.allow_internet.map(|sp| *sp.get_ref()).unwrap_or(true);
                if !allow_host && !allow_internet {
                    return Err(at_err(
                        file,
                        src,
                        node_start,
                        &format!("gateway '{name}' cannot set both allow_host = false and allow_internet = false"),
                    ));
                }

                let dns = match nr.dns {
                    Some(sp) => {
                        let start = sp.span().start;
                        match sp.get_ref().as_str() {
                            "auto" => GatewayDnsMode::Auto,
                            "off" => GatewayDnsMode::Off,
                            other => {
                                let ip = Ipv4Addr::from_str(other).map_err(|e| {
                                    at_err(file, src, start, &format!("gateway dns must be 'auto', 'off', or IPv4 address, got '{other}': {e}"))
                                })?;
                                let octs = ip.octets();
                                if octs[0] == 0 || (octs[0] & 0xf0) == 0xe0 || octs == [255, 255, 255, 255] {
                                    return Err(at_err(file, src, start, &format!("invalid gateway dns IP {ip}")));
                                }
                                GatewayDnsMode::Ip(octs)
                            }
                        }
                    }
                    None => GatewayDnsMode::Auto,
                };

                let max_flows = match nr.max_flows {
                    Some(sp) => {
                        let start = sp.span().start;
                        let v = sp.into_inner();
                        if !(1..=16_384).contains(&v) {
                            return Err(at_err(file, src, start, &format!("gateway max_flows must be in 1..=16384, got {v}")));
                        }
                        v as usize
                    }
                    None => 512,
                };

                pending_nodes.push(PendingNode {
                    line_start: node_start,
                    name,
                    tier: None,
                    kind: PendingNodeKind::Gateway {
                        explicit_ip,
                        allow_host,
                        allow_internet,
                        dns,
                        max_flows,
                    },
                });
            }
            other => {
                return Err(at_err(
                    file,
                    src,
                    kind_start,
                    &format!("node kind must be 'machine', 'switch', or 'gateway', got '{other}'"),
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
    let mut infra_alloc = SubnetCursor::new_from_offset(infra, 1);
    let mut subnet_cursors: HashMap<(u32, u8, u32), SubnetCursor> = HashMap::new();

    let mut nodes = Vec::with_capacity(pending_nodes.len());
    let mut machines = Vec::new();
    let mut switches = Vec::new();
    let mut gateways = Vec::new();
    let mut node_by_name = HashMap::with_capacity(pending_nodes.len());
    let mut machine_by_name = HashMap::new();
    let mut nic_explicit_mtu: Vec<Vec<Option<usize>>> = Vec::new();
    let mut machine_explicit_nics: Vec<bool> = Vec::new();
    let mut pending_routes_per_machine: Vec<Vec<PendingRoute>> = Vec::new();
    let mut pending_mounts_per_machine: Vec<Vec<PendingMount>> = Vec::new();
    let mut tun_owner: Vec<(usize, usize)> = Vec::new();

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
                nodes.push(NodeSpec {
                    name: pn.name,
                    kind: NodeKind::Switch(sid),
                    ips: vec![infra_ip],
                    tier: pn.tier,
                    is_transit: true,
                });
            }
            PendingNodeKind::Gateway {
                explicit_ip,
                allow_host,
                allow_internet,
                dns,
                max_flows,
            } => {
                let gwid = gateways.len();
                let gw_ip = match explicit_ip {
                    Some(ip) => ip,
                    None => infra_alloc.next_sequential(&reserved_ips, &broadcast_ips).ok_or_else(|| {
                        at_err(
                            file,
                            src,
                            pn.line_start,
                            &format!("infra pool {infra} exhausted while allocating IP for gateway '{}'", pn.name),
                        )
                    })?,
                };
                if explicit_ip.is_none() {
                    reserved_ips.insert(gw_ip, pn.line_start);
                }
                gateways.push(GatewaySpec {
                    name: pn.name.clone(),
                    ip: gw_ip,
                    allow_host,
                    allow_internet,
                    dns,
                    max_flows,
                });
                nodes.push(NodeSpec {
                    name: pn.name,
                    kind: NodeKind::Gateway(gwid),
                    ips: vec![gw_ip],
                    tier: pn.tier,
                    is_transit: false,
                });
            }
            PendingNodeKind::Machine {
                nics,
                ip_forward,
                explicit_nics,
                routes,
                private_dirs,
                cpu_max,
                memory_max,
                pids_max,
                mounts,
            } => {
                let mid = machines.len();
                let mut resolved_nics = Vec::with_capacity(nics.len());
                let mut explicit_mtus = Vec::with_capacity(nics.len());
                let mut plain_ips = Vec::new();

                for (nic_idx, pnic) in nics.into_iter().enumerate() {
                    let resolved_ips = match pnic.ips {
                        PendingMachineIps::Explicit(v) => v,
                        PendingMachineIps::FromSubnet { net, mode, min_host } => {
                            let ip = match mode {
                                IpMode::Sequential => {
                                    let key = (u32::from(net.network()), net.prefix_len(), min_host);
                                    let cur = subnet_cursors.entry(key).or_insert_with(|| SubnetCursor::new_from_offset(net, min_host));
                                    cur.next_sequential(&reserved_ips, &broadcast_ips)
                                }
                                IpMode::Random => {
                                    if !explicit_nics {
                                        alloc_random_host(net, min_host, seed, nid, &reserved_ips, &broadcast_ips)
                                    } else {
                                        alloc_random_nic_host(net, min_host, seed, nid, nic_idx, &reserved_ips, &broadcast_ips)
                                    }
                                }
                            }
                            .ok_or_else(|| {
                                at_err(
                                    file,
                                    src,
                                    pnic.line_start,
                                    &format!("subnet {net} exhausted while allocating IP for machine '{}'", pn.name),
                                )
                            })?;
                            reserved_ips.insert(ip, pnic.line_start);
                            vec![(ip, net.prefix_len())]
                        }
                    };
                    for &(ip, _) in &resolved_ips {
                        plain_ips.push(ip);
                    }
                    let tun_id = tun_owner.len();
                    tun_owner.push((mid, nic_idx));
                    explicit_mtus.push(pnic.mtu);
                    resolved_nics.push(NicSpec {
                        name: pnic.name,
                        ips: resolved_ips,
                        mtu: pnic.mtu.unwrap_or(1500),
                        out_port: None,
                        link_id: None,
                        tun_id,
                        default_route: pnic.default_route,
                    });
                }

                machine_by_name.insert(pn.name.clone(), mid);
                nic_explicit_mtu.push(explicit_mtus);
                machine_explicit_nics.push(explicit_nics);
                pending_routes_per_machine.push(routes);
                pending_mounts_per_machine.push(mounts);
                machines.push(MachineSpec {
                    name: pn.name.clone(),
                    nics: resolved_nics,
                    ip_forward,
                    routes: Vec::new(),
                    private_dirs,
                    cpu_max,
                    memory_max,
                    pids_max,
                    mounts: Vec::new(),
                });
                nodes.push(NodeSpec {
                    name: pn.name,
                    kind: NodeKind::Machine(mid),
                    ips: plain_ips,
                    tier: pn.tier,
                    is_transit: ip_forward,
                });
            }
        }
    }

    // Post-allocation route feasibility validation (after Pass 2 so all allocated IPs & broadcasts are known).
    for (mid, pending_routes) in pending_routes_per_machine.into_iter().enumerate() {
        let m = &machines[mid];
        let mut connected_all: HashSet<([u8; 4], u8)> = HashSet::new();
        for nic in &m.nics {
            for &(ip, prefix) in &nic.ips {
                if prefix < 32 {
                    let net = Ipv4Net::new(Ipv4Addr::from(ip), prefix).unwrap().network().octets();
                    connected_all.insert((net, prefix));
                }
            }
        }

        for pr in &pending_routes {
            if let Some((dst_net, dst_p)) = pr.dst {
                if dst_p < 32 && connected_all.contains(&(dst_net, dst_p)) {
                    return Err(at_err(
                        file,
                        src,
                        pr.dst_span,
                        &format!(
                            "route dst {}/{dst_p} via dev '{}' collides with kernel connected subnet route on machine '{}'",
                            fmt_ip(dst_net),
                            pr.dev_name,
                            m.name
                        ),
                    ));
                }
            }
            if let Some((gw_ip, gw_span)) = pr.gw {
                if m.has_ip(gw_ip) {
                    return Err(at_err(
                        file,
                        src,
                        gw_span,
                        &format!(
                            "route gw {} via dev '{}' is a local IP on machine '{}'",
                            fmt_ip(gw_ip),
                            pr.dev_name,
                            m.name
                        ),
                    ));
                }
                if broadcast_ips.contains(&gw_ip) {
                    return Err(at_err(
                        file,
                        src,
                        gw_span,
                        &format!(
                            "route gw {} via dev '{}' collides with a subnet broadcast address on machine '{}'",
                            fmt_ip(gw_ip),
                            pr.dev_name,
                            m.name
                        ),
                    ));
                }
                if !pr.onlink {
                    let gw_addr = Ipv4Addr::from(gw_ip);
                    let in_connected = m.nics[pr.nic_idx].ips.iter().any(|&(nic_ip, nic_p)| {
                        if nic_p >= 32 {
                            return false;
                        }
                        let net = Ipv4Net::new(Ipv4Addr::from(nic_ip), nic_p).unwrap();
                        net.contains(&gw_addr)
                            && (nic_p == 31 || (gw_addr != net.network() && gw_addr != net.broadcast()))
                    });
                    let in_scope_link_route = pending_routes.iter().any(|r2| {
                        r2.nic_idx == pr.nic_idx
                            && r2.gw.is_none()
                            && match r2.dst {
                                None => true,
                                Some((r2_net, r2_p)) => {
                                    Ipv4Net::new(Ipv4Addr::from(r2_net), r2_p).unwrap().contains(&gw_addr)
                                }
                            }
                    });
                    if !in_connected && !in_scope_link_route {
                        return Err(at_err(
                            file,
                            src,
                            gw_span,
                            &format!(
                                "route on line {} gw {} is not reachable via dev '{}' on machine '{}' (set onlink = true if using /32 unnumbered link)",
                                line_at(src, pr.line_start),
                                fmt_ip(gw_ip),
                                pr.dev_name,
                                m.name
                            ),
                        ));
                    }
                }
            }
        }

        let mut routes: Vec<RouteSpec> = pending_routes
            .into_iter()
            .map(|pr| RouteSpec {
                dst: pr.dst,
                gw: pr.gw.map(|(ip, _)| ip),
                onlink: pr.onlink,
                nic_idx: pr.nic_idx,
            })
            .collect();
        let has_explicit_default = routes.iter().any(|r| r.dst.is_none());
        if !has_explicit_default {
            if m.nics.len() == 1 {
                if m.nics[0].default_route != Some(false) {
                    routes.push(RouteSpec { dst: None, gw: None, onlink: false, nic_idx: 0 });
                }
            } else if let Some(k) = m.nics.iter().position(|n| n.default_route == Some(true)) {
                routes.push(RouteSpec { dst: None, gw: None, onlink: false, nic_idx: k });
            }
        }
        // Scope-link routes (gw == None) must be installed before gateway routes.
        routes.sort_by_key(|r| r.gw.is_some());
        machines[mid].routes = routes;
    }

    let route_span = limits_span.or(last_switch_or_node_span).unwrap_or(0);
    let total_dest_ips = nodes
        .iter()
        .try_fold(0usize, |acc, n| acc.checked_add(n.ips.len()))
        .ok_or_else(|| at_err(file, src, route_span, "total destination IP count overflow"))?;
    let route_entries = switches.len().checked_mul(total_dest_ips).ok_or_else(|| {
        at_err(
            file,
            src,
            route_span,
            &format!(
                "route table budget overflow: {} switches * {total_dest_ips} dest_ips (raise [limits].max_route_entries in TOML)",
                switches.len()
            ),
        )
    })?;
    if route_entries > limits.max_route_entries {
        return Err(at_err(
            file,
            src,
            route_span,
            &format!(
                "route table budget exceeded: {} switches * {total_dest_ips} dest_ips = {route_entries} > max {} (raise [limits].max_route_entries in TOML)",
                switches.len(),
                limits.max_route_entries,
            ),
        ));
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
                    if machines[mid].nics.iter().all(|n| n.ips.is_empty()) {
                        return Err(at_err(file, src, start, &format!("dns machine '{target}' has no IPs")));
                    }
                    Some(mid)
                }
                NodeKind::Switch(_) => {
                    return Err(at_err(file, src, start, &format!("dns target '{target}' must be a machine, not a switch")));
                }
                NodeKind::Gateway(_) => {
                    return Err(at_err(file, src, start, &format!("dns target '{target}' must be a machine, not a gateway")));
                }
            }
        }
        None => None,
    };

    // Parse links, compute effective configs, enforce <=1 link per NIC, parallel link naming.
    let mut pair_totals: HashMap<(usize, usize), usize> = HashMap::new();
    let mut resolved_links: Vec<ResolvedLink> = Vec::with_capacity(total_links);
    let mut nic_link_count: Vec<Vec<usize>> = machines.iter().map(|m| vec![0usize; m.nics.len()]).collect();

    for gl in pending_gen_links {
        let a_node = node_by_name[&gl.a_name];
        let b_node = node_by_name[&gl.b_name];
        let a_nic = matches!(nodes[a_node].kind, NodeKind::Machine(_)).then_some(0);
        let b_nic = matches!(nodes[b_node].kind, NodeKind::Machine(_)).then_some(0);
        resolved_links.push(resolve_link_ports(
            file,
            src,
            a_node,
            b_node,
            a_nic,
            b_nic,
            gl.line_start,
            gl.line_start,
            gl.line_start,
            gl.line_start,
            gl.profile.as_ref(),
            None,
            None,
            None,
            &nodes,
            &machines,
            &machine_explicit_nics,
            &switches,
            &profiles,
            &mut used_profiles,
            &mut nic_link_count,
            &mut pair_totals,
        )?);
    }

    for sp_link in raw.link {
        let link_start = sp_link.span().start;
        let lr = sp_link.into_inner();
        let between_sp = lr.between.ok_or_else(|| at_err(file, src, link_start, "link is missing 'between'"))?;
        let between_start = between_sp.span().start;
        let ends = between_sp.into_inner();
        if ends.len() != 2 {
            return Err(at_err(file, src, between_start, "link 'between' must have exactly 2 node names"));
        }
        let a_raw = ends[0].get_ref();
        let b_raw = ends[1].get_ref();
        let a_span = ends[0].span().start;
        let b_span = ends[1].span().start;
        let (a_node, a_nic) = resolve_toml_link_endpoint(file, src, a_raw, a_span, &node_by_name, &nodes, &machines)?;
        let (b_node, b_nic) = resolve_toml_link_endpoint(file, src, b_raw, b_span, &node_by_name, &nodes, &machines)?;

        let prof_spec = lr.profile.as_ref().map(|sp| (sp.get_ref().clone(), sp.span().start));
        let link_layer = parse_port_layer(file, src, as_port_fields!(lr))?;
        let ab_layer = match lr.a_to_b {
            Some(ref sp) => Some(parse_port_layer(file, src, as_port_fields!(sp.get_ref()))?),
            None => None,
        };
        let ba_layer = match lr.b_to_a {
            Some(ref sp) => Some(parse_port_layer(file, src, as_port_fields!(sp.get_ref()))?),
            None => None,
        };
        resolved_links.push(resolve_link_ports(
            file,
            src,
            a_node,
            b_node,
            a_nic,
            b_nic,
            a_span,
            b_span,
            between_start,
            link_start,
            prof_spec.as_ref(),
            Some(&link_layer),
            ab_layer.as_ref(),
            ba_layer.as_ref(),
            &nodes,
            &machines,
            &machine_explicit_nics,
            &switches,
            &profiles,
            &mut used_profiles,
            &mut nic_link_count,
            &mut pair_totals,
        )?);
    }

    // Validate unused profiles against defaults too.
    for (pname, layer) in &profiles {
        if !used_profiles.contains(pname) {
            let mut eff = PortLayer::defaults();
            layer.apply_to(&mut eff);
            validate_effective(file, src, &eff)?;
        }
    }

    // Build ports, links, per-NIC out_port/link_id, and apply per-NIC default MTU from outgoing port.
    let mut pair_seen: HashMap<(usize, usize), usize> = HashMap::new();
    let mut ports = Vec::with_capacity(resolved_links.len() * 2);
    let mut links = Vec::with_capacity(resolved_links.len());
    let link_count = resolved_links.len();

    for rl in resolved_links {
        let _ = rl.line_start;
        let pair = (rl.a_node.min(rl.b_node), rl.a_node.max(rl.b_node));
        let total = pair_totals[&pair];
        let idx = *pair_seen.get(&pair).unwrap_or(&0);
        pair_seen.insert(pair, idx + 1);
        let parallel_idx = (total > 1).then_some(idx);
        let suffix = if total > 1 { format!("#{idx}") } else { String::new() };
        let name_ab = format!("{}->{}{suffix}", nodes[rl.a_node].name, nodes[rl.b_node].name);
        let name_ba = format!("{}->{}{suffix}", nodes[rl.b_node].name, nodes[rl.a_node].name);

        let pid_ab = ports.len();
        ports.push(PortSpec {
            id: pid_ab,
            name: name_ab,
            src_node: rl.a_node,
            dst_node: rl.b_node,
            src_nic: rl.a_nic,
            dst_nic: rl.b_nic,
            cost: rl.eff_ab.cost,
            cfg: rl.eff_ab.cfg,
        });
        let pid_ba = ports.len();
        ports.push(PortSpec {
            id: pid_ba,
            name: name_ba,
            src_node: rl.b_node,
            dst_node: rl.a_node,
            src_nic: rl.b_nic,
            dst_nic: rl.a_nic,
            cost: rl.eff_ba.cost,
            cfg: rl.eff_ba.cfg,
        });

        let link_id = links.len();
        links.push(LinkSpec {
            id: link_id,
            a_node: rl.a_node,
            b_node: rl.b_node,
            a_nic: rl.a_nic,
            b_nic: rl.b_nic,
            port_ab: pid_ab,
            port_ba: pid_ba,
            parallel_idx,
        });

        if let (NodeKind::Machine(mid), Some(nic_idx)) = (nodes[rl.a_node].kind, rl.a_nic) {
            machines[mid].nics[nic_idx].out_port = Some(pid_ab);
            machines[mid].nics[nic_idx].link_id = Some(link_id);
        }
        if let (NodeKind::Machine(mid), Some(nic_idx)) = (nodes[rl.b_node].kind, rl.b_nic) {
            machines[mid].nics[nic_idx].out_port = Some(pid_ba);
            machines[mid].nics[nic_idx].link_id = Some(link_id);
        }
    }

    let mut ip_to_nic = HashMap::new();
    let mut known_topo_ips = HashSet::new();
    for (mid, m) in machines.iter_mut().enumerate() {
        for (nic_idx, nic) in m.nics.iter_mut().enumerate() {
            if let Some(mtu) = nic_explicit_mtu[mid][nic_idx] {
                nic.mtu = mtu;
            } else if let Some(pid) = nic.out_port {
                nic.mtu = ports[pid].cfg.mtu;
            } else {
                nic.mtu = 1500;
            }
            for &(ip, _) in &nic.ips {
                ip_to_nic.insert(u32::from_be_bytes(ip), (mid, nic_idx));
                known_topo_ips.insert(ip);
            }
        }
    }
    for s in &switches {
        known_topo_ips.insert(s.infra_ip);
    }
    let total_nics = tun_owner.len();

    if raw.service.len() > MAX_SERVICES {
        return Err(at_err(
            file,
            src,
            raw.service[MAX_SERVICES].span().start,
            &format!("too many [[service]] entries ({}), max is {MAX_SERVICES}", raw.service.len()),
        ));
    }
    let mut services = Vec::with_capacity(raw.service.len());
    let mut seen_service_names: HashMap<String, usize> = HashMap::with_capacity(raw.service.len());
    for sp_svc in raw.service {
        let svc_start = sp_svc.span().start;
        let sr = sp_svc.into_inner();
        let name_sp = sr.name.ok_or_else(|| at_err(file, src, svc_start, "service is missing 'name'"))?;
        let name_start = name_sp.span().start;
        let name = name_sp.into_inner();
        if !valid_service_name(&name) {
            return Err(at_err(
                file,
                src,
                name_start,
                &format!("invalid service name '{name}' (must be 1..=63 chars of [A-Za-z0-9._-], not '.' or '..')"),
            ));
        }
        let lower_name = name.to_ascii_lowercase();
        if let Some(&prev) = seen_service_names.get(&lower_name) {
            return Err(at_err(
                file,
                src,
                name_start,
                &format!("duplicate service name '{name}' (case-insensitive match with line {})", line_at(src, prev)),
            ));
        }
        seen_service_names.insert(lower_name, name_start);

        let mach_sp = sr.machine.ok_or_else(|| at_err(file, src, svc_start, &format!("service '{name}' is missing 'machine'")))?;
        let mach_start = mach_sp.span().start;
        let machine = mach_sp.into_inner();
        let &nid = node_by_name.get(&machine).ok_or_else(|| {
            at_err(file, src, mach_start, &format!("service '{name}' references unknown machine '{machine}'"))
        })?;
        let machine_id = match nodes[nid].kind {
            NodeKind::Machine(mid) => mid,
            NodeKind::Switch(_) | NodeKind::Gateway(_) => {
                return Err(at_err(
                    file,
                    src,
                    mach_start,
                    &format!("service '{name}' target '{machine}' must be a machine"),
                ));
            }
        };

        let cmd_sp = sr.cmd.ok_or_else(|| at_err(file, src, svc_start, &format!("service '{name}' is missing 'cmd'")))?;
        let cmd_start = cmd_sp.span().start;
        let raw_cmd = cmd_sp.into_inner();
        if raw_cmd.is_empty() {
            return Err(at_err(file, src, cmd_start, &format!("service '{name}' cmd cannot be empty")));
        }
        let mut cmd = Vec::with_capacity(raw_cmd.len());
        for (idx, arg_sp) in raw_cmd.into_iter().enumerate() {
            let arg_start = arg_sp.span().start;
            let arg = arg_sp.into_inner();
            if idx == 0 && arg.is_empty() {
                return Err(at_err(file, src, arg_start, &format!("service '{name}' cmd[0] cannot be empty")));
            }
            if arg.contains('\0') {
                return Err(at_err(file, src, arg_start, &format!("service '{name}' cmd[{idx}] contains NUL byte")));
            }
            cmd.push(arg);
        }

        let mut env = BTreeMap::new();
        if let Some(env_sp) = sr.env {
            let env_start = env_sp.span().start;
            for (k, v_sp) in env_sp.into_inner() {
                let v_start = v_sp.span().start;
                let v = v_sp.into_inner();
                if k.is_empty() || k.contains('=') || k.contains('\0') {
                    return Err(at_err(
                        file,
                        src,
                        env_start,
                        &format!("service '{name}' has invalid env key '{k}'"),
                    ));
                }
                if v.contains('\0') {
                    return Err(at_err(
                        file,
                        src,
                        v_start,
                        &format!("service '{name}' env '{k}' contains NUL byte"),
                    ));
                }
                env.insert(k, v);
            }
        }

        let workdir = match sr.workdir {
            Some(sp) => {
                let wd_start = sp.span().start;
                let wd = sp.into_inner();
                if wd.is_empty() || wd.contains('\0') {
                    return Err(at_err(
                        file,
                        src,
                        wd_start,
                        &format!("service '{name}' workdir must be non-empty without NUL bytes"),
                    ));
                }
                Some(wd)
            }
            None => None,
        };

        let restart = match sr.restart {
            Some(sp) => {
                let r_start = sp.span().start;
                match sp.get_ref().as_str() {
                    "never" => RestartPolicy::Never,
                    "on-failure" => RestartPolicy::OnFailure,
                    "always" => RestartPolicy::Always,
                    other => {
                        return Err(at_err(
                            file,
                            src,
                            r_start,
                            &format!("service '{name}' restart must be 'never', 'on-failure', or 'always', got '{other}'"),
                        ));
                    }
                }
            }
            None => RestartPolicy::Never,
        };

        let restart_delay_ns = match sr.restart_delay {
            Some(sp) => {
                let d = parse_duration(&sp.get_ref().as_str()).map_err(|e| at_err(file, src, sp.span().start, &e))?;
                if !(50_000_000..=60_000_000_000).contains(&d) {
                    return Err(at_err(
                        file,
                        src,
                        sp.span().start,
                        &format!("service '{name}' restart_delay must be 50ms..=60s"),
                    ));
                }
                d
            }
            None => 500_000_000,
        };

        let start_after_ns = match sr.start_after {
            Some(sp) => {
                let d = parse_duration(&sp.get_ref().as_str()).map_err(|e| at_err(file, src, sp.span().start, &e))?;
                if d > 300_000_000_000 {
                    return Err(at_err(
                        file,
                        src,
                        sp.span().start,
                        &format!("service '{name}' start_after must be 0s..=300s"),
                    ));
                }
                d
            }
            None => 0,
        };

        let ready_tcp = match sr.ready_tcp {
            Some(sp) => {
                let v = *sp.get_ref();
                if !(1..=65535).contains(&v) {
                    return Err(at_err(
                        file,
                        src,
                        sp.span().start,
                        &format!("service '{name}' ready_tcp must be 1..=65535, got {v}"),
                    ));
                }
                Some(v as u16)
            }
            None => None,
        };

        let ready_timeout_ns = match sr.ready_timeout {
            Some(sp) => {
                let d = parse_duration(&sp.get_ref().as_str()).map_err(|e| at_err(file, src, sp.span().start, &e))?;
                if !(100_000_000..=300_000_000_000).contains(&d) {
                    return Err(at_err(
                        file,
                        src,
                        sp.span().start,
                        &format!("service '{name}' ready_timeout must be 100ms..=300s"),
                    ));
                }
                d
            }
            None => 10_000_000_000,
        };

        services.push(ServiceSpec {
            name,
            machine,
            machine_id,
            cmd,
            env,
            workdir,
            restart,
            restart_delay_ns,
            start_after_ns,
            ready_tcp,
            ready_timeout_ns,
        });
    }

    // Parse & validate [[share]] blocks, then resolve each machine's [[node.mount]] / [[spine_leaf.mount]].
    if raw.share.len() > MAX_SHARES {
        return Err(at_err(
            file,
            src,
            raw.share[MAX_SHARES].span().start,
            &format!("too many shares ({}), max is {MAX_SHARES}", raw.share.len()),
        ));
    }
    let mut shares: Vec<ShareSpec> = Vec::with_capacity(raw.share.len());
    let mut share_by_name: HashMap<String, (usize, usize)> = HashMap::with_capacity(raw.share.len());
    let mut used_server_ports: HashMap<(usize, u16), usize> = HashMap::new();
    for sp_sh in raw.share {
        let sh_start = sp_sh.span().start;
        let sh = sp_sh.into_inner();
        let name_sp = sh
            .name
            .ok_or_else(|| at_err(file, src, sh_start, "share is missing 'name'"))?;
        let name_start = name_sp.span().start;
        let name = name_sp.into_inner();
        if !valid_sim(&name) {
            return Err(at_err(
                file,
                src,
                name_start,
                &format!("invalid share name '{name}' (use [A-Za-z0-9_.-]+, max 32 chars)"),
            ));
        }
        let lower = name.to_ascii_lowercase();
        if let Some(&(_, prev)) = share_by_name.get(&lower) {
            return Err(at_err(
                file,
                src,
                name_start,
                &format!("duplicate share name '{name}' (already defined at line {})", line_at(src, prev)),
            ));
        }

        let srv_sp = sh
            .server
            .ok_or_else(|| at_err(file, src, sh_start, &format!("share '{name}' is missing 'server'")))?;
        let srv_start = srv_sp.span().start;
        let server = srv_sp.into_inner();
        let server_machine_id = match node_by_name.get(&server).copied() {
            Some(nid) => match nodes[nid].kind {
                NodeKind::Machine(mid) => mid,
                _ => {
                    return Err(at_err(
                        file,
                        src,
                        srv_start,
                        &format!("share '{name}' server '{server}' must be a machine, not a switch or gateway"),
                    ));
                }
            },
            None => {
                return Err(at_err(
                    file,
                    src,
                    srv_start,
                    &format!("share '{name}' references unknown server machine '{server}'"),
                ));
            }
        };

        let port = match sh.port {
            Some(sp) => {
                let v = *sp.get_ref();
                if !(1..=65535).contains(&v) {
                    return Err(at_err(
                        file,
                        src,
                        sp.span().start,
                        &format!("share '{name}' port must be 1..=65535, got {v}"),
                    ));
                }
                v as u16
            }
            None => 2049,
        };
        if let Some(&prev) = used_server_ports.get(&(server_machine_id, port)) {
            return Err(at_err(
                file,
                src,
                sh_start,
                &format!(
                    "share '{name}' port {port} on server '{server}' is already used at line {}",
                    line_at(src, prev)
                ),
            ));
        }
        used_server_ports.insert((server_machine_id, port), sh_start);

        let source = match sh.source {
            Some(sp) => {
                let sp_start = sp.span().start;
                let s = sp.into_inner();
                if s.is_empty() || s.contains('\0') {
                    return Err(at_err(
                        file,
                        src,
                        sp_start,
                        &format!("share '{name}' source must be a non-empty path without NUL bytes"),
                    ));
                }
                Some(s)
            }
            None => None,
        };
        let read_only = sh.read_only.map(|sp| *sp.get_ref()).unwrap_or(false);
        let server_ip = machines[server_machine_id].primary_ip();

        let sid = shares.len();
        share_by_name.insert(lower, (sid, name_start));
        shares.push(ShareSpec {
            name,
            server,
            server_machine_id,
            server_ip,
            port,
            source,
            read_only,
        });
    }

    for (mid, pending_mounts) in pending_mounts_per_machine.into_iter().enumerate() {
        let mut resolved = Vec::with_capacity(pending_mounts.len());
        for pm in pending_mounts {
            let lower = pm.share_name.to_ascii_lowercase();
            let Some(&(share_id, _)) = share_by_name.get(&lower) else {
                return Err(at_err(
                    file,
                    src,
                    pm.share_span,
                    &format!(
                        "machine '{}' mount '{}' references unknown share '{}'",
                        machines[mid].name, pm.path, pm.share_name
                    ),
                ));
            };
            let sh = &shares[share_id];
            resolved.push(MountSpec {
                share: sh.name.clone(),
                share_id,
                path: pm.path,
                mode: pm.mode,
                timeout_ns: pm.timeout_ns,
                cache: pm.cache,
                read_only: sh.read_only || pm.read_only,
            });
            let _ = pm.line_start;
        }
        machines[mid].mounts = resolved;
    }

    let legacy_router_ip = if known_topo_ips.contains(&LEGACY_ROUTER_IP) {
        (1u32..65_535u32)
            .rev()
            .map(|o| (u32::from_be_bytes([100, 64, 0, 0]) | o).to_be_bytes())
            .find(|ip| !known_topo_ips.contains(ip) && !broadcast_ips.contains(ip))
            .unwrap_or(LEGACY_ROUTER_IP)
    } else {
        LEGACY_ROUTER_IP
    };

    Ok(Topology {
        sim,
        seed,
        core,
        spin_ns,
        reconverge_ns,
        gui_port,
        events_log,
        dns_machine,
        subuid,
        legacy_banner: false,
        legacy_router_ip,
        limits,
        nodes,
        machines,
        switches,
        gateways,
        ports,
        links,
        services,
        shares,
        link_count,
        total_nics,
        tun_owner,
        node_by_name,
        machine_by_name,
        ip_to_nic,
        known_topo_ips,
        broadcast_ips,
    })
}

fn validate_mount_path(path: &str) -> Result<(), String> {
    if !path.starts_with('/') || path.contains('\0') {
        return Err(format!("mount path '{path}' must be an absolute path without NUL bytes"));
    }
    if path == "/" || path.ends_with('/') {
        return Err(format!("mount path '{path}' must not be '/' or end with '/'"));
    }
    for comp in path[1..].split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            return Err(format!("mount path '{path}' must be canonical (no empty, '.', or '..' segments)"));
        }
    }
    const FORBIDDEN_EXACT: &[&str] = &["/proc", "/sys", "/dev", "/etc", "/tmp", "/run", "/var/run", "/mnt"];
    if FORBIDDEN_EXACT.contains(&path) {
        return Err(format!("mount path '{path}' is reserved and cannot be mounted over directly"));
    }
    const FORBIDDEN_PREFIX: &[&str] = &["/proc/", "/sys/", "/dev/", "/etc/"];
    for p in FORBIDDEN_PREFIX {
        if path.starts_with(p) {
            return Err(format!("mount path '{path}' cannot be placed under reserved directory '{}'", &p[..p.len() - 1]));
        }
    }
    Ok(())
}

fn parse_mount_list(
    file: &str,
    src: &str,
    owner: &str,
    owner_span: usize,
    raw_mounts: Vec<Spanned<MountRaw>>,
) -> Result<Vec<PendingMount>, String> {
    if raw_mounts.is_empty() {
        return Err(at_err(file, src, owner_span, &format!("{owner} cannot have empty 'mount'")));
    }
    if raw_mounts.len() > MAX_MOUNTS_PER_MACHINE {
        return Err(at_err(
            file,
            src,
            raw_mounts[MAX_MOUNTS_PER_MACHINE].span().start,
            &format!("{owner} has {} mounts, max is {MAX_MOUNTS_PER_MACHINE}", raw_mounts.len()),
        ));
    }
    let mut out: Vec<PendingMount> = Vec::with_capacity(raw_mounts.len());
    for sp_m in raw_mounts {
        let m_start = sp_m.span().start;
        let mr = sp_m.into_inner();
        let share_sp = mr
            .share
            .ok_or_else(|| at_err(file, src, m_start, &format!("{owner} mount is missing 'share'")))?;
        let share_span = share_sp.span().start;
        let share_name = share_sp.into_inner();
        if share_name.is_empty() {
            return Err(at_err(file, src, share_span, &format!("{owner} mount 'share' cannot be empty")));
        }

        let path_sp = mr
            .path
            .ok_or_else(|| at_err(file, src, m_start, &format!("{owner} mount is missing 'path'")))?;
        let path_span = path_sp.span().start;
        let path = path_sp.into_inner();
        validate_mount_path(&path).map_err(|e| at_err(file, src, path_span, &e))?;

        for prev in &out {
            if prev.path == path
                || path.starts_with(&format!("{}/", prev.path))
                || prev.path.starts_with(&format!("{path}/"))
            {
                return Err(at_err(
                    file,
                    src,
                    path_span,
                    &format!(
                        "{owner} mount path '{path}' conflicts with '{}' (line {})",
                        prev.path,
                        line_at(src, prev.line_start)
                    ),
                ));
            }
        }

        let mode = match mr.mode {
            Some(sp) => match sp.get_ref().as_str() {
                "hard" => MountMode::Hard,
                "soft" => MountMode::Soft,
                other => {
                    return Err(at_err(
                        file,
                        src,
                        sp.span().start,
                        &format!("{owner} mount mode must be 'hard' or 'soft', got '{other}'"),
                    ));
                }
            },
            None => MountMode::Hard,
        };

        let timeout_ns = match mr.timeout {
            Some(sp) => {
                let d = parse_duration(&sp.get_ref().as_str()).map_err(|e| at_err(file, src, sp.span().start, &e))?;
                if !(50_000_000..=300_000_000_000).contains(&d) {
                    return Err(at_err(
                        file,
                        src,
                        sp.span().start,
                        &format!("{owner} mount timeout must be 50ms..=300s"),
                    ));
                }
                d
            }
            None => 5_000_000_000,
        };

        let cache = match mr.cache {
            Some(sp) => match sp.get_ref().as_str() {
                "none" => MountCache::None,
                "metadata" => MountCache::Metadata,
                other => {
                    return Err(at_err(
                        file,
                        src,
                        sp.span().start,
                        &format!("{owner} mount cache must be 'none' or 'metadata', got '{other}'"),
                    ));
                }
            },
            None => MountCache::None,
        };

        let read_only = mr.read_only.map(|sp| *sp.get_ref()).unwrap_or(false);
        out.push(PendingMount {
            line_start: m_start,
            share_name,
            share_span,
            path,
            mode,
            timeout_ns,
            cache,
            read_only,
        });
    }
    Ok(out)
}

fn parse_opt_mtu(file: &str, src: &str, raw: Option<Spanned<i64>>) -> Result<Option<usize>, String> {
    match raw {
        Some(m) => {
            let v = *m.get_ref();
            if !(68..=65535).contains(&v) {
                return Err(at_err(file, src, m.span().start, &format!("mtu must be in 68..=65535, got {v}")));
            }
            Ok(Some(v as usize))
        }
        None => Ok(None),
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_nic_ips(
    file: &str,
    src: &str,
    block_start: usize,
    owner_desc: &str,
    ip_sp: Option<Spanned<String>>,
    ips_sp: Option<Spanned<Vec<Spanned<String>>>>,
    sub_sp: Option<Spanned<String>>,
    ip_mode: IpMode,
    reserved_ips: &mut HashMap<[u8; 4], usize>,
    broadcast_ips: &mut HashSet<[u8; 4]>,
) -> Result<PendingMachineIps, String> {
    if ip_sp.is_some() && ips_sp.is_some() {
        return Err(at_err(
            file,
            src,
            ips_sp.unwrap().span().start,
            &format!("{owner_desc} cannot specify both 'ip' and 'ips'"),
        ));
    }
    let subnet = match sub_sp {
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
    if let Some(sp_ip) = ip_sp {
        let start = sp_ip.span().start;
        raw_ip_list.push((sp_ip.into_inner(), start));
    } else if let Some(sp_ips) = ips_sp {
        let list_start = sp_ips.span().start;
        let vec = sp_ips.into_inner();
        if vec.is_empty() {
            return Err(at_err(file, src, list_start, &format!("{owner_desc} cannot have empty 'ips'")));
        }
        for item in vec {
            let start = item.span().start;
            raw_ip_list.push((item.into_inner(), start));
        }
    }

    if !raw_ip_list.is_empty() {
        let mut parsed = Vec::with_capacity(raw_ip_list.len());
        for (ip_str, ip_start) in raw_ip_list {
            let net = Ipv4Net::from_str(&ip_str).map_err(|e| {
                at_err(file, src, ip_start, &format!("invalid IP/prefix '{ip_str}' on {owner_desc}: {e}"))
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
        Ok(PendingMachineIps::Explicit(parsed))
    } else if let Some((sub, _)) = subnet {
        Ok(PendingMachineIps::FromSubnet { net: sub, mode: ip_mode, min_host: 1 })
    } else {
        Err(at_err(
            file,
            src,
            block_start,
            &format!("{owner_desc} must specify 'ip', 'ips', or 'subnet'"),
        ))
    }
}

fn resolve_toml_link_endpoint(
    file: &str,
    src: &str,
    raw: &str,
    span: usize,
    node_by_name: &HashMap<String, usize>,
    nodes: &[NodeSpec],
    machines: &[MachineSpec],
) -> Result<(usize, Option<usize>), String> {
    let (node_name, nic_opt) = parse_endpoint(raw);
    let nid = *node_by_name.get(node_name).ok_or_else(|| {
        at_err(file, src, span, &format!("unknown node '{node_name}' in link"))
    })?;
    match nodes[nid].kind {
        NodeKind::Switch(_) => {
            if nic_opt.is_some() {
                return Err(at_err(
                    file,
                    src,
                    span,
                    &format!("switch '{node_name}' does not have NICs (got '{raw}')"),
                ));
            }
            Ok((nid, None))
        }
        NodeKind::Gateway(_) => {
            if nic_opt.is_some() {
                return Err(at_err(
                    file,
                    src,
                    span,
                    &format!("gateway '{node_name}' does not have NICs (got '{raw}')"),
                ));
            }
            Ok((nid, None))
        }
        NodeKind::Machine(mid) => {
            let m = &machines[mid];
            if m.nics.len() == 1 {
                match nic_opt {
                    None => Ok((nid, Some(0))),
                    Some(nic_name) if m.nics[0].name == nic_name => Ok((nid, Some(0))),
                    Some(nic_name) => Err(at_err(
                        file,
                        src,
                        span,
                        &format!("unknown NIC '{nic_name}' on machine '{node_name}' (available: {})", m.nics[0].name),
                    )),
                }
            } else {
                let avail: Vec<&str> = m.nics.iter().map(|n| n.name.as_str()).collect();
                match nic_opt {
                    None => Err(at_err(
                        file,
                        src,
                        span,
                        &format!(
                            "multi-NIC machine '{node_name}' requires '<node>:<nic>' in link (available: {})",
                            avail.join(", ")
                        ),
                    )),
                    Some(nic_name) => match m.nic_by_name(nic_name) {
                        Some(idx) => Ok((nid, Some(idx))),
                        None => Err(at_err(
                            file,
                            src,
                            span,
                            &format!(
                                "unknown NIC '{nic_name}' on machine '{node_name}' (available: {})",
                                avail.join(", ")
                            ),
                        )),
                    },
                }
            }
        }
    }
}

fn parse_endpoint(s: &str) -> (&str, Option<&str>) {
    match s.split_once(':') {
        Some((node, nic)) => (node, Some(nic)),
        None => (s, None),
    }
}

// ---------------------------------------------------------------- IP allocation helpers

struct SubnetCursor {
    start: u32,
    count: u64,
    next_off: u64,
}

impl SubnetCursor {
    fn new_from_offset(net: Ipv4Net, min_host: u32) -> Self {
        let n = u32::from(net.network());
        let b = u32::from(net.broadcast());
        if net.prefix_len() <= 30 {
            let start = n.saturating_add(min_host.max(1));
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
    min_host: u32,
    sim_seed: u64,
    node_id: usize,
    reserved: &HashMap<[u8; 4], usize>,
    broadcast_ips: &HashSet<[u8; 4]>,
) -> Option<[u8; 4]> {
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&sim_seed.to_le_bytes());
    seed[8..16].copy_from_slice(&(node_id as u64).to_le_bytes());
    seed[16..24].copy_from_slice(b"ip_alloc");
    alloc_random_with_seed(net, min_host, seed, reserved, broadcast_ips)
}

fn alloc_random_nic_host(
    net: Ipv4Net,
    min_host: u32,
    sim_seed: u64,
    node_id: usize,
    nic_idx: usize,
    reserved: &HashMap<[u8; 4], usize>,
    broadcast_ips: &HashSet<[u8; 4]>,
) -> Option<[u8; 4]> {
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&sim_seed.to_le_bytes());
    seed[8..16].copy_from_slice(&(node_id as u64).to_le_bytes());
    seed[16..24].copy_from_slice(b"nic_ip_a");
    seed[24..32].copy_from_slice(&(nic_idx as u64).to_le_bytes());
    alloc_random_with_seed(net, min_host, seed, reserved, broadcast_ips)
}

fn alloc_random_with_seed(
    net: Ipv4Net,
    min_host: u32,
    seed: [u8; 32],
    reserved: &HashMap<[u8; 4], usize>,
    broadcast_ips: &HashSet<[u8; 4]>,
) -> Option<[u8; 4]> {
    let cur = SubnetCursor::new_from_offset(net, min_host);
    if cur.count == 0 {
        return None;
    }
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

fn parse_gateway_ip(s: &str) -> Result<Ipv4Net, String> {
    if let Ok(ip) = Ipv4Addr::from_str(s) {
        return Ok(Ipv4Net::new(ip, 32).unwrap());
    }
    if let Ok(net) = Ipv4Net::from_str(s) {
        if net.prefix_len() == 0 {
            return Err(format!("gateway IP '{s}' prefix length must be 1..=32"));
        }
        return Ok(net);
    }
    Err(format!("invalid gateway IP '{s}'"))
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

pub(crate) fn line_at(src: &str, offset: usize) -> usize {
    1 + src[..offset.min(src.len())].bytes().filter(|&b| b == b'\n').count()
}

pub(crate) fn at_err(file: &str, src: &str, offset: usize, msg: &str) -> String {
    format!("{file}:{}: {msg}", line_at(src, offset))
}

pub fn parse_link_dir(s: &str) -> Result<LinkDir, String> {
    match s {
        "both" => Ok(LinkDir::Both),
        "a2b" => Ok(LinkDir::A2b),
        "b2a" => Ok(LinkDir::B2a),
        _ => Err(format!("dir must be both, a2b, or b2a, got '{s}'")),
    }
}

// ---------------------------------------------------------------- shared parsers & validators

pub(crate) fn fmt_ip(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

pub fn valid_sim(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name != "."
        && name != ".."
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

pub(crate) fn valid_service_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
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
        && !name.eq_ignore_ascii_case("host.netsim")
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

pub(crate) fn valid_nic_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !name.starts_with('-')
        && !name.ends_with('-')
        && !name.eq_ignore_ascii_case("lo")
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Validate an explicit `max_inflight_bytes` value (used by both TOML `[limits]` and CLI `--max-inflight-bytes`).
pub fn validate_max_inflight_bytes(v: u64) -> Result<u64, String> {
    if !(1..=ABS_MAX_INFLIGHT_BYTES).contains(&v) {
        return Err(format!(
            "max_inflight_bytes must be in 1..={ABS_MAX_INFLIGHT_BYTES}, got {v}"
        ));
    }
    Ok(v)
}

pub fn parse_duration(s: &str) -> Result<u64, String> {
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
        return Err(format!("expected '0' or an integer with ns/us/ms/s, got '{s}'"));
    };
    if digits.contains('.') {
        return Err(format!(
            "fractional durations are not supported: '{s}'; use an integer with ns/us/ms/s (for example '1500ms' instead of '1.5s')"
        ));
    }
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid integer duration: '{s}'"));
    }
    let n: u64 = digits.parse().map_err(|_| format!("invalid integer duration: '{s}'"))?;
    n.checked_mul(mult).ok_or_else(|| format!("duration overflow: '{s}'"))
}

pub fn parse_rate(s: &str) -> Result<Option<u64>, String> {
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

pub fn parse_size(s: &str) -> Result<u64, String> {
    let (digits, mult) = if let Some(d) = s.strip_suffix("GiB") {
        (d, 1_073_741_824u64)
    } else if let Some(d) = s.strip_suffix("MiB") {
        (d, 1_048_576u64)
    } else if let Some(d) = s.strip_suffix("KiB") {
        (d, 1_024u64)
    } else if let Some(d) = s.strip_suffix("GB") {
        (d, 1_000_000_000u64)
    } else if let Some(d) = s.strip_suffix("MB") {
        (d, 1_000_000u64)
    } else if let Some(d) = s.strip_suffix("KB") {
        (d, 1_000u64)
    } else if let Some(d) = s.strip_suffix('B') {
        (d, 1u64)
    } else {
        return Err(format!("expected size with B/KB/MB/GB/KiB/MiB/GiB, got '{s}'"));
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid size: '{s}'"));
    }
    let n: u64 = digits.parse().map_err(|_| format!("size out of range: '{s}'"))?;
    let bytes = n.checked_mul(mult).ok_or_else(|| format!("size overflow: '{s}'"))?;
    if bytes == 0 {
        return Err(format!("size must be >= 1 byte, got '{s}'"));
    }
    Ok(bytes)
}

pub fn parse_cpu_quota(s: &str) -> Result<Option<(u64, u64)>, String> {
    if matches!(s, "max" | "unlimited" | "0") {
        return Ok(None);
    }
    let cores: f64 = if let Some(num_s) = s.strip_suffix('%') {
        if num_s.is_empty() || num_s.trim() != num_s || num_s.starts_with('+') {
            return Err(format!("invalid cpu quota '{s}'"));
        }
        let pct: f64 = num_s.parse().map_err(|_| format!("invalid cpu quota '{s}'"))?;
        pct / 100.0
    } else {
        if s.is_empty() || s.trim() != s || s.starts_with('+') {
            return Err(format!("invalid cpu quota '{s}'"));
        }
        s.parse().map_err(|_| format!("invalid cpu quota '{s}'"))?
    };
    if !cores.is_finite() || !(0.01..=1024.0).contains(&cores) {
        return Err(format!("cpu quota must be in 0.01..=1024.0 cores (1%..=102400%) or 'max'/'unlimited'/'0', got '{s}'"));
    }
    let period_us = 100_000u64;
    let quota_us = (cores * period_us as f64).round() as u64;
    if !(1_000..=102_400_000).contains(&quota_us) {
        return Err(format!("cpu quota out of range: '{s}'"));
    }
    Ok(Some((quota_us, period_us)))
}

pub fn parse_memory_limit(s: &str) -> Result<Option<u64>, String> {
    if matches!(s, "max" | "unlimited" | "0") {
        return Ok(None);
    }
    let bytes = parse_size(s)?;
    const MIN_MEM: u64 = 4 * 1024 * 1024;
    const MAX_MEM: u64 = u64::MAX / 2;
    if bytes < MIN_MEM || bytes > MAX_MEM {
        return Err(format!(
            "memory limit must be >= 4MiB ({MIN_MEM} bytes) and <= {MAX_MEM}, got '{s}' ({bytes} bytes)"
        ));
    }
    Ok(Some(bytes))
}

pub fn parse_pids_limit(v: i64) -> Result<u64, String> {
    if !(1..=1_000_000).contains(&v) {
        return Err(format!("pids must be in 1..=1000000, got {v}"));
    }
    Ok(v as u64)
}

pub fn parse_prob(s: &str) -> Result<f64, String> {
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

pub fn parse_corr(s: &str) -> Result<f64, String> {
    if s.is_empty() || s.trim() != s {
        return Err(format!("invalid correlation '{s}'"));
    }
    let r: f64 = s.parse().map_err(|_| format!("invalid correlation '{s}'"))?;
    if !r.is_finite() || !(0.0..1.0).contains(&r) {
        return Err(format!("jitter_corr must be finite in [0.0, 1.0), got '{s}'"));
    }
    Ok(r)
}

pub fn parse_jitter_dist(s: &str) -> Result<JitterDist, String> {
    match s {
        "exp" => Ok(JitterDist::Exp),
        "pareto" => Ok(JitterDist::Pareto),
        "uniform" => Ok(JitterDist::Uniform),
        _ => Err(format!("jitter_dist must be exp, pareto, or uniform, got '{s}'")),
    }
}

pub fn parse_framing(s: &str) -> Result<Framing, String> {
    match s {
        "ethernet" => Ok(Framing::Ethernet),
        "none" => Ok(Framing::None),
        _ => Err(format!("framing must be ethernet or none, got '{s}'")),
    }
}

pub fn parse_loss_model(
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
        assert_eq!(topo.machines[0].nics[0].ips[0].1, 24);
        assert_eq!(topo.machines[0].nics[0].ips[0].0[..2], [10, 1]);
        assert!((1..=254).contains(&topo.machines[0].nics[0].ips[0].0[3]));
        assert!(topo.broadcast_ips.contains(&[10, 1, 0, 255]));
        // /31 and /32 allowed
        assert_eq!(topo.machines[1].nics[0].ips[0], ([10, 2, 0, 0], 31));
        assert_eq!(topo.machines[2].nics[0].ips[0], ([10, 2, 0, 1], 31));
        assert_eq!(topo.machines[3].nics[0].ips[0], ([10, 3, 0, 5], 32));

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
        assert_eq!(topo.machines[0].nics[0].mtu, 1420);
        // dns-1 has explicit mtu = 1400 overriding link mtu = 9000
        assert_eq!(topo.machines[1].nics[0].mtu, 1400);
        // lone isolated -> 1500
        assert_eq!(topo.machines[2].nics[0].mtu, 1500);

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

    #[test]
    fn spine_leaf_expansion_sequential_and_random() {
        let topo = parse_ok(
            r#"
seed = 42
dns = "dc1.leaf-1.host-1"

[profile.up]
bandwidth = "10Gbps"
latency = "2us"
mtu = 9000

[profile.down]
bandwidth = "1Gbps"
latency = "500ns"
mtu = 1500

[[spine_leaf]]
name = "dc1"
spines = 2
leaves = 3
hosts_per_leaf = 4
subnet = "10.0.0.0/16"
uplink = "up"
downlink = "down"
fwd_delay = "3us"

[[node]]
name = "ext"
kind = "machine"
ip = "192.168.1.10/24"

[[link]]
between = ["ext", "dc1.spine-1"]
"#,
        );
        // 2 spines + 3 leaves + 12 hosts + 1 ext = 18 nodes; 6 uplinks + 12 downlinks + 1 manual = 19 links
        assert_eq!(topo.nodes.len(), 18);
        assert_eq!(topo.switches.len(), 5);
        assert_eq!(topo.machines.len(), 13);
        assert_eq!(topo.links.len(), 19);
        assert_eq!(topo.link_count, 19);
        assert_eq!(topo.dns_machine, Some(0));

        // Deterministic node ordering & tiers
        assert_eq!(topo.nodes[0].name, "dc1.spine-1");
        assert_eq!(topo.nodes[0].tier, Some(0));
        assert_eq!(topo.nodes[1].name, "dc1.spine-2");
        assert_eq!(topo.nodes[1].tier, Some(0));
        assert_eq!(topo.nodes[2].name, "dc1.leaf-1");
        assert_eq!(topo.nodes[2].tier, Some(1));
        assert_eq!(topo.nodes[5].name, "dc1.leaf-1.host-1");
        assert_eq!(topo.nodes[5].tier, Some(2));
        assert_eq!(topo.nodes[17].name, "ext");
        assert_eq!(topo.nodes[17].tier, None);

        // fwd_delay & MTU inheritance
        assert_eq!(topo.switches[0].fwd_delay_ns, 3_000);
        assert_eq!(topo.machines[0].nics[0].ips, vec![([10, 0, 0, 10], 24)]);
        assert_eq!(topo.machines[3].nics[0].ips, vec![([10, 0, 0, 13], 24)]);
        assert_eq!(topo.machines[4].nics[0].ips, vec![([10, 0, 1, 10], 24)]);
        assert_eq!(topo.machines[11].nics[0].ips, vec![([10, 0, 2, 13], 24)]);
        assert_eq!(topo.machines[0].nics[0].mtu, 1500);

        // Generated links ordered before manual links
        assert_eq!(topo.ports[0].name, "dc1.leaf-1->dc1.spine-1");
        assert_eq!(topo.ports[0].cfg.mtu, 9000);
        assert_eq!(topo.ports[1].cfg.fwd_delay_ns, 3_000);
        assert_eq!(topo.ports[36].name, "ext->dc1.spine-1");

        // Random IPs deterministic and in .10..=.254
        let rand_toml = r#"
seed = 99
[[spine_leaf]]
name = "dc2"
spines = 1
leaves = 2
hosts_per_leaf = 10
subnet = "10.10.0.0/16"
ips = "random"
"#;
        let r1 = parse_ok(rand_toml);
        let r2 = parse_ok(rand_toml);
        for i in 0..r1.machines.len() {
            assert_eq!(r1.machines[i].nics[0].ips, r2.machines[i].nics[0].ips);
            let oct = r1.machines[i].nics[0].ips[0].0[3];
            assert!((10..=254).contains(&oct), "host octet {oct} out of .10..=.254");
        }
    }

    #[test]
    fn spine_leaf_bounds_and_validation_errors() {
        // 1. Exact OOM shape rejected pre-expansion
        let oom = parse_err(
            r#"
[[spine_leaf]]
name = "huge"
spines = 1
leaves = 4096
hosts_per_leaf = 15
subnet = "10.0.0.0/8"
"#,
        );
        assert!(oom.contains("exceeds max"), "{oom}");

        // 2. Multi-block cumulative overflow (switches, nodes, links, route entries)
        let multi_sw = parse_err(
            r#"
[[spine_leaf]]
name = "a"
spines = 10
leaves = 250
hosts_per_leaf = 1
subnet = "10.0.0.0/8"
[[spine_leaf]]
name = "b"
spines = 10
leaves = 250
hosts_per_leaf = 1
subnet = "10.1.0.0/8"
"#,
        );
        assert!(multi_sw.contains("total switches"), "{multi_sw}");

        let mut many_nodes = String::from(
            "[[spine_leaf]]\nname = \"a\"\nspines = 2\nleaves = 20\nhosts_per_leaf = 200\nsubnet = \"10.0.0.0/16\"\n",
        );
        for i in 0..76 {
            many_nodes.push_str(&format!(
                "[[node]]\nname = \"m{i}\"\nkind = \"machine\"\nip = \"172.16.{}.{}/16\"\n",
                i / 200,
                (i % 200) + 1
            ));
        }
        let mn_err = parse_err(&many_nodes);
        assert!(mn_err.contains("total nodes"), "{mn_err}");

        // 400 switches * 1000 dest_ips -> exceeds MAX_ROUTE_ENTRIES (262_144)
        let rt_budget = parse_err(
            r#"
[[spine_leaf]]
name = "a"
spines = 10
leaves = 390
hosts_per_leaf = 2
subnet = "10.0.0.0/8"
"#,
        );
        assert!(rt_budget.contains("route table budget exceeded"), "{rt_budget}");

        // 3. Subnet edge cases
        assert!(parse_err("[[spine_leaf]]\nname=\"a\"\nspines=1\nleaves=1\nhosts_per_leaf=1\nsubnet=\"127.0.0.0/24\"\n").contains("martian"));
        assert!(parse_err("[[spine_leaf]]\nname=\"a\"\nspines=1\nleaves=1\nhosts_per_leaf=1\nsubnet=\"224.0.0.0/16\"\n").contains("martian"));
        assert!(parse_ok("[[spine_leaf]]\nname=\"a\"\nspines=1\nleaves=4\nhosts_per_leaf=1\nsubnet=\"126.0.0.0/7\"\n").machines.len() == 4);
        assert!(parse_ok("[[spine_leaf]]\nname=\"a\"\nspines=1\nleaves=1\nhosts_per_leaf=1\nsubnet=\"223.255.255.0/24\"\n").machines.len() == 1);
        assert!(parse_err("[[spine_leaf]]\nname=\"a\"\nspines=1\nleaves=2\nhosts_per_leaf=1\nsubnet=\"10.0.5.0/24\"\n").contains("holds at most"));
        assert!(parse_err("[[spine_leaf]]\nname=\"a\"\nspines=1\nleaves=1\nhosts_per_leaf=1\nsubnet=\"10.0.0.1/16\"\n").contains("canonical"));

        // 4. Host capacity & Pass 1 reservation skipping
        assert_eq!(parse_ok("[[spine_leaf]]\nname=\"a\"\nspines=1\nleaves=1\nhosts_per_leaf=245\nsubnet=\"10.0.0.0/24\"\n").machines.len(), 245);
        assert!(parse_err("[[spine_leaf]]\nname=\"a\"\nspines=1\nleaves=1\nhosts_per_leaf=246\nsubnet=\"10.0.0.0/24\"\n").contains("1..=245"));
        assert!(parse_err("[[spine_leaf]]\nname=\"a\"\nspines=1\nleaves=1\nhosts_per_leaf=245\nsubnet=\"10.0.0.0/24\"\n[[node]]\nname=\"m\"\nkind=\"machine\"\nip=\"10.0.0.10/24\"\n").contains("exhausted"));
        let skipped = parse_ok("[[spine_leaf]]\nname=\"a\"\nspines=1\nleaves=1\nhosts_per_leaf=2\nsubnet=\"10.0.0.0/24\"\n[[node]]\nname=\"m\"\nkind=\"machine\"\nip=\"10.0.0.10/24\"\n");
        assert_eq!(skipped.machines[0].nics[0].ips[0].0, [10, 0, 0, 11]);

        // 5. Invalid effective settings on generated-only profile -> exact line number
        let bad_prof = parse_err(
            r#"
[profile.bad]
buffer = "64KB"
ecn_k = "128KB"
[[spine_leaf]]
name = "dc"
spines = 1
leaves = 1
hosts_per_leaf = 1
subnet = "10.0.0.0/24"
uplink = "bad"
"#,
        );
        assert!(bad_prof.starts_with("test.toml:4:"), "{bad_prof}");

        // 6. Long generated name (>63), case-insensitive collision, unknown profile, host 2nd link, parallel link suffix
        let long_name = format!(
            "[[spine_leaf]]\nname=\"{}\"\nspines=1\nleaves=1\nhosts_per_leaf=1\nsubnet=\"10.0.0.0/24\"\n",
            "x".repeat(52)
        );
        assert!(parse_err(&long_name).contains("invalid node name"));
        assert!(parse_err("[[spine_leaf]]\nname=\"dc\"\nspines=1\nleaves=1\nhosts_per_leaf=1\nsubnet=\"10.0.0.0/24\"\n[[node]]\nname=\"DC.SPINE-1\"\nkind=\"switch\"\n").contains("duplicate node name"));
        assert!(parse_err("[[spine_leaf]]\nname=\"dc\"\nspines=1\nleaves=1\nhosts_per_leaf=1\nsubnet=\"10.0.0.0/24\"\nuplink=\"missing\"\n").contains("unknown profile"));
        assert!(parse_err("[[spine_leaf]]\nname=\"dc\"\nspines=1\nleaves=1\nhosts_per_leaf=1\nsubnet=\"10.0.0.0/24\"\n[[link]]\nbetween=[\"dc.leaf-1.host-1\",\"dc.spine-1\"]\n").contains("cannot have more than 1 link"));

        let par = parse_ok(
            r#"
[[spine_leaf]]
name = "dc"
spines = 1
leaves = 1
hosts_per_leaf = 1
subnet = "10.0.0.0/24"
[[link]]
between = ["dc.spine-1", "dc.leaf-1"]
"#,
        );
        assert_eq!(par.ports[0].name, "dc.leaf-1->dc.spine-1#0");
        assert_eq!(par.ports[1].name, "dc.spine-1->dc.leaf-1#0");
        assert_eq!(par.ports[4].name, "dc.spine-1->dc.leaf-1#1");
        assert_eq!(par.ports[5].name, "dc.leaf-1->dc.spine-1#1");

        // 7. resolve_link
        let single_link_id = par.resolve_link("dc.leaf-1.host-1", "dc.leaf-1", None).unwrap();
        assert_eq!(single_link_id, par.resolve_link("dc.leaf-1", "dc.leaf-1.host-1", Some(0)).unwrap());
        assert_eq!(par.links[single_link_id].parallel_idx, None);
        assert!(par.resolve_link("dc.leaf-1.host-1", "dc.leaf-1", Some(1)).is_err());
        assert!(par.resolve_link("dc.leaf-1", "dc.spine-1", None).unwrap_err().contains("multiple parallel links"));
        let l0 = par.resolve_link("dc.leaf-1", "dc.spine-1", Some(0)).unwrap();
        let l1 = par.resolve_link("dc.spine-1", "dc.leaf-1", Some(1)).unwrap();
        assert_ne!(l0, l1);
        assert_eq!(par.links[l0].parallel_idx, Some(0));
        assert_eq!(par.links[l1].parallel_idx, Some(1));
        assert!(par.resolve_link("dc.leaf-1", "dc.spine-1", Some(2)).is_err());
        assert!(par.resolve_link("dc.leaf-1.host-1", "dc.spine-1", None).is_err());
        assert!(par.resolve_link("nope", "dc.spine-1", None).is_err());

        // 8. gui_port = 0 rejected with line-numbered error
        let bad_gui = parse_err("name = \"g\"\ngui_port = 0\n[[node]]\nname = \"a\"\nkind = \"machine\"\nip = \"10.0.0.1/24\"\n");
        assert!(bad_gui.starts_with("test.toml:2:"), "{bad_gui}");
        assert!(bad_gui.contains("gui_port"), "{bad_gui}");
    }

    #[test]
    fn toml_limits_defaults_overrides_validation_and_hints() {
        let def = Limits::default();
        assert_eq!(def.max_nodes, 4_096);
        assert_eq!(def.max_switches, 512);
        assert_eq!(def.max_links, 16_384);
        assert_eq!(def.max_route_entries, 262_144);
        assert_eq!(def.max_inflight_bytes, 67_108_864);
        assert_eq!(def.max_inflight_pkts, 65_536);
        assert_eq!(def.max_active_faults, 4_096);
        assert_eq!(def.max_pcap_taps, 16);
        assert_eq!(def.max_clients, 64);
        assert_eq!(def.max_http_conns, 64);
        assert_eq!(def.max_sse_clients, 32);

        // All overrides including size-string max_inflight_bytes
        let t1 = parse_ok(
            r#"
[limits]
max_nodes = 10000
max_switches = 1000
max_links = 25000
max_route_entries = 1000000
max_inflight_bytes = "512MB"
max_inflight_pkts = 100000
max_active_faults = 0
max_pcap_taps = 0
max_clients = 128
max_http_conns = 256
max_sse_clients = 64

[[node]]
name = "a"
kind = "machine"
ip = "10.0.0.1/24"
"#,
        );
        assert_eq!(t1.limits.max_nodes, 10_000);
        assert_eq!(t1.limits.max_switches, 1_000);
        assert_eq!(t1.limits.max_links, 25_000);
        assert_eq!(t1.limits.max_route_entries, 1_000_000);
        assert_eq!(t1.limits.max_inflight_bytes, 512_000_000);
        assert_eq!(t1.limits.max_inflight_pkts, 100_000);
        assert_eq!(t1.limits.max_active_faults, 0);
        assert_eq!(t1.limits.max_pcap_taps, 0);
        assert_eq!(t1.limits.max_clients, 128);
        assert_eq!(t1.limits.max_http_conns, 256);
        assert_eq!(t1.limits.max_sse_clients, 64);

        // Integer max_inflight_bytes
        let t2 = parse_ok(
            r#"
[limits]
max_inflight_bytes = 1048576
[[node]]
name = "a"
kind = "machine"
ip = "10.0.0.1/24"
"#,
        );
        assert_eq!(t2.limits.max_inflight_bytes, 1_048_576);

        // Raised limits allow >4096 nodes, >512 switches, >16384 links, >262144 routes
        let big = parse_ok(
            r#"
[limits]
max_nodes = 12000
max_switches = 600
max_links = 20000
max_route_entries = 5000000
[[spine_leaf]]
name = "dc"
spines = 2
leaves = 550
hosts_per_leaf = 10
subnet = "10.0.0.0/8"
"#,
        );
        assert_eq!(big.switches.len(), 552);
        assert_eq!(big.machines.len(), 5_500);
        assert_eq!(big.nodes.len(), 6_052);
        assert_eq!(big.links.len(), 2 * 550 + 5_500);

        // Unknown field rejected with line number
        let e_unk = parse_err("[limits]\nbogus_limit = 5\n");
        assert!(e_unk.starts_with("test.toml:2:"), "{e_unk}");

        // Float, zero, negative, out-of-range rejections with line numbers
        let e_flt = parse_err("[limits]\nmax_inflight_bytes = 1.5\n");
        assert!(e_flt.starts_with("test.toml:2:"), "{e_flt}");
        assert!(e_flt.contains("float"), "{e_flt}");

        let e_zero_bytes = parse_err("[limits]\nmax_inflight_bytes = 0\n");
        assert!(e_zero_bytes.starts_with("test.toml:2:"), "{e_zero_bytes}");

        let e_zero_str = parse_err("[limits]\nmax_inflight_bytes = \"0B\"\n");
        assert!(e_zero_str.starts_with("test.toml:2:"), "{e_zero_str}");

        let e_huge_bytes = parse_err("[limits]\nmax_inflight_bytes = \"69GB\"\n");
        assert!(e_huge_bytes.starts_with("test.toml:2:"), "{e_huge_bytes}");

        let e_neg = parse_err("[limits]\nmax_active_faults = -1\n");
        assert!(e_neg.starts_with("test.toml:2:"), "{e_neg}");

        let e_zero_nodes = parse_err("[limits]\nmax_nodes = 0\n");
        assert!(e_zero_nodes.starts_with("test.toml:2:"), "{e_zero_nodes}");

        let e_zero_pkts = parse_err("[limits]\nmax_inflight_pkts = 0\n");
        assert!(e_zero_pkts.starts_with("test.toml:2:"), "{e_zero_pkts}");

        let e_zero_clients = parse_err("[limits]\nmax_clients = 0\n");
        assert!(e_zero_clients.starts_with("test.toml:2:"), "{e_zero_clients}");

        let e_over_taps = parse_err("[limits]\nmax_pcap_taps = 257\n");
        assert!(e_over_taps.starts_with("test.toml:2:"), "{e_over_taps}");

        // Lowered limits reject with [limits] hint
        let e_low_nodes = parse_err(
            r#"
[limits]
max_nodes = 1
[[node]]
name = "a"
kind = "machine"
ip = "10.0.0.1/24"
[[node]]
name = "b"
kind = "machine"
ip = "10.0.0.2/24"
"#,
        );
        assert!(e_low_nodes.starts_with("test.toml:8:"), "{e_low_nodes}");
        assert!(e_low_nodes.contains("raise [limits].max_nodes in TOML"), "{e_low_nodes}");

        let e_low_sw = parse_err(
            r#"
[limits]
max_switches = 0
[[node]]
name = "s1"
kind = "switch"
"#,
        );
        assert!(e_low_sw.starts_with("test.toml:4:"), "{e_low_sw}");
        assert!(e_low_sw.contains("raise [limits].max_switches in TOML"), "{e_low_sw}");

        let e_low_links = parse_err(
            r#"
[limits]
max_links = 0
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
"#,
        );
        assert!(e_low_links.starts_with("test.toml:12:"), "{e_low_links}");
        assert!(e_low_links.contains("raise [limits].max_links in TOML"), "{e_low_links}");

        // Route budget error includes source line and [limits] hint (with and without [limits] set)
        let e_rt_no_lim = parse_err(
            r#"
[[spine_leaf]]
name = "a"
spines = 10
leaves = 390
hosts_per_leaf = 2
subnet = "10.0.0.0/8"
"#,
        );
        assert!(e_rt_no_lim.starts_with("test.toml:2:"), "{e_rt_no_lim}");
        assert!(e_rt_no_lim.contains("raise [limits].max_route_entries in TOML"), "{e_rt_no_lim}");

        let e_rt_with_lim = parse_err(
            r#"
[limits]
max_route_entries = 1
[[node]]
name = "s1"
kind = "switch"
[[node]]
name = "a"
kind = "machine"
ip = "10.0.0.1/24"
"#,
        );
        assert!(e_rt_with_lim.starts_with("test.toml:2:"), "{e_rt_with_lim}");
        assert!(e_rt_with_lim.contains("raise [limits].max_route_entries in TOML"), "{e_rt_with_lim}");
    }

    #[test]
    fn multi_nic_parsing_routes_links_mtu_and_fds() {
        let topo = parse_ok(
            r#"
[[spine_leaf]]
name = "dc"
spines = 1
leaves = 1
hosts_per_leaf = 1
subnet = "10.10.0.0/16"

[[node]]
name = "fw"
kind = "machine"
ip_forward = true

  [[node.nic]]
  name = "eth0"
  ip = "10.0.1.1/24"
  default_route = true

  [[node.nic]]
  ip = "10.0.2.0/31"
  mtu = 1400

  [[node.nic]]
  name = "wan"
  ip = "10.0.3.1/32"

  [[node.route]]
  dst = "10.99.0.0/24"
  dev = "eth0"
  gw = "10.0.1.254"

  [[node.route]]
  dst = "10.88.0.0/24"
  dev = "tun1"
  gw = "10.0.2.1"

  [[node.route]]
  dst = "10.77.0.0/24"
  dev = "wan"
  gw = "10.0.3.2"
  onlink = true

  [[node.route]]
  dst = "10.66.0.0/24"
  dev = "eth0"
  gw = "10.55.0.2"

  [[node.route]]
  dst = "10.55.0.0/24"
  dev = "eth0"

[[node]]
name = "sw1"
kind = "switch"

[[link]]
between = ["fw:eth0", "sw1"]
mtu = 9000

[[link]]
between = ["fw:tun1", "sw1"]
mtu = 1450

[[link]]
between = ["fw:wan", "dc.leaf-1"]
"#,
        );
        let fw_mid = topo.machine_by_name["fw"];
        let fw = &topo.machines[fw_mid];
        assert!(fw.ip_forward);
        assert_eq!(fw.nics.len(), 3);
        assert_eq!(fw.nics[0].name, "eth0");
        assert_eq!(fw.nics[1].name, "tun1");
        assert_eq!(fw.nics[2].name, "wan");
        // Per-NIC MTU inheritance vs explicit
        assert_eq!(fw.nics[0].mtu, 9000);
        assert_eq!(fw.nics[1].mtu, 1400);
        assert_eq!(fw.nics[2].mtu, 1500);
        assert_eq!(topo.total_nics, 1 + 3);
        assert_eq!(topo.tun_owner.len(), 4);
        assert_eq!(compute_needed_fds(16, 2, topo.total_nics, 64, 64, false, None, 0), 16 + 4 + 4 + 256 + 64 + 16 + 128);

        // Scope-link routes (gw == None) sorted BEFORE gateway routes
        let first_gw = fw.routes.iter().position(|r| r.gw.is_some()).unwrap();
        assert!(fw.routes[..first_gw].iter().all(|r| r.gw.is_none()));
        assert!(fw.routes[first_gw..].iter().all(|r| r.gw.is_some()));
        // default_route = true on eth0 appended as scope-link default route
        assert!(fw.routes[..first_gw].iter().any(|r| r.dst.is_none() && r.nic_idx == 0));

        // Same-switch dual-NIC links produce unique pair-wide #0 / #1 port names
        let l0 = topo.resolve_link("fw:eth0", "sw1", None).unwrap();
        let l1 = topo.resolve_link("fw:tun1", "sw1", None).unwrap();
        assert_ne!(l0, l1);
        assert_eq!(topo.ports[topo.links[l0].port_ab].name, "fw->sw1#0");
        assert_eq!(topo.ports[topo.links[l1].port_ab].name, "fw->sw1#1");
        assert_eq!(topo.resolve_link("fw", "sw1", Some(1)).unwrap(), l1);
        assert!(topo.resolve_link("fw", "sw1", None).unwrap_err().contains("multiple parallel links"));

        // resolve_link_ports in normal and reversed order with qualified node:nic
        let (_, p_fwd) = topo.resolve_link_ports("fw:eth0", "sw1", None, LinkDir::A2b).unwrap();
        assert_eq!(p_fwd, vec![topo.links[l0].port_ab]);
        let (_, p_rev) = topo.resolve_link_ports("sw1", "fw:eth0", None, LinkDir::B2a).unwrap();
        assert_eq!(p_rev, vec![topo.links[l0].port_ab]);
        let (_, p_rev_a2b) = topo.resolve_link_ports("sw1", "fw:eth0", None, LinkDir::A2b).unwrap();
        assert_eq!(p_rev_a2b, vec![topo.links[l0].port_ba]);
    }

    #[test]
    fn multi_nic_hosts_for_dns_and_alias_collisions() {
        // 1. DNS mode hides remote machines and remote aliases
        let dns_topo = parse_ok(
            r#"
dns = "dnsbox"
[[node]]
name = "dnsbox"
kind = "machine"
ip = "10.0.0.53/24"
[[node]]
name = "app"
kind = "machine"
  [[node.nic]]
  name = "eth0"
  ip = "10.0.1.10/24"
  [[node.nic]]
  name = "eth1"
  ip = "10.0.2.10/24"
"#,
        );
        let dns_hosts = dns_topo.hosts_for(0);
        assert!(dns_hosts.contains("10.0.0.53 dnsbox\n"));
        assert!(!dns_hosts.contains("app"));
        assert!(!dns_hosts.contains("eth0.app"));
        let app_hosts = dns_topo.hosts_for(1);
        assert!(app_hosts.contains("10.0.1.10 app\n"));
        assert!(app_hosts.contains("10.0.1.10 eth0.app\n"));
        assert!(app_hosts.contains("10.0.2.10 eth1.app\n"));
        assert!(!app_hosts.contains("dnsbox"));

        // 2. Alias-vs-node collision and alias-vs-alias collision
        let col_topo = parse_ok(
            r#"
[[node]]
name = "eth0.gw"
kind = "machine"
ip = "10.0.9.9/24"

[[node]]
name = "gw"
kind = "machine"
  [[node.nic]]
  name = "eth0"
  ip = "10.0.1.1/24"
  [[node.nic]]
  name = "lan"
  ip = "10.0.2.1/24"

[[node]]
name = "b.c"
kind = "machine"
  [[node.nic]]
  name = "eth0"
  ip = "10.0.3.1/24"
  [[node.nic]]
  name = "a"
  ip = "10.0.4.1/24"

[[node]]
name = "c"
kind = "machine"
  [[node.nic]]
  name = "a.b"
  ip = "10.0.5.1/24"
  [[node.nic]]
  name = "eth1"
  ip = "10.0.6.1/24"
"#,
        );
        let h = col_topo.hosts_for(0);
        // eth0.gw is a node name -> gw's eth0.gw alias must NOT shadow node eth0.gw
        assert!(h.contains("10.0.9.9 eth0.gw\n"));
        assert!(!h.contains("10.0.1.1 eth0.gw\n"));
        assert!(h.contains("10.0.2.1 lan.gw\n"));
        // Alias-vs-alias: a.b.c (from machine b.c, nic a) collides with a.b.c (from machine c, nic a.b)
        assert!(h.contains("10.0.4.1 a.b.c\n"));
        assert!(!h.contains("10.0.5.1 a.b.c\n"));
    }

    #[test]
    fn multi_nic_route_and_schema_rejections() {
        // gw == local IP
        assert!(parse_err(
            r#"
[[node]]
name = "r"
kind = "machine"
ip = "10.0.1.1/24"
  [[node.route]]
  dst = "10.0.2.0/24"
  dev = "tun0"
  gw = "10.0.1.1"
"#,
        ).contains("local IP"));

        // gw == directed broadcast
        assert!(parse_err(
            r#"
[[node]]
name = "r"
kind = "machine"
ip = "10.0.1.1/24"
  [[node.route]]
  dst = "10.0.2.0/24"
  dev = "tun0"
  gw = "10.0.1.255"
"#,
        ).contains("broadcast"));

        // off-prefix gw with onlink = false
        assert!(parse_err(
            r#"
[[node]]
name = "r"
kind = "machine"
ip = "10.0.1.1/24"
  [[node.route]]
  dst = "10.0.2.0/24"
  dev = "tun0"
  gw = "10.0.99.1"
"#,
        ).contains("not reachable via dev 'tun0'"));

        // dst colliding with kernel connected route
        assert!(parse_err(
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
  [[node.route]]
  dst = "10.0.2.0/24"
  dev = "eth0"
"#,
        ).contains("collides with kernel connected subnet route"));

        // onlink without gw
        assert!(parse_err(
            r#"
[[node]]
name = "r"
kind = "machine"
ip = "10.0.1.1/24"
  [[node.route]]
  dst = "10.0.2.0/24"
  dev = "tun0"
  onlink = true
"#,
        ).contains("onlink requires gw"));

        // duplicate route dst
        assert!(parse_err(
            r#"
[[node]]
name = "r"
kind = "machine"
ip = "10.0.1.1/24"
  [[node.route]]
  dst = "10.0.2.0/24"
  dev = "tun0"
  [[node.route]]
  dst = "10.0.2.0/24"
  dev = "tun0"
"#,
        ).contains("duplicate route dst"));

        // mixing [[node.nic]] with top-level ip / mtu
        assert!(parse_err(
            r#"
[[node]]
name = "r"
kind = "machine"
ip = "10.0.1.1/24"
  [[node.nic]]
  ip = "10.0.2.1/24"
"#,
        ).contains("cannot specify top-level 'ip'"));
        assert!(parse_err(
            r#"
[[node]]
name = "r"
kind = "machine"
mtu = 1400
  [[node.nic]]
  ip = "10.0.2.1/24"
"#,
        ).contains("cannot specify top-level 'mtu'"));

        // bad IFNAMSIZ names
        assert!(!valid_nic_name("too_long_nic_name_16"));
        assert!(!valid_nic_name("lo"));
        assert!(!valid_nic_name("LO"));
        assert!(!valid_nic_name("eth0:1"));
        assert!(!valid_nic_name("-eth0"));
        assert!(!valid_nic_name("eth0."));

        // omitting :nic on multi-NIC TOML link
        assert!(parse_err(
            r#"
[[node]]
name = "sw"
kind = "switch"
[[node]]
name = "r"
kind = "machine"
  [[node.nic]]
  name = "eth0"
  ip = "10.0.1.1/24"
  [[node.nic]]
  name = "eth1"
  ip = "10.0.2.1/24"
[[link]]
between = ["r", "sw"]
"#,
        ).contains("requires '<node>:<nic>'"));

        // :nic on switch
        assert!(parse_err(
            r#"
[[node]]
name = "sw"
kind = "switch"
[[node]]
name = "a"
kind = "machine"
ip = "10.0.1.1/24"
[[link]]
between = ["a", "sw:eth0"]
"#,
        ).contains("does not have NICs"));

        // >1 link on same NIC
        assert!(parse_err(
            r#"
[[node]]
name = "s1"
kind = "switch"
[[node]]
name = "s2"
kind = "switch"
[[node]]
name = "r"
kind = "machine"
  [[node.nic]]
  name = "eth0"
  ip = "10.0.1.1/24"
  [[node.nic]]
  name = "eth1"
  ip = "10.0.2.1/24"
[[link]]
between = ["r:eth0", "s1"]
[[link]]
between = ["r:eth0", "s2"]
"#,
        ).contains("NIC 'eth0' cannot have more than 1 link"));

        // multiple default_route = true
        assert!(parse_err(
            r#"
[[node]]
name = "r"
kind = "machine"
  [[node.nic]]
  name = "eth0"
  ip = "10.0.1.1/24"
  default_route = true
  [[node.nic]]
  name = "eth1"
  ip = "10.0.2.1/24"
  default_route = true
"#,
        ).contains("default_route = true on more than one NIC"));
    }

    #[test]
    fn m9_private_dirs_subuid_limits_and_gateway_schema() {
        // 1. private_dirs inheritance + per-machine override + subuid + cpu/memory/pids
        let t = parse_ok(
            r#"
private_dirs = true
subuid = "auto"

[[node]]
name = "a"
kind = "machine"
ip = "10.0.0.1/24"
cpu = "50%"
memory = "64MiB"
pids = 16

[[node]]
name = "b"
kind = "machine"
ip = "10.0.0.2/24"
private_dirs = false
cpu = 1.5
memory = "256MB"
pids = 32

[[node]]
name = "c"
kind = "machine"
ip = "10.0.0.3/24"
cpu = "max"
memory = "max"

[[node]]
name = "sw1"
kind = "switch"

[[node]]
name = "gw"
kind = "gateway"
ip = "10.0.0.254/24"
allow_host = true
allow_internet = true
dns = "1.1.1.1"
max_flows = 128

[[link]]
between = ["a", "sw1"]
[[link]]
between = ["b", "sw1"]
[[link]]
between = ["c", "sw1"]
[[link]]
between = ["sw1", "gw"]
"#,
        );
        assert_eq!(t.subuid, SubuidMode::Auto);
        assert!(t.machines[0].private_dirs);
        assert!(!t.machines[1].private_dirs);
        assert!(t.machines[2].private_dirs);
        assert_eq!(t.machines[0].cpu_max, Some((50_000, 100_000)));
        assert_eq!(t.machines[0].memory_max, Some(64 * 1024 * 1024));
        assert_eq!(t.machines[0].pids_max, Some(16));
        assert_eq!(t.machines[1].cpu_max, Some((150_000, 100_000)));
        assert_eq!(t.machines[1].memory_max, Some(256_000_000));
        assert_eq!(t.machines[2].cpu_max, None);
        assert_eq!(t.machines[2].memory_max, None);

        assert_eq!(t.gateways.len(), 1);
        assert_eq!(t.gateways[0].ip, [10, 0, 0, 254]);
        assert!(t.gateways[0].allow_host);
        assert!(t.gateways[0].allow_internet);
        assert_eq!(t.gateways[0].dns, GatewayDnsMode::Ip([1, 1, 1, 1]));
        assert_eq!(t.gateways[0].max_flows, 128);
        assert!(t.is_known_topo_ip(t.machines[0].primary_ip()));
        assert!(t.is_known_topo_ip(t.switches[0].infra_ip));
        assert!(!t.is_known_topo_ip([10, 0, 0, 254]));
        assert!(!t.is_known_topo_ip([8, 8, 8, 8]));

        let hosts = t.hosts_for(0);
        assert!(hosts.contains("10.0.0.254 gw"));
        assert!(hosts.contains("10.0.0.254 host.netsim"));
        assert_eq!(t.resolv_for(0), "nameserver 10.0.0.254\n");

        // subuid bool mapping
        assert_eq!(parse_ok("subuid = true\n[[node]]\nname = \"a\"\nkind = \"machine\"\nip = \"10.0.0.1/24\"\n").subuid, SubuidMode::Require);
        assert_eq!(parse_ok("subuid = false\n[[node]]\nname = \"a\"\nkind = \"machine\"\nip = \"10.0.0.1/24\"\n").subuid, SubuidMode::Off);

        // Rejections
        assert!(parse_err("subuid = \"bogus\"\n").contains("subuid"));
        assert!(parse_err("[[node]]\nname = \"sw\"\nkind = \"switch\"\ncpu = \"50%\"\n").contains("machine"));
        assert!(parse_err("[[node]]\nname = \"sw\"\nkind = \"switch\"\nprivate_dirs = true\n").contains("machine"));
        assert!(parse_err("[[node]]\nname = \"gw\"\nkind = \"gateway\"\nallow_host = false\nallow_internet = false\n").contains("allow_host"));
        assert!(parse_err("[[node]]\nname = \"g1\"\nkind = \"gateway\"\n[[node]]\nname = \"g2\"\nkind = \"gateway\"\n").contains("at most one 'gateway'"));
        assert!(parse_err("[[node]]\nname = \"Host.Netsim\"\nkind = \"machine\"\nip = \"10.0.0.1/24\"\n").contains("invalid"));
        let alias_coll = parse_ok(
            r#"
[[node]]
name = "gw"
kind = "gateway"
ip = "10.0.0.254/24"
allow_host = true
[[node]]
name = "netsim"
kind = "machine"
  [[node.nic]]
  name = "host"
  ip = "10.0.0.1/24"
  [[node.nic]]
  name = "eth1"
  ip = "10.0.0.2/24"
"#,
        );
        let coll_hosts = alias_coll.hosts_for(0);
        assert!(coll_hosts.contains("10.0.0.254 host.netsim"));
        assert!(!coll_hosts.contains("10.0.0.1 host.netsim"));
        assert!(parse_err("[[node]]\nname = \"gw\"\nkind = \"gateway\"\n[[node]]\nname = \"a\"\nkind = \"machine\"\nip = \"10.0.0.1/24\"\n[[link]]\nbetween = [\"a\", \"gw:eth0\"]\n").contains("NIC"));
    }

    #[test]
    fn services_and_events_log_parsing_and_validation() {
        let base_nodes = r#"
events_log = "/tmp/netsim-events.jsonl"

[[node]]
name = "a"
kind = "machine"
ip = "10.0.0.1/24"

[[node]]
name = "sw"
kind = "switch"
"#;
        let ok_toml = format!(
            "{base_nodes}\n{}",
            r#"
[[service]]
name = "api"
machine = "a"
cmd = ["python3", "-m", "http.server", "8080"]
env = { PORT = "8080", MODE = "prod" }
workdir = "/tmp"
restart = "always"
restart_delay = "200ms"
start_after = "1s"
ready_tcp = 8080
ready_timeout = "5s"
"#
        );
        let t = Topology::parse_str("svc.toml", &ok_toml).unwrap();
        assert_eq!(t.events_log.as_deref(), Some("/tmp/netsim-events.jsonl"));
        assert_eq!(t.services.len(), 1);
        let s = &t.services[0];
        assert_eq!(s.name, "api");
        assert_eq!(s.machine, "a");
        assert_eq!(s.machine_id, 0);
        assert_eq!(s.cmd, vec!["python3", "-m", "http.server", "8080"]);
        assert_eq!(s.env.get("PORT").map(String::as_str), Some("8080"));
        assert_eq!(s.workdir.as_deref(), Some("/tmp"));
        assert_eq!(s.restart, RestartPolicy::Always);
        assert_eq!(s.restart_delay_ns, 200_000_000);
        assert_eq!(s.start_after_ns, 1_000_000_000);
        assert_eq!(s.ready_tcp, Some(8080));
        assert_eq!(s.ready_timeout_ns, 5_000_000_000);

        let err = |extra: &str| {
            Topology::parse_str("bad.toml", &format!("{base_nodes}\n{extra}")).unwrap_err()
        };
        assert!(Topology::parse_str("e.toml", "events_log = \"\"\n").unwrap_err().contains("events_log"));
        assert!(err("[[service]]\nname = \"a\"\nmachine = \"a\"\ncmd = [\"sh\"]\n[[service]]\nname = \"A\"\nmachine = \"a\"\ncmd = [\"sh\"]\n").contains("duplicate service name"));
        assert!(err("[[service]]\nname = \"s1\"\nmachine = \"sw\"\ncmd = [\"sh\"]\n").contains("must be a machine"));
        assert!(err("[[service]]\nname = \"s1\"\nmachine = \"missing\"\ncmd = [\"sh\"]\n").contains("unknown machine"));
        assert!(err("[[service]]\nname = \"s1\"\nmachine = \"a\"\ncmd = []\n").contains("empty"));
        assert!(err("[[service]]\nname = \"s1\"\nmachine = \"a\"\ncmd = [\"\"]\n").contains("cmd[0]"));
        assert!(err("[[service]]\nname = \"s1\"\nmachine = \"a\"\ncmd = [\"sh\"]\nenv = { \"A=B\" = \"1\" }\n").contains("invalid env key"));
        assert!(err("[[service]]\nname = \"s1\"\nmachine = \"a\"\ncmd = [\"sh\"]\nready_tcp = 0\n").contains("ready_tcp"));
        assert!(err("[[service]]\nname = \"s1\"\nmachine = \"a\"\ncmd = [\"sh\"]\nworkdir = \"\"\n").contains("workdir"));

        let mut many = String::from(base_nodes);
        for i in 0..=MAX_SERVICES {
            many.push_str(&format!("\n[[service]]\nname = \"svc-{i}\"\nmachine = \"a\"\ncmd = [\"true\"]\n"));
        }
        assert!(Topology::parse_str("many.toml", &many).unwrap_err().contains("too many [[service]]"));
    }

    #[test]
    fn shares_and_mounts_parsing_and_validation() {
        let ok = r#"
[[node]]
name = "storage"
kind = "machine"
ip = "10.0.0.10/24"

[[node]]
name = "worker"
kind = "machine"
ip = "10.0.0.11/24"
  [[node.mount]]
  share = "data"
  path = "/mnt/shared"
  mode = "soft"
  timeout = "2s"
  cache = "metadata"

  [[node.mount]]
  share = "ro"
  path = "/tmp/readonly"

[[node]]
name = "sw"
kind = "switch"

[[spine_leaf]]
name = "dc"
spines = 1
leaves = 1
hosts_per_leaf = 2
subnet = "10.20.0.0/16"
  [[spine_leaf.mount]]
  share = "data"
  path = "/mnt/dc-data"
  read_only = true

[[share]]
name = "data"
server = "storage"
source = "/var/tmp/my-seed"

[[share]]
name = "ro"
server = "storage"
port = 2050
read_only = true

[[link]]
between = ["storage", "sw"]
[[link]]
between = ["worker", "sw"]
[[link]]
between = ["sw", "dc.spine-1"]
"#;
        let t = Topology::parse_str("fs.toml", ok).unwrap();
        assert_eq!(t.shares.len(), 2);
        assert_eq!(t.shares[0].name, "data");
        assert_eq!(t.shares[0].server, "storage");
        assert_eq!(t.shares[0].server_ip, [10, 0, 0, 10]);
        assert_eq!(t.shares[0].port, 2049);
        assert_eq!(t.shares[0].source.as_deref(), Some("/var/tmp/my-seed"));
        assert!(!t.shares[0].read_only);
        assert_eq!(t.shares[1].port, 2050);
        assert!(t.shares[1].read_only);

        let w = &t.machines[t.machine_by_name["worker"]];
        assert_eq!(w.mounts.len(), 2);
        assert_eq!(w.mounts[0].path, "/mnt/shared");
        assert_eq!(w.mounts[0].mode, MountMode::Soft);
        assert_eq!(w.mounts[0].timeout_ns, 2_000_000_000);
        assert_eq!(w.mounts[0].cache, MountCache::Metadata);
        assert!(!w.mounts[0].read_only);
        assert_eq!(w.mounts[1].path, "/tmp/readonly");
        assert_eq!(w.mounts[1].mode, MountMode::Hard);
        assert_eq!(w.mounts[1].cache, MountCache::None);
        assert!(w.mounts[1].read_only);

        let h1 = &t.machines[t.machine_by_name["dc.leaf-1.host-1"]];
        assert_eq!(h1.mounts.len(), 1);
        assert_eq!(h1.mounts[0].path, "/mnt/dc-data");
        assert!(h1.mounts[0].read_only);

        let base = "[[node]]\nname = \"s\"\nkind = \"machine\"\nip = \"10.0.0.1/24\"\n[[node]]\nname = \"sw\"\nkind = \"switch\"\n";
        let err = |extra: &str| Topology::parse_str("bad.toml", &format!("{base}\n{extra}")).unwrap_err();
        assert!(err("[[share]]\nname = \"a\"\nserver = \"sw\"\n").contains("must be a machine"));
        assert!(err("[[share]]\nname = \"a\"\nserver = \"missing\"\n").contains("unknown server"));
        assert!(err("[[share]]\nname = \"a\"\nserver = \"s\"\n[[share]]\nname = \"A\"\nserver = \"s\"\nport = 2050\n").contains("duplicate share"));
        assert!(err("[[share]]\nname = \"a\"\nserver = \"s\"\n[[share]]\nname = \"b\"\nserver = \"s\"\n").contains("already used"));
        assert!(err("[[node]]\nname = \"c\"\nkind = \"machine\"\nip = \"10.0.0.2/24\"\n[[node.mount]]\nshare = \"nope\"\npath = \"/mnt/x\"\n").contains("unknown share"));
        assert!(err("[[share]]\nname = \"a\"\nserver = \"s\"\n[[node]]\nname = \"c\"\nkind = \"machine\"\nip = \"10.0.0.2/24\"\n[[node.mount]]\nshare = \"a\"\npath = \"/etc/x\"\n").contains("reserved"));
        assert!(err("[[share]]\nname = \"a\"\nserver = \"s\"\n[[node]]\nname = \"c\"\nkind = \"machine\"\nip = \"10.0.0.2/24\"\n[[node.mount]]\nshare = \"a\"\npath = \"/mnt\"\n").contains("reserved"));
        assert!(err("[[share]]\nname = \"a\"\nserver = \"s\"\n[[node]]\nname = \"c\"\nkind = \"machine\"\nip = \"10.0.0.2/24\"\n[[node.mount]]\nshare = \"a\"\npath = \"/mnt/a\"\n[[node.mount]]\nshare = \"a\"\npath = \"/mnt/a/b\"\n").contains("conflicts"));
        assert!(err("[[share]]\nname = \"a\"\nserver = \"s\"\n[[node]]\nname = \"c\"\nkind = \"machine\"\nip = \"10.0.0.2/24\"\n[[node.mount]]\nshare = \"a\"\npath = \"rel/path\"\n").contains("absolute"));
        assert!(err("[[share]]\nname = \"a\"\nserver = \"s\"\n[[node]]\nname = \"c\"\nkind = \"machine\"\nip = \"10.0.0.2/24\"\n[[node.mount]]\nshare = \"a\"\npath = \"/mnt/a\"\nmode = \"bogus\"\n").contains("hard"));
        assert!(err("[[node]]\nname = \"sw2\"\nkind = \"switch\"\n[[node.mount]]\nshare = \"a\"\npath = \"/mnt/a\"\n").contains("only valid on machines"));
    }

    #[test]
    fn spine_leaf_limits_unlimited_units_plus_rejection_and_router_ip() {
        let toml = r#"
[[node]]
name = "a"
kind = "machine"
ip = "10.0.0.1/24"
cpu = "unlimited"
memory = "0"

[[spine_leaf]]
name = "dc"
spines = 1
leaves = 1
hosts_per_leaf = 2
subnet = "10.20.0.0/16"
cpu = "50%"
memory = "128MiB"
pids = 32
private_dirs = true
host_mtu = 1400

[[link]]
between = ["a", "dc.spine-1"]
"#;
        let t = Topology::parse_str("sl.toml", toml).unwrap();
        let a = &t.machines[t.machine_by_name["a"]];
        assert_eq!(a.cpu_max, None);
        assert_eq!(a.memory_max, None);
        let h1 = &t.machines[t.machine_by_name["dc.leaf-1.host-1"]];
        assert_eq!(h1.cpu_max, Some((50_000, 100_000)));
        assert_eq!(h1.memory_max, Some(128 * 1024 * 1024));
        assert_eq!(h1.pids_max, Some(32));
        assert!(h1.private_dirs);
        assert_eq!(h1.nics[0].mtu, 1400);

        // legacy_router_ip must not collide with any switch infra_ip (e.g. 100.64.0.1)
        assert!(
            t.switches.iter().all(|s| s.infra_ip != t.legacy_router_ip),
            "legacy_router_ip {:?} collided with switch infra_ip",
            t.legacy_router_ip
        );

        // Leading '+' is rejected on durations and sizes
        assert!(parse_duration("+10ms").is_err());
        assert!(parse_size("+64KB").is_err());

        // Share name > 32 chars error message says 32, not 64
        let long_share = format!(
            "[[node]]\nname = \"s\"\nkind = \"machine\"\nip = \"10.0.0.1/24\"\n[[share]]\nname = \"{}\"\nserver = \"s\"\n",
            "x".repeat(33)
        );
        let msg = Topology::parse_str("bad.toml", &long_share).unwrap_err();
        assert!(msg.contains("max 32"), "unexpected error: {msg}");
    }
}
