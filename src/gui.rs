//! Embedded live web GUI server (`127.0.0.1`), topology graph layout, 4 Hz stats sampler,
//! Server-Sent Events (`/api/stats`, `/api/events`), and `/metrics` endpoint.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::{BTreeMap, VecDeque};

use serde_json::Value;

use crate::Res;
use crate::topo::{NodeKind, Topology, fmt_ip, parse_duration};

#[derive(Debug, Clone, serde::Serialize)]
pub struct TopoNicJson {
    pub name: String,
    pub ips: Vec<String>,
    pub mtu: usize,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct TopoMountJson {
    pub share: String,
    pub path: String,
    pub mode: String,
    pub cache: String,
    pub read_only: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct TopoShareJson {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub read_only: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct TopoNodeJson {
    pub id: usize,
    pub machine_index: Option<usize>,
    pub name: String,
    pub kind: &'static str,
    pub tier: u32,
    pub order: usize,
    pub ips: Vec<String>,
    pub infra_ip: Option<String>,
    pub ip_forward: bool,
    pub nics: Vec<TopoNicJson>,
    pub mounts: Vec<TopoMountJson>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct TopoServiceJson {
    pub name: String,
    pub machine: String,
    pub ready_tcp: Option<u16>,
    pub restart: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct TopoLinkJson {
    pub id: usize,
    pub a_id: usize,
    pub b_id: usize,
    pub a_name: String,
    pub b_name: String,
    pub a_nic: Option<String>,
    pub b_nic: Option<String>,
    pub port_ab_id: usize,
    pub port_ba_id: usize,
    pub port_ab_name: String,
    pub port_ba_name: String,
    pub bw_ab_bps: Option<u64>,
    pub bw_ba_bps: Option<u64>,
    pub delay_ab_ns: u64,
    pub delay_ba_ns: u64,
    pub parallel_index: usize,
    pub parallel_total: usize,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct TopologyJson {
    pub sim: String,
    pub run_id: String,
    pub gui_port: Option<u16>,
    pub nodes: Vec<TopoNodeJson>,
    pub links: Vec<TopoLinkJson>,
    pub services: Vec<TopoServiceJson>,
    pub shares: Vec<TopoShareJson>,
    pub max_tier: u32,
}

/// Deterministic tier assignment:
/// - Generator nodes (`tier = Some(t)`) keep `t as u32`.
/// - Manual nodes get unweighted undirected BFS distance `d` seeded from non-forwarding machines
///   (`!ip_forward`), plus router-only manual components seeded at `dist = 0`, assigned
///   `bottom_tier - d` where `bottom_tier = max(max_gen_tier, max_manual_dist)`.
/// - Disconnected manual switches (`bfs_dist == None`) are placed on tier `0`.
pub fn compute_tiers(topo: &Topology) -> Vec<u32> {
    let n = topo.nodes.len();
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    for l in &topo.links {
        adj[l.a_node].push(l.b_node);
        adj[l.b_node].push(l.a_node);
    }
    let mut dist: Vec<Option<u32>> = vec![None; n];
    let mut q = VecDeque::new();
    for (nid, node) in topo.nodes.iter().enumerate() {
        if let NodeKind::Machine(mid) = node.kind {
            if !topo.machines[mid].ip_forward {
                dist[nid] = Some(0);
                q.push_back(nid);
            }
        }
    }
    while let Some(u) = q.pop_front() {
        let next_d = dist[u].unwrap() + 1;
        for &v in &adj[u] {
            if dist[v].is_none() {
                dist[v] = Some(next_d);
                q.push_back(v);
            }
        }
    }

    // Seed any manual connected component containing ONLY forwarding machines at dist = 0.
    let mut seen_extra = vec![false; n];
    for start in 0..n {
        if dist[start].is_some() || seen_extra[start] {
            continue;
        }
        if !matches!(topo.nodes[start].kind, NodeKind::Machine(_)) || topo.nodes[start].tier.is_some() {
            continue;
        }
        let mut comp = Vec::new();
        let mut cq = VecDeque::new();
        seen_extra[start] = true;
        cq.push_back(start);
        let mut only_manual_routers = true;
        while let Some(u) = cq.pop_front() {
            comp.push(u);
            if topo.nodes[u].is_switch()
                || matches!(topo.nodes[u].kind, NodeKind::Gateway(_))
                || topo.nodes[u].tier.is_some()
                || dist[u].is_some()
            {
                only_manual_routers = false;
            }
            for &v in &adj[u] {
                if !seen_extra[v] {
                    seen_extra[v] = true;
                    cq.push_back(v);
                }
            }
        }
        if only_manual_routers {
            for u in comp {
                dist[u] = Some(0);
            }
        }
    }

    let max_gen_tier = topo
        .nodes
        .iter()
        .filter_map(|node| node.tier)
        .max()
        .unwrap_or(0) as u32;
    let max_manual_dist = (0..n)
        .filter(|&i| topo.nodes[i].tier.is_none())
        .filter_map(|i| dist[i])
        .max()
        .unwrap_or(0);
    let bottom_tier = max_gen_tier.max(max_manual_dist);

    (0..n)
        .map(|i| match topo.nodes[i].tier {
            Some(t) => t as u32,
            None => match dist[i] {
                Some(d) => bottom_tier.saturating_sub(d),
                None => 0,
            },
        })
        .collect()
}

impl TopologyJson {
    pub fn from_topology(topo: &Topology, run_id: &str, gui_port: Option<u16>) -> Self {
        let tiers = compute_tiers(topo);
        let max_tier = tiers.iter().copied().max().unwrap_or(0);
        let mut tier_counts: BTreeMap<u32, usize> = BTreeMap::new();
        let mut nodes = Vec::with_capacity(topo.nodes.len());
        for (nid, n) in topo.nodes.iter().enumerate() {
            let tier = tiers[nid];
            let order = *tier_counts.get(&tier).unwrap_or(&0);
            tier_counts.insert(tier, order + 1);
            let (kind, machine_index, ips, infra_ip, ip_forward, nics, mounts) = match n.kind {
                NodeKind::Machine(mid) => {
                    let m = &topo.machines[mid];
                    let ips = m
                        .nics
                        .iter()
                        .flat_map(|nic| nic.ips.iter().map(|(ip, p)| format!("{}/{p}", fmt_ip(*ip))))
                        .collect();
                    let nics = m
                        .nics
                        .iter()
                        .map(|nic| TopoNicJson {
                            name: nic.name.clone(),
                            ips: nic.ips.iter().map(|(ip, p)| format!("{}/{p}", fmt_ip(*ip))).collect(),
                            mtu: nic.mtu,
                        })
                        .collect();
                    let mounts = m
                        .mounts
                        .iter()
                        .map(|mt| TopoMountJson {
                            share: mt.share.clone(),
                            path: mt.path.clone(),
                            mode: mt.mode.as_str().to_string(),
                            cache: mt.cache.as_str().to_string(),
                            read_only: mt.read_only,
                        })
                        .collect();
                    ("machine", Some(mid), ips, None, m.ip_forward, nics, mounts)
                }
                NodeKind::Switch(sid) => (
                    "switch",
                    None,
                    Vec::new(),
                    Some(fmt_ip(topo.switches[sid].infra_ip)),
                    false,
                    Vec::new(),
                    Vec::new(),
                ),
                NodeKind::Gateway(gwid) => (
                    "gateway",
                    None,
                    Vec::new(),
                    Some(fmt_ip(topo.gateways[gwid].ip)),
                    false,
                    Vec::new(),
                    Vec::new(),
                ),
            };
            nodes.push(TopoNodeJson {
                id: nid,
                machine_index,
                name: n.name.clone(),
                kind,
                tier,
                order,
                ips,
                infra_ip,
                ip_forward,
                nics,
                mounts,
            });
        }

        // Group parallel links by canonical undirected pair (min, max) regardless of TOML endpoint order.
        let mut pair_totals: BTreeMap<(usize, usize), usize> = BTreeMap::new();
        for l in &topo.links {
            let key = (l.a_node.min(l.b_node), l.a_node.max(l.b_node));
            *pair_totals.entry(key).or_insert(0) += 1;
        }
        let mut pair_seen: BTreeMap<(usize, usize), usize> = BTreeMap::new();
        let mut links = Vec::with_capacity(topo.links.len());
        let nic_name = |nid: usize, nic_opt: Option<usize>| -> Option<String> {
            match (topo.nodes[nid].kind, nic_opt) {
                (NodeKind::Machine(mid), Some(nic_idx)) => Some(topo.machines[mid].nics[nic_idx].name.clone()),
                _ => None,
            }
        };
        for l in &topo.links {
            let key = (l.a_node.min(l.b_node), l.a_node.max(l.b_node));
            let parallel_total = pair_totals[&key];
            let parallel_index = *pair_seen.get(&key).unwrap_or(&0);
            pair_seen.insert(key, parallel_index + 1);
            let pab = &topo.ports[l.port_ab];
            let pba = &topo.ports[l.port_ba];
            links.push(TopoLinkJson {
                id: l.id,
                a_id: l.a_node,
                b_id: l.b_node,
                a_name: topo.nodes[l.a_node].name.clone(),
                b_name: topo.nodes[l.b_node].name.clone(),
                a_nic: nic_name(l.a_node, l.a_nic),
                b_nic: nic_name(l.b_node, l.b_nic),
                port_ab_id: l.port_ab,
                port_ba_id: l.port_ba,
                port_ab_name: pab.name.clone(),
                port_ba_name: pba.name.clone(),
                bw_ab_bps: pab.cfg.bw_bps,
                bw_ba_bps: pba.cfg.bw_bps,
                delay_ab_ns: pab.cfg.delay_ns,
                delay_ba_ns: pba.cfg.delay_ns,
                parallel_index,
                parallel_total,
            });
        }

        let services = topo
            .services
            .iter()
            .map(|s| TopoServiceJson {
                name: s.name.clone(),
                machine: s.machine.clone(),
                ready_tcp: s.ready_tcp,
                restart: s.restart.as_str().to_string(),
            })
            .collect();

        let shares = topo
            .shares
            .iter()
            .map(|sh| TopoShareJson {
                name: sh.name.clone(),
                server: sh.server.clone(),
                port: sh.port,
                read_only: sh.read_only,
            })
            .collect();

        TopologyJson {
            sim: topo.sim.clone(),
            run_id: run_id.to_string(),
            gui_port,
            nodes,
            links,
            services,
            shares,
            max_tier,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct HistSummaryJson {
    pub samples: u64,
    pub p50_ns: Option<u64>,
    pub p99_ns: Option<u64>,
    pub max_ns: Option<u64>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct PcapSummaryJson {
    pub active_taps: usize,
    pub dropped: u64,
}

#[derive(Debug, Clone)]
pub struct RawPortSample {
    pub bw_bps: Option<u64>,
    pub buffer_bytes: u64,
    pub backlog_bytes: u64,
    pub serialized_wire_bytes: u64,
    pub serialized_pkts: u64,
    pub busy_ns: u64,
    pub down: bool,
    pub drop_queue: u64,
    pub drop_loss: u64,
    pub drop_mtu: u64,
    pub drop_frag: u64,
    pub drop_down: u64,
    pub ecn_marked: u64,
    pub corrupted: u64,
    pub duplicated: u64,
    pub reordered: u64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ServiceFrameJson {
    pub name: String,
    pub machine: String,
    pub state: String,
    pub ready: bool,
    pub pid: Option<u32>,
    pub restarts: u64,
    pub last_exit_code: Option<i32>,
}

#[derive(Debug, Clone)]
pub struct RawStatsSample {
    pub run_id: String,
    pub reset_gen: u64,
    pub elapsed_ns: u64,
    pub ports: Vec<RawPortSample>,
    pub machines: Vec<String>,
    pub services: Vec<ServiceFrameJson>,
    pub active_faults: Vec<Value>,
    pub lateness: HistSummaryJson,
    pub tun_write: HistSummaryJson,
    pub pcap: PcapSummaryJson,
    pub inflight_pkts: u64,
    pub inflight_bytes: u64,
}

impl RawStatsSample {
    pub fn from_stats_json(v: &Value) -> Res<(Self, Vec<String>)> {
        let run_id = v
            .get("run_id")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let reset_gen = v.get("reset_gen").and_then(|x| x.as_u64()).unwrap_or(0);
        let elapsed_ns = v
            .get("elapsed_ns")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| "missing elapsed_ns in stats".to_string())?;
        let ports_obj = v
            .get("ports")
            .and_then(|x| x.as_object())
            .ok_or_else(|| "missing ports in stats".to_string())?;

        let mut indexed: Vec<(usize, String, RawPortSample)> = Vec::with_capacity(ports_obj.len());
        for (name, pv) in ports_obj {
            let pid = pv.get("port_id").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
            indexed.push((
                pid,
                name.clone(),
                RawPortSample {
                    bw_bps: pv.get("bw_bps").and_then(|x| x.as_u64()),
                    buffer_bytes: pv.get("buffer_bytes").and_then(|x| x.as_u64()).unwrap_or(0),
                    backlog_bytes: pv.get("backlog_bytes").and_then(|x| x.as_u64()).unwrap_or(0),
                    serialized_wire_bytes: pv
                        .get("serialized_wire_bytes")
                        .and_then(|x| x.as_u64())
                        .unwrap_or(0),
                    serialized_pkts: pv
                        .get("serialized_pkts")
                        .and_then(|x| x.as_u64())
                        .unwrap_or(0),
                    busy_ns: pv.get("busy_ns").and_then(|x| x.as_u64()).unwrap_or(0),
                    down: pv.get("down").and_then(|x| x.as_bool()).unwrap_or(false),
                    drop_queue: pv.get("drop_queue").and_then(|x| x.as_u64()).unwrap_or(0),
                    drop_loss: pv.get("drop_loss").and_then(|x| x.as_u64()).unwrap_or(0),
                    drop_mtu: pv.get("drop_mtu").and_then(|x| x.as_u64()).unwrap_or(0),
                    drop_frag: pv.get("drop_frag").and_then(|x| x.as_u64()).unwrap_or(0),
                    drop_down: pv.get("drop_down").and_then(|x| x.as_u64()).unwrap_or(0),
                    ecn_marked: pv.get("ecn_marked").and_then(|x| x.as_u64()).unwrap_or(0),
                    corrupted: pv.get("corrupted").and_then(|x| x.as_u64()).unwrap_or(0),
                    duplicated: pv.get("duplicated").and_then(|x| x.as_u64()).unwrap_or(0),
                    reordered: pv.get("reordered").and_then(|x| x.as_u64()).unwrap_or(0),
                },
            ));
        }
        indexed.sort_by_key(|(pid, _, _)| *pid);
        let port_names: Vec<String> = indexed.iter().map(|(_, n, _)| n.clone()).collect();
        let ports: Vec<RawPortSample> = indexed.into_iter().map(|(_, _, p)| p).collect();

        let machines: Vec<String> = v
            .get("machines")
            .and_then(|x| x.as_object())
            .map(|m| {
                m.values()
                    .map(|mv| {
                        mv.get("state")
                            .and_then(|s| s.as_str())
                            .unwrap_or("running")
                            .to_string()
                    })
                    .collect()
            })
            .unwrap_or_default();

        let parse_hist = |key: &str| -> HistSummaryJson {
            let hv = v.get(key);
            HistSummaryJson {
                samples: hv.and_then(|x| x.get("samples")).and_then(|x| x.as_u64()).unwrap_or(0),
                p50_ns: hv.and_then(|x| x.get("p50_ns")).and_then(|x| x.as_u64()),
                p99_ns: hv.and_then(|x| x.get("p99_ns")).and_then(|x| x.as_u64()),
                max_ns: hv.and_then(|x| x.get("max_ns")).and_then(|x| x.as_u64()),
            }
        };

        let faults_count_placeholder = v
            .get("faults")
            .and_then(|x| x.get("active"))
            .and_then(|x| x.as_u64())
            .unwrap_or(0) as usize;

        let pcap_v = v.get("pcap");
        let pcap = PcapSummaryJson {
            active_taps: pcap_v
                .and_then(|x| x.get("active_taps"))
                .and_then(|x| x.as_u64())
                .unwrap_or(0) as usize,
            dropped: pcap_v
                .and_then(|x| x.get("dropped"))
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
        };

        Ok((
            RawStatsSample {
                run_id,
                reset_gen,
                elapsed_ns,
                ports,
                machines,
                services: Vec::new(),
                active_faults: vec![Value::Null; faults_count_placeholder],
                lateness: parse_hist("lateness"),
                tun_write: parse_hist("tun_write"),
                pcap,
                inflight_pkts: v.get("inflight_pkts").and_then(|x| x.as_u64()).unwrap_or(0),
                inflight_bytes: v.get("inflight_bytes").and_then(|x| x.as_u64()).unwrap_or(0),
            },
            port_names,
        ))
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ComputedPortStats {
    pub rate_bps: Option<u64>,
    pub pps: Option<u64>,
    pub util: Option<f64>,
    pub queue_fill: f64,
    pub backlog_bytes: u64,
    pub buffer_bytes: u64,
    pub bw_bps: Option<u64>,
    pub down: bool,
    pub drop_queue: u64,
    pub drop_loss: u64,
    pub drop_mtu: u64,
    pub drop_frag: u64,
    pub drop_down: u64,
    pub ecn_marked: u64,
    pub corrupted: u64,
    pub duplicated: u64,
    pub reordered: u64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ComputedStatsFrame {
    pub run_id: String,
    pub reset_gen: u64,
    pub elapsed_ns: u64,
    pub ports: Vec<ComputedPortStats>,
    pub machines: Vec<String>,
    pub services: Vec<ServiceFrameJson>,
    pub active_faults: Vec<Value>,
    pub lateness: HistSummaryJson,
    pub tun_write: HistSummaryJson,
    pub pcap: PcapSummaryJson,
    pub inflight_pkts: u64,
    pub inflight_bytes: u64,
}

struct PrevPortBaseline {
    serialized_wire_bytes: u64,
    serialized_pkts: u64,
    busy_ns: u64,
}

struct PrevBaseline {
    run_id: String,
    reset_gen: u64,
    elapsed_ns: u64,
    ports: Vec<PrevPortBaseline>,
}

pub struct StatsSamplerState {
    prev: Option<PrevBaseline>,
}

impl StatsSamplerState {
    pub fn new() -> Self {
        StatsSamplerState { prev: None }
    }

    pub fn reset(&mut self) {
        self.prev = None;
    }

    pub fn step(&mut self, cur: &RawStatsSample) -> ComputedStatsFrame {
        let valid_prev = self.prev.as_ref().filter(|p| {
            p.run_id == cur.run_id
                && p.reset_gen == cur.reset_gen
                && cur.elapsed_ns > p.elapsed_ns
                && p.ports.len() == cur.ports.len()
                && p.ports.iter().zip(&cur.ports).all(|(prev_p, cur_p)| {
                    cur_p.serialized_wire_bytes >= prev_p.serialized_wire_bytes
                        && cur_p.serialized_pkts >= prev_p.serialized_pkts
                        && cur_p.busy_ns >= prev_p.busy_ns
                })
        });

        let mut out_ports = Vec::with_capacity(cur.ports.len());
        match valid_prev {
            Some(prev) => {
                let dt_ns = cur.elapsed_ns - prev.elapsed_ns;
                for (cur_p, prev_p) in cur.ports.iter().zip(&prev.ports) {
                    let d_wb = cur_p.serialized_wire_bytes - prev_p.serialized_wire_bytes;
                    let d_pk = cur_p.serialized_pkts - prev_p.serialized_pkts;
                    let d_bn = cur_p.busy_ns - prev_p.busy_ns;
                    let rate_bps = Some(
                        (((d_wb as u128) * 8 * 1_000_000_000) / (dt_ns as u128))
                            .min(u64::MAX as u128) as u64,
                    );
                    let pps = Some(
                        (((d_pk as u128) * 1_000_000_000) / (dt_ns as u128))
                            .min(u64::MAX as u128) as u64,
                    );
                    let util = cur_p
                        .bw_bps
                        .map(|_| ((d_bn as f64) / (dt_ns as f64)).clamp(0.0, 1.0));
                    let queue_fill = if cur_p.buffer_bytes == 0 {
                        0.0
                    } else {
                        (cur_p.backlog_bytes as f64 / cur_p.buffer_bytes as f64).clamp(0.0, 1.0)
                    };
                    out_ports.push(ComputedPortStats {
                        rate_bps,
                        pps,
                        util,
                        queue_fill,
                        backlog_bytes: cur_p.backlog_bytes,
                        buffer_bytes: cur_p.buffer_bytes,
                        bw_bps: cur_p.bw_bps,
                        down: cur_p.down,
                        drop_queue: cur_p.drop_queue,
                        drop_loss: cur_p.drop_loss,
                        drop_mtu: cur_p.drop_mtu,
                        drop_frag: cur_p.drop_frag,
                        drop_down: cur_p.drop_down,
                        ecn_marked: cur_p.ecn_marked,
                        corrupted: cur_p.corrupted,
                        duplicated: cur_p.duplicated,
                        reordered: cur_p.reordered,
                    });
                }
            }
            None => {
                for cur_p in &cur.ports {
                    let queue_fill = if cur_p.buffer_bytes == 0 {
                        0.0
                    } else {
                        (cur_p.backlog_bytes as f64 / cur_p.buffer_bytes as f64).clamp(0.0, 1.0)
                    };
                    out_ports.push(ComputedPortStats {
                        rate_bps: None,
                        pps: None,
                        util: None,
                        queue_fill,
                        backlog_bytes: cur_p.backlog_bytes,
                        buffer_bytes: cur_p.buffer_bytes,
                        bw_bps: cur_p.bw_bps,
                        down: cur_p.down,
                        drop_queue: cur_p.drop_queue,
                        drop_loss: cur_p.drop_loss,
                        drop_mtu: cur_p.drop_mtu,
                        drop_frag: cur_p.drop_frag,
                        drop_down: cur_p.drop_down,
                        ecn_marked: cur_p.ecn_marked,
                        corrupted: cur_p.corrupted,
                        duplicated: cur_p.duplicated,
                        reordered: cur_p.reordered,
                    });
                }
            }
        }

        self.prev = Some(PrevBaseline {
            run_id: cur.run_id.clone(),
            reset_gen: cur.reset_gen,
            elapsed_ns: cur.elapsed_ns,
            ports: cur
                .ports
                .iter()
                .map(|p| PrevPortBaseline {
                    serialized_wire_bytes: p.serialized_wire_bytes,
                    serialized_pkts: p.serialized_pkts,
                    busy_ns: p.busy_ns,
                })
                .collect(),
        });

        ComputedStatsFrame {
            run_id: cur.run_id.clone(),
            reset_gen: cur.reset_gen,
            elapsed_ns: cur.elapsed_ns,
            ports: out_ports,
            machines: cur.machines.clone(),
            services: cur.services.clone(),
            active_faults: cur.active_faults.clone(),
            lateness: cur.lateness.clone(),
            tun_write: cur.tun_write.clone(),
            pcap: cur.pcap.clone(),
            inflight_pkts: cur.inflight_pkts,
            inflight_bytes: cur.inflight_bytes,
        }
    }
}

fn fmt_rate_str(bps: Option<u64>) -> String {
    let Some(b) = bps else {
        return "-".into();
    };
    if b >= 1_000_000_000 {
        format!("{:.2} Gbps", b as f64 / 1e9)
    } else if b >= 1_000_000 {
        format!("{:.2} Mbps", b as f64 / 1e6)
    } else if b >= 1_000 {
        format!("{:.1} Kbps", b as f64 / 1e3)
    } else {
        format!("{b} bps")
    }
}

fn fmt_ns_opt(ns: Option<u64>) -> String {
    let Some(v) = ns else {
        return "-".into();
    };
    if v >= 1_000_000 {
        format!("{:.2}ms", v as f64 / 1e6)
    } else if v >= 1_000 {
        format!("{:.1}us", v as f64 / 1e3)
    } else {
        format!("{v}ns")
    }
}

pub fn format_watch_frame(
    sim: &str,
    frame: &ComputedStatsFrame,
    port_names: &[String],
    is_tty: bool,
) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(1024);
    if is_tty {
        s.push_str("\x1b[2J\x1b[H");
    }
    let elapsed_s = frame.elapsed_ns as f64 / 1e9;
    let _ = writeln!(
        s,
        "netsim stats  sim={sim}  run_id={}  elapsed={elapsed_s:.2}s  reset_gen={}",
        frame.run_id, frame.reset_gen
    );
    let _ = writeln!(
        s,
        "inflight={} pkts ({} B)  lateness p50={} p99={} max={}  tun_write p50={} p99={}  floor=uncalibrated  faults={}  pcap_taps={}",
        frame.inflight_pkts,
        frame.inflight_bytes,
        fmt_ns_opt(frame.lateness.p50_ns),
        fmt_ns_opt(frame.lateness.p99_ns),
        fmt_ns_opt(frame.lateness.max_ns),
        fmt_ns_opt(frame.tun_write.p50_ns),
        fmt_ns_opt(frame.tun_write.p99_ns),
        frame.active_faults.len(),
        frame.pcap.active_taps,
    );
    let name_w = port_names
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(4)
        .max(4);
    let _ = writeln!(
        s,
        "{:<name_w$}  {:5}  {:>11}  {:>9}  {:>6}  {:>16}  {:>15}  {:>6}",
        "PORT", "STATE", "RATE", "PPS", "UTIL", "BACKLOG", "DROPS(Q/L/M/D)", "ECN"
    );
    for (idx, p) in frame.ports.iter().enumerate() {
        let pname = port_names.get(idx).map(String::as_str).unwrap_or("?");
        let state = if p.down { "DOWN" } else { "UP" };
        let rate = fmt_rate_str(p.rate_bps);
        let pps = p.pps.map_or_else(|| "-".to_string(), |v| v.to_string());
        let util = if p.rate_bps.is_none() {
            "-".to_string()
        } else if let Some(u) = p.util {
            format!("{:.1}%", u * 100.0)
        } else {
            "unlim".to_string()
        };
        let backlog = format!("{}/{}", p.backlog_bytes, p.buffer_bytes);
        let drops = format!(
            "{}/{}/{}/{}",
            p.drop_queue,
            p.drop_loss,
            p.drop_mtu + p.drop_frag,
            p.drop_down
        );
        let _ = writeln!(
            s,
            "{:<name_w$}  {:5}  {:>11}  {:>9}  {:>6}  {:>16}  {:>15}  {:>6}",
            pname, state, rate, pps, util, backlog, drops, p.ecn_marked
        );
    }
    if !is_tty {
        s.push('\n');
    }
    s
}

pub fn validate_watch_args(
    watch: bool,
    reset: bool,
    interval: Option<&str>,
    count: Option<usize>,
) -> Res<(u64, Option<usize>)> {
    if watch && reset {
        return Err("--watch cannot be used with --reset".into());
    }
    if !watch && (interval.is_some() || count.is_some()) {
        return Err("--interval and --count require --watch".into());
    }
    if count == Some(0) {
        return Err("--count must be >= 1".into());
    }
    let interval_ns = match interval {
        Some(raw) => {
            let ns = parse_duration(raw)?;
            if !(50_000_000..=60_000_000_000).contains(&ns) {
                return Err(format!("--interval must be 50ms..=60s, got {raw}"));
            }
            ns
        }
        None => 500_000_000,
    };
    Ok((interval_ns, count))
}

#[cfg(target_os = "linux")]
pub mod server {
    use std::collections::VecDeque;
    use std::convert::Infallible;
    use std::future::Future;
    use std::io::{self, ErrorKind};
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener as StdTcpListener};
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::Sender;
    use std::task::{Context, Poll};
    use std::time::Duration;

    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode, header};
    use axum::response::{Html, IntoResponse, Response, sse::Event, sse::Sse};
    use axum::routing::get;
    use axum::{Router, serve::Listener};
    use futures_core::Stream;
    use serde_json::json;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::sync::broadcast::error::RecvError;
    use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, oneshot, watch};

    use super::{
        ComputedStatsFrame, HistSummaryJson, PcapSummaryJson, RawPortSample, RawStatsSample,
        ServiceFrameJson, StatsSamplerState,
    };
    use crate::control::CtrlMsg;
    use crate::events::EventBus;
    use crate::metrics::{MetricsServiceSample, MetricsSnapshot, format_prometheus};
    use crate::ns::{cgroup_read_cpu_usage_usec, cgroup_read_memory_current};
    use crate::service::ServiceSharedState;
    use crate::{Res, write_all};

    #[allow(dead_code)]
    pub const MAX_HTTP_CONNS: usize = crate::topo::DEFAULT_MAX_HTTP_CONNS;
    #[allow(dead_code)]
    pub const MAX_SSE_CLIENTS: usize = crate::topo::DEFAULT_MAX_SSE_CLIENTS;
    const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
    const GUI_HTML: &str = include_str!("gui.html");

    pub struct GuiSnapshot {
        pub run_id: String,
        pub reset_gen: u64,
        pub elapsed_ns: u64,
        pub ports: Vec<RawPortSample>,
        pub machines: Vec<String>,
        pub services: Vec<ServiceFrameJson>,
        pub active_faults: Vec<serde_json::Value>,
        pub lateness: HistSummaryJson,
        pub tun_write: HistSummaryJson,
        pub pcap: PcapSummaryJson,
        pub inflight_pkts: u64,
        pub inflight_bytes: u64,
    }

    impl From<GuiSnapshot> for RawStatsSample {
        fn from(g: GuiSnapshot) -> Self {
            RawStatsSample {
                run_id: g.run_id,
                reset_gen: g.reset_gen,
                elapsed_ns: g.elapsed_ns,
                ports: g.ports,
                machines: g.machines,
                services: g.services,
                active_faults: g.active_faults,
                lateness: g.lateness,
                tun_write: g.tun_write,
                pcap: g.pcap,
                inflight_pkts: g.inflight_pkts,
                inflight_bytes: g.inflight_bytes,
            }
        }
    }

    pub struct GuiFrame {
        pub seq: u64,
        pub json: Arc<String>,
    }

    pub fn bind_metrics_listener(port: u16) -> Res<(StdTcpListener, u16)> {
        if port == 0 {
            return Err("metrics_port must be 1..=65535, got 0".into());
        }
        let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        let l = StdTcpListener::bind(addr)
            .map_err(|e| format!("cannot bind metrics listener on 127.0.0.1:{port}: {e}"))?;
        l.set_nonblocking(true)
            .map_err(|e| format!("metrics listener nonblocking: {e}"))?;
        Ok((l, port))
    }

    pub fn bind_gui_listener(
        explicit: Option<u16>,
        no_gui: bool,
    ) -> Res<Option<(StdTcpListener, u16)>> {
        if no_gui {
            return Ok(None);
        }
        if let Some(p) = explicit {
            if p == 0 {
                return Err("gui_port must be 1..=65535, got 0".into());
            }
            let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, p);
            let l = StdTcpListener::bind(addr)
                .map_err(|e| format!("cannot bind GUI listener on 127.0.0.1:{p}: {e}"))?;
            l.set_nonblocking(true)
                .map_err(|e| format!("gui listener nonblocking: {e}"))?;
            return Ok(Some((l, p)));
        }
        for p in 7700..=7799u16 {
            let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, p);
            match StdTcpListener::bind(addr) {
                Ok(l) => {
                    l.set_nonblocking(true)
                        .map_err(|e| format!("gui listener nonblocking: {e}"))?;
                    return Ok(Some((l, p)));
                }
                Err(e) if e.kind() == ErrorKind::AddrInUse => continue,
                Err(e) => {
                    return Err(format!("cannot bind GUI listener on 127.0.0.1:{p}: {e}"));
                }
            }
        }
        Err("all GUI ports 7700..=7799 on 127.0.0.1 are in use".into())
    }

    #[derive(Clone)]
    pub(crate) struct GuiAppState {
        pub(crate) topo_json: Arc<String>,
        pub(crate) sse_sem: Arc<Semaphore>,
        pub(crate) metrics_sem: Arc<Semaphore>,
        pub(crate) active_sse: Arc<AtomicUsize>,
        pub(crate) wake_sampler: Arc<Notify>,
        pub(crate) frame_rx: watch::Receiver<Option<Arc<GuiFrame>>>,
        pub(crate) shutdown_rx: watch::Receiver<bool>,
        pub(crate) req_tx: Sender<CtrlMsg>,
        pub(crate) ctrl_efd: i32,
        pub(crate) service_shared: ServiceSharedState,
        pub(crate) event_bus: Arc<EventBus>,
    }

    #[derive(Clone)]
    pub(crate) struct MetricsAppState {
        pub(crate) metrics_sem: Arc<Semaphore>,
        pub(crate) shutdown_rx: watch::Receiver<bool>,
        pub(crate) req_tx: Sender<CtrlMsg>,
        pub(crate) ctrl_efd: i32,
        pub(crate) service_shared: ServiceSharedState,
    }

    pub(crate) fn build_router(state: GuiAppState) -> Router {
        Router::new()
            .route("/", get(get_index))
            .route("/api/topology", get(get_topology))
            .route("/api/stats", get(get_stats))
            .route("/api/events", get(get_events))
            .route("/metrics", get(get_metrics_gui))
            .with_state(state)
    }

    pub(crate) fn build_metrics_router(state: MetricsAppState) -> Router {
        Router::new()
            .route("/metrics", get(get_metrics_headless))
            .with_state(state)
    }

    async fn get_metrics_gui(State(st): State<GuiAppState>) -> Response {
        serve_metrics_common(
            st.metrics_sem,
            st.shutdown_rx,
            st.req_tx,
            st.ctrl_efd,
            st.service_shared,
        )
        .await
    }

    async fn get_metrics_headless(State(st): State<MetricsAppState>) -> Response {
        serve_metrics_common(
            st.metrics_sem,
            st.shutdown_rx,
            st.req_tx,
            st.ctrl_efd,
            st.service_shared,
        )
        .await
    }

    async fn serve_metrics_common(
        metrics_sem: Arc<Semaphore>,
        mut shutdown_rx: watch::Receiver<bool>,
        req_tx: Sender<CtrlMsg>,
        ctrl_efd: i32,
        service_shared: ServiceSharedState,
    ) -> Response {
        if *shutdown_rx.borrow() {
            return (StatusCode::SERVICE_UNAVAILABLE, "sim is shutting down").into_response();
        }
        let permit = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                return (StatusCode::SERVICE_UNAVAILABLE, "sim is shutting down").into_response();
            }
            res = tokio::time::timeout(Duration::from_secs(2), metrics_sem.acquire_owned()) => match res {
                Ok(Ok(p)) => p,
                _ => return (StatusCode::SERVICE_UNAVAILABLE, "too many concurrent metrics scrapes").into_response(),
            }
        };
        let _permit = permit;

        let (rsp_tx, rsp_rx) = oneshot::channel::<MetricsSnapshot>();
        if req_tx.send(CtrlMsg::MetricsSnapshot { rsp_tx }).is_err() {
            return (StatusCode::SERVICE_UNAVAILABLE, "sim is shutting down").into_response();
        }
        if write_all(ctrl_efd, &1u64.to_ne_bytes()).is_err() {
            return (StatusCode::SERVICE_UNAVAILABLE, "sim is shutting down").into_response();
        }

        let mut snap = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                return (StatusCode::SERVICE_UNAVAILABLE, "sim is shutting down").into_response();
            }
            r = rsp_rx => match r {
                Ok(s) => s,
                Err(_) => return (StatusCode::SERVICE_UNAVAILABLE, "sim is shutting down").into_response(),
            }
        };

        let body_res = tokio::task::spawn_blocking(move || {
            for m in &mut snap.machines {
                if let Some(ref gd) = m.gen_dir {
                    if m.read_cpu {
                        m.cpu_usage_usec = cgroup_read_cpu_usage_usec(gd);
                    }
                    if m.read_memory {
                        m.memory_current_bytes = cgroup_read_memory_current(gd);
                    }
                }
            }
            snap.services = service_shared
                .snapshot()
                .into_iter()
                .map(|s| MetricsServiceSample {
                    service: s.name,
                    machine: s.machine,
                    up: s.state.is_up(),
                    ready: s.ready,
                    restarts: s.restarts,
                })
                .collect();
            format_prometheus(&snap)
        })
        .await;

        match body_res {
            Ok(body) => (
                [
                    (header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8"),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                body,
            )
                .into_response(),
            Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "metrics formatting failed").into_response(),
        }
    }

    type EventRecvResult = Result<(u64, Arc<String>), RecvError>;
    type EventWaitState = (
        tokio::sync::broadcast::Receiver<(u64, Arc<String>)>,
        watch::Receiver<bool>,
    );

    struct EventsSseStream {
        _permit: OwnedSemaphorePermit,
        run_id: String,
        high_water_seq: u64,
        closed: bool,
        pending_items: VecDeque<Event>,
        wait_state: Option<EventWaitState>,
        pending_fut: Option<Pin<Box<dyn Future<Output = (EventWaitState, Option<EventRecvResult>)> + Send>>>,
    }

    impl Stream for EventsSseStream {
        type Item = Result<Event, Infallible>;

        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            loop {
                if let Some(ev) = self.pending_items.pop_front() {
                    return Poll::Ready(Some(Ok(ev)));
                }
                if self.closed {
                    return Poll::Ready(None);
                }
                if self.pending_fut.is_none() {
                    let Some((mut live_rx, mut srx)) = self.wait_state.take() else {
                        return Poll::Ready(None);
                    };
                    if *srx.borrow() {
                        // Drain any remaining buffered events (such as sim_down) before closing.
                        loop {
                            match live_rx.try_recv() {
                                Ok((seq, line)) => {
                                    if seq > self.high_water_seq {
                                        self.high_water_seq = seq;
                                        self.pending_items.push_back(
                                            Event::default()
                                                .id(seq.to_string())
                                                .event("event")
                                                .data((*line).clone()),
                                        );
                                    }
                                }
                                Err(tokio::sync::broadcast::error::TryRecvError::Lagged(skipped)) => {
                                    self.pending_items.push_back(
                                        Event::default()
                                            .event("lag")
                                            .data(json!({ "skipped": skipped }).to_string()),
                                    );
                                }
                                Err(_) => break,
                            }
                        }
                        self.closed = true;
                        if let Some(ev) = self.pending_items.pop_front() {
                            return Poll::Ready(Some(Ok(ev)));
                        }
                        return Poll::Ready(None);
                    }
                    self.pending_fut = Some(Box::pin(async move {
                        let out = tokio::select! {
                            biased;
                            r = live_rx.recv() => Some(r),
                            _ = srx.changed() => None,
                        };
                        ((live_rx, srx), out)
                    }));
                }
                let fut = self.pending_fut.as_mut().unwrap();
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready((state, out)) => {
                        self.pending_fut = None;
                        self.wait_state = Some(state);
                        match out {
                            None | Some(Err(RecvError::Closed)) => {
                                self.closed = true;
                                return Poll::Ready(None);
                            }
                            Some(Err(RecvError::Lagged(skipped))) => {
                                let ev = Event::default()
                                    .event("lag")
                                    .data(json!({ "skipped": skipped }).to_string());
                                return Poll::Ready(Some(Ok(ev)));
                            }
                            Some(Ok((seq, line))) => {
                                if seq <= self.high_water_seq {
                                    continue;
                                }
                                let ev = Event::default()
                                    .id(format!("{}:{seq}", self.run_id))
                                    .data(line.as_str());
                                return Poll::Ready(Some(Ok(ev)));
                            }
                        }
                    }
                }
            }
        }
    }

    async fn get_events(State(st): State<GuiAppState>, headers: HeaderMap) -> Response {
        if *st.shutdown_rx.borrow() {
            return (StatusCode::SERVICE_UNAVAILABLE, "sim is shutting down").into_response();
        }
        let Ok(permit) = st.sse_sem.clone().try_acquire_owned() else {
            return (StatusCode::SERVICE_UNAVAILABLE, "too many SSE clients").into_response();
        };
        let last_event_id = headers.get("last-event-id").and_then(|v| v.to_str().ok());
        let sub = st.event_bus.subscribe_and_snapshot(last_event_id);
        let mut pending_items = VecDeque::with_capacity(sub.snapshot.len() + 1);
        if let Some(missed) = sub.gap_missed_through {
            pending_items.push_back(
                Event::default().data(
                    json!({
                        "event": "events_gap",
                        "missed_through": missed,
                    })
                    .to_string(),
                ),
            );
        }
        for (seq, line) in sub.snapshot {
            pending_items.push_back(
                Event::default()
                    .id(format!("{}:{seq}", sub.run_id))
                    .data(line.as_str()),
            );
        }
        let stream = EventsSseStream {
            _permit: permit,
            run_id: sub.run_id,
            high_water_seq: sub.high_water_seq,
            closed: sub.closed,
            pending_items,
            wait_state: Some((sub.live_rx, st.shutdown_rx.clone())),
            pending_fut: None,
        };
        (
            [
                (header::CACHE_CONTROL, "no-cache"),
                (header::HeaderName::from_static("x-accel-buffering"), "no"),
            ],
            Sse::new(stream).keep_alive(
                axum::response::sse::KeepAlive::new().interval(Duration::from_secs(10)),
            ),
        )
            .into_response()
    }

    async fn get_index() -> impl IntoResponse {
        (
            [
                (header::CACHE_CONTROL, "no-store"),
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            ],
            Html(GUI_HTML),
        )
    }

    async fn get_topology(State(st): State<GuiAppState>) -> impl IntoResponse {
        (
            [
                (header::CACHE_CONTROL, "no-store"),
                (header::CONTENT_TYPE, "application/json"),
            ],
            (*st.topo_json).clone(),
        )
    }

    struct SseGuard {
        _permit: OwnedSemaphorePermit,
        active_sse: Arc<AtomicUsize>,
    }

    impl Drop for SseGuard {
        fn drop(&mut self) {
            self.active_sse.fetch_sub(1, Ordering::AcqRel);
        }
    }

    struct SseStream {
        _guard: SseGuard,
        watch_rx: watch::Receiver<Option<Arc<GuiFrame>>>,
        shutdown_rx: watch::Receiver<bool>,
        last_seq: u64,
        pending_wait: Option<Pin<Box<dyn Future<Output = bool> + Send>>>,
    }

    impl Stream for SseStream {
        type Item = Result<Event, Infallible>;

        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            loop {
                if *self.shutdown_rx.borrow() {
                    return Poll::Ready(None);
                }
                let maybe_frame = self.watch_rx.borrow_and_update().clone();
                if let Some(frame) = maybe_frame {
                    if frame.seq > self.last_seq {
                        self.last_seq = frame.seq;
                        self.pending_wait = None;
                        return Poll::Ready(Some(Ok(Event::default().data(frame.json.as_str()))));
                    }
                }
                if self.pending_wait.is_none() {
                    let mut wrx = self.watch_rx.clone();
                    let mut srx = self.shutdown_rx.clone();
                    self.pending_wait = Some(Box::pin(async move {
                        tokio::select! {
                            biased;
                            _ = srx.changed() => false,
                            r = wrx.changed() => r.is_ok(),
                        }
                    }));
                }
                let fut = self.pending_wait.as_mut().unwrap();
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(keep_going) => {
                        self.pending_wait = None;
                        if !keep_going {
                            return Poll::Ready(None);
                        }
                    }
                }
            }
        }
    }

    async fn get_stats(State(st): State<GuiAppState>) -> Response {
        if *st.shutdown_rx.borrow() {
            return (StatusCode::SERVICE_UNAVAILABLE, "sim is shutting down").into_response();
        }
        let Ok(permit) = st.sse_sem.clone().try_acquire_owned() else {
            return (StatusCode::SERVICE_UNAVAILABLE, "too many SSE clients").into_response();
        };
        st.active_sse.fetch_add(1, Ordering::AcqRel);
        let guard = SseGuard {
            _permit: permit,
            active_sse: Arc::clone(&st.active_sse),
        };
        st.wake_sampler.notify_one();
        let stream = SseStream {
            _guard: guard,
            watch_rx: st.frame_rx.clone(),
            shutdown_rx: st.shutdown_rx.clone(),
            last_seq: 0,
            pending_wait: None,
        };
        (
            [
                (header::CACHE_CONTROL, "no-cache"),
                (header::HeaderName::from_static("x-accel-buffering"), "no"),
            ],
            Sse::new(stream).keep_alive(
                axum::response::sse::KeepAlive::new().interval(Duration::from_secs(10)),
            ),
        )
            .into_response()
    }

    pub(crate) async fn run_sampler(
        req_tx: Sender<CtrlMsg>,
        ctrl_efd: i32,
        active_sse: Arc<AtomicUsize>,
        wake_sampler: Arc<Notify>,
        frame_tx: watch::Sender<Option<Arc<GuiFrame>>>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let mut sampler = StatsSamplerState::new();
        let mut seq = 0u64;
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            if active_sse.load(Ordering::Acquire) == 0 {
                let _ = frame_tx.send(None);
                sampler.reset();
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    _ = wake_sampler.notified() => {}
                }
                continue;
            }

            // Woke from idle (or starting active loop): reset baseline and fetch fresh snapshot now.
            sampler.reset();
            let mut ticker = tokio::time::interval(Duration::from_millis(250));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => return,
                    _ = ticker.tick() => {}
                }
                if active_sse.load(Ordering::Acquire) == 0 {
                    break;
                }
                let (rsp_tx, rsp_rx) = oneshot::channel();
                if req_tx.send(CtrlMsg::GuiSnapshot { rsp_tx }).is_err() {
                    return;
                }
                if write_all(ctrl_efd, &1u64.to_ne_bytes()).is_err() {
                    return;
                }
                let snap = tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => return,
                    r = rsp_rx => match r {
                        Ok(s) => s,
                        Err(_) => return,
                    },
                };
                let raw: RawStatsSample = snap.into();
                let frame: ComputedStatsFrame = sampler.step(&raw);
                let json = Arc::new(serde_json::to_string(&frame).unwrap_or_default());
                seq += 1;
                let _ = frame_tx.send(Some(Arc::new(GuiFrame { seq, json })));
            }
        }
    }

    pub struct PermittedTcpStream {
        inner: tokio::net::TcpStream,
        _permit: OwnedSemaphorePermit,
        header_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
        shutdown_rx: watch::Receiver<bool>,
        shutdown_fut: Pin<Box<dyn Future<Output = ()> + Send>>,
    }

    impl PermittedTcpStream {
        fn new(
            inner: tokio::net::TcpStream,
            permit: OwnedSemaphorePermit,
            shutdown_rx: watch::Receiver<bool>,
        ) -> Self {
            let mut srx = shutdown_rx.clone();
            let shutdown_fut = Box::pin(async move {
                let _ = srx.changed().await;
            });
            PermittedTcpStream {
                inner,
                _permit: permit,
                header_sleep: Some(Box::pin(tokio::time::sleep(HEADER_READ_TIMEOUT))),
                shutdown_rx,
                shutdown_fut,
            }
        }
    }

    impl AsyncRead for PermittedTcpStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if *self.shutdown_rx.borrow() || self.shutdown_fut.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Ok(()));
            }
            if let Some(ref mut sleep) = self.header_sleep {
                if sleep.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(
                        ErrorKind::TimedOut,
                        "http header read timeout",
                    )));
                }
            }
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for PermittedTcpStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.header_sleep = None;
            if *self.shutdown_rx.borrow() {
                return Poll::Ready(Err(io::Error::new(
                    ErrorKind::BrokenPipe,
                    "shutting down",
                )));
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    struct BoundedListener {
        inner: tokio::net::TcpListener,
        sem: Arc<Semaphore>,
        shutdown_rx: watch::Receiver<bool>,
    }

    impl Listener for BoundedListener {
        type Io = PermittedTcpStream;
        type Addr = SocketAddr;

        async fn accept(&mut self) -> (Self::Io, Self::Addr) {
            loop {
                match self.inner.accept().await {
                    Ok((stream, addr)) => match self.sem.clone().try_acquire_owned() {
                        Ok(permit) => {
                            let _ = stream.set_nodelay(true);
                            return (
                                PermittedTcpStream::new(stream, permit, self.shutdown_rx.clone()),
                                addr,
                            );
                        }
                        Err(_) => {
                            use std::os::fd::AsRawFd;
                            let msg = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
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

        fn local_addr(&self) -> io::Result<Self::Addr> {
            self.inner.local_addr()
        }
    }

    pub(crate) async fn run_http_server(
        listener: tokio::net::TcpListener,
        state: GuiAppState,
        max_http_conns: usize,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let bounded = BoundedListener {
            inner: listener,
            sem: Arc::new(Semaphore::new(max_http_conns)),
            shutdown_rx: shutdown_rx.clone(),
        };
        let app = build_router(state);
        let _ = axum::serve(bounded, app)
            .with_graceful_shutdown(async move {
                if !*shutdown_rx.borrow() {
                    let _ = shutdown_rx.changed().await;
                }
            })
            .await;
    }

    pub(crate) async fn run_metrics_http_server(
        listener: tokio::net::TcpListener,
        state: MetricsAppState,
        max_http_conns: usize,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let bounded = BoundedListener {
            inner: listener,
            sem: Arc::new(Semaphore::new(max_http_conns)),
            shutdown_rx: shutdown_rx.clone(),
        };
        let app = build_metrics_router(state);
        let _ = axum::serve(bounded, app)
            .with_graceful_shutdown(async move {
                if !*shutdown_rx.borrow() {
                    let _ = shutdown_rx.changed().await;
                }
            })
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::port::{Framing, JitterDist, LossModel, PortConfig};
    use crate::topo::Topology;

    fn dummy_cfg(bw_bps: Option<u64>) -> PortConfig {
        PortConfig {
            mtu: 1500,
            blackhole: false,
            bw_bps,
            delay_ns: 0,
            fwd_delay_ns: 0,
            jitter_mean_ns: 0,
            jitter_dist: JitterDist::Exp,
            jitter_corr: 0.0,
            buffer_bytes: 10_000,
            ecn_k_bytes: None,
            framing: Framing::None,
            loss: LossModel::None,
            corrupt_p: 0.0,
            duplicate_p: 0.0,
            reorder_p: 0.0,
            reorder_delay_ns: 0,
        }
    }

    #[test]
    fn compute_tiers_and_parallel_links_across_all_topology_shapes() {
        // 1. 2-machine
        let t2 = Topology::two_machine(
            "t2".into(),
            0,
            None,
            0,
            1500,
            [dummy_cfg(Some(1_000_000)), dummy_cfg(Some(1_000_000))],
        );
        assert_eq!(compute_tiers(&t2), vec![0, 0]);

        // 2. Multi-hop manual chain (a - s1 - s2 - b)
        let t_chain = Topology::parse_str(
            "chain.toml",
            r#"
[[node]]
name = "a"
kind = "machine"
ip = "10.0.1.2/24"
[[node]]
name = "s1"
kind = "switch"
[[node]]
name = "s2"
kind = "switch"
[[node]]
name = "b"
kind = "machine"
ip = "10.0.2.2/24"
[[link]]
between = ["a", "s1"]
[[link]]
between = ["s1", "s2"]
[[link]]
between = ["s2", "b"]
"#,
        )
        .unwrap();
        assert_eq!(compute_tiers(&t_chain), vec![1, 0, 0, 1]);

        // 3. Hybrid spine_leaf + internet + office + disconnected switch + reversed parallel links
        let t_hybrid = Topology::parse_str(
            "hybrid.toml",
            r#"
name = "hybrid"
[profile.dc]
bandwidth = "10Gbps"
latency = "2us"
[profile.wan]
bandwidth = "100Mbps"
latency = "40ms"
[[spine_leaf]]
name = "dc1"
spines = 1
leaves = 2
hosts_per_leaf = 1
subnet = "10.0.0.0/16"
uplink = "dc"
downlink = "dc"
[[node]]
name = "internet"
kind = "switch"
[[node]]
name = "office"
kind = "machine"
ip = "192.168.1.20/24"
[[node]]
name = "island_sw"
kind = "switch"
[[link]]
between = ["office", "internet"]
profile = "wan"
[[link]]
between = ["internet", "dc1.spine-1"]
profile = "wan"
[[link]]
between = ["dc1.spine-1", "internet"]
profile = "wan"
"#,
        )
        .unwrap();
        let tj = TopologyJson::from_topology(&t_hybrid, "deadbeef", Some(7700));
        let tier_of = |name: &str| -> u32 {
            tj.nodes.iter().find(|n| n.name == name).unwrap().tier
        };
        assert_eq!(tier_of("dc1.spine-1"), 0);
        assert_eq!(tier_of("dc1.leaf-1"), 1);
        assert_eq!(tier_of("dc1.leaf-1.host-1"), 2);
        assert_eq!(tier_of("internet"), 1);
        assert_eq!(tier_of("office"), 2);
        assert_eq!(tier_of("island_sw"), 0);

        // Parallel links between internet & dc1.spine-1 with reversed TOML endpoints share parallel_total=2
        let par: Vec<&TopoLinkJson> = tj
            .links
            .iter()
            .filter(|l| {
                (l.a_name == "internet" && l.b_name == "dc1.spine-1")
                    || (l.a_name == "dc1.spine-1" && l.b_name == "internet")
            })
            .collect();
        assert_eq!(par.len(), 2);
        assert_eq!(par[0].parallel_total, 2);
        assert_eq!(par[1].parallel_total, 2);
        assert_eq!(par[0].parallel_index, 0);
        assert_eq!(par[1].parallel_index, 1);
        assert_ne!(par[0].port_ab_id, par[1].port_ab_id);

        // 4. Manual depth > generator tier pushes manual hosts below generator hosts
        let t_deep = Topology::parse_str(
            "deep.toml",
            r#"
[[spine_leaf]]
name = "dc1"
spines = 1
leaves = 1
hosts_per_leaf = 1
subnet = "10.0.0.0/16"
[[node]]
name = "m1"
kind = "machine"
ip = "10.1.0.2/24"
[[node]]
name = "s1"
kind = "switch"
[[node]]
name = "s2"
kind = "switch"
[[node]]
name = "s3"
kind = "switch"
[[node]]
name = "s4"
kind = "switch"
[[node]]
name = "s5"
kind = "switch"
[[node]]
name = "m2"
kind = "machine"
ip = "10.1.1.2/24"
[[link]]
between = ["m1", "s1"]
[[link]]
between = ["s1", "s2"]
[[link]]
between = ["s2", "s3"]
[[link]]
between = ["s3", "s4"]
[[link]]
between = ["s4", "s5"]
[[link]]
between = ["s5", "m2"]
"#,
        )
        .unwrap();
        let tiers_deep = compute_tiers(&t_deep);
        let td_of = |name: &str| tiers_deep[t_deep.node_by_name[name]];
        assert_eq!(td_of("dc1.spine-1"), 0);
        assert_eq!(td_of("dc1.leaf-1"), 1);
        assert_eq!(td_of("dc1.leaf-1.host-1"), 2);
        assert_eq!(td_of("s3"), 0);
        assert_eq!(td_of("m1"), 3);
        assert_eq!(td_of("m2"), 3);

        // 5. Router topologies: a -- fw -- b, a -- sw1 -- fw -- sw2 -- b, router-only component, spine_leaf + manual router
        let t_fw_direct = Topology::parse_str(
            "fw_dir.toml",
            r#"
[[node]]
name = "a"
kind = "machine"
ip = "10.0.1.2/24"
[[node]]
name = "fw"
kind = "machine"
ip_forward = true
  [[node.nic]]
  name = "eth0"
  ip = "10.0.1.1/24"
  [[node.nic]]
  name = "eth1"
  ip = "10.0.2.1/24"
[[node]]
name = "b"
kind = "machine"
ip = "10.0.2.2/24"
[[link]]
between = ["a", "fw:eth0"]
[[link]]
between = ["fw:eth1", "b"]
"#,
        )
        .unwrap();
        assert_eq!(compute_tiers(&t_fw_direct), vec![1, 0, 1]);

        let t_fw_sw = Topology::parse_str(
            "fw_sw.toml",
            r#"
[[node]]
name = "a"
kind = "machine"
ip = "10.0.1.2/24"
[[node]]
name = "sw1"
kind = "switch"
[[node]]
name = "fw"
kind = "machine"
ip_forward = true
  [[node.nic]]
  name = "eth0"
  ip = "10.0.1.1/24"
  [[node.nic]]
  name = "eth1"
  ip = "10.0.2.1/24"
[[node]]
name = "sw2"
kind = "switch"
[[node]]
name = "b"
kind = "machine"
ip = "10.0.2.2/24"
[[node]]
name = "r_iso1"
kind = "machine"
ip_forward = true
ip = "10.0.9.1/24"
[[node]]
name = "r_iso2"
kind = "machine"
ip_forward = true
ip = "10.0.9.2/24"
[[link]]
between = ["a", "sw1"]
[[link]]
between = ["sw1", "fw:eth0"]
[[link]]
between = ["fw:eth1", "sw2"]
[[link]]
between = ["sw2", "b"]
[[link]]
between = ["r_iso1", "r_iso2"]
"#,
        )
        .unwrap();
        let tiers_sw = compute_tiers(&t_fw_sw);
        let ts_of = |name: &str| tiers_sw[t_fw_sw.node_by_name[name]];
        assert_eq!(ts_of("fw"), 0);
        assert_eq!(ts_of("sw1"), 1);
        assert_eq!(ts_of("sw2"), 1);
        assert_eq!(ts_of("a"), 2);
        assert_eq!(ts_of("b"), 2);
        // Disconnected router-only component seeded at dist=0 -> bottom tier 2
        assert_eq!(ts_of("r_iso1"), 2);
        assert_eq!(ts_of("r_iso2"), 2);

        let t_sl_fw = Topology::parse_str(
            "sl_fw.toml",
            r#"
[[spine_leaf]]
name = "dc"
spines = 1
leaves = 1
hosts_per_leaf = 1
subnet = "10.0.0.0/16"
[[node]]
name = "gw"
kind = "machine"
ip_forward = true
  [[node.nic]]
  name = "eth0"
  ip = "10.1.0.1/24"
  [[node.nic]]
  name = "eth1"
  ip = "10.2.0.1/24"
[[link]]
between = ["gw:eth0", "dc.spine-1"]
"#,
        )
        .unwrap();
        let tj_sl_fw = TopologyJson::from_topology(&t_sl_fw, "r", None);
        let tsf_of = |name: &str| tj_sl_fw.nodes.iter().find(|n| n.name == name).unwrap().tier;
        assert_eq!(tsf_of("dc.spine-1"), 0);
        assert_eq!(tsf_of("dc.leaf-1"), 1);
        assert_eq!(tsf_of("dc.leaf-1.host-1"), 2);
        assert_eq!(tsf_of("gw"), 0);
        let gw_node = tj_sl_fw.nodes.iter().find(|n| n.name == "gw").unwrap();
        assert!(gw_node.ip_forward);
        assert_eq!(gw_node.nics.len(), 2);
        let gw_link = tj_sl_fw.links.iter().find(|l| l.a_name == "gw").unwrap();
        assert_eq!(gw_link.a_nic.as_deref(), Some("eth0"));
        assert_eq!(gw_link.b_nic, None);
    }

    #[test]
    fn stats_json_from_dual_nic_same_switch_parses_in_watch() {
        let stats_json = serde_json::json!({
            "run_id": "run-m8",
            "reset_gen": 0,
            "elapsed_ns": 2_000_000_000u64,
            "ports": {
                "fw->sw1#0": {
                    "port_id": 0,
                    "bw_bps": 1_000_000_000u64,
                    "buffer_bytes": 512_000u64,
                    "backlog_bytes": 0u64,
                    "serialized_wire_bytes": 10_000u64,
                    "serialized_pkts": 10u64,
                    "busy_ns": 80_000u64,
                    "down": false,
                    "src": "fw",
                    "dst": "sw1",
                    "src_nic": "eth0",
                    "dst_nic": null
                },
                "sw1->fw#0": {
                    "port_id": 1,
                    "bw_bps": 1_000_000_000u64,
                    "buffer_bytes": 512_000u64,
                    "backlog_bytes": 0u64,
                    "serialized_wire_bytes": 10_000u64,
                    "serialized_pkts": 10u64,
                    "busy_ns": 80_000u64,
                    "down": false,
                    "src": "sw1",
                    "dst": "fw",
                    "src_nic": null,
                    "dst_nic": "eth0"
                },
                "fw->sw1#1": {
                    "port_id": 2,
                    "bw_bps": 1_000_000_000u64,
                    "buffer_bytes": 512_000u64,
                    "backlog_bytes": 0u64,
                    "serialized_wire_bytes": 20_000u64,
                    "serialized_pkts": 20u64,
                    "busy_ns": 160_000u64,
                    "down": false,
                    "src": "fw",
                    "dst": "sw1",
                    "src_nic": "eth1",
                    "dst_nic": null
                },
                "sw1->fw#1": {
                    "port_id": 3,
                    "bw_bps": 1_000_000_000u64,
                    "buffer_bytes": 512_000u64,
                    "backlog_bytes": 0u64,
                    "serialized_wire_bytes": 20_000u64,
                    "serialized_pkts": 20u64,
                    "busy_ns": 160_000u64,
                    "down": false,
                    "src": "sw1",
                    "dst": "fw",
                    "src_nic": null,
                    "dst_nic": "eth1"
                }
            },
            "machines": {
                "fw": {
                    "state": "running",
                    "ip_forward": true,
                    "nics": [
                        { "name": "eth0", "ips": ["10.0.1.1/24"], "mtu": 1500, "link": "fw->sw1#0" },
                        { "name": "eth1", "ips": ["10.0.2.1/24"], "mtu": 1500, "link": "fw->sw1#1" }
                    ]
                }
            },
            "faults": { "active": 0 },
            "lateness": { "samples": 0, "p50_ns": null, "p99_ns": null, "max_ns": null },
            "tun_write": { "samples": 0, "p50_ns": null, "p99_ns": null, "max_ns": null },
            "pcap": { "active_taps": 0, "dropped": 0 },
            "inflight_pkts": 0,
            "inflight_bytes": 0
        });
        let (sample, names) = RawStatsSample::from_stats_json(&stats_json).unwrap();
        assert_eq!(names, vec!["fw->sw1#0", "sw1->fw#0", "fw->sw1#1", "sw1->fw#1"]);
        assert_eq!(sample.machines, vec!["running"]);
        let mut sampler = StatsSamplerState::new();
        let frame = sampler.step(&sample);
        let txt = format_watch_frame("m8", &frame, &names, false);
        assert!(txt.contains("fw->sw1#0"));
        assert!(txt.contains("fw->sw1#1"));
    }

    #[test]
    fn stats_sampler_computes_pps_busy_util_unlimited_and_reset_gen() {
        let mut sampler = StatsSamplerState::new();
        let mk_sample = |run_id: &str, reset_gen: u64, elapsed_ns: u64, wb: u64, pkts: u64, busy_ns: u64| {
            RawStatsSample {
                run_id: run_id.to_string(),
                reset_gen,
                elapsed_ns,
                ports: vec![
                    RawPortSample {
                        bw_bps: Some(1_000_000_000),
                        buffer_bytes: 10_000,
                        backlog_bytes: 2_500,
                        serialized_wire_bytes: wb,
                        serialized_pkts: pkts,
                        busy_ns,
                        down: false,
                        drop_queue: 0,
                        drop_loss: 0,
                        drop_mtu: 0,
                        drop_frag: 0,
                        drop_down: 0,
                        ecn_marked: 0,
                        corrupted: 0,
                        duplicated: 0,
                        reordered: 0,
                    },
                    RawPortSample {
                        bw_bps: None,
                        buffer_bytes: 0,
                        backlog_bytes: 0,
                        serialized_wire_bytes: wb,
                        serialized_pkts: pkts,
                        busy_ns: 0,
                        down: false,
                        drop_queue: 0,
                        drop_loss: 0,
                        drop_mtu: 0,
                        drop_frag: 0,
                        drop_down: 0,
                        ecn_marked: 0,
                        corrupted: 0,
                        duplicated: 0,
                        reordered: 0,
                    },
                ],
                machines: vec!["running".into(), "running".into()],
                services: Vec::new(),
                active_faults: Vec::new(),
                lateness: HistSummaryJson { samples: 0, p50_ns: None, p99_ns: None, max_ns: None },
                tun_write: HistSummaryJson { samples: 0, p50_ns: None, p99_ns: None, max_ns: None },
                pcap: PcapSummaryJson { active_taps: 0, dropped: 0 },
                inflight_pkts: 0,
                inflight_bytes: 0,
            }
        };

        // Frame 0: baseline only -> rate/pps/util are None
        let f0 = sampler.step(&mk_sample("r1", 0, 1_000_000_000, 1000, 10, 100_000));
        assert!(f0.ports[0].rate_bps.is_none());
        assert!(f0.ports[0].pps.is_none());
        assert!(f0.ports[0].util.is_none());
        assert!((f0.ports[0].queue_fill - 0.25).abs() < 1e-6);

        // Frame 1: +0.5s, +500_000 B, +500 pkts, +250_000_000 ns busy -> 8Mbps, 1000 pps, 0.5 util
        let f1 = sampler.step(&mk_sample("r1", 0, 1_500_000_000, 501_000, 510, 250_100_000));
        assert_eq!(f1.ports[0].rate_bps, Some(8_000_000));
        assert_eq!(f1.ports[0].pps, Some(1000));
        assert!((f1.ports[0].util.unwrap() - 0.5).abs() < 1e-6);
        assert_eq!(f1.ports[1].rate_bps, Some(8_000_000));
        assert_eq!(f1.ports[1].pps, Some(1000));
        assert!(f1.ports[1].util.is_none()); // unlimited port

        // Frame 2: reset_gen bumped to 1 EVEN WITH larger elapsed_ns and larger counters -> baseline reset!
        let f2 = sampler.step(&mk_sample("r1", 1, 2_000_000_000, 900_000, 900, 400_000_000));
        assert!(f2.ports[0].rate_bps.is_none());
        assert!(f2.ports[0].pps.is_none());
        assert!(f2.ports[0].util.is_none());

        // Frame 3: run_id changed -> baseline reset!
        let f3 = sampler.step(&mk_sample("r2", 1, 3_000_000_000, 1_000_000, 1000, 500_000_000));
        assert!(f3.ports[0].rate_bps.is_none());

        // format_watch_frame TTY vs non-TTY
        let names = vec!["a->b".into(), "b->a".into()];
        let piped = format_watch_frame("lab", &f0, &names, false);
        assert!(!piped.contains('\x1b'));
        assert!(piped.contains("a->b"));
        let tty = format_watch_frame("lab", &f1, &names, true);
        assert!(tty.starts_with("\x1b[2J\x1b[H"));
        assert!(tty.contains("50.0%"));
        assert!(tty.contains("unlim"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bind_gui_listener_behavior_and_watch_sse_and_large_topo_smoke() {
        use std::os::fd::AsRawFd;
        use std::time::Duration;
        let _fd_guard = crate::test_fd_lock();

        // 1. gui_port = 0 rejected
        assert!(server::bind_gui_listener(Some(0), false).is_err());

        // 2. --no-gui overrides explicit port
        assert!(server::bind_gui_listener(Some(0), true).unwrap().is_none());

        // 3. Auto probe picks port in 7700..=7799, has FD_CLOEXEC and SO_REUSEADDR, not SO_REUSEPORT
        let (l1, p1) = server::bind_gui_listener(None, false).unwrap().unwrap();
        assert!((7700..=7799).contains(&p1));
        let flags = unsafe { libc::fcntl(l1.as_raw_fd(), libc::F_GETFD) };
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
        let mut reuseaddr: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        assert_eq!(
            unsafe {
                libc::getsockopt(
                    l1.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_REUSEADDR,
                    (&mut reuseaddr as *mut libc::c_int).cast(),
                    &mut len,
                )
            },
            0
        );
        assert_ne!(reuseaddr, 0);
        drop(l1);

        // 4. 0.0.0.0:P collision fails fast on explicit port
        let wildcard = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let wp = wildcard.local_addr().unwrap().port();
        assert!(server::bind_gui_listener(Some(wp), false).is_err());
        drop(wildcard);

        // Immediate restart on same explicit port succeeds
        let (l2, p2) = server::bind_gui_listener(Some(wp), false).unwrap().unwrap();
        assert_eq!(p2, wp);
        drop(l2);

        // 5. Large topology (512 switches / 1,000+ links) sampler & JSON latency smoke
        let n_ports = 2048usize;
        let sample = RawStatsSample {
            run_id: "big".into(),
            reset_gen: 0,
            elapsed_ns: 1_000_000_000,
            ports: (0..n_ports)
                .map(|_| RawPortSample {
                    bw_bps: Some(10_000_000_000),
                    buffer_bytes: 1_000_000,
                    backlog_bytes: 1000,
                    serialized_wire_bytes: 1_000_000,
                    serialized_pkts: 1000,
                    busy_ns: 500_000_000,
                    down: false,
                    drop_queue: 0,
                    drop_loss: 0,
                    drop_mtu: 0,
                    drop_frag: 0,
                    drop_down: 0,
                    ecn_marked: 0,
                    corrupted: 0,
                    duplicated: 0,
                    reordered: 0,
                })
                .collect(),
            machines: vec!["running".into(); 64],
            services: Vec::new(),
            active_faults: Vec::new(),
            lateness: HistSummaryJson { samples: 1, p50_ns: Some(1000), p99_ns: Some(2000), max_ns: Some(2000) },
            tun_write: HistSummaryJson { samples: 1, p50_ns: Some(1000), p99_ns: Some(2000), max_ns: Some(2000) },
            pcap: PcapSummaryJson { active_taps: 0, dropped: 0 },
            inflight_pkts: 0,
            inflight_bytes: 0,
        };
        let mut st = StatsSamplerState::new();
        let _ = st.step(&sample);
        let mut sample2 = sample.clone();
        sample2.elapsed_ns = 1_250_000_000;
        let t0 = std::time::Instant::now();
        let frame = st.step(&sample2);
        let json = serde_json::to_string(&frame).unwrap();
        assert!(json.len() > 10_000);
        assert!(t0.elapsed() < Duration::from_millis(250));

        // 6. Gateway tier & TopologyJson
        let gw_topo = Topology::parse_str(
            "gw_gui.toml",
            r#"
[[node]]
name = "a"
kind = "machine"
ip = "10.0.0.1/24"
[[node]]
name = "sw1"
kind = "switch"
[[node]]
name = "gw"
kind = "gateway"
ip = "10.0.0.254/24"
allow_host = true
[[link]]
between = ["a", "sw1"]
[[link]]
between = ["sw1", "gw"]
"#,
        )
        .unwrap();
        let tj = TopologyJson::from_topology(&gw_topo, "rid-gw", None);
        let gw_node = tj.nodes.iter().find(|n| n.name == "gw").unwrap();
        assert_eq!(gw_node.kind, "gateway");
        assert_eq!(gw_node.infra_ip.as_deref(), Some("10.0.0.254"));
        assert_eq!(gw_node.machine_index, None);
        let a_node = tj.nodes.iter().find(|n| n.name == "a").unwrap();
        assert_eq!(a_node.machine_index, Some(0));
    }

    #[test]
    fn topology_json_512_machine_spine_leaf_has_machine_index_and_services() {
        let sl_toml = r#"
[[spine_leaf]]
name = "dc"
spines = 4
leaves = 16
hosts_per_leaf = 32
subnet = "10.0.0.0/16"

[[service]]
name = "web"
machine = "dc.leaf-1.host-1"
cmd = ["true"]
ready_tcp = 8080
"#;
        let t = Topology::parse_str("sl512.toml", sl_toml).unwrap();
        let tj = TopologyJson::from_topology(&t, "rid-512", Some(7700));
        assert_eq!(tj.nodes.len(), 4 + 16 + 512);
        let mut seen_mids = std::collections::HashSet::new();
        for n in &tj.nodes {
            if n.kind == "machine" {
                let mid = n.machine_index.expect("machine must have machine_index");
                assert!(seen_mids.insert(mid));
            } else {
                assert_eq!(n.machine_index, None);
            }
        }
        assert_eq!(seen_mids.len(), 512);
        assert_eq!(tj.services.len(), 1);
        assert_eq!(tj.services[0].name, "web");
        assert_eq!(tj.services[0].ready_tcp, Some(8080));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn metrics_and_events_sse_endpoints_work_and_shutdown_cleanly() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::time::Duration;

        let _fd_guard = crate::test_fd_lock();
        let (std_gui, gui_port) = server::bind_gui_listener(None, false).unwrap().unwrap();
        // Find a free port for headless metrics listener
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mport = probe.local_addr().unwrap().port();
        drop(probe);
        let (std_met, _) = server::bind_metrics_listener(mport).unwrap();

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (req_tx, req_rx) = std::sync::mpsc::channel();
        let efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        assert!(efd >= 0);

        let (eb, _) = crate::events::EventBus::new("m10".into(), "rid-m10".into(), 0, None);
        eb.emit("sim_up", crate::port::MonoTime(100), serde_json::json!({ "ok": true }));
        eb.emit("fault_applied", crate::port::MonoTime(200), serde_json::json!({ "id": 1 }));

        let svc_shared = crate::service::ServiceSharedState::new(vec![
            crate::service::ServiceRuntimeInfo {
                name: "api".into(),
                machine: "a".into(),
                state: crate::service::ServiceState::Ready,
                ready: true,
                pid: Some(42),
                restarts: 0,
                last_exit_code: None,
                log_path: "/tmp/api.log".into(),
            },
        ]);

        let eng_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let eng_stop2 = std::sync::Arc::clone(&eng_stop);
        let eng_thread = std::thread::spawn(move || {
            while !eng_stop2.load(std::sync::atomic::Ordering::Acquire) {
                while let Ok(msg) = req_rx.try_recv() {
                    if let crate::control::CtrlMsg::MetricsSnapshot { rsp_tx } = msg {
                        let _ = rsp_tx.send(crate::metrics::MetricsSnapshot {
                            sim: "m10".into(),
                            elapsed_ns: 2_000_000_000,
                            inflight_packets: 0,
                            inflight_bytes: 0,
                            active_faults: 1,
                            active_pcap_taps: 0,
                            pcap_dropped: 0,
                            events_dropped: 0,
                            lateness: crate::metrics::MetricsLateness {
                                samples: 0,
                                p50_ns: None,
                                p99_ns: None,
                                max_ns: None,
                            },
                            ports: Vec::new(),
                            machines: Vec::new(),
                            gateways: Vec::new(),
                            services: Vec::new(),
                            mounts: Vec::new(),
                        });
                    }
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });

        let eb2 = std::sync::Arc::clone(&eb);
        let svc2 = svc_shared.clone();
        let srx2 = shutdown_rx.clone();
        let req2 = req_tx.clone();
        let rt_thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .unwrap();
            rt.block_on(async move {
                let (_, frame_rx) = tokio::sync::watch::channel(None);
                let gui_state = server::GuiAppState {
                    topo_json: std::sync::Arc::new("{}".into()),
                    sse_sem: std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
                    metrics_sem: std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
                    active_sse: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                    wake_sampler: std::sync::Arc::new(tokio::sync::Notify::new()),
                    frame_rx,
                    shutdown_rx: srx2.clone(),
                    req_tx: req2.clone(),
                    ctrl_efd: efd,
                    service_shared: svc2.clone(),
                    event_bus: eb2,
                };
                let met_state = server::MetricsAppState {
                    metrics_sem: std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
                    shutdown_rx: srx2.clone(),
                    req_tx: req2,
                    ctrl_efd: efd,
                    service_shared: svc2,
                };
                let tl_gui = tokio::net::TcpListener::from_std(std_gui).unwrap();
                let tl_met = tokio::net::TcpListener::from_std(std_met).unwrap();
                tokio::join!(
                    server::run_http_server(tl_gui, gui_state, 16, srx2.clone()),
                    server::run_metrics_http_server(tl_met, met_state, 16, srx2),
                );
            });
        });

        // 1. Headless metrics router serves 200 on /metrics and 404 on /
        let mut s_root = std::net::TcpStream::connect(("127.0.0.1", mport)).unwrap();
        s_root.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s_root.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").unwrap();
        let mut root_rsp = String::new();
        s_root.read_to_string(&mut root_rsp).unwrap();
        assert!(root_rsp.starts_with("HTTP/1.1 404"), "{root_rsp}");

        let mut s_met = std::net::TcpStream::connect(("127.0.0.1", mport)).unwrap();
        s_met.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s_met.write_all(b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").unwrap();
        let mut met_rsp = String::new();
        s_met.read_to_string(&mut met_rsp).unwrap();
        assert!(met_rsp.starts_with("HTTP/1.1 200"), "{met_rsp}");
        assert!(met_rsp.to_ascii_lowercase().contains("text/plain; version=0.0.4"));
        assert!(met_rsp.contains("netsim_service_ready{sim=\"m10\",service=\"api\",machine=\"a\"} 1"));

        // 2. /api/events SSE with Last-Event-ID replays seq 2, then streams seq 3 live
        let mut s_ev = std::net::TcpStream::connect(("127.0.0.1", gui_port)).unwrap();
        s_ev.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s_ev.write_all(b"GET /api/events HTTP/1.1\r\nHost: 127.0.0.1\r\nLast-Event-ID: rid-m10:1\r\n\r\n").unwrap();
        let mut br = BufReader::new(s_ev);
        let mut seen_seq2 = false;
        let mut seen_seq3 = false;
        for _ in 0..30 {
            let mut line = String::new();
            if br.read_line(&mut line).unwrap() == 0 {
                break;
            }
            if line.contains("\"seq\":2") {
                seen_seq2 = true;
                // Emit seq 3 live while connected
                eb.emit("fault_cleared", crate::port::MonoTime(300), serde_json::json!({ "id": 1 }));
            }
            if line.contains("\"seq\":3") {
                seen_seq3 = true;
                break;
            }
        }
        assert!(seen_seq2 && seen_seq3, "seq2={seen_seq2} seq3={seen_seq3}");
        drop(br);

        // 3. Clean shutdown closes runtime promptly
        let _ = shutdown_tx.send(true);
        eng_stop.store(true, std::sync::atomic::Ordering::Release);
        rt_thread.join().unwrap();
        eng_thread.join().unwrap();
        unsafe { libc::close(efd) };
    }
}
