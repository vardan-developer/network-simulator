#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashSet};

use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::{RngCore, SeedableRng};

use crate::packet::{
    PktErr, build_icmp_echo_reply, build_icmp_error, checksum, decrement_ttl, extract_flow_key,
    is_multicast, parse_ipv4, select_ecmp_hop,
};
use crate::port::{EnqueueOutcome, MonoTime, Port};
use crate::route::{self, RoutingTable};
use crate::topo::{NodeKind, Topology};

pub const MAX_INFLIGHT_PKTS: u64 = 65_536;
pub const MAX_ACTIVE_FAULTS: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultKind {
    Down,
}

impl FaultKind {
    pub fn as_str(self) -> &'static str {
        match self {
            FaultKind::Down => "down",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ActiveFault {
    pub id: u64,
    pub kind: FaultKind,
    pub link_id: usize,
    pub created_at: MonoTime,
}

#[derive(Debug, Clone)]
pub struct FaultDownResult {
    pub id: u64,
    pub link_id: usize,
    pub changed: bool,
    pub route_epoch: u64,
    pub reconverge_in_ns: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct FaultClearResult {
    pub cleared: Vec<u64>,
    pub changed: bool,
    pub route_epoch: u64,
    pub reconverge_in_ns: Option<u64>,
}

#[derive(Debug, Default, Clone)]
pub struct MachineStats {
    pub rx_pkts: u64,
    pub rx_bytes: u64,
    pub tx_pkts: u64,
    pub tx_bytes: u64,
    pub drop_non_ipv4: u64,
    pub drop_malformed: u64,
    pub drop_no_route: u64,
    pub drop_host: u64,
    pub drop_short_write: u64,
    pub drop_overload: u64,
    pub icmp_delivered: u64,
    pub icmp_drop_host: u64,
    pub icmp_drop_short_write: u64,
    pub icmp_drop_overload: u64,
}

#[derive(Debug, Default, Clone)]
pub struct SwitchStats {
    pub rx_pkts: u64,
    pub fwd_pkts: u64,
    pub drop_bad_checksum: u64,
    pub drop_ttl: u64,
    pub drop_no_route: u64,
    pub icmp_echo_reply: u64,
    pub icmp_port_unreachable: u64,
    pub icmp_proto_unreachable: u64,
    pub icmp_time_exceeded: u64,
    pub icmp_net_unreachable: u64,
    pub icmp_drop_overload: u64,
    pub icmp_drop_no_route: u64,
}

pub enum SimEvent<C> {
    Ingress { mid: usize, pkt: Vec<u8> },
    Arrive { node: usize, pkt: Vec<u8>, port_check: Option<(usize, u64)> },
    LocalDeliver { src_port: usize, dst_mid: usize, at: MonoTime, pkt: Vec<u8> },
    Reconverge { route_epoch: u64 },
    Control(C),
}

pub struct HeapItem<C> {
    pub at: MonoTime,
    pub seq: u64,
    pub ev: SimEvent<C>,
}

impl<C> PartialEq for HeapItem<C> {
    fn eq(&self, other: &Self) -> bool {
        self.at == other.at && self.seq == other.seq
    }
}
impl<C> Eq for HeapItem<C> {}
impl<C> PartialOrd for HeapItem<C> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl<C> Ord for HeapItem<C> {
    fn cmp(&self, other: &Self) -> Ordering {
        other.at.cmp(&self.at).then(other.seq.cmp(&self.seq))
    }
}

pub enum DeliverKind {
    Transit { port: Option<usize> },
    LocalIcmp { src_port: usize },
}

pub enum StepOutcome<C> {
    None,
    DeliverTun { mid: usize, at: MonoTime, pkt: Vec<u8>, kind: DeliverKind },
    Control { req: C, at: MonoTime },
}

pub enum WriteOutcome {
    Ok(usize),
    HostErr,
    ShortWrite,
}

pub struct Sim<C> {
    pub topo: Topology,
    pub ports: Vec<Port>,
    pub routes: RoutingTable,
    pub switch_salts: Vec<[u64; 2]>,
    pub machine_stats: Vec<MachineStats>,
    pub switch_stats: Vec<SwitchStats>,
    pub heap: BinaryHeap<HeapItem<C>>,
    pub seq: u64,
    pub inflight_bytes: u64,
    pub inflight_pkts: u64,
    pub max_inflight_bytes: u64,
    pub max_heap_len: usize,
    pub icmp_id: u16,
    pub route_epoch: u64,
    pub applied_route_epoch: u64,
    pub route_version: u64,
    pub reconverge_applied: u64,
    pub reconverge_superseded: u64,
    pub next_fault_id: u64,
    pub active_faults: Vec<ActiveFault>,
}

impl<C> Sim<C> {
    pub fn new(topo: Topology, max_inflight_bytes: u64) -> Self {
        let ports: Vec<Port> = topo
            .ports
            .iter()
            .map(|ps| {
                Port::new(
                    ps.name.clone(),
                    ps.id,
                    ps.src_node,
                    ps.dst_node,
                    ps.cost,
                    topo.seed,
                    ps.cfg.clone(),
                )
            })
            .collect();
        let port_down = vec![false; ports.len()];
        let routes = route::compute(&topo.nodes, &topo.ports, &port_down);
        let switch_salts: Vec<[u64; 2]> = (0..topo.switches.len())
            .map(|sid| {
                let mut seed = [0u8; 32];
                seed[..8].copy_from_slice(&topo.seed.to_le_bytes());
                seed[8..16].copy_from_slice(&(sid as u64).to_le_bytes());
                seed[16..25].copy_from_slice(b"ecmp_salt");
                let mut rng = ChaCha8Rng::from_seed(seed);
                [rng.next_u64(), rng.next_u64()]
            })
            .collect();
        let machine_stats = vec![MachineStats::default(); topo.machines.len()];
        let switch_stats = vec![SwitchStats::default(); topo.switches.len()];
        Sim {
            topo,
            ports,
            routes,
            switch_salts,
            machine_stats,
            switch_stats,
            heap: BinaryHeap::new(),
            seq: 0,
            inflight_bytes: 0,
            inflight_pkts: 0,
            max_inflight_bytes,
            max_heap_len: 0,
            icmp_id: 0,
            route_epoch: 0,
            applied_route_epoch: 0,
            route_version: 0,
            reconverge_applied: 0,
            reconverge_superseded: 0,
            next_fault_id: 1,
            active_faults: Vec::new(),
        }
    }

    pub fn reconverge_pending(&self) -> bool {
        self.route_epoch != self.applied_route_epoch
    }

    pub fn push(&mut self, ev: SimEvent<C>, at: MonoTime) {
        match &ev {
            SimEvent::Ingress { pkt, .. }
            | SimEvent::Arrive { pkt, .. }
            | SimEvent::LocalDeliver { pkt, .. } => {
                self.inflight_bytes += pkt.len() as u64;
                self.inflight_pkts += 1;
            }
            SimEvent::Reconverge { .. } | SimEvent::Control(_) => {}
        }
        self.seq += 1;
        self.heap.push(HeapItem { at, seq: self.seq, ev });
        self.max_heap_len = self.max_heap_len.max(self.heap.len());
    }

    pub fn enqueue_ingress(&mut self, mid: usize, pkt: Vec<u8>, at: MonoTime) {
        let len = pkt.len() as u64;
        self.machine_stats[mid].rx_pkts += 1;
        self.machine_stats[mid].rx_bytes += len;
        let out_pid = self.topo.machine_out_port[mid];
        if let Some(pid) = out_pid {
            self.ports[pid].stats.rx_pkts += 1;
            self.ports[pid].stats.rx_bytes += len;
        }
        if self.inflight_bytes + len <= self.max_inflight_bytes
            && self.inflight_pkts < MAX_INFLIGHT_PKTS
        {
            self.push(SimEvent::Ingress { mid, pkt }, at);
        } else {
            self.machine_stats[mid].drop_overload += 1;
            if let Some(pid) = out_pid {
                self.ports[pid].stats.drop_overload += 1;
            }
        }
    }

    pub fn pop_event(&mut self) -> Option<HeapItem<C>> {
        let item = self.heap.pop()?;
        match &item.ev {
            SimEvent::Ingress { pkt, .. }
            | SimEvent::Arrive { pkt, .. }
            | SimEvent::LocalDeliver { pkt, .. } => {
                self.inflight_bytes -= pkt.len() as u64;
                self.inflight_pkts -= 1;
            }
            SimEvent::Reconverge { .. } | SimEvent::Control(_) => {}
        }
        Some(item)
    }

    pub fn process_item(&mut self, item: HeapItem<C>) -> StepOutcome<C> {
        let at = item.at;
        match item.ev {
            SimEvent::Ingress { mid, pkt } => {
                self.ingress(mid, pkt, at);
                StepOutcome::None
            }
            SimEvent::Arrive { node, pkt, port_check } => self.arrive(node, pkt, at, port_check),
            SimEvent::LocalDeliver { src_port, dst_mid, at: deliver_at, pkt } => {
                StepOutcome::DeliverTun {
                    mid: dst_mid,
                    at: deliver_at,
                    pkt,
                    kind: DeliverKind::LocalIcmp { src_port },
                }
            }
            SimEvent::Reconverge { route_epoch } => {
                self.apply_reconverge(route_epoch);
                StepOutcome::None
            }
            SimEvent::Control(req) => StepOutcome::Control { req, at },
        }
    }

    pub fn record_tun_write(&mut self, mid: usize, kind: DeliverKind, outcome: WriteOutcome) {
        match kind {
            DeliverKind::Transit { port } => match outcome {
                WriteOutcome::Ok(w) => {
                    let w = w as u64;
                    self.machine_stats[mid].tx_pkts += 1;
                    self.machine_stats[mid].tx_bytes += w;
                    if let Some(pid) = port {
                        self.ports[pid].stats.tx_pkts += 1;
                        self.ports[pid].stats.tx_bytes += w;
                        self.ports[pid].stats.delivered_pkts += 1;
                        self.ports[pid].stats.delivered_bytes += w;
                    }
                }
                WriteOutcome::HostErr => {
                    self.machine_stats[mid].drop_host += 1;
                    if let Some(pid) = port {
                        self.ports[pid].stats.drop_host += 1;
                    }
                }
                WriteOutcome::ShortWrite => {
                    self.machine_stats[mid].drop_short_write += 1;
                    if let Some(pid) = port {
                        self.ports[pid].stats.drop_short_write += 1;
                    }
                }
            },
            DeliverKind::LocalIcmp { src_port } => match outcome {
                WriteOutcome::Ok(_) => {
                    self.machine_stats[mid].icmp_delivered += 1;
                    self.ports[src_port].stats.icmp_delivered += 1;
                }
                WriteOutcome::HostErr => {
                    self.machine_stats[mid].icmp_drop_host += 1;
                    self.ports[src_port].stats.icmp_drop_host += 1;
                }
                WriteOutcome::ShortWrite => {
                    self.machine_stats[mid].icmp_drop_short_write += 1;
                    self.ports[src_port].stats.icmp_drop_short_write += 1;
                }
            },
        }
    }

    pub fn reset_stats(&mut self) {
        for p in &mut self.ports {
            p.reset_stats();
        }
        self.machine_stats.fill(MachineStats::default());
        self.switch_stats.fill(SwitchStats::default());
        self.max_heap_len = 0;
        self.reconverge_applied = 0;
        self.reconverge_superseded = 0;
    }

    pub fn fault_down(
        &mut self,
        a: &str,
        b: &str,
        index: Option<usize>,
        at: MonoTime,
    ) -> Result<FaultDownResult, String> {
        if self.active_faults.len() >= MAX_ACTIVE_FAULTS {
            return Err(format!("too many active faults (max {MAX_ACTIVE_FAULTS})"));
        }
        let link_id = self.topo.resolve_link(a, b, index)?;
        let id = self.next_fault_id;
        self.next_fault_id += 1;
        self.active_faults.push(ActiveFault {
            id,
            kind: FaultKind::Down,
            link_id,
            created_at: at,
        });
        let changed = self.recompute_link_down(link_id);
        let reconverge_in_ns = if changed {
            self.schedule_reconverge(at);
            Some(self.topo.reconverge_ns)
        } else {
            None
        };
        Ok(FaultDownResult {
            id,
            link_id,
            changed,
            route_epoch: self.route_epoch,
            reconverge_in_ns,
        })
    }

    pub fn fault_clear(
        &mut self,
        opt_id: Option<u64>,
        at: MonoTime,
    ) -> Result<FaultClearResult, String> {
        let mut changed = false;
        let cleared = match opt_id {
            Some(id) => {
                let Some(pos) = self.active_faults.iter().position(|f| f.id == id) else {
                    return Err(format!("unknown fault id {id}"));
                };
                let removed = self.active_faults.remove(pos);
                changed = self.recompute_link_down(removed.link_id);
                vec![id]
            }
            None => {
                let drained: Vec<ActiveFault> = self.active_faults.drain(..).collect();
                let mut cleared = Vec::with_capacity(drained.len());
                let mut affected = HashSet::new();
                for f in drained {
                    cleared.push(f.id);
                    affected.insert(f.link_id);
                }
                for lid in affected {
                    changed |= self.recompute_link_down(lid);
                }
                cleared
            }
        };
        let reconverge_in_ns = if changed {
            self.schedule_reconverge(at);
            Some(self.topo.reconverge_ns)
        } else {
            None
        };
        Ok(FaultClearResult {
            cleared,
            changed,
            route_epoch: self.route_epoch,
            reconverge_in_ns,
        })
    }

    fn recompute_link_down(&mut self, link_id: usize) -> bool {
        let want_down = self
            .active_faults
            .iter()
            .any(|f| f.link_id == link_id && f.kind == FaultKind::Down);
        let link = &self.topo.links[link_id];
        let mut changed = false;
        for pid in [link.port_ab, link.port_ba] {
            if self.ports[pid].is_down() != want_down {
                self.ports[pid].set_down(want_down);
                changed = true;
            }
        }
        changed
    }

    fn schedule_reconverge(&mut self, at: MonoTime) {
        self.route_epoch += 1;
        let reconv_at = MonoTime(at.0.saturating_add(self.topo.reconverge_ns));
        self.push(SimEvent::Reconverge { route_epoch: self.route_epoch }, reconv_at);
    }

    fn apply_reconverge(&mut self, ev_epoch: u64) {
        if ev_epoch != self.route_epoch {
            self.reconverge_superseded += 1;
            return;
        }
        let port_down: Vec<bool> = self.ports.iter().map(|p| p.is_down()).collect();
        self.routes = route::compute(&self.topo.nodes, &self.topo.ports, &port_down);
        self.applied_route_epoch = ev_epoch;
        self.route_version += 1;
        self.reconverge_applied += 1;
    }

    fn ingress(&mut self, mid: usize, mut pkt: Vec<u8>, at: MonoTime) {
        let out_pid = self.topo.machine_out_port[mid];
        let meta = match parse_ipv4(&pkt) {
            Ok(m) => {
                pkt.truncate(m.total_len);
                m
            }
            Err(PktErr::NonIpv4) => {
                self.machine_stats[mid].drop_non_ipv4 += 1;
                if let Some(pid) = out_pid {
                    self.ports[pid].stats.drop_non_ipv4 += 1;
                }
                return;
            }
            Err(PktErr::Malformed) => {
                self.machine_stats[mid].drop_malformed += 1;
                if let Some(pid) = out_pid {
                    self.ports[pid].stats.drop_malformed += 1;
                }
                return;
            }
        };
        if self.topo.machines[mid].has_ip(meta.dst) {
            self.machine_stats[mid].drop_no_route += 1;
            if let Some(pid) = out_pid {
                self.ports[pid].stats.drop_no_route += 1;
            }
            return;
        }
        let Some(pid) = out_pid else {
            self.machine_stats[mid].drop_no_route += 1;
            return;
        };
        let peer_nid = self.ports[pid].dst_node;
        let router_ip = match self.topo.nodes[peer_nid].kind {
            NodeKind::Switch(sid) => {
                if is_multicast(meta.dst)
                    || meta.dst == [255, 255, 255, 255]
                    || self.topo.broadcast_ips.contains(&meta.dst)
                {
                    self.machine_stats[mid].drop_no_route += 1;
                    self.ports[pid].stats.drop_no_route += 1;
                    return;
                }
                self.topo.switches[sid].infra_ip
            }
            NodeKind::Machine(peer_mid) => {
                if !self.topo.machines[peer_mid].has_ip(meta.dst) {
                    self.machine_stats[mid].drop_no_route += 1;
                    self.ports[pid].stats.drop_no_route += 1;
                    return;
                }
                self.topo.legacy_router_ip
            }
        };

        match self.ports[pid].enqueue(
            &mut pkt,
            at,
            &self.topo.broadcast_ips,
            router_ip,
            &mut self.icmp_id,
        ) {
            EnqueueOutcome::Deliver { arrive, epoch } => {
                self.push(
                    SimEvent::Arrive { node: peer_nid, pkt, port_check: Some((pid, epoch)) },
                    arrive,
                );
            }
            EnqueueOutcome::IcmpError(icmp) => {
                if self.inflight_bytes + icmp.len() as u64 <= self.max_inflight_bytes
                    && self.inflight_pkts < MAX_INFLIGHT_PKTS
                {
                    self.push(
                        SimEvent::LocalDeliver { src_port: pid, dst_mid: mid, at, pkt: icmp },
                        at,
                    );
                } else {
                    self.machine_stats[mid].icmp_drop_overload += 1;
                    self.ports[pid].stats.icmp_drop_overload += 1;
                }
            }
            EnqueueOutcome::Drop(_) => {}
        }
    }

    fn arrive(
        &mut self,
        node: usize,
        mut pkt: Vec<u8>,
        at: MonoTime,
        port_check: Option<(usize, u64)>,
    ) -> StepOutcome<C> {
        if let Some((pid, epoch)) = port_check {
            if self.ports[pid].epoch() != epoch {
                self.ports[pid].stats.drop_down += 1;
                return StepOutcome::None;
            }
        }
        match self.topo.nodes[node].kind {
            NodeKind::Machine(mid) => {
                let Ok(meta) = parse_ipv4(&pkt) else {
                    self.machine_stats[mid].drop_malformed += 1;
                    return StepOutcome::None;
                };
                if !self.topo.machines[mid].has_ip(meta.dst) {
                    self.machine_stats[mid].drop_no_route += 1;
                    return StepOutcome::None;
                }
                StepOutcome::DeliverTun {
                    mid,
                    at,
                    pkt,
                    kind: DeliverKind::Transit { port: port_check.map(|(p, _)| p) },
                }
            }
            NodeKind::Switch(sid) => {
                if let Some((pid, _)) = port_check {
                    self.ports[pid].stats.delivered_pkts += 1;
                    self.ports[pid].stats.delivered_bytes += pkt.len() as u64;
                }
                self.switch_stats[sid].rx_pkts += 1;
                let Ok(meta) = parse_ipv4(&pkt) else {
                    self.switch_stats[sid].drop_bad_checksum += 1;
                    return StepOutcome::None;
                };
                pkt.truncate(meta.total_len);
                if checksum(&pkt[..meta.ihl]) != 0 {
                    self.switch_stats[sid].drop_bad_checksum += 1;
                    return StepOutcome::None;
                }

                let infra_ip = self.topo.switches[sid].infra_ip;
                if meta.dst == infra_ip {
                    // Checked BEFORE TTL per RFC 1812 §5.3.1.
                    if meta.proto == 1 {
                        if let Some(reply) = build_icmp_echo_reply(&pkt, infra_ip, &mut self.icmp_id)
                        {
                            self.switch_stats[sid].icmp_echo_reply += 1;
                            self.route_and_enqueue_local(node, sid, reply, at);
                        }
                    } else if meta.proto == 17 {
                        if !meta.mf && meta.frag_offset == 0 && pkt.len() >= meta.ihl + 8 {
                            if let Some(icmp) = build_icmp_error(
                                &pkt,
                                3,
                                3,
                                [0; 4],
                                infra_ip,
                                &self.topo.broadcast_ips,
                                &mut self.icmp_id,
                            ) {
                                self.switch_stats[sid].icmp_port_unreachable += 1;
                                self.route_and_enqueue_local(node, sid, icmp, at);
                            }
                        }
                    } else if let Some(icmp) = build_icmp_error(
                        &pkt,
                        3,
                        2,
                        [0; 4],
                        infra_ip,
                        &self.topo.broadcast_ips,
                        &mut self.icmp_id,
                    ) {
                        self.switch_stats[sid].icmp_proto_unreachable += 1;
                        self.route_and_enqueue_local(node, sid, icmp, at);
                    }
                    return StepOutcome::None;
                }

                // Transit forwarding.
                if is_multicast(meta.dst)
                    || meta.dst == [255, 255, 255, 255]
                    || self.topo.broadcast_ips.contains(&meta.dst)
                {
                    self.switch_stats[sid].drop_no_route += 1;
                    return StepOutcome::None;
                }
                if !decrement_ttl(&mut pkt) {
                    self.switch_stats[sid].drop_ttl += 1;
                    if let Some(icmp) = build_icmp_error(
                        &pkt,
                        11,
                        0,
                        [0; 4],
                        infra_ip,
                        &self.topo.broadcast_ips,
                        &mut self.icmp_id,
                    ) {
                        self.switch_stats[sid].icmp_time_exceeded += 1;
                        self.route_and_enqueue_local(node, sid, icmp, at);
                    }
                    return StepOutcome::None;
                }
                let hops = self.routes.next_hops(node, meta.dst);
                if hops.is_empty() {
                    self.switch_stats[sid].drop_no_route += 1;
                    if let Some(icmp) = build_icmp_error(
                        &pkt,
                        3,
                        0,
                        [0; 4],
                        infra_ip,
                        &self.topo.broadcast_ips,
                        &mut self.icmp_id,
                    ) {
                        self.switch_stats[sid].icmp_net_unreachable += 1;
                        self.route_and_enqueue_local(node, sid, icmp, at);
                    }
                    return StepOutcome::None;
                }
                let key = extract_flow_key(&pkt, &meta);
                let pid = select_ecmp_hop(self.switch_salts[sid], key, hops);
                let next_node = self.ports[pid].dst_node;
                match self.ports[pid].enqueue(
                    &mut pkt,
                    at,
                    &self.topo.broadcast_ips,
                    infra_ip,
                    &mut self.icmp_id,
                ) {
                    EnqueueOutcome::Deliver { arrive, epoch } => {
                        self.switch_stats[sid].fwd_pkts += 1;
                        self.push(
                            SimEvent::Arrive {
                                node: next_node,
                                pkt,
                                port_check: Some((pid, epoch)),
                            },
                            arrive,
                        );
                    }
                    EnqueueOutcome::IcmpError(icmp) => {
                        self.route_and_enqueue_local(node, sid, icmp, at);
                    }
                    EnqueueOutcome::Drop(_) => {}
                }
                StepOutcome::None
            }
        }
    }

    fn route_and_enqueue_local(
        &mut self,
        switch_node: usize,
        sid: usize,
        mut pkt: Vec<u8>,
        at: MonoTime,
    ) {
        if self.inflight_bytes + pkt.len() as u64 > self.max_inflight_bytes
            || self.inflight_pkts >= MAX_INFLIGHT_PKTS
        {
            self.switch_stats[sid].icmp_drop_overload += 1;
            return;
        }
        let Ok(meta) = parse_ipv4(&pkt) else {
            return;
        };
        let hops = self.routes.next_hops(switch_node, meta.dst);
        if hops.is_empty() {
            self.switch_stats[sid].icmp_drop_no_route += 1;
            return;
        }
        let key = extract_flow_key(&pkt, &meta);
        let pid = select_ecmp_hop(self.switch_salts[sid], key, hops);
        let next_node = self.ports[pid].dst_node;
        let infra_ip = self.topo.switches[sid].infra_ip;
        if let EnqueueOutcome::Deliver { arrive, epoch } =
            self.ports[pid].enqueue(&mut pkt, at, &self.topo.broadcast_ips, infra_ip, &mut self.icmp_id)
        {
            self.push(
                SimEvent::Arrive { node: next_node, pkt, port_check: Some((pid, epoch)) },
                arrive,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_udp(src: [u8; 4], dst: [u8; 4], ttl: u8, payload: &[u8]) -> Vec<u8> {
        let total = (20 + 8 + payload.len()) as u16;
        let mut p = vec![0u8; total as usize];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        p[8] = ttl;
        p[9] = 17;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        let c = checksum(&p[..20]);
        p[10..12].copy_from_slice(&c.to_be_bytes());
        p[20..22].copy_from_slice(&12345u16.to_be_bytes());
        p[22..24].copy_from_slice(&33434u16.to_be_bytes());
        p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        p[28..].copy_from_slice(payload);
        p
    }

    fn make_echo(src: [u8; 4], dst: [u8; 4], ttl: u8, id: u16, seq: u16) -> Vec<u8> {
        let mut p = vec![0u8; 28];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&28u16.to_be_bytes());
        p[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        p[8] = ttl;
        p[9] = 1;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        let ic = checksum(&p[..20]);
        p[10..12].copy_from_slice(&ic.to_be_bytes());
        p[20] = 8;
        p[24..26].copy_from_slice(&id.to_be_bytes());
        p[26..28].copy_from_slice(&seq.to_be_bytes());
        let cc = checksum(&p[20..]);
        p[22..24].copy_from_slice(&cc.to_be_bytes());
        p
    }

    fn drain_all(sim: &mut Sim<()>) -> Vec<(usize, MonoTime, Vec<u8>)> {
        let mut out = Vec::new();
        while let Some(item) = sim.pop_event() {
            match sim.process_item(item) {
                StepOutcome::None => {}
                StepOutcome::DeliverTun { mid, at, pkt, kind } => {
                    let len = pkt.len();
                    sim.record_tun_write(mid, kind, WriteOutcome::Ok(len));
                    out.push((mid, at, pkt));
                }
                StepOutcome::Control { .. } => {}
            }
        }
        out
    }

    #[test]
    fn multihop_fwd_delay_per_hop_accounting_and_jittered_timestamps() {
        let topo = Topology::parse_str(
            "t.toml",
            r#"
seed = 42
[[node]]
name = "m1"
kind = "machine"
ip = "10.0.1.1/24"
[[node]]
name = "s1"
kind = "switch"
fwd_delay = "5us"
[[node]]
name = "s2"
kind = "switch"
fwd_delay = "7us"
[[node]]
name = "m2"
kind = "machine"
ip = "10.0.2.1/24"
[[link]]
between = ["m1", "s1"]
bandwidth = "0"
latency = "100us"
[[link]]
between = ["s1", "s2"]
bandwidth = "0"
latency = "200us"
jitter = "50us"
[[link]]
between = ["s2", "m2"]
bandwidth = "0"
latency = "300us"
"#,
        )
        .unwrap();

        let mut sim: Sim<()> = Sim::new(topo, 64 * 1024 * 1024);
        // Send 2 back-to-back packets from m1 at t=0 and t=1_000ns
        sim.enqueue_ingress(0, make_udp([10, 0, 1, 1], [10, 0, 2, 1], 64, b"p1"), MonoTime(0));
        sim.enqueue_ingress(0, make_udp([10, 0, 1, 1], [10, 0, 2, 1], 64, b"p2"), MonoTime(1_000));

        let delivered = drain_all(&mut sim);
        assert_eq!(delivered.len(), 2);
        // TTL decremented at s1 (64->63) and s2 (63->62)
        assert_eq!(delivered[0].2[8], 62);
        assert_eq!(checksum(&delivered[0].2[..20]), 0);
        // Minimum possible transit = (100us + 5us) + (200us + 7us) + 300us = 612us = 612_000ns
        assert!(delivered[0].1.0 >= 612_000);
        // Back-to-back FIFO ordering across jittered middle hop preserved!
        assert!(delivered[1].1 >= delivered[0].1);

        // Per-hop port accounting: m1->s1 (0), s1->s2 (2), s2->m2 (4)
        assert_eq!(sim.ports[0].stats.delivered_pkts, 2);
        assert_eq!(sim.ports[2].stats.delivered_pkts, 2);
        assert_eq!(sim.ports[4].stats.tx_pkts, 2);
        assert_eq!(sim.ports[4].stats.delivered_pkts, 2);
        assert_eq!(sim.switch_stats[0].fwd_pkts, 2);
        assert_eq!(sim.switch_stats[1].fwd_pkts, 2);
    }

    #[test]
    fn switch_icmp_errors_echo_ttl_64_and_inflight_epoch_invalidation() {
        let topo = Topology::parse_str(
            "t.toml",
            r#"
[[node]]
name = "m1"
kind = "machine"
ip = "10.0.1.1/24"
[[node]]
name = "s1"
kind = "switch"
ip = "100.64.0.1"
fwd_delay = "1us"
[[node]]
name = "s2"
kind = "switch"
ip = "100.64.0.2"
fwd_delay = "1us"
[[node]]
name = "m2"
kind = "machine"
ip = "10.0.2.1/24"
[[link]]
between = ["m1", "s1"]
bandwidth = "0"
latency = "10us"
[[link]]
between = ["s1", "s2"]
bandwidth = "0"
latency = "10us"
[[link]]
between = ["s2", "m2"]
bandwidth = "0"
latency = "10us"
"#,
        )
        .unwrap();

        let mut sim: Sim<()> = Sim::new(topo, 64 * 1024 * 1024);

        // 1. Ping s2 infra IP with TTL=2 (arrives at s2 with TTL=1) -> s2 replies with TTL=64, s1 decrements to 63!
        sim.enqueue_ingress(0, make_echo([10, 0, 1, 1], [100, 64, 0, 2], 2, 7, 1), MonoTime(0));
        // 1b. Ping s1 infra IP with TTL=1 -> s1 replies locally BEFORE TTL check -> arrives at m1 with TTL=64!
        sim.enqueue_ingress(0, make_echo([10, 0, 1, 1], [100, 64, 0, 1], 1, 8, 1), MonoTime(50));
        // 2. UDP to s1 infra IP -> Port Unreachable (3, 3)
        sim.enqueue_ingress(0, make_udp([10, 0, 1, 1], [100, 64, 0, 1], 64, b"probe"), MonoTime(100));
        // 3. Unknown proto (47 GRE) to s1 infra IP -> Proto Unreachable (3, 2)
        let mut gre = make_udp([10, 0, 1, 1], [100, 64, 0, 1], 64, b"gre");
        gre[9] = 47;
        gre[10..12].copy_from_slice(&[0, 0]);
        let gc = checksum(&gre[..20]);
        gre[10..12].copy_from_slice(&gc.to_be_bytes());
        sim.enqueue_ingress(0, gre, MonoTime(200));
        // 4. Transit with TTL=1 to m2 -> Time Exceeded (11, 0) from s1
        sim.enqueue_ingress(0, make_udp([10, 0, 1, 1], [10, 0, 2, 1], 1, b"ttl"), MonoTime(300));
        // 5. Unknown destination -> Net Unreachable (3, 0) from s1
        sim.enqueue_ingress(0, make_udp([10, 0, 1, 1], [10, 99, 99, 99], 64, b"noroute"), MonoTime(400));

        let delivered = drain_all(&mut sim);
        assert_eq!(delivered.len(), 6);
        // 1-hop replies/errors from s1 arrive around t=21us, before 2-hop Echo Reply from s2 around t=43us!
        assert_eq!((delivered[0].2[20], delivered[0].2[21]), (0, 0)); // Echo Reply from s1
        assert_eq!(delivered[0].2[8], 64); // 1-hop Echo Reply arrives with TTL=64!
        assert_eq!((delivered[1].2[20], delivered[1].2[21]), (3, 3)); // Port Unreachable from s1
        assert_eq!((delivered[2].2[20], delivered[2].2[21]), (3, 2)); // Proto Unreachable from s1
        assert_eq!((delivered[3].2[20], delivered[3].2[21]), (11, 0)); // Time Exceeded from s1
        assert_eq!((delivered[4].2[20], delivered[4].2[21]), (3, 0)); // Net Unreachable from s1
        assert_eq!((delivered[5].2[20], delivered[5].2[21]), (0, 0)); // Echo Reply from s2
        assert_eq!(delivered[5].2[8], 63); // 2-hop Echo Reply arrives with TTL=63!

        // 6. In-flight epoch invalidation: enqueue packet on m1->s1, then bring port 0 down before Arrive fires
        sim.enqueue_ingress(0, make_udp([10, 0, 1, 1], [10, 0, 2, 1], 64, b"cut"), MonoTime(1_000));
        // Step just the Ingress so Event::Arrive is in the heap
        let ing = sim.pop_event().unwrap();
        assert!(matches!(sim.process_item(ing), StepOutcome::None));
        sim.ports[0].set_down(true);
        let delivered2 = drain_all(&mut sim);
        assert!(delivered2.is_empty());
        assert_eq!(sim.ports[0].stats.drop_down, 1);
    }

    fn make_tcp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> Vec<u8> {
        let mut p = make_udp(src, dst, 64, b"tcp");
        p[9] = 6;
        p[10..12].copy_from_slice(&[0, 0]);
        let c = checksum(&p[..20]);
        p[10..12].copy_from_slice(&c.to_be_bytes());
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p
    }

    fn make_udp_ports(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut p = make_udp(src, dst, 64, payload);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p
    }

    fn port_id_by_name(sim: &Sim<()>, name: &str) -> usize {
        sim.ports.iter().position(|p| p.name == name).unwrap_or_else(|| panic!("missing port {name}"))
    }

    #[test]
    fn ecmp_spread_pinned_fixture_fragments_icmp_and_no_polarization() {
        // 1. Pinned (seed, switch_id, FlowKey) -> hop with interleaved manual machines before switches (sid != nid)
        let pinned_topo = Topology::parse_str(
            "pinned.toml",
            r#"
seed = 12345
[[node]]
name = "m0"
kind = "machine"
ip = "10.0.0.1/24"
[[node]]
name = "m1"
kind = "machine"
ip = "10.0.1.1/24"
[[node]]
name = "s0"
kind = "switch"
[[node]]
name = "s1"
kind = "switch"
[[link]]
between = ["m0", "s0"]
bandwidth = "0"
[[link]]
between = ["s0", "s1"]
bandwidth = "0"
[[link]]
between = ["s0", "s1"]
bandwidth = "0"
[[link]]
between = ["s1", "m1"]
bandwidth = "0"
"#,
        )
        .unwrap();
        let mut pinned_sim: Sim<()> = Sim::new(pinned_topo, 64 * 1024 * 1024);
        assert_eq!(pinned_sim.topo.nodes[2].name, "s0"); // nid=2, sid=0
        let mut seed_bytes = [0u8; 32];
        seed_bytes[..8].copy_from_slice(&12345u64.to_le_bytes());
        seed_bytes[8..16].copy_from_slice(&0u64.to_le_bytes()); // sid = 0 (not nid = 2!)
        seed_bytes[16..25].copy_from_slice(b"ecmp_salt");
        let mut rng = ChaCha8Rng::from_seed(seed_bytes);
        let expected_salt = [rng.next_u64(), rng.next_u64()];
        assert_eq!(pinned_sim.switch_salts[0], expected_salt);

        let pkt = make_udp_ports([10, 0, 0, 1], [10, 0, 1, 1], 4000, 80, b"pin");
        let meta = parse_ipv4(&pkt).unwrap();
        let fk = extract_flow_key(&pkt, &meta);
        let hops = pinned_sim.routes.next_hops(2, [10, 0, 1, 1]).to_vec();
        assert_eq!(hops.len(), 2);
        let expected_pid = select_ecmp_hop(expected_salt, fk, &hops);
        pinned_sim.enqueue_ingress(0, pkt, MonoTime(0));
        let delivered = drain_all(&mut pinned_sim);
        assert_eq!(delivered.len(), 1);
        assert_eq!(pinned_sim.ports[expected_pid].stats.delivered_pkts, 1);
        let other_pid = hops.iter().copied().find(|&p| p != expected_pid).unwrap();
        assert_eq!(pinned_sim.ports[other_pid].stats.delivered_pkts, 0);

        // 2. 4-spine fabric: 1000 TCP flows spread evenly; 100 packets stick; fragments match ip_id
        let sl_topo = Topology::parse_str(
            "sl4.toml",
            r#"
seed = 77
[[spine_leaf]]
name = "dc"
spines = 4
leaves = 2
hosts_per_leaf = 1
subnet = "10.0.0.0/16"
"#,
        )
        .unwrap();
        let mut sl_sim: Sim<()> = Sim::new(sl_topo, 64 * 1024 * 1024);
        let spine_ports: Vec<usize> = (1..=4)
            .map(|s| port_id_by_name(&sl_sim, &format!("dc.leaf-1->dc.spine-{s}")))
            .collect();
        for i in 0..1000u16 {
            sl_sim.enqueue_ingress(
                0,
                make_tcp([10, 0, 0, 10], [10, 0, 1, 10], 10_000 + i, 443),
                MonoTime(i as u64 * 10_000),
            );
        }
        let d_tcp = drain_all(&mut sl_sim);
        assert_eq!(d_tcp.len(), 1000);
        for &pid in &spine_ports {
            let cnt = sl_sim.ports[pid].stats.delivered_pkts;
            assert!((180..=320).contains(&cnt), "spine port {} had {cnt} flows", sl_sim.ports[pid].name);
        }

        // Stickiness: 100 packets of one flow take strictly 1 spine
        sl_sim.reset_stats();
        for i in 0..100u64 {
            sl_sim.enqueue_ingress(0, make_tcp([10, 0, 0, 10], [10, 0, 1, 10], 55555, 8080), MonoTime(i * 10_000));
        }
        assert_eq!(drain_all(&mut sl_sim).len(), 100);
        let active_spines: Vec<u64> = spine_ports.iter().map(|&pid| sl_sim.ports[pid].stats.delivered_pkts).filter(|&c| c > 0).collect();
        assert_eq!(active_spines, vec![100]);

        // Fragmented datagrams: all 3 fragments of same ip_id take 1 spine; 200 distinct ip_ids spread across all 4
        for ip_id in 100u16..300 {
            sl_sim.reset_stats();
            for (flags_frag, sport) in [(0x2000u16, 1111u16), (0x2008, 2222), (0x0010, 3333)] {
                let mut f = make_udp_ports([10, 0, 0, 10], [10, 0, 1, 10], sport, 9000, b"frag");
                f[4..6].copy_from_slice(&ip_id.to_be_bytes());
                f[6..8].copy_from_slice(&flags_frag.to_be_bytes());
                f[10..12].copy_from_slice(&[0, 0]);
                let c = checksum(&f[..20]);
                f[10..12].copy_from_slice(&c.to_be_bytes());
                sl_sim.enqueue_ingress(0, f, MonoTime(0));
            }
            assert_eq!(drain_all(&mut sl_sim).len(), 3);
            let counts: Vec<u64> = spine_ports.iter().map(|&pid| sl_sim.ports[pid].stats.delivered_pkts).filter(|&c| c > 0).collect();
            assert_eq!(counts, vec![3], "ip_id={ip_id} split across spines");
        }
        // Check spread over 200 distinct ip_ids
        sl_sim.reset_stats();
        for ip_id in 0u16..200 {
            let mut f = make_udp_ports([10, 0, 0, 10], [10, 0, 1, 10], 1111, 9000, b"frag");
            f[4..6].copy_from_slice(&ip_id.to_be_bytes());
            f[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
            f[10..12].copy_from_slice(&[0, 0]);
            let c = checksum(&f[..20]);
            f[10..12].copy_from_slice(&c.to_be_bytes());
            sl_sim.enqueue_ingress(0, f, MonoTime(ip_id as u64 * 10_000));
        }
        drain_all(&mut sl_sim);
        for &pid in &spine_ports {
            assert!(sl_sim.ports[pid].stats.delivered_pkts >= 25, "ip_id spread missed {}", sl_sim.ports[pid].name);
        }

        // 3. 3-tier / dual-parallel anti-polarization test
        let pol_topo = Topology::parse_str(
            "pol.toml",
            r#"
seed = 7
[[node]]
name = "h1"
kind = "machine"
ip = "10.0.0.1/24"
[[node]]
name = "h2"
kind = "machine"
ip = "10.0.1.1/24"
[[node]]
name = "leaf-1"
kind = "switch"
[[node]]
name = "mid-1"
kind = "switch"
[[node]]
name = "mid-2"
kind = "switch"
[[node]]
name = "leaf-2"
kind = "switch"
[[link]]
between = ["h1", "leaf-1"]
bandwidth = "0"
[[link]]
between = ["leaf-1", "mid-1"]
bandwidth = "0"
[[link]]
between = ["leaf-1", "mid-2"]
bandwidth = "0"
[[link]]
between = ["mid-1", "leaf-2"]
bandwidth = "0"
[[link]]
between = ["mid-1", "leaf-2"]
bandwidth = "0"
[[link]]
between = ["mid-2", "leaf-2"]
bandwidth = "0"
[[link]]
between = ["mid-2", "leaf-2"]
bandwidth = "0"
[[link]]
between = ["leaf-2", "h2"]
bandwidth = "0"
"#,
        )
        .unwrap();
        let mut pol_sim: Sim<()> = Sim::new(pol_topo, 64 * 1024 * 1024);
        for i in 0..400u16 {
            pol_sim.enqueue_ingress(0, make_tcp([10, 0, 0, 1], [10, 0, 1, 1], 2000 + i, 80), MonoTime(i as u64 * 1000));
        }
        assert_eq!(drain_all(&mut pol_sim).len(), 400);
        let p_m1_0 = port_id_by_name(&pol_sim, "mid-1->leaf-2#0");
        let p_m1_1 = port_id_by_name(&pol_sim, "mid-1->leaf-2#1");
        let p_m2_0 = port_id_by_name(&pol_sim, "mid-2->leaf-2#0");
        let p_m2_1 = port_id_by_name(&pol_sim, "mid-2->leaf-2#1");
        assert!(pol_sim.ports[p_m1_0].stats.delivered_pkts > 40);
        assert!(pol_sim.ports[p_m1_1].stats.delivered_pkts > 40);
        assert!(pol_sim.ports[p_m2_0].stats.delivered_pkts > 40);
        assert!(pol_sim.ports[p_m2_1].stats.delivered_pkts > 40);

        // 4. Switch-local ICMP hop selection & direct machine-to-machine delivery
        let icmp_topo = Topology::parse_str(
            "icmp_ecmp.toml",
            r#"
seed = 5
[[node]]
name = "m1"
kind = "machine"
ip = "10.0.0.1/24"
[[node]]
name = "m2"
kind = "machine"
ip = "10.0.1.1/24"
[[node]]
name = "s1"
kind = "switch"
ip = "100.64.0.1"
[[node]]
name = "s2"
kind = "switch"
ip = "100.64.0.2"
[[link]]
between = ["m1", "s1"]
bandwidth = "0"
[[link]]
between = ["s1", "s2"]
bandwidth = "0"
[[link]]
between = ["s1", "s2"]
bandwidth = "0"
[[link]]
between = ["s1", "s2"]
bandwidth = "0"
[[link]]
between = ["s1", "s2"]
bandwidth = "0"
[[link]]
between = ["s2", "m2"]
bandwidth = "0"
"#,
        )
        .unwrap();
        let mut icmp_sim: Sim<()> = Sim::new(icmp_topo, 64 * 1024 * 1024);
        for echo_id in 0..80u16 {
            icmp_sim.enqueue_ingress(0, make_echo([10, 0, 0, 1], [100, 64, 0, 2], 64, echo_id, 1), MonoTime(echo_id as u64 * 1000));
        }
        assert_eq!(drain_all(&mut icmp_sim).len(), 80);
        let ret_used = (0..4)
            .filter(|i| icmp_sim.ports[port_id_by_name(&icmp_sim, &format!("s2->s1#{i}"))].stats.delivered_pkts > 0)
            .count();
        assert!(ret_used >= 3, "ICMP Echo Reply should hash echo_id across parallel return ports, used {ret_used}");

        // ICMP Time-Exceeded from s2 (TTL=2 from m1 toward m2) hashes FlowKind::Other -> single return port
        icmp_sim.reset_stats();
        for sport in 1000..1020u16 {
            let mut p = make_udp_ports([10, 0, 0, 1], [10, 0, 1, 1], sport, 80, b"ttl2");
            p[8] = 2;
            p[10..12].copy_from_slice(&[0, 0]);
            let c = checksum(&p[..20]);
            p[10..12].copy_from_slice(&c.to_be_bytes());
            icmp_sim.enqueue_ingress(0, p, MonoTime((sport - 1000) as u64 * 1000));
        }
        let errs = drain_all(&mut icmp_sim);
        assert_eq!(errs.len(), 20);
        assert!(errs.iter().all(|(_, _, pkt)| (pkt[20], pkt[21]) == (11, 0)));
        let err_ret_ports: Vec<u64> = (0..4)
            .map(|i| icmp_sim.ports[port_id_by_name(&icmp_sim, &format!("s2->s1#{i}"))].stats.delivered_pkts)
            .filter(|&c| c > 0)
            .collect();
        assert_eq!(err_ret_ports, vec![20]);
        // Verify direct machine-to-machine delivery still works without RoutingTable entries
        let direct_topo = Topology::two_machine(
            "dir".into(),
            1,
            None,
            0,
            1500,
            [
                crate::port::PortConfig {
                    mtu: 1500,
                    blackhole: false,
                    bw_bps: None,
                    delay_ns: 10_000,
                    fwd_delay_ns: 0,
                    jitter_mean_ns: 0,
                    jitter_dist: crate::port::JitterDist::Exp,
                    jitter_corr: 0.0,
                    buffer_bytes: 512_000,
                    ecn_k_bytes: None,
                    framing: crate::port::Framing::Ethernet,
                    loss: crate::port::LossModel::None,
                },
                crate::port::PortConfig {
                    mtu: 1500,
                    blackhole: false,
                    bw_bps: None,
                    delay_ns: 10_000,
                    fwd_delay_ns: 0,
                    jitter_mean_ns: 0,
                    jitter_dist: crate::port::JitterDist::Exp,
                    jitter_corr: 0.0,
                    buffer_bytes: 512_000,
                    ecn_k_bytes: None,
                    framing: crate::port::Framing::Ethernet,
                    loss: crate::port::LossModel::None,
                },
            ],
        );
        let mut dir_sim: Sim<()> = Sim::new(direct_topo, 64 * 1024 * 1024);
        dir_sim.enqueue_ingress(0, make_udp([10, 0, 0, 1], [10, 0, 0, 2], 64, b"hi"), MonoTime(0));
        assert_eq!(drain_all(&mut dir_sim).len(), 1);
    }

    #[test]
    fn reconverge_lifecycle_zero_delay_stale_arrivals_and_faults() {
        let topo = Topology::parse_str(
            "rec.toml",
            r#"
seed = 10
reconverge = "50ms"
[profile.fast]
bandwidth = "0"
latency = "1ms"
[[spine_leaf]]
name = "dc"
spines = 2
leaves = 2
hosts_per_leaf = 1
subnet = "10.0.0.0/16"
uplink = "fast"
downlink = "fast"
"#,
        )
        .unwrap();

        let mut sim: Sim<()> = Sim::new(topo, 64 * 1024 * 1024);
        // Find one sport that hashes to dc.leaf-1->dc.spine-1 and one to dc.spine-2
        let l1_nid = sim.topo.node_by_name["dc.leaf-1"];
        let l1_sid = match sim.topo.nodes[l1_nid].kind {
            NodeKind::Switch(s) => s,
            _ => unreachable!(),
        };
        let p_s1 = port_id_by_name(&sim, "dc.leaf-1->dc.spine-1");
        let p_s2 = port_id_by_name(&sim, "dc.leaf-1->dc.spine-2");
        let hops = sim.routes.next_hops(l1_nid, [10, 0, 1, 10]).to_vec();
        let mut sport_s1 = None;
        let mut sport_s2 = None;
        for sp in 1000u16..2000 {
            let p = make_udp_ports([10, 0, 0, 10], [10, 0, 1, 10], sp, 9000, b"x");
            let chosen = select_ecmp_hop(sim.switch_salts[l1_sid], extract_flow_key(&p, &parse_ipv4(&p).unwrap()), &hops);
            if chosen == p_s1 && sport_s1.is_none() {
                sport_s1 = Some(sp);
            } else if chosen == p_s2 && sport_s2.is_none() {
                sport_s2 = Some(sp);
            }
            if sport_s1.is_some() && sport_s2.is_some() {
                break;
            }
        }
        let sp1 = sport_s1.unwrap();
        let sp2 = sport_s2.unwrap();

        // Take down dc.leaf-1 <-> dc.spine-1 at t = 0 -> reconverges at 50ms
        let fd = sim.fault_down("dc.leaf-1", "dc.spine-1", None, MonoTime(0)).unwrap();
        assert!(fd.changed);
        assert_eq!(fd.route_epoch, 1);
        assert_eq!(fd.reconverge_in_ns, Some(50_000_000));
        assert!(sim.reconverge_pending());

        // At t=10ms (pre-reconverge): sp1 drops on p_s1, sp2 succeeds via p_s2
        sim.enqueue_ingress(0, make_udp_ports([10, 0, 0, 10], [10, 0, 1, 10], sp1, 9000, b"drop"), MonoTime(10_000_000));
        sim.enqueue_ingress(0, make_udp_ports([10, 0, 0, 10], [10, 0, 1, 10], sp2, 9000, b"ok"), MonoTime(10_000_000));
        // Step events up to 49ms
        while let Some(top) = sim.heap.peek() {
            if top.at >= MonoTime(50_000_000) {
                break;
            }
            let item = sim.pop_event().unwrap();
            let _ = sim.process_item(item);
        }
        assert_eq!(sim.ports[p_s1].stats.drop_down, 1);
        assert_eq!(sim.ports[p_s2].stats.delivered_pkts, 1);
        assert!(sim.reconverge_pending());

        // Step 50ms Reconverge event, then send sp1 at 60ms -> recovers via spine-2
        let re_ev = sim.pop_event().unwrap();
        assert!(matches!(re_ev.ev, SimEvent::Reconverge { route_epoch: 1 }));
        let _ = sim.process_item(re_ev);
        assert!(!sim.reconverge_pending());
        assert_eq!(sim.route_version, 1);
        assert_eq!(sim.reconverge_applied, 1);

        sim.enqueue_ingress(0, make_udp_ports([10, 0, 0, 10], [10, 0, 1, 10], sp1, 9000, b"recov"), MonoTime(60_000_000));
        let d_recov = drain_all(&mut sim);
        assert_eq!(d_recov.len(), 1);
        assert_eq!(sim.ports[p_s1].stats.drop_down, 1);

        // Clear fault at 100ms, verify restore & ECMP return after reconverge at 150ms
        let fc = sim.fault_clear(Some(fd.id), MonoTime(100_000_000)).unwrap();
        assert!(fc.changed);
        assert_eq!(fc.route_epoch, 2);
        sim.enqueue_ingress(0, make_udp_ports([10, 0, 0, 10], [10, 0, 1, 10], sp1, 9000, b"back"), MonoTime(160_000_000));
        assert_eq!(drain_all(&mut sim).len(), 1);
        assert_eq!(sim.ports[p_s1].stats.delivered_pkts, 1);
        assert_eq!(sim.ports[p_s1].stats.drop_down, 1);

        // Overlapping flap -> reconverge_superseded == 1
        sim.reset_stats();
        assert_eq!(sim.route_epoch, 2);
        assert_eq!(sim.route_version, 2);
        let f_flap = sim.fault_down("dc.leaf-1", "dc.spine-1", None, MonoTime(200_000_000)).unwrap();
        let _ = sim.fault_clear(Some(f_flap.id), MonoTime(210_000_000)).unwrap();
        drain_all(&mut sim);
        assert_eq!(sim.reconverge_superseded, 1);
        assert_eq!(sim.reconverge_applied, 1);

        // Duplicate down faults + clear-all across two links -> single route_epoch bump
        let d1 = sim.fault_down("dc.leaf-1", "dc.spine-1", None, MonoTime(300_000_000)).unwrap();
        let d2 = sim.fault_down("dc.leaf-1", "dc.spine-1", None, MonoTime(300_000_000)).unwrap();
        assert!(d1.changed);
        assert!(!d2.changed);
        let epoch_before = sim.route_epoch;
        let c1 = sim.fault_clear(Some(d1.id), MonoTime(305_000_000)).unwrap();
        assert!(!c1.changed);
        assert!(sim.ports[p_s1].is_down());
        let d3 = sim.fault_down("dc.leaf-1", "dc.spine-2", None, MonoTime(310_000_000)).unwrap();
        assert!(d3.changed);
        // Both uplinks down -> drain reconverge, then traffic triggers drop_no_route + ICMP Net-Unreachable
        drain_all(&mut sim);
        sim.enqueue_ingress(0, make_udp_ports([10, 0, 0, 10], [10, 0, 1, 10], sp1, 9000, b"dead"), MonoTime(400_000_000));
        let unreach = drain_all(&mut sim);
        assert_eq!(unreach.len(), 1);
        assert_eq!((unreach[0].2[20], unreach[0].2[21]), (3, 0));
        assert_eq!(sim.switch_stats[l1_sid].drop_no_route, 1);
        assert_eq!(sim.switch_stats[l1_sid].icmp_net_unreachable, 1);

        let epoch_now = sim.route_epoch;
        assert_eq!(epoch_now, epoch_before + 1);
        let call_res = sim.fault_clear(None, MonoTime(500_000_000)).unwrap();
        assert!(call_res.changed);
        assert_eq!(call_res.cleared, vec![d2.id, d3.id]);
        assert_eq!(call_res.route_epoch, epoch_now + 1);
        drain_all(&mut sim);

        // Cut -> restore -> stats --reset before stale in-flight arrival fires
        let m0_out = sim.topo.machine_out_port[0].unwrap();
        sim.enqueue_ingress(0, make_udp_ports([10, 0, 0, 10], [10, 0, 1, 10], sp1, 9000, b"stale"), MonoTime(600_000_000));
        let ing = sim.pop_event().unwrap(); // pops Ingress, pushes Arrive on dc.leaf-1 at 601ms
        let _ = sim.process_item(ing);
        let cut = sim.fault_down("dc.leaf-1.host-1", "dc.leaf-1", None, MonoTime(600_500_000)).unwrap();
        assert_eq!(sim.ports[m0_out].backlog_bytes_at(MonoTime(600_500_000)), 0);
        let _ = sim.fault_clear(Some(cut.id), MonoTime(600_600_000)).unwrap();
        let saved_epoch = sim.ports[m0_out].epoch();
        let saved_route_epoch = sim.route_epoch;
        sim.reset_stats();
        assert_eq!(sim.ports[m0_out].epoch(), saved_epoch);
        assert_eq!(sim.route_epoch, saved_route_epoch);
        // Step until 602ms (before reconverge at 650.5ms)
        while let Some(top) = sim.heap.peek() {
            if top.at >= MonoTime(602_000_000) {
                break;
            }
            let item = sim.pop_event().unwrap();
            let _ = sim.process_item(item);
        }
        assert_eq!(sim.ports[m0_out].stats.drop_down, 1);
        assert_eq!(sim.inflight_pkts, 0);
        assert_eq!(sim.inflight_bytes, 0);
        drain_all(&mut sim);

        // Zero reconverge delay same-timestamp (at, seq) ordering + overload-cap exemption
        let mut topo0 = Topology::parse_str(
            "z.toml",
            r#"
reconverge = "0"
[[spine_leaf]]
name = "dc"
spines = 2
leaves = 2
hosts_per_leaf = 1
subnet = "10.0.0.0/16"
"#,
        )
        .unwrap();
        topo0.reconverge_ns = 0;
        let mut zsim: Sim<()> = Sim::new(topo0, 0); // max_inflight_bytes = 0 (overload saturated!)
        // Push an Arrive at t=1000 (seq=1) BEFORE fault_down at t=1000 (pushes Reconverge at t=1000, seq=2)
        zsim.push(
            SimEvent::Arrive {
                node: zsim.topo.node_by_name["dc.leaf-1"],
                pkt: make_udp_ports([10, 0, 0, 10], [10, 0, 1, 10], sp1, 9000, b"seq1"),
                port_check: None,
            },
            MonoTime(1000),
        );
        let fz = zsim.fault_down("dc.leaf-1", "dc.spine-1", None, MonoTime(1000)).unwrap();
        assert!(fz.changed);
        // First popped event at t=1000 is seq=1 (Arrive), BEFORE Reconverge (seq=2)
        let ev1 = zsim.pop_event().unwrap();
        assert!(matches!(ev1.ev, SimEvent::Arrive { .. }));
        let ev2 = zsim.pop_event().unwrap();
        assert!(matches!(ev2.ev, SimEvent::Reconverge { .. }));
        // Execute Reconverge under max_inflight_bytes == 0 overload saturation
        let _ = zsim.process_item(ev2);
        assert!(!zsim.reconverge_pending());
        assert_eq!(zsim.reconverge_applied, 1);
    }
}
