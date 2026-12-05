#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::cmp::Ordering;
use std::collections::BinaryHeap;

use crate::packet::{
    PktErr, build_icmp_echo_reply, build_icmp_error, checksum, decrement_ttl, is_multicast,
    parse_ipv4,
};
use crate::port::{EnqueueOutcome, MonoTime, Port};
use crate::route::{self, RoutingTable};
use crate::topo::{NodeKind, Topology};

pub const MAX_INFLIGHT_PKTS: u64 = 65_536;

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
    pub machine_stats: Vec<MachineStats>,
    pub switch_stats: Vec<SwitchStats>,
    pub heap: BinaryHeap<HeapItem<C>>,
    pub seq: u64,
    pub inflight_bytes: u64,
    pub inflight_pkts: u64,
    pub max_inflight_bytes: u64,
    pub max_heap_len: usize,
    pub icmp_id: u16,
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
        let machine_stats = vec![MachineStats::default(); topo.machines.len()];
        let switch_stats = vec![SwitchStats::default(); topo.switches.len()];
        Sim {
            topo,
            ports,
            routes,
            machine_stats,
            switch_stats,
            heap: BinaryHeap::new(),
            seq: 0,
            inflight_bytes: 0,
            inflight_pkts: 0,
            max_inflight_bytes,
            max_heap_len: 0,
            icmp_id: 0,
        }
    }

    pub fn push(&mut self, ev: SimEvent<C>, at: MonoTime) {
        match &ev {
            SimEvent::Ingress { pkt, .. }
            | SimEvent::Arrive { pkt, .. }
            | SimEvent::LocalDeliver { pkt, .. } => {
                self.inflight_bytes += pkt.len() as u64;
                self.inflight_pkts += 1;
            }
            SimEvent::Control(_) => {}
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
            SimEvent::Control(_) => {}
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
                let pid = hops[0];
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
        let dst = [pkt[16], pkt[17], pkt[18], pkt[19]];
        let hops = self.routes.next_hops(switch_node, dst);
        if hops.is_empty() {
            self.switch_stats[sid].icmp_drop_no_route += 1;
            return;
        }
        let pid = hops[0];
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
}
