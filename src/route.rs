#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};

use crate::topo::{NodeSpec, PortSpec};

#[derive(Debug, Clone)]
pub struct RoutingTable {
    tables: Vec<HashMap<u32, Vec<usize>>>,
}

impl RoutingTable {
    pub fn next_hops(&self, node: usize, dst_ip: [u8; 4]) -> &[usize] {
        let Some(tbl) = self.tables.get(node) else {
            return &[];
        };
        let key = u32::from_be_bytes(dst_ip);
        tbl.get(&key).map(|v| v.as_slice()).unwrap_or(&[])
    }
}

pub fn compute(nodes: &[NodeSpec], ports: &[PortSpec], port_down: &[bool]) -> RoutingTable {
    let n = nodes.len();
    let mut rev_adj = vec![Vec::new(); n];
    let mut fwd_adj = vec![Vec::new(); n];
    for (pid, p) in ports.iter().enumerate() {
        if !port_down.get(pid).copied().unwrap_or(false) {
            rev_adj[p.dst_node].push(pid);
            fwd_adj[p.src_node].push(pid);
        }
    }

    let mut tables = vec![HashMap::new(); n];
    let mut dist = vec![u64::MAX; n];
    let mut heap = BinaryHeap::new();

    for (dst_node, dst_spec) in nodes.iter().enumerate() {
        if dst_spec.ips.is_empty() {
            continue;
        }
        dist.fill(u64::MAX);
        heap.clear();
        dist[dst_node] = 0;
        heap.push(Reverse((0u64, dst_node)));

        while let Some(Reverse((d, v))) = heap.pop() {
            if d > dist[v] {
                continue;
            }
            // Destination machine expands once; other machines never forward transit traffic.
            if v != dst_node && !nodes[v].is_switch() {
                continue;
            }
            for &pid in &rev_adj[v] {
                let u = ports[pid].src_node;
                let cand = d.saturating_add(ports[pid].cost as u64);
                if cand < dist[u] {
                    dist[u] = cand;
                    heap.push(Reverse((cand, u)));
                }
            }
        }

        for u in 0..n {
            if u == dst_node || dist[u] == u64::MAX {
                continue;
            }
            let mut hops = Vec::new();
            for &pid in &fwd_adj[u] {
                let v = ports[pid].dst_node;
                if dist[v] != u64::MAX
                    && (ports[pid].cost as u64).checked_add(dist[v]) == Some(dist[u])
                {
                    hops.push(pid);
                }
            }
            if hops.is_empty() {
                continue;
            }
            hops.sort_unstable();
            for &ip in &dst_spec.ips {
                tables[u].insert(u32::from_be_bytes(ip), hops.clone());
            }
        }
    }

    RoutingTable { tables }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::port::{Framing, JitterDist, LossModel, PortConfig};
    use crate::topo::NodeKind;

    fn dummy_cfg() -> PortConfig {
        PortConfig {
            mtu: 1500,
            blackhole: false,
            bw_bps: None,
            delay_ns: 0,
            fwd_delay_ns: 0,
            jitter_mean_ns: 0,
            jitter_dist: JitterDist::Exp,
            jitter_corr: 0.0,
            buffer_bytes: 512_000,
            ecn_k_bytes: None,
            framing: Framing::Ethernet,
            loss: LossModel::None,
        }
    }

    fn sw(id: usize, name: &str, ip: [u8; 4]) -> NodeSpec {
        NodeSpec { name: name.into(), kind: NodeKind::Switch(id), ips: vec![ip] }
    }

    fn mc(id: usize, name: &str, ips: Vec<[u8; 4]>) -> NodeSpec {
        NodeSpec { name: name.into(), kind: NodeKind::Machine(id), ips }
    }

    fn port(id: usize, src: usize, dst: usize, cost: u32) -> PortSpec {
        PortSpec {
            id,
            name: format!("{src}->{dst}#{id}"),
            src_node: src,
            dst_node: dst,
            cost,
            cfg: dummy_cfg(),
        }
    }

    #[test]
    fn asymmetric_diamond_and_one_way_outage() {
        // s0 -> s1 (cost 1) -> s3 (cost 2)  [total 3]
        // s0 -> s2 (cost 2) -> s3 (cost 1)  [total 3] -> equal-cost ECMP [p0, p1]
        // Reverse from s3 -> s0: s3->s1 cost 10, s1->s0 cost 1; s3->s2 cost 1, s2->s0 cost 2 -> only via s2!
        let nodes = vec![
            sw(0, "s0", [100, 64, 0, 1]),
            sw(1, "s1", [100, 64, 0, 2]),
            sw(2, "s2", [100, 64, 0, 3]),
            sw(3, "s3", [100, 64, 0, 4]),
        ];
        let ports = vec![
            port(0, 0, 1, 1),
            port(1, 0, 2, 2),
            port(2, 1, 3, 2),
            port(3, 2, 3, 1),
            port(4, 3, 1, 10),
            port(5, 1, 0, 1),
            port(6, 3, 2, 1),
            port(7, 2, 0, 2),
        ];
        let down = vec![false; ports.len()];
        let rt = compute(&nodes, &ports, &down);
        assert_eq!(rt.next_hops(0, [100, 64, 0, 4]), &[0, 1]);
        assert_eq!(rt.next_hops(3, [100, 64, 0, 1]), &[6]);

        // Take down s0->s2 (port 1); forward must fall back to s0->s1 (port 0) even though s2->s0 is still up
        let mut down2 = down;
        down2[1] = true;
        let rt2 = compute(&nodes, &ports, &down2);
        assert_eq!(rt2.next_hops(0, [100, 64, 0, 4]), &[0]);
        assert_eq!(rt2.next_hops(3, [100, 64, 0, 1]), &[6]);
    }

    #[test]
    fn parallel_ecmp_large_costs_non_transit_machines_and_partitions() {
        // m0 (0) -- s1 (1) ==(2 parallel links)== s2 (2) -- m1 (3, multi-IP)
        // Also m_bridge (4) connects s1 and s2 with cost 1 (cheaper than s1->s2 cost 3_000_000_000!)
        // Because m_bridge is a Machine, it MUST NOT transit traffic between s1 and s2!
        let nodes = vec![
            mc(0, "m0", vec![[10, 0, 0, 1]]),
            sw(1, "s1", [100, 64, 0, 1]),
            sw(2, "s2", [100, 64, 0, 2]),
            mc(3, "m1", vec![[10, 0, 1, 1], [10, 0, 1, 2]]),
            mc(4, "m_bridge", vec![[10, 0, 2, 1]]),
            mc(5, "island", vec![[10, 0, 9, 1]]),
        ];
        let ports = vec![
            port(0, 0, 1, 1),
            port(1, 1, 0, 1),
            port(2, 1, 2, 3_000_000_000),
            port(3, 2, 1, 3_000_000_000),
            port(4, 1, 2, 3_000_000_000),
            port(5, 2, 1, 3_000_000_000),
            port(6, 2, 3, 3_000_000_000),
            port(7, 3, 2, 3_000_000_000),
            // m_bridge cheap path
            port(8, 1, 4, 1),
            port(9, 4, 1, 1),
            port(10, 4, 2, 1),
            port(11, 2, 4, 1),
        ];
        let rt = compute(&nodes, &ports, &vec![false; ports.len()]);

        // s1->m1 must use both parallel switch links (ports 2 and 4), total cost 6_000_000_000 > u32::MAX,
        // and MUST NOT use port 8 through m_bridge!
        assert_eq!(rt.next_hops(1, [10, 0, 1, 1]), &[2, 4]);
        assert_eq!(rt.next_hops(1, [10, 0, 1, 2]), &[2, 4]);
        // m_bridge itself IS reachable from s1
        assert_eq!(rt.next_hops(1, [10, 0, 2, 1]), &[8]);
        // Partitioned island has no route from anywhere
        assert_eq!(rt.next_hops(1, [10, 0, 9, 1]), &[] as &[usize]);
        assert_eq!(rt.next_hops(5, [10, 0, 0, 1]), &[] as &[usize]);
    }
}
