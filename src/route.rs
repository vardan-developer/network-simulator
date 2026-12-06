//! Multi-hop L3 shortest-path routing, weighted ECMP, and gateway default-route solver.
//!
//! Runs deterministic Dijkstra per destination across active (non-down, non-isolated) ports,
//! supporting multi-NIC machines, non-transit end-hosts, equal-cost parallel paths, and
//! multi-path gateway default routes with automatic failover.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};

use crate::topo::{NodeKind, NodeSpec, PortSpec, Topology};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteDestKind {
    /// Switch infrastructure IP — anchored at transit switch node `nid`.
    SwitchLocal(usize),
    /// Forwarding machine (`ip_forward = true`) local IPs — node-wide reachability
    /// anchored at transit node `nid` (minimum-cost live paths into `fw`).
    RouterLocal(usize),
    /// Non-forwarding host (`ip_forward = false`) NIC IPs — strict per-NIC delivery
    /// strictly via `in_port` (`None` if unlinked -> unreachable from switches).
    HostNic { in_port: Option<usize> },
    /// Built-in NAT gateway — weighted multi-source shortest paths to `gw_nid`,
    /// installed as both `gw_ip` route and switch `default_hops`.
    GatewayDefault(usize),
}

#[derive(Debug, Clone)]
pub struct RouteDest {
    pub ips: Vec<[u8; 4]>,
    pub kind: RouteDestKind,
}

#[derive(Debug, Clone)]
pub struct RoutingTable {
    tables: Vec<HashMap<u32, Vec<usize>>>,
    default_hops: Vec<Vec<usize>>,
}

impl RoutingTable {
    pub fn next_hops(&self, node: usize, dst_ip: [u8; 4]) -> &[usize] {
        let Some(tbl) = self.tables.get(node) else {
            return &[];
        };
        let key = u32::from_be_bytes(dst_ip);
        tbl.get(&key).map(|v| v.as_slice()).unwrap_or(&[])
    }

    pub fn default_hops(&self, node: usize) -> &[usize] {
        self.default_hops.get(node).map(|v| v.as_slice()).unwrap_or(&[])
    }
}

pub fn build_dests(topo: &Topology) -> Vec<RouteDest> {
    let mut dests = Vec::with_capacity(topo.switches.len() + topo.total_nics);
    for (nid, node) in topo.nodes.iter().enumerate() {
        match node.kind {
            NodeKind::Switch(sid) => {
                dests.push(RouteDest {
                    ips: vec![topo.switches[sid].infra_ip],
                    kind: RouteDestKind::SwitchLocal(nid),
                });
            }
            NodeKind::Gateway(gwid) => {
                dests.push(RouteDest {
                    ips: vec![topo.gateways[gwid].ip],
                    kind: RouteDestKind::GatewayDefault(nid),
                });
            }
            NodeKind::Machine(mid) => {
                let m = &topo.machines[mid];
                if m.ip_forward {
                    let ips: Vec<[u8; 4]> = m
                        .nics
                        .iter()
                        .flat_map(|nic| nic.ips.iter().map(|&(ip, _)| ip))
                        .collect();
                    dests.push(RouteDest {
                        ips,
                        kind: RouteDestKind::RouterLocal(nid),
                    });
                } else {
                    for nic in &m.nics {
                        let ips: Vec<[u8; 4]> = nic.ips.iter().map(|&(ip, _)| ip).collect();
                        let in_port = nic.out_port.map(|out_pid| {
                            let l = &topo.links[nic.link_id.unwrap()];
                            if l.port_ab == out_pid {
                                l.port_ba
                            } else {
                                l.port_ab
                            }
                        });
                        dests.push(RouteDest {
                            ips,
                            kind: RouteDestKind::HostNic { in_port },
                        });
                    }
                }
            }
        }
    }
    dests
}

pub fn compute(
    nodes: &[NodeSpec],
    ports: &[PortSpec],
    dests: &[RouteDest],
    port_down: &[bool],
) -> RoutingTable {
    let n = nodes.len();
    let switch_nodes: Vec<usize> = (0..n).filter(|&u| nodes[u].is_switch()).collect();
    if switch_nodes.is_empty() {
        return RoutingTable {
            tables: vec![HashMap::new(); n],
            default_hops: vec![Vec::new(); n],
        };
    }
    let transit_nodes: Vec<usize> = (0..n).filter(|&u| nodes[u].is_transit).collect();

    let mut rev_transit_adj = vec![Vec::new(); n];
    let mut fwd_transit_adj = vec![Vec::new(); n];
    for (pid, p) in ports.iter().enumerate() {
        if !port_down.get(pid).copied().unwrap_or(false)
            && nodes[p.src_node].is_transit
            && nodes[p.dst_node].is_transit
        {
            rev_transit_adj[p.dst_node].push(pid);
            fwd_transit_adj[p.src_node].push(pid);
        }
    }

    let mut tables = vec![HashMap::new(); n];
    let mut default_hops = vec![Vec::new(); n];
    let mut anchors: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut gateway_dests: Vec<(usize, usize)> = Vec::new();

    for (dest_idx, dest) in dests.iter().enumerate() {
        if dest.ips.is_empty() {
            continue;
        }
        match dest.kind {
            RouteDestKind::SwitchLocal(sw) => {
                if nodes[sw].is_transit {
                    anchors[sw].push(dest_idx);
                }
            }
            RouteDestKind::RouterLocal(fw) => {
                if nodes[fw].is_transit {
                    anchors[fw].push(dest_idx);
                }
            }
            RouteDestKind::HostNic { in_port: Some(in_pid) } => {
                if !port_down.get(in_pid).copied().unwrap_or(false) {
                    let adj = ports[in_pid].src_node;
                    if nodes[adj].is_transit {
                        if nodes[adj].is_switch() {
                            for &ip in &dest.ips {
                                tables[adj].insert(u32::from_be_bytes(ip), vec![in_pid]);
                            }
                        }
                        anchors[adj].push(dest_idx);
                    }
                }
            }
            RouteDestKind::HostNic { in_port: None } => {}
            RouteDestKind::GatewayDefault(gw_nid) => {
                gateway_dests.push((dest_idx, gw_nid));
            }
        }
    }

    let mut dist = vec![u64::MAX; n];
    let mut heap = BinaryHeap::new();

    for &t in &transit_nodes {
        if anchors[t].is_empty() {
            continue;
        }
        for &u in &transit_nodes {
            dist[u] = u64::MAX;
        }
        dist[t] = 0;
        heap.clear();
        heap.push(Reverse((0u64, t)));

        while let Some(Reverse((d, v))) = heap.pop() {
            if d > dist[v] {
                continue;
            }
            for &pid in &rev_transit_adj[v] {
                let u = ports[pid].src_node;
                let cand = d.saturating_add(ports[pid].cost as u64);
                if cand < dist[u] {
                    dist[u] = cand;
                    heap.push(Reverse((cand, u)));
                }
            }
        }

        for &u in &switch_nodes {
            if u == t || dist[u] == u64::MAX {
                continue;
            }
            let mut hops = Vec::new();
            for &pid in &fwd_transit_adj[u] {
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
            for &dest_idx in &anchors[t] {
                for &ip in &dests[dest_idx].ips {
                    tables[u].insert(u32::from_be_bytes(ip), hops.clone());
                }
            }
        }
    }

    for (dest_idx, gw_nid) in gateway_dests {
        for &u in &transit_nodes {
            dist[u] = u64::MAX;
        }
        heap.clear();
        let mut direct_gw_ports: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (in_pid, p) in ports.iter().enumerate() {
            if !port_down.get(in_pid).copied().unwrap_or(false)
                && p.dst_node == gw_nid
                && nodes[p.src_node].is_transit
            {
                let src = p.src_node;
                direct_gw_ports[src].push(in_pid);
                let cand = p.cost as u64;
                if cand < dist[src] {
                    dist[src] = cand;
                }
            }
        }
        for &u in &transit_nodes {
            if dist[u] != u64::MAX {
                heap.push(Reverse((dist[u], u)));
            }
        }

        while let Some(Reverse((d, v))) = heap.pop() {
            if d > dist[v] {
                continue;
            }
            for &pid in &rev_transit_adj[v] {
                let u = ports[pid].src_node;
                let cand = d.saturating_add(ports[pid].cost as u64);
                if cand < dist[u] {
                    dist[u] = cand;
                    heap.push(Reverse((cand, u)));
                }
            }
        }

        for &u in &switch_nodes {
            if dist[u] == u64::MAX {
                continue;
            }
            let mut hops = Vec::new();
            for &pid in &direct_gw_ports[u] {
                if (ports[pid].cost as u64) == dist[u] {
                    hops.push(pid);
                }
            }
            for &pid in &fwd_transit_adj[u] {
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
            hops.dedup();
            for &ip in &dests[dest_idx].ips {
                tables[u].insert(u32::from_be_bytes(ip), hops.clone());
            }
            default_hops[u] = hops;
        }
    }

    RoutingTable { tables, default_hops }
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
            corrupt_p: 0.0,
            duplicate_p: 0.0,
            reorder_p: 0.0,
            reorder_delay_ns: 0,
        }
    }

    fn sw(id: usize, name: &str, ip: [u8; 4]) -> NodeSpec {
        NodeSpec {
            name: name.into(),
            kind: NodeKind::Switch(id),
            ips: vec![ip],
            tier: None,
            is_transit: true,
        }
    }

    fn mc(id: usize, name: &str, ips: Vec<[u8; 4]>) -> NodeSpec {
        NodeSpec {
            name: name.into(),
            kind: NodeKind::Machine(id),
            ips,
            tier: None,
            is_transit: false,
        }
    }

    fn fw(id: usize, name: &str, ips: Vec<[u8; 4]>) -> NodeSpec {
        NodeSpec {
            name: name.into(),
            kind: NodeKind::Machine(id),
            ips,
            tier: None,
            is_transit: true,
        }
    }

    fn port(id: usize, src: usize, dst: usize, cost: u32) -> PortSpec {
        PortSpec {
            id,
            name: format!("{src}->{dst}#{id}"),
            src_node: src,
            dst_node: dst,
            src_nic: None,
            dst_nic: None,
            cost,
            cfg: dummy_cfg(),
        }
    }

    #[test]
    fn asymmetric_diamond_and_one_way_outage() {
        let nodes = vec![
            sw(0, "s0", [100, 64, 0, 1]),
            sw(1, "s1", [100, 64, 0, 2]),
            sw(2, "s2", [100, 64, 0, 3]),
            sw(3, "s3", [100, 64, 0, 4]),
        ];
        let dests: Vec<RouteDest> = (0..4)
            .map(|i| RouteDest { ips: nodes[i].ips.clone(), kind: RouteDestKind::SwitchLocal(i) })
            .collect();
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
        let rt = compute(&nodes, &ports, &dests, &down);
        assert_eq!(rt.next_hops(0, [100, 64, 0, 4]), &[0, 1]);
        assert_eq!(rt.next_hops(3, [100, 64, 0, 1]), &[6]);

        let mut down2 = down;
        down2[1] = true;
        let rt2 = compute(&nodes, &ports, &dests, &down2);
        assert_eq!(rt2.next_hops(0, [100, 64, 0, 4]), &[0]);
        assert_eq!(rt2.next_hops(3, [100, 64, 0, 1]), &[6]);
    }

    #[test]
    fn parallel_ecmp_large_costs_non_transit_machines_and_partitions() {
        // m0 (0) -- s1 (1) ==(2 parallel links)== s2 (2) -- m1 (3, multi-IP)
        // m_bridge (4) is dual-homed (non-transit!) to s1 and s2 with cost 1:
        // split into 2 HostNic dests (one per NIC) and NEVER transits traffic!
        let nodes = vec![
            mc(0, "m0", vec![[10, 0, 0, 1]]),
            sw(1, "s1", [100, 64, 0, 1]),
            sw(2, "s2", [100, 64, 0, 2]),
            mc(3, "m1", vec![[10, 0, 1, 1], [10, 0, 1, 2]]),
            mc(4, "m_bridge", vec![[10, 0, 2, 1], [10, 0, 2, 2]]),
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
            // m_bridge eth0 (s1 <-> m_bridge) & eth1 (s2 <-> m_bridge)
            port(8, 1, 4, 1),
            port(9, 4, 1, 1),
            port(10, 4, 2, 1),
            port(11, 2, 4, 1),
        ];
        let dests = vec![
            RouteDest { ips: vec![[10, 0, 0, 1]], kind: RouteDestKind::HostNic { in_port: Some(1) } },
            RouteDest { ips: vec![[100, 64, 0, 1]], kind: RouteDestKind::SwitchLocal(1) },
            RouteDest { ips: vec![[100, 64, 0, 2]], kind: RouteDestKind::SwitchLocal(2) },
            RouteDest {
                ips: vec![[10, 0, 1, 1], [10, 0, 1, 2]],
                kind: RouteDestKind::HostNic { in_port: Some(6) },
            },
            RouteDest { ips: vec![[10, 0, 2, 1]], kind: RouteDestKind::HostNic { in_port: Some(8) } },
            RouteDest { ips: vec![[10, 0, 2, 2]], kind: RouteDestKind::HostNic { in_port: Some(11) } },
            RouteDest { ips: vec![[10, 0, 9, 1]], kind: RouteDestKind::HostNic { in_port: None } },
        ];
        let rt = compute(&nodes, &ports, &dests, &vec![false; ports.len()]);

        // s1->m1 must use both parallel switch links (ports 2 and 4), total cost 6_000_000_000 > u32::MAX,
        // and MUST NOT use port 8 through m_bridge!
        assert_eq!(rt.next_hops(1, [10, 0, 1, 1]), &[2, 4]);
        assert_eq!(rt.next_hops(1, [10, 0, 1, 2]), &[2, 4]);
        // m_bridge NICs strictly enter via their own attached switch!
        assert_eq!(rt.next_hops(1, [10, 0, 2, 1]), &[8]);
        assert_eq!(rt.next_hops(2, [10, 0, 2, 1]), &[3, 5]);
        assert_eq!(rt.next_hops(1, [10, 0, 2, 2]), &[2, 4]);
        assert_eq!(rt.next_hops(2, [10, 0, 2, 2]), &[11]);
        // Partitioned island has no route from anywhere
        assert_eq!(rt.next_hops(1, [10, 0, 9, 1]), &[] as &[usize]);
        assert_eq!(rt.next_hops(5, [10, 0, 0, 1]), &[] as &[usize]);
    }

    #[test]
    fn forwarding_router_triangle_reversed_order_and_chain() {
        // Asymmetric triangle: sw1 --(100)-- fw:eth0, sw1 --(1)-- sw2 --(1)-- fw:eth1
        // Plus unlinked NIC on host h0, and chain a -- r1 -- r2 -- sw2
        let topo = crate::topo::Topology::parse_str(
            "tri.toml",
            r#"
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
name = "sw1"
kind = "switch"

[[node]]
name = "h0"
kind = "machine"
  [[node.nic]]
  name = "eth0"
  ip = "10.0.3.10/24"
  [[node.nic]]
  name = "unlinked"
  ip = "10.0.4.10/24"

[[node]]
name = "a"
kind = "machine"
ip = "10.0.5.10/24"

[[node]]
name = "r1"
kind = "machine"
ip_forward = true
  [[node.nic]]
  name = "eth0"
  ip = "10.0.5.1/24"
  [[node.nic]]
  name = "eth1"
  ip = "10.0.6.1/24"

[[node]]
name = "r2"
kind = "machine"
ip_forward = true
  [[node.nic]]
  name = "eth0"
  ip = "10.0.6.2/24"
  [[node.nic]]
  name = "eth1"
  ip = "10.0.7.1/24"

[[link]]
between = ["sw1", "fw:eth0"]
cost = 100
[[link]]
between = ["sw1", "sw2"]
cost = 1
[[link]]
between = ["sw2", "fw:eth1"]
cost = 1
[[link]]
between = ["h0:eth0", "sw1"]
cost = 1
[[link]]
between = ["a", "r1:eth0"]
cost = 1
[[link]]
between = ["r1:eth1", "r2:eth0"]
cost = 1
[[link]]
between = ["r2:eth1", "sw2"]
cost = 1
"#,
        )
        .unwrap();
        let dests = build_dests(&topo);
        let down = vec![false; topo.ports.len()];
        let rt = compute(&topo.nodes, &topo.ports, &dests, &down);
        assert_tables_match(&topo.nodes, &topo.ports, &dests, &down);

        let sw1 = topo.node_by_name["sw1"];
        let sw2 = topo.node_by_name["sw2"];
        let sw1_to_sw2 = topo.ports.iter().position(|p| p.name == "sw1->sw2").unwrap();
        let sw1_to_fw = topo.ports.iter().position(|p| p.name == "sw1->fw").unwrap();
        let sw2_to_r2 = topo.ports.iter().position(|p| p.name == "sw2->r2").unwrap();

        // sw1 reaches BOTH fw:eth0 and fw:eth1 IPs via sw2 (cost 2 < 100)
        assert_eq!(rt.next_hops(sw1, [10, 0, 1, 1]), &[sw1_to_sw2]);
        assert_eq!(rt.next_hops(sw1, [10, 0, 2, 1]), &[sw1_to_sw2]);
        // Unlinked NIC on h0 is unreachable from switches
        assert_eq!(rt.next_hops(sw1, [10, 0, 4, 10]), &[] as &[usize]);
        assert_eq!(rt.next_hops(sw2, [10, 0, 4, 10]), &[] as &[usize]);
        // Multi-router chain: sw2 reaches a via sw2->r2; sw1 reaches a via sw1->sw2
        assert_eq!(rt.next_hops(sw2, [10, 0, 5, 10]), &[sw2_to_r2]);
        assert_eq!(rt.next_hops(sw1, [10, 0, 5, 10]), &[sw1_to_sw2]);

        // Fail sw2->fw:eth1 (one-way!) -> sw1 fails over to direct cost-100 link sw1->fw:eth0
        let sw2_to_fw = topo.ports.iter().position(|p| p.name == "sw2->fw").unwrap();
        let mut down_one_way = down.clone();
        down_one_way[sw2_to_fw] = true;
        let rt2 = compute(&topo.nodes, &topo.ports, &dests, &down_one_way);
        assert_tables_match(&topo.nodes, &topo.ports, &dests, &down_one_way);
        assert_eq!(rt2.next_hops(sw1, [10, 0, 1, 1]), &[sw1_to_fw]);
        assert_eq!(rt2.next_hops(sw1, [10, 0, 2, 1]), &[sw1_to_fw]);

        // Zero-switch fast path
        let no_sw_topo = crate::topo::Topology::two_machine(
            "nosw".into(),
            0,
            None,
            0,
            1500,
            [dummy_cfg(), dummy_cfg()],
        );
        let no_sw_dests = build_dests(&no_sw_topo);
        let rt_nosw = compute(&no_sw_topo.nodes, &no_sw_topo.ports, &no_sw_dests, &[false, false]);
        assert_eq!(rt_nosw.next_hops(0, [10, 0, 0, 2]), &[] as &[usize]);
    }

    /// Independent naive reference oracle with explicit per-NIC terminal vertices.
    fn naive_compute(
        nodes: &[NodeSpec],
        ports: &[PortSpec],
        dests: &[RouteDest],
        port_down: &[bool],
    ) -> RoutingTable {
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
        let mut default_hops = vec![Vec::new(); n];
        let mut dist = vec![u64::MAX; n + 1];
        let mut heap = BinaryHeap::new();

        for dest in dests {
            if dest.ips.is_empty() {
                continue;
            }
            let term = n;
            dist.fill(u64::MAX);
            heap.clear();
            dist[term] = 0;

            // Terminal edges (u -> term):
            // Track direct port if any from u -> term (for HostNic { in_port: Some(pid) }).
            let mut direct_term_port: Option<(usize, usize)> = None;
            let mut direct_gw_ports: Vec<(usize, usize)> = Vec::new();
            match dest.kind {
                RouteDestKind::SwitchLocal(sw) | RouteDestKind::RouterLocal(sw) => {
                    if nodes[sw].is_transit {
                        dist[sw] = 0;
                        heap.push(Reverse((0u64, sw)));
                    }
                }
                RouteDestKind::HostNic { in_port: Some(in_pid) } => {
                    if !port_down.get(in_pid).copied().unwrap_or(false) {
                        let u = ports[in_pid].src_node;
                        if nodes[u].is_transit {
                            let c = ports[in_pid].cost as u64;
                            dist[u] = c;
                            direct_term_port = Some((u, in_pid));
                            heap.push(Reverse((c, u)));
                        }
                    }
                }
                RouteDestKind::HostNic { in_port: None } => continue,
                RouteDestKind::GatewayDefault(gw_nid) => {
                    for (in_pid, p) in ports.iter().enumerate() {
                        if !port_down.get(in_pid).copied().unwrap_or(false)
                            && p.dst_node == gw_nid
                            && nodes[p.src_node].is_transit
                        {
                            let u = p.src_node;
                            let c = p.cost as u64;
                            direct_gw_ports.push((u, in_pid));
                            if c < dist[u] {
                                dist[u] = c;
                                heap.push(Reverse((c, u)));
                            }
                        }
                    }
                }
            }

            while let Some(Reverse((d, v))) = heap.pop() {
                if d > dist[v] || !nodes[v].is_transit {
                    continue;
                }
                for &pid in &rev_adj[v] {
                    let u = ports[pid].src_node;
                    if !nodes[u].is_transit {
                        continue;
                    }
                    let cand = d.saturating_add(ports[pid].cost as u64);
                    if cand < dist[u] {
                        dist[u] = cand;
                        heap.push(Reverse((cand, u)));
                    }
                }
            }

            let skip_node = match dest.kind {
                RouteDestKind::SwitchLocal(nid) | RouteDestKind::RouterLocal(nid) => Some(nid),
                RouteDestKind::HostNic { .. } | RouteDestKind::GatewayDefault(_) => None,
            };

            for u in 0..n {
                if Some(u) == skip_node || !nodes[u].is_switch() || dist[u] == u64::MAX {
                    continue;
                }
                let mut hops = Vec::new();
                if let Some((du, in_pid)) = direct_term_port {
                    if u == du && (ports[in_pid].cost as u64) == dist[u] {
                        hops.push(in_pid);
                    }
                }
                for &(du, in_pid) in &direct_gw_ports {
                    if u == du && (ports[in_pid].cost as u64) == dist[u] {
                        hops.push(in_pid);
                    }
                }
                for &pid in &fwd_adj[u] {
                    let v = ports[pid].dst_node;
                    if nodes[v].is_transit
                        && dist[v] != u64::MAX
                        && (ports[pid].cost as u64).checked_add(dist[v]) == Some(dist[u])
                    {
                        hops.push(pid);
                    }
                }
                if hops.is_empty() {
                    continue;
                }
                hops.sort_unstable();
                hops.dedup();
                for &ip in &dest.ips {
                    tables[u].insert(u32::from_be_bytes(ip), hops.clone());
                }
                if matches!(dest.kind, RouteDestKind::GatewayDefault(_)) {
                    default_hops[u] = hops;
                }
            }
        }
        RoutingTable { tables, default_hops }
    }

    fn assert_tables_match(
        nodes: &[NodeSpec],
        ports: &[PortSpec],
        dests: &[RouteDest],
        down: &[bool],
    ) {
        let fast = compute(nodes, ports, dests, down);
        let naive = naive_compute(nodes, ports, dests, down);
        let mut all_ips: Vec<[u8; 4]> = nodes.iter().flat_map(|n| n.ips.iter().copied()).collect();
        all_ips.push([192, 0, 2, 1]); // unreachable IP
        for (u, node) in nodes.iter().enumerate() {
            assert_eq!(fast.default_hops(u), naive.default_hops(u), "node {u} default_hops");
            for &ip in &all_ips {
                if node.is_switch() {
                    assert_eq!(fast.next_hops(u, ip), naive.next_hops(u, ip), "switch {u} ip {ip:?}");
                } else {
                    assert_eq!(fast.next_hops(u, ip), &[] as &[usize], "machine {u} must stay empty");
                }
            }
        }
    }

    #[test]
    fn switch_subgraph_dijkstra_matches_naive_reference() {
        // 1. Asymmetric + parallel + non-transit bridge + forwarding router + unreachable + multi-IP
        let nodes = vec![
            mc(0, "m0", vec![[10, 0, 0, 1]]),
            sw(1, "s1", [100, 64, 0, 1]),
            sw(2, "s2", [100, 64, 0, 2]),
            sw(3, "s3", [100, 64, 0, 3]),
            mc(4, "m1", vec![[10, 0, 1, 1], [10, 0, 1, 2]]),
            mc(5, "m_bridge", vec![[10, 0, 2, 1], [10, 0, 2, 2]]),
            mc(6, "island", vec![[10, 0, 9, 1]]),
            fw(7, "fw1", vec![[10, 0, 3, 1], [10, 0, 4, 1]]),
        ];
        let ports = vec![
            port(0, 0, 1, 1),
            port(1, 1, 0, 1),
            port(2, 1, 2, 5),
            port(3, 2, 1, 2),
            port(4, 1, 2, 5),
            port(5, 2, 1, 8),
            port(6, 1, 3, 2),
            port(7, 3, 1, 3),
            port(8, 3, 2, 3),
            port(9, 2, 3, 1),
            port(10, 2, 4, 1),
            port(11, 4, 2, 1),
            port(12, 1, 5, 1),
            port(13, 5, 1, 1),
            port(14, 5, 2, 1),
            port(15, 2, 5, 1),
            port(16, 1, 7, 10),
            port(17, 7, 1, 10),
            port(18, 3, 7, 1),
            port(19, 7, 3, 1),
        ];
        let dests = vec![
            RouteDest { ips: vec![[10, 0, 0, 1]], kind: RouteDestKind::HostNic { in_port: Some(1) } },
            RouteDest { ips: vec![[100, 64, 0, 1]], kind: RouteDestKind::SwitchLocal(1) },
            RouteDest { ips: vec![[100, 64, 0, 2]], kind: RouteDestKind::SwitchLocal(2) },
            RouteDest { ips: vec![[100, 64, 0, 3]], kind: RouteDestKind::SwitchLocal(3) },
            RouteDest {
                ips: vec![[10, 0, 1, 1], [10, 0, 1, 2]],
                kind: RouteDestKind::HostNic { in_port: Some(10) },
            },
            RouteDest { ips: vec![[10, 0, 2, 1]], kind: RouteDestKind::HostNic { in_port: Some(12) } },
            RouteDest { ips: vec![[10, 0, 2, 2]], kind: RouteDestKind::HostNic { in_port: Some(15) } },
            RouteDest { ips: vec![[10, 0, 9, 1]], kind: RouteDestKind::HostNic { in_port: None } },
            RouteDest { ips: vec![[10, 0, 3, 1], [10, 0, 4, 1]], kind: RouteDestKind::RouterLocal(7) },
        ];
        assert_tables_match(&nodes, &ports, &dests, &vec![false; ports.len()]);
        // One-way outage on s1->s3 (port 6)
        let mut down = vec![false; ports.len()];
        down[6] = true;
        assert_tables_match(&nodes, &ports, &dests, &down);

        // 2. 2-spine 4-leaf topology parsed via Topology::parse_str, full & partial outage
        let topo = crate::topo::Topology::parse_str(
            "sl.toml",
            r#"
[[spine_leaf]]
name = "dc"
spines = 2
leaves = 4
hosts_per_leaf = 2
subnet = "10.0.0.0/16"
"#,
        )
        .unwrap();
        let sl_dests = build_dests(&topo);
        assert_tables_match(&topo.nodes, &topo.ports, &sl_dests, &vec![false; topo.ports.len()]);
        let mut down_sl = vec![false; topo.ports.len()];
        down_sl[0] = true;
        down_sl[1] = true;
        assert_tables_match(&topo.nodes, &topo.ports, &sl_dests, &down_sl);
    }

    #[test]
    fn route_compute_timing_smoke() {
        for (spines, leaves, hpl) in [(2, 4, 8), (4, 8, 8)] {
            let toml = format!(
                "[[spine_leaf]]\nname=\"dc\"\nspines={spines}\nleaves={leaves}\nhosts_per_leaf={hpl}\nsubnet=\"10.0.0.0/16\"\n"
            );
            let topo = crate::topo::Topology::parse_str("bench.toml", &toml).unwrap();
            let dests = build_dests(&topo);
            let down = vec![false; topo.ports.len()];
            let iters = 20;
            let t0 = std::time::Instant::now();
            let mut rt = compute(&topo.nodes, &topo.ports, &dests, &down);
            for _ in 1..iters {
                rt = compute(&topo.nodes, &topo.ports, &dests, &down);
            }
            let avg_us = t0.elapsed().as_secs_f64() * 1e6 / iters as f64;
            let total_dest_ips: usize = topo.nodes.iter().map(|n| n.ips.len()).sum();
            let entries = topo.switches.len() * total_dest_ips;
            println!(
                "ROUTE_BENCH {}s x {}l x {}h: switches={} dest_ips={} entries={} avg_us={:.1}",
                spines,
                leaves,
                leaves * hpl,
                topo.switches.len(),
                total_dest_ips,
                entries,
                avg_us
            );
            let leaf0 = topo.node_by_name["dc.leaf-1"];
            let last_host_ip = topo.machines.last().unwrap().primary_ip();
            assert_eq!(rt.next_hops(leaf0, last_host_ip).len(), spines);
        }
    }

    #[test]
    fn gateway_weighted_default_and_failover() {
        let topo = crate::topo::Topology::parse_str(
            "gw_route.toml",
            r#"
[[node]]
name = "a"
kind = "machine"
ip = "10.0.0.1/24"
[[node]]
name = "sw1"
kind = "switch"
[[node]]
name = "sw2"
kind = "switch"
[[node]]
name = "gw"
kind = "gateway"
ip = "10.0.0.254/24"
allow_host = true

[[link]]
between = ["a", "sw1"]
[[link]]
between = ["sw1", "sw2"]
cost = 1
[[link]]
between = ["sw1", "gw"]
cost = 10
[[link]]
between = ["sw2", "gw"]
cost = 1
"#,
        )
        .unwrap();
        let dests = build_dests(&topo);
        let sw1 = topo.node_by_name["sw1"];
        let sw2 = topo.node_by_name["sw2"];
        let sw1_sw2 = topo.ports.iter().position(|p| p.name == "sw1->sw2").unwrap();
        let sw1_gw = topo.ports.iter().position(|p| p.name == "sw1->gw").unwrap();
        let sw2_gw = topo.ports.iter().position(|p| p.name == "sw2->gw").unwrap();

        let mut down = vec![false; topo.ports.len()];
        assert_tables_match(&topo.nodes, &topo.ports, &dests, &down);
        let rt = compute(&topo.nodes, &topo.ports, &dests, &down);
        // Cost 1+1=2 via sw2 beats direct cost 10 via sw1->gw!
        assert_eq!(rt.default_hops(sw1), &[sw1_sw2]);
        assert_eq!(rt.next_hops(sw1, [10, 0, 0, 254]), &[sw1_sw2]);
        assert_eq!(rt.default_hops(sw2), &[sw2_gw]);

        // Fail sw2<->gw: sw1 fails over to direct sw1->gw, sw2 routes via sw2->sw1
        let sw2_sw1 = topo.ports.iter().position(|p| p.name == "sw2->sw1").unwrap();
        let gw_sw2 = topo.ports.iter().position(|p| p.name == "gw->sw2").unwrap();
        down[sw2_gw] = true;
        down[gw_sw2] = true;
        assert_tables_match(&topo.nodes, &topo.ports, &dests, &down);
        let rt2 = compute(&topo.nodes, &topo.ports, &dests, &down);
        assert_eq!(rt2.default_hops(sw1), &[sw1_gw]);
        assert_eq!(rt2.next_hops(sw1, [10, 0, 0, 254]), &[sw1_gw]);
        assert_eq!(rt2.default_hops(sw2), &[sw2_sw1]);

        // Also fail sw1<->gw: both switches lose gateway reachability
        let gw_sw1 = topo.ports.iter().position(|p| p.name == "gw->sw1").unwrap();
        down[sw1_gw] = true;
        down[gw_sw1] = true;
        assert_tables_match(&topo.nodes, &topo.ports, &dests, &down);
        let rt3 = compute(&topo.nodes, &topo.ports, &dests, &down);
        assert!(rt3.default_hops(sw1).is_empty());
        assert!(rt3.default_hops(sw2).is_empty());
    }
}
