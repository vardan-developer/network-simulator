//! Single-threaded discrete-event L3 network simulation engine.
//!
//! [`Sim`] owns the simulated forwarding tables, per-direction [`crate::port::Port`] queues,
//! active fault overlay stack, timed scenario runner, machine lifecycle states, and live PCAP
//! taps. All packet forwarding and fault composition are deterministic given a seed and event
//! timestamps, and can be driven directly in memory via [`Sim::enqueue_ingress`] and [`Sim::step`].
//!
//! # Example
//!
//! ```rust
//! use ferro_netsim::port::MonoTime;
//! use ferro_netsim::sim::Sim;
//! use ferro_netsim::topo::Topology;
//!
//! let toml = "name = \"s\"\n[[node]]\nname = \"a\"\nkind = \"machine\"\nip = \"10.0.0.1/24\"\n[[node]]\nname = \"b\"\nkind = \"machine\"\nip = \"10.0.0.2/24\"\n[[link]]\nbetween = [\"a\", \"b\"]\nlatency = \"5ms\"\n";
//! let topo = Topology::parse_str("inline.toml", toml).unwrap();
//! let mut sim: Sim<()> = Sim::new(topo, 16 * 1024 * 1024);
//! assert!(sim.step().is_none());
//! ```

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::cmp::Ordering;
use std::collections::BinaryHeap;

use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::{RngCore, SeedableRng};
use serde_json::json;

use crate::events::PendingSimEvent;
use crate::packet::{
    PktErr, build_icmp_echo_reply, build_icmp_error, checksum, decrement_ttl, extract_flow_key,
    is_multicast, parse_ipv4, select_ecmp_hop,
};
use crate::pcap::{PcapSink, TapSend, split_wall_ts, validate_snaplen};
use crate::port::{EnqueueOutcome, JitterDist, LossModel, MonoTime, Port};
use crate::route::{self, RouteDest, RoutingTable};
use crate::scenario::{
    FaultSpec, LossSpec, MAX_SCENARIO_EVENTS, ScenarioAction, ScenarioEvent, validate_fault_spec,
    validate_scenario_events,
};
use crate::topo::{LinkDir, MachineSpec, NodeKind, Topology};

#[allow(dead_code)]
pub const MAX_INFLIGHT_PKTS: u64 = crate::topo::DEFAULT_MAX_INFLIGHT_PKTS;
#[allow(dead_code)]
pub const MAX_ACTIVE_FAULTS: usize = crate::topo::DEFAULT_MAX_ACTIVE_FAULTS;
#[allow(dead_code)]
pub const MAX_PCAP_TAPS: usize = crate::topo::DEFAULT_MAX_PCAP_TAPS;

pub struct PcapTap {
    pub id: u64,
    pub snaplen: u32,
    pub packets: u64,
    pub dropped: u64,
    pub sink: Box<dyn PcapSink>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachineState {
    Running,
    Paused,
    Crashing,
    Crashed,
}

impl MachineState {
    pub fn as_str(self) -> &'static str {
        match self {
            MachineState::Running => "running",
            MachineState::Paused => "paused",
            MachineState::Crashing => "crashing",
            MachineState::Crashed => "crashed",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct CgroupControllers {
    pub cpu: bool,
    pub memory: bool,
    pub pids: bool,
}

pub(crate) trait LifecycleOps {
    fn has_cgroups(&self) -> bool;
    fn cgroup_controllers(&self) -> CgroupControllers;
    fn cgroup_write_freeze(&mut self, mid: usize, epoch: u64, freeze: bool) -> Result<(), String>;
    fn cgroup_wait_frozen(&mut self, mid: usize, epoch: u64, want: bool, timeout_ms: u64) -> Result<(), String>;
    fn cgroup_read_frozen(&mut self, mid: usize, epoch: u64) -> Result<bool, String>;
    fn cgroup_kill_and_wait(&mut self, mid: usize, epoch: u64, timeout_ms: u64) -> Result<(), String>;
    fn cgroup_retire_gen(&mut self, mid: usize, epoch: u64) -> Result<(), String>;
    fn cgroup_create_gen(&mut self, mid: usize, epoch: u64) -> Result<(), String>;
    fn cgroup_set_cpu_max(&mut self, mid: usize, epoch: u64, limit: Option<(u64, u64)>) -> Result<(), String>;
    fn cgroup_set_memory_max(&mut self, mid: usize, epoch: u64, limit: Option<u64>) -> Result<(), String>;
    fn cgroup_set_pids_max(&mut self, mid: usize, epoch: u64, limit: Option<u64>) -> Result<(), String>;
    fn create_private_dirs(&mut self, mid: usize, epoch: u64) -> Result<(), String>;
    fn retire_private_dirs(&mut self, mid: usize, epoch: u64) -> Result<(), String>;
    fn detach_tun(&mut self, mid: usize) -> Result<(), String>;
    fn close_machine(&mut self, mid: usize);
    fn create_and_attach_machine(&mut self, mid: usize, epoch: u64, spec: &MachineSpec) -> Result<(), String>;
}

pub(crate) struct NoopLifecycleOps;

impl LifecycleOps for NoopLifecycleOps {
    fn has_cgroups(&self) -> bool {
        false
    }
    fn cgroup_controllers(&self) -> CgroupControllers {
        CgroupControllers::default()
    }
    fn cgroup_write_freeze(&mut self, _: usize, _: u64, _: bool) -> Result<(), String> {
        Err("cgroups are disabled".into())
    }
    fn cgroup_wait_frozen(&mut self, _: usize, _: u64, _: bool, _: u64) -> Result<(), String> {
        Err("cgroups are disabled".into())
    }
    fn cgroup_read_frozen(&mut self, _: usize, _: u64) -> Result<bool, String> {
        Err("cgroups are disabled".into())
    }
    fn cgroup_kill_and_wait(&mut self, _: usize, _: u64, _: u64) -> Result<(), String> {
        Err("cgroups are disabled".into())
    }
    fn cgroup_retire_gen(&mut self, _: usize, _: u64) -> Result<(), String> {
        Err("cgroups are disabled".into())
    }
    fn cgroup_create_gen(&mut self, _: usize, _: u64) -> Result<(), String> {
        Err("cgroups are disabled".into())
    }
    fn cgroup_set_cpu_max(&mut self, _: usize, _: u64, _: Option<(u64, u64)>) -> Result<(), String> {
        Err("cgroups are disabled".into())
    }
    fn cgroup_set_memory_max(&mut self, _: usize, _: u64, _: Option<u64>) -> Result<(), String> {
        Err("cgroups are disabled".into())
    }
    fn cgroup_set_pids_max(&mut self, _: usize, _: u64, _: Option<u64>) -> Result<(), String> {
        Err("cgroups are disabled".into())
    }
    fn create_private_dirs(&mut self, _: usize, _: u64) -> Result<(), String> {
        Ok(())
    }
    fn retire_private_dirs(&mut self, _: usize, _: u64) -> Result<(), String> {
        Ok(())
    }
    fn detach_tun(&mut self, _: usize) -> Result<(), String> {
        Err("cgroups are disabled".into())
    }
    fn close_machine(&mut self, _: usize) {}
    fn create_and_attach_machine(&mut self, _: usize, _: u64, _: &MachineSpec) -> Result<(), String> {
        Err("cgroups are disabled".into())
    }
}

#[derive(Debug, Clone)]
pub enum ActiveFaultKind {
    Down { link_id: usize },
    Flap { link_id: usize, up_ns: u64, down_ns: u64, currently_down: bool, phase_seq: u64 },
    Isolate { mid: usize, link_ids: Vec<usize> },
    Delay { link_id: usize, ports: Vec<usize>, add_ns: u64 },
    Jitter { link_id: usize, ports: Vec<usize>, add_ns: u64, dist: Option<JitterDist>, corr: Option<f64> },
    Throttle { link_id: usize, ports: Vec<usize>, bw_bps: u64 },
    Mtu { link_id: usize, ports: Vec<usize>, mtu: usize },
    Blackhole { link_id: usize, ports: Vec<usize> },
    Loss { link_id: usize, ports: Vec<usize>, model: LossModel },
    Corrupt { link_id: usize, ports: Vec<usize>, p: f64 },
    Duplicate { link_id: usize, ports: Vec<usize>, p: f64 },
    Reorder { link_id: usize, ports: Vec<usize>, p: f64, delay_ns: u64 },
    Partition { groups: Vec<Option<usize>>, group_names: Vec<Vec<String>> },
    Pause { mid: usize },
    Crash { mid: usize },
    Cpu { mid: usize, quota_us: u64, period_us: u64 },
    Memory { mid: usize, limit_bytes: u64 },
}

impl ActiveFaultKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ActiveFaultKind::Down { .. } => "down",
            ActiveFaultKind::Flap { .. } => "flap",
            ActiveFaultKind::Isolate { .. } => "isolate",
            ActiveFaultKind::Delay { .. } => "delay",
            ActiveFaultKind::Jitter { .. } => "jitter",
            ActiveFaultKind::Throttle { .. } => "throttle",
            ActiveFaultKind::Mtu { .. } => "mtu",
            ActiveFaultKind::Blackhole { .. } => "blackhole",
            ActiveFaultKind::Loss { .. } => "loss",
            ActiveFaultKind::Corrupt { .. } => "corrupt",
            ActiveFaultKind::Duplicate { .. } => "duplicate",
            ActiveFaultKind::Reorder { .. } => "reorder",
            ActiveFaultKind::Partition { .. } => "partition",
            ActiveFaultKind::Pause { .. } => "pause",
            ActiveFaultKind::Crash { .. } => "crash",
            ActiveFaultKind::Cpu { .. } => "cpu",
            ActiveFaultKind::Memory { .. } => "memory",
        }
    }

    fn affected_ports(&self, topo: &Topology) -> Vec<usize> {
        match self {
            ActiveFaultKind::Down { link_id }
            | ActiveFaultKind::Flap { link_id, .. } => {
                let l = &topo.links[*link_id];
                vec![l.port_ab, l.port_ba]
            }
            ActiveFaultKind::Isolate { link_ids, .. } => link_ids
                .iter()
                .flat_map(|&lid| {
                    let l = &topo.links[lid];
                    [l.port_ab, l.port_ba]
                })
                .collect(),
            ActiveFaultKind::Delay { ports, .. }
            | ActiveFaultKind::Jitter { ports, .. }
            | ActiveFaultKind::Throttle { ports, .. }
            | ActiveFaultKind::Mtu { ports, .. }
            | ActiveFaultKind::Blackhole { ports, .. }
            | ActiveFaultKind::Loss { ports, .. }
            | ActiveFaultKind::Corrupt { ports, .. }
            | ActiveFaultKind::Duplicate { ports, .. }
            | ActiveFaultKind::Reorder { ports, .. } => ports.clone(),
            ActiveFaultKind::Partition { .. }
            | ActiveFaultKind::Pause { .. }
            | ActiveFaultKind::Crash { .. }
            | ActiveFaultKind::Cpu { .. }
            | ActiveFaultKind::Memory { .. } => Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ActiveFault {
    pub id: u64,
    pub kind: ActiveFaultKind,
    pub created_at: MonoTime,
    pub expires_at: Option<MonoTime>,
}

#[derive(Debug, Clone)]
pub struct FaultApplyResult {
    pub id: u64,
    pub kind: &'static str,
    pub link_id: Option<usize>,
    pub link_ids: Vec<usize>,
    pub port_ids: Vec<usize>,
    pub machine_id: Option<usize>,
    pub changed: bool,
    pub route_epoch: u64,
    pub reconverge_in_ns: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct FaultClearResult {
    pub cleared: Vec<u64>,
    pub failed: Vec<(u64, String)>,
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
    pub drop_partition: u64,
    pub drop_crashed: u64,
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
    pub drop_partition: u64,
    pub icmp_echo_reply: u64,
    pub icmp_port_unreachable: u64,
    pub icmp_proto_unreachable: u64,
    pub icmp_time_exceeded: u64,
    pub icmp_net_unreachable: u64,
    pub icmp_drop_overload: u64,
    pub icmp_drop_no_route: u64,
}

#[derive(Debug, Default, Clone)]
pub struct GatewayStats {
    pub rx_pkts: u64,
    pub tx_pkts: u64,
    pub drop_bad_checksum: u64,
    pub drop_ttl: u64,
    pub drop_malformed: u64,
    pub drop_no_route: u64,
    pub drop_stale_epoch: u64,
}

pub enum SimEvent<C> {
    Ingress { mid: usize, nic_idx: usize, machine_epoch: u64, pkt: Vec<u8> },
    Arrive {
        node: usize,
        pkt: Vec<u8>,
        port_check: Option<(usize, u64)>,
        dst_check: Option<(usize, u64)>,
        hop_check: Option<(usize, u64)>,
    },
    LocalDeliver { src_port: usize, dst_mid: usize, dst_nic: usize, machine_epoch: u64, at: MonoTime, pkt: Vec<u8> },
    Reconverge { route_epoch: u64 },
    FlapToggle { fault_id: u64, phase_seq: u64 },
    FaultExpire { fault_id: u64 },
    ScenarioStep { scenario_epoch: u64, scenario_id: u64, step_idx: usize, action: ScenarioAction },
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
    DeliverTun { mid: usize, nic_idx: usize, at: MonoTime, pkt: Vec<u8>, kind: DeliverKind },
    DeliverGateway {
        gwid: usize,
        in_port: usize,
        orig_src: Option<(usize, u64)>,
        pkt: Vec<u8>,
    },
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
    pub dests: Vec<RouteDest>,
    pub routes: RoutingTable,
    pub switch_salts: Vec<[u64; 2]>,
    pub machine_stats: Vec<MachineStats>,
    pub switch_stats: Vec<SwitchStats>,
    pub gateway_stats: Vec<GatewayStats>,
    pub gateway_nodes: Vec<usize>,
    pub reverse_ports: Vec<usize>,
    pub machine_state: Vec<MachineState>,
    pub machine_epoch: Vec<u64>,
    pub teardown_gen: Vec<Option<u64>>,
    pub teardown_cgroup_done: Vec<bool>,
    pub port_route_down: Vec<bool>,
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
    pub reconverge_deadline: Option<MonoTime>,
    pub reconverge_applied: u64,
    pub reconverge_superseded: u64,
    pub next_fault_id: u64,
    pub active_faults: Vec<ActiveFault>,
    pub fault_expiry_errors: u64,
    pub fault_expiry_retries: std::collections::HashMap<u64, u8>,
    pub scenario_epoch: u64,
    pub next_scenario_id: u64,
    pub scenario_pending: usize,
    pub scenario_executed: u64,
    pub scenario_step_errors: u64,
    pub stale_timer_count: usize,
    pub port_taps: Vec<Vec<PcapTap>>,
    pub active_tap_count: usize,
    pub next_tap_id: u64,
    pub pcap_dropped: u64,
    pub wall_offset_ns: i128,
    pub pending_events: Vec<PendingSimEvent>,
}

impl<C> Sim<C> {
    pub fn new(mut topo: Topology, max_inflight_bytes: u64) -> Self {
        topo.limits.max_inflight_bytes = max_inflight_bytes;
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
        let port_route_down = vec![false; ports.len()];
        let dests = route::build_dests(&topo);
        let routes = route::compute(&topo.nodes, &topo.ports, &dests, &port_route_down);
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
        let nmachines = topo.machines.len();
        let nports = ports.len();
        let machine_stats = vec![MachineStats::default(); nmachines];
        let switch_stats = vec![SwitchStats::default(); topo.switches.len()];
        let gateway_stats = vec![GatewayStats::default(); topo.gateways.len()];
        let gateway_nodes: Vec<usize> = topo
            .gateways
            .iter()
            .map(|gw| topo.node_by_name[&gw.name])
            .collect();
        let mut reverse_ports = vec![0usize; nports];
        for l in &topo.links {
            reverse_ports[l.port_ab] = l.port_ba;
            reverse_ports[l.port_ba] = l.port_ab;
        }
        Sim {
            topo,
            ports,
            dests,
            routes,
            switch_salts,
            machine_stats,
            switch_stats,
            gateway_stats,
            gateway_nodes,
            reverse_ports,
            machine_state: vec![MachineState::Running; nmachines],
            machine_epoch: vec![0; nmachines],
            teardown_gen: vec![None; nmachines],
            teardown_cgroup_done: vec![false; nmachines],
            port_route_down,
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
            reconverge_deadline: None,
            reconverge_applied: 0,
            reconverge_superseded: 0,
            next_fault_id: 1,
            active_faults: Vec::new(),
            fault_expiry_errors: 0,
            fault_expiry_retries: std::collections::HashMap::new(),
            scenario_epoch: 0,
            next_scenario_id: 1,
            scenario_pending: 0,
            scenario_executed: 0,
            scenario_step_errors: 0,
            stale_timer_count: 0,
            port_taps: (0..nports).map(|_| Vec::new()).collect(),
            active_tap_count: 0,
            next_tap_id: 1,
            pcap_dropped: 0,
            wall_offset_ns: 0,
            pending_events: Vec::new(),
        }
    }

    pub fn take_pending_events(&mut self) -> Vec<PendingSimEvent> {
        std::mem::take(&mut self.pending_events)
    }

    pub(crate) fn push_event(&mut self, event: &'static str, at: MonoTime, data: serde_json::Value) {
        self.pending_events.push(PendingSimEvent { event, at, data });
    }

    fn set_machine_state(&mut self, mid: usize, to: MachineState, at: MonoTime, reason: &str) {
        let from = self.machine_state[mid];
        if from == to {
            return;
        }
        self.machine_state[mid] = to;
        let epoch = self.machine_epoch[mid];
        let machine = self.topo.machines[mid].name.clone();
        self.push_event(
            "machine_state",
            at,
            json!({
                "machine": machine,
                "from": from.as_str(),
                "to": to.as_str(),
                "epoch": epoch,
                "reason": reason,
            }),
        );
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
            SimEvent::Reconverge { .. }
            | SimEvent::FlapToggle { .. }
            | SimEvent::FaultExpire { .. }
            | SimEvent::ScenarioStep { .. }
            | SimEvent::Control(_) => {}
        }
        self.seq += 1;
        self.heap.push(HeapItem { at, seq: self.seq, ev });
        self.max_heap_len = self.max_heap_len.max(self.heap.len());
    }

    pub fn enqueue_ingress(&mut self, mid: usize, nic_idx: usize, pkt: Vec<u8>, at: MonoTime) {
        let len = pkt.len() as u64;
        self.machine_stats[mid].rx_pkts += 1;
        self.machine_stats[mid].rx_bytes += len;
        let out_pid = self.topo.machines[mid].nics[nic_idx].out_port;
        if let Some(pid) = out_pid {
            self.ports[pid].stats.rx_pkts += 1;
            self.ports[pid].stats.rx_bytes += len;
        }
        if self.inflight_bytes + len <= self.max_inflight_bytes
            && self.inflight_pkts < self.topo.limits.max_inflight_pkts
        {
            let machine_epoch = self.machine_epoch[mid];
            self.push(SimEvent::Ingress { mid, nic_idx, machine_epoch, pkt }, at);
        } else {
            self.machine_stats[mid].drop_overload += 1;
            if let Some(pid) = out_pid {
                self.ports[pid].stats.drop_overload += 1;
            }
        }
    }

    /// Return the timestamp of the earliest queued event without popping it.
    pub fn next_event_time(&self) -> Option<MonoTime> {
        self.heap.peek().map(|h| h.at)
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
            SimEvent::Reconverge { .. }
            | SimEvent::FlapToggle { .. }
            | SimEvent::FaultExpire { .. }
            | SimEvent::ScenarioStep { .. }
            | SimEvent::Control(_) => {}
        }
        Some(item)
    }

    /// Pop and process the next due discrete event using no-op lifecycle hooks.
    ///
    /// Returns `None` when the event heap is empty.
    pub fn step(&mut self) -> Option<StepOutcome<C>> {
        let item = self.pop_event()?;
        Some(self.process_item(item))
    }

    /// Process a previously popped [`HeapItem`] using no-op lifecycle hooks (no Linux cgroups).
    pub fn process_item(&mut self, item: HeapItem<C>) -> StepOutcome<C> {
        self.process_item_with_ops(item, &mut NoopLifecycleOps)
    }

    pub(crate) fn process_item_with_ops(
        &mut self,
        item: HeapItem<C>,
        ops: &mut dyn LifecycleOps,
    ) -> StepOutcome<C> {
        let at = item.at;
        match item.ev {
            SimEvent::Ingress { mid, nic_idx, machine_epoch, pkt } => {
                self.ingress(mid, nic_idx, machine_epoch, pkt, at);
                StepOutcome::None
            }
            SimEvent::Arrive { node, pkt, port_check, dst_check, hop_check } => {
                self.arrive(node, pkt, at, port_check, dst_check, hop_check)
            }
            SimEvent::LocalDeliver { src_port, dst_mid, dst_nic, machine_epoch, at: deliver_at, pkt } => {
                if matches!(self.machine_state[dst_mid], MachineState::Crashing | MachineState::Crashed)
                    || self.machine_epoch[dst_mid] != machine_epoch
                {
                    self.machine_stats[dst_mid].drop_crashed += 1;
                    StepOutcome::None
                } else {
                    StepOutcome::DeliverTun {
                        mid: dst_mid,
                        nic_idx: dst_nic,
                        at: deliver_at,
                        pkt,
                        kind: DeliverKind::LocalIcmp { src_port },
                    }
                }
            }
            SimEvent::Reconverge { route_epoch } => {
                self.apply_reconverge(route_epoch, at);
                StepOutcome::None
            }
            SimEvent::FlapToggle { fault_id, phase_seq } => {
                self.apply_flap_toggle(fault_id, phase_seq, at);
                StepOutcome::None
            }
            SimEvent::FaultExpire { fault_id } => {
                if self.active_faults.iter().any(|f| f.id == fault_id) {
                    match self.fault_clear_with_reason(Some(fault_id), at, "expired", ops) {
                        Ok(r) if r.failed.is_empty() => {
                            self.fault_expiry_retries.remove(&fault_id);
                        }
                        Ok(r) => {
                            self.fault_expiry_errors += 1;
                            let err_msg = r
                                .failed
                                .iter()
                                .map(|(id, e)| format!("fault {id}: {e}"))
                                .collect::<Vec<_>>()
                                .join("; ");
                            self.handle_fault_expire_failure(fault_id, at, &err_msg);
                        }
                        Err(e) => {
                            self.fault_expiry_errors += 1;
                            self.handle_fault_expire_failure(fault_id, at, &e);
                        }
                    }
                } else {
                    self.fault_expiry_retries.remove(&fault_id);
                }
                StepOutcome::None
            }
            SimEvent::ScenarioStep { scenario_epoch, scenario_id, step_idx, action } => {
                if scenario_epoch == self.scenario_epoch {
                    self.scenario_pending = self.scenario_pending.saturating_sub(1);
                    self.scenario_executed += 1;
                    let action_name = match &action {
                        ScenarioAction::Fault { .. } => "fault",
                        ScenarioAction::Resume { .. } => "resume",
                        ScenarioAction::Restart { .. } => "restart",
                        ScenarioAction::Clear { .. } => "clear",
                    };
                    let res = match action {
                        ScenarioAction::Fault { spec, duration_ns } => {
                            self.fault_apply_with_source(spec, duration_ns, at, "scenario", ops).map(|_| ())
                        }
                        ScenarioAction::Resume { machine } => {
                            self.resume_with_reason(&machine, at, "scenario", ops).map(|_| ())
                        }
                        ScenarioAction::Restart { machine } => {
                            self.restart_with_reason(&machine, at, "scenario", ops).map(|_| ())
                        }
                        ScenarioAction::Clear {} => {
                            match self.fault_clear_with_reason(None, at, "scenario", ops) {
                                Ok(r) if r.failed.is_empty() => Ok(()),
                                Ok(_) => Err("partial clear failure".into()),
                                Err(e) => Err(e),
                            }
                        }
                    };
                    let ok = res.is_ok();
                    let err_msg = res.err();
                    if !ok {
                        self.scenario_step_errors += 1;
                    }
                    self.push_event(
                        "scenario_step",
                        at,
                        json!({
                            "scenario_id": scenario_id,
                            "index": step_idx,
                            "action": action_name,
                            "ok": ok,
                            "error": err_msg,
                        }),
                    );
                }
                StepOutcome::None
            }
            SimEvent::Control(req) => StepOutcome::Control { req, at },
        }
    }

    fn handle_fault_expire_failure(&mut self, fault_id: u64, at: MonoTime, err_msg: &str) {
        const MAX_EXPIRE_RETRIES: u8 = 3;
        const RETRY_DELAY_NS: u64 = 500_000_000;
        let attempts = self.fault_expiry_retries.entry(fault_id).or_insert(0);
        let will_retry = *attempts < MAX_EXPIRE_RETRIES;
        if will_retry {
            *attempts += 1;
            self.push(
                SimEvent::FaultExpire { fault_id },
                MonoTime(at.0.saturating_add(RETRY_DELAY_NS)),
            );
        } else {
            self.fault_expiry_retries.remove(&fault_id);
        }
        self.push_event(
            "fault_expire_failed",
            at,
            json!({
                "id": fault_id,
                "error": err_msg,
                "retrying": will_retry,
            }),
        );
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

    pub fn reset_stats_at(&mut self, at: MonoTime) {
        for p in &mut self.ports {
            p.reset_stats_at(at);
        }
        self.machine_stats.fill(MachineStats::default());
        self.switch_stats.fill(SwitchStats::default());
        self.gateway_stats.fill(GatewayStats::default());
        self.max_heap_len = 0;
        self.reconverge_applied = 0;
        self.reconverge_superseded = 0;
        self.fault_expiry_errors = 0;
        self.scenario_executed = 0;
        self.scenario_step_errors = 0;
        self.pcap_dropped = 0;
    }

    /// Reset port and latency counters at timestamp `MonoTime(0)`.
    pub fn reset_stats(&mut self) {
        self.reset_stats_at(MonoTime(0));
    }

    fn emit_pcap_stopped(&mut self, pid: usize, tap: &PcapTap, at: MonoTime, reason: &str) {
        let target = self.ports[pid].name.clone();
        self.push_event(
            "pcap_stopped",
            at,
            json!({
                "tap_id": tap.id,
                "target": target,
                "packets": tap.packets,
                "dropped": tap.dropped,
                "reason": reason,
            }),
        );
    }

    pub fn sweep_closed_taps_at(&mut self, at: MonoTime) {
        if self.active_tap_count == 0 {
            return;
        }
        let mut removed_taps = Vec::new();
        for (pid, taps) in self.port_taps.iter_mut().enumerate() {
            let mut i = 0;
            while i < taps.len() {
                if taps[i].sink.is_closed() {
                    removed_taps.push((pid, taps.swap_remove(i)));
                } else {
                    i += 1;
                }
            }
        }
        for (pid, tap) in removed_taps {
            self.emit_pcap_stopped(pid, &tap, at, "client_closed");
        }
        self.active_tap_count = self.port_taps.iter().map(Vec::len).sum();
    }

    pub fn active_pcap_taps(&self) -> usize {
        if self.active_tap_count == 0 {
            return 0;
        }
        self.port_taps
            .iter()
            .flat_map(|v| v.iter())
            .filter(|t| !t.sink.is_closed())
            .count()
    }

    /// Attach a PCAP tap on link `(a, b)` at timestamp `MonoTime(0)`.
    pub fn pcap_start(
        &mut self,
        a: &str,
        b: &str,
        index: Option<usize>,
        snaplen: u32,
        sink: Box<dyn PcapSink>,
    ) -> Result<(u64, String, u32), String> {
        self.pcap_start_at(a, b, index, snaplen, sink, MonoTime(0))
    }

    pub fn pcap_start_at(
        &mut self,
        a: &str,
        b: &str,
        index: Option<usize>,
        snaplen: u32,
        sink: Box<dyn PcapSink>,
        at: MonoTime,
    ) -> Result<(u64, String, u32), String> {
        let snaplen = validate_snaplen(snaplen)?;
        let (_, ports) = self.topo.resolve_link_ports(a, b, index, LinkDir::A2b)?;
        let pid = ports[0];
        self.sweep_closed_taps_at(at);
        if self.active_tap_count >= self.topo.limits.max_pcap_taps {
            return Err(format!(
                "too many active pcap captures (max {})",
                self.topo.limits.max_pcap_taps
            ));
        }
        let tap_id = self.next_tap_id;
        self.next_tap_id += 1;
        let port_name = self.ports[pid].name.clone();
        self.port_taps[pid].push(PcapTap {
            id: tap_id,
            snaplen,
            packets: 0,
            dropped: 0,
            sink,
        });
        self.active_tap_count += 1;
        self.push_event(
            "pcap_started",
            at,
            json!({
                "tap_id": tap_id,
                "target": port_name,
                "snaplen": snaplen,
            }),
        );
        Ok((tap_id, port_name, snaplen))
    }

    /// Detach a PCAP tap at timestamp `MonoTime(0)`.
    pub fn pcap_stop(&mut self, tap_id: u64) {
        self.pcap_stop_at(tap_id, MonoTime(0));
    }

    pub fn pcap_stop_at(&mut self, tap_id: u64, at: MonoTime) {
        let mut removed_tap = None;
        for (pid, taps) in self.port_taps.iter_mut().enumerate() {
            if let Some(pos) = taps.iter().position(|t| t.id == tap_id) {
                let tap = taps.swap_remove(pos);
                self.active_tap_count = self.active_tap_count.saturating_sub(1);
                removed_tap = Some((pid, tap));
                break;
            }
        }
        if let Some((pid, tap)) = removed_tap {
            self.emit_pcap_stopped(pid, &tap, at, "stopped");
        }
    }

    pub fn clear_pcap_taps_at(&mut self, at: MonoTime) {
        let mut removed = Vec::new();
        for (pid, taps) in self.port_taps.iter_mut().enumerate() {
            for tap in taps.drain(..) {
                removed.push((pid, tap));
            }
        }
        self.active_tap_count = 0;
        for (pid, tap) in removed {
            self.emit_pcap_stopped(pid, &tap, at, "teardown");
        }
    }

    fn emit_pcap_tap(&mut self, pid: usize, pkt: &[u8], at: MonoTime) {
        let (ts_sec, ts_usec) = split_wall_ts(at.0, self.wall_offset_ns);
        let orig_len = pkt.len().min(u32::MAX as usize) as u32;
        let mut removed_taps = Vec::new();
        {
            let taps = &mut self.port_taps[pid];
            let mut i = 0;
            while i < taps.len() {
                let incl_len = pkt.len().min(taps[i].snaplen as usize);
                match taps[i]
                    .sink
                    .try_send_slice(ts_sec, ts_usec, orig_len, &pkt[..incl_len])
                {
                    TapSend::Sent => {
                        taps[i].packets += 1;
                        i += 1;
                    }
                    TapSend::Full => {
                        taps[i].dropped += 1;
                        self.pcap_dropped += 1;
                        i += 1;
                    }
                    TapSend::Closed => {
                        removed_taps.push(taps.swap_remove(i));
                    }
                }
            }
        }
        self.active_tap_count = self.active_tap_count.saturating_sub(removed_taps.len());
        for tap in removed_taps {
            self.emit_pcap_stopped(pid, &tap, at, "client_closed");
        }
    }

    pub fn active_faults_json(&self, at: MonoTime) -> Vec<serde_json::Value> {
        self.active_faults
            .iter()
            .map(|f| {
                let mut obj = serde_json::Map::new();
                obj.insert("id".into(), json!(f.id));
                obj.insert("kind".into(), json!(f.kind.as_str()));
                obj.insert("age_ns".into(), json!(at.0.saturating_sub(f.created_at.0)));
                obj.insert(
                    "remaining_ns".into(),
                    json!(f.expires_at.map(|e| e.0.saturating_sub(at.0))),
                );
                match &f.kind {
                    ActiveFaultKind::Down { link_id }
                    | ActiveFaultKind::Flap { link_id, .. } => {
                        let link = &self.topo.links[*link_id];
                        obj.insert("link_id".into(), json!(link_id));
                        obj.insert("a".into(), json!(self.topo.nodes[link.a_node].name));
                        obj.insert("b".into(), json!(self.topo.nodes[link.b_node].name));
                        obj.insert("index".into(), json!(link.parallel_idx));
                        obj.insert(
                            "ports".into(),
                            json!([
                                self.ports[link.port_ab].name,
                                self.ports[link.port_ba].name,
                            ]),
                        );
                    }
                    ActiveFaultKind::Isolate { mid, link_ids } => {
                        obj.insert("machine".into(), json!(self.topo.machines[*mid].name));
                        obj.insert("link_id".into(), json!(link_ids.first().copied()));
                        obj.insert("link_ids".into(), json!(link_ids));
                        let pnames: Vec<&str> = link_ids
                            .iter()
                            .flat_map(|&lid| {
                                let link = &self.topo.links[lid];
                                [
                                    self.ports[link.port_ab].name.as_str(),
                                    self.ports[link.port_ba].name.as_str(),
                                ]
                            })
                            .collect();
                        obj.insert("ports".into(), json!(pnames));
                    }
                    ActiveFaultKind::Delay { link_id, ports, .. }
                    | ActiveFaultKind::Jitter { link_id, ports, .. }
                    | ActiveFaultKind::Throttle { link_id, ports, .. }
                    | ActiveFaultKind::Mtu { link_id, ports, .. }
                    | ActiveFaultKind::Blackhole { link_id, ports }
                    | ActiveFaultKind::Loss { link_id, ports, .. }
                    | ActiveFaultKind::Corrupt { link_id, ports, .. }
                    | ActiveFaultKind::Duplicate { link_id, ports, .. }
                    | ActiveFaultKind::Reorder { link_id, ports, .. } => {
                        let link = &self.topo.links[*link_id];
                        obj.insert("link_id".into(), json!(link_id));
                        obj.insert("a".into(), json!(self.topo.nodes[link.a_node].name));
                        obj.insert("b".into(), json!(self.topo.nodes[link.b_node].name));
                        obj.insert("index".into(), json!(link.parallel_idx));
                        let pnames: Vec<&str> =
                            ports.iter().map(|&p| self.ports[p].name.as_str()).collect();
                        obj.insert("ports".into(), json!(pnames));
                    }
                    ActiveFaultKind::Partition { group_names, .. } => {
                        obj.insert("groups".into(), json!(group_names));
                    }
                    ActiveFaultKind::Pause { mid } | ActiveFaultKind::Crash { mid } => {
                        obj.insert("machine".into(), json!(self.topo.machines[*mid].name));
                    }
                    ActiveFaultKind::Cpu { mid, quota_us, period_us } => {
                        obj.insert("machine".into(), json!(self.topo.machines[*mid].name));
                        obj.insert("quota_us".into(), json!(quota_us));
                        obj.insert("period_us".into(), json!(period_us));
                    }
                    ActiveFaultKind::Memory { mid, limit_bytes } => {
                        obj.insert("machine".into(), json!(self.topo.machines[*mid].name));
                        obj.insert("limit_bytes".into(), json!(limit_bytes));
                    }
                }
                serde_json::Value::Object(obj)
            })
            .collect()
    }

    /// Apply any deterministic fault specification using no-op lifecycle hooks.
    pub fn fault_apply(
        &mut self,
        spec: FaultSpec,
        duration_ns: Option<u64>,
        at: MonoTime,
    ) -> Result<FaultApplyResult, String> {
        self.fault_apply_with_ops(spec, duration_ns, at, &mut NoopLifecycleOps)
    }

    /// Take down link `(a, b)` (both directions) at simulated time `at`.
    pub fn fault_down(
        &mut self,
        a: &str,
        b: &str,
        index: Option<usize>,
        at: MonoTime,
    ) -> Result<FaultApplyResult, String> {
        self.fault_apply_with_ops(
            FaultSpec::Down { a: a.into(), b: b.into(), index },
            None,
            at,
            &mut NoopLifecycleOps,
        )
    }

    /// Clear a single fault by ID (`Some(id)`) or all active faults (`None`) at time `at`.
    pub fn fault_clear(
        &mut self,
        opt_id: Option<u64>,
        at: MonoTime,
    ) -> Result<FaultClearResult, String> {
        self.fault_clear_with_ops(opt_id, at, &mut NoopLifecycleOps)
    }

    pub(crate) fn fault_apply_with_ops(
        &mut self,
        spec: FaultSpec,
        duration_ns: Option<u64>,
        at: MonoTime,
        ops: &mut dyn LifecycleOps,
    ) -> Result<FaultApplyResult, String> {
        self.fault_apply_with_source(spec, duration_ns, at, "rpc", ops)
    }

    pub(crate) fn fault_apply_with_source(
        &mut self,
        spec: FaultSpec,
        duration_ns: Option<u64>,
        at: MonoTime,
        source: &'static str,
        ops: &mut dyn LifecycleOps,
    ) -> Result<FaultApplyResult, String> {
        validate_fault_spec(&spec, duration_ns)?;
        if self.active_faults.len() >= self.topo.limits.max_active_faults {
            return Err(format!(
                "too many active faults (max {})",
                self.topo.limits.max_active_faults
            ));
        }
        let expires_at = match duration_ns {
            Some(d) => Some(MonoTime(
                at.0.checked_add(d).ok_or_else(|| "fault expiry timestamp overflow".to_string())?,
            )),
            None => None,
        };

        let resolved = self.resolve_fault_spec(&spec, ops)?;
        let res = match resolved {
            ResolvedFault::Link { kind, link_id, port_ids, flap_down } => {
                if let Some(down_ns) = flap_down {
                    let first_toggle = at
                        .0
                        .checked_add(down_ns)
                        .ok_or_else(|| "flap toggle timestamp overflow".to_string())?;
                    let id = self.alloc_fault_id();
                    let kind_str = kind.as_str();
                    self.active_faults.push(ActiveFault { id, kind, created_at: at, expires_at });
                    if expires_at.map_or(true, |exp| MonoTime(first_toggle) < exp) {
                        self.push(SimEvent::FlapToggle { fault_id: id, phase_seq: 0 }, MonoTime(first_toggle));
                    }
                    if let Some(exp) = expires_at {
                        self.push(SimEvent::FaultExpire { fault_id: id }, exp);
                    }
                    let (data_changed, route_changed) = self.recompute_ports_and_route(&port_ids, at);
                    Ok(FaultApplyResult {
                        id,
                        kind: kind_str,
                        link_id: Some(link_id),
                        link_ids: vec![link_id],
                        port_ids,
                        machine_id: None,
                        changed: data_changed,
                        route_epoch: self.route_epoch,
                        reconverge_in_ns: route_changed
                            .then(|| self.reconverge_deadline.map(|dl| dl.0.saturating_sub(at.0)))
                            .flatten(),
                    })
                } else {
                    let id = self.alloc_fault_id();
                    let kind_str = kind.as_str();
                    self.active_faults.push(ActiveFault { id, kind, created_at: at, expires_at });
                    if let Some(exp) = expires_at {
                        self.push(SimEvent::FaultExpire { fault_id: id }, exp);
                    }
                    let (data_changed, route_changed) = self.recompute_ports_and_route(&port_ids, at);
                    Ok(FaultApplyResult {
                        id,
                        kind: kind_str,
                        link_id: Some(link_id),
                        link_ids: vec![link_id],
                        port_ids,
                        machine_id: None,
                        changed: data_changed || !matches!(self.active_faults.last().unwrap().kind, ActiveFaultKind::Down { .. }),
                        route_epoch: self.route_epoch,
                        reconverge_in_ns: route_changed
                            .then(|| self.reconverge_deadline.map(|dl| dl.0.saturating_sub(at.0)))
                            .flatten(),
                    })
                }
            }
            ResolvedFault::Isolate { mid, link_ids, port_ids } => {
                let id = self.alloc_fault_id();
                let first_link = link_ids.first().copied();
                self.active_faults.push(ActiveFault {
                    id,
                    kind: ActiveFaultKind::Isolate { mid, link_ids: link_ids.clone() },
                    created_at: at,
                    expires_at,
                });
                if let Some(exp) = expires_at {
                    self.push(SimEvent::FaultExpire { fault_id: id }, exp);
                }
                let (data_changed, route_changed) = self.recompute_ports_and_route(&port_ids, at);
                debug_assert!(!route_changed);
                Ok(FaultApplyResult {
                    id,
                    kind: "isolate",
                    link_id: first_link,
                    link_ids,
                    port_ids,
                    machine_id: Some(mid),
                    changed: data_changed,
                    route_epoch: self.route_epoch,
                    reconverge_in_ns: None,
                })
            }
            ResolvedFault::Partition { groups, group_names } => {
                let id = self.alloc_fault_id();
                self.active_faults.push(ActiveFault {
                    id,
                    kind: ActiveFaultKind::Partition { groups, group_names },
                    created_at: at,
                    expires_at,
                });
                if let Some(exp) = expires_at {
                    self.push(SimEvent::FaultExpire { fault_id: id }, exp);
                }
                Ok(FaultApplyResult {
                    id,
                    kind: "partition",
                    link_id: None,
                    link_ids: Vec::new(),
                    port_ids: Vec::new(),
                    machine_id: None,
                    changed: true,
                    route_epoch: self.route_epoch,
                    reconverge_in_ns: None,
                })
            }
            ResolvedFault::Pause { mid } => self.apply_pause(mid, at, expires_at, source, ops),
            ResolvedFault::Crash { mid } => self.apply_crash(mid, at, expires_at, source, ops),
            ResolvedFault::Cpu { mid, quota_us, period_us } => {
                self.apply_cpu(mid, quota_us, period_us, at, expires_at, ops)
            }
            ResolvedFault::Memory { mid, limit_bytes } => {
                self.apply_memory(mid, limit_bytes, at, expires_at, ops)
            }
        }?;

        let mut data = json!({
            "id": res.id,
            "kind": res.kind,
            "source": source,
            "changed": res.changed,
            "route_epoch": res.route_epoch,
        });
        if let Some(d) = duration_ns {
            data["duration_ns"] = json!(d);
        }
        if let Some(lid) = res.link_id {
            data["link_id"] = json!(lid);
        }
        if let Some(mid) = res.machine_id {
            data["machine"] = json!(self.topo.machines[mid].name);
        }
        self.push_event("fault_applied", at, data);
        Ok(res)
    }

    fn alloc_fault_id(&mut self) -> u64 {
        let id = self.next_fault_id;
        self.next_fault_id += 1;
        id
    }

    fn resolve_fault_spec(
        &self,
        spec: &FaultSpec,
        ops: &dyn LifecycleOps,
    ) -> Result<ResolvedFault, String> {
        match spec {
            FaultSpec::Down { a, b, index } => {
                let (link_id, ports) = self.topo.resolve_link_ports(a, b, *index, LinkDir::Both)?;
                Ok(ResolvedFault::Link {
                    kind: ActiveFaultKind::Down { link_id },
                    link_id,
                    port_ids: ports,
                    flap_down: None,
                })
            }
            FaultSpec::Flap { a, b, index, up_ns, down_ns } => {
                let (link_id, ports) = self.topo.resolve_link_ports(a, b, *index, LinkDir::Both)?;
                Ok(ResolvedFault::Link {
                    kind: ActiveFaultKind::Flap {
                        link_id,
                        up_ns: *up_ns,
                        down_ns: *down_ns,
                        currently_down: true,
                        phase_seq: 0,
                    },
                    link_id,
                    port_ids: ports,
                    flap_down: Some(*down_ns),
                })
            }
            FaultSpec::Loss { a, b, index, dir, model } => {
                let (link_id, ports) = self.topo.resolve_link_ports(a, b, *index, *dir)?;
                let m = match *model {
                    LossSpec::Bernoulli { p } => LossModel::Bernoulli(p),
                    LossSpec::GilbertElliott { p_bad, p_good, loss_bad, loss_good } => {
                        LossModel::GilbertElliott { p_bad, p_good, loss_bad, loss_good }
                    }
                };
                Ok(ResolvedFault::Link {
                    kind: ActiveFaultKind::Loss { link_id, ports: ports.clone(), model: m },
                    link_id,
                    port_ids: ports,
                    flap_down: None,
                })
            }
            FaultSpec::Corrupt { a, b, index, dir, p } => {
                let (link_id, ports) = self.topo.resolve_link_ports(a, b, *index, *dir)?;
                Ok(ResolvedFault::Link {
                    kind: ActiveFaultKind::Corrupt { link_id, ports: ports.clone(), p: *p },
                    link_id,
                    port_ids: ports,
                    flap_down: None,
                })
            }
            FaultSpec::Duplicate { a, b, index, dir, p } => {
                let (link_id, ports) = self.topo.resolve_link_ports(a, b, *index, *dir)?;
                Ok(ResolvedFault::Link {
                    kind: ActiveFaultKind::Duplicate { link_id, ports: ports.clone(), p: *p },
                    link_id,
                    port_ids: ports,
                    flap_down: None,
                })
            }
            FaultSpec::Reorder { a, b, index, dir, p, delay_ns } => {
                let (link_id, ports) = self.topo.resolve_link_ports(a, b, *index, *dir)?;
                Ok(ResolvedFault::Link {
                    kind: ActiveFaultKind::Reorder {
                        link_id,
                        ports: ports.clone(),
                        p: *p,
                        delay_ns: *delay_ns,
                    },
                    link_id,
                    port_ids: ports,
                    flap_down: None,
                })
            }
            FaultSpec::Delay { a, b, index, dir, add_ns } => {
                let (link_id, ports) = self.topo.resolve_link_ports(a, b, *index, *dir)?;
                Ok(ResolvedFault::Link {
                    kind: ActiveFaultKind::Delay { link_id, ports: ports.clone(), add_ns: *add_ns },
                    link_id,
                    port_ids: ports,
                    flap_down: None,
                })
            }
            FaultSpec::Jitter { a, b, index, dir, add_ns, dist, corr } => {
                let (link_id, ports) = self.topo.resolve_link_ports(a, b, *index, *dir)?;
                Ok(ResolvedFault::Link {
                    kind: ActiveFaultKind::Jitter {
                        link_id,
                        ports: ports.clone(),
                        add_ns: *add_ns,
                        dist: *dist,
                        corr: *corr,
                    },
                    link_id,
                    port_ids: ports,
                    flap_down: None,
                })
            }
            FaultSpec::Throttle { a, b, index, dir, bw_bps } => {
                let (link_id, ports) = self.topo.resolve_link_ports(a, b, *index, *dir)?;
                Ok(ResolvedFault::Link {
                    kind: ActiveFaultKind::Throttle {
                        link_id,
                        ports: ports.clone(),
                        bw_bps: *bw_bps,
                    },
                    link_id,
                    port_ids: ports,
                    flap_down: None,
                })
            }
            FaultSpec::Mtu { a, b, index, dir, mtu } => {
                let (link_id, ports) = self.topo.resolve_link_ports(a, b, *index, *dir)?;
                Ok(ResolvedFault::Link {
                    kind: ActiveFaultKind::Mtu { link_id, ports: ports.clone(), mtu: *mtu },
                    link_id,
                    port_ids: ports,
                    flap_down: None,
                })
            }
            FaultSpec::Blackhole { a, b, index, dir } => {
                let (link_id, ports) = self.topo.resolve_link_ports(a, b, *index, *dir)?;
                Ok(ResolvedFault::Link {
                    kind: ActiveFaultKind::Blackhole { link_id, ports: ports.clone() },
                    link_id,
                    port_ids: ports,
                    flap_down: None,
                })
            }
            FaultSpec::Partition { groups } => {
                let mut map = vec![None; self.topo.machines.len()];
                for (gi, g) in groups.iter().enumerate() {
                    for name in g {
                        let &mid = self
                            .topo
                            .machine_by_name
                            .get(name)
                            .ok_or_else(|| format!("unknown machine '{name}'"))?;
                        map[mid] = Some(gi);
                    }
                }
                Ok(ResolvedFault::Partition { groups: map, group_names: groups.clone() })
            }
            FaultSpec::Isolate { machine } => {
                let &mid = self
                    .topo
                    .machine_by_name
                    .get(machine)
                    .ok_or_else(|| format!("unknown machine '{machine}'"))?;
                let link_ids = self.topo.machine_links(mid);
                if link_ids.is_empty() {
                    return Err(format!("machine '{machine}' has no link to isolate"));
                }
                let mut port_ids = Vec::with_capacity(link_ids.len() * 2);
                for &lid in &link_ids {
                    let l = &self.topo.links[lid];
                    port_ids.push(l.port_ab);
                    port_ids.push(l.port_ba);
                }
                Ok(ResolvedFault::Isolate { mid, link_ids, port_ids })
            }
            FaultSpec::Pause { machine } => {
                if !ops.has_cgroups() {
                    return Err("cgroups are disabled; pause requires cgroups".into());
                }
                let &mid = self
                    .topo
                    .machine_by_name
                    .get(machine)
                    .ok_or_else(|| format!("unknown machine '{machine}'"))?;
                Ok(ResolvedFault::Pause { mid })
            }
            FaultSpec::Crash { machine } => {
                if !ops.has_cgroups() {
                    return Err("cgroups are disabled; crash requires cgroups".into());
                }
                let &mid = self
                    .topo
                    .machine_by_name
                    .get(machine)
                    .ok_or_else(|| format!("unknown machine '{machine}'"))?;
                Ok(ResolvedFault::Crash { mid })
            }
            FaultSpec::Cpu { machine, quota_us, period_us } => {
                if !ops.has_cgroups() {
                    return Err("cgroups are disabled; fault cpu requires cgroups".into());
                }
                if !ops.cgroup_controllers().cpu {
                    return Err("cpu cgroup controller is not available".into());
                }
                let &mid = self
                    .topo
                    .machine_by_name
                    .get(machine)
                    .ok_or_else(|| format!("unknown machine '{machine}'"))?;
                Ok(ResolvedFault::Cpu { mid, quota_us: *quota_us, period_us: *period_us })
            }
            FaultSpec::Memory { machine, limit_bytes } => {
                if !ops.has_cgroups() {
                    return Err("cgroups are disabled; fault memory requires cgroups".into());
                }
                if !ops.cgroup_controllers().memory {
                    return Err("memory cgroup controller is not available".into());
                }
                let &mid = self
                    .topo
                    .machine_by_name
                    .get(machine)
                    .ok_or_else(|| format!("unknown machine '{machine}'"))?;
                Ok(ResolvedFault::Memory { mid, limit_bytes: *limit_bytes })
            }
        }
    }

    pub fn effective_cpu_max(&self, mid: usize) -> Option<(u64, u64)> {
        self.effective_cpu_max_excluding(mid, u64::MAX)
    }

    fn effective_cpu_max_excluding(&self, mid: usize, exclude_id: u64) -> Option<(u64, u64)> {
        let mut eff = self.topo.machines[mid].cpu_max;
        for f in &self.active_faults {
            if f.id == exclude_id {
                continue;
            }
            if let ActiveFaultKind::Cpu { mid: m, quota_us, period_us } = f.kind {
                if m == mid {
                    eff = Some(match eff {
                        Some((q, p)) if q <= quota_us => (q, p),
                        _ => (quota_us, period_us),
                    });
                }
            }
        }
        eff
    }

    pub fn effective_memory_max(&self, mid: usize) -> Option<u64> {
        self.effective_memory_max_excluding(mid, u64::MAX)
    }

    fn effective_memory_max_excluding(&self, mid: usize, exclude_id: u64) -> Option<u64> {
        let mut eff = self.topo.machines[mid].memory_max;
        for f in &self.active_faults {
            if f.id == exclude_id {
                continue;
            }
            if let ActiveFaultKind::Memory { mid: m, limit_bytes } = f.kind {
                if m == mid {
                    eff = Some(eff.map_or(limit_bytes, |cur| cur.min(limit_bytes)));
                }
            }
        }
        eff
    }

    fn apply_cpu(
        &mut self,
        mid: usize,
        quota_us: u64,
        period_us: u64,
        at: MonoTime,
        expires_at: Option<MonoTime>,
        ops: &mut dyn LifecycleOps,
    ) -> Result<FaultApplyResult, String> {
        let name = &self.topo.machines[mid].name;
        if matches!(self.machine_state[mid], MachineState::Crashing | MachineState::Crashed) {
            return Err(format!("machine '{name}' is {}", self.machine_state[mid].as_str()));
        }
        let old_eff = self.effective_cpu_max(mid);
        let new_eff = Some(match old_eff {
            Some((q, p)) if q <= quota_us => (q, p),
            _ => (quota_us, period_us),
        });
        let epoch = self.machine_epoch[mid];
        ops.cgroup_set_cpu_max(mid, epoch, new_eff)?;
        let id = self.alloc_fault_id();
        self.active_faults.push(ActiveFault {
            id,
            kind: ActiveFaultKind::Cpu { mid, quota_us, period_us },
            created_at: at,
            expires_at,
        });
        if let Some(exp) = expires_at {
            self.push(SimEvent::FaultExpire { fault_id: id }, exp);
        }
        Ok(FaultApplyResult {
            id,
            kind: "cpu",
            link_id: None,
            link_ids: Vec::new(),
            port_ids: Vec::new(),
            machine_id: Some(mid),
            changed: new_eff != old_eff,
            route_epoch: self.route_epoch,
            reconverge_in_ns: None,
        })
    }

    fn apply_memory(
        &mut self,
        mid: usize,
        limit_bytes: u64,
        at: MonoTime,
        expires_at: Option<MonoTime>,
        ops: &mut dyn LifecycleOps,
    ) -> Result<FaultApplyResult, String> {
        let name = &self.topo.machines[mid].name;
        if matches!(self.machine_state[mid], MachineState::Crashing | MachineState::Crashed) {
            return Err(format!("machine '{name}' is {}", self.machine_state[mid].as_str()));
        }
        let old_eff = self.effective_memory_max(mid);
        let new_eff = Some(old_eff.map_or(limit_bytes, |cur| cur.min(limit_bytes)));
        let epoch = self.machine_epoch[mid];
        ops.cgroup_set_memory_max(mid, epoch, new_eff)?;
        let id = self.alloc_fault_id();
        self.active_faults.push(ActiveFault {
            id,
            kind: ActiveFaultKind::Memory { mid, limit_bytes },
            created_at: at,
            expires_at,
        });
        if let Some(exp) = expires_at {
            self.push(SimEvent::FaultExpire { fault_id: id }, exp);
        }
        Ok(FaultApplyResult {
            id,
            kind: "memory",
            link_id: None,
            link_ids: Vec::new(),
            port_ids: Vec::new(),
            machine_id: Some(mid),
            changed: new_eff != old_eff,
            route_epoch: self.route_epoch,
            reconverge_in_ns: None,
        })
    }

    fn apply_pause(
        &mut self,
        mid: usize,
        at: MonoTime,
        expires_at: Option<MonoTime>,
        source: &str,
        ops: &mut dyn LifecycleOps,
    ) -> Result<FaultApplyResult, String> {
        let name = &self.topo.machines[mid].name;
        if matches!(self.machine_state[mid], MachineState::Crashing | MachineState::Crashed) {
            return Err(format!("machine '{name}' is {}", self.machine_state[mid].as_str()));
        }
        let changed = self.machine_state[mid] == MachineState::Running;
        if changed {
            let epoch = self.machine_epoch[mid];
            ops.cgroup_write_freeze(mid, epoch, true)?;
            if let Err(_wait_err) = ops.cgroup_wait_frozen(mid, epoch, true, 5_000) {
                let _ = ops.cgroup_write_freeze(mid, epoch, false);
                let _ = ops.cgroup_wait_frozen(mid, epoch, false, 1_000);
                match ops.cgroup_read_frozen(mid, epoch) {
                    Ok(false) => {
                        return Err("pause timed out (rolled back to running)".into());
                    }
                    Ok(true) => {
                        // Re-assert freeze=1 before reconciling as Paused so kernel state
                        // cannot finish thawing asynchronously after the rollback write above.
                        if let Err(e) = ops.cgroup_write_freeze(mid, epoch, true) {
                            return Err(format!(
                                "pause timed out; rollback left cgroup frozen and re-freeze failed: {e}"
                            ));
                        }
                        let id = self.alloc_fault_id();
                        self.set_machine_state(mid, MachineState::Paused, at, source);
                        self.active_faults.push(ActiveFault {
                            id,
                            kind: ActiveFaultKind::Pause { mid },
                            created_at: at,
                            expires_at,
                        });
                        if let Some(exp) = expires_at {
                            self.push(SimEvent::FaultExpire { fault_id: id }, exp);
                        }
                        self.push_event(
                            "fault_applied",
                            at,
                            json!({
                                "id": id,
                                "kind": "pause",
                                "source": source,
                                "machine": self.topo.machines[mid].name,
                                "changed": true,
                                "reconciled": true,
                            }),
                        );
                        return Err(
                            "pause wait timed out; cgroup observed frozen (reconciled as paused)"
                                .into(),
                        );
                    }
                    Err(e) => {
                        return Err(format!("pause timed out and frozen check failed: {e}"));
                    }
                }
            }
            self.set_machine_state(mid, MachineState::Paused, at, source);
        }
        let id = self.alloc_fault_id();
        self.active_faults.push(ActiveFault {
            id,
            kind: ActiveFaultKind::Pause { mid },
            created_at: at,
            expires_at,
        });
        if let Some(exp) = expires_at {
            self.push(SimEvent::FaultExpire { fault_id: id }, exp);
        }
        Ok(FaultApplyResult {
            id,
            kind: "pause",
            link_id: None,
            link_ids: Vec::new(),
            port_ids: Vec::new(),
            machine_id: Some(mid),
            changed,
            route_epoch: self.route_epoch,
            reconverge_in_ns: None,
        })
    }

    fn apply_crash(
        &mut self,
        mid: usize,
        at: MonoTime,
        expires_at: Option<MonoTime>,
        source: &str,
        ops: &mut dyn LifecycleOps,
    ) -> Result<FaultApplyResult, String> {
        if self.machine_state[mid] == MachineState::Crashed {
            return Err(format!("machine '{}' is already crashed", self.topo.machines[mid].name));
        }
        // Step 1: Gate traffic & exec immediately before any teardown.
        if self.machine_state[mid] != MachineState::Crashing {
            let old_epoch = self.machine_epoch[mid];
            self.machine_epoch[mid] += 1;
            self.set_machine_state(mid, MachineState::Crashing, at, source);
            self.teardown_gen[mid] = Some(old_epoch);
            self.teardown_cgroup_done[mid] = false;
            let _ = ops.detach_tun(mid);
        }
        // Step 2: Kill, thaw, retire old cgroup generation (idempotent across retries).
        let old_gen = self.teardown_gen[mid].unwrap_or_else(|| self.machine_epoch[mid].saturating_sub(1));
        if !self.teardown_cgroup_done[mid] {
            ops.cgroup_kill_and_wait(mid, old_gen, 5_000)?;
            ops.cgroup_retire_gen(mid, old_gen)?;
            self.teardown_cgroup_done[mid] = true;
        }
        // Step 3: Close old tun & namespaces, then retire private dirs.
        ops.close_machine(mid);
        ops.retire_private_dirs(mid, old_gen)?;
        // Commit ONLY after Steps 1-3 all succeeded.
        self.teardown_gen[mid] = None;
        self.teardown_cgroup_done[mid] = false;
        self.remove_machine_faults(mid, true, false, at, source);
        self.set_machine_state(mid, MachineState::Crashed, at, source);
        let id = self.alloc_fault_id();
        self.active_faults.push(ActiveFault {
            id,
            kind: ActiveFaultKind::Crash { mid },
            created_at: at,
            expires_at,
        });
        if let Some(exp) = expires_at {
            self.push(SimEvent::FaultExpire { fault_id: id }, exp);
        }
        Ok(FaultApplyResult {
            id,
            kind: "crash",
            link_id: None,
            link_ids: Vec::new(),
            port_ids: Vec::new(),
            machine_id: Some(mid),
            changed: true,
            route_epoch: self.route_epoch,
            reconverge_in_ns: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn resume_with_ops(
        &mut self,
        machine: &str,
        ops: &mut dyn LifecycleOps,
    ) -> Result<bool, String> {
        self.resume_with_reason(machine, MonoTime(0), "rpc", ops)
    }

    pub(crate) fn resume_with_reason(
        &mut self,
        machine: &str,
        at: MonoTime,
        reason: &str,
        ops: &mut dyn LifecycleOps,
    ) -> Result<bool, String> {
        if !ops.has_cgroups() {
            return Err("cgroups are disabled; resume requires cgroups".into());
        }
        let &mid = self
            .topo
            .machine_by_name
            .get(machine)
            .ok_or_else(|| format!("unknown machine '{machine}'"))?;
        self.resume_mid(mid, at, reason, ops)
    }

    fn resume_mid(
        &mut self,
        mid: usize,
        at: MonoTime,
        reason: &str,
        ops: &mut dyn LifecycleOps,
    ) -> Result<bool, String> {
        let name = &self.topo.machines[mid].name;
        match self.machine_state[mid] {
            MachineState::Crashing | MachineState::Crashed => {
                Err(format!("machine '{name}' is {}", self.machine_state[mid].as_str()))
            }
            MachineState::Running => {
                self.remove_machine_faults(mid, true, false, at, reason);
                Ok(false)
            }
            MachineState::Paused => {
                let epoch = self.machine_epoch[mid];
                ops.cgroup_write_freeze(mid, epoch, false)?;
                ops.cgroup_wait_frozen(mid, epoch, false, 5_000)?;
                self.remove_machine_faults(mid, true, false, at, reason);
                self.set_machine_state(mid, MachineState::Running, at, reason);
                Ok(true)
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn restart_with_ops(
        &mut self,
        machine: &str,
        ops: &mut dyn LifecycleOps,
    ) -> Result<bool, String> {
        self.restart_with_reason(machine, MonoTime(0), "rpc", ops)
    }

    pub(crate) fn restart_with_reason(
        &mut self,
        machine: &str,
        at: MonoTime,
        reason: &str,
        ops: &mut dyn LifecycleOps,
    ) -> Result<bool, String> {
        let &mid = self
            .topo
            .machine_by_name
            .get(machine)
            .ok_or_else(|| format!("unknown machine '{machine}'"))?;
        self.restart_mid(mid, at, reason, ops)
    }

    fn prepare_machine_gen(
        &self,
        mid: usize,
        epoch: u64,
        ops: &mut dyn LifecycleOps,
    ) -> Result<(), String> {
        let mut cg_created = false;
        if ops.has_cgroups() {
            ops.cgroup_create_gen(mid, epoch)?;
            cg_created = true;
            let ctrls = ops.cgroup_controllers();
            let eff_cpu = self.effective_cpu_max(mid);
            let eff_mem = self.effective_memory_max(mid);
            let base_pids = self.topo.machines[mid].pids_max;
            let apply_res = (|| -> Result<(), String> {
                if ctrls.cpu || eff_cpu.is_some() {
                    ops.cgroup_set_cpu_max(mid, epoch, eff_cpu)?;
                }
                if ctrls.memory || eff_mem.is_some() {
                    ops.cgroup_set_memory_max(mid, epoch, eff_mem)?;
                }
                if ctrls.pids || base_pids.is_some() {
                    ops.cgroup_set_pids_max(mid, epoch, base_pids)?;
                }
                Ok(())
            })();
            if let Err(e) = apply_res {
                let _ = ops.cgroup_retire_gen(mid, epoch);
                return Err(e);
            }
        }
        if let Err(e) = ops.create_private_dirs(mid, epoch) {
            if cg_created {
                let _ = ops.cgroup_retire_gen(mid, epoch);
            }
            return Err(e);
        }
        let spec = self.topo.machines[mid].clone();
        if let Err(e) = ops.create_and_attach_machine(mid, epoch, &spec) {
            let _ = ops.retire_private_dirs(mid, epoch);
            if cg_created {
                let _ = ops.cgroup_retire_gen(mid, epoch);
            }
            return Err(e);
        }
        Ok(())
    }

    fn restart_mid(
        &mut self,
        mid: usize,
        at: MonoTime,
        reason: &str,
        ops: &mut dyn LifecycleOps,
    ) -> Result<bool, String> {
        let name = &self.topo.machines[mid].name;
        if self.machine_state[mid] != MachineState::Crashed {
            return Err(format!(
                "machine '{name}' is {}, not crashed",
                self.machine_state[mid].as_str()
            ));
        }
        let epoch = self.machine_epoch[mid];
        self.prepare_machine_gen(mid, epoch, ops)?;
        self.remove_machine_faults(mid, false, true, at, reason);
        self.set_machine_state(mid, MachineState::Running, at, reason);
        Ok(true)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn begin_crash_async(
        &mut self,
        mid: usize,
        at: MonoTime,
        source: &str,
    ) -> Result<(u64, bool), String> {
        if self.machine_state[mid] == MachineState::Crashed {
            return Err(format!(
                "machine '{}' is already crashed",
                self.topo.machines[mid].name
            ));
        }
        if self.machine_state[mid] != MachineState::Crashing {
            let old_epoch = self.machine_epoch[mid];
            self.machine_epoch[mid] += 1;
            self.set_machine_state(mid, MachineState::Crashing, at, source);
            self.teardown_gen[mid] = Some(old_epoch);
            self.teardown_cgroup_done[mid] = false;
        }
        let old_gen = self.teardown_gen[mid]
            .unwrap_or_else(|| self.machine_epoch[mid].saturating_sub(1));
        Ok((old_gen, self.teardown_cgroup_done[mid]))
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn mark_crash_cgroup_done(&mut self, mid: usize) {
        self.teardown_cgroup_done[mid] = true;
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn commit_crash_async(
        &mut self,
        mid: usize,
        at: MonoTime,
        duration_ns: Option<u64>,
        source: &str,
    ) -> FaultApplyResult {
        let expires_at = duration_ns.map(|d| MonoTime(at.0.saturating_add(d)));
        self.teardown_gen[mid] = None;
        self.teardown_cgroup_done[mid] = false;
        self.remove_machine_faults(mid, true, false, at, source);
        self.set_machine_state(mid, MachineState::Crashed, at, source);
        let id = self.alloc_fault_id();
        self.active_faults.push(ActiveFault {
            id,
            kind: ActiveFaultKind::Crash { mid },
            created_at: at,
            expires_at,
        });
        if let Some(exp) = expires_at {
            self.push(SimEvent::FaultExpire { fault_id: id }, exp);
        }
        let mut data = json!({
            "id": id,
            "kind": "crash",
            "source": source,
            "changed": true,
            "route_epoch": self.route_epoch,
            "machine": self.topo.machines[mid].name,
        });
        if let Some(d) = duration_ns {
            data["duration_ns"] = json!(d);
        }
        self.push_event("fault_applied", at, data);
        FaultApplyResult {
            id,
            kind: "crash",
            link_id: None,
            link_ids: Vec::new(),
            port_ids: Vec::new(),
            machine_id: Some(mid),
            changed: true,
            route_epoch: self.route_epoch,
            reconverge_in_ns: None,
        }
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn commit_pause_async(
        &mut self,
        mid: usize,
        at: MonoTime,
        duration_ns: Option<u64>,
        source: &str,
        changed: bool,
        reconciled: bool,
    ) -> FaultApplyResult {
        let expires_at = duration_ns.map(|d| MonoTime(at.0.saturating_add(d)));
        if changed {
            self.set_machine_state(mid, MachineState::Paused, at, source);
        }
        let id = self.alloc_fault_id();
        self.active_faults.push(ActiveFault {
            id,
            kind: ActiveFaultKind::Pause { mid },
            created_at: at,
            expires_at,
        });
        if let Some(exp) = expires_at {
            self.push(SimEvent::FaultExpire { fault_id: id }, exp);
        }
        let mut data = json!({
            "id": id,
            "kind": "pause",
            "source": source,
            "changed": changed,
            "route_epoch": self.route_epoch,
            "machine": self.topo.machines[mid].name,
        });
        if reconciled {
            data["reconciled"] = json!(true);
        }
        if let Some(d) = duration_ns {
            data["duration_ns"] = json!(d);
        }
        self.push_event("fault_applied", at, data);
        FaultApplyResult {
            id,
            kind: "pause",
            link_id: None,
            link_ids: Vec::new(),
            port_ids: Vec::new(),
            machine_id: Some(mid),
            changed,
            route_epoch: self.route_epoch,
            reconverge_in_ns: None,
        }
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn commit_resume_async(&mut self, mid: usize, at: MonoTime, reason: &str) {
        self.remove_machine_faults(mid, true, false, at, reason);
        self.set_machine_state(mid, MachineState::Running, at, reason);
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn commit_restart_async(&mut self, mid: usize, at: MonoTime, reason: &str) {
        self.remove_machine_faults(mid, false, true, at, reason);
        self.set_machine_state(mid, MachineState::Running, at, reason);
    }

    /// If `fault_id` is an active Pause or Crash fault whose expiry requires a
    /// blocking cgroup/netns operation (last Pause on a Paused machine or Crash
    /// on a Crashed machine), returns `Some((mid, is_crash))`.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn peek_blocking_expire(&self, fault_id: u64) -> Option<(usize, bool)> {
        let f = self.active_faults.iter().find(|f| f.id == fault_id)?;
        match f.kind {
            ActiveFaultKind::Pause { mid } => {
                let other_pauses = self.active_faults.iter().any(|o| {
                    o.id != fault_id && matches!(o.kind, ActiveFaultKind::Pause { mid: m } if m == mid)
                });
                if !other_pauses && self.machine_state[mid] == MachineState::Paused {
                    Some((mid, false))
                } else {
                    None
                }
            }
            ActiveFaultKind::Crash { mid } => {
                if self.machine_state[mid] == MachineState::Crashed {
                    Some((mid, true))
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn clear_expire_retry(&mut self, fault_id: u64) {
        self.fault_expiry_retries.remove(&fault_id);
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn record_expire_failure_async(&mut self, fault_id: u64, at: MonoTime, err: &str) {
        self.fault_expiry_errors += 1;
        self.handle_fault_expire_failure(fault_id, at, err);
    }

    fn remove_machine_faults(
        &mut self,
        mid: usize,
        pause: bool,
        crash: bool,
        at: MonoTime,
        reason: &str,
    ) -> Vec<u64> {
        let mut removed: Vec<(u64, &'static str)> = Vec::new();
        let mut stale = 0usize;
        self.active_faults.retain(|f| {
            let hit = match f.kind {
                ActiveFaultKind::Pause { mid: m } if pause && m == mid => true,
                ActiveFaultKind::Crash { mid: m } if crash && m == mid => true,
                _ => false,
            };
            if hit {
                removed.push((f.id, f.kind.as_str()));
                if f.expires_at.is_some() {
                    stale += 1;
                }
                false
            } else {
                true
            }
        });
        if stale > 0 {
            self.note_stale_timers(stale);
        }
        let mut ids = Vec::with_capacity(removed.len());
        for (fid, kind_str) in removed {
            self.push_event(
                "fault_cleared",
                at,
                json!({ "id": fid, "kind": kind_str, "reason": reason }),
            );
            ids.push(fid);
        }
        ids
    }

    pub(crate) fn fault_clear_with_ops(
        &mut self,
        opt_id: Option<u64>,
        at: MonoTime,
        ops: &mut dyn LifecycleOps,
    ) -> Result<FaultClearResult, String> {
        self.fault_clear_with_reason(opt_id, at, "rpc", ops)
    }

    pub(crate) fn fault_clear_with_reason(
        &mut self,
        opt_id: Option<u64>,
        at: MonoTime,
        reason: &'static str,
        ops: &mut dyn LifecycleOps,
    ) -> Result<FaultClearResult, String> {
        let mut state_changed = false;
        let mut route_changed = false;
        let mut cleared = Vec::new();
        let mut failed = Vec::new();

        match opt_id {
            Some(id) => {
                let Some(pos) = self.active_faults.iter().position(|f| f.id == id) else {
                    return Err(format!("unknown fault id {id}"));
                };
                match self.active_faults[pos].kind.clone() {
                    ActiveFaultKind::Pause { mid } => {
                        let count = self
                            .active_faults
                            .iter()
                            .filter(|f| matches!(f.kind, ActiveFaultKind::Pause { mid: m } if m == mid))
                            .count();
                        if count == 1 && self.machine_state[mid] == MachineState::Paused {
                            if !ops.has_cgroups() {
                                return Err("cgroups are disabled; cannot resume paused machine".into());
                            }
                            let epoch = self.machine_epoch[mid];
                            ops.cgroup_write_freeze(mid, epoch, false)?;
                            ops.cgroup_wait_frozen(mid, epoch, false, 5_000)?;
                            self.set_machine_state(mid, MachineState::Running, at, reason);
                            state_changed = true;
                        }
                        let removed = self.active_faults.remove(pos);
                        if removed.expires_at.is_some() {
                            self.note_stale_timers(1);
                        }
                        self.push_event(
                            "fault_cleared",
                            at,
                            json!({ "id": id, "kind": removed.kind.as_str(), "reason": reason }),
                        );
                        cleared.push(id);
                    }
                    ActiveFaultKind::Crash { mid } => {
                        let count = self
                            .active_faults
                            .iter()
                            .filter(|f| matches!(f.kind, ActiveFaultKind::Crash { mid: m } if m == mid))
                            .count();
                        if count == 1 && self.machine_state[mid] == MachineState::Crashed {
                            let epoch = self.machine_epoch[mid];
                            self.prepare_machine_gen(mid, epoch, ops)?;
                            self.set_machine_state(mid, MachineState::Running, at, reason);
                            state_changed = true;
                        }
                        let removed = self.active_faults.remove(pos);
                        if removed.expires_at.is_some() {
                            self.note_stale_timers(1);
                        }
                        self.push_event(
                            "fault_cleared",
                            at,
                            json!({ "id": id, "kind": removed.kind.as_str(), "reason": reason }),
                        );
                        cleared.push(id);
                    }
                    ActiveFaultKind::Cpu { mid, .. } => {
                        let surviving = self.effective_cpu_max_excluding(mid, id);
                        let old_eff = self.effective_cpu_max(mid);
                        if !matches!(self.machine_state[mid], MachineState::Crashing | MachineState::Crashed) {
                            let epoch = self.machine_epoch[mid];
                            ops.cgroup_set_cpu_max(mid, epoch, surviving)?;
                        }
                        let removed = self.active_faults.remove(pos);
                        if removed.expires_at.is_some() {
                            self.note_stale_timers(1);
                        }
                        state_changed |= surviving != old_eff;
                        self.push_event(
                            "fault_cleared",
                            at,
                            json!({ "id": id, "kind": removed.kind.as_str(), "reason": reason }),
                        );
                        cleared.push(id);
                    }
                    ActiveFaultKind::Memory { mid, .. } => {
                        let surviving = self.effective_memory_max_excluding(mid, id);
                        let old_eff = self.effective_memory_max(mid);
                        if !matches!(self.machine_state[mid], MachineState::Crashing | MachineState::Crashed) {
                            let epoch = self.machine_epoch[mid];
                            ops.cgroup_set_memory_max(mid, epoch, surviving)?;
                        }
                        let removed = self.active_faults.remove(pos);
                        if removed.expires_at.is_some() {
                            self.note_stale_timers(1);
                        }
                        state_changed |= surviving != old_eff;
                        self.push_event(
                            "fault_cleared",
                            at,
                            json!({ "id": id, "kind": removed.kind.as_str(), "reason": reason }),
                        );
                        cleared.push(id);
                    }
                    kind => {
                        let removed = self.active_faults.remove(pos);
                        let mut stale = 0usize;
                        if removed.expires_at.is_some() {
                            stale += 1;
                        }
                        if matches!(removed.kind, ActiveFaultKind::Flap { .. }) {
                            stale += 1;
                        }
                        if stale > 0 {
                            self.note_stale_timers(stale);
                        }
                        if matches!(kind, ActiveFaultKind::Partition { .. }) {
                            state_changed = true;
                        }
                        let ports = kind.affected_ports(&self.topo);
                        let (dc, rc) = self.recompute_ports_and_route(&ports, at);
                        route_changed = rc;
                        state_changed |= dc || rc;
                        self.push_event(
                            "fault_cleared",
                            at,
                            json!({ "id": id, "kind": removed.kind.as_str(), "reason": reason }),
                        );
                        cleared.push(id);
                    }
                }
            }
            None => {
                // Step 1: clear all link/partition faults atomically; keep lifecycle & compute faults for grouped writes.
                let mut affected_ports = Vec::new();
                let mut stale = 0usize;
                let mut pause_mids = Vec::new();
                let mut crash_mids = Vec::new();
                let mut cpu_mids = Vec::new();
                let mut mem_mids = Vec::new();
                let old = std::mem::take(&mut self.active_faults);
                let mut kept = Vec::new();
                for f in old {
                    match f.kind {
                        ActiveFaultKind::Pause { mid } => {
                            if !pause_mids.contains(&mid) {
                                pause_mids.push(mid);
                            }
                            kept.push(f);
                        }
                        ActiveFaultKind::Crash { mid } => {
                            if !crash_mids.contains(&mid) {
                                crash_mids.push(mid);
                            }
                            kept.push(f);
                        }
                        ActiveFaultKind::Cpu { mid, .. } => {
                            if !cpu_mids.contains(&mid) {
                                cpu_mids.push(mid);
                            }
                            kept.push(f);
                        }
                        ActiveFaultKind::Memory { mid, .. } => {
                            if !mem_mids.contains(&mid) {
                                mem_mids.push(mid);
                            }
                            kept.push(f);
                        }
                        ref kind => {
                            cleared.push(f.id);
                            if f.expires_at.is_some() {
                                stale += 1;
                            }
                            if matches!(f.kind, ActiveFaultKind::Flap { .. }) {
                                stale += 1;
                            }
                            if matches!(kind, ActiveFaultKind::Partition { .. }) {
                                state_changed = true;
                            }
                            affected_ports.extend(kind.affected_ports(&self.topo));
                            self.push_event(
                                "fault_cleared",
                                at,
                                json!({ "id": f.id, "kind": kind.as_str(), "reason": reason }),
                            );
                        }
                    }
                }
                self.active_faults = kept;
                affected_ports.sort_unstable();
                affected_ports.dedup();
                if !affected_ports.is_empty() {
                    let (dc, rc) = self.recompute_ports_and_route(&affected_ports, at);
                    route_changed |= rc;
                    state_changed |= dc || rc;
                }

                // Step 2: clear grouped CPU and memory faults per machine before lifecycle restarts.
                for mid in cpu_mids {
                    let ids: Vec<u64> = self
                        .active_faults
                        .iter()
                        .filter_map(|f| match f.kind {
                            ActiveFaultKind::Cpu { mid: m, .. } if m == mid => Some(f.id),
                            _ => None,
                        })
                        .collect();
                    let write_res = if matches!(self.machine_state[mid], MachineState::Crashing | MachineState::Crashed) {
                        Ok(())
                    } else {
                        let epoch = self.machine_epoch[mid];
                        ops.cgroup_set_cpu_max(mid, epoch, self.topo.machines[mid].cpu_max)
                    };
                    match write_res {
                        Ok(()) => {
                            self.active_faults.retain(|f| match f.kind {
                                ActiveFaultKind::Cpu { mid: m, .. } if m == mid => {
                                    if f.expires_at.is_some() {
                                        stale += 1;
                                    }
                                    false
                                }
                                _ => true,
                            });
                            state_changed = true;
                            for &id in &ids {
                                self.push_event(
                                    "fault_cleared",
                                    at,
                                    json!({ "id": id, "kind": "cpu", "reason": reason }),
                                );
                            }
                            cleared.extend(ids);
                        }
                        Err(e) => {
                            for id in ids {
                                failed.push((id, e.clone()));
                            }
                        }
                    }
                }
                for mid in mem_mids {
                    let ids: Vec<u64> = self
                        .active_faults
                        .iter()
                        .filter_map(|f| match f.kind {
                            ActiveFaultKind::Memory { mid: m, .. } if m == mid => Some(f.id),
                            _ => None,
                        })
                        .collect();
                    let write_res = if matches!(self.machine_state[mid], MachineState::Crashing | MachineState::Crashed) {
                        Ok(())
                    } else {
                        let epoch = self.machine_epoch[mid];
                        ops.cgroup_set_memory_max(mid, epoch, self.topo.machines[mid].memory_max)
                    };
                    match write_res {
                        Ok(()) => {
                            self.active_faults.retain(|f| match f.kind {
                                ActiveFaultKind::Memory { mid: m, .. } if m == mid => {
                                    if f.expires_at.is_some() {
                                        stale += 1;
                                    }
                                    false
                                }
                                _ => true,
                            });
                            state_changed = true;
                            for &id in &ids {
                                self.push_event(
                                    "fault_cleared",
                                    at,
                                    json!({ "id": id, "kind": "memory", "reason": reason }),
                                );
                            }
                            cleared.extend(ids);
                        }
                        Err(e) => {
                            for id in ids {
                                failed.push((id, e.clone()));
                            }
                        }
                    }
                }
                if stale > 0 {
                    self.note_stale_timers(stale);
                }

                // Step 3: recover lifecycle faults, retaining any that fail.
                // Note: resume_mid / restart_mid already emit fault_cleared via remove_machine_faults.
                for mid in pause_mids {
                    let ids: Vec<u64> = self
                        .active_faults
                        .iter()
                        .filter_map(|f| match f.kind {
                            ActiveFaultKind::Pause { mid: m } if m == mid => Some(f.id),
                            _ => None,
                        })
                        .collect();
                    match self.resume_mid(mid, at, reason, ops) {
                        Ok(ch) => {
                            state_changed |= ch;
                            cleared.extend(ids);
                        }
                        Err(e) => {
                            for id in ids {
                                failed.push((id, e.clone()));
                            }
                        }
                    }
                }
                for mid in crash_mids {
                    let ids: Vec<u64> = self
                        .active_faults
                        .iter()
                        .filter_map(|f| match f.kind {
                            ActiveFaultKind::Crash { mid: m } if m == mid => Some(f.id),
                            _ => None,
                        })
                        .collect();
                    match self.restart_mid(mid, at, reason, ops) {
                        Ok(ch) => {
                            state_changed |= ch;
                            cleared.extend(ids);
                        }
                        Err(e) => {
                            for id in ids {
                                failed.push((id, e.clone()));
                            }
                        }
                    }
                }
                cleared.sort_unstable();
            }
        }

        let reconverge_in_ns = if route_changed {
            self.reconverge_deadline.map(|dl| dl.0.saturating_sub(at.0))
        } else {
            None
        };
        Ok(FaultClearResult {
            cleared,
            failed,
            changed: state_changed,
            route_epoch: self.route_epoch,
            reconverge_in_ns,
        })
    }

    pub(crate) fn scenario_run_with_ops(
        &mut self,
        events: Vec<ScenarioEvent>,
        at: MonoTime,
        ops: &dyn LifecycleOps,
    ) -> Result<(u64, usize, u64), String> {
        validate_scenario_events(&events)?;
        if self.scenario_pending + events.len() > MAX_SCENARIO_EVENTS {
            return Err(format!(
                "pending scenario events ({} + {}) exceed max {MAX_SCENARIO_EVENTS}",
                self.scenario_pending,
                events.len()
            ));
        }
        // Atomic validation of ALL targets, cgroups, and timestamps BEFORE allocating ID or mutating heap.
        for (idx, ev) in events.iter().enumerate() {
            let ev_at = at
                .0
                .checked_add(ev.at_ns)
                .ok_or_else(|| format!("event[{idx}]: timestamp overflow"))?;
            match &ev.action {
                ScenarioAction::Fault { spec, duration_ns } => {
                    if let Some(d) = duration_ns {
                        ev_at
                            .checked_add(*d)
                            .ok_or_else(|| format!("event[{idx}]: expiry timestamp overflow"))?;
                    }
                    self.resolve_fault_spec(spec, ops)
                        .map_err(|e| format!("event[{idx}]: {e}"))?;
                }
                ScenarioAction::Resume { machine } => {
                    if !ops.has_cgroups() {
                        return Err(format!("event[{idx}]: cgroups are disabled; resume requires cgroups"));
                    }
                    if !self.topo.machine_by_name.contains_key(machine) {
                        return Err(format!("event[{idx}]: unknown machine '{machine}'"));
                    }
                }
                ScenarioAction::Restart { machine } => {
                    if !self.topo.machine_by_name.contains_key(machine) {
                        return Err(format!("event[{idx}]: unknown machine '{machine}'"));
                    }
                }
                ScenarioAction::Clear {} => {}
            }
        }

        let scenario_id = self.next_scenario_id;
        self.next_scenario_id += 1;
        let count = events.len();
        let mut last_at_ns = 0u64;
        let epoch = self.scenario_epoch;
        for (step_idx, ev) in events.into_iter().enumerate() {
            last_at_ns = last_at_ns.max(ev.at_ns);
            let ev_at = MonoTime(at.0 + ev.at_ns);
            self.push(
                SimEvent::ScenarioStep { scenario_epoch: epoch, scenario_id, step_idx, action: ev.action },
                ev_at,
            );
        }
        self.scenario_pending += count;
        self.push_event(
            "scenario_started",
            at,
            json!({
                "scenario_id": scenario_id,
                "steps": count,
                "epoch": epoch,
                "last_at_ns": last_at_ns,
            }),
        );
        Ok((scenario_id, count, last_at_ns))
    }

    /// Cancel all pending scheduled scenario actions at timestamp `MonoTime(0)`.
    pub fn scenario_clear(&mut self) -> usize {
        self.scenario_clear_at(MonoTime(0))
    }

    pub fn scenario_clear_at(&mut self, at: MonoTime) -> usize {
        let cancelled = self.scenario_pending;
        self.scenario_epoch += 1;
        self.scenario_pending = 0;
        self.stale_timer_count += cancelled;
        self.compact_stale_events();
        self.push_event(
            "scenario_cleared",
            at,
            json!({
                "cancelled": cancelled,
                "epoch": self.scenario_epoch,
            }),
        );
        cancelled
    }

    fn note_stale_timers(&mut self, n: usize) {
        self.stale_timer_count += n;
        if self.stale_timer_count >= 1024 {
            self.compact_stale_events();
        }
    }

    pub fn compact_stale_events(&mut self) {
        let active_faults = &self.active_faults;
        let route_epoch = self.route_epoch;
        let scenario_epoch = self.scenario_epoch;
        let mut vec = std::mem::take(&mut self.heap).into_vec();
        vec.retain(|item| match &item.ev {
            SimEvent::Ingress { .. }
            | SimEvent::Arrive { .. }
            | SimEvent::LocalDeliver { .. }
            | SimEvent::Control(_) => true,
            SimEvent::Reconverge { route_epoch: ep } => *ep == route_epoch,
            SimEvent::ScenarioStep { scenario_epoch: ep, .. } => *ep == scenario_epoch,
            SimEvent::FaultExpire { fault_id } => active_faults.iter().any(|f| f.id == *fault_id),
            SimEvent::FlapToggle { fault_id, phase_seq } => active_faults.iter().any(|f| {
                f.id == *fault_id
                    && matches!(f.kind, ActiveFaultKind::Flap { phase_seq: s, .. } if s == *phase_seq)
            }),
        });
        self.heap = BinaryHeap::from(vec);
        self.stale_timer_count = 0;
    }

    fn apply_flap_toggle(&mut self, fault_id: u64, phase_seq: u64, at: MonoTime) {
        let Some(pos) = self.active_faults.iter().position(|f| f.id == fault_id) else {
            return;
        };
        let expires_at = self.active_faults[pos].expires_at;
        if expires_at.is_some_and(|exp| at >= exp) {
            return;
        }
        let (link_id, next_dur, next_seq) = match &mut self.active_faults[pos].kind {
            ActiveFaultKind::Flap { link_id, up_ns, down_ns, currently_down, phase_seq: cur_seq }
                if *cur_seq == phase_seq =>
            {
                *currently_down = !*currently_down;
                *cur_seq += 1;
                let dur = if *currently_down { *down_ns } else { *up_ns };
                (*link_id, dur, *cur_seq)
            }
            _ => return,
        };
        if let Some(next_at) = at.0.checked_add(next_dur).map(MonoTime) {
            if expires_at.map_or(true, |exp| next_at < exp) {
                self.push(SimEvent::FlapToggle { fault_id, phase_seq: next_seq }, next_at);
            }
        }
        let link = &self.topo.links[link_id];
        let ports = [link.port_ab, link.port_ba];
        let _ = self.recompute_ports_and_route(&ports, at);
    }

    fn recompute_ports_and_route(&mut self, pids: &[usize], at: MonoTime) -> (bool, bool) {
        let mut data_changed = false;
        let mut route_changed = false;
        for &pid in pids {
            let was_down = self.ports[pid].is_down();
            let old_cfg = self.ports[pid].cfg().clone();
            route_changed |= self.recompute_port_effective(pid, at);
            data_changed |= self.ports[pid].is_down() != was_down || *self.ports[pid].cfg() != old_cfg;
        }
        if route_changed {
            self.schedule_reconverge(at);
        }
        (data_changed, route_changed)
    }

    fn recompute_port_effective(&mut self, pid: usize, at: MonoTime) -> bool {
        let base = self.ports[pid].base_cfg().clone();
        let mut eff = base.clone();
        let mut eff_down = false;
        let mut eff_route_down = false;
        let mut throttle_min: Option<u64> = None;

        let mut bernoulli_survive = match base.loss {
            LossModel::Bernoulli(p) => 1.0 - p,
            _ => 1.0,
        };
        let mut any_loss_fault = false;
        let mut ge_model = match base.loss {
            m @ LossModel::GilbertElliott { .. } => Some(m),
            _ => None,
        };

        for f in &self.active_faults {
            match &f.kind {
                ActiveFaultKind::Down { link_id } => {
                    let link = &self.topo.links[*link_id];
                    if pid == link.port_ab || pid == link.port_ba {
                        eff_down = true;
                        eff_route_down = true;
                    }
                }
                ActiveFaultKind::Flap { link_id, currently_down, .. } => {
                    let link = &self.topo.links[*link_id];
                    if *currently_down && (pid == link.port_ab || pid == link.port_ba) {
                        eff_down = true;
                        eff_route_down = true;
                    }
                }
                ActiveFaultKind::Isolate { link_ids, .. } => {
                    if link_ids.iter().any(|&lid| {
                        let link = &self.topo.links[lid];
                        pid == link.port_ab || pid == link.port_ba
                    }) {
                        eff_down = true;
                    }
                }
                ActiveFaultKind::Delay { ports, add_ns, .. } => {
                    if ports.contains(&pid) {
                        eff.delay_ns = eff.delay_ns.saturating_add(*add_ns);
                    }
                }
                ActiveFaultKind::Jitter { ports, add_ns, dist, corr, .. } => {
                    if ports.contains(&pid) {
                        eff.jitter_mean_ns = eff.jitter_mean_ns.saturating_add(*add_ns);
                        if let Some(d) = dist {
                            eff.jitter_dist = *d;
                        }
                        if let Some(c) = corr {
                            eff.jitter_corr = *c;
                        }
                    }
                }
                ActiveFaultKind::Throttle { ports, bw_bps, .. } => {
                    if ports.contains(&pid) {
                        throttle_min = Some(throttle_min.map_or(*bw_bps, |m| m.min(*bw_bps)));
                    }
                }
                ActiveFaultKind::Mtu { ports, mtu, .. } => {
                    if ports.contains(&pid) {
                        eff.mtu = eff.mtu.min(*mtu);
                    }
                }
                ActiveFaultKind::Blackhole { ports, .. } => {
                    if ports.contains(&pid) {
                        eff.blackhole = true;
                    }
                }
                ActiveFaultKind::Loss { ports, model, .. } => {
                    if ports.contains(&pid) {
                        match *model {
                            LossModel::None => {}
                            LossModel::Bernoulli(p) => {
                                any_loss_fault = true;
                                bernoulli_survive *= 1.0 - p;
                            }
                            m @ LossModel::GilbertElliott { .. } => {
                                any_loss_fault = true;
                                ge_model = Some(m);
                            }
                        }
                    }
                }
                ActiveFaultKind::Corrupt { ports, p, .. } => {
                    if ports.contains(&pid) {
                        eff.corrupt_p = 1.0 - (1.0 - eff.corrupt_p) * (1.0 - p);
                    }
                }
                ActiveFaultKind::Duplicate { ports, p, .. } => {
                    if ports.contains(&pid) {
                        eff.duplicate_p = 1.0 - (1.0 - eff.duplicate_p) * (1.0 - p);
                    }
                }
                ActiveFaultKind::Reorder { ports, p, delay_ns, .. } => {
                    if ports.contains(&pid) {
                        eff.reorder_p = 1.0 - (1.0 - eff.reorder_p) * (1.0 - p);
                        eff.reorder_delay_ns = eff.reorder_delay_ns.max(*delay_ns);
                    }
                }
                ActiveFaultKind::Partition { .. }
                | ActiveFaultKind::Pause { .. }
                | ActiveFaultKind::Crash { .. }
                | ActiveFaultKind::Cpu { .. }
                | ActiveFaultKind::Memory { .. } => {}
            }
        }

        if let Some(bw) = throttle_min {
            eff.bw_bps = Some(bw);
        }

        eff.loss = if !any_loss_fault {
            base.loss
        } else if let Some(LossModel::GilbertElliott { p_bad, p_good, loss_bad, loss_good }) =
            ge_model
        {
            LossModel::GilbertElliott {
                p_bad,
                p_good,
                loss_bad: 1.0 - (1.0 - loss_bad) * bernoulli_survive,
                loss_good: 1.0 - (1.0 - loss_good) * bernoulli_survive,
            }
        } else if bernoulli_survive < 1.0 {
            LossModel::Bernoulli(1.0 - bernoulli_survive)
        } else {
            LossModel::None
        };

        self.ports[pid].apply_effective_at(eff, eff_down, at);
        let route_changed = self.port_route_down[pid] != eff_route_down;
        self.port_route_down[pid] = eff_route_down;
        route_changed
    }

    fn schedule_reconverge(&mut self, at: MonoTime) {
        self.route_epoch += 1;
        // Bounded leading-edge reconvergence: if a reconverge timer is already pending,
        // coalesce into its existing deadline rather than postponing indefinitely so rapid
        // link flapping cannot starve route convergence for unrelated link changes.
        if self.reconverge_deadline.is_some() {
            self.reconverge_superseded += 1;
            return;
        }
        let reconv_at = MonoTime(at.0.saturating_add(self.topo.reconverge_ns));
        self.reconverge_deadline = Some(reconv_at);
        self.push(SimEvent::Reconverge { route_epoch: self.route_epoch }, reconv_at);
    }

    fn apply_reconverge(&mut self, _ev_epoch: u64, at: MonoTime) {
        self.reconverge_deadline = None;
        if self.applied_route_epoch == self.route_epoch {
            return;
        }
        self.routes = route::compute(&self.topo.nodes, &self.topo.ports, &self.dests, &self.port_route_down);
        self.applied_route_epoch = self.route_epoch;
        self.route_version += 1;
        self.reconverge_applied += 1;
        self.push_event(
            "reconverge_applied",
            at,
            json!({
                "route_epoch": self.route_epoch,
                "route_version": self.route_version,
            }),
        );
    }

    fn is_partitioned_mids(&self, src_mid: Option<usize>, dst_mid: Option<usize>) -> bool {
        let (Some(sm), Some(dm)) = (src_mid, dst_mid) else {
            return false;
        };
        if sm == dm {
            return false;
        }
        self.active_faults.iter().any(|f| {
            if let ActiveFaultKind::Partition { groups, .. } = &f.kind {
                matches!((groups[sm], groups[dm]), (Some(g1), Some(g2)) if g1 != g2)
            } else {
                false
            }
        })
    }

    fn dst_check_for(&self, dst_ip: [u8; 4]) -> Option<(usize, u64)> {
        self.topo.ip_to_machine(dst_ip).map(|dmid| {
            let epoch = if matches!(self.machine_state[dmid], MachineState::Crashing | MachineState::Crashed) {
                u64::MAX
            } else {
                self.machine_epoch[dmid]
            };
            (dmid, epoch)
        })
    }

    fn hop_check_for(&self, next_node: usize) -> Option<(usize, u64)> {
        match self.topo.nodes[next_node].kind {
            NodeKind::Machine(next_mid) => {
                let epoch = if matches!(self.machine_state[next_mid], MachineState::Crashing | MachineState::Crashed) {
                    u64::MAX
                } else {
                    self.machine_epoch[next_mid]
                };
                Some((next_mid, epoch))
            }
            NodeKind::Switch(_) | NodeKind::Gateway(_) => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push_arrive_with_dup(
        &mut self,
        node: usize,
        pid: usize,
        arrive: MonoTime,
        epoch: u64,
        pkt: Vec<u8>,
        dup: Option<(MonoTime, Vec<u8>)>,
        dst_check: Option<(usize, u64)>,
        hop_check: Option<(usize, u64)>,
    ) {
        self.push(
            SimEvent::Arrive { node, pkt, port_check: Some((pid, epoch)), dst_check, hop_check },
            arrive,
        );
        if let Some((a2, dup_pkt)) = dup {
            if self.inflight_bytes + dup_pkt.len() as u64 <= self.max_inflight_bytes
                && self.inflight_pkts < self.topo.limits.max_inflight_pkts
            {
                self.push(
                    SimEvent::Arrive {
                        node,
                        pkt: dup_pkt,
                        port_check: Some((pid, epoch)),
                        dst_check,
                        hop_check,
                    },
                    a2,
                );
            } else {
                self.ports[pid].stats.drop_overload += 1;
            }
        }
    }

    fn ingress(&mut self, mid: usize, nic_idx: usize, machine_epoch: u64, mut pkt: Vec<u8>, at: MonoTime) {
        if matches!(self.machine_state[mid], MachineState::Crashing | MachineState::Crashed)
            || self.machine_epoch[mid] != machine_epoch
        {
            self.machine_stats[mid].drop_crashed += 1;
            return;
        }
        let out_pid = self.topo.machines[mid].nics[nic_idx].out_port;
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
        let src_mid = self.topo.ip_to_machine(meta.src);
        let dst_mid = self.topo.ip_to_machine(meta.dst);
        let peer_nid = self.ports[pid].dst_node;
        let peer_mid = match self.topo.nodes[peer_nid].kind {
            NodeKind::Machine(m) => Some(m),
            NodeKind::Switch(_) | NodeKind::Gateway(_) => None,
        };
        if self.is_partitioned_mids(Some(mid), dst_mid)
            || self.is_partitioned_mids(src_mid, dst_mid)
            || self.is_partitioned_mids(Some(mid), peer_mid)
        {
            self.machine_stats[mid].drop_partition += 1;
            return;
        }
        if is_multicast(meta.dst)
            || meta.dst == [255, 255, 255, 255]
            || self.topo.broadcast_ips.contains(&meta.dst)
        {
            self.machine_stats[mid].drop_no_route += 1;
            self.ports[pid].stats.drop_no_route += 1;
            return;
        }
        let router_ip = match self.topo.nodes[peer_nid].kind {
            NodeKind::Switch(sid) => self.topo.switches[sid].infra_ip,
            NodeKind::Gateway(gwid) => {
                if self.topo.is_known_topo_ip(meta.dst) {
                    self.machine_stats[mid].drop_no_route += 1;
                    self.ports[pid].stats.drop_no_route += 1;
                    return;
                }
                self.topo.gateways[gwid].ip
            }
            NodeKind::Machine(pm) => {
                let Some(peer_nic) = self.topo.ports[pid].dst_nic else {
                    debug_assert!(false, "port {pid} to machine {pm} missing dst_nic");
                    self.machine_stats[mid].drop_no_route += 1;
                    self.ports[pid].stats.drop_no_route += 1;
                    return;
                };
                if !self.topo.machines[pm].ip_forward {
                    if !self.topo.machines[pm].nics[peer_nic].has_ip(meta.dst) {
                        self.machine_stats[mid].drop_no_route += 1;
                        self.ports[pid].stats.drop_no_route += 1;
                        return;
                    }
                    self.topo.legacy_router_ip
                } else {
                    self.topo.machines[pm].nics[peer_nic].primary_ip()
                }
            }
        };
        let dst_check = self.dst_check_for(meta.dst);
        let hop_check = self.hop_check_for(peer_nid);

        match self.ports[pid].enqueue(
            &mut pkt,
            at,
            &self.topo.broadcast_ips,
            router_ip,
            &mut self.icmp_id,
        ) {
            EnqueueOutcome::Deliver { arrive, epoch, dup } => {
                self.push_arrive_with_dup(peer_nid, pid, arrive, epoch, pkt, dup, dst_check, hop_check);
            }
            EnqueueOutcome::IcmpError(icmp) => {
                if self.inflight_bytes + icmp.len() as u64 <= self.max_inflight_bytes
                    && self.inflight_pkts < self.topo.limits.max_inflight_pkts
                {
                    self.push(
                        SimEvent::LocalDeliver {
                            src_port: pid,
                            dst_mid: mid,
                            dst_nic: nic_idx,
                            machine_epoch: self.machine_epoch[mid],
                            at,
                            pkt: icmp,
                        },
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
        dst_check: Option<(usize, u64)>,
        hop_check: Option<(usize, u64)>,
    ) -> StepOutcome<C> {
        if let Some((pid, epoch)) = port_check {
            if self.ports[pid].epoch() != epoch {
                self.ports[pid].stats.drop_down += 1;
                return StepOutcome::None;
            }
            if self.active_tap_count > 0 && !self.port_taps[pid].is_empty() {
                self.emit_pcap_tap(pid, &pkt, at);
            }
        }
        match self.topo.nodes[node].kind {
            NodeKind::Machine(mid) => {
                let crashed_or_stale = matches!(
                    self.machine_state[mid],
                    MachineState::Crashing | MachineState::Crashed
                ) || matches!(
                    hop_check,
                    Some((hmid, hepoch)) if hmid == mid && self.machine_epoch[mid] != hepoch
                ) || matches!(
                    dst_check,
                    Some((dmid, depoch))
                        if self.machine_epoch[dmid] != depoch
                            || matches!(self.machine_state[dmid], MachineState::Crashing | MachineState::Crashed)
                );
                if crashed_or_stale {
                    self.machine_stats[mid].drop_crashed += 1;
                    return StepOutcome::None;
                }
                let Ok(meta) = parse_ipv4(&pkt) else {
                    self.machine_stats[mid].drop_malformed += 1;
                    return StepOutcome::None;
                };
                let Some(nic_idx) = port_check.and_then(|(pid, _)| self.topo.ports[pid].dst_nic) else {
                    debug_assert!(false, "machine arrive missing dst_nic");
                    self.machine_stats[mid].drop_no_route += 1;
                    return StepOutcome::None;
                };
                if is_multicast(meta.dst)
                    || meta.dst == [255, 255, 255, 255]
                    || self.topo.broadcast_ips.contains(&meta.dst)
                {
                    self.machine_stats[mid].drop_no_route += 1;
                    return StepOutcome::None;
                }
                if !self.topo.machines[mid].ip_forward && !self.topo.machines[mid].nics[nic_idx].has_ip(meta.dst) {
                    self.machine_stats[mid].drop_no_route += 1;
                    return StepOutcome::None;
                }
                let src_mid = self.topo.ip_to_machine(meta.src);
                let dst_mid = self.topo.ip_to_machine(meta.dst);
                if self.is_partitioned_mids(src_mid, Some(mid))
                    || (self.topo.machines[mid].ip_forward && self.is_partitioned_mids(src_mid, dst_mid))
                {
                    self.machine_stats[mid].drop_partition += 1;
                    return StepOutcome::None;
                }
                StepOutcome::DeliverTun {
                    mid,
                    nic_idx,
                    at,
                    pkt,
                    kind: DeliverKind::Transit { port: port_check.map(|(p, _)| p) },
                }
            }
            NodeKind::Switch(sid) => {
                if let Some((pid, _)) = port_check {
                    let plen = pkt.len() as u64;
                    self.ports[pid].stats.tx_pkts += 1;
                    self.ports[pid].stats.tx_bytes += plen;
                    self.ports[pid].stats.delivered_pkts += 1;
                    self.ports[pid].stats.delivered_bytes += plen;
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

                // Partition check before transit forwarding (silent drop, zero ICMP).
                let src_mid = self.topo.ip_to_machine(meta.src);
                let dst_mid = self.topo.ip_to_machine(meta.dst);
                if self.is_partitioned_mids(src_mid, dst_mid) {
                    self.switch_stats[sid].drop_partition += 1;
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
                let mut hops = self.routes.next_hops(node, meta.dst);
                if hops.is_empty() && !self.topo.is_known_topo_ip(meta.dst) {
                    hops = self.routes.default_hops(node);
                }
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
                let hop_check = self.hop_check_for(next_node);
                self.ports[pid].stats.rx_pkts += 1;
                self.ports[pid].stats.rx_bytes += pkt.len() as u64;
                match self.ports[pid].enqueue(
                    &mut pkt,
                    at,
                    &self.topo.broadcast_ips,
                    infra_ip,
                    &mut self.icmp_id,
                ) {
                    EnqueueOutcome::Deliver { arrive, epoch, dup } => {
                        self.switch_stats[sid].fwd_pkts += 1;
                        self.push_arrive_with_dup(
                            next_node, pid, arrive, epoch, pkt, dup, dst_check, hop_check,
                        );
                    }
                    EnqueueOutcome::IcmpError(icmp) => {
                        self.route_and_enqueue_local(node, sid, icmp, at);
                    }
                    EnqueueOutcome::Drop(_) => {}
                }
                StepOutcome::None
            }
            NodeKind::Gateway(gwid) => {
                if let Some((pid, _)) = port_check {
                    let plen = pkt.len() as u64;
                    self.ports[pid].stats.tx_pkts += 1;
                    self.ports[pid].stats.tx_bytes += plen;
                    self.ports[pid].stats.delivered_pkts += 1;
                    self.ports[pid].stats.delivered_bytes += plen;
                }
                self.gateway_stats[gwid].rx_pkts += 1;
                let Ok(meta) = parse_ipv4(&pkt) else {
                    self.gateway_stats[gwid].drop_malformed += 1;
                    return StepOutcome::None;
                };
                pkt.truncate(meta.total_len);
                if checksum(&pkt[..meta.ihl]) != 0 {
                    self.gateway_stats[gwid].drop_bad_checksum += 1;
                    return StepOutcome::None;
                }
                let gw_ip = self.topo.gateways[gwid].ip;
                let orig_src = self
                    .topo
                    .ip_to_machine(meta.src)
                    .map(|m| (m, self.machine_epoch[m]));
                if meta.dst != gw_ip {
                    if self.topo.is_known_topo_ip(meta.dst)
                        || is_multicast(meta.dst)
                        || meta.dst == [255, 255, 255, 255]
                        || self.topo.broadcast_ips.contains(&meta.dst)
                    {
                        self.gateway_stats[gwid].drop_no_route += 1;
                        return StepOutcome::None;
                    }
                    if !decrement_ttl(&mut pkt) {
                        self.gateway_stats[gwid].drop_ttl += 1;
                        if let Some(icmp) = build_icmp_error(
                            &pkt,
                            11,
                            0,
                            [0; 4],
                            gw_ip,
                            &self.topo.broadcast_ips,
                            &mut self.icmp_id,
                        ) {
                            let _ = self.enqueue_gateway_reply(
                                gwid,
                                port_check.map(|(p, _)| p),
                                orig_src,
                                icmp,
                                at,
                            );
                        }
                        return StepOutcome::None;
                    }
                }
                StepOutcome::DeliverGateway {
                    gwid,
                    in_port: port_check.map(|(p, _)| p).unwrap_or(0),
                    orig_src,
                    pkt,
                }
            }
        }
    }

    pub fn enqueue_gateway_reply(
        &mut self,
        gwid: usize,
        preferred_in_port: Option<usize>,
        orig_src: Option<(usize, u64)>,
        mut pkt: Vec<u8>,
        at: MonoTime,
    ) -> Option<(usize, Vec<u8>)> {
        if let Some((mid, ep)) = orig_src {
            if matches!(
                self.machine_state[mid],
                MachineState::Crashing | MachineState::Crashed
            ) || self.machine_epoch[mid] != ep
            {
                self.gateway_stats[gwid].drop_stale_epoch += 1;
                self.machine_stats[mid].drop_crashed += 1;
                return None;
            }
        }
        let Ok(meta) = parse_ipv4(&pkt) else {
            self.gateway_stats[gwid].drop_malformed += 1;
            return None;
        };
        let gw_nid = self.gateway_nodes[gwid];
        let gw_ip = self.topo.gateways[gwid].ip;

        let preferred_out = preferred_in_port
            .and_then(|in_pid| self.reverse_ports.get(in_pid).copied())
            .filter(|&out_pid| self.ports[out_pid].src_node == gw_nid && !self.ports[out_pid].is_down());

        let out_port = if let Some(pid) = preferred_out {
            pid
        } else {
            let mut reachable_up: Option<usize> = None;
            let mut any_up: Option<usize> = None;
            for p in &self.ports {
                if p.src_node != gw_nid || p.is_down() {
                    continue;
                }
                if any_up.is_none() {
                    any_up = Some(p.port_id);
                }
                let can_reach = match self.topo.nodes[p.dst_node].kind {
                    NodeKind::Machine(m) => {
                        let via_nic = self.topo.ports[p.port_id].dst_nic;
                        let on_nic = via_nic.is_some_and(|ni| self.topo.machines[m].nics[ni].has_ip(meta.dst));
                        on_nic || (self.topo.machines[m].ip_forward && self.topo.machines[m].has_ip(meta.dst))
                    }
                    NodeKind::Switch(_) => !self.routes.next_hops(p.dst_node, meta.dst).is_empty(),
                    NodeKind::Gateway(_) => false,
                };
                if can_reach {
                    reachable_up = Some(p.port_id);
                    break;
                }
            }
            match reachable_up.or(any_up) {
                Some(pid) => pid,
                None => {
                    self.gateway_stats[gwid].drop_no_route += 1;
                    return None;
                }
            }
        };

        self.ports[out_port].stats.rx_pkts += 1;
        self.ports[out_port].stats.rx_bytes += pkt.len() as u64;
        if self.inflight_bytes + pkt.len() as u64 > self.max_inflight_bytes
            || self.inflight_pkts >= self.topo.limits.max_inflight_pkts
        {
            self.ports[out_port].stats.drop_overload += 1;
            return None;
        }

        let peer_nid = self.ports[out_port].dst_node;
        let dst_check = orig_src.or_else(|| self.dst_check_for(meta.dst));
        let hop_check = self.hop_check_for(peer_nid);
        match self.ports[out_port].enqueue(
            &mut pkt,
            at,
            &self.topo.broadcast_ips,
            gw_ip,
            &mut self.icmp_id,
        ) {
            EnqueueOutcome::Deliver { arrive, epoch, dup } => {
                self.gateway_stats[gwid].tx_pkts += 1;
                self.push_arrive_with_dup(peer_nid, out_port, arrive, epoch, pkt, dup, dst_check, hop_check);
                None
            }
            EnqueueOutcome::IcmpError(icmp) => Some((out_port, icmp)),
            EnqueueOutcome::Drop(_) => None,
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
            || self.inflight_pkts >= self.topo.limits.max_inflight_pkts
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
        let dst_check = self.dst_check_for(meta.dst);
        let hop_check = self.hop_check_for(next_node);
        self.ports[pid].stats.rx_pkts += 1;
        self.ports[pid].stats.rx_bytes += pkt.len() as u64;
        if let EnqueueOutcome::Deliver { arrive, epoch, dup } =
            self.ports[pid].enqueue(&mut pkt, at, &self.topo.broadcast_ips, infra_ip, &mut self.icmp_id)
        {
            self.push_arrive_with_dup(next_node, pid, arrive, epoch, pkt, dup, dst_check, hop_check);
        }
    }
}

enum ResolvedFault {
    Link {
        kind: ActiveFaultKind,
        link_id: usize,
        port_ids: Vec<usize>,
        flap_down: Option<u64>,
    },
    Isolate {
        mid: usize,
        link_ids: Vec<usize>,
        port_ids: Vec<usize>,
    },
    Partition {
        groups: Vec<Option<usize>>,
        group_names: Vec<Vec<String>>,
    },
    Pause {
        mid: usize,
    },
    Crash {
        mid: usize,
    },
    Cpu {
        mid: usize,
        quota_us: u64,
        period_us: u64,
    },
    Memory {
        mid: usize,
        limit_bytes: u64,
    },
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
                StepOutcome::None | StepOutcome::DeliverGateway { .. } => {}
                StepOutcome::DeliverTun { mid, nic_idx: _, at, pkt, kind } => {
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
        sim.enqueue_ingress(0, 0, make_udp([10, 0, 1, 1], [10, 0, 2, 1], 64, b"p1"), MonoTime(0));
        sim.enqueue_ingress(0, 0, make_udp([10, 0, 1, 1], [10, 0, 2, 1], 64, b"p2"), MonoTime(1_000));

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
        sim.enqueue_ingress(0, 0, make_echo([10, 0, 1, 1], [100, 64, 0, 2], 2, 7, 1), MonoTime(0));
        // 1b. Ping s1 infra IP with TTL=1 -> s1 replies locally BEFORE TTL check -> arrives at m1 with TTL=64!
        sim.enqueue_ingress(0, 0, make_echo([10, 0, 1, 1], [100, 64, 0, 1], 1, 8, 1), MonoTime(50));
        // 2. UDP to s1 infra IP -> Port Unreachable (3, 3)
        sim.enqueue_ingress(0, 0, make_udp([10, 0, 1, 1], [100, 64, 0, 1], 64, b"probe"), MonoTime(100));
        // 3. Unknown proto (47 GRE) to s1 infra IP -> Proto Unreachable (3, 2)
        let mut gre = make_udp([10, 0, 1, 1], [100, 64, 0, 1], 64, b"gre");
        gre[9] = 47;
        gre[10..12].copy_from_slice(&[0, 0]);
        let gc = checksum(&gre[..20]);
        gre[10..12].copy_from_slice(&gc.to_be_bytes());
        sim.enqueue_ingress(0, 0, gre, MonoTime(200));
        // 4. Transit with TTL=1 to m2 -> Time Exceeded (11, 0) from s1
        sim.enqueue_ingress(0, 0, make_udp([10, 0, 1, 1], [10, 0, 2, 1], 1, b"ttl"), MonoTime(300));
        // 5. Unknown destination -> Net Unreachable (3, 0) from s1
        sim.enqueue_ingress(0, 0, make_udp([10, 0, 1, 1], [10, 99, 99, 99], 64, b"noroute"), MonoTime(400));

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
        sim.enqueue_ingress(0, 0, make_udp([10, 0, 1, 1], [10, 0, 2, 1], 64, b"cut"), MonoTime(1_000));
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
        pinned_sim.enqueue_ingress(0, 0, pkt, MonoTime(0));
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
            sl_sim.enqueue_ingress(0, 0, make_tcp([10, 0, 0, 10], [10, 0, 1, 10], 55555, 8080), MonoTime(i * 10_000));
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
                sl_sim.enqueue_ingress(0, 0, f, MonoTime(0));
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
            sl_sim.enqueue_ingress(0, 0, f, MonoTime(ip_id as u64 * 10_000));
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
            pol_sim.enqueue_ingress(0, 0, make_tcp([10, 0, 0, 1], [10, 0, 1, 1], 2000 + i, 80), MonoTime(i as u64 * 1000));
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
            icmp_sim.enqueue_ingress(0, 0, make_echo([10, 0, 0, 1], [100, 64, 0, 2], 64, echo_id, 1), MonoTime(echo_id as u64 * 1000));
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
            icmp_sim.enqueue_ingress(0, 0, p, MonoTime((sport - 1000) as u64 * 1000));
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
                    corrupt_p: 0.0,
                    duplicate_p: 0.0,
                    reorder_p: 0.0,
                    reorder_delay_ns: 0,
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
                    corrupt_p: 0.0,
                    duplicate_p: 0.0,
                    reorder_p: 0.0,
                    reorder_delay_ns: 0,
                },
            ],
        );
        let mut dir_sim: Sim<()> = Sim::new(direct_topo, 64 * 1024 * 1024);
        dir_sim.enqueue_ingress(0, 0, make_udp([10, 0, 0, 1], [10, 0, 0, 2], 64, b"hi"), MonoTime(0));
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
        sim.enqueue_ingress(0, 0, make_udp_ports([10, 0, 0, 10], [10, 0, 1, 10], sp1, 9000, b"drop"), MonoTime(10_000_000));
        sim.enqueue_ingress(0, 0, make_udp_ports([10, 0, 0, 10], [10, 0, 1, 10], sp2, 9000, b"ok"), MonoTime(10_000_000));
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

        sim.enqueue_ingress(0, 0, make_udp_ports([10, 0, 0, 10], [10, 0, 1, 10], sp1, 9000, b"recov"), MonoTime(60_000_000));
        let d_recov = drain_all(&mut sim);
        assert_eq!(d_recov.len(), 1);
        assert_eq!(sim.ports[p_s1].stats.drop_down, 1);

        // Clear fault at 100ms, verify restore & ECMP return after reconverge at 150ms
        let fc = sim.fault_clear(Some(fd.id), MonoTime(100_000_000)).unwrap();
        assert!(fc.changed);
        assert_eq!(fc.route_epoch, 2);
        sim.enqueue_ingress(0, 0, make_udp_ports([10, 0, 0, 10], [10, 0, 1, 10], sp1, 9000, b"back"), MonoTime(160_000_000));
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
        sim.enqueue_ingress(0, 0, make_udp_ports([10, 0, 0, 10], [10, 0, 1, 10], sp1, 9000, b"dead"), MonoTime(400_000_000));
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
        let m0_out = sim.topo.machines[0].nics[0].out_port.unwrap();
        sim.enqueue_ingress(0, 0, make_udp_ports([10, 0, 0, 10], [10, 0, 1, 10], sp1, 9000, b"stale"), MonoTime(600_000_000));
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
                dst_check: None,
                hop_check: None,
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

    struct MockLifecycleOps {
        cgroups: bool,
        controllers: CgroupControllers,
        frozen: Vec<bool>,
        fail_wait_freeze: Option<bool>, // Some(observed_frozen_after_rollback)
        fail_thaw: bool,
        fail_kill: bool,
        fail_retire: bool,
        fail_setup: bool,
        fail_cpu_write: bool,
        fail_memory_write: bool,
        detached: Vec<usize>,
        closed: Vec<usize>,
        created_gens: Vec<(usize, u64)>,
        retired_gens: Vec<(usize, u64)>,
        cpu_writes: Vec<(usize, u64, Option<(u64, u64)>)>,
        memory_writes: Vec<(usize, u64, Option<u64>)>,
        pids_writes: Vec<(usize, u64, Option<u64>)>,
        created_priv_dirs: Vec<(usize, u64)>,
        retired_priv_dirs: Vec<(usize, u64)>,
    }

    impl MockLifecycleOps {
        fn new(n: usize) -> Self {
            MockLifecycleOps {
                cgroups: true,
                controllers: CgroupControllers { cpu: true, memory: true, pids: true },
                frozen: vec![false; n],
                fail_wait_freeze: None,
                fail_thaw: false,
                fail_kill: false,
                fail_retire: false,
                fail_setup: false,
                fail_cpu_write: false,
                fail_memory_write: false,
                detached: Vec::new(),
                closed: Vec::new(),
                created_gens: Vec::new(),
                retired_gens: Vec::new(),
                cpu_writes: Vec::new(),
                memory_writes: Vec::new(),
                pids_writes: Vec::new(),
                created_priv_dirs: Vec::new(),
                retired_priv_dirs: Vec::new(),
            }
        }
    }

    impl LifecycleOps for MockLifecycleOps {
        fn has_cgroups(&self) -> bool {
            self.cgroups
        }
        fn cgroup_controllers(&self) -> CgroupControllers {
            self.controllers
        }
        fn cgroup_write_freeze(&mut self, mid: usize, _epoch: u64, freeze: bool) -> Result<(), String> {
            if self.fail_wait_freeze.is_none() || freeze {
                self.frozen[mid] = freeze;
            }
            Ok(())
        }
        fn cgroup_wait_frozen(&mut self, mid: usize, _epoch: u64, want: bool, _timeout_ms: u64) -> Result<(), String> {
            if want {
                if let Some(obs) = self.fail_wait_freeze {
                    self.frozen[mid] = obs;
                    return Err("freeze wait timed out".into());
                }
            } else if self.fail_thaw {
                return Err("thaw failed".into());
            }
            Ok(())
        }
        fn cgroup_read_frozen(&mut self, mid: usize, _epoch: u64) -> Result<bool, String> {
            Ok(self.frozen[mid])
        }
        fn cgroup_kill_and_wait(&mut self, _mid: usize, _epoch: u64, _timeout_ms: u64) -> Result<(), String> {
            if self.fail_kill {
                return Err("kill timed out".into());
            }
            Ok(())
        }
        fn cgroup_retire_gen(&mut self, mid: usize, epoch: u64) -> Result<(), String> {
            if self.fail_retire {
                return Err("retire failed".into());
            }
            self.frozen[mid] = false;
            self.retired_gens.push((mid, epoch));
            Ok(())
        }
        fn cgroup_create_gen(&mut self, mid: usize, epoch: u64) -> Result<(), String> {
            self.created_gens.push((mid, epoch));
            Ok(())
        }
        fn cgroup_set_cpu_max(&mut self, mid: usize, epoch: u64, limit: Option<(u64, u64)>) -> Result<(), String> {
            if self.fail_cpu_write {
                return Err("cpu.max write failed".into());
            }
            self.cpu_writes.push((mid, epoch, limit));
            Ok(())
        }
        fn cgroup_set_memory_max(&mut self, mid: usize, epoch: u64, limit: Option<u64>) -> Result<(), String> {
            if self.fail_memory_write {
                return Err("memory.max write failed".into());
            }
            self.memory_writes.push((mid, epoch, limit));
            Ok(())
        }
        fn cgroup_set_pids_max(&mut self, mid: usize, epoch: u64, limit: Option<u64>) -> Result<(), String> {
            self.pids_writes.push((mid, epoch, limit));
            Ok(())
        }
        fn create_private_dirs(&mut self, mid: usize, epoch: u64) -> Result<(), String> {
            self.created_priv_dirs.push((mid, epoch));
            Ok(())
        }
        fn retire_private_dirs(&mut self, mid: usize, epoch: u64) -> Result<(), String> {
            self.retired_priv_dirs.push((mid, epoch));
            Ok(())
        }
        fn detach_tun(&mut self, mid: usize) -> Result<(), String> {
            self.detached.push(mid);
            Ok(())
        }
        fn close_machine(&mut self, mid: usize) {
            self.closed.push(mid);
        }
        fn create_and_attach_machine(&mut self, _mid: usize, _epoch: u64, _spec: &MachineSpec) -> Result<(), String> {
            if self.fail_setup {
                return Err("setup_machine failed".into());
            }
            Ok(())
        }
    }

    fn drain_with_ops(sim: &mut Sim<()>, ops: &mut dyn LifecycleOps) -> Vec<(usize, MonoTime, Vec<u8>)> {
        let mut out = Vec::new();
        while let Some(item) = sim.pop_event() {
            match sim.process_item_with_ops(item, ops) {
                StepOutcome::None | StepOutcome::DeliverGateway { .. } => {}
                StepOutcome::DeliverTun { mid, nic_idx: _, at, pkt, kind } => {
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
    fn multihop_dst_machine_epoch_blocks_pre_crash_packet_after_restart() {
        let topo = Topology::parse_str(
            "mhop.toml",
            r#"
[[node]]
name = "A"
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
[[node]]
name = "B"
kind = "machine"
ip = "10.0.2.1/24"
[[link]]
between = ["A", "s1"]
bandwidth = "0"
latency = "1ms"
[[link]]
between = ["s1", "s2"]
bandwidth = "0"
latency = "1ms"
[[link]]
between = ["s2", "B"]
bandwidth = "0"
latency = "1ms"
"#,
        )
        .unwrap();

        let mut sim: Sim<()> = Sim::new(topo, 64 * 1024 * 1024);
        let b_mid = sim.topo.machine_by_name["B"];
        let mut ops = MockLifecycleOps::new(2);

        // Packet enters at t=0; Ingress runs at t=0 and stamps dst_check=(B, 0) on Arrive at s1 (due at 1ms).
        sim.enqueue_ingress(0, 0, make_udp([10, 0, 1, 1], [10, 0, 2, 1], 64, b"precrash"), MonoTime(0));
        let ing = sim.pop_event().unwrap();
        let _ = sim.process_item_with_ops(ing, &mut ops);
        // Crash B AND restart B at t=100us BEFORE the packet even reaches s1 (at 1ms)!
        sim.fault_apply_with_ops(FaultSpec::Crash { machine: "B".into() }, None, MonoTime(100_000), &mut ops)
            .unwrap();
        assert_eq!(sim.machine_epoch[b_mid], 1);
        sim.restart_with_ops("B", &mut ops).unwrap();
        assert_eq!(sim.machine_state[b_mid], MachineState::Running);

        // Packet arrives at restarted B with stale dst_check=(B, 0) -> dropped as drop_crashed!
        let delivered = drain_with_ops(&mut sim, &mut ops);
        assert!(delivered.is_empty());
        assert_eq!(sim.machine_stats[b_mid].drop_crashed, 1);

        // Switch-generated ICMP reply stamped at creation follows the same rule
        sim.reset_stats();
        let a_mid = sim.topo.machine_by_name["A"];
        sim.enqueue_ingress(0, 0, make_echo([10, 0, 1, 1], [100, 64, 0, 2], 64, 1, 1), MonoTime(10_000_000));
        // Step until s2 receives the echo and enqueues Echo Reply toward A (at 12ms)
        while let Some(top) = sim.heap.peek() {
            if top.at > MonoTime(12_005_000) {
                break;
            }
            let item = sim.pop_event().unwrap();
            let _ = sim.process_item_with_ops(item, &mut ops);
        }
        // Now crash & restart A before the ICMP Echo Reply arrives back at A
        sim.fault_apply_with_ops(FaultSpec::Crash { machine: "A".into() }, None, MonoTime(12_500_000), &mut ops)
            .unwrap();
        sim.restart_with_ops("A", &mut ops).unwrap();
        let delivered2 = drain_with_ops(&mut sim, &mut ops);
        assert!(delivered2.is_empty());
        assert_eq!(sim.machine_stats[a_mid].drop_crashed, 1);
    }

    #[test]
    fn duplicate_heap_overload_charges_once_and_preserves_serialization() {
        let mut topo = Topology::two_machine(
            "dup_ov".into(),
            1,
            None,
            0,
            1500,
            [
                crate::port::PortConfig {
                    mtu: 1500,
                    blackhole: false,
                    bw_bps: Some(8_000_000_000), // 1 B/ns
                    delay_ns: 0,
                    fwd_delay_ns: 0,
                    jitter_mean_ns: 0,
                    jitter_dist: crate::port::JitterDist::Exp,
                    jitter_corr: 0.0,
                    buffer_bytes: 512_000,
                    ecn_k_bytes: None,
                    framing: crate::port::Framing::None,
                    loss: crate::port::LossModel::None,
                    corrupt_p: 0.0,
                    duplicate_p: 0.0,
                    reorder_p: 0.0,
                    reorder_delay_ns: 0,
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
                    buffer_bytes: 512_000,
                    ecn_k_bytes: None,
                    framing: crate::port::Framing::None,
                    loss: crate::port::LossModel::None,
                    corrupt_p: 0.0,
                    duplicate_p: 0.0,
                    reorder_p: 0.0,
                    reorder_delay_ns: 0,
                },
            ],
        );
        topo.reconverge_ns = 0;
        let pkt = make_udp([10, 0, 0, 1], [10, 0, 0, 2], 64, b"123456789012"); // 40 bytes
        let mut sim: Sim<()> = Sim::new(topo, pkt.len() as u64); // 1 packet slot in heap!
        sim.fault_apply_with_ops(
            FaultSpec::Duplicate { a: "a".into(), b: "b".into(), index: None, dir: LinkDir::A2b, p: 1.0 },
            None,
            MonoTime(0),
            &mut NoopLifecycleOps,
        )
        .unwrap();
        sim.enqueue_ingress(0, 0, pkt, MonoTime(0));
        let delivered = drain_all(&mut sim);
        assert_eq!(delivered.len(), 1);
        assert_eq!(sim.ports[0].stats.serialized_pkts, 2);
        assert_eq!(sim.ports[0].stats.duplicated, 1);
        assert_eq!(sim.ports[0].stats.drop_overload, 1);
        assert_eq!(sim.ports[0].backlog_bytes_at(MonoTime(10)), 80);
    }

    #[test]
    fn isolate_vs_down_and_single_reconverge_per_op() {
        let topo = Topology::parse_str(
            "iso.toml",
            r#"
reconverge = "10ms"
[[spine_leaf]]
name = "dc"
spines = 2
leaves = 2
hosts_per_leaf = 1
subnet = "10.0.0.0/16"
"#,
        )
        .unwrap();
        let mut sim: Sim<()> = Sim::new(topo, 64 * 1024 * 1024);
        let h1_mid = sim.topo.machine_by_name["dc.leaf-1.host-1"];
        let h1_link = sim.topo.machines[h1_mid].nics[0].link_id.unwrap();
        let p_ab = sim.topo.links[h1_link].port_ab;
        let p_ba = sim.topo.links[h1_link].port_ba;

        // Isolate bumps 0 route_epochs
        let r_iso = sim
            .fault_apply_with_ops(
                FaultSpec::Isolate { machine: "dc.leaf-1.host-1".into() },
                None,
                MonoTime(0),
                &mut NoopLifecycleOps,
            )
            .unwrap();
        assert!(r_iso.changed);
        assert_eq!(r_iso.route_epoch, 0);
        assert_eq!(r_iso.reconverge_in_ns, None);
        assert!(sim.ports[p_ab].is_down());
        assert!(sim.ports[p_ba].is_down());
        assert!(!sim.port_route_down[p_ab]);

        // Even if another link reconverges, routes to isolated host stay present in RoutingTable
        let r_up = sim.fault_down("dc.leaf-1", "dc.spine-1", None, MonoTime(1_000)).unwrap();
        assert_eq!(r_up.route_epoch, 1);
        drain_all(&mut sim);
        let l1_nid = sim.topo.node_by_name["dc.leaf-1"];
        assert!(!sim.routes.next_hops(l1_nid, sim.topo.machines[h1_mid].primary_ip()).is_empty());

        // Down + Isolate on host-1 link -> clearing Down schedules 1 Reconverge while keeping data plane down
        let r_down = sim
            .fault_down("dc.leaf-1.host-1", "dc.leaf-1", None, MonoTime(20_000_000))
            .unwrap();
        assert!(!r_down.changed); // ports already down due to isolate
        assert_eq!(r_down.route_epoch, 2); // port_route_down changed false->true
        let r_clr = sim.fault_clear(Some(r_down.id), MonoTime(21_000_000)).unwrap();
        assert!(r_clr.changed);
        assert_eq!(r_clr.route_epoch, 3);
        assert!(sim.ports[p_ab].is_down()); // Isolate still keeps data plane down
        assert!(!sim.port_route_down[p_ab]);

        // Clear all remaining faults schedules at most 1 Reconverge
        let r_all = sim.fault_clear(None, MonoTime(30_000_000)).unwrap();
        assert_eq!(r_all.route_epoch, 4);
        assert!(!sim.ports[p_ab].is_down());
    }

    #[test]
    fn flap_first_toggle_expiry_guard_and_timer_compaction() {
        let topo = Topology::two_machine(
            "flap".into(),
            1,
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
                    buffer_bytes: 512_000,
                    ecn_k_bytes: None,
                    framing: crate::port::Framing::None,
                    loss: crate::port::LossModel::None,
                    corrupt_p: 0.0,
                    duplicate_p: 0.0,
                    reorder_p: 0.0,
                    reorder_delay_ns: 0,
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
                    buffer_bytes: 512_000,
                    ecn_k_bytes: None,
                    framing: crate::port::Framing::None,
                    loss: crate::port::LossModel::None,
                    corrupt_p: 0.0,
                    duplicate_p: 0.0,
                    reorder_p: 0.0,
                    reorder_delay_ns: 0,
                },
            ],
        );
        let mut sim: Sim<()> = Sim::new(topo, 64 * 1024 * 1024);

        // down_ns >= duration pushes 0 FlapToggles (only FaultExpire + Reconverge)
        sim.fault_apply_with_ops(
            FaultSpec::Flap { a: "a".into(), b: "b".into(), index: None, up_ns: 100_000, down_ns: 500_000 },
            Some(500_000),
            MonoTime(0),
            &mut NoopLifecycleOps,
        )
        .unwrap();
        assert!(!sim.heap.iter().any(|h| matches!(h.ev, SimEvent::FlapToggle { .. })));
        drain_all(&mut sim);
        assert!(sim.active_faults.is_empty());
        assert!(!sim.ports[0].is_down());

        // Normal flap toggles up/down and expires cleanly
        sim.fault_apply_with_ops(
            FaultSpec::Flap { a: "a".into(), b: "b".into(), index: None, up_ns: 200_000, down_ns: 200_000 },
            Some(500_000),
            MonoTime(1_000_000),
            &mut NoopLifecycleOps,
        )
        .unwrap();
        assert!(sim.ports[0].is_down());
        while let Some(top) = sim.heap.peek() {
            if top.at > MonoTime(1_250_000) {
                break;
            }
            let item = sim.pop_event().unwrap();
            let _ = sim.process_item(item);
        }
        assert!(!sim.ports[0].is_down()); // toggled up at 1_200_000
        drain_all(&mut sim);
        assert!(sim.active_faults.is_empty());

        // Equal-time (at, seq) ordering between FaultExpire and ScenarioStep
        sim.fault_apply_with_ops(
            FaultSpec::Delay { a: "a".into(), b: "b".into(), index: None, dir: LinkDir::Both, add_ns: 5_000 },
            Some(1_000_000),
            MonoTime(2_000_000),
            &mut NoopLifecycleOps,
        )
        .unwrap();
        sim.scenario_run_with_ops(
            vec![ScenarioEvent {
                at_ns: 1_000_000,
                action: ScenarioAction::Fault {
                    spec: FaultSpec::Delay { a: "a".into(), b: "b".into(), index: None, dir: LinkDir::Both, add_ns: 7_000 },
                    duration_ns: None,
                },
            }],
            MonoTime(2_000_000),
            &NoopLifecycleOps,
        )
        .unwrap();
        let e1 = sim.pop_event().unwrap();
        let e2 = sim.pop_event().unwrap();
        assert_eq!(e1.at, e2.at);
        assert!(matches!(e1.ev, SimEvent::FaultExpire { .. }));
        assert!(matches!(e2.ev, SimEvent::ScenarioStep { .. }));
        let _ = sim.process_item(e1);
        let _ = sim.process_item(e2);
        assert_eq!(sim.ports[0].cfg().delay_ns, 7_000);
        sim.fault_clear(None, MonoTime(4_000_000)).unwrap();

        // Repeated 4096-event scenario run + scenario clear compacts stale heap entries cleanly
        let big_events: Vec<ScenarioEvent> = (0..MAX_SCENARIO_EVENTS)
            .map(|i| ScenarioEvent { at_ns: i as u64 * 1000, action: ScenarioAction::Clear {} })
            .collect();
        for _ in 0..5 {
            sim.scenario_run_with_ops(big_events.clone(), MonoTime(5_000_000), &NoopLifecycleOps)
                .unwrap();
            assert_eq!(sim.heap.len(), MAX_SCENARIO_EVENTS);
            assert_eq!(sim.scenario_clear(), MAX_SCENARIO_EVENTS);
            assert_eq!(sim.heap.len(), 0);
            assert_eq!(sim.stale_timer_count, 0);
        }
    }

    #[test]
    fn partition_drops_new_and_inflight_and_heals_on_expiry() {
        let topo = Topology::parse_str(
            "part.toml",
            r#"
[[node]]
name = "a"
kind = "machine"
ip = "10.0.1.1/24"
[[node]]
name = "s1"
kind = "switch"
ip = "100.64.0.1"
[[node]]
name = "b"
kind = "machine"
ip = "10.0.2.1/24"
[[link]]
between = ["a", "s1"]
bandwidth = "0"
latency = "1ms"
[[link]]
between = ["s1", "b"]
bandwidth = "0"
latency = "1ms"
"#,
        )
        .unwrap();
        let mut sim: Sim<()> = Sim::new(topo, 64 * 1024 * 1024);

        // Enqueue packet at t=0 (passes Ingress at 0, sits in heap for s1 at 1ms)
        sim.enqueue_ingress(0, 0, make_udp([10, 0, 1, 1], [10, 0, 2, 1], 64, b"inflight"), MonoTime(0));
        let ing = sim.pop_event().unwrap();
        let _ = sim.process_item(ing);

        // Apply partition at t=500us for 1ms (expires at 1.5ms)
        sim.fault_apply_with_ops(
            FaultSpec::Partition { groups: vec![vec!["a".into()], vec!["b".into()]] },
            Some(1_000_000),
            MonoTime(500_000),
            &mut NoopLifecycleOps,
        )
        .unwrap();

        // Send a new packet from a at t=600us -> dropped at ingress
        sim.enqueue_ingress(0, 0, make_udp([10, 0, 1, 1], [10, 0, 2, 1], 64, b"new"), MonoTime(600_000));
        while let Some(top) = sim.heap.peek() {
            if top.at > MonoTime(1_200_000) {
                break;
            }
            let item = sim.pop_event().unwrap();
            let _ = sim.process_item(item);
        }
        assert_eq!(sim.machine_stats[0].drop_partition, 1);
        assert_eq!(sim.switch_stats[0].drop_partition, 1);

        // Ping switch infra_ip during partition is NOT dropped by partition
        sim.enqueue_ingress(0, 0, make_echo([10, 0, 1, 1], [100, 64, 0, 1], 64, 1, 1), MonoTime(1_300_000));
        while let Some(top) = sim.heap.peek() {
            if top.at >= MonoTime(1_500_000) {
                break;
            }
            let item = sim.pop_event().unwrap();
            let _ = sim.process_item(item);
        }
        // Step FaultExpire at 1.5ms -> partition heals!
        let delivered = drain_all(&mut sim);
        assert_eq!(delivered.len(), 1); // echo reply delivered
        assert!(sim.active_faults.is_empty());

        sim.enqueue_ingress(0, 0, make_udp([10, 0, 1, 1], [10, 0, 2, 1], 64, b"healed"), MonoTime(5_000_000));
        let healed = drain_all(&mut sim);
        assert_eq!(healed.len(), 1);
    }

    #[test]
    fn lifecycle_failure_reconciliation_via_mock_ops() {
        let topo = Topology::two_machine(
            "life".into(),
            1,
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
                    buffer_bytes: 512_000,
                    ecn_k_bytes: None,
                    framing: crate::port::Framing::None,
                    loss: crate::port::LossModel::None,
                    corrupt_p: 0.0,
                    duplicate_p: 0.0,
                    reorder_p: 0.0,
                    reorder_delay_ns: 0,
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
                    buffer_bytes: 512_000,
                    ecn_k_bytes: None,
                    framing: crate::port::Framing::None,
                    loss: crate::port::LossModel::None,
                    corrupt_p: 0.0,
                    duplicate_p: 0.0,
                    reorder_p: 0.0,
                    reorder_delay_ns: 0,
                },
            ],
        );
        let mut sim: Sim<()> = Sim::new(topo, 64 * 1024 * 1024);
        let mut ops = MockLifecycleOps::new(2);

        // (a) Pause wait-timeout: observed unfrozen -> rolled back to Running
        ops.fail_wait_freeze = Some(false);
        let err = sim
            .fault_apply_with_ops(FaultSpec::Pause { machine: "a".into() }, None, MonoTime(0), &mut ops)
            .unwrap_err();
        assert!(err.contains("rolled back"), "{err}");
        assert_eq!(sim.machine_state[0], MachineState::Running);
        assert!(sim.active_faults.is_empty());

        // (a2) Pause wait-timeout: observed STILL frozen -> reconciled as Paused + Pause fault recorded
        ops.fail_wait_freeze = Some(true);
        let err = sim
            .fault_apply_with_ops(FaultSpec::Pause { machine: "a".into() }, None, MonoTime(10), &mut ops)
            .unwrap_err();
        assert!(err.contains("reconciled as paused"), "{err}");
        assert_eq!(sim.machine_state[0], MachineState::Paused);
        assert_eq!(sim.active_faults.len(), 1);
        ops.fail_wait_freeze = None;
        assert!(sim.resume_with_ops("a", &mut ops).unwrap());
        assert_eq!(sim.machine_state[0], MachineState::Running);
        assert!(sim.active_faults.is_empty());

        // (b) cgroup.kill failure leaves machine in Crashing, blocks restart, permits retry crash
        ops.fail_kill = true;
        assert!(sim.fault_apply_with_ops(FaultSpec::Crash { machine: "b".into() }, None, MonoTime(20), &mut ops).is_err());
        assert_eq!(sim.machine_state[1], MachineState::Crashing);
        assert_eq!(sim.machine_epoch[1], 1);
        assert!(sim.restart_with_ops("b", &mut ops).is_err());
        assert!(sim.active_faults.is_empty());
        // Retry crash succeeds
        ops.fail_kill = false;
        sim.fault_apply_with_ops(FaultSpec::Crash { machine: "b".into() }, None, MonoTime(30), &mut ops).unwrap();
        assert_eq!(sim.machine_state[1], MachineState::Crashed);
        assert_eq!(ops.retired_gens, vec![(1, 0)]);
        assert_eq!(sim.active_faults.len(), 1);

        // (c) setup_machine failure retains Crash fault and stays Crashed
        ops.fail_setup = true;
        assert!(sim.restart_with_ops("b", &mut ops).is_err());
        assert_eq!(sim.machine_state[1], MachineState::Crashed);
        assert_eq!(sim.active_faults.len(), 1);

        // (d) clear-all partial failure clears pure faults + succeeded pause while retaining failed crash
        let f_delay = sim
            .fault_apply_with_ops(
                FaultSpec::Delay { a: "a".into(), b: "b".into(), index: None, dir: LinkDir::Both, add_ns: 1_000 },
                None,
                MonoTime(40),
                &mut ops,
            )
            .unwrap();
        let f_pause = sim
            .fault_apply_with_ops(FaultSpec::Pause { machine: "a".into() }, None, MonoTime(50), &mut ops)
            .unwrap();
        let clr = sim.fault_clear_with_ops(None, MonoTime(60), &mut ops).unwrap();
        assert!(clr.cleared.contains(&f_delay.id));
        assert!(clr.cleared.contains(&f_pause.id));
        assert_eq!(clr.failed.len(), 1);
        assert_eq!(sim.machine_state[0], MachineState::Running);
        assert_eq!(sim.machine_state[1], MachineState::Crashed);
        assert_eq!(sim.active_faults.len(), 1);
        // Retry clear-all after setup recovers
        ops.fail_setup = false;
        let clr2 = sim.fault_clear_with_ops(None, MonoTime(70), &mut ops).unwrap();
        assert!(clr2.failed.is_empty());
        assert_eq!(sim.machine_state[1], MachineState::Running);
        assert!(sim.active_faults.is_empty());
    }

    #[test]
    fn effective_config_composition_bernoulli_ge_throttle_and_restore() {
        let mut topo = Topology::two_machine(
            "comp".into(),
            1,
            None,
            0,
            1500,
            [
                crate::port::PortConfig {
                    mtu: 1500,
                    blackhole: false,
                    bw_bps: Some(100_000_000),
                    delay_ns: 1_000,
                    fwd_delay_ns: 0,
                    jitter_mean_ns: 0,
                    jitter_dist: crate::port::JitterDist::Exp,
                    jitter_corr: 0.0,
                    buffer_bytes: 512_000,
                    ecn_k_bytes: None,
                    framing: crate::port::Framing::None,
                    loss: LossModel::Bernoulli(1.0), // 100% base Bernoulli!
                    corrupt_p: 0.0,
                    duplicate_p: 0.0,
                    reorder_p: 0.0,
                    reorder_delay_ns: 0,
                },
                crate::port::PortConfig {
                    mtu: 1500,
                    blackhole: false,
                    bw_bps: Some(100_000_000),
                    delay_ns: 1_000,
                    fwd_delay_ns: 0,
                    jitter_mean_ns: 0,
                    jitter_dist: crate::port::JitterDist::Exp,
                    jitter_corr: 0.0,
                    buffer_bytes: 512_000,
                    ecn_k_bytes: None,
                    framing: crate::port::Framing::None,
                    loss: LossModel::None,
                    corrupt_p: 0.0,
                    duplicate_p: 0.0,
                    reorder_p: 0.0,
                    reorder_delay_ns: 0,
                },
            ],
        );
        topo.reconverge_ns = 0;
        let mut sim: Sim<()> = Sim::new(topo, 64 * 1024 * 1024);

        // 0% GE fault added on top of 100% base Bernoulli MUST still drop everything!
        let f_ge = sim
            .fault_apply_with_ops(
                FaultSpec::Loss {
                    a: "a".into(),
                    b: "b".into(),
                    index: None,
                    dir: LinkDir::A2b,
                    model: LossSpec::GilbertElliott {
                        p_bad: 0.1,
                        p_good: 0.5,
                        loss_bad: 0.0,
                        loss_good: 0.0,
                    },
                },
                None,
                MonoTime(0),
                &mut NoopLifecycleOps,
            )
            .unwrap();
        assert_eq!(
            sim.ports[0].cfg().loss,
            LossModel::GilbertElliott { p_bad: 0.1, p_good: 0.5, loss_bad: 1.0, loss_good: 1.0 }
        );

        // Throttle above base rate (200Mbps > 100Mbps) overrides base rate; lower throttle wins
        let f_t1 = sim
            .fault_apply_with_ops(
                FaultSpec::Throttle { a: "a".into(), b: "b".into(), index: None, dir: LinkDir::Both, bw_bps: 200_000_000 },
                None,
                MonoTime(0),
                &mut NoopLifecycleOps,
            )
            .unwrap();
        assert_eq!(sim.ports[0].cfg().bw_bps, Some(200_000_000));
        let f_t2 = sim
            .fault_apply_with_ops(
                FaultSpec::Throttle { a: "a".into(), b: "b".into(), index: None, dir: LinkDir::Both, bw_bps: 20_000_000 },
                None,
                MonoTime(0),
                &mut NoopLifecycleOps,
            )
            .unwrap();
        assert_eq!(sim.ports[0].cfg().bw_bps, Some(20_000_000));

        // Removing lower throttle restores 200Mbps; removing all restores exact base_cfg
        assert!(sim.fault_clear(Some(f_t2.id), MonoTime(10)).unwrap().changed);
        assert_eq!(sim.ports[0].cfg().bw_bps, Some(200_000_000));
        assert!(sim.fault_clear(Some(f_t1.id), MonoTime(20)).unwrap().changed);
        assert!(sim.fault_clear(Some(f_ge.id), MonoTime(30)).unwrap().changed);
        assert_eq!(sim.ports[0].cfg(), sim.ports[0].base_cfg());
        assert!(!sim.fault_clear(None, MonoTime(40)).unwrap().changed);
    }

    #[test]
    fn pcap_tap_in_arrive_captures_post_impairment_and_handles_full_closed_and_idempotent_stop() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        };
        use crate::pcap::PcapFrame;

        struct MockSink {
            frames: Arc<std::sync::Mutex<Vec<PcapFrame>>>,
            budget: Arc<AtomicUsize>,
            max_bytes: usize,
            closed: Arc<AtomicBool>,
            alloc_count: Arc<AtomicUsize>,
        }
        impl PcapSink for MockSink {
            fn try_send_slice(
                &mut self,
                ts_sec: u32,
                ts_usec: u32,
                orig_len: u32,
                payload: &[u8],
            ) -> TapSend {
                if self.closed.load(Ordering::Acquire) {
                    return TapSend::Closed;
                }
                let len = payload.len();
                let mut cur = self.budget.load(Ordering::Acquire);
                loop {
                    let Some(next) = cur.checked_add(len).filter(|&n| n <= self.max_bytes) else {
                        return TapSend::Full;
                    };
                    match self.budget.compare_exchange_weak(
                        cur,
                        next,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => break,
                        Err(actual) => cur = actual,
                    }
                }
                self.alloc_count.fetch_add(1, Ordering::Relaxed);
                self.frames.lock().unwrap().push(PcapFrame {
                    ts_sec,
                    ts_usec,
                    orig_len,
                    data: payload.to_vec(),
                });
                TapSend::Sent
            }
            fn is_closed(&self) -> bool {
                self.closed.load(Ordering::Acquire)
            }
        }

        let topo = Topology::parse_str(
            "t.toml",
            r#"
seed = 1
[profile.fast]
bandwidth = "1Gbps"
latency = "1ms"
buffer = "64KB"
ecn_k = "100B"
mtu = 1500
[[node]]
name = "a"
kind = "machine"
ip = "10.0.1.2/24"
[[node]]
name = "s1"
kind = "switch"
[[node]]
name = "b"
kind = "machine"
ip = "10.0.2.2/24"
[[link]]
between = ["a", "s1"]
profile = "fast"
[[link]]
between = ["s1", "b"]
profile = "fast"
"#,
        )
        .unwrap();
        let mut sim: Sim<()> = Sim::new(topo, 64 * 1024 * 1024);
        let a_ip = sim.topo.machines[0].primary_ip();
        let b_ip = sim.topo.machines[1].primary_ip();

        let frames_a = Arc::new(std::sync::Mutex::new(Vec::new()));
        let budget_a = Arc::new(AtomicUsize::new(0));
        let closed_a = Arc::new(AtomicBool::new(false));
        let alloc_a = Arc::new(AtomicUsize::new(0));
        let (tap_a, _, _) = sim
            .pcap_start(
                "a",
                "s1",
                None,
                65535,
                Box::new(MockSink {
                    frames: Arc::clone(&frames_a),
                    budget: Arc::clone(&budget_a),
                    max_bytes: 100_000,
                    closed: Arc::clone(&closed_a),
                    alloc_count: Arc::clone(&alloc_a),
                }),
            )
            .unwrap();

        let frames_b = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (tap_b, _, _) = sim
            .pcap_start(
                "s1",
                "b",
                None,
                65535,
                Box::new(MockSink {
                    frames: Arc::clone(&frames_b),
                    budget: Arc::new(AtomicUsize::new(0)),
                    max_bytes: 100_000,
                    closed: Arc::new(AtomicBool::new(false)),
                    alloc_count: Arc::new(AtomicUsize::new(0)),
                }),
            )
            .unwrap();

        // 1. ECN + duplicate + corrupt + reorder + TTL=1 -> captured on a->s1 (with TTL=1 before switch drop!),
        //    and switch ICMP time-exceeded does NOT trigger tap on a->s1 (it traverses s1->a!).
        let _ = sim
            .fault_apply_with_ops(
                FaultSpec::Duplicate {
                    a: "a".into(),
                    b: "s1".into(),
                    index: None,
                    dir: LinkDir::A2b,
                    p: 1.0,
                },
                None,
                MonoTime(0),
                &mut NoopLifecycleOps,
            )
            .unwrap();
        let mut p_ttl1 = make_udp(a_ip, b_ip, 1, b"ttl1");
        p_ttl1[1] = 0b0000_0010; // ECT(0)
        p_ttl1[10..12].copy_from_slice(&[0, 0]);
        let c_ttl1 = checksum(&p_ttl1[..20]);
        p_ttl1[10..12].copy_from_slice(&c_ttl1.to_be_bytes());
        sim.enqueue_ingress(0, 0, p_ttl1, MonoTime(100));
        // Burst 2 packets so 2nd crosses ecn_k=100B
        let mut p_ok = make_udp(a_ip, b_ip, 64, &[b'x'; 200]);
        p_ok[1] = 0b0000_0010;
        p_ok[10..12].copy_from_slice(&[0, 0]);
        let c_ok = checksum(&p_ok[..20]);
        p_ok[10..12].copy_from_slice(&c_ok.to_be_bytes());
        sim.enqueue_ingress(0, 0, p_ok, MonoTime(110));
        // Oversized DF packet -> LocalDeliver ICMP frag-needed at ingress (MUST NOT appear on a->s1 tap)
        let p_big = make_udp(a_ip, b_ip, 64, &[b'z'; 1600]);
        sim.enqueue_ingress(0, 0, p_big, MonoTime(120));
        let delivered = drain_all(&mut sim);
        assert!(delivered.iter().any(|(m, _, _)| *m == 0)); // LocalDeliver ICMP to a
        let cap_a = frames_a.lock().unwrap().clone();
        // 2x dup of p_ttl1 + 2x dup of p_ok = 4 frames on a->s1 (LocalDeliver ICMP excluded, ingress mtu excluded)
        assert_eq!(cap_a.len(), 4);
        assert_eq!(cap_a[0].data[8], 1); // TTL=1 captured before switch drops it
        // p_ok arrived after ecn_k > 100B -> CE bits (0b11) set
        assert_eq!(cap_a[2].data[1] & 0x03, 0x03);
        let cap_b = frames_b.lock().unwrap().clone();
        // p_ttl1 dropped at switch -> 0 frames for p_ttl1; p_ok forwarded (with dup = 2 frames) with TTL=63!
        assert_eq!(cap_b.len(), 2);
        assert_eq!(cap_b[0].data[8], 63);
        let _ = sim.fault_clear(None, MonoTime(10_000_000));

        // 2. Fragment + reorder capture on a->s1
        let _ = sim
            .fault_apply_with_ops(
                FaultSpec::Reorder {
                    a: "a".into(),
                    b: "s1".into(),
                    index: None,
                    dir: LinkDir::A2b,
                    p: 1.0,
                    delay_ns: 5_000_000,
                },
                None,
                MonoTime(20_000_000),
                &mut NoopLifecycleOps,
            )
            .unwrap();
        let mut frag1 = make_udp(a_ip, b_ip, 64, b"frag1");
        frag1[6..8].copy_from_slice(&0x2000u16.to_be_bytes()); // MF=1
        let c1 = checksum(&frag1[..20]);
        frag1[10..12].copy_from_slice(&c1.to_be_bytes());
        sim.enqueue_ingress(0, 0, frag1, MonoTime(20_000_000));
        let ing_frag = sim.pop_event().unwrap();
        sim.process_item(ing_frag);
        let _ = sim.fault_clear(None, MonoTime(20_000_100));
        let p_fast = make_udp(a_ip, b_ip, 64, b"fast");
        sim.enqueue_ingress(0, 0, p_fast, MonoTime(20_000_200));
        drain_all(&mut sim);
        let cap_a2 = frames_a.lock().unwrap().clone();
        assert_eq!(cap_a2.len(), 6);
        // p_fast (28+4=32B) arrived before delayed frag1 (28+5=33B)
        assert_eq!(cap_a2[4].orig_len, 32);
        assert_eq!(cap_a2[5].orig_len, 33);

        // 3. Stale-epoch arrival invalidated when link goes down in flight -> NOT captured
        let before_stale = frames_a.lock().unwrap().len();
        sim.enqueue_ingress(0, 0, make_udp(a_ip, b_ip, 64, b"inflight"), MonoTime(30_000_000));
        // Process Ingress only (pushes Arrive with old epoch)
        let ing = sim.pop_event().unwrap();
        sim.process_item(ing);
        sim.fault_down("a", "s1", None, MonoTime(30_000_100)).unwrap();
        drain_all(&mut sim);
        assert_eq!(frames_a.lock().unwrap().len(), before_stale);
        sim.fault_clear(None, MonoTime(40_000_000)).unwrap();

        // 4. Destination crashed after arrival across s1->b: s1->b tap STILL captures it before drop_crashed!
        let before_crash = frames_b.lock().unwrap().len();
        sim.machine_state[1] = MachineState::Crashed;
        sim.machine_epoch[1] += 1;
        sim.enqueue_ingress(0, 0, make_udp(a_ip, b_ip, 64, b"to_crashed"), MonoTime(50_000_000));
        drain_all(&mut sim);
        assert_eq!(frames_b.lock().unwrap().len(), before_crash + 1);
        sim.machine_state[1] = MachineState::Running;

        // 5. Full sink reserves 0 and allocates 0, increments pcap_dropped
        let full_alloc = Arc::new(AtomicUsize::new(0));
        let (tap_full, _, _) = sim
            .pcap_start(
                "a",
                "s1",
                None,
                65535,
                Box::new(MockSink {
                    frames: Arc::new(std::sync::Mutex::new(Vec::new())),
                    budget: Arc::new(AtomicUsize::new(0)),
                    max_bytes: 10, // smaller than any IPv4 packet
                    closed: Arc::new(AtomicBool::new(false)),
                    alloc_count: Arc::clone(&full_alloc),
                }),
            )
            .unwrap();
        let drops_before = sim.pcap_dropped;
        sim.enqueue_ingress(0, 0, make_udp(a_ip, b_ip, 64, b"drop_full"), MonoTime(60_000_000));
        drain_all(&mut sim);
        assert_eq!(full_alloc.load(Ordering::Relaxed), 0);
        assert_eq!(sim.pcap_dropped, drops_before + 1);
        sim.pcap_stop(tap_full);

        // 6. Idempotent pcap_stop + stale tap_id no-op + sweep closed taps before MAX_PCAP_TAPS
        sim.pcap_stop(tap_a);
        sim.pcap_stop(tap_a); // idempotent
        sim.pcap_stop(tap_b);
        assert_eq!(sim.active_pcap_taps(), 0);

        let mut closed_flags = Vec::new();
        for _ in 0..MAX_PCAP_TAPS {
            let cf = Arc::new(AtomicBool::new(false));
            closed_flags.push(Arc::clone(&cf));
            sim.pcap_start(
                "a",
                "s1",
                None,
                65535,
                Box::new(MockSink {
                    frames: Arc::new(std::sync::Mutex::new(Vec::new())),
                    budget: Arc::new(AtomicUsize::new(0)),
                    max_bytes: 1024,
                    closed: cf,
                    alloc_count: Arc::new(AtomicUsize::new(0)),
                }),
            )
            .unwrap();
        }
        // 17th fails while all 16 open
        assert!(
            sim.pcap_start(
                "a",
                "s1",
                None,
                65535,
                Box::new(MockSink {
                    frames: Arc::new(std::sync::Mutex::new(Vec::new())),
                    budget: Arc::new(AtomicUsize::new(0)),
                    max_bytes: 1024,
                    closed: Arc::new(AtomicBool::new(false)),
                    alloc_count: Arc::new(AtomicUsize::new(0)),
                }),
            )
            .is_err()
        );
        // Mark all 16 closed without explicit pcap_stop; 17th sweeps them first and succeeds!
        for cf in &closed_flags {
            cf.store(true, Ordering::Release);
        }
        let (tap17, _, _) = sim
            .pcap_start(
                "a",
                "s1",
                None,
                65535,
                Box::new(MockSink {
                    frames: Arc::new(std::sync::Mutex::new(Vec::new())),
                    budget: Arc::new(AtomicUsize::new(0)),
                    max_bytes: 1024,
                    closed: Arc::new(AtomicBool::new(false)),
                    alloc_count: Arc::new(AtomicUsize::new(0)),
                }),
            )
            .unwrap();
        // Stopping stale tap_a does NOT stop tap17
        sim.pcap_stop(tap_a);
        assert_eq!(sim.active_pcap_taps(), 1);
        sim.pcap_stop(tap17);
        assert_eq!(sim.active_pcap_taps(), 0);
    }

    #[test]
    fn toml_limits_enforced_in_sim() {
        let base_toml = r#"
[limits]
max_inflight_bytes = 1000000
max_inflight_pkts = 2
max_active_faults = 0
max_pcap_taps = 0

[[node]]
name = "a"
kind = "machine"
ip = "10.0.1.2/24"
[[node]]
name = "s1"
kind = "switch"
[[node]]
name = "b"
kind = "machine"
ip = "10.0.2.2/24"
[[link]]
between = ["a", "s1"]
[[link]]
between = ["s1", "b"]
"#;
        let topo = Topology::parse_str("lim.toml", base_toml).unwrap();
        // Sim::new reconciles topo.limits.max_inflight_bytes with passed argument
        let mut sim: Sim<()> = Sim::new(topo, 123_456);
        assert_eq!(sim.max_inflight_bytes, 123_456);
        assert_eq!(sim.topo.limits.max_inflight_bytes, 123_456);

        // 1. max_active_faults == 0 rejects before applying any side effects
        let err_fault = sim
            .fault_apply_with_ops(
                FaultSpec::Down { a: "a".into(), b: "s1".into(), index: None },
                None,
                MonoTime(1_000),
                &mut NoopLifecycleOps,
            )
            .unwrap_err();
        assert!(err_fault.contains("max 0"), "{err_fault}");
        assert!(sim.active_faults.is_empty());
        assert!(!sim.ports[0].is_down());

        // 2. max_pcap_taps == 0 rejects before allocating any tap
        struct RejectSink;
        impl PcapSink for RejectSink {
            fn try_send_slice(&mut self, _: u32, _: u32, _: u32, _: &[u8]) -> TapSend {
                TapSend::Sent
            }
            fn is_closed(&self) -> bool {
                false
            }
        }
        let err_pcap = sim
            .pcap_start("a", "s1", None, 65535, Box::new(RejectSink))
            .err()
            .unwrap();
        assert!(err_pcap.contains("max 0"), "{err_pcap}");
        assert_eq!(sim.active_tap_count, 0);

        // 3. max_inflight_pkts enforced at all 4 admission sites
        let a_ip = [10, 0, 1, 2];
        let b_ip = [10, 0, 2, 2];
        let s1_ip = sim.topo.switches[0].infra_ip;

        // 3a. enqueue_ingress (max_inflight_pkts = 2)
        sim.enqueue_ingress(0, 0, make_udp(a_ip, b_ip, 64, b"p1"), MonoTime(10_000));
        sim.enqueue_ingress(0, 0, make_udp(a_ip, b_ip, 64, b"p2"), MonoTime(20_000));
        sim.enqueue_ingress(0, 0, make_udp(a_ip, b_ip, 64, b"p3"), MonoTime(30_000));
        assert_eq!(sim.inflight_pkts, 2);
        assert_eq!(sim.machine_stats[0].drop_overload, 1);

        // Drain those 2
        while let Some(item) = sim.pop_event() {
            let _ = sim.process_item(item);
        }
        assert_eq!(sim.inflight_pkts, 0);

        // 3b. push_arrive_with_dup (dup branch) with max_inflight_pkts = 1 and 100% duplicate
        sim.topo.limits.max_active_faults = 4;
        sim.topo.limits.max_inflight_pkts = 1;
        sim.fault_apply_with_ops(
            FaultSpec::Duplicate { a: "a".into(), b: "s1".into(), index: None, dir: LinkDir::A2b, p: 1.0 },
            None,
            MonoTime(40_000),
            &mut NoopLifecycleOps,
        )
        .unwrap();
        let pid_a_s1 = sim.topo.machines[0].nics[0].out_port.unwrap();
        let drops_before_dup = sim.ports[pid_a_s1].stats.drop_overload;
        sim.enqueue_ingress(0, 0, make_udp(a_ip, b_ip, 64, b"dup"), MonoTime(50_000));
        let item = sim.pop_event().unwrap();
        let _ = sim.process_item(item);
        assert_eq!(sim.ports[pid_a_s1].stats.drop_overload, drops_before_dup + 1);
        while let Some(item) = sim.pop_event() {
            let _ = sim.process_item(item);
        }
        sim.fault_clear(None, MonoTime(60_000)).unwrap();

        // 3c. ingress IcmpError branch: mtu=68 on a->s1, 200B DF pkt, 1 other pkt kept inflight with limit=1
        sim.fault_apply_with_ops(
            FaultSpec::Mtu { a: "a".into(), b: "s1".into(), index: None, dir: LinkDir::A2b, mtu: 68 },
            None,
            MonoTime(70_000),
            &mut NoopLifecycleOps,
        )
        .unwrap();
        sim.topo.limits.max_inflight_pkts = 2;
        let mut df_pkt = make_udp(a_ip, b_ip, 64, &[b'x'; 200]);
        df_pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        df_pkt[10..12].fill(0);
        let c = checksum(&df_pkt[..20]);
        df_pkt[10..12].copy_from_slice(&c.to_be_bytes());
        sim.enqueue_ingress(0, 0, df_pkt, MonoTime(80_000));
        sim.enqueue_ingress(1, 0, make_udp(b_ip, a_ip, 64, b"hold"), MonoTime(90_000));
        sim.topo.limits.max_inflight_pkts = 1;
        let item_df = sim.pop_event().unwrap();
        let _ = sim.process_item(item_df);
        assert_eq!(sim.machine_stats[0].icmp_drop_overload, 1);
        while let Some(item) = sim.pop_event() {
            let _ = sim.process_item(item);
        }
        sim.fault_clear(None, MonoTime(100_000)).unwrap();

        // 3d. route_and_enqueue_local (switch ICMP echo reply) with 1 other pkt kept inflight at limit=1
        sim.topo.limits.max_inflight_pkts = 2;
        sim.enqueue_ingress(0, 0, make_echo(a_ip, s1_ip, 64, 1, 1), MonoTime(110_000));
        sim.enqueue_ingress(1, 0, make_udp(b_ip, a_ip, 64, b"hold2"), MonoTime(120_000));
        // Pop ingress of echo -> pushes Arrive at s1 at t~111_000 (inflight_pkts becomes 2 again)
        let it_in = sim.pop_event().unwrap();
        let _ = sim.process_item(it_in);
        assert_eq!(sim.inflight_pkts, 2);
        sim.topo.limits.max_inflight_pkts = 1;
        // Pop Arrive at s1 -> inflight_pkts is 1 (>= limit 1) -> icmp_drop_overload incremented!
        let it_arr = sim.pop_event().unwrap();
        let _ = sim.process_item(it_arr);
        assert_eq!(sim.switch_stats[0].icmp_drop_overload, 1);
    }

    fn drain_all_nic(sim: &mut Sim<()>) -> Vec<(usize, usize, MonoTime, Vec<u8>)> {
        drain_with_ops_nic(sim, &mut NoopLifecycleOps)
    }

    fn drain_with_ops_nic(
        sim: &mut Sim<()>,
        ops: &mut dyn LifecycleOps,
    ) -> Vec<(usize, usize, MonoTime, Vec<u8>)> {
        let mut out = Vec::new();
        while let Some(item) = sim.pop_event() {
            match sim.process_item_with_ops(item, ops) {
                StepOutcome::None | StepOutcome::DeliverGateway { .. } => {}
                StepOutcome::DeliverTun { mid, nic_idx, at, pkt, kind } => {
                    let len = pkt.len();
                    sim.record_tun_write(mid, kind, WriteOutcome::Ok(len));
                    out.push((mid, nic_idx, at, pkt));
                }
                StepOutcome::Control { .. } => {}
            }
        }
        out
    }

    #[test]
    fn strict_receiving_nic_transit_forwarding_and_pmtud() {
        // 1. Direct link a -- h:eth0 (ip_forward=false) rejects packet to h:eth1 IP
        let strict_topo = Topology::parse_str(
            "strict.toml",
            r#"
[[node]]
name = "a"
kind = "machine"
ip = "10.0.1.2/24"
[[node]]
name = "h"
kind = "machine"
ip_forward = false
  [[node.nic]]
  name = "eth0"
  ip = "10.0.1.1/24"
  [[node.nic]]
  name = "eth1"
  ip = "10.0.2.1/24"
[[link]]
between = ["a", "h:eth0"]
"#,
        )
        .unwrap();
        let mut sim_strict: Sim<()> = Sim::new(strict_topo, 64 * 1024 * 1024);
        sim_strict.enqueue_ingress(0, 0, make_udp([10, 0, 1, 2], [10, 0, 2, 1], 64, b"cross"), MonoTime(0));
        assert!(drain_all_nic(&mut sim_strict).is_empty());
        assert_eq!(sim_strict.machine_stats[0].drop_no_route, 1);
        sim_strict.enqueue_ingress(0, 0, make_udp([10, 0, 1, 2], [10, 0, 1, 1], 64, b"ok"), MonoTime(1_000));
        let ok = drain_all_nic(&mut sim_strict);
        assert_eq!(ok.len(), 1);
        assert_eq!((ok[0].0, ok[0].1), (1, 0));

        // 2. Direct router a -- fw -- b with PMTUD on a -- fw:eth0 returning ICMP Frag Needed
        //    from fw:eth0 primary IP to a's exact sending NIC
        let dir_fw = Topology::parse_str(
            "dir_fw.toml",
            r#"
[[node]]
name = "a"
kind = "machine"
  [[node.nic]]
  name = "eth0"
  ip = "10.0.1.2/24"
  [[node.nic]]
  name = "mgmt"
  ip = "10.0.99.2/24"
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
between = ["a:eth0", "fw:eth0"]
mtu = 1200
[[link]]
between = ["fw:eth1", "b"]
mtu = 1500
"#,
        )
        .unwrap();
        let mut sim_fw: Sim<()> = Sim::new(dir_fw, 64 * 1024 * 1024);
        // Oversized DF packet from a:eth0 (nic 0) toward b -> ICMP Frag Needed from 10.0.1.1 back to (a, nic 0)
        let mut big = make_udp([10, 0, 1, 2], [10, 0, 2, 2], 64, &[b'z'; 1300]);
        big[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        big[10..12].fill(0);
        let c = checksum(&big[..20]);
        big[10..12].copy_from_slice(&c.to_be_bytes());
        sim_fw.enqueue_ingress(0, 0, big, MonoTime(0));
        let icmp = drain_all_nic(&mut sim_fw);
        assert_eq!(icmp.len(), 1);
        assert_eq!((icmp[0].0, icmp[0].1), (0, 0));
        assert_eq!((icmp[0].3[20], icmp[0].3[21]), (3, 4));
        assert_eq!(&icmp[0].3[12..16], &[10, 0, 1, 1]);

        // Normal transit a -> fw:eth0, then reinjected out fw:eth1 -> b
        sim_fw.enqueue_ingress(0, 0, make_udp([10, 0, 1, 2], [10, 0, 2, 2], 64, b"fwd1"), MonoTime(10_000));
        let hop1 = drain_all_nic(&mut sim_fw);
        assert_eq!(hop1.len(), 1);
        assert_eq!((hop1[0].0, hop1[0].1), (1, 0)); // Delivered to fw:eth0
        sim_fw.enqueue_ingress(1, 1, hop1[0].3.clone(), MonoTime(11_000));
        let hop2 = drain_all_nic(&mut sim_fw);
        assert_eq!(hop2.len(), 1);
        assert_eq!((hop2[0].0, hop2[0].1), (2, 0)); // Delivered to b

        // 3. Switch-backed forwarding: a -- sw1 -- fw -- sw2 -- b
        let sw_fw = Topology::parse_str(
            "sw_fw.toml",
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
[[link]]
between = ["a", "sw1"]
[[link]]
between = ["sw1", "fw:eth0"]
[[link]]
between = ["fw:eth1", "sw2"]
[[link]]
between = ["sw2", "b"]
"#,
        )
        .unwrap();
        let mut sim_sw: Sim<()> = Sim::new(sw_fw, 64 * 1024 * 1024);
        // Packet from a addressed to fw:eth1 (10.0.2.1) enters sw1->fw:eth0 (nic 0),
        // delivered to fw:eth0 because fw has ip_forward = true.
        sim_sw.enqueue_ingress(0, 0, make_udp([10, 0, 1, 2], [10, 0, 2, 1], 64, b"to_fw"), MonoTime(0));
        let to_fw = drain_all_nic(&mut sim_sw);
        assert_eq!(to_fw.len(), 1);
        assert_eq!((to_fw[0].0, to_fw[0].1), (1, 0));
    }

    #[test]
    fn per_hop_epoch_and_adjacent_router_partition() {
        // Topology: a -- r1 -- r2 -- b (all forwarding routers for r1, r2)
        let topo = Topology::parse_str(
            "chain.toml",
            r#"
[[node]]
name = "a"
kind = "machine"
ip = "10.0.1.2/24"
[[node]]
name = "r1"
kind = "machine"
ip_forward = true
  [[node.nic]]
  name = "eth0"
  ip = "10.0.1.1/24"
  [[node.nic]]
  name = "eth1"
  ip = "10.0.12.1/24"
[[node]]
name = "r2"
kind = "machine"
ip_forward = true
  [[node.nic]]
  name = "eth0"
  ip = "10.0.12.2/24"
  [[node.nic]]
  name = "eth1"
  ip = "10.0.2.1/24"
[[node]]
name = "b"
kind = "machine"
ip = "10.0.2.2/24"
[[link]]
between = ["a", "r1:eth0"]
bandwidth = "0"
latency = "1ms"
[[link]]
between = ["r1:eth1", "r2:eth0"]
bandwidth = "0"
latency = "1ms"
[[link]]
between = ["r2:eth1", "b"]
bandwidth = "0"
latency = "1ms"
"#,
        )
        .unwrap();

        let mut sim: Sim<()> = Sim::new(topo, 64 * 1024 * 1024);
        let mut ops = MockLifecycleOps::new(4);
        let r1_mid = sim.topo.machine_by_name["r1"];
        let b_mid = sim.topo.machine_by_name["b"];

        // 1. Destination b crashes & restarts while packet is traveling a -> r1
        sim.enqueue_ingress(0, 0, make_udp([10, 0, 1, 2], [10, 0, 2, 2], 64, b"dst_rst"), MonoTime(0));
        let ing = sim.pop_event().unwrap();
        let _ = sim.process_item_with_ops(ing, &mut ops);
        sim.fault_apply_with_ops(FaultSpec::Crash { machine: "b".into() }, None, MonoTime(100_000), &mut ops)
            .unwrap();
        sim.restart_with_ops("b", &mut ops).unwrap();
        let del1 = drain_with_ops_nic(&mut sim, &mut ops);
        assert!(del1.is_empty());
        assert_eq!(sim.machine_stats[r1_mid].drop_crashed, 1);

        // 2. Router r1 crashes & restarts: packets sent BEFORE crash AND DURING outage are both dropped!
        sim.reset_stats();
        sim.enqueue_ingress(0, 0, make_udp([10, 0, 1, 2], [10, 0, 2, 2], 64, b"pre_r1"), MonoTime(10_000_000));
        let ing_pre = sim.pop_event().unwrap();
        let _ = sim.process_item_with_ops(ing_pre, &mut ops);

        sim.fault_apply_with_ops(FaultSpec::Crash { machine: "r1".into() }, None, MonoTime(10_100_000), &mut ops)
            .unwrap();
        // Send another packet WHILE r1 is crashed (arrives after r1 restarts at 10.2ms!)
        sim.enqueue_ingress(0, 0, make_udp([10, 0, 1, 2], [10, 0, 2, 2], 64, b"during_r1"), MonoTime(10_150_000));
        let ing_dur = sim.pop_event().unwrap();
        let _ = sim.process_item_with_ops(ing_dur, &mut ops);

        sim.restart_with_ops("r1", &mut ops).unwrap();
        let del2 = drain_with_ops_nic(&mut sim, &mut ops);
        assert!(del2.is_empty());
        assert_eq!(sim.machine_stats[r1_mid].drop_crashed, 2);

        // 3. Adjacent-router partition [r1] [r2] cuts r1:eth1 -> r2:eth0
        sim.reset_stats();
        sim.fault_apply_with_ops(
            FaultSpec::Partition { groups: vec![vec!["r1".into()], vec!["r2".into()]] },
            None,
            MonoTime(20_000_000),
            &mut ops,
        )
        .unwrap();
        sim.enqueue_ingress(r1_mid, 1, make_udp([10, 0, 1, 2], [10, 0, 2, 2], 64, b"part"), MonoTime(20_001_000));
        assert!(drain_with_ops_nic(&mut sim, &mut ops).is_empty());
        assert_eq!(sim.machine_stats[r1_mid].drop_partition, 1);
        let _ = b_mid;
    }

    #[test]
    fn router_isolate_vs_down_and_overlapping_clear_orders() {
        // Alternate-path topology: sw1 --(100)-- fw:eth0, sw1 --(1)-- sw2 --(1)-- fw:eth1, plus a -- sw1
        let topo_str = r#"
reconverge = "10ms"
[[node]]
name = "a"
kind = "machine"
ip = "10.0.3.2/24"
[[node]]
name = "sw1"
kind = "switch"
[[node]]
name = "sw2"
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
[[link]]
between = ["a", "sw1"]
[[link]]
between = ["sw1", "fw:eth0"]
cost = 100
[[link]]
between = ["sw1", "sw2"]
cost = 1
[[link]]
between = ["sw2", "fw:eth1"]
cost = 1
"#;
        let topo1 = Topology::parse_str("iso_fw.toml", topo_str).unwrap();
        let mut sim1: Sim<()> = Sim::new(topo1, 64 * 1024 * 1024);
        let fw_mid = sim1.topo.machine_by_name["fw"];
        let fw_links = sim1.topo.machine_links(fw_mid);
        assert_eq!(fw_links.len(), 2);

        // 1. fault isolate fw cuts ALL links of fw WITHOUT reconverging routes
        let r_iso = sim1
            .fault_apply_with_ops(
                FaultSpec::Isolate { machine: "fw".into() },
                None,
                MonoTime(0),
                &mut NoopLifecycleOps,
            )
            .unwrap();
        assert_eq!(r_iso.link_ids, fw_links);
        assert_eq!(r_iso.route_epoch, 0);
        assert_eq!(r_iso.reconverge_in_ns, None);
        for &lid in &fw_links {
            let l = &sim1.topo.links[lid];
            assert!(sim1.ports[l.port_ab].is_down());
            assert!(sim1.ports[l.port_ba].is_down());
            assert!(!sim1.port_route_down[l.port_ab]);
        }

        // 2. Overlapping down on sw2 <-> fw:eth1 + isolate fw:
        //    Clear order A: clear down first, then clear isolate
        let r_down = sim1.fault_down("sw2", "fw:eth1", None, MonoTime(1_000_000)).unwrap();
        assert_eq!(r_down.route_epoch, 1);
        let sw1_nid = sim1.topo.node_by_name["sw1"];
        let sw1_to_fw = sim1.topo.ports.iter().position(|p| p.name == "sw1->fw").unwrap();
        drain_all_nic(&mut sim1);
        // Route reconverged to sw1->fw (via eth0) even though isolate keeps dataplane down!
        assert_eq!(sim1.routes.next_hops(sw1_nid, [10, 0, 2, 1]), &[sw1_to_fw]);

        let clr_down = sim1.fault_clear(Some(r_down.id), MonoTime(20_000_000)).unwrap();
        assert_eq!(clr_down.route_epoch, 2);
        drain_all_nic(&mut sim1);
        // Isolate still holds both fw links down in dataplane
        for &lid in &fw_links {
            assert!(sim1.ports[sim1.topo.links[lid].port_ab].is_down());
        }
        let clr_iso = sim1.fault_clear(Some(r_iso.id), MonoTime(40_000_000)).unwrap();
        assert!(clr_iso.changed);
        for &lid in &fw_links {
            assert!(!sim1.ports[sim1.topo.links[lid].port_ab].is_down());
        }

        // 3. Clear order B: clear isolate first, then clear down
        let topo2 = Topology::parse_str("iso_fw2.toml", topo_str).unwrap();
        let mut sim2: Sim<()> = Sim::new(topo2, 64 * 1024 * 1024);
        let iso2 = sim2
            .fault_apply_with_ops(
                FaultSpec::Isolate { machine: "fw".into() },
                None,
                MonoTime(0),
                &mut NoopLifecycleOps,
            )
            .unwrap();
        let down2 = sim2.fault_down("sw2", "fw:eth1", None, MonoTime(1_000_000)).unwrap();
        let clr_iso2 = sim2.fault_clear(Some(iso2.id), MonoTime(2_000_000)).unwrap();
        assert!(clr_iso2.changed); // sw1<->fw:eth0 came back up
        let l_eth0 = sim2.topo.resolve_link("sw1", "fw:eth0", None).unwrap();
        let l_eth1 = sim2.topo.resolve_link("sw2", "fw:eth1", None).unwrap();
        assert!(!sim2.ports[sim2.topo.links[l_eth0].port_ab].is_down());
        assert!(sim2.ports[sim2.topo.links[l_eth1].port_ab].is_down()); // down2 still keeps eth1 down
        let clr_down2 = sim2.fault_clear(Some(down2.id), MonoTime(3_000_000)).unwrap();
        assert!(clr_down2.changed);
        assert!(!sim2.ports[sim2.topo.links[l_eth1].port_ab].is_down());
    }

    #[test]
    fn cpu_memory_faults_composition_crash_reapply_and_clear_all() {
        let topo = Topology::parse_str(
            "compute_faults.toml",
            r#"
private_dirs = true
[[node]]
name = "a"
kind = "machine"
ip = "10.0.0.1/24"
cpu = "50%"
memory = "64MiB"
pids = 8
[[node]]
name = "b"
kind = "machine"
ip = "10.0.0.2/24"
[[link]]
between = ["a", "b"]
"#,
        )
        .unwrap();
        let mut sim: Sim<()> = Sim::new(topo, 64 * 1024 * 1024);
        let mut ops = MockLifecycleOps::new(2);

        // 1. CPU & Memory faults compose by min with base limit and write BEFORE storing fault
        let r_cpu = sim
            .fault_apply_with_ops(
                FaultSpec::Cpu { machine: "a".into(), quota_us: 20_000, period_us: 100_000 },
                Some(5_000_000),
                MonoTime(0),
                &mut ops,
            )
            .unwrap();
        assert_eq!(sim.effective_cpu_max(0), Some((20_000, 100_000)));
        assert_eq!(ops.cpu_writes.last().copied(), Some((0, 0, Some((20_000, 100_000)))));

        // Larger CPU fault doesn't relax base 50% (50_000)
        let _r_cpu2 = sim
            .fault_apply_with_ops(
                FaultSpec::Cpu { machine: "a".into(), quota_us: 80_000, period_us: 100_000 },
                None,
                MonoTime(1),
                &mut ops,
            )
            .unwrap();
        assert_eq!(sim.effective_cpu_max(0), Some((20_000, 100_000)));

        let r_mem = sim
            .fault_apply_with_ops(
                FaultSpec::Memory { machine: "a".into(), limit_bytes: 32 * 1024 * 1024 },
                None,
                MonoTime(2),
                &mut ops,
            )
            .unwrap();
        assert_eq!(sim.effective_memory_max(0), Some(32 * 1024 * 1024));

        // 2. Expiry restores 50% (50_000)
        sim.process_item_with_ops(
            HeapItem {
                at: MonoTime(5_000_000),
                seq: 99,
                ev: SimEvent::FaultExpire { fault_id: r_cpu.id },
            },
            &mut ops,
        );
        assert_eq!(sim.effective_cpu_max(0), Some((50_000, 100_000)));
        assert_eq!(ops.cpu_writes.last().copied(), Some((0, 0, Some((50_000, 100_000)))));

        // 3. Crash retires private dirs & rejects new cpu/memory faults while crashed
        let crash_r = sim
            .fault_apply_with_ops(FaultSpec::Crash { machine: "a".into() }, None, MonoTime(6_000_000), &mut ops)
            .unwrap();
        assert_eq!(ops.retired_priv_dirs, vec![(0, 0)]);
        assert!(
            sim.fault_apply_with_ops(
                FaultSpec::Cpu { machine: "a".into(), quota_us: 10_000, period_us: 100_000 },
                None,
                MonoTime(6_000_001),
                &mut ops,
            )
            .is_err()
        );

        // Clear memory fault while crashed -> succeeds cleanly without cgroup write
        let writes_before = ops.memory_writes.len();
        sim.fault_clear_with_ops(Some(r_mem.id), MonoTime(6_000_002), &mut ops).unwrap();
        assert_eq!(ops.memory_writes.len(), writes_before);

        // Re-apply another memory fault after restart; first clear crash (prepare_machine_gen)
        sim.fault_clear_with_ops(Some(crash_r.id), MonoTime(7_000_000), &mut ops).unwrap();
        assert_eq!(ops.created_priv_dirs, vec![(0, 1)]);
        assert_eq!(ops.cpu_writes.last().copied(), Some((0, 1, Some((50_000, 100_000)))));
        assert_eq!(ops.memory_writes.last().copied(), Some((0, 1, Some(64 * 1024 * 1024))));
        assert_eq!(ops.pids_writes.last().copied(), Some((0, 1, Some(8))));

        // 4. Clear-all partial failure reports failed group while clearing other faults
        let r_cpu3 = sim
            .fault_apply_with_ops(
                FaultSpec::Cpu { machine: "a".into(), quota_us: 10_000, period_us: 100_000 },
                None,
                MonoTime(8_000_000),
                &mut ops,
            )
            .unwrap();
        ops.fail_cpu_write = true;
        let clr_all = sim.fault_clear_with_ops(None, MonoTime(9_000_000), &mut ops).unwrap();
        assert_eq!(clr_all.failed.len(), 2);
        assert!(clr_all.failed.iter().any(|(fid, _)| *fid == r_cpu3.id));
        assert_eq!(sim.active_faults.len(), 2);
    }

    #[test]
    fn gateway_known_ip_guard_stale_epoch_and_failover() {
        let topo = Topology::parse_str(
            "gw_sim.toml",
            r#"
[[node]]
name = "a"
kind = "machine"
ip = "10.0.0.1/24"
[[node]]
name = "b"
kind = "machine"
ip = "10.0.0.2/24"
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
allow_internet = true

[[link]]
between = ["a", "sw1"]
[[link]]
between = ["b", "sw2"]
[[link]]
between = ["sw1", "gw"]
[[link]]
between = ["sw2", "gw"]
"#,
        )
        .unwrap();
        let mut sim: Sim<()> = Sim::new(topo, 64 * 1024 * 1024);
        let a_ip = sim.topo.machines[0].primary_ip();
        let b_ip = sim.topo.machines[1].primary_ip();

        // 1. Internal machine `b` is unreachable (partitioned sw1/sw2): must NOT leak out `gw`!
        let p_int = make_udp(a_ip, b_ip, 64, b"internal");
        sim.enqueue_ingress(0, 0, p_int, MonoTime(10));
        while let Some(item) = sim.pop_event() {
            match sim.process_item_with_ops(item, &mut NoopLifecycleOps) {
                StepOutcome::DeliverGateway { .. } => {
                    panic!("unreachable topology IP must never leak out gateway!");
                }
                _ => {}
            }
        }

        // 2. External IP routes to DeliverGateway with orig_src=(0, epoch 0)
        let p_ext = make_udp(a_ip, [8, 8, 8, 8], 64, b"ext");
        sim.enqueue_ingress(0, 0, p_ext, MonoTime(20));
        let mut got_gw = None;
        while let Some(item) = sim.pop_event() {
            if let StepOutcome::DeliverGateway { gwid, in_port, orig_src, .. } =
                sim.process_item_with_ops(item, &mut NoopLifecycleOps)
            {
                got_gw = Some((gwid, in_port, orig_src));
            }
        }
        let (gwid, in_port, orig_src) = got_gw.expect("expected DeliverGateway");
        assert_eq!(gwid, 0);
        assert_eq!(orig_src, Some((0, 0)));

        // 3. Reply while preferred port is up -> delivers to machine a
        let reply = make_udp([8, 8, 8, 8], a_ip, 64, b"reply");
        assert!(sim.enqueue_gateway_reply(0, Some(in_port), orig_src, reply.clone(), MonoTime(100)).is_none());
        let mut delivered = Vec::new();
        while let Some(item) = sim.pop_event() {
            if let StepOutcome::DeliverTun { mid, pkt, .. } = sim.process_item_with_ops(item, &mut NoopLifecycleOps) {
                delivered.push((mid, pkt));
            }
        }
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].0, 0);

        // 4. Stale epoch (crash/restart bumps machine_epoch[0] to 1) -> reply with orig_src=(0, 0) dropped!
        let mut ops = MockLifecycleOps::new(2);
        let crash_r = sim
            .fault_apply_with_ops(FaultSpec::Crash { machine: "a".into() }, None, MonoTime(200), &mut ops)
            .unwrap();
        sim.fault_clear_with_ops(Some(crash_r.id), MonoTime(300), &mut ops).unwrap();
        assert_eq!(sim.machine_epoch[0], 1);
        let _ = sim.enqueue_gateway_reply(0, Some(in_port), orig_src, reply, MonoTime(400));
        let mut stale_delivered = 0;
        while let Some(item) = sim.pop_event() {
            if let StepOutcome::DeliverTun { .. } = sim.process_item_with_ops(item, &mut NoopLifecycleOps) {
                stale_delivered += 1;
            }
        }
        assert_eq!(stale_delivered, 0);
        assert_eq!(sim.machine_stats[0].drop_crashed, 1);
    }

    #[test]
    fn switch_transit_counts_rx_and_tx_on_every_port_a4() {
        let toml = r#"
[[node]]
name = "a"
kind = "machine"
ip = "10.0.0.1/24"
[[node]]
name = "b"
kind = "machine"
ip = "10.0.0.2/24"
[[node]]
name = "sw1"
kind = "switch"
[[node]]
name = "sw2"
kind = "switch"
[[link]]
between = ["a", "sw1"]
[[link]]
between = ["sw1", "sw2"]
[[link]]
between = ["sw2", "b"]
"#;
        let topo = Topology::parse_str("a4.toml", toml).unwrap();
        let mut sim: Sim<()> = Sim::new(topo, 64 * 1024 * 1024);
        let a_ip = sim.topo.machines[0].primary_ip();
        let b_ip = sim.topo.machines[1].primary_ip();
        for i in 0..5u64 {
            let p = make_udp(a_ip, b_ip, 64, b"hello");
            sim.enqueue_ingress(0, 0, p, MonoTime(1_000 + i * 10_000));
        }
        let mut delivered = 0;
        while let Some(item) = sim.pop_event() {
            if let StepOutcome::DeliverTun { mid, pkt, kind, .. } =
                sim.process_item_with_ops(item, &mut NoopLifecycleOps)
            {
                assert_eq!(mid, 1);
                sim.record_tun_write(mid, kind, WriteOutcome::Ok(pkt.len()));
                delivered += 1;
            }
        }
        assert_eq!(delivered, 5);
        for pname in ["a->sw1", "sw1->sw2", "sw2->b"] {
            let port = sim.ports.iter().find(|p| p.name == pname).unwrap();
            assert_eq!(port.stats.rx_pkts, 5, "{pname} rx_pkts");
            assert_eq!(port.stats.tx_pkts, 5, "{pname} tx_pkts");
            assert!(port.stats.rx_bytes > 0 && port.stats.tx_bytes > 0, "{pname} bytes");
        }
    }

    #[test]
    fn fast_flap_does_not_starve_reconverge_a6() {
        let toml = r#"
reconverge = "50ms"
[[node]]
name = "a"
kind = "machine"
ip = "10.0.0.1/24"
[[node]]
name = "b"
kind = "machine"
ip = "10.0.0.2/24"
[[node]]
name = "s1"
kind = "switch"
[[node]]
name = "s2"
kind = "switch"
[[node]]
name = "s3"
kind = "switch"
[[link]]
between = ["a", "s1"]
[[link]]
between = ["b", "s2"]
[[link]]
between = ["s1", "s2"]
cost = 1
[[link]]
between = ["s1", "s3"]
cost = 10
[[link]]
between = ["s3", "s2"]
cost = 10
"#;
        let topo = Topology::parse_str("a6.toml", toml).unwrap();
        let mut sim: Sim<()> = Sim::new(topo, 64 * 1024 * 1024);
        // Start a 20ms/20ms flap on s1<->s3 while bringing s1<->s2 permanently down.
        sim.fault_apply_with_ops(
            FaultSpec::Flap {
                a: "s1".into(),
                b: "s3".into(),
                index: None,
                up_ns: 20_000_000,
                down_ns: 20_000_000,
            },
            Some(500_000_000),
            MonoTime(0),
            &mut NoopLifecycleOps,
        )
        .unwrap();
        sim.fault_apply_with_ops(
            FaultSpec::Down { a: "s1".into(), b: "s2".into(), index: None },
            None,
            MonoTime(10_000_000),
            &mut NoopLifecycleOps,
        )
        .unwrap();
        // Run sim up to 300ms while flap is STILL active.
        while let Some(top) = sim.heap.peek() {
            if top.at.0 > 300_000_000 {
                break;
            }
            let item = sim.pop_event().unwrap();
            let _ = sim.process_item_with_ops(item, &mut NoopLifecycleOps);
        }
        assert!(
            sim.reconverge_applied >= 3,
            "reconverge must fire within 50ms despite 20ms flap, got {}",
            sim.reconverge_applied
        );
    }

    #[test]
    fn base_bernoulli_loss_exact_after_unrelated_fault() {
        let toml = r#"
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
loss = 0.1
"#;
        let topo = Topology::parse_str("loss.toml", toml).unwrap();
        let mut sim: Sim<()> = Sim::new(topo, 64 * 1024 * 1024);
        let r = sim
            .fault_apply_with_ops(
                FaultSpec::Delay {
                    a: "a".into(),
                    b: "b".into(),
                    index: None,
                    dir: crate::topo::LinkDir::Both,
                    add_ns: 5_000_000,
                },
                None,
                MonoTime(0),
                &mut NoopLifecycleOps,
            )
            .unwrap();
        assert_eq!(sim.ports[0].cfg().loss, crate::port::LossModel::Bernoulli(0.1));
        sim.fault_clear_with_ops(Some(r.id), MonoTime(10), &mut NoopLifecycleOps).unwrap();
        assert_eq!(sim.ports[0].cfg().loss, crate::port::LossModel::Bernoulli(0.1));
    }
}
