//! Strict Prometheus text exposition (`text/plain; version=0.0.4`) formatter.
//!
//! Renders per-port counters/gauges, engine scheduling latency histograms, machine lifecycle
//! states, cgroup CPU/memory/PID gauges, declarative service status, gateway NAT flow metrics,
//! and shared-storage (`netfs`) RPC/byte/reconnect counters.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::fmt::Write;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct MetricsLateness {
    pub samples: u64,
    pub p50_ns: Option<u64>,
    pub p99_ns: Option<u64>,
    pub max_ns: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct MetricsPortSample {
    pub port: String,
    pub src: String,
    pub dst: String,
    pub down: bool,
    pub rx_pkts: u64,
    pub rx_bytes: u64,
    pub tx_pkts: u64,
    pub tx_bytes: u64,
    pub backlog_bytes: u64,
    pub buffer_bytes: u64,
    pub drop_queue: u64,
    pub drop_loss: u64,
    pub drop_mtu: u64,
    pub drop_frag: u64,
    pub drop_down: u64,
    pub drop_overload: u64,
    pub drop_no_route: u64,
    pub drop_host: u64,
    pub drop_short_write: u64,
    pub drop_malformed: u64,
    pub ecn_marked: u64,
    pub corrupted: u64,
    pub duplicated: u64,
    pub reordered: u64,
}

#[derive(Debug, Clone)]
pub struct MetricsMachineSample {
    pub machine: String,
    pub state: &'static str,
    pub rx_pkts: u64,
    pub rx_bytes: u64,
    pub tx_pkts: u64,
    pub tx_bytes: u64,
    pub gen_dir: Option<PathBuf>,
    pub read_cpu: bool,
    pub read_memory: bool,
    pub cpu_usage_usec: Option<u64>,
    pub memory_current_bytes: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct MetricsGatewaySample {
    pub gateway: String,
    pub rx_pkts: u64,
    pub tx_pkts: u64,
    pub active_tcp_flows: u64,
    pub active_udp_flows: u64,
    pub drop_policy: u64,
    pub drop_overload: u64,
}

#[derive(Debug, Clone)]
pub struct MetricsServiceSample {
    pub service: String,
    pub machine: String,
    pub up: bool,
    pub ready: bool,
    pub restarts: u64,
}

#[derive(Debug, Clone)]
pub struct MetricsMountSample {
    pub machine: String,
    pub share: String,
    pub path: String,
    pub ops_total: u64,
    pub errors_total: u64,
    pub bytes_read: u64,
    pub bytes_written: u64,
    pub reconnects_total: u64,
}

#[derive(Debug, Clone)]
pub struct MetricsSnapshot {
    pub sim: String,
    pub elapsed_ns: u64,
    pub inflight_packets: u64,
    pub inflight_bytes: u64,
    pub active_faults: usize,
    pub active_pcap_taps: usize,
    pub pcap_dropped: u64,
    pub events_dropped: u64,
    pub lateness: MetricsLateness,
    pub ports: Vec<MetricsPortSample>,
    pub machines: Vec<MetricsMachineSample>,
    pub gateways: Vec<MetricsGatewaySample>,
    pub services: Vec<MetricsServiceSample>,
    pub mounts: Vec<MetricsMountSample>,
}

pub fn escape_prom_label(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn fmt_prom_f64(v: f64) -> String {
    if v.is_nan() {
        "NaN".into()
    } else if v == f64::INFINITY {
        "+Inf".into()
    } else if v == f64::NEG_INFINITY {
        "-Inf".into()
    } else if v == 0.0 {
        "0".into()
    } else {
        format!("{v}")
    }
}

fn family_header(out: &mut String, name: &str, help: &str, ty: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {ty}");
}

pub fn format_prometheus(snap: &MetricsSnapshot) -> String {
    let mut out = String::with_capacity(4096);
    let sim = escape_prom_label(&snap.sim);

    // Engine metrics
    family_header(&mut out, "netsim_up", "Whether the simulation engine is up.", "gauge");
    let _ = writeln!(out, "netsim_up{{sim=\"{sim}\"}} 1");

    family_header(
        &mut out,
        "netsim_elapsed_seconds",
        "Simulation elapsed time since startup or last reset in seconds.",
        "gauge",
    );
    let _ = writeln!(
        out,
        "netsim_elapsed_seconds{{sim=\"{sim}\"}} {}",
        fmt_prom_f64(snap.elapsed_ns as f64 / 1e9)
    );

    family_header(
        &mut out,
        "netsim_inflight_packets",
        "Current packets queued in the simulation event heap.",
        "gauge",
    );
    let _ = writeln!(out, "netsim_inflight_packets{{sim=\"{sim}\"}} {}", snap.inflight_packets);

    family_header(
        &mut out,
        "netsim_inflight_bytes",
        "Current bytes queued in the simulation event heap.",
        "gauge",
    );
    let _ = writeln!(out, "netsim_inflight_bytes{{sim=\"{sim}\"}} {}", snap.inflight_bytes);

    family_header(
        &mut out,
        "netsim_active_faults",
        "Number of currently active injected faults.",
        "gauge",
    );
    let _ = writeln!(out, "netsim_active_faults{{sim=\"{sim}\"}} {}", snap.active_faults);

    family_header(
        &mut out,
        "netsim_active_pcap_taps",
        "Number of currently active live pcap taps.",
        "gauge",
    );
    let _ = writeln!(out, "netsim_active_pcap_taps{{sim=\"{sim}\"}} {}", snap.active_pcap_taps);

    family_header(
        &mut out,
        "netsim_pcap_dropped_total",
        "Total packets dropped by full pcap tap channels.",
        "counter",
    );
    let _ = writeln!(out, "netsim_pcap_dropped_total{{sim=\"{sim}\"}} {}", snap.pcap_dropped);

    family_header(
        &mut out,
        "netsim_events_dropped_total",
        "Total structured events dropped due to bounded events_log queue.",
        "counter",
    );
    let _ = writeln!(out, "netsim_events_dropped_total{{sim=\"{sim}\"}} {}", snap.events_dropped);

    family_header(
        &mut out,
        "netsim_engine_lateness_seconds",
        "Engine packet delivery timer lateness summary in seconds.",
        "gauge",
    );
    if snap.lateness.samples > 0 {
        if let Some(p50) = snap.lateness.p50_ns {
            let _ = writeln!(
                out,
                "netsim_engine_lateness_seconds{{sim=\"{sim}\",stat=\"p50\"}} {}",
                fmt_prom_f64(p50 as f64 / 1e9)
            );
        }
        if let Some(p99) = snap.lateness.p99_ns {
            let _ = writeln!(
                out,
                "netsim_engine_lateness_seconds{{sim=\"{sim}\",stat=\"p99\"}} {}",
                fmt_prom_f64(p99 as f64 / 1e9)
            );
        }
        if let Some(max_ns) = snap.lateness.max_ns {
            let _ = writeln!(
                out,
                "netsim_engine_lateness_seconds{{sim=\"{sim}\",stat=\"max\"}} {}",
                fmt_prom_f64(max_ns as f64 / 1e9)
            );
        }
    }

    // Port metrics
    if !snap.ports.is_empty() {
        let port_labels: Vec<(String, String, String)> = snap
            .ports
            .iter()
            .map(|p| {
                (
                    escape_prom_label(&p.port),
                    escape_prom_label(&p.src),
                    escape_prom_label(&p.dst),
                )
            })
            .collect();

        let emit_port_u64 = |out: &mut String,
                             name: &str,
                             help: &str,
                             ty: &str,
                             f: fn(&MetricsPortSample) -> u64| {
            family_header(out, name, help, ty);
            for (p, (pn, sn, dn)) in snap.ports.iter().zip(&port_labels) {
                let _ = writeln!(
                    out,
                    "{name}{{sim=\"{sim}\",port=\"{pn}\",src=\"{sn}\",dst=\"{dn}\"}} {}",
                    f(p)
                );
            }
        };

        emit_port_u64(
            &mut out,
            "netsim_port_down",
            "Whether the directed port is currently down (1) or up (0).",
            "gauge",
            |p| u64::from(p.down),
        );
        emit_port_u64(
            &mut out,
            "netsim_port_rx_packets_total",
            "Total packets received on the directed port.",
            "counter",
            |p| p.rx_pkts,
        );
        emit_port_u64(
            &mut out,
            "netsim_port_rx_bytes_total",
            "Total bytes received on the directed port.",
            "counter",
            |p| p.rx_bytes,
        );
        emit_port_u64(
            &mut out,
            "netsim_port_tx_packets_total",
            "Total packets transmitted on the directed port.",
            "counter",
            |p| p.tx_pkts,
        );
        emit_port_u64(
            &mut out,
            "netsim_port_tx_bytes_total",
            "Total bytes transmitted on the directed port.",
            "counter",
            |p| p.tx_bytes,
        );
        emit_port_u64(
            &mut out,
            "netsim_port_backlog_bytes",
            "Current queue backlog in bytes on the directed port.",
            "gauge",
            |p| p.backlog_bytes,
        );
        emit_port_u64(
            &mut out,
            "netsim_port_buffer_bytes",
            "Configured queue buffer capacity in bytes on the directed port.",
            "gauge",
            |p| p.buffer_bytes,
        );

        family_header(
            &mut out,
            "netsim_port_drops_total",
            "Total packet drops on the directed port by reason.",
            "counter",
        );
        for (p, (pn, sn, dn)) in snap.ports.iter().zip(&port_labels) {
            for (reason, val) in [
                ("queue", p.drop_queue),
                ("loss", p.drop_loss),
                ("mtu", p.drop_mtu),
                ("frag", p.drop_frag),
                ("down", p.drop_down),
                ("overload", p.drop_overload),
                ("no_route", p.drop_no_route),
                ("host", p.drop_host),
                ("short_write", p.drop_short_write),
                ("malformed", p.drop_malformed),
            ] {
                let _ = writeln!(
                    out,
                    "netsim_port_drops_total{{sim=\"{sim}\",port=\"{pn}\",src=\"{sn}\",dst=\"{dn}\",reason=\"{reason}\"}} {val}"
                );
            }
        }

        emit_port_u64(
            &mut out,
            "netsim_port_ecn_marked_total",
            "Total packets ECN-marked on the directed port.",
            "counter",
            |p| p.ecn_marked,
        );
        emit_port_u64(
            &mut out,
            "netsim_port_corrupted_total",
            "Total packets corrupted on the directed port.",
            "counter",
            |p| p.corrupted,
        );
        emit_port_u64(
            &mut out,
            "netsim_port_duplicated_total",
            "Total packets duplicated on the directed port.",
            "counter",
            |p| p.duplicated,
        );
        emit_port_u64(
            &mut out,
            "netsim_port_reordered_total",
            "Total packets reordered on the directed port.",
            "counter",
            |p| p.reordered,
        );
    }

    // Machine metrics
    if !snap.machines.is_empty() {
        let m_labels: Vec<String> = snap
            .machines
            .iter()
            .map(|m| escape_prom_label(&m.machine))
            .collect();

        family_header(
            &mut out,
            "netsim_machine_up",
            "Whether the simulated machine is currently running (1) or not (0).",
            "gauge",
        );
        for (m, mn) in snap.machines.iter().zip(&m_labels) {
            let v = u8::from(m.state == "running");
            let _ = writeln!(out, "netsim_machine_up{{sim=\"{sim}\",machine=\"{mn}\"}} {v}");
        }

        family_header(
            &mut out,
            "netsim_machine_state",
            "One-hot state of each simulated machine.",
            "gauge",
        );
        for (m, mn) in snap.machines.iter().zip(&m_labels) {
            for st in ["running", "paused", "crashing", "crashed"] {
                let v = u8::from(m.state == st);
                let _ = writeln!(
                    out,
                    "netsim_machine_state{{sim=\"{sim}\",machine=\"{mn}\",state=\"{st}\"}} {v}"
                );
            }
        }

        let emit_m_u64 = |out: &mut String,
                          name: &str,
                          help: &str,
                          f: fn(&MetricsMachineSample) -> u64| {
            family_header(out, name, help, "counter");
            for (m, mn) in snap.machines.iter().zip(&m_labels) {
                let _ = writeln!(out, "{name}{{sim=\"{sim}\",machine=\"{mn}\"}} {}", f(m));
            }
        };

        emit_m_u64(
            &mut out,
            "netsim_machine_rx_packets_total",
            "Total packets received from the machine TUN.",
            |m| m.rx_pkts,
        );
        emit_m_u64(
            &mut out,
            "netsim_machine_rx_bytes_total",
            "Total bytes received from the machine TUN.",
            |m| m.rx_bytes,
        );
        emit_m_u64(
            &mut out,
            "netsim_machine_tx_packets_total",
            "Total packets delivered to the machine TUN.",
            |m| m.tx_pkts,
        );
        emit_m_u64(
            &mut out,
            "netsim_machine_tx_bytes_total",
            "Total bytes delivered to the machine TUN.",
            |m| m.tx_bytes,
        );

        if snap.machines.iter().any(|m| m.cpu_usage_usec.is_some()) {
            family_header(
                &mut out,
                "netsim_machine_cpu_usage_seconds_total",
                "Total cgroup CPU usage in seconds for the machine.",
                "counter",
            );
            for (m, mn) in snap.machines.iter().zip(&m_labels) {
                if let Some(usec) = m.cpu_usage_usec {
                    let _ = writeln!(
                        out,
                        "netsim_machine_cpu_usage_seconds_total{{sim=\"{sim}\",machine=\"{mn}\"}} {}",
                        fmt_prom_f64(usec as f64 / 1e6)
                    );
                }
            }
        }

        if snap.machines.iter().any(|m| m.memory_current_bytes.is_some()) {
            family_header(
                &mut out,
                "netsim_machine_memory_current_bytes",
                "Current cgroup memory usage in bytes for the machine.",
                "gauge",
            );
            for (m, mn) in snap.machines.iter().zip(&m_labels) {
                if let Some(bytes) = m.memory_current_bytes {
                    let _ = writeln!(
                        out,
                        "netsim_machine_memory_current_bytes{{sim=\"{sim}\",machine=\"{mn}\"}} {bytes}"
                    );
                }
            }
        }
    }

    // Gateway metrics
    if !snap.gateways.is_empty() {
        let gw_labels: Vec<String> = snap
            .gateways
            .iter()
            .map(|g| escape_prom_label(&g.gateway))
            .collect();

        family_header(
            &mut out,
            "netsim_gateway_rx_packets_total",
            "Total packets received by the gateway.",
            "counter",
        );
        for (g, gn) in snap.gateways.iter().zip(&gw_labels) {
            let _ = writeln!(out, "netsim_gateway_rx_packets_total{{sim=\"{sim}\",gateway=\"{gn}\"}} {}", g.rx_pkts);
        }

        family_header(
            &mut out,
            "netsim_gateway_tx_packets_total",
            "Total packets transmitted by the gateway.",
            "counter",
        );
        for (g, gn) in snap.gateways.iter().zip(&gw_labels) {
            let _ = writeln!(out, "netsim_gateway_tx_packets_total{{sim=\"{sim}\",gateway=\"{gn}\"}} {}", g.tx_pkts);
        }

        family_header(
            &mut out,
            "netsim_gateway_active_flows",
            "Current active NAT flows on the gateway by protocol.",
            "gauge",
        );
        for (g, gn) in snap.gateways.iter().zip(&gw_labels) {
            let _ = writeln!(
                out,
                "netsim_gateway_active_flows{{sim=\"{sim}\",gateway=\"{gn}\",proto=\"tcp\"}} {}",
                g.active_tcp_flows
            );
            let _ = writeln!(
                out,
                "netsim_gateway_active_flows{{sim=\"{sim}\",gateway=\"{gn}\",proto=\"udp\"}} {}",
                g.active_udp_flows
            );
        }

        family_header(
            &mut out,
            "netsim_gateway_drops_total",
            "Total packets dropped by the gateway by reason.",
            "counter",
        );
        for (g, gn) in snap.gateways.iter().zip(&gw_labels) {
            let _ = writeln!(
                out,
                "netsim_gateway_drops_total{{sim=\"{sim}\",gateway=\"{gn}\",reason=\"policy\"}} {}",
                g.drop_policy
            );
            let _ = writeln!(
                out,
                "netsim_gateway_drops_total{{sim=\"{sim}\",gateway=\"{gn}\",reason=\"overload\"}} {}",
                g.drop_overload
            );
        }
    }

    // Service metrics
    if !snap.services.is_empty() {
        let svc_labels: Vec<(String, String)> = snap
            .services
            .iter()
            .map(|s| (escape_prom_label(&s.service), escape_prom_label(&s.machine)))
            .collect();

        family_header(
            &mut out,
            "netsim_service_up",
            "Whether the declared service process is running (1) or not (0).",
            "gauge",
        );
        for (s, (sn, mn)) in snap.services.iter().zip(&svc_labels) {
            let _ = writeln!(
                out,
                "netsim_service_up{{sim=\"{sim}\",service=\"{sn}\",machine=\"{mn}\"}} {}",
                u8::from(s.up)
            );
        }

        family_header(
            &mut out,
            "netsim_service_ready",
            "Whether the declared service has passed readiness checks (1) or not (0).",
            "gauge",
        );
        for (s, (sn, mn)) in snap.services.iter().zip(&svc_labels) {
            let _ = writeln!(
                out,
                "netsim_service_ready{{sim=\"{sim}\",service=\"{sn}\",machine=\"{mn}\"}} {}",
                u8::from(s.ready)
            );
        }

        family_header(
            &mut out,
            "netsim_service_restarts_total",
            "Total restart count for each declared service.",
            "counter",
        );
        for (s, (sn, mn)) in snap.services.iter().zip(&svc_labels) {
            let _ = writeln!(
                out,
                "netsim_service_restarts_total{{sim=\"{sim}\",service=\"{sn}\",machine=\"{mn}\"}} {}",
                s.restarts
            );
        }
    }

    // Shared network filesystem mount metrics
    if !snap.mounts.is_empty() {
        let mnt_labels: Vec<(String, String, String)> = snap
            .mounts
            .iter()
            .map(|m| {
                (
                    escape_prom_label(&m.machine),
                    escape_prom_label(&m.share),
                    escape_prom_label(&m.path),
                )
            })
            .collect();

        family_header(
            &mut out,
            "netsim_mount_ops_total",
            "Total FUSE filesystem operations handled on each mounted network share.",
            "counter",
        );
        for (m, (mn, sn, pn)) in snap.mounts.iter().zip(&mnt_labels) {
            let _ = writeln!(
                out,
                "netsim_mount_ops_total{{sim=\"{sim}\",machine=\"{mn}\",share=\"{sn}\",path=\"{pn}\"}} {}",
                m.ops_total
            );
        }

        family_header(
            &mut out,
            "netsim_mount_errors_total",
            "Total RPC timeout or transport errors returned on each mounted network share.",
            "counter",
        );
        for (m, (mn, sn, pn)) in snap.mounts.iter().zip(&mnt_labels) {
            let _ = writeln!(
                out,
                "netsim_mount_errors_total{{sim=\"{sim}\",machine=\"{mn}\",share=\"{sn}\",path=\"{pn}\"}} {}",
                m.errors_total
            );
        }

        family_header(
            &mut out,
            "netsim_mount_bytes_total",
            "Total bytes read or written across each mounted network share.",
            "counter",
        );
        for (m, (mn, sn, pn)) in snap.mounts.iter().zip(&mnt_labels) {
            let _ = writeln!(
                out,
                "netsim_mount_bytes_total{{sim=\"{sim}\",machine=\"{mn}\",share=\"{sn}\",path=\"{pn}\",dir=\"read\"}} {}",
                m.bytes_read
            );
            let _ = writeln!(
                out,
                "netsim_mount_bytes_total{{sim=\"{sim}\",machine=\"{mn}\",share=\"{sn}\",path=\"{pn}\",dir=\"write\"}} {}",
                m.bytes_written
            );
        }

        family_header(
            &mut out,
            "netsim_mount_reconnects_total",
            "Total TCP reconnect attempts on each mounted network share.",
            "counter",
        );
        for (m, (mn, sn, pn)) in snap.mounts.iter().zip(&mnt_labels) {
            let _ = writeln!(
                out,
                "netsim_mount_reconnects_total{{sim=\"{sim}\",machine=\"{mn}\",share=\"{sn}\",path=\"{pn}\"}} {}",
                m.reconnects_total
            );
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};

    fn sample_snap(with_lateness: bool, with_cgroup: bool, with_gw_svc: bool) -> MetricsSnapshot {
        MetricsSnapshot {
            sim: "sim\"a\\b\nc".into(),
            elapsed_ns: 1_500_000_000,
            inflight_packets: 3,
            inflight_bytes: 2048,
            active_faults: 1,
            active_pcap_taps: 2,
            pcap_dropped: 4,
            events_dropped: 5,
            lateness: MetricsLateness {
                samples: if with_lateness { 10 } else { 0 },
                p50_ns: if with_lateness { Some(1_000) } else { None },
                p99_ns: if with_lateness { Some(5_000) } else { None },
                max_ns: if with_lateness { Some(9_000) } else { None },
            },
            ports: vec![
                MetricsPortSample {
                    port: "a->sw#0".into(),
                    src: "a".into(),
                    dst: "sw".into(),
                    down: false,
                    rx_pkts: 10,
                    rx_bytes: 1000,
                    tx_pkts: 9,
                    tx_bytes: 900,
                    backlog_bytes: 64,
                    buffer_bytes: 512000,
                    drop_queue: 1,
                    drop_loss: 0,
                    drop_mtu: 0,
                    drop_frag: 0,
                    drop_down: 0,
                    drop_overload: 0,
                    drop_no_route: 0,
                    drop_host: 0,
                    drop_short_write: 0,
                    drop_malformed: 0,
                    ecn_marked: 0,
                    corrupted: 0,
                    duplicated: 0,
                    reordered: 0,
                },
                MetricsPortSample {
                    port: "a->sw#1".into(),
                    src: "a".into(),
                    dst: "sw".into(),
                    down: true,
                    rx_pkts: 2,
                    rx_bytes: 200,
                    tx_pkts: 0,
                    tx_bytes: 0,
                    backlog_bytes: 0,
                    buffer_bytes: 512000,
                    drop_queue: 0,
                    drop_loss: 0,
                    drop_mtu: 0,
                    drop_frag: 0,
                    drop_down: 2,
                    drop_overload: 0,
                    drop_no_route: 0,
                    drop_host: 0,
                    drop_short_write: 0,
                    drop_malformed: 0,
                    ecn_marked: 0,
                    corrupted: 0,
                    duplicated: 0,
                    reordered: 0,
                },
            ],
            machines: vec![MetricsMachineSample {
                machine: "a".into(),
                state: "running",
                rx_pkts: 12,
                rx_bytes: 1200,
                tx_pkts: 9,
                tx_bytes: 900,
                gen_dir: None,
                read_cpu: false,
                read_memory: false,
                cpu_usage_usec: if with_cgroup { Some(250_000) } else { None },
                memory_current_bytes: if with_cgroup { Some(4_194_304) } else { None },
            }],
            gateways: if with_gw_svc {
                vec![MetricsGatewaySample {
                    gateway: "gw".into(),
                    rx_pkts: 7,
                    tx_pkts: 8,
                    active_tcp_flows: 2,
                    active_udp_flows: 1,
                    drop_policy: 0,
                    drop_overload: 0,
                }]
            } else {
                Vec::new()
            },
            services: if with_gw_svc {
                vec![MetricsServiceSample {
                    service: "api".into(),
                    machine: "a".into(),
                    up: true,
                    ready: true,
                    restarts: 1,
                }]
            } else {
                Vec::new()
            },
            mounts: Vec::new(),
        }
    }

    fn assert_strict_004(text: &str) {
        assert!(text.ends_with('\n'), "must end with trailing LF");
        let mut seen_help: HashMap<&str, usize> = HashMap::new();
        let mut seen_type: HashMap<&str, usize> = HashMap::new();
        let mut seen_samples: HashSet<String> = HashSet::new();
        let mut current_family: Option<&str> = None;
        let mut finished_families: HashSet<&str> = HashSet::new();

        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("# HELP ") {
                let name = rest.split_whitespace().next().unwrap();
                if let Some(prev) = current_family {
                    if prev != name {
                        finished_families.insert(prev);
                    }
                }
                assert!(!finished_families.contains(name), "non-contiguous family {name}");
                current_family = Some(name);
                *seen_help.entry(name).or_insert(0) += 1;
            } else if let Some(rest) = line.strip_prefix("# TYPE ") {
                let mut it = rest.split_whitespace();
                let name = it.next().unwrap();
                let ty = it.next().unwrap();
                assert!(matches!(ty, "counter" | "gauge"), "bad type {ty}");
                assert_eq!(current_family, Some(name));
                *seen_type.entry(name).or_insert(0) += 1;
            } else if !line.is_empty() {
                let metric_part = line.rsplit_once(' ').unwrap().0;
                let name = metric_part.split('{').next().unwrap();
                assert_eq!(current_family, Some(name), "sample out of family: {line}");
                assert!(seen_samples.insert(metric_part.to_string()), "duplicate sample labels: {metric_part}");
            }
        }
        for (name, c) in &seen_help {
            assert_eq!(*c, 1, "multiple HELP for {name}");
            assert_eq!(seen_type.get(name).copied(), Some(1), "missing/extra TYPE for {name}");
        }
    }

    #[test]
    fn label_escaping_and_non_finite_floats_are_canonical() {
        assert_eq!(escape_prom_label("a\\b\"c\nd"), "a\\\\b\\\"c\\nd");
        assert_eq!(fmt_prom_f64(f64::NAN), "NaN");
        assert_eq!(fmt_prom_f64(f64::INFINITY), "+Inf");
        assert_eq!(fmt_prom_f64(f64::NEG_INFINITY), "-Inf");
        assert_eq!(fmt_prom_f64(-0.0), "0");
    }

    #[test]
    fn prometheus_format_is_strict_004_empty_and_populated() {
        let empty = format_prometheus(&sample_snap(false, false, false));
        assert_strict_004(&empty);
        assert!(!empty.contains("netsim_engine_lateness_seconds{"));
        assert!(!empty.contains("netsim_machine_cpu_usage_seconds_total"));
        assert!(!empty.contains("netsim_machine_memory_current_bytes"));
        assert!(!empty.contains("netsim_gateway_"));
        assert!(!empty.contains("netsim_service_"));
        assert!(empty.contains("sim=\"sim\\\"a\\\\b\\nc\""));

        let full = format_prometheus(&sample_snap(true, true, true));
        assert_strict_004(&full);
        assert!(full.contains("netsim_engine_lateness_seconds{sim=\"sim\\\"a\\\\b\\nc\",stat=\"p50\"}"));
        assert!(full.contains("netsim_machine_cpu_usage_seconds_total{sim=\"sim\\\"a\\\\b\\nc\",machine=\"a\"} 0.25"));
        assert!(full.contains("netsim_machine_memory_current_bytes{sim=\"sim\\\"a\\\\b\\nc\",machine=\"a\"} 4194304"));
        assert!(full.contains("netsim_gateway_active_flows{"));
        assert!(full.contains("netsim_service_ready{"));
        assert!(full.contains("port=\"a->sw#0\""));
        assert!(full.contains("port=\"a->sw#1\""));
    }
}
