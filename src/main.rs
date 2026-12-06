#[cfg(target_os = "linux")]
mod control;
mod doctor;
#[cfg(target_os = "linux")]
mod engine;
mod events;
#[cfg(any(target_os = "linux", test))]
mod gateway;
mod gui;
mod metrics;
mod netfs;
#[cfg(any(target_os = "linux", test))]
mod netlink;
#[cfg(target_os = "linux")]
mod ns;
mod packet;
mod pcap;
mod port;
mod route;
mod scenario;
mod service;
mod sim;
mod topo;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::port::{LossModel, PortConfig};
use crate::scenario::{FaultSpec, LossSpec, validate_duration_opt, validate_fault_spec};
use crate::topo::{
    Topology, parse_corr, parse_cpu_quota, parse_duration, parse_framing, parse_jitter_dist,
    parse_link_dir, parse_loss_model, parse_memory_limit, parse_prob, parse_rate, parse_size,
    valid_sim,
};

#[derive(Parser)]
#[command(name = "netsim", version, about = "Run unmodified Linux programs on simulated machines")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Start a simulation in the foreground (Ctrl-C stops it).
    Up {
        /// Optional TOML topology file; omit for the 2-machine M1/M2 mode.
        #[arg(value_name = "topo.toml")]
        topo: Option<PathBuf>,
        #[arg(long, value_name = "dur")]
        delay: Option<String>,
        #[arg(long, value_name = "dur")]
        delay_b2a: Option<String>,
        #[arg(long, value_name = "dur")]
        jitter: Option<String>,
        #[arg(long, value_name = "dur")]
        jitter_b2a: Option<String>,
        #[arg(long, value_name = "exp|pareto|uniform")]
        jitter_dist: Option<String>,
        #[arg(long, value_name = "rho", allow_hyphen_values = true)]
        jitter_corr: Option<String>,
        #[arg(long, value_name = "rate")]
        bw: Option<String>,
        #[arg(long, value_name = "rate")]
        bw_b2a: Option<String>,
        #[arg(long, value_name = "size")]
        buffer: Option<String>,
        #[arg(long, value_name = "size")]
        ecn_k: Option<String>,
        #[arg(long, value_name = "ethernet|none")]
        framing: Option<String>,
        #[arg(long, value_name = "prob|pct", allow_hyphen_values = true)]
        loss: Option<String>,
        #[arg(long, value_name = "prob", allow_hyphen_values = true)]
        ge_p_bad: Option<String>,
        #[arg(long, value_name = "prob", allow_hyphen_values = true)]
        ge_p_good: Option<String>,
        #[arg(long, value_name = "prob", allow_hyphen_values = true)]
        ge_loss_bad: Option<String>,
        #[arg(long, value_name = "prob", allow_hyphen_values = true)]
        ge_loss_good: Option<String>,
        #[arg(long)]
        blackhole: bool,
        #[arg(long, value_name = "u64")]
        seed: Option<u64>,
        #[arg(long, value_name = "name")]
        sim: Option<String>,
        /// Pin the engine to this CPU (must be in the current affinity mask).
        #[arg(long, value_name = "n")]
        core: Option<u32>,
        /// Busy-wait up to this long before sleeping on the timerfd (<= 500us).
        #[arg(long, value_name = "dur")]
        spin: Option<String>,
        #[arg(long, value_name = "bytes")]
        mtu: Option<usize>,
        #[arg(long, value_name = "bytes")]
        link_mtu: Option<usize>,
        #[arg(long, value_name = "bytes")]
        max_inflight_bytes: Option<u64>,
        /// Skip the systemd user scope (degraded: detached children survive Ctrl-C).
        #[arg(long)]
        no_cgroup: bool,
        /// TCP port on 127.0.0.1 for the read-only HTTP/SSE GUI (1..=65535).
        #[arg(long, value_name = "port")]
        gui_port: Option<u16>,
        /// Disable the embedded HTTP/SSE GUI server.
        #[arg(long)]
        no_gui: bool,
        /// TCP port on 127.0.0.1 for headless Prometheus /metrics (requires --no-gui).
        #[arg(long, value_name = "port")]
        metrics_port: Option<u16>,
        /// Write structured JSONL simulation events to this regular file.
        #[arg(long, value_name = "path")]
        events_log: Option<PathBuf>,
    },
    /// Run a command on a machine.
    Exec {
        #[arg(long, value_name = "name")]
        sim: Option<String>,
        /// Working directory inside the machine namespaces (applied after private mounts).
        #[arg(long, value_name = "path")]
        workdir: Option<String>,
        machine: String,
        /// Command to exec.
        #[arg(trailing_var_arg = true, required = true)]
        cmd: Vec<String>,
    },
    /// List declarative services and their status.
    Services {
        #[arg(long, value_name = "name")]
        sim: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Print logs from a declarative service.
    Logs {
        #[arg(long, value_name = "name")]
        sim: Option<String>,
        service: String,
        #[arg(long, default_value_t = 100, value_name = "n")]
        tail: usize,
    },
    /// Print engine stats.
    Stats {
        #[arg(long, value_name = "name")]
        sim: Option<String>,
        #[arg(long)]
        reset: bool,
        /// Live updating rate & health table.
        #[arg(long)]
        watch: bool,
        /// Sampling interval for --watch (50ms..=60s, default 500ms).
        #[arg(long, value_name = "dur")]
        interval: Option<String>,
        /// Stop after printing N watch frames.
        #[arg(long, value_name = "n")]
        count: Option<usize>,
    },
    /// Stream raw-IP libpcap packets on directional link a -> b to stdout.
    Pcap {
        #[arg(long, value_name = "name")]
        sim: Option<String>,
        a: String,
        b: String,
        #[arg(long, value_name = "n")]
        index: Option<usize>,
        #[arg(long, default_value_t = 65535, value_name = "bytes")]
        snaplen: u32,
        #[arg(long, value_name = "dur")]
        duration: Option<String>,
        #[arg(long, value_name = "n")]
        count: Option<u64>,
    },
    /// Manage live faults.
    Fault {
        #[arg(long, global = true, value_name = "name")]
        sim: Option<String>,
        #[command(subcommand)]
        action: FaultCmd,
    },
    /// Run or clear timed fault scenarios.
    Scenario {
        #[arg(long, global = true, value_name = "name")]
        sim: Option<String>,
        #[command(subcommand)]
        action: ScenarioCmd,
    },
    /// List running simulations.
    Ls,
    /// Check Linux host compatibility, limits, and optionally benchmark this machine.
    Doctor {
        /// Run a quick ephemeral 2-machine RTT floor & TCP throughput benchmark.
        #[arg(long)]
        bench: bool,
        /// Emit machine-readable JSON instead of human-readable output.
        #[arg(long)]
        json: bool,
        /// Apply reversible kernel/module host fixes via sudo (modprobe/sysctl).
        #[arg(long)]
        fix: bool,
        /// Skip interactive confirmation prompt when applying --fix.
        #[arg(long)]
        yes: bool,
    },
    #[command(hide = true, name = "__doctor-ns-probe")]
    DoctorNsProbe,
    #[command(hide = true, name = "__doctor-cgroup-probe")]
    DoctorCgroupProbe,
    #[command(hide = true, name = "__doctor-bench-worker")]
    DoctorBenchWorker {
        mode: String,
        addr: Option<String>,
        arg: Option<u64>,
    },
    #[command(hide = true, name = "__service-exec")]
    ServiceExec {
        #[arg(long)]
        fd: i32,
    },
    #[command(hide = true, name = "__mnt-setup")]
    MntSetup {
        #[arg(long)]
        fd: i32,
    },
    #[command(hide = true, name = "__netfs-server")]
    NetfsServer {
        #[arg(long)]
        fd: i32,
    },
}

#[derive(Subcommand)]
enum ScenarioCmd {
    /// Schedule a scenario from a TOML file.
    Run {
        file: PathBuf,
    },
    /// Cancel all pending scenario events.
    Clear,
}

#[derive(Subcommand)]
enum FaultCmd {
    /// Take a link down (both directions drop; routes reconverge after `reconverge`).
    Down {
        a: String,
        b: String,
        #[arg(long, value_name = "n")]
        index: Option<usize>,
        #[arg(long, value_name = "dur")]
        duration: Option<String>,
    },
    /// Flap a link repeatedly between down and up.
    Flap {
        a: String,
        b: String,
        #[arg(long, value_name = "dur")]
        up: String,
        #[arg(long, value_name = "dur")]
        down: String,
        #[arg(long, value_name = "n")]
        index: Option<usize>,
        #[arg(long, value_name = "dur")]
        duration: Option<String>,
    },
    /// Apply Bernoulli or Gilbert-Elliott packet loss to a link.
    Loss {
        a: String,
        b: String,
        #[arg(value_name = "prob|pct", allow_hyphen_values = true)]
        val: Option<String>,
        #[arg(long, value_name = "prob|pct", allow_hyphen_values = true)]
        p: Option<String>,
        #[arg(long, value_name = "prob", allow_hyphen_values = true)]
        ge_p_bad: Option<String>,
        #[arg(long, value_name = "prob", allow_hyphen_values = true)]
        ge_p_good: Option<String>,
        #[arg(long, value_name = "prob", allow_hyphen_values = true)]
        ge_loss_bad: Option<String>,
        #[arg(long, value_name = "prob", allow_hyphen_values = true)]
        ge_loss_good: Option<String>,
        #[arg(long, value_name = "both|a2b|b2a", default_value = "both")]
        dir: String,
        #[arg(long, value_name = "n")]
        index: Option<usize>,
        #[arg(long, value_name = "dur")]
        duration: Option<String>,
    },
    /// Flip 1 random bit in the IPv4 payload with probability p.
    Corrupt {
        a: String,
        b: String,
        #[arg(value_name = "prob|pct", allow_hyphen_values = true)]
        val: Option<String>,
        #[arg(long, value_name = "prob|pct", allow_hyphen_values = true)]
        p: Option<String>,
        #[arg(long, value_name = "both|a2b|b2a", default_value = "both")]
        dir: String,
        #[arg(long, value_name = "n")]
        index: Option<usize>,
        #[arg(long, value_name = "dur")]
        duration: Option<String>,
    },
    /// Duplicate admitted packets with probability p.
    Duplicate {
        a: String,
        b: String,
        #[arg(value_name = "prob|pct", allow_hyphen_values = true)]
        val: Option<String>,
        #[arg(long, value_name = "prob|pct", allow_hyphen_values = true)]
        p: Option<String>,
        #[arg(long, value_name = "both|a2b|b2a", default_value = "both")]
        dir: String,
        #[arg(long, value_name = "n")]
        index: Option<usize>,
        #[arg(long, value_name = "dur")]
        duration: Option<String>,
    },
    /// Reorder packets with probability p by adding extra delay exempt from FIFO.
    Reorder {
        a: String,
        b: String,
        #[arg(value_name = "prob|pct", allow_hyphen_values = true)]
        val: Option<String>,
        #[arg(long, value_name = "prob|pct", allow_hyphen_values = true)]
        p: Option<String>,
        #[arg(long, value_name = "dur", default_value = "10ms")]
        delay: String,
        #[arg(long, value_name = "both|a2b|b2a", default_value = "both")]
        dir: String,
        #[arg(long, value_name = "n")]
        index: Option<usize>,
        #[arg(long, value_name = "dur")]
        duration: Option<String>,
    },
    /// Add extra propagation delay to a link.
    Delay {
        a: String,
        b: String,
        #[arg(value_name = "dur")]
        val: Option<String>,
        #[arg(long, value_name = "dur")]
        delay: Option<String>,
        #[arg(long, value_name = "both|a2b|b2a", default_value = "both")]
        dir: String,
        #[arg(long, value_name = "n")]
        index: Option<usize>,
        #[arg(long, value_name = "dur")]
        duration: Option<String>,
    },
    /// Add jitter to a link.
    Jitter {
        a: String,
        b: String,
        #[arg(value_name = "dur")]
        val: Option<String>,
        #[arg(long, value_name = "dur")]
        jitter: Option<String>,
        #[arg(long, value_name = "exp|pareto|uniform")]
        dist: Option<String>,
        #[arg(long, value_name = "rho", allow_hyphen_values = true)]
        corr: Option<String>,
        #[arg(long, value_name = "both|a2b|b2a", default_value = "both")]
        dir: String,
        #[arg(long, value_name = "n")]
        index: Option<usize>,
        #[arg(long, value_name = "dur")]
        duration: Option<String>,
    },
    /// Override bandwidth on a link.
    Throttle {
        a: String,
        b: String,
        #[arg(value_name = "rate")]
        val: Option<String>,
        #[arg(long, value_name = "rate")]
        bw: Option<String>,
        #[arg(long, value_name = "both|a2b|b2a", default_value = "both")]
        dir: String,
        #[arg(long, value_name = "n")]
        index: Option<usize>,
        #[arg(long, value_name = "dur")]
        duration: Option<String>,
    },
    /// Lower MTU on a link.
    Mtu {
        a: String,
        b: String,
        #[arg(value_name = "bytes")]
        val: Option<usize>,
        #[arg(long, value_name = "bytes")]
        mtu: Option<usize>,
        #[arg(long, value_name = "both|a2b|b2a", default_value = "both")]
        dir: String,
        #[arg(long, value_name = "n")]
        index: Option<usize>,
        #[arg(long, value_name = "dur")]
        duration: Option<String>,
    },
    /// Drop oversized DF packets silently without ICMP frag-needed.
    Blackhole {
        a: String,
        b: String,
        #[arg(long, value_name = "both|a2b|b2a", default_value = "both")]
        dir: String,
        #[arg(long, value_name = "n")]
        index: Option<usize>,
        #[arg(long, value_name = "dur")]
        duration: Option<String>,
    },
    /// Partition machines into isolated groups (drop traffic between groups).
    Partition {
        #[arg(long = "group", value_name = "M1[,M2...]")]
        group: Vec<String>,
        #[arg(value_name = "M1[,M2...]")]
        groups: Vec<String>,
        #[arg(long, value_name = "dur")]
        duration: Option<String>,
    },
    /// Take a machine's link down without reconverging routes.
    Isolate {
        machine: String,
        #[arg(long, value_name = "dur")]
        duration: Option<String>,
    },
    /// Freeze a machine's cgroup.
    Pause {
        machine: String,
        #[arg(long, value_name = "dur")]
        duration: Option<String>,
    },
    /// Unfreeze a paused machine's cgroup.
    Resume {
        machine: String,
    },
    /// Simulate sudden power loss on a machine (gate traffic, kill cgroup, close namespaces).
    Crash {
        machine: String,
        #[arg(long, value_name = "dur")]
        duration: Option<String>,
    },
    /// Recreate fresh namespaces and tun for a crashed machine.
    Restart {
        machine: String,
    },
    /// Throttle a machine's cgroup CPU quota (e.g. "50%", "0.5", "200%").
    Cpu {
        machine: String,
        #[arg(value_name = "quota", allow_hyphen_values = true)]
        quota: String,
        #[arg(long, value_name = "dur")]
        duration: Option<String>,
    },
    /// Override a machine's cgroup memory limit (e.g. "64MiB", "128MB").
    Memory {
        machine: String,
        #[arg(value_name = "size", allow_hyphen_values = true)]
        size: String,
        #[arg(long, value_name = "dur")]
        duration: Option<String>,
    },
    /// List active faults.
    Ls,
    /// Clear one fault by ID, or all active faults if omitted.
    Clear {
        /// Fault ID to clear (omit to clear all).
        id: Option<u64>,
    },
}

fn main() {
    let cli = Cli::parse();
    if let Err(msg) = run(cli.cmd) {
        err(&msg);
    }
}

pub(crate) type Res<T> = Result<T, String>;

fn run(cmd: Cmd) -> Res<()> {
    match cmd {
        Cmd::Up {
            topo: topo_path,
            delay,
            delay_b2a,
            jitter,
            jitter_b2a,
            jitter_dist,
            jitter_corr,
            bw,
            bw_b2a,
            buffer,
            ecn_k,
            framing,
            loss,
            ge_p_bad,
            ge_p_good,
            ge_loss_bad,
            ge_loss_good,
            blackhole,
            seed,
            sim,
            core,
            spin,
            mtu,
            link_mtu,
            max_inflight_bytes,
            no_cgroup,
            gui_port,
            no_gui,
            metrics_port,
            events_log,
        } => {
            if no_gui && gui_port.is_some() {
                return Err("--no-gui and --gui-port cannot be used together".into());
            }
            if gui_port == Some(0) {
                return Err("--gui-port must be 1..=65535, got 0".into());
            }
            if metrics_port == Some(0) {
                return Err("--metrics-port must be 1..=65535, got 0".into());
            }
            if metrics_port.is_some() && !no_gui {
                return Err("--metrics-port requires --no-gui (GET /metrics is already served on --gui-port when GUI is enabled)".into());
            }
            if let Some(ref p) = events_log {
                let raw = p.as_os_str().as_encoded_bytes();
                if raw.is_empty() || raw.contains(&0) {
                    return Err("--events-log must be a non-empty path without NUL bytes".into());
                }
            }
            let (mut topo, delay_s, bw_s) = if let Some(path) = topo_path {
                let forbidden: [(&str, bool); 20] = [
                    ("--delay", delay.is_some()),
                    ("--delay-b2a", delay_b2a.is_some()),
                    ("--jitter", jitter.is_some()),
                    ("--jitter-b2a", jitter_b2a.is_some()),
                    ("--jitter-dist", jitter_dist.is_some()),
                    ("--jitter-corr", jitter_corr.is_some()),
                    ("--bw", bw.is_some()),
                    ("--bw-b2a", bw_b2a.is_some()),
                    ("--buffer", buffer.is_some()),
                    ("--ecn-k", ecn_k.is_some()),
                    ("--framing", framing.is_some()),
                    ("--loss", loss.is_some()),
                    ("--ge-p-bad", ge_p_bad.is_some()),
                    ("--ge-p-good", ge_p_good.is_some()),
                    ("--ge-loss-bad", ge_loss_bad.is_some()),
                    ("--ge-loss-good", ge_loss_good.is_some()),
                    ("--blackhole", blackhole),
                    ("--seed", seed.is_some()),
                    ("--mtu", mtu.is_some()),
                    ("--link-mtu", link_mtu.is_some()),
                ];
                if let Some((flag, _)) = forbidden.into_iter().find(|(_, set)| *set) {
                    return Err(format!("{flag} cannot be used with a topology file (configure links/seed in {})", path.display()));
                }
                let mut t = Topology::from_file(&path)?;
                if let Some(s) = sim {
                    if !valid_sim(&s) {
                        return Err(format!("--sim must be 1..=32 chars of [A-Za-z0-9._-], got '{s}'"));
                    }
                    t.sim = s;
                }
                if let Some(c) = core {
                    t.core = Some(c);
                }
                if let Some(ref sp) = spin {
                    let spin_ns = parse_duration(sp)?;
                    if spin_ns > 500_000 {
                        return Err(format!("--spin must be <= 500us, got {sp}"));
                    }
                    t.spin_ns = spin_ns;
                }
                (t, String::new(), String::new())
            } else {
                let delay_s = delay.unwrap_or_else(|| "0ms".into());
                let jitter_s = jitter.unwrap_or_else(|| "0".into());
                let jitter_dist_s = jitter_dist.unwrap_or_else(|| "exp".into());
                let jitter_corr_s = jitter_corr.unwrap_or_else(|| "0.0".into());
                let bw_s = bw.unwrap_or_else(|| "1Gbps".into());
                let buffer_s = buffer.unwrap_or_else(|| "512KB".into());
                let framing_s = framing.unwrap_or_else(|| "ethernet".into());
                let loss_s = loss.unwrap_or_else(|| "0.0".into());
                let seed = seed.unwrap_or(0);
                let sim = sim.unwrap_or_else(|| "default".into());
                let spin_s = spin.unwrap_or_else(|| "0".into());
                let mtu = mtu.unwrap_or(1500);

                let spin_ns = parse_duration(&spin_s)?;
                if spin_ns > 500_000 {
                    return Err(format!("--spin must be <= 500us, got {spin_s}"));
                }
                if !(68..=65535).contains(&mtu) {
                    return Err(format!("--mtu must be 68..=65535, got {mtu}"));
                }
                let link_mtu = link_mtu.unwrap_or(mtu);
                if !(68..=65535).contains(&link_mtu) {
                    return Err(format!("--link-mtu must be 68..=65535, got {link_mtu}"));
                }
                if !valid_sim(&sim) {
                    return Err(format!("--sim must be 1..=32 chars of [A-Za-z0-9._-], got '{sim}'"));
                }

                let bw_a2b = parse_rate(&bw_s)?;
                let bw_rev = match bw_b2a {
                    Some(ref s) => parse_rate(s)?,
                    None => bw_a2b,
                };
                let delay_a2b = parse_duration(&delay_s)?;
                let delay_rev = match delay_b2a {
                    Some(ref s) => parse_duration(s)?,
                    None => delay_a2b,
                };
                let jitter_a2b = parse_duration(&jitter_s)?;
                let jitter_rev = match jitter_b2a {
                    Some(ref s) => parse_duration(s)?,
                    None => jitter_a2b,
                };
                let j_dist = parse_jitter_dist(&jitter_dist_s)?;
                let j_corr = parse_corr(&jitter_corr_s)?;
                let buffer_bytes = parse_size(&buffer_s)?;
                let ecn_k_bytes = ecn_k.as_deref().map(parse_size).transpose()?;
                if let Some(k) = ecn_k_bytes {
                    if k > buffer_bytes {
                        return Err(format!("--ecn-k ({k} B) must be <= --buffer ({buffer_bytes} B)"));
                    }
                }
                let frame = parse_framing(&framing_s)?;
                let loss_model = parse_loss_model(
                    &loss_s,
                    ge_p_bad.as_deref(),
                    ge_p_good.as_deref(),
                    ge_loss_bad.as_deref(),
                    ge_loss_good.as_deref(),
                )?;

                let port_a2b = PortConfig {
                    mtu: link_mtu,
                    blackhole,
                    bw_bps: bw_a2b,
                    delay_ns: delay_a2b,
                    fwd_delay_ns: 0,
                    jitter_mean_ns: jitter_a2b,
                    jitter_dist: j_dist,
                    jitter_corr: j_corr,
                    buffer_bytes,
                    ecn_k_bytes,
                    framing: frame,
                    loss: loss_model,
                    corrupt_p: 0.0,
                    duplicate_p: 0.0,
                    reorder_p: 0.0,
                    reorder_delay_ns: 0,
                };
                let port_b2a = PortConfig {
                    bw_bps: bw_rev,
                    delay_ns: delay_rev,
                    jitter_mean_ns: jitter_rev,
                    ..port_a2b.clone()
                };
                let t = Topology::two_machine(sim, seed, core, spin_ns, mtu, [port_a2b, port_b2a]);
                (t, delay_s, bw_s)
            };

            let effective_max_inflight_bytes = max_inflight_bytes.unwrap_or(topo.limits.max_inflight_bytes);
            topo.limits.max_inflight_bytes = effective_max_inflight_bytes;
            let effective_gui_port = if no_gui { None } else { gui_port.or(topo.gui_port) };
            #[cfg(target_os = "linux")]
            {
                if let Some(c) = topo.core {
                    check_core(c)?;
                }
                let ctrl_path = format!("{}/control.sock", run_dir_of(&topo.sim));
                if ctrl_path.len() >= 108 {
                    return Err(format!(
                        "control.sock path is {} bytes, must be < 108",
                        ctrl_path.len()
                    ));
                }
                ns::up(ns::Config {
                    topo,
                    delay_s,
                    bw_s,
                    max_inflight_bytes: effective_max_inflight_bytes,
                    no_cgroup,
                    gui_port: effective_gui_port,
                    no_gui,
                    metrics_port,
                    events_log,
                })
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (topo, delay_s, bw_s, effective_max_inflight_bytes, no_cgroup, effective_gui_port, metrics_port, events_log);
                Err("netsim runtime is only supported on Linux".into())
            }
        }
        Cmd::Exec { sim, workdir, machine, cmd } => {
            if let Some(ref wd) = workdir {
                if wd.is_empty() || wd.contains('\0') {
                    return Err("--workdir must be non-empty without NUL bytes".into());
                }
            }
            #[cfg(target_os = "linux")]
            {
                control::exec_client(sim.as_deref(), &machine, workdir.as_deref(), cmd)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (sim, workdir, machine, cmd);
                Err("netsim runtime is only supported on Linux".into())
            }
        }
        Cmd::Services { sim, json } => {
            #[cfg(target_os = "linux")]
            {
                control::services_client(sim.as_deref(), json)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (sim, json);
                Err("netsim runtime is only supported on Linux".into())
            }
        }
        Cmd::Logs { sim, service, tail } => {
            #[cfg(target_os = "linux")]
            {
                control::logs_client(sim.as_deref(), &service, tail)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (sim, service, tail);
                Err("netsim runtime is only supported on Linux".into())
            }
        }
        Cmd::Stats { sim, reset, watch, interval, count } => {
            let (interval_ns, count) = gui::validate_watch_args(watch, reset, interval.as_deref(), count)?;
            #[cfg(target_os = "linux")]
            {
                if watch {
                    control::stats_watch_client(sim.as_deref(), interval_ns, count)
                } else {
                    control::stats_client(sim.as_deref(), reset)
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (sim, reset, watch, interval_ns, count);
                Err("netsim runtime is only supported on Linux".into())
            }
        }
        Cmd::Pcap { sim, a, b, index, snaplen, duration, count } => {
            let snaplen = pcap::validate_snaplen(snaplen)?;
            let duration_ns = duration.as_deref().map(parse_duration).transpose()?;
            if duration_ns == Some(0) {
                return Err("--duration must be > 0".into());
            }
            if count == Some(0) {
                return Err("--count must be >= 1".into());
            }
            #[cfg(target_os = "linux")]
            {
                control::pcap_client(sim.as_deref(), &a, &b, index, snaplen, duration_ns, count)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (sim, a, b, index, snaplen, duration_ns, count);
                Err("netsim runtime is only supported on Linux".into())
            }
        }
        Cmd::Fault { sim, action } => {
            #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
            enum PreparedFault {
                Down { a: String, b: String, index: Option<usize>, duration_ns: Option<u64> },
                Apply { spec: FaultSpec, duration_ns: Option<u64> },
                Resume { machine: String },
                Restart { machine: String },
                Ls,
                Clear { id: Option<u64> },
            }

            let opt_dur = |d: Option<String>| -> Res<Option<u64>> {
                let ns = d.as_deref().map(parse_duration).transpose()?;
                validate_duration_opt(ns)?;
                Ok(ns)
            };
            let one_of = |pos: Option<String>, flag: Option<String>, name: &str| -> Res<String> {
                match (pos, flag) {
                    (Some(v), None) | (None, Some(v)) => Ok(v),
                    (Some(_), Some(_)) => Err(format!("specify either positional value or {name}, not both")),
                    (None, None) => Err(format!("missing required {name}")),
                }
            };

            let prep = match action {
                FaultCmd::Down { a, b, index, duration } => {
                    PreparedFault::Down { a, b, index, duration_ns: opt_dur(duration)? }
                }
                FaultCmd::Flap { a, b, up, down, index, duration } => {
                    let duration_ns = opt_dur(duration)?;
                    let spec = FaultSpec::Flap {
                        a,
                        b,
                        index,
                        up_ns: parse_duration(&up)?,
                        down_ns: parse_duration(&down)?,
                    };
                    validate_fault_spec(&spec, duration_ns)?;
                    PreparedFault::Apply { spec, duration_ns }
                }
                FaultCmd::Loss {
                    a,
                    b,
                    val,
                    p,
                    ge_p_bad,
                    ge_p_good,
                    ge_loss_bad,
                    ge_loss_good,
                    dir,
                    index,
                    duration,
                } => {
                    let duration_ns = opt_dur(duration)?;
                    let dir = parse_link_dir(&dir)?;
                    let p_str = match (val, p) {
                        (Some(v), None) | (None, Some(v)) => Some(v),
                        (Some(_), Some(_)) => {
                            return Err("specify either positional probability or --p, not both".into());
                        }
                        (None, None) => None,
                    };
                    let any_ge = ge_p_bad.is_some()
                        || ge_p_good.is_some()
                        || ge_loss_bad.is_some()
                        || ge_loss_good.is_some();
                    if p_str.is_none() && !any_ge {
                        return Err("loss requires probability or --ge-p-bad/--ge-p-good/--ge-loss-bad".into());
                    }
                    let model = match parse_loss_model(
                        p_str.as_deref().unwrap_or("0"),
                        ge_p_bad.as_deref(),
                        ge_p_good.as_deref(),
                        ge_loss_bad.as_deref(),
                        ge_loss_good.as_deref(),
                    )? {
                        LossModel::None => return Err("loss probability must be > 0".into()),
                        LossModel::Bernoulli(p) => LossSpec::Bernoulli { p },
                        LossModel::GilbertElliott { p_bad, p_good, loss_bad, loss_good } => {
                            LossSpec::GilbertElliott { p_bad, p_good, loss_bad, loss_good }
                        }
                    };
                    let spec = FaultSpec::Loss { a, b, index, dir, model };
                    validate_fault_spec(&spec, duration_ns)?;
                    PreparedFault::Apply { spec, duration_ns }
                }
                FaultCmd::Corrupt { a, b, val, p, dir, index, duration } => {
                    let duration_ns = opt_dur(duration)?;
                    let spec = FaultSpec::Corrupt {
                        a,
                        b,
                        index,
                        dir: parse_link_dir(&dir)?,
                        p: parse_prob(&one_of(val, p, "--p")?)?,
                    };
                    validate_fault_spec(&spec, duration_ns)?;
                    PreparedFault::Apply { spec, duration_ns }
                }
                FaultCmd::Duplicate { a, b, val, p, dir, index, duration } => {
                    let duration_ns = opt_dur(duration)?;
                    let spec = FaultSpec::Duplicate {
                        a,
                        b,
                        index,
                        dir: parse_link_dir(&dir)?,
                        p: parse_prob(&one_of(val, p, "--p")?)?,
                    };
                    validate_fault_spec(&spec, duration_ns)?;
                    PreparedFault::Apply { spec, duration_ns }
                }
                FaultCmd::Reorder { a, b, val, p, delay, dir, index, duration } => {
                    let duration_ns = opt_dur(duration)?;
                    let spec = FaultSpec::Reorder {
                        a,
                        b,
                        index,
                        dir: parse_link_dir(&dir)?,
                        p: parse_prob(&one_of(val, p, "--p")?)?,
                        delay_ns: parse_duration(&delay)?,
                    };
                    validate_fault_spec(&spec, duration_ns)?;
                    PreparedFault::Apply { spec, duration_ns }
                }
                FaultCmd::Delay { a, b, val, delay, dir, index, duration } => {
                    let duration_ns = opt_dur(duration)?;
                    let spec = FaultSpec::Delay {
                        a,
                        b,
                        index,
                        dir: parse_link_dir(&dir)?,
                        add_ns: parse_duration(&one_of(val, delay, "--delay")?)?,
                    };
                    validate_fault_spec(&spec, duration_ns)?;
                    PreparedFault::Apply { spec, duration_ns }
                }
                FaultCmd::Jitter { a, b, val, jitter, dist, corr, dir, index, duration } => {
                    let duration_ns = opt_dur(duration)?;
                    let spec = FaultSpec::Jitter {
                        a,
                        b,
                        index,
                        dir: parse_link_dir(&dir)?,
                        add_ns: parse_duration(&one_of(val, jitter, "--jitter")?)?,
                        dist: dist.as_deref().map(parse_jitter_dist).transpose()?,
                        corr: corr.as_deref().map(parse_corr).transpose()?,
                    };
                    validate_fault_spec(&spec, duration_ns)?;
                    PreparedFault::Apply { spec, duration_ns }
                }
                FaultCmd::Throttle { a, b, val, bw, dir, index, duration } => {
                    let duration_ns = opt_dur(duration)?;
                    let bw_s = one_of(val, bw, "--bw")?;
                    let bw_bps = parse_rate(&bw_s)?
                        .ok_or_else(|| "throttle rate must be > 0".to_string())?;
                    let spec = FaultSpec::Throttle {
                        a,
                        b,
                        index,
                        dir: parse_link_dir(&dir)?,
                        bw_bps,
                    };
                    validate_fault_spec(&spec, duration_ns)?;
                    PreparedFault::Apply { spec, duration_ns }
                }
                FaultCmd::Mtu { a, b, val, mtu, dir, index, duration } => {
                    let duration_ns = opt_dur(duration)?;
                    let mtu = match (val, mtu) {
                        (Some(v), None) | (None, Some(v)) => v,
                        (Some(_), Some(_)) => {
                            return Err("specify either positional MTU or --mtu, not both".into());
                        }
                        (None, None) => return Err("missing required --mtu".into()),
                    };
                    let spec = FaultSpec::Mtu {
                        a,
                        b,
                        index,
                        dir: parse_link_dir(&dir)?,
                        mtu,
                    };
                    validate_fault_spec(&spec, duration_ns)?;
                    PreparedFault::Apply { spec, duration_ns }
                }
                FaultCmd::Blackhole { a, b, dir, index, duration } => {
                    let duration_ns = opt_dur(duration)?;
                    let spec = FaultSpec::Blackhole {
                        a,
                        b,
                        index,
                        dir: parse_link_dir(&dir)?,
                    };
                    validate_fault_spec(&spec, duration_ns)?;
                    PreparedFault::Apply { spec, duration_ns }
                }
                FaultCmd::Partition { group, groups, duration } => {
                    let duration_ns = opt_dur(duration)?;
                    let raw_groups: Vec<String> = group.into_iter().chain(groups).collect();
                    let parsed_groups: Vec<Vec<String>> = raw_groups
                        .into_iter()
                        .map(|g| g.split(',').map(|s| s.trim().to_string()).collect())
                        .collect();
                    let spec = FaultSpec::Partition { groups: parsed_groups };
                    validate_fault_spec(&spec, duration_ns)?;
                    PreparedFault::Apply { spec, duration_ns }
                }
                FaultCmd::Isolate { machine, duration } => {
                    let duration_ns = opt_dur(duration)?;
                    let spec = FaultSpec::Isolate { machine };
                    validate_fault_spec(&spec, duration_ns)?;
                    PreparedFault::Apply { spec, duration_ns }
                }
                FaultCmd::Pause { machine, duration } => {
                    let duration_ns = opt_dur(duration)?;
                    let spec = FaultSpec::Pause { machine };
                    validate_fault_spec(&spec, duration_ns)?;
                    PreparedFault::Apply { spec, duration_ns }
                }
                FaultCmd::Resume { machine } => PreparedFault::Resume { machine },
                FaultCmd::Crash { machine, duration } => {
                    let duration_ns = opt_dur(duration)?;
                    let spec = FaultSpec::Crash { machine };
                    validate_fault_spec(&spec, duration_ns)?;
                    PreparedFault::Apply { spec, duration_ns }
                }
                FaultCmd::Restart { machine } => PreparedFault::Restart { machine },
                FaultCmd::Cpu { machine, quota, duration } => {
                    let duration_ns = opt_dur(duration)?;
                    let Some((quota_us, period_us)) = parse_cpu_quota(&quota)? else {
                        return Err("'max' is not valid on live fault cpu; use `netsim fault clear`".into());
                    };
                    let spec = FaultSpec::Cpu { machine, quota_us, period_us };
                    validate_fault_spec(&spec, duration_ns)?;
                    PreparedFault::Apply { spec, duration_ns }
                }
                FaultCmd::Memory { machine, size, duration } => {
                    let duration_ns = opt_dur(duration)?;
                    let Some(limit_bytes) = parse_memory_limit(&size)? else {
                        return Err("'max' is not valid on live fault memory; use `netsim fault clear`".into());
                    };
                    let spec = FaultSpec::Memory { machine, limit_bytes };
                    validate_fault_spec(&spec, duration_ns)?;
                    PreparedFault::Apply { spec, duration_ns }
                }
                FaultCmd::Ls => PreparedFault::Ls,
                FaultCmd::Clear { id } => PreparedFault::Clear { id },
            };

            #[cfg(target_os = "linux")]
            {
                match prep {
                    PreparedFault::Down { a, b, index, duration_ns } => {
                        control::fault_down_client(sim.as_deref(), &a, &b, index, duration_ns)
                    }
                    PreparedFault::Apply { spec, duration_ns } => {
                        control::fault_apply_client(sim.as_deref(), spec, duration_ns)
                    }
                    PreparedFault::Resume { machine } => {
                        control::fault_resume_client(sim.as_deref(), &machine)
                    }
                    PreparedFault::Restart { machine } => {
                        control::fault_restart_client(sim.as_deref(), &machine)
                    }
                    PreparedFault::Ls => control::fault_ls_client(sim.as_deref()),
                    PreparedFault::Clear { id } => control::fault_clear_client(sim.as_deref(), id),
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (sim, prep);
                Err("netsim runtime is only supported on Linux".into())
            }
        }
        Cmd::Scenario { sim, action } => {
            #[cfg(target_os = "linux")]
            {
                match action {
                    ScenarioCmd::Run { file } => control::scenario_run_client(sim.as_deref(), &file),
                    ScenarioCmd::Clear => control::scenario_clear_client(sim.as_deref()),
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                match action {
                    ScenarioCmd::Run { file } => {
                        let _ = scenario::parse_scenario_file(&file)?;
                    }
                    ScenarioCmd::Clear => {}
                }
                let _ = sim;
                Err("netsim runtime is only supported on Linux".into())
            }
        }
        Cmd::Ls => {
            #[cfg(target_os = "linux")]
            {
                control::ls_client()
            }
            #[cfg(not(target_os = "linux"))]
            {
                Err("netsim runtime is only supported on Linux".into())
            }
        }
        Cmd::Doctor { bench, json, fix, yes } => {
            let code = doctor::run(bench, json, fix, yes)?;
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
        Cmd::DoctorNsProbe => doctor::ns_probe_main(),
        Cmd::DoctorCgroupProbe => doctor::cgroup_probe_main(),
        Cmd::DoctorBenchWorker { mode, addr, arg } => {
            doctor::bench_worker_main(&mode, addr.as_deref(), arg)
        }
        Cmd::ServiceExec { fd } => {
            #[cfg(target_os = "linux")]
            {
                service::linux::service_exec_helper(fd)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = fd;
                Err("netsim runtime is only supported on Linux".into())
            }
        }
        Cmd::MntSetup { fd } => {
            #[cfg(target_os = "linux")]
            {
                netfs::linux::mnt_setup_helper(fd)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = fd;
                Err("netsim runtime is only supported on Linux".into())
            }
        }
        Cmd::NetfsServer { fd } => {
            #[cfg(target_os = "linux")]
            {
                netfs::linux::netfs_server_helper(fd)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = fd;
                Err("netsim runtime is only supported on Linux".into())
            }
        }
    }
}

fn err(msg: &str) -> ! {
    eprintln!("netsim: {msg}");
    std::process::exit(2)
}

#[cfg(target_os = "linux")]
pub(crate) fn base_dir() -> std::path::PathBuf {
    match std::env::var_os("XDG_RUNTIME_DIR") {
        Some(d) if !d.is_empty() => std::path::Path::new(&d).join("netsim"),
        _ => std::path::PathBuf::from(format!("/tmp/netsim-{}", unsafe { libc::geteuid() })),
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn run_dir_of(sim: &str) -> String {
    format!("{}/{}", base_dir().display(), sim)
}

#[cfg(target_os = "linux")]
fn check_core(core: u32) -> Result<(), String> {
    let mut mask = [0u64; 16];
    if (core as usize) >= mask.len() * 64 {
        return Err(format!("core {core} is out of range"));
    }
    let rc = unsafe { libc::sched_getaffinity(0, (16 * 8) as _, mask.as_mut_ptr().cast()) };
    if rc != 0 {
        return Err(format!("sched_getaffinity failed: {}", io_err(&std::io::Error::last_os_error())));
    }
    if mask[(core / 64) as usize] & (1u64 << (core % 64)) == 0 {
        return Err(format!("core {core} is not in the current CPU affinity mask"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn io_err(e: &std::io::Error) -> String {
    e.to_string()
}

#[cfg(target_os = "linux")]
pub(crate) fn write_all(fd: libc::c_int, s: &[u8]) -> std::io::Result<()> {
    let mut b = s;
    while !b.is_empty() {
        let n = unsafe { libc::write(fd, b.as_ptr().cast(), b.len()) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(e);
        }
        if n == 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::WriteZero));
        }
        b = &b[n as usize..];
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn test_fd_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::port::LossModel;
    use crate::topo::parse_prob;

    #[test]
    fn durations_parse_with_checked_arithmetic() {
        assert_eq!(parse_duration("0").unwrap(), 0);
        assert_eq!(parse_duration("1ns").unwrap(), 1);
        assert_eq!(parse_duration("500us").unwrap(), 500_000);
        assert_eq!(parse_duration("20ms").unwrap(), 20_000_000);
        assert_eq!(parse_duration("2s").unwrap(), 2_000_000_000);
        assert!(parse_duration("").is_err());
        assert!(parse_duration("ms").is_err());
        assert!(parse_duration("20x").is_err());
        assert!(parse_duration("-1ms").is_err());
        assert!(parse_duration("18446744073709551615s").is_err());
    }

    #[test]
    fn rates_parse_and_reject_invalid() {
        assert_eq!(parse_rate("1Gbps").unwrap(), Some(1_000_000_000));
        assert_eq!(parse_rate("50Mbps").unwrap(), Some(50_000_000));
        assert_eq!(parse_rate("500Kbps").unwrap(), Some(500_000));
        assert_eq!(parse_rate("100bps").unwrap(), Some(100));
        assert_eq!(parse_rate("1.5Gbps").unwrap(), Some(1_500_000_000));
        assert_eq!(parse_rate("1Tbps").unwrap(), Some(1_000_000_000_000));
        assert_eq!(parse_rate("0").unwrap(), None);
        assert_eq!(parse_rate("0Mbps").unwrap(), None);
        assert!(parse_rate("").is_err());
        assert!(parse_rate("100").is_err());
        assert!(parse_rate("-1Mbps").is_err());
        assert!(parse_rate("NaNGbps").is_err());
        assert!(parse_rate("infMbps").is_err());
        assert!(parse_rate("0.1bps").is_err());
        assert!(parse_rate("2Tbps").is_err());
        assert!(parse_rate("1001Gbps").is_err());
        assert!(parse_rate("18446744073709551615Gbps").is_err());
    }

    #[test]
    fn sizes_parse_and_reject_zero_or_overflow() {
        assert_eq!(parse_size("512KB").unwrap(), 512_000);
        assert_eq!(parse_size("1MB").unwrap(), 1_000_000);
        assert_eq!(parse_size("2GB").unwrap(), 2_000_000_000);
        assert_eq!(parse_size("64B").unwrap(), 64);
        assert_eq!(parse_size("4KiB").unwrap(), 4 * 1024);
        assert_eq!(parse_size("64MiB").unwrap(), 64 * 1024 * 1024);
        assert_eq!(parse_size("2GiB").unwrap(), 2 * 1024 * 1024 * 1024);
        assert!(parse_size("0").is_err());
        assert!(parse_size("0B").is_err());
        assert!(parse_size("0KB").is_err());
        assert!(parse_size("0MiB").is_err());
        assert!(parse_size("-5KB").is_err());
        assert!(parse_size("18446744073709551615GB").is_err());
        assert!(parse_size("18446744073709551615GiB").is_err());
    }

    #[test]
    fn probs_corr_and_ge_validation() {
        assert!((parse_prob("5%").unwrap() - 0.05).abs() < 1e-12);
        assert!((parse_prob("0.05").unwrap() - 0.05).abs() < 1e-12);
        assert_eq!(parse_prob("0").unwrap(), 0.0);
        assert_eq!(parse_prob("100%").unwrap(), 1.0);
        assert!(parse_prob("NaN").is_err());
        assert!(parse_prob("inf").is_err());
        assert!(parse_prob("-0.1").is_err());
        assert!(parse_prob("1.01").is_err());
        assert!(parse_prob("101%").is_err());

        assert_eq!(parse_corr("0.0").unwrap(), 0.0);
        assert!((parse_corr("0.7").unwrap() - 0.7).abs() < 1e-12);
        assert!(parse_corr("1.0").is_err());
        assert!(parse_corr("-0.1").is_err());
        assert!(parse_corr("NaN").is_err());
        assert!(parse_corr("inf").is_err());

        assert_eq!(parse_loss_model("0.0", None, None, None, None).unwrap(), LossModel::None);
        assert_eq!(parse_loss_model("5%", None, None, None, None).unwrap(), LossModel::Bernoulli(0.05));
        assert_eq!(
            parse_loss_model("0", Some("0.02"), Some("0.2"), Some("1.0"), None).unwrap(),
            LossModel::GilbertElliott { p_bad: 0.02, p_good: 0.2, loss_bad: 1.0, loss_good: 0.0 }
        );
        assert!(parse_loss_model("0", Some("0.02"), Some("0.2"), None, None).is_err());
        assert!(parse_loss_model("0", None, None, None, Some("0.01")).is_err());
        assert!(parse_loss_model("0.01", Some("0.02"), Some("0.2"), Some("1.0"), None).is_err());
    }

    #[test]
    fn sim_names_are_restricted() {
        assert!(valid_sim("default"));
        assert!(valid_sim("a-b_c.d1"));
        assert!(!valid_sim(""));
        assert!(!valid_sim("."));
        assert!(!valid_sim(".."));
        assert!(!valid_sim(&"x".repeat(33)));
        assert!(!valid_sim("with space"));
        assert!(!valid_sim("semi;colon"));
    }
}
