#[cfg(target_os = "linux")]
mod control;
#[cfg(target_os = "linux")]
mod engine;
#[cfg(target_os = "linux")]
mod ns;
mod packet;
mod port;

use clap::{Parser, Subcommand};

use crate::port::{Framing, JitterDist, LossModel, PortConfig};

/// M1/M2 topology: machine `a` (10.0.0.1/24) <-> machine `b` (10.0.0.2/24),
/// two directional ports (`a->b` and `b->a`).
pub const MACHINES: [&str; 2] = ["a", "b"];
pub const IPS: [&str; 2] = ["10.0.0.1", "10.0.0.2"];

const MAX_BW_BPS: u64 = 1_000_000_000_000;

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
        #[arg(long, default_value = "0ms", value_name = "dur")]
        delay: String,
        #[arg(long, value_name = "dur")]
        delay_b2a: Option<String>,
        #[arg(long, default_value = "0", value_name = "dur")]
        jitter: String,
        #[arg(long, value_name = "dur")]
        jitter_b2a: Option<String>,
        #[arg(long, default_value = "exp", value_name = "exp|pareto|uniform")]
        jitter_dist: String,
        #[arg(long, default_value = "0.0", value_name = "rho", allow_hyphen_values = true)]
        jitter_corr: String,
        #[arg(long, default_value = "1Gbps", value_name = "rate")]
        bw: String,
        #[arg(long, value_name = "rate")]
        bw_b2a: Option<String>,
        #[arg(long, default_value = "512KB", value_name = "size")]
        buffer: String,
        #[arg(long, value_name = "size")]
        ecn_k: Option<String>,
        #[arg(long, default_value = "ethernet", value_name = "ethernet|none")]
        framing: String,
        #[arg(long, default_value = "0.0", value_name = "prob|pct", allow_hyphen_values = true)]
        loss: String,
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
        #[arg(long, default_value_t = 0, value_name = "u64")]
        seed: u64,
        #[arg(long, default_value = "default", value_name = "name")]
        sim: String,
        /// Pin the engine to this CPU (must be in the current affinity mask).
        #[arg(long, value_name = "n")]
        core: Option<u32>,
        /// Busy-wait up to this long before sleeping on the timerfd (<= 500us).
        #[arg(long, default_value = "0", value_name = "dur")]
        spin: String,
        #[arg(long, default_value_t = 1500, value_name = "bytes")]
        mtu: usize,
        #[arg(long, value_name = "bytes")]
        link_mtu: Option<usize>,
        #[arg(long, default_value_t = 67_108_864, value_name = "bytes")]
        max_inflight_bytes: u64,
        /// Skip the systemd user scope (degraded: detached children survive Ctrl-C).
        #[arg(long)]
        no_cgroup: bool,
    },
    /// Run a command on a machine.
    Exec {
        #[arg(long, default_value = "default", value_name = "name")]
        sim: String,
        machine: String,
        /// Command to exec.
        #[arg(trailing_var_arg = true, required = true)]
        cmd: Vec<String>,
    },
    /// Print engine stats.
    Stats {
        #[arg(long, default_value = "default", value_name = "name")]
        sim: String,
        #[arg(long)]
        reset: bool,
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
        } => {
            let spin_ns = parse_duration(&spin)?;
            if spin_ns > 500_000 {
                return Err(format!("--spin must be <= 500us, got {spin}"));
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

            let bw_a2b = parse_rate(&bw)?;
            let bw_rev = match bw_b2a {
                Some(ref s) => parse_rate(s)?,
                None => bw_a2b,
            };
            let delay_a2b = parse_duration(&delay)?;
            let delay_rev = match delay_b2a {
                Some(ref s) => parse_duration(s)?,
                None => delay_a2b,
            };
            let jitter_a2b = parse_duration(&jitter)?;
            let jitter_rev = match jitter_b2a {
                Some(ref s) => parse_duration(s)?,
                None => jitter_a2b,
            };
            let j_dist = parse_jitter_dist(&jitter_dist)?;
            let j_corr = parse_corr(&jitter_corr)?;
            let buffer_bytes = parse_size(&buffer)?;
            let ecn_k_bytes = ecn_k.as_deref().map(parse_size).transpose()?;
            if let Some(k) = ecn_k_bytes {
                if k > buffer_bytes {
                    return Err(format!("--ecn-k ({k} B) must be <= --buffer ({buffer_bytes} B)"));
                }
            }
            let frame = parse_framing(&framing)?;
            let loss_model = parse_loss_model(
                &loss,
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
                jitter_mean_ns: jitter_a2b,
                jitter_dist: j_dist,
                jitter_corr: j_corr,
                buffer_bytes,
                ecn_k_bytes,
                framing: frame,
                loss: loss_model,
            };
            let port_b2a = PortConfig {
                bw_bps: bw_rev,
                delay_ns: delay_rev,
                jitter_mean_ns: jitter_rev,
                ..port_a2b.clone()
            };

            #[cfg(target_os = "linux")]
            {
                if let Some(c) = core {
                    check_core(c)?;
                }
                let ctrl_path = format!("{}/control.sock", run_dir_of(&sim));
                if ctrl_path.len() >= 108 {
                    return Err(format!(
                        "control.sock path is {} bytes, must be < 108",
                        ctrl_path.len()
                    ));
                }
                ns::up(ns::Config {
                    sim,
                    delay_s: delay,
                    bw_s: bw,
                    seed,
                    spin_ns,
                    core,
                    mtu,
                    port_cfgs: [port_a2b, port_b2a],
                    max_inflight_bytes,
                    no_cgroup,
                })
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (core, max_inflight_bytes, no_cgroup, seed, port_a2b, port_b2a);
                Err("netsim runtime is only supported on Linux".into())
            }
        }
        Cmd::Exec { sim, machine, cmd } => {
            if !MACHINES.contains(&machine.as_str()) {
                return Err(format!("machine must be one of {}, got '{machine}'", MACHINES.join(", ")));
            }
            #[cfg(target_os = "linux")]
            {
                control::exec_client(&sim, &machine, cmd)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (sim, cmd);
                Err("netsim runtime is only supported on Linux".into())
            }
        }
        Cmd::Stats { sim, reset } => {
            #[cfg(target_os = "linux")]
            {
                control::stats_client(&sim, reset)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (sim, reset);
                Err("netsim runtime is only supported on Linux".into())
            }
        }
    }
}

fn err(msg: &str) -> ! {
    eprintln!("netsim: {msg}");
    std::process::exit(2)
}

/// Base directory holding one subdir per sim: `$XDG_RUNTIME_DIR/netsim` or `/tmp/netsim-<uid>`.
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

fn parse_duration(s: &str) -> Res<u64> {
    // Longest unit first: "ns", "us" and "ms" all end in 's'.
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

fn parse_rate(s: &str) -> Res<Option<u64>> {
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

fn parse_size(s: &str) -> Res<u64> {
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

fn parse_prob(s: &str) -> Res<f64> {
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

fn parse_corr(s: &str) -> Res<f64> {
    if s.is_empty() || s.trim() != s {
        return Err(format!("invalid correlation '{s}'"));
    }
    let r: f64 = s.parse().map_err(|_| format!("invalid correlation '{s}'"))?;
    if !r.is_finite() || !(0.0..1.0).contains(&r) {
        return Err(format!("--jitter-corr must be finite in [0.0, 1.0), got '{s}'"));
    }
    Ok(r)
}

fn parse_jitter_dist(s: &str) -> Res<JitterDist> {
    match s {
        "exp" => Ok(JitterDist::Exp),
        "pareto" => Ok(JitterDist::Pareto),
        "uniform" => Ok(JitterDist::Uniform),
        _ => Err(format!("--jitter-dist must be exp, pareto, or uniform, got '{s}'")),
    }
}

fn parse_framing(s: &str) -> Res<Framing> {
    match s {
        "ethernet" => Ok(Framing::Ethernet),
        "none" => Ok(Framing::None),
        _ => Err(format!("--framing must be ethernet or none, got '{s}'")),
    }
}

fn parse_loss_model(
    loss: &str,
    ge_p_bad: Option<&str>,
    ge_p_good: Option<&str>,
    ge_loss_bad: Option<&str>,
    ge_loss_good: Option<&str>,
) -> Res<LossModel> {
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

fn valid_sim(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name != "."
        && name != ".."
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Reject a core outside the current process's affinity mask.
#[cfg(target_os = "linux")]
fn check_core(core: u32) -> Result<(), String> {
    let mut mask = [0u64; 16];
    if (core as usize) >= mask.len() * 64 {
        return Err(format!("core {core} is out of range"));
    }
    // SAFETY: mask is 128 bytes, the size of a kernel cpu_set_t on x86_64.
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

/// Write every byte of `s` to a blocking file descriptor, retrying EINTR.
#[cfg(target_os = "linux")]
pub(crate) fn write_all(fd: libc::c_int, s: &[u8]) -> std::io::Result<()> {
    let mut b = s;
    while !b.is_empty() {
        // SAFETY: b is a valid read slice for b.len() bytes.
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

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(parse_size("0").is_err());
        assert!(parse_size("0B").is_err());
        assert!(parse_size("0KB").is_err());
        assert!(parse_size("-5KB").is_err());
        assert!(parse_size("18446744073709551615GB").is_err());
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
        // Partial GE flags rejected
        assert!(parse_loss_model("0", Some("0.02"), Some("0.2"), None, None).is_err());
        assert!(parse_loss_model("0", None, None, None, Some("0.01")).is_err());
        // Mutual exclusion with --loss > 0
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
