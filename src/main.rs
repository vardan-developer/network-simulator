mod control;
mod engine;
mod ns;

use clap::{Parser, Subcommand};

/// M1 topology: machine `a` (10.0.0.1/24) <-> machine `b` (10.0.0.2/24),
/// two directional ports both carrying `--delay`.
pub const MACHINES: [&str; 2] = ["a", "b"];
pub const IPS: [&str; 2] = ["10.0.0.1", "10.0.0.2"];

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
        Cmd::Up { delay, sim, core, spin, mtu, max_inflight_bytes, no_cgroup } => {
            let delay_ns = parse_duration(&delay)?;
            let spin_ns = parse_duration(&spin)?;
            if spin_ns > 500_000 {
                return Err(format!("--spin must be <= 500us, got {spin}"));
            }
            if !(68..=65535).contains(&mtu) {
                return Err(format!("--mtu must be 68..=65535, got {mtu}"));
            }
            if let Some(c) = core {
                check_core(c)?;
            }
            if !valid_sim(&sim) {
                return Err(format!("--sim must be 1..=32 chars of [A-Za-z0-9._-], got '{sim}'"));
            }
            let ctrl_path = format!("{}/control.sock", run_dir_of(&sim));
            if ctrl_path.len() >= 108 {
                return Err(format!("control.sock path is {} bytes, must be < 108", ctrl_path.len()));
            }
            ns::up(ns::Config {
                sim,
                delay_s: delay,
                delay_ns,
                spin_ns,
                core,
                mtu,
                max_inflight_bytes,
                no_cgroup,
            })
        }
        Cmd::Exec { sim, machine, cmd } => {
            if !MACHINES.contains(&machine.as_str()) {
                return Err(format!("machine must be one of {}, got '{machine}'", MACHINES.join(", ")));
            }
            control::exec_client(&sim, &machine, cmd)
        }
        Cmd::Stats { sim, reset } => control::stats_client(&sim, reset),
    }
}

fn err(msg: &str) -> ! {
    eprintln!("netsim: {msg}");
    std::process::exit(2)
}

/// Base directory holding one subdir per sim: `$XDG_RUNTIME_DIR/netsim` or `/tmp/netsim-<uid>`.
pub(crate) fn base_dir() -> std::path::PathBuf {
    match std::env::var_os("XDG_RUNTIME_DIR") {
        Some(d) if !d.is_empty() => std::path::Path::new(&d).join("netsim"),
        _ => std::path::PathBuf::from(format!("/tmp/netsim-{}", unsafe { libc::geteuid() })),
    }
}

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

fn valid_sim(name: &str) -> bool {
    name.len() >= 1
        && name.len() <= 32
        && name != "."
        && name != ".."
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Reject a core outside the current process's affinity mask.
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

pub(crate) fn io_err(e: &std::io::Error) -> String {
    e.to_string()
}

/// Write every byte of `s` to a blocking file descriptor, retrying EINTR.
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
