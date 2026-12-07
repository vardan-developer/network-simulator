//! Host capability preflight diagnostics (`netsim doctor`), capacity estimation, reversible
//! `--fix` host tuning suggestions, and optional micro-benchmark (`--bench`).

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use crate::topo::{
    DEFAULT_MAX_CLIENTS, DEFAULT_MAX_HTTP_CONNS, MAX_NODES, compute_needed_fds,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct CheckResult {
    pub id: String,
    pub status: CheckStatus,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BenchStatus {
    NotRequested,
    Skipped,
    Ok,
    Failed,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct BenchReport {
    pub boot_ms: f64,
    pub teardown_ms: f64,
    pub rtt_iters: u64,
    pub rtt_warmup: u64,
    pub rtt_min_us: f64,
    pub rtt_p50_us: f64,
    pub rtt_p99_us: f64,
    pub rtt_max_us: f64,
    pub throughput_duration_ms: u64,
    pub throughput_mbps: f64,
    pub lateness_p50_us: Option<f64>,
    pub lateness_p99_us: Option<f64>,
    pub tun_write_p50_us: Option<f64>,
    pub tun_write_p99_us: Option<f64>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct CapacityEstimate {
    pub open_fds_baseline: usize,
    pub rlimit_nofile_soft: u64,
    pub rlimit_nofile_hard: Option<u64>,
    pub fs_nr_open: Option<u64>,
    pub max_net_ns: Option<u64>,
    pub max_uts_ns: Option<u64>,
    pub max_user_ns: Option<u64>,
    pub mem_total_mib: u64,
    pub mem_avail_mib: u64,
    pub cgroup_mem_avail_mib: Option<u64>,
    pub run_dir_avail_mib: Option<u64>,
    pub run_dir_avail_inodes: Option<u64>,
    pub scope_pids_avail: Option<u64>,
    pub cgroup_descendants_avail: Option<u64>,
    pub cpus: usize,
    pub max_by_nofile_soft: u64,
    pub max_by_nofile_hard: Option<u64>,
    pub max_by_ns_ceiling: Option<u64>,
    pub max_by_cgroup_dirs: Option<u64>,
    pub max_by_ram_est: u64,
    pub est_max_machines_upper_bound: u64,
    pub bottleneck: String,
    pub default_toml_max_nodes: usize,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct DoctorReport {
    pub ok: bool,
    pub verdict: String,
    pub fail_count: usize,
    pub warn_count: usize,
    pub checks: Vec<CheckResult>,
    pub capacity: Option<CapacityEstimate>,
    pub bench_status: BenchStatus,
    pub bench_error: Option<String>,
    pub bench: Option<BenchReport>,
}

#[derive(Debug, Clone)]
pub struct CapacityInput {
    pub open_fds_baseline: usize,
    pub rlimit_nofile_soft: u64,
    pub rlimit_nofile_hard: Option<u64>,
    pub fs_nr_open: Option<u64>,
    pub max_net_ns: Option<u64>,
    pub max_uts_ns: Option<u64>,
    pub max_user_ns: Option<u64>,
    pub mem_total_mib: u64,
    pub mem_avail_mib: u64,
    pub cgroup_mem_avail_mib: Option<u64>,
    pub run_dir_avail_mib: Option<u64>,
    pub run_dir_avail_inodes: Option<u64>,
    pub scope_pids_avail: Option<u64>,
    pub cgroup_descendants_avail: Option<u64>,
    pub cpus: usize,
}

pub fn compute_capacity(inp: &CapacityInput) -> CapacityEstimate {
    let fixed_fds = compute_needed_fds(
        inp.open_fds_baseline,
        0,
        0,
        DEFAULT_MAX_CLIENTS,
        DEFAULT_MAX_HTTP_CONNS,
        false,
        None,
        0,
    ) as u64;
    let max_by_nofile_soft = inp.rlimit_nofile_soft.saturating_sub(fixed_fds) / 3;
    let max_by_nofile_hard = inp
        .rlimit_nofile_hard
        .map(|h| h.saturating_sub(fixed_fds) / 3);
    let max_by_ns_ceiling = if inp.max_user_ns == Some(0) {
        Some(0)
    } else {
        match (inp.max_net_ns, inp.max_uts_ns) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    };
    let max_by_cgroup_dirs = inp
        .cgroup_descendants_avail
        .map(|d| d.saturating_sub(3) / 2);
    let eff_mem_mib = match inp.cgroup_mem_avail_mib {
        Some(cg) => inp.mem_avail_mib.min(cg),
        None => inp.mem_avail_mib,
    };
    let max_by_ram_est = (eff_mem_mib.saturating_mul(75) / 100) / 2;

    let mut best = max_by_ram_est;
    let mut bottleneck = if inp
        .cgroup_mem_avail_mib
        .is_some_and(|cg| cg < inp.mem_avail_mib)
    {
        "cgroup_memory".to_string()
    } else {
        "host_ram".to_string()
    };

    if let Some(h) = max_by_nofile_hard {
        if h < best {
            best = h;
            bottleneck = "rlimit_nofile_hard".to_string();
        }
    }
    if let Some(ns) = max_by_ns_ceiling {
        if ns < best {
            best = ns;
            bottleneck = if inp.max_user_ns == Some(0) {
                "user.max_user_namespaces".to_string()
            } else if inp.max_net_ns.is_some_and(|a| Some(a) == Some(ns)) {
                "user.max_net_namespaces".to_string()
            } else {
                "user.max_uts_namespaces".to_string()
            };
        }
    }
    if let Some(cg) = max_by_cgroup_dirs {
        if cg < best {
            best = cg;
            bottleneck = "cgroup.max.descendants".to_string();
        }
    }

    CapacityEstimate {
        open_fds_baseline: inp.open_fds_baseline,
        rlimit_nofile_soft: inp.rlimit_nofile_soft,
        rlimit_nofile_hard: inp.rlimit_nofile_hard,
        fs_nr_open: inp.fs_nr_open,
        max_net_ns: inp.max_net_ns,
        max_uts_ns: inp.max_uts_ns,
        max_user_ns: inp.max_user_ns,
        mem_total_mib: inp.mem_total_mib,
        mem_avail_mib: inp.mem_avail_mib,
        cgroup_mem_avail_mib: inp.cgroup_mem_avail_mib,
        run_dir_avail_mib: inp.run_dir_avail_mib,
        run_dir_avail_inodes: inp.run_dir_avail_inodes,
        scope_pids_avail: inp.scope_pids_avail,
        cgroup_descendants_avail: inp.cgroup_descendants_avail,
        cpus: inp.cpus,
        max_by_nofile_soft,
        max_by_nofile_hard,
        max_by_ns_ceiling,
        max_by_cgroup_dirs,
        max_by_ram_est,
        est_max_machines_upper_bound: best,
        bottleneck,
        default_toml_max_nodes: MAX_NODES,
    }
}

pub(crate) fn diagnose_userns_error(
    errno: i32,
    apparmor_restrict: Option<u64>,
    unpriv_clone: Option<u64>,
    max_user_ns: Option<u64>,
) -> String {
    if errno == libc::ENOSPC {
        let lim = max_user_ns
            .map(|v| v.to_string())
            .unwrap_or_else(|| "unknown".into());
        return format!(
            "user namespace ceiling reached (ENOSPC; user.max_user_namespaces={lim}); free idle namespaces or run `sudo sysctl -w user.max_user_namespaces=32768`"
        );
    }
    if errno == libc::EPERM || errno == libc::EACCES {
        if apparmor_restrict == Some(1) {
            return "blocked by Ubuntu/AppArmor unprivileged userns restriction (kernel.apparmor_restrict_unprivileged_userns=1); add an AppArmor profile for netsim or run `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`".to_string();
        }
        if unpriv_clone == Some(0) {
            return "unprivileged user namespaces disabled (kernel.unprivileged_userns_clone=0); run `sudo sysctl -w kernel.unprivileged_userns_clone=1`".to_string();
        }
        return "permission denied creating user namespace (check seccomp/container userns policy or AppArmor)".to_string();
    }
    std::io::Error::from_raw_os_error(errno).to_string()
}

pub fn parse_kernel_version(release: &str) -> Option<(u64, u64)> {
    let mut parts = release.split(['.', '-', '+']);
    let maj = parts.next()?.parse::<u64>().ok()?;
    let min = parts.next()?.parse::<u64>().ok()?;
    Some((maj, min))
}

pub fn parse_os_release_pretty(txt: &str) -> Option<String> {
    for line in txt.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("PRETTY_NAME=") {
            let val = rest.trim().trim_matches('"').trim_matches('\'');
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

pub fn parse_meminfo_mib(txt: &str) -> (u64, u64) {
    let mut total_kib = 0u64;
    let mut avail_kib = 0u64;
    for line in txt.lines() {
        let mut it = line.split_whitespace();
        match (it.next(), it.next()) {
            (Some("MemTotal:"), Some(v)) => total_kib = v.parse().unwrap_or(0),
            (Some("MemAvailable:"), Some(v)) => avail_kib = v.parse().unwrap_or(0),
            _ => {}
        }
    }
    (total_kib / 1024, avail_kib / 1024)
}

pub fn finalize_report(
    checks: Vec<CheckResult>,
    capacity: Option<CapacityEstimate>,
    bench_status: BenchStatus,
    bench_error: Option<String>,
    bench: Option<BenchReport>,
) -> (DoctorReport, i32) {
    let fail_count = checks.iter().filter(|c| c.status == CheckStatus::Fail).count();
    let warn_count = checks.iter().filter(|c| c.status == CheckStatus::Warn).count();
    let ok = fail_count == 0 && bench_status != BenchStatus::Failed;
    let (verdict, exit_code) = if fail_count > 0 {
        ("blocked".to_string(), 1)
    } else if bench_status == BenchStatus::Failed {
        ("bench_failed".to_string(), 1)
    } else if warn_count > 0 {
        ("ready_with_warnings".to_string(), 0)
    } else {
        ("ready".to_string(), 0)
    };
    (
        DoctorReport {
            ok,
            verdict,
            fail_count,
            warn_count,
            checks,
            capacity,
            bench_status,
            bench_error,
            bench,
        },
        exit_code,
    )
}

pub fn run(bench: bool, json_out: bool, fix: bool, yes: bool) -> crate::Res<i32> {
    if yes && !fix {
        return Err("--yes requires --fix".into());
    }
    let is_tty = unsafe {
        libc::isatty(libc::STDIN_FILENO) == 1 && libc::isatty(libc::STDOUT_FILENO) == 1
    };
    if fix && !yes && (!is_tty || json_out) {
        return Err("--fix requires an interactive TTY or --yes".into());
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = is_tty;
        let checks = vec![CheckResult {
            id: "platform".into(),
            status: CheckStatus::Fail,
            summary: "netsim runtime requires Linux (namespaces, /dev/net/tun, cgroups v2)".into(),
            detail: Some(format!("current OS: {}", std::env::consts::OS)),
            fix: Some("Run netsim doctor on a Linux host or VM".into()),
        }];
        let b_status = if bench { BenchStatus::Skipped } else { BenchStatus::NotRequested };
        let (report, code) = finalize_report(checks, None, b_status, None, None);
        if json_out {
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
        } else {
            print_human(&report);
        }
        Ok(code)
    }

    #[cfg(target_os = "linux")]
    {
        linux::run_linux(bench, json_out, fix, yes, is_tty)
    }
}

#[cfg(not(target_os = "linux"))]
fn print_human(report: &DoctorReport) {
    println!("netsim doctor: {}", report.verdict);
    for c in &report.checks {
        let tag = match c.status {
            CheckStatus::Ok => "ok",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
        };
        println!("  [{tag}] {}: {}", c.id, c.summary);
        if let Some(ref f) = c.fix {
            println!("         fix: {f}");
        }
    }
}

#[cfg(target_os = "linux")]
#[doc(hidden)]
pub fn ns_probe_main() -> crate::Res<()> {
    linux::ns_probe_main()
}

#[cfg(target_os = "linux")]
#[doc(hidden)]
pub fn cgroup_probe_main() -> crate::Res<()> {
    linux::cgroup_probe_main()
}

#[cfg(target_os = "linux")]
#[doc(hidden)]
pub fn bench_worker_main(mode: &str, addr: Option<&str>, arg: Option<u64>) -> crate::Res<()> {
    linux::bench_worker_main(mode, addr, arg)
}

#[cfg(target_os = "linux")]
pub(crate) fn affinity_cpu_count() -> usize {
    linux::affinity_cpu_count()
}

#[cfg(not(target_os = "linux"))]
#[doc(hidden)]
pub fn ns_probe_main() -> crate::Res<()> {
    Err("only supported on Linux".into())
}

#[cfg(not(target_os = "linux"))]
#[doc(hidden)]
pub fn cgroup_probe_main() -> crate::Res<()> {
    Err("only supported on Linux".into())
}

#[cfg(not(target_os = "linux"))]
#[doc(hidden)]
pub fn bench_worker_main(_mode: &str, _addr: Option<&str>, _arg: Option<u64>) -> crate::Res<()> {
    Err("only supported on Linux".into())
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::ffi::CString;
    use std::fs::{DirBuilder, OpenOptions};
    use std::io::{self, BufRead, ErrorKind, Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{self, Receiver};
    use std::time::{Duration, Instant};

    const MAX_CAPTURE_BYTES: usize = 64 * 1024;

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum FixAction {
        Modprobe(Vec<&'static str>),
        Sysctl { key: &'static str, value: String },
    }

    impl FixAction {
        fn display_cmd(&self) -> String {
            let prefix = if unsafe { libc::geteuid() } == 0 { "" } else { "sudo " };
            match self {
                FixAction::Modprobe(mods) if mods.len() > 1 => {
                    format!("{prefix}modprobe -a {}", mods.join(" "))
                }
                FixAction::Modprobe(mods) => format!("{prefix}modprobe {}", mods.join(" ")),
                FixAction::Sysctl { key, value } => format!("{prefix}sysctl -w {key}={value}"),
            }
        }

        fn apply(&self, quiet_stdout: bool) -> crate::Res<()> {
            let is_root = unsafe { libc::geteuid() } == 0;
            let mut cmd = if is_root {
                match self {
                    FixAction::Modprobe(_) => Command::new("modprobe"),
                    FixAction::Sysctl { .. } => Command::new("sysctl"),
                }
            } else {
                let mut c = Command::new("sudo");
                c.arg("--");
                match self {
                    FixAction::Modprobe(_) => {
                        c.arg("modprobe");
                    }
                    FixAction::Sysctl { .. } => {
                        c.arg("sysctl");
                    }
                }
                c
            };
            match self {
                FixAction::Modprobe(mods) => {
                    if mods.len() > 1 {
                        cmd.arg("-a");
                    }
                    for m in mods {
                        cmd.arg(m);
                    }
                }
                FixAction::Sysctl { key, value } => {
                    cmd.args(["-w", &format!("{key}={value}")]);
                }
            }
            if quiet_stdout {
                cmd.stdout(Stdio::from(std::io::stderr()));
            }
            let status = cmd
                .status()
                .map_err(|e| format!("failed to run {}: {e}", self.display_cmd()))?;
            if !status.success() {
                return Err(format!("{} exited with {status}", self.display_cmd()));
            }
            Ok(())
        }
    }

    fn dedup_fixes(raw: Vec<FixAction>) -> Vec<FixAction> {
        let mut mods: Vec<&'static str> = Vec::new();
        let mut sysctls: Vec<(&'static str, String)> = Vec::new();
        for f in raw {
            match f {
                FixAction::Modprobe(ms) => {
                    for m in ms {
                        if !mods.contains(&m) {
                            mods.push(m);
                        }
                    }
                }
                FixAction::Sysctl { key, value } => {
                    if !sysctls.iter().any(|(k, _)| *k == key) {
                        sysctls.push((key, value));
                    }
                }
            }
        }
        let mut out = Vec::new();
        if !mods.is_empty() {
            out.push(FixAction::Modprobe(mods));
        }
        for (key, value) in sysctls {
            out.push(FixAction::Sysctl { key, value });
        }
        out
    }

    fn read_u64_sysctl(path: &str) -> Option<u64> {
        std::fs::read_to_string(path).ok()?.trim().parse::<u64>().ok()
    }

    fn read_str_file(path: &str) -> Option<String> {
        std::fs::read_to_string(path).ok().map(|s| s.trim().to_string())
    }

    fn find_in_path(bin: &str) -> Option<PathBuf> {
        let path_var = std::env::var_os("PATH")?;
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(bin);
            if let Ok(meta) = std::fs::metadata(&cand) {
                if meta.is_file() && (meta.permissions().mode() & 0o111) != 0 {
                    return Some(cand);
                }
            }
        }
        None
    }

    struct BoundedResult {
        status: Option<ExitStatus>,
        stdout: String,
        stderr: String,
        timed_out: bool,
        interrupted: bool,
    }

    fn spawn_drain_thread<R: Read + Send + 'static>(
        mut reader: R,
        line_tx: Option<mpsc::Sender<String>>,
    ) -> std::thread::JoinHandle<String> {
        std::thread::spawn(move || {
            let mut acc = Vec::new();
            let mut line_buf = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                match reader.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => {
                        let chunk = &tmp[..n];
                        if acc.len() < MAX_CAPTURE_BYTES {
                            let take = (MAX_CAPTURE_BYTES - acc.len()).min(n);
                            acc.extend_from_slice(&chunk[..take]);
                        }
                        if let Some(ref tx) = line_tx {
                            line_buf.extend_from_slice(chunk);
                            while let Some(pos) = line_buf.iter().position(|&b| b == b'\n') {
                                let line = String::from_utf8_lossy(&line_buf[..pos])
                                    .trim_end_matches('\r')
                                    .to_string();
                                line_buf.drain(..=pos);
                                let _ = tx.send(line);
                            }
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            if let Some(ref tx) = line_tx {
                if !line_buf.is_empty() {
                    let line = String::from_utf8_lossy(&line_buf)
                        .trim_end_matches('\r')
                        .to_string();
                    let _ = tx.send(line);
                }
            }
            String::from_utf8_lossy(&acc).to_string()
        })
    }

    fn run_bounded(
        cmd: &mut Command,
        timeout: Duration,
        sig_flag: Option<&AtomicBool>,
    ) -> crate::Res<BoundedResult> {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        unsafe {
            cmd.pre_exec(|| {
                libc::setpgid(0, 0);
                Ok(())
            });
        }
        let mut child = cmd.spawn().map_err(|e| format!("spawn: {e}"))?;
        let pgid = child.id() as libc::pid_t;
        let out_h = spawn_drain_thread(child.stdout.take().unwrap(), None);
        let err_h = spawn_drain_thread(child.stderr.take().unwrap(), None);
        let deadline = Instant::now() + timeout;

        let mut timed_out = false;
        let mut interrupted = false;
        let status = loop {
            if let Some(s) = child.try_wait().map_err(|e| format!("wait: {e}"))? {
                break Some(s);
            }
            if sig_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
                interrupted = true;
                unsafe { libc::kill(-pgid, libc::SIGKILL) };
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            if Instant::now() >= deadline {
                timed_out = true;
                unsafe { libc::kill(-pgid, libc::SIGKILL) };
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let stdout = out_h.join().unwrap_or_default();
        let stderr = err_h.join().unwrap_or_default();
        Ok(BoundedResult { status, stdout, stderr, timed_out, interrupted })
    }

    #[derive(serde::Deserialize)]
    struct CgroupProbeOut {
        controllers: Vec<String>,
        pids_avail: Option<u64>,
        descendants_avail: Option<u64>,
        mem_avail_mib: Option<u64>,
        cgroup_kill_missing: bool,
    }

    struct CgroupCeilings {
        pids_avail: Option<u64>,
        descendants_avail: Option<u64>,
        mem_avail_mib: Option<u64>,
        cgroup_kill_missing: bool,
    }

    fn collect_checks_and_fixes(exe: &Path) -> (Vec<CheckResult>, Option<CapacityEstimate>, Vec<FixAction>) {
        let mut checks = Vec::new();
        let mut fixes = Vec::new();

        if unsafe { libc::geteuid() } == 0 {
            checks.push(CheckResult {
                id: "privilege".into(),
                status: CheckStatus::Warn,
                summary: "running as root (uid=0): unprivileged userns and systemd --user cgroup checks do not reflect normal non-root behavior; run 'netsim doctor' without sudo".into(),
                detail: None,
                fix: Some("Run `netsim doctor` as your normal non-root user".into()),
            });
        }

        // 1. Kernel & OS (placeholder updated if cgroup.kill observed missing)
        let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
        let (release, arch) = if unsafe { libc::uname(&mut uts) } == 0 {
            let rel = unsafe { std::ffi::CStr::from_ptr(uts.release.as_ptr()) }
                .to_string_lossy()
                .to_string();
            let mach = unsafe { std::ffi::CStr::from_ptr(uts.machine.as_ptr()) }
                .to_string_lossy()
                .to_string();
            (rel, mach)
        } else {
            ("unknown".into(), "unknown".into())
        };
        let os_pretty = std::fs::read_to_string("/etc/os-release")
            .ok()
            .and_then(|s| parse_os_release_pretty(&s))
            .unwrap_or_else(|| "Linux".into());
        let kver = parse_kernel_version(&release);
        let kernel_idx = checks.len();
        let (k_status, k_detail, k_fix) = match kver {
            Some((maj, min)) if (maj, min) < (5, 15) => (
                CheckStatus::Warn,
                Some(format!(
                    "kernel {maj}.{min} is older than recommended 5.15+ (cgroup.kill and full rootless features require >= 5.15)"
                )),
                Some("Upgrade to Linux kernel 5.15 or newer".into()),
            ),
            _ => (CheckStatus::Ok, None, None),
        };
        checks.push(CheckResult {
            id: "kernel".into(),
            status: k_status,
            summary: format!("{os_pretty} (kernel {release}, {arch})"),
            detail: k_detail,
            fix: k_fix,
        });

        // 2. tun
        let tun_fd = unsafe {
            libc::open(
                c"/dev/net/tun".as_ptr(),
                libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if tun_fd >= 0 {
            unsafe { libc::close(tun_fd) };
            checks.push(CheckResult {
                id: "tun".into(),
                status: CheckStatus::Ok,
                summary: "/dev/net/tun is readable and writable".into(),
                detail: None,
                fix: None,
            });
        } else {
            let e = io::Error::last_os_error();
            let errno = e.raw_os_error().unwrap_or(0);
            if matches!(errno, libc::ENOENT | libc::ENODEV) {
                fixes.push(FixAction::Modprobe(vec!["tun"]));
            }
            checks.push(CheckResult {
                id: "tun".into(),
                status: CheckStatus::Fail,
                summary: format!("cannot open /dev/net/tun: {e}"),
                detail: None,
                fix: Some("sudo modprobe tun && sudo chmod 666 /dev/net/tun (or container --device /dev/net/tun)".into()),
            });
        }

        // 2b. fuse (optional: required only for [[share]] / [[node.mount]] network filesystems)
        let fuse_fd = unsafe {
            libc::open(
                c"/dev/fuse".as_ptr(),
                libc::O_RDWR | libc::O_CLOEXEC,
            )
        };
        if fuse_fd >= 0 {
            unsafe { libc::close(fuse_fd) };
            checks.push(CheckResult {
                id: "fuse".into(),
                status: CheckStatus::Ok,
                summary: "/dev/fuse is readable and writable ([[share]] network FS ready)".into(),
                detail: None,
                fix: None,
            });
        } else {
            let e = io::Error::last_os_error();
            checks.push(CheckResult {
                id: "fuse".into(),
                status: CheckStatus::Warn,
                summary: format!("/dev/fuse unavailable ({e}); [[share]] network mounts will be unavailable"),
                detail: None,
                fix: Some("sudo modprobe fuse && sudo chmod 666 /dev/fuse (or container --device /dev/fuse)".into()),
            });
        }

        // 4. namespaces (self-exec 3-stage probe)
        let mut ns_cmd = Command::new(exe);
        ns_cmd.arg("__doctor-ns-probe");
        match run_bounded(&mut ns_cmd, Duration::from_secs(5), None) {
            Ok(res) if res.status.is_some_and(|s| s.success()) => {
                checks.push(CheckResult {
                    id: "namespaces".into(),
                    status: CheckStatus::Ok,
                    summary: "userns, netns+utsns+tun+netlink, and mntns verified".into(),
                    detail: Some(res.stdout.trim().to_string()).filter(|s| !s.is_empty()),
                    fix: None,
                });
            }
            Ok(res) => {
                let parsed: Option<serde_json::Value> = serde_json::from_str(res.stdout.trim()).ok();
                let stage = parsed.as_ref().and_then(|v| v.get("stage")).and_then(|s| s.as_str()).unwrap_or("unknown");
                let err_msg = parsed.as_ref().and_then(|v| v.get("error")).and_then(|s| s.as_str()).unwrap_or("");
                let errno = parsed.as_ref().and_then(|v| v.get("errno")).and_then(|e| e.as_i64()).unwrap_or(0) as i32;

                let apparmor = read_u64_sysctl("/proc/sys/kernel/apparmor_restrict_unprivileged_userns");
                let unpriv = read_u64_sysctl("/proc/sys/kernel/unprivileged_userns_clone");
                let max_user_ns = read_u64_sysctl("/proc/sys/user/max_user_namespaces");

                let fix_hint = if stage == "userns" && errno != 0 {
                    if errno == libc::ENOSPC {
                        fixes.push(FixAction::Sysctl { key: "user.max_user_namespaces", value: "32768".into() });
                    } else if matches!(errno, libc::EPERM | libc::EACCES) {
                        if apparmor == Some(1) {
                            fixes.push(FixAction::Sysctl {
                                key: "kernel.apparmor_restrict_unprivileged_userns",
                                value: "0".into(),
                            });
                        } else if unpriv == Some(0) {
                            fixes.push(FixAction::Sysctl {
                                key: "kernel.unprivileged_userns_clone",
                                value: "1".into(),
                            });
                        }
                    }
                    diagnose_userns_error(errno, apparmor, unpriv, max_user_ns)
                } else if res.timed_out {
                    "namespace probe timed out after 5s".into()
                } else if err_msg.is_empty() {
                    format!("probe exited with {:?}: {}", res.status, res.stderr.trim())
                } else {
                    err_msg.to_string()
                };
                checks.push(CheckResult {
                    id: "namespaces".into(),
                    status: CheckStatus::Fail,
                    summary: format!("namespace probe failed at stage '{stage}' (errno={errno})"),
                    detail: Some(err_msg.to_string()).filter(|s| !s.is_empty()),
                    fix: Some(fix_hint),
                });
            }
            Err(e) => {
                checks.push(CheckResult {
                    id: "namespaces".into(),
                    status: CheckStatus::Fail,
                    summary: format!("failed to launch __doctor-ns-probe: {e}"),
                    detail: None,
                    fix: None,
                });
            }
        }

        // 5. cgroups (cgroup v2 + systemd-run --user --scope live freeze/thaw/kill)
        let mut cg_ceilings = CgroupCeilings {
            pids_avail: None,
            descendants_avail: None,
            mem_avail_mib: None,
            cgroup_kill_missing: false,
        };
        let is_cg2 = is_cgroup_v2_mounted();
        let user_name = std::env::var("USER").unwrap_or_else(|_| "$(whoami)".into());
        let cg_fix = format!(
            "loginctl enable-linger {user_name} # and ensure XDG_RUNTIME_DIR/systemd user D-Bus session is active"
        );
        if !is_cg2 {
            checks.push(CheckResult {
                id: "cgroups".into(),
                status: CheckStatus::Warn,
                summary: "degraded mode: /sys/fs/cgroup is not cgroup v2; `netsim up` works, but `fault pause`/`crash`/`restart` require cgroup v2 delegation and detached exec children may survive Ctrl-C".into(),
                detail: None,
                fix: Some(cg_fix),
            });
        } else if find_in_path("systemd-run").is_none() {
            checks.push(CheckResult {
                id: "cgroups".into(),
                status: CheckStatus::Warn,
                summary: "degraded mode: `systemd-run` not found; `netsim up` works, but `fault pause`/`crash`/`restart` require cgroup v2 delegation and detached exec children may survive Ctrl-C".into(),
                detail: None,
                fix: Some(cg_fix),
            });
        } else {
            let mut cg_cmd = Command::new("systemd-run");
            cg_cmd.args(["--user", "--scope", "-p", "Delegate=yes", "--quiet", "--"]);
            cg_cmd.arg(exe).arg("__doctor-cgroup-probe");
            match run_bounded(&mut cg_cmd, Duration::from_secs(5), None) {
                Ok(res) if res.status.is_some_and(|s| s.success()) => {
                    if let Ok(out) = serde_json::from_str::<CgroupProbeOut>(res.stdout.trim()) {
                        cg_ceilings.pids_avail = out.pids_avail;
                        cg_ceilings.descendants_avail = out.descendants_avail;
                        cg_ceilings.mem_avail_mib = out.mem_avail_mib;
                        cg_ceilings.cgroup_kill_missing = out.cgroup_kill_missing;
                        checks.push(CheckResult {
                            id: "cgroups".into(),
                            status: CheckStatus::Ok,
                            summary: "full mode: pause/crash/restart & leak-free teardown verified".into(),
                            detail: Some(format!(
                                "controllers=[{}]",
                                out.controllers.join(" ")
                            )),
                            fix: None,
                        });
                    } else {
                        checks.push(CheckResult {
                            id: "cgroups".into(),
                            status: CheckStatus::Warn,
                            summary: "degraded mode: cgroup probe returned unparseable output".into(),
                            detail: Some(res.stdout.trim().to_string()),
                            fix: Some(cg_fix),
                        });
                    }
                }
                Ok(res) => {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(res.stdout.trim()) {
                        if v.get("cgroup_kill_missing").and_then(|b| b.as_bool()) == Some(true) {
                            cg_ceilings.cgroup_kill_missing = true;
                        }
                    }
                    let why = if res.timed_out {
                        "systemd-run cgroup probe timed out after 5s".to_string()
                    } else {
                        let tail = if !res.stdout.trim().is_empty() {
                            res.stdout.trim().to_string()
                        } else {
                            res.stderr.trim().to_string()
                        };
                        format!("cgroup probe failed: {tail}")
                    };
                    checks.push(CheckResult {
                        id: "cgroups".into(),
                        status: CheckStatus::Warn,
                        summary: "degraded mode: `netsim up` works, but `fault pause`/`crash`/`restart` require cgroup v2 delegation and detached exec children may survive Ctrl-C".into(),
                        detail: Some(why),
                        fix: Some(cg_fix),
                    });
                }
                Err(e) => {
                    checks.push(CheckResult {
                        id: "cgroups".into(),
                        status: CheckStatus::Warn,
                        summary: "degraded mode: failed to run systemd-run cgroup probe".into(),
                        detail: Some(e),
                        fix: Some(cg_fix),
                    });
                }
            }
        }

        if cg_ceilings.cgroup_kill_missing {
            if let Some((maj, min)) = kver {
                if (maj, min) < (5, 14) {
                    checks[kernel_idx].detail = Some(format!(
                        "kernel {maj}.{min} < 5.14 and cgroup.kill is absent (cgroup v2 teardown falls back or requires >= 5.14)"
                    ));
                }
            }
        }

        // 6. limits + CapacityEstimate
        let open_fds_baseline = std::fs::read_dir("/proc/self/fd").map(|d| d.count()).unwrap_or(16);
        let mut rlim: libc::rlimit = unsafe { std::mem::zeroed() };
        let (rlimit_nofile_soft, rlimit_nofile_hard) = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) } == 0 {
            let soft = rlim.rlim_cur as u64;
            let hard = if rlim.rlim_max == libc::RLIM_INFINITY {
                None
            } else {
                Some(rlim.rlim_max as u64)
            };
            (soft, hard)
        } else {
            (1024, Some(1024))
        };
        let fs_nr_open = read_u64_sysctl("/proc/sys/fs/nr_open");
        let _fs_file_max = read_u64_sysctl("/proc/sys/fs/file-max");
        let max_user_ns = read_u64_sysctl("/proc/sys/user/max_user_namespaces");
        let max_net_ns = read_u64_sysctl("/proc/sys/user/max_net_namespaces");
        let max_uts_ns = read_u64_sysctl("/proc/sys/user/max_uts_namespaces");
        let _max_mnt_ns = read_u64_sysctl("/proc/sys/user/max_mnt_namespaces");
        let (mem_total_mib, mem_avail_mib) = std::fs::read_to_string("/proc/meminfo")
            .map(|s| parse_meminfo_mib(&s))
            .unwrap_or((0, 0));
        let cpus = affinity_cpu_count().max(1);
        let base_path = crate::base_dir();
        let (run_dir_avail_mib, run_dir_avail_inodes) = statvfs_avail(&base_path);
        // Verify the runtime base directory is creatable and writable so `netsim up` can start.
        let run_dir_check: Result<(), String> = (|| {
            let existed = base_path.exists();
            if !existed {
                std::fs::create_dir_all(&base_path)
                    .map_err(|e| format!("cannot create {}: {e}", base_path.display()))?;
            }
            let meta = std::fs::symlink_metadata(&base_path)
                .map_err(|e| format!("stat {}: {e}", base_path.display()))?;
            if !meta.file_type().is_dir() {
                return Err(format!("{} exists and is not a directory", base_path.display()));
            }
            let probe = base_path.join(format!(".doctor-probe-{}", std::process::id()));
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&probe)
                .map_err(|e| format!("cannot write in {}: {e}", base_path.display()))?;
            let _ = std::fs::remove_file(&probe);
            if !existed {
                let _ = std::fs::remove_dir(&base_path);
            }
            Ok(())
        })();
        match run_dir_check {
            Ok(()) => {
                checks.push(CheckResult {
                    id: "run_dir".into(),
                    status: CheckStatus::Ok,
                    summary: format!("{} is writable", base_path.display()),
                    detail: None,
                    fix: None,
                });
            }
            Err(e) => {
                checks.push(CheckResult {
                    id: "run_dir".into(),
                    status: CheckStatus::Fail,
                    summary: e,
                    detail: Some("netsim up stores control sockets, locks, and service logs here".into()),
                    fix: Some("Set XDG_RUNTIME_DIR to a writable directory or fix permissions on the runtime directory".into()),
                });
            }
        }

        let cap = compute_capacity(&CapacityInput {
            open_fds_baseline,
            rlimit_nofile_soft,
            rlimit_nofile_hard,
            fs_nr_open,
            max_net_ns,
            max_uts_ns,
            max_user_ns,
            mem_total_mib,
            mem_avail_mib,
            cgroup_mem_avail_mib: cg_ceilings.mem_avail_mib,
            run_dir_avail_mib,
            run_dir_avail_inodes,
            scope_pids_avail: cg_ceilings.pids_avail,
            cgroup_descendants_avail: cg_ceilings.descendants_avail,
            cpus,
        });

        let mut lim_warns = Vec::new();
        let mut lim_fixes = Vec::new();
        if rlimit_nofile_hard.is_some_and(|h| h < 1024) {
            lim_warns.push(format!("hard RLIMIT_NOFILE={} < 1024", rlimit_nofile_hard.unwrap()));
            lim_fixes.push("raise hard NOFILE in /etc/security/limits.conf".to_string());
        }
        if max_user_ns == Some(0) {
            lim_warns.push("user.max_user_namespaces=0".to_string());
            lim_fixes.push("sudo sysctl -w user.max_user_namespaces=32768".to_string());
            fixes.push(FixAction::Sysctl { key: "user.max_user_namespaces", value: "32768".into() });
        }
        if max_net_ns.is_some_and(|v| v < 16) {
            let v = max_net_ns.unwrap();
            lim_warns.push(format!("user.max_net_namespaces={v} < 16"));
            lim_fixes.push("sudo sysctl -w user.max_net_namespaces=32768".to_string());
            fixes.push(FixAction::Sysctl { key: "user.max_net_namespaces", value: "32768".into() });
        }
        if max_uts_ns.is_some_and(|v| v < 16) {
            let v = max_uts_ns.unwrap();
            lim_warns.push(format!("user.max_uts_namespaces={v} < 16"));
            lim_fixes.push("sudo sysctl -w user.max_uts_namespaces=32768".to_string());
            fixes.push(FixAction::Sysctl { key: "user.max_uts_namespaces", value: "32768".into() });
        }
        if run_dir_avail_mib.is_some_and(|m| m < 64) {
            lim_warns.push(format!("runtime dir free space={} MiB < 64 MiB", run_dir_avail_mib.unwrap()));
            lim_fixes.push(format!("free space under {}", crate::base_dir().display()));
        }

        checks.push(CheckResult {
            id: "limits".into(),
            status: if lim_warns.is_empty() { CheckStatus::Ok } else { CheckStatus::Warn },
            summary: if lim_warns.is_empty() {
                format!(
                    "single-NIC upper-bound estimate ~{} machines (bottleneck: {}, NOFILE soft/hard={}/{})",
                    cap.est_max_machines_upper_bound,
                    cap.bottleneck,
                    cap.rlimit_nofile_soft,
                    cap.rlimit_nofile_hard.map_or_else(|| "unlimited".into(), |h| h.to_string()),
                )
            } else {
                format!("tight host limits: {}", lim_warns.join(", "))
            },
            detail: Some(format!(
                "conditional single-NIC upper-bound estimate (depends on topology, NIC count, routing size & in-machine workloads); per-user ns ceilings shared across all processes (net={:?}, uts={:?}, user={:?})",
                cap.max_net_ns, cap.max_uts_ns, cap.max_user_ns
            )),
            fix: if lim_fixes.is_empty() { None } else { Some(lim_fixes.join("; ")) },
        });

        // 7. sock_buf (host namespace defaults)
        let rmem = read_u64_sysctl("/proc/sys/net/core/rmem_max");
        let wmem = read_u64_sysctl("/proc/sys/net/core/wmem_max");
        match (rmem, wmem) {
            (Some(r), Some(w)) if r >= 2_097_152 && w >= 2_097_152 => {
                checks.push(CheckResult {
                    id: "sock_buf".into(),
                    status: CheckStatus::Ok,
                    summary: format!("host namespace defaults rmem_max={r}, wmem_max={w} (>= 2 MiB)"),
                    detail: None,
                    fix: None,
                });
            }
            (r, w) => {
                if r.is_some_and(|v| v < 2_097_152) {
                    fixes.push(FixAction::Sysctl { key: "net.core.rmem_max", value: "16777216".into() });
                }
                if w.is_some_and(|v| v < 2_097_152) {
                    fixes.push(FixAction::Sysctl { key: "net.core.wmem_max", value: "16777216".into() });
                }
                checks.push(CheckResult {
                    id: "sock_buf".into(),
                    status: CheckStatus::Warn,
                    summary: format!("host namespace defaults rmem_max={r:?}, wmem_max={w:?} (< 2 MiB or unreadable)"),
                    detail: None,
                    fix: Some("sudo sysctl -w net.core.rmem_max=16777216 net.core.wmem_max=16777216".into()),
                });
            }
        }

        // 8. tcp_cc
        let cc_str = read_str_file("/proc/sys/net/ipv4/tcp_available_congestion_control").unwrap_or_default();
        let ecn_str = read_str_file("/proc/sys/net/ipv4/tcp_ecn").unwrap_or_else(|| "unknown".into());
        let cc_list: Vec<&str> = cc_str.split_whitespace().collect();
        let mut missing_mods = Vec::new();
        if !cc_list.contains(&"dctcp") {
            missing_mods.push("tcp_dctcp");
        }
        if !cc_list.contains(&"bbr") {
            missing_mods.push("tcp_bbr");
        }
        if cc_list.contains(&"cubic") && missing_mods.is_empty() {
            checks.push(CheckResult {
                id: "tcp_cc".into(),
                status: CheckStatus::Ok,
                summary: format!("host namespace tcp_available_congestion_control=[{cc_str}], tcp_ecn={ecn_str}"),
                detail: None,
                fix: None,
            });
        } else {
            let mut fix_parts = Vec::new();
            if !missing_mods.is_empty() {
                if missing_mods.len() > 1 {
                    fix_parts.push(format!("sudo modprobe -a {}", missing_mods.join(" ")));
                } else {
                    fix_parts.push(format!("sudo modprobe {}", missing_mods[0]));
                }
                fixes.push(FixAction::Modprobe(missing_mods));
            }
            if !cc_list.contains(&"cubic") {
                fix_parts.push("load tcp_cubic or check kernel TCP CC config".into());
            }
            checks.push(CheckResult {
                id: "tcp_cc".into(),
                status: CheckStatus::Warn,
                summary: format!("host namespace tcp_available_congestion_control=[{cc_str}], tcp_ecn={ecn_str}"),
                detail: None,
                fix: Some(fix_parts.join("; ")),
            });
        }

        // 9. timing
        let mut res_ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        let res_ns = if unsafe { libc::clock_getres(libc::CLOCK_MONOTONIC, &mut res_ts) } == 0 {
            (res_ts.tv_sec as u64).saturating_mul(1_000_000_000).saturating_add(res_ts.tv_nsec as u64)
        } else {
            0
        };
        let clk_src = read_str_file("/sys/devices/system/clocksource/clocksource0/current_clocksource")
            .unwrap_or_else(|| "unknown".into());
        let is_vm = std::fs::read_to_string("/proc/cpuinfo")
            .map(|s| s.lines().any(|l| l.starts_with("flags") && l.split_whitespace().any(|w| w == "hypervisor")))
            .unwrap_or(false);
        let env_kind = if is_vm { "VM" } else { "bare-metal" };
        let bad_clk = clk_src == "hpet" || clk_src == "acpi_pm" || res_ns > 1_000_000;
        checks.push(CheckResult {
            id: "timing".into(),
            status: if bad_clk { CheckStatus::Warn } else { CheckStatus::Ok },
            summary: format!("clocksource={clk_src}, clock_getres={res_ns}ns ({env_kind})"),
            detail: None,
            fix: if bad_clk {
                Some("Switch kernel clocksource to tsc or kvm-clock if available".into())
            } else {
                None
            },
        });

        // 10. tools
        let wanted_tools = [
            "loadgen", "ip", "ping", "traceroute", "iperf3", "tshark", "tcpdump", "capinfos",
            "dig", "curl", "ss",
        ];
        let exe_dir = exe.parent();
        let mut present = Vec::new();
        let mut missing = Vec::new();
        for t in wanted_tools {
            let found = if t == "loadgen" {
                exe_dir
                    .map(|d| d.join("loadgen"))
                    .filter(|p| p.is_file())
                    .or_else(|| find_in_path("loadgen"))
                    .is_some()
            } else {
                find_in_path(t).is_some()
            };
            if found {
                present.push(t);
            } else {
                missing.push(t);
            }
        }
        if missing.is_empty() {
            checks.push(CheckResult {
                id: "tools".into(),
                status: CheckStatus::Ok,
                summary: format!("all {} optional tools found ({})", present.len(), present.join(", ")),
                detail: None,
                fix: None,
            });
        } else {
            let mut hints = Vec::new();
            if missing.contains(&"loadgen") {
                hints.push("install loadgen via `cargo install ferro-netsim` (or `cargo build --release --bins`)");
            }
            let apt_pkgs: Vec<&str> = missing
                .iter()
                .filter_map(|&t| match t {
                    "ping" => Some("iputils-ping"),
                    "traceroute" => Some("traceroute"),
                    "iperf3" => Some("iperf3"),
                    "tshark" => Some("tshark"),
                    "tcpdump" => Some("tcpdump"),
                    "capinfos" => Some("wireshark-common"),
                    "dig" => Some("dnsutils"),
                    "curl" => Some("curl"),
                    "ip" | "ss" => Some("iproute2"),
                    _ => None,
                })
                .collect();
            if !apt_pkgs.is_empty() {
                hints.push("install missing OS tools via apt (e.g. iputils-ping traceroute iperf3 tshark tcpdump dnsutils curl iproute2)");
            }
            checks.push(CheckResult {
                id: "tools".into(),
                status: CheckStatus::Warn,
                summary: format!("missing optional tools: {} (present: {})", missing.join(", "), present.join(", ")),
                detail: None,
                fix: Some(hints.join("; ")),
            });
        }

        let orig_uid = unsafe { libc::geteuid() };
        let orig_gid = unsafe { libc::getegid() };
        let user = crate::ns::lookup_username(orig_uid).unwrap_or_default();
        let su = std::fs::read_to_string("/etc/subuid")
            .ok()
            .and_then(|s| crate::ns::parse_subid_file(&s, &user, orig_uid, orig_uid));
        let sg = std::fs::read_to_string("/etc/subgid")
            .ok()
            .and_then(|s| crate::ns::parse_subid_file(&s, &user, orig_uid, orig_gid));
        let has_uidmap = crate::ns::find_in_path("newuidmap").is_some();
        let has_gidmap = crate::ns::find_in_path("newgidmap").is_some();
        let subuid_summary = match (su, sg, has_uidmap, has_gidmap) {
            (Some((u0, uc)), Some((g0, gc)), true, true) => format!(
                "subuid available for '{}' (subuid={u0}:{uc}, subgid={g0}:{gc}, newuidmap/newgidmap present)",
                if user.is_empty() { orig_uid.to_string() } else { user.clone() }
            ),
            _ => format!(
                "subuid optional & not configured (subuid={}, subgid={}, newuidmap={has_uidmap}, newgidmap={has_gidmap})",
                su.map_or_else(|| "none".into(), |(a, c)| format!("{a}:{c}")),
                sg.map_or_else(|| "none".into(), |(a, c)| format!("{a}:{c}")),
            ),
        };
        checks.push(CheckResult {
            id: "subuid".into(),
            status: CheckStatus::Ok,
            summary: subuid_summary,
            detail: Some("optional: allows multi-UID workloads inside machine userns (subuid = \"auto\" | \"require\")".into()),
            fix: None,
        });

        (checks, Some(cap), dedup_fixes(fixes))
    }

    pub(crate) fn run_linux(bench: bool, json_out: bool, fix: bool, yes: bool, is_tty: bool) -> crate::Res<i32> {
        let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
        let (mut checks, mut cap, fixes) = collect_checks_and_fixes(&exe);
        let mut printed_initial_human = false;

        if !fixes.is_empty() && fix {
            let should_apply = if yes {
                true
            } else if !json_out && is_tty {
                let (pre_report, _) =
                    finalize_report(checks.clone(), cap.clone(), BenchStatus::NotRequested, None, None);
                print_linux_human(&pre_report);
                printed_initial_human = true;
                println!("\nAvailable reversible host tweaks:");
                for f in &fixes {
                    println!("  {}", f.display_cmd());
                }
                println!("netsim itself stays rootless — these commands only apply reversible runtime kernel settings.");
                print!("Apply these host tweaks with sudo now? [y/N] ");
                let _ = io::stdout().flush();
                let mut line = String::new();
                if io::stdin().lock().read_line(&mut line).is_ok() {
                    let ans = line.trim().to_ascii_lowercase();
                    ans == "y" || ans == "yes"
                } else {
                    false
                }
            } else {
                false
            };

            if should_apply {
                for f in &fixes {
                    if let Err(e) = f.apply(json_out) {
                        eprintln!("netsim doctor: warning: {e}");
                    }
                }
                let (c2, cap2, _) = collect_checks_and_fixes(&exe);
                checks = c2;
                cap = cap2;
                printed_initial_human = false;
            }
        }

        let pre_fail = checks.iter().filter(|c| c.status == CheckStatus::Fail).count();
        let (bench_status, bench_error, bench_report) = if !bench {
            (BenchStatus::NotRequested, None, None)
        } else if pre_fail > 0 {
            (
                BenchStatus::Skipped,
                Some("skipped because one or more prerequisite checks failed".into()),
                None,
            )
        } else {
            match run_bench(&exe) {
                Ok(br) => (BenchStatus::Ok, None, Some(br)),
                Err(e) => (BenchStatus::Failed, Some(e), None),
            }
        };

        let (report, exit_code) = finalize_report(checks, cap, bench_status, bench_error, bench_report);
        if json_out {
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
        } else if printed_initial_human {
            print_linux_bench_human(&report);
        } else {
            print_linux_human(&report);
            if !fix && unsafe { libc::geteuid() } != 0 && !fixes.is_empty() {
                println!(
                    "\nTip: run 'netsim doctor --fix' to interactively apply {} reversible host tweak(s) with sudo.",
                    fixes.len()
                );
            }
        }
        Ok(exit_code)
    }

    fn print_linux_bench_human(report: &DoctorReport) {
        match report.bench_status {
            BenchStatus::NotRequested => {}
            BenchStatus::Skipped => println!("\nBench: skipped ({})", report.bench_error.as_deref().unwrap_or("")),
            BenchStatus::Failed => println!("\nBench: FAILED ({})", report.bench_error.as_deref().unwrap_or("")),
            BenchStatus::Ok => {
                if let Some(ref b) = report.bench {
                    println!(
                        "\nBench: boot={:.1}ms  teardown={:.1}ms  rtt({} iters, {} warmup): min={:.1}us p50={:.1}us p99={:.1}us max={:.1}us  tcp({}ms)={:.1} Mbps",
                        b.boot_ms,
                        b.teardown_ms,
                        b.rtt_iters,
                        b.rtt_warmup,
                        b.rtt_min_us,
                        b.rtt_p50_us,
                        b.rtt_p99_us,
                        b.rtt_max_us,
                        b.throughput_duration_ms,
                        b.throughput_mbps,
                    );
                    println!(
                        "  engine: lateness p50={:?}us p99={:?}us  tun_write p50={:?}us p99={:?}us",
                        b.lateness_p50_us,
                        b.lateness_p99_us,
                        b.tun_write_p50_us,
                        b.tun_write_p99_us,
                    );
                }
            }
        }
    }

    fn print_linux_human(report: &DoctorReport) {
        println!("netsim doctor: {} (fail={}, warn={})", report.verdict, report.fail_count, report.warn_count);
        for c in &report.checks {
            let tag = match c.status {
                CheckStatus::Ok => " ok ",
                CheckStatus::Warn => "WARN",
                CheckStatus::Fail => "FAIL",
            };
            println!("  [{tag}] {:<11} {}", c.id, c.summary);
            if let Some(ref d) = c.detail {
                println!("                    detail: {d}");
            }
            if let Some(ref f) = c.fix {
                println!("                    fix: {f}");
            }
        }
        if let Some(ref cap) = report.capacity {
            println!(
                "\nCapacity (single-NIC upper-bound estimate, conditional on topology/routes/workloads): ~{} machines (bottleneck: {})",
                cap.est_max_machines_upper_bound, cap.bottleneck
            );
            println!(
                "  cpus={}  ram_avail={} MiB (cgroup={:?})  run_dir_avail={:?} MiB ({:?} inodes)  nofile={}/{}  ns(net={:?},uts={:?},user={:?})  max_by(ram={},nofile_hard={:?},ns={:?},cg_dirs={:?})",
                cap.cpus,
                cap.mem_avail_mib,
                cap.cgroup_mem_avail_mib,
                cap.run_dir_avail_mib,
                cap.run_dir_avail_inodes,
                cap.rlimit_nofile_soft,
                cap.rlimit_nofile_hard.map_or_else(|| "unlimited".into(), |h| h.to_string()),
                cap.max_net_ns,
                cap.max_uts_ns,
                cap.max_user_ns,
                cap.max_by_ram_est,
                cap.max_by_nofile_hard,
                cap.max_by_ns_ceiling,
                cap.max_by_cgroup_dirs,
            );
        }
        print_linux_bench_human(report);
    }

    fn is_cgroup_v2_mounted() -> bool {
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statfs(c"/sys/fs/cgroup".as_ptr(), &mut st) } != 0 {
            return false;
        }
        (st.f_type as u64) == 0x6367_7270
    }

    pub(crate) fn affinity_cpu_count() -> usize {
        let mut mask = [0u64; 16];
        if unsafe { libc::sched_getaffinity(0, (16 * 8) as _, mask.as_mut_ptr().cast()) } != 0 {
            return 1;
        }
        mask.iter().map(|w| w.count_ones() as usize).sum::<usize>().max(1)
    }

    fn statvfs_avail(path: &Path) -> (Option<u64>, Option<u64>) {
        let mut p = path.to_path_buf();
        while !p.exists() {
            if !p.pop() {
                return (None, None);
            }
        }
        let Ok(cs) = CString::new(p.as_os_str().as_encoded_bytes()) else {
            return (None, None);
        };
        let mut sv: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(cs.as_ptr(), &mut sv) } != 0 {
            return (None, None);
        }
        let free_bytes = (sv.f_bavail as u128).saturating_mul(sv.f_frsize as u128);
        let free_mib = (free_bytes / (1024 * 1024)) as u64;
        let free_inodes = sv.f_favail as u64;
        (Some(free_mib), Some(free_inodes))
    }

    // ---------------------------------------------------------------- __doctor-ns-probe

    pub(crate) fn ns_probe_main() -> crate::Res<()> {
        let orig_uid = unsafe { libc::geteuid() };
        let orig_gid = unsafe { libc::getegid() };

        let fail_stage = |stage: &str, op: &str, err: &io::Error| -> ! {
            let errno = err.raw_os_error().unwrap_or(0);
            println!(
                "{}",
                serde_json::json!({
                    "ok": false,
                    "stage": stage,
                    "op": op,
                    "errno": errno,
                    "error": err.to_string(),
                })
            );
            std::process::exit(1);
        };

        // Stage 1: userns
        if unsafe { libc::unshare(libc::CLONE_NEWUSER) } != 0 {
            fail_stage("userns", "unshare(CLONE_NEWUSER)", &io::Error::last_os_error());
        }
        match OpenOptions::new().write(true).open("/proc/self/setgroups") {
            Ok(mut f) => {
                if let Err(e) = f.write_all(b"deny") {
                    fail_stage("userns", "write /proc/self/setgroups", &e);
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => fail_stage("userns", "open /proc/self/setgroups", &e),
        }
        if let Err(e) = OpenOptions::new()
            .write(true)
            .open("/proc/self/uid_map")
            .and_then(|mut f| f.write_all(format!("0 {orig_uid} 1\n").as_bytes()))
        {
            fail_stage("userns", "write /proc/self/uid_map", &e);
        }
        if let Err(e) = OpenOptions::new()
            .write(true)
            .open("/proc/self/gid_map")
            .and_then(|mut f| f.write_all(format!("0 {orig_gid} 1\n").as_bytes()))
        {
            fail_stage("userns", "write /proc/self/gid_map", &e);
        }

        // Stage 2: net_uts_tun
        if unsafe { libc::unshare(libc::CLONE_NEWNET | libc::CLONE_NEWUTS) } != 0 {
            fail_stage("net_uts_tun", "unshare(CLONE_NEWNET|CLONE_NEWUTS)", &io::Error::last_os_error());
        }
        let hn = c"netsim-probe";
        if unsafe { libc::sethostname(hn.as_ptr(), 12) } != 0 {
            fail_stage("net_uts_tun", "sethostname", &io::Error::last_os_error());
        }
        let tun = match OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open("/dev/net/tun")
        {
            Ok(f) => f,
            Err(e) => fail_stage("net_uts_tun", "open /dev/net/tun", &e),
        };
        #[repr(C)]
        struct IfReq {
            name: [u8; 16],
            flags: u16,
            _pad: [u8; 22],
        }
        const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
        const TUNSETOFFLOAD: libc::c_ulong = 0x4004_54d0;
        let mut ifr: IfReq = unsafe { std::mem::zeroed() };
        ifr.name[..5].copy_from_slice(b"tun0\0");
        ifr.flags = (libc::IFF_TUN | libc::IFF_NO_PI) as u16;
        if unsafe { libc::ioctl(tun.as_raw_fd(), TUNSETIFF, &mut ifr as *mut IfReq) } != 0 {
            fail_stage("net_uts_tun", "ioctl(TUNSETIFF)", &io::Error::last_os_error());
        }
        if unsafe { libc::ioctl(tun.as_raw_fd(), TUNSETOFFLOAD, 0u64 as libc::c_ulong) } != 0 {
            fail_stage("net_uts_tun", "ioctl(TUNSETOFFLOAD)", &io::Error::last_os_error());
        }
        for p in [
            "/proc/sys/net/ipv6/conf/all/disable_ipv6",
            "/proc/sys/net/ipv6/conf/default/disable_ipv6",
        ] {
            if let Err(e) = std::fs::write(p, "1\n") {
                if e.kind() != ErrorKind::NotFound {
                    fail_stage("net_uts_tun", p, &e);
                }
            }
        }
        if let Err(e) = std::fs::write("/proc/sys/net/ipv4/ip_forward", "0\n") {
            fail_stage("net_uts_tun", "/proc/sys/net/ipv4/ip_forward", &e);
        }
        if let Err(e) = crate::netlink::configure_machine_net(
            "netsim-probe",
            "tun0",
            &[([10, 0, 0, 1], 24)],
            1500,
            &crate::netlink::CancelCtx::probe(Duration::from_secs(3)),
        ) {
            println!(
                "{}",
                serde_json::json!({
                    "ok": false,
                    "stage": "net_uts_tun",
                    "op": e.op,
                    "errno": e.errno.unwrap_or(0),
                    "error": e.to_string(),
                })
            );
            std::process::exit(1);
        }
        drop(tun);

        // Stage 3: mntns
        if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
            fail_stage("mntns", "unshare(CLONE_NEWNS)", &io::Error::last_os_error());
        }

        println!("{}", serde_json::json!({ "ok": true, "stages": ["userns", "net_uts_tun", "mntns"] }));
        Ok(())
    }

    // ---------------------------------------------------------------- __doctor-cgroup-probe

    struct CgroupProbeGuard {
        child: Option<Child>,
        child_dir: PathBuf,
        probe_dir: PathBuf,
    }

    impl Drop for CgroupProbeGuard {
        fn drop(&mut self) {
            let _ = std::fs::write(self.child_dir.join("cgroup.freeze"), "0\n");
            let _ = std::fs::write(self.child_dir.join("cgroup.kill"), "1\n");
            if let Some(mut c) = self.child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
            let _ = remove_dir_raw(&self.child_dir);
            let _ = remove_dir_raw(&self.probe_dir);
        }
    }

    fn remove_dir_raw(p: &Path) -> io::Result<()> {
        let cs = CString::new(p.as_os_str().as_encoded_bytes())
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "NUL"))?;
        if unsafe { libc::rmdir(cs.as_ptr()) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn read_ancestor_min_avail(scope: &Path, limit_file: &str, cur_file: &str) -> Option<u64> {
        let root = Path::new("/sys/fs/cgroup");
        let mut cur_dir = scope.to_path_buf();
        let mut best: Option<u64> = None;
        loop {
            if let (Ok(lim_s), Ok(cur_s)) = (
                std::fs::read_to_string(cur_dir.join(limit_file)),
                std::fs::read_to_string(cur_dir.join(cur_file)),
            ) {
                let lim_t = lim_s.trim();
                let cur_t = cur_s.trim();
                if lim_t != "max" {
                    if let (Ok(lim), Ok(cur)) = (lim_t.parse::<u64>(), cur_t.parse::<u64>()) {
                        let avail = lim.saturating_sub(cur);
                        best = Some(best.map_or(avail, |b| b.min(avail)));
                    }
                }
            }
            if cur_dir == root {
                break;
            }
            if !cur_dir.pop() || !cur_dir.starts_with(root) {
                break;
            }
        }
        best
    }

    fn read_ancestor_min_mem_avail(scope: &Path) -> Option<u64> {
        let root = Path::new("/sys/fs/cgroup");
        let mut cur_dir = scope.to_path_buf();
        let mut best: Option<u64> = None;
        loop {
            if let (Ok(lim_s), Ok(cur_s)) = (
                std::fs::read_to_string(cur_dir.join("memory.max")),
                std::fs::read_to_string(cur_dir.join("memory.current")),
            ) {
                let lim_t = lim_s.trim();
                let cur_t = cur_s.trim();
                if lim_t != "max" {
                    if let (Ok(lim), Ok(cur)) = (lim_t.parse::<u64>(), cur_t.parse::<u64>()) {
                        // Subtract reclaimable page cache & slab from memory.current so a warm
                        // filesystem cache in a memory-limited cgroup doesn't collapse capacity to 0.
                        let reclaimable: u64 = std::fs::read_to_string(cur_dir.join("memory.stat"))
                            .ok()
                            .map(|stat_s| {
                                let mut inactive_file = 0u64;
                                let mut slab_reclaim = 0u64;
                                for line in stat_s.lines() {
                                    let mut it = line.split_whitespace();
                                    match (it.next(), it.next().and_then(|v| v.parse::<u64>().ok())) {
                                        (Some("inactive_file"), Some(v)) => inactive_file = v,
                                        (Some("slab_reclaimable"), Some(v)) => slab_reclaim = v,
                                        _ => {}
                                    }
                                }
                                inactive_file.saturating_add(slab_reclaim)
                            })
                            .unwrap_or(0);
                        let working_set = cur.saturating_sub(reclaimable);
                        let avail = lim.saturating_sub(working_set);
                        best = Some(best.map_or(avail, |b| b.min(avail)));
                    }
                }
            }
            if cur_dir == root {
                break;
            }
            if !cur_dir.pop() || !cur_dir.starts_with(root) {
                break;
            }
        }
        best
    }

    fn read_ancestor_min_descendants_avail(scope: &Path) -> Option<u64> {
        let root = Path::new("/sys/fs/cgroup");
        let mut cur_dir = scope.to_path_buf();
        let mut best: Option<u64> = None;
        loop {
            if let (Ok(lim_s), Ok(stat_s)) = (
                std::fs::read_to_string(cur_dir.join("cgroup.max.descendants")),
                std::fs::read_to_string(cur_dir.join("cgroup.stat")),
            ) {
                let lim_t = lim_s.trim();
                if lim_t != "max" {
                    let cur = stat_s.lines().find_map(|l| {
                        let mut it = l.split_whitespace();
                        match (it.next(), it.next()) {
                            (Some("nr_descendants"), Some(v)) => v.parse::<u64>().ok(),
                            _ => None,
                        }
                    });
                    if let (Ok(lim), Some(cur)) = (lim_t.parse::<u64>(), cur) {
                        let avail = lim.saturating_sub(cur);
                        best = Some(best.map_or(avail, |b| b.min(avail)));
                    }
                }
            }
            if cur_dir == root {
                break;
            }
            if !cur_dir.pop() || !cur_dir.starts_with(root) {
                break;
            }
        }
        best
    }

    pub(crate) fn cgroup_probe_main() -> crate::Res<()> {
        let cg_txt = std::fs::read_to_string("/proc/self/cgroup")
            .map_err(|e| format!("/proc/self/cgroup: {e}"))?;
        let rel = cg_txt
            .lines()
            .find_map(|l| l.strip_prefix("0::"))
            .ok_or_else(|| "no cgroup v2 line in /proc/self/cgroup".to_string())?;
        let scope = Path::new("/sys/fs/cgroup").join(rel.trim_start_matches('/'));

        let probe_dir = scope.join(format!("netsim-doctor-{}", std::process::id()));
        let child_dir = probe_dir.join("child");
        DirBuilder::new()
            .mode(0o755)
            .recursive(true)
            .create(&child_dir)
            .map_err(|e| format!("mkdir {}: {e}", child_dir.display()))?;

        let mut guard = CgroupProbeGuard {
            child: None,
            child_dir: child_dir.clone(),
            probe_dir: probe_dir.clone(),
        };

        let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
        let child = Command::new(&exe)
            .args(["__doctor-bench-worker", "sleep", "60"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn sleep worker: {e}"))?;
        let cpid = child.id() as i32;
        guard.child = Some(child);

        crate::ns::cgroup_move_pid(&child_dir, cpid)?;
        crate::ns::cgroup_write_freeze(&child_dir, true)?;
        crate::ns::cgroup_wait_frozen(&child_dir, true, 1500)?;
        crate::ns::cgroup_write_freeze(&child_dir, false)?;
        crate::ns::cgroup_wait_frozen(&child_dir, false, 1500)?;

        if let Err(e) = OpenOptions::new()
            .write(true)
            .open(child_dir.join("cgroup.kill"))
            .and_then(|mut f| f.write_all(b"1\n"))
        {
            if e.kind() == ErrorKind::NotFound {
                println!("{}", serde_json::json!({ "ok": false, "cgroup_kill_missing": true, "error": e.to_string() }));
                return Err(format!("cgroup.kill missing: {e}"));
            }
            return Err(format!("cgroup.kill: {e}"));
        }

        let events = child_dir.join("cgroup.events");
        let dl = Instant::now() + Duration::from_millis(1500);
        loop {
            let s = std::fs::read_to_string(&events)
                .map_err(|e| format!("{}: {e}", events.display()))?;
            if s.lines().any(|l| {
                let mut it = l.split_whitespace();
                matches!((it.next(), it.next(), it.next()), (Some("populated"), Some("0"), None))
            }) {
                break;
            }
            if Instant::now() >= dl {
                return Err("timed out waiting for populated=0 after cgroup.kill".into());
            }
            std::thread::sleep(Duration::from_millis(5));
        }

        if let Some(mut c) = guard.child.take() {
            let _ = c.wait();
        }
        remove_dir_raw(&child_dir).map_err(|e| format!("rmdir {}: {e}", child_dir.display()))?;
        remove_dir_raw(&probe_dir).map_err(|e| format!("rmdir {}: {e}", probe_dir.display()))?;

        let controllers: Vec<String> = std::fs::read_to_string(scope.join("cgroup.controllers"))
            .unwrap_or_default()
            .split_whitespace()
            .map(str::to_string)
            .collect();
        let pids_avail = read_ancestor_min_avail(&scope, "pids.max", "pids.current");
        let descendants_avail = read_ancestor_min_descendants_avail(&scope);
        let mem_avail_mib = read_ancestor_min_mem_avail(&scope)
            .map(|b| b / (1024 * 1024));

        println!(
            "{}",
            serde_json::json!({
                "controllers": controllers,
                "pids_avail": pids_avail,
                "descendants_avail": descendants_avail,
                "mem_avail_mib": mem_avail_mib,
                "cgroup_kill_missing": false,
            })
        );
        Ok(())
    }

    // ---------------------------------------------------------------- __doctor-bench-worker

    pub(crate) fn bench_worker_main(mode: &str, addr: Option<&str>, arg: Option<u64>) -> crate::Res<()> {
        match mode {
            "sleep" => {
                let secs = arg.unwrap_or(60);
                std::thread::sleep(Duration::from_secs(secs));
                Ok(())
            }
            "server" => {
                let addr = addr.ok_or_else(|| "missing addr for server mode".to_string())?;
                let listener = TcpListener::bind(addr).map_err(|e| format!("bind {addr}: {e}"))?;
                println!("READY");
                let _ = io::stdout().flush();
                for conn in listener.incoming() {
                    let mut stream = conn.map_err(|e| format!("accept: {e}"))?;
                    let _ = stream.set_nodelay(true);
                    std::thread::spawn(move || {
                        let mut tag = [0u8; 1];
                        if stream.read_exact(&mut tag).is_err() {
                            return;
                        }
                        if stream.write_all(&tag).is_err() {
                            return;
                        }
                        match tag[0] {
                            b'R' => {
                                let mut buf = [0u8; 64];
                                while stream.read_exact(&mut buf).is_ok() {
                                    if stream.write_all(&buf).is_err() {
                                        break;
                                    }
                                }
                            }
                            b'T' => {
                                let mut buf = [0u8; 65_536];
                                let mut total = 0u64;
                                loop {
                                    match stream.read(&mut buf) {
                                        Ok(0) => break,
                                        Ok(n) => total += n as u64,
                                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                                        Err(_) => return,
                                    }
                                }
                                let _ = stream.write_all(&total.to_be_bytes());
                            }
                            _ => {}
                        }
                    });
                }
                Ok(())
            }
            "rtt" => {
                let addr = addr.ok_or_else(|| "missing addr for rtt mode".to_string())?;
                let iters = arg.unwrap_or(100).max(1);
                let warmup = 5u64;
                let mut stream = TcpStream::connect(addr).map_err(|e| format!("connect {addr}: {e}"))?;
                stream.set_nodelay(true).ok();
                stream.write_all(b"R").map_err(|e| format!("write tag: {e}"))?;
                let mut ack = [0u8; 1];
                stream.read_exact(&mut ack).map_err(|e| format!("read tag ack: {e}"))?;
                let msg = [0x5Au8; 64];
                let mut rsp = [0u8; 64];
                for _ in 0..warmup {
                    stream.write_all(&msg).map_err(|e| format!("warmup write: {e}"))?;
                    stream.read_exact(&mut rsp).map_err(|e| format!("warmup read: {e}"))?;
                }
                let mut samples_ns = Vec::with_capacity(iters as usize);
                for _ in 0..iters {
                    let t0 = Instant::now();
                    stream.write_all(&msg).map_err(|e| format!("rtt write: {e}"))?;
                    stream.read_exact(&mut rsp).map_err(|e| format!("rtt read: {e}"))?;
                    samples_ns.push(t0.elapsed().as_nanos() as u64);
                }
                samples_ns.sort_unstable();
                let n = samples_ns.len();
                let p50_idx = (n * 50).div_ceil(100).saturating_sub(1);
                let p99_idx = (n * 99).div_ceil(100).saturating_sub(1);
                println!(
                    "{}",
                    serde_json::json!({
                        "iters": iters,
                        "warmup": warmup,
                        "min_us": samples_ns[0] as f64 / 1000.0,
                        "p50_us": samples_ns[p50_idx] as f64 / 1000.0,
                        "p99_us": samples_ns[p99_idx] as f64 / 1000.0,
                        "max_us": samples_ns[n - 1] as f64 / 1000.0,
                    })
                );
                Ok(())
            }
            "throughput" => {
                let addr = addr.ok_or_else(|| "missing addr for throughput mode".to_string())?;
                let duration_ms = arg.unwrap_or(2000).max(1);
                let mut stream = TcpStream::connect(addr).map_err(|e| format!("connect {addr}: {e}"))?;
                stream.set_nodelay(true).ok();
                stream.write_all(b"T").map_err(|e| format!("write tag: {e}"))?;
                let mut ack = [0u8; 1];
                stream.read_exact(&mut ack).map_err(|e| format!("read tag ack: {e}"))?;

                let chunk = vec![0xA5u8; 65_536];
                let dur = Duration::from_millis(duration_ms);
                let t0 = Instant::now();
                while t0.elapsed() < dur {
                    let mut off = 0;
                    while off < chunk.len() {
                        match stream.write(&chunk[off..]) {
                            Ok(0) => return Err("unexpected write zero".into()),
                            Ok(k) => off += k,
                            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(e) => return Err(format!("write: {e}")),
                        }
                    }
                }
                stream.shutdown(Shutdown::Write).ok();
                let mut ack8 = [0u8; 8];
                stream.read_exact(&mut ack8).map_err(|e| format!("read delivered ack: {e}"))?;
                let elapsed_ns = t0.elapsed().as_nanos().max(1) as u64;
                let bytes = u64::from_be_bytes(ack8);
                let mbps = (bytes as f64) * 8.0 / (elapsed_ns as f64 / 1e9) / 1e6;
                println!(
                    "{}",
                    serde_json::json!({
                        "duration_ms": duration_ms,
                        "bytes": bytes,
                        "elapsed_ns": elapsed_ns,
                        "mbps": mbps,
                    })
                );
                Ok(())
            }
            other => Err(format!("unknown __doctor-bench-worker mode '{other}'")),
        }
    }

    // ---------------------------------------------------------------- --bench supervision

    static BENCH_INTERRUPTED: AtomicBool = AtomicBool::new(false);

    extern "C" fn on_bench_signal(_sig: libc::c_int) {
        BENCH_INTERRUPTED.store(true, Ordering::Release);
    }

    struct SigGuard {
        old_int: libc::sigaction,
        old_term: libc::sigaction,
        old_hup: libc::sigaction,
        old_quit: libc::sigaction,
    }

    impl SigGuard {
        fn install() -> Self {
            BENCH_INTERRUPTED.store(false, Ordering::Release);
            let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
            sa.sa_sigaction = on_bench_signal as *const () as usize;
            unsafe { libc::sigemptyset(&mut sa.sa_mask) };
            sa.sa_flags = 0;
            let mut old_int: libc::sigaction = unsafe { std::mem::zeroed() };
            let mut old_term: libc::sigaction = unsafe { std::mem::zeroed() };
            let mut old_hup: libc::sigaction = unsafe { std::mem::zeroed() };
            let mut old_quit: libc::sigaction = unsafe { std::mem::zeroed() };
            unsafe {
                libc::sigaction(libc::SIGINT, &sa, &mut old_int);
                libc::sigaction(libc::SIGTERM, &sa, &mut old_term);
                libc::sigaction(libc::SIGHUP, &sa, &mut old_hup);
                libc::sigaction(libc::SIGQUIT, &sa, &mut old_quit);
            }
            SigGuard { old_int, old_term, old_hup, old_quit }
        }
    }

    impl Drop for SigGuard {
        fn drop(&mut self) {
            unsafe {
                libc::sigaction(libc::SIGINT, &self.old_int, std::ptr::null_mut());
                libc::sigaction(libc::SIGTERM, &self.old_term, std::ptr::null_mut());
                libc::sigaction(libc::SIGHUP, &self.old_hup, std::ptr::null_mut());
                libc::sigaction(libc::SIGQUIT, &self.old_quit, std::ptr::null_mut());
            }
        }
    }

    struct ManagedProc {
        child: Child,
        pgid: libc::pid_t,
        out_rx: Receiver<String>,
        out_h: Option<std::thread::JoinHandle<String>>,
        err_h: Option<std::thread::JoinHandle<String>>,
    }

    impl ManagedProc {
        fn spawn(cmd: &mut Command) -> crate::Res<Self> {
            let parent_pid = unsafe { libc::getpid() };
            cmd.stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            unsafe {
                cmd.pre_exec(move || {
                    libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                    if libc::getppid() != parent_pid {
                        libc::_exit(1);
                    }
                    libc::setpgid(0, 0);
                    Ok(())
                });
            }
            let mut child = cmd.spawn().map_err(|e| format!("spawn: {e}"))?;
            let pgid = child.id() as libc::pid_t;
            let (tx, rx) = mpsc::channel();
            let out_h = Some(spawn_drain_thread(child.stdout.take().unwrap(), Some(tx)));
            let err_h = Some(spawn_drain_thread(child.stderr.take().unwrap(), None));
            Ok(ManagedProc { child, pgid, out_rx: rx, out_h, err_h })
        }

        fn kill_and_reap(&mut self) -> (String, String) {
            unsafe { libc::kill(-self.pgid, libc::SIGKILL) };
            let _ = self.child.kill();
            let _ = self.child.wait();
            let o = self.out_h.take().and_then(|h| h.join().ok()).unwrap_or_default();
            let e = self.err_h.take().and_then(|h| h.join().ok()).unwrap_or_default();
            (o, e)
        }
    }

    struct BenchGuard {
        sim: String,
        base_dir: PathBuf,
        up_proc: Option<ManagedProc>,
        srv_proc: Option<ManagedProc>,
        engine_pid: Option<libc::pid_t>,
        engine_cg_sim: Option<PathBuf>,
        cleaned: bool,
    }

    fn cleanup_cgroup_tree(dir: &Path) {
        if !dir.exists() {
            return;
        }
        let _ = std::fs::write(dir.join("cgroup.kill"), "1\n");
        if let Ok(entries) = std::fs::read_dir(dir) {
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir() {
                    cleanup_cgroup_tree(&p);
                }
            }
        }
        let _ = std::fs::write(dir.join("cgroup.freeze"), "0\n");
        let _ = remove_dir_raw(dir);
    }

    impl BenchGuard {
        fn cleanup(&mut self) -> Result<f64, String> {
            if self.cleaned {
                return Ok(0.0);
            }
            self.cleaned = true;
            if let Some(mut srv) = self.srv_proc.take() {
                let _ = srv.kill_and_reap();
            }

            let mut teardown_err: Option<String> = None;
            let td0 = Instant::now();
            if let Some(mut up) = self.up_proc.take() {
                if let Some(epid) = self.engine_pid {
                    unsafe { libc::kill(epid, libc::SIGINT) };
                } else {
                    unsafe { libc::kill(-up.pgid, libc::SIGINT) };
                }
                let dl = Instant::now() + Duration::from_secs(5);
                let clean_status = loop {
                    if let Ok(Some(st)) = up.child.try_wait() {
                        break Some(st);
                    }
                    if Instant::now() >= dl {
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                };
                match clean_status {
                    Some(st) if st.success() => {}
                    Some(st) => {
                        unsafe { libc::kill(-up.pgid, libc::SIGKILL) };
                        let _ = up.out_h.take().and_then(|h| h.join().ok());
                        let err_tail = up.err_h.take().and_then(|h| h.join().ok()).unwrap_or_default();
                        teardown_err = Some(format!("bench sim exited with {st}: {}", err_tail.trim()));
                    }
                    None => {
                        if let Some(epid) = self.engine_pid {
                            unsafe { libc::kill(epid, libc::SIGKILL) };
                        }
                        let _ = up.kill_and_reap();
                        teardown_err = Some("bench sim did not exit within 5s on SIGINT; escalated to SIGKILL".into());
                    }
                }
                let _ = up.out_h.take().and_then(|h| h.join().ok());
                let _ = up.err_h.take().and_then(|h| h.join().ok());
            }
            let teardown_ms = td0.elapsed().as_secs_f64() * 1000.0;

            let sim_dir = self.base_dir.join(&self.sim);
            if sim_dir.exists() {
                let _ = std::fs::remove_dir_all(&sim_dir);
            }
            if let Some(ref cg_sim) = self.engine_cg_sim {
                cleanup_cgroup_tree(cg_sim);
            }
            if let Ok(cg_txt) = std::fs::read_to_string("/proc/self/cgroup") {
                if let Some(rel) = cg_txt.lines().find_map(|l| l.strip_prefix("0::")) {
                    let netsim_cg = Path::new("/sys/fs/cgroup")
                        .join(rel.trim_start_matches('/'))
                        .join("netsim");
                    let prefix = format!("{}-", self.sim);
                    if let Ok(entries) = std::fs::read_dir(&netsim_cg) {
                        for e in entries.flatten() {
                            if e.file_name().to_string_lossy().starts_with(&prefix) {
                                let p = e.path();
                                if p.is_dir() {
                                    cleanup_cgroup_tree(&p);
                                }
                            }
                        }
                    }
                }
            }
            if sim_dir.exists() {
                return Err(format!(
                    "residual runtime directory remains at {}",
                    sim_dir.display()
                ));
            }
            if let Some(e) = teardown_err {
                return Err(e);
            }
            Ok(teardown_ms)
        }
    }

    impl Drop for BenchGuard {
        fn drop(&mut self) {
            if !self.cleaned {
                let _ = self.cleanup();
            }
        }
    }

    fn rand_hex4() -> String {
        let mut b = [0u8; 2];
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            let _ = f.read_exact(&mut b);
        }
        format!("{:02x}{:02x}", b[0], b[1])
    }

    fn unix_rpc(sock_path: &Path, req_json: &str, timeout: Duration) -> crate::Res<(serde_json::Value, libc::pid_t)> {
        let p = CString::new(sock_path.as_os_str().as_encoded_bytes())
            .map_err(|_| "bad socket path".to_string())?;
        if p.as_bytes().len() >= 108 {
            return Err("socket path >= 108 bytes".into());
        }
        let fd = unsafe {
            libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
        };
        if fd < 0 {
            return Err(format!("socket: {}", io::Error::last_os_error()));
        }
        let sock = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        unsafe {
            std::ptr::copy_nonoverlapping(
                p.as_bytes().as_ptr().cast::<u8>(),
                addr.sun_path.as_mut_ptr().cast::<u8>(),
                p.as_bytes().len(),
            );
        }
        if unsafe {
            libc::connect(
                sock.as_raw_fd(),
                &addr as *const libc::sockaddr_un as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
            )
        } != 0
        {
            return Err(format!("connect {}: {}", sock_path.display(), io::Error::last_os_error()));
        }

        let mut ucred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut ulen = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut ucred as *mut libc::ucred).cast(),
                &mut ulen,
            )
        } != 0
        {
            return Err(format!("SO_PEERCRED: {}", io::Error::last_os_error()));
        }

        let line = format!("{req_json}\n");
        crate::write_all(sock.as_raw_fd(), line.as_bytes())
            .map_err(|e| format!("rpc write: {e}"))?;

        let dl = Instant::now() + timeout;
        let mut buf = Vec::new();
        loop {
            if BENCH_INTERRUPTED.load(Ordering::Acquire) {
                return Err("interrupted by signal".into());
            }
            let Some(rem) = dl.checked_duration_since(Instant::now()) else {
                return Err("RPC read timed out".into());
            };
            let ms = rem.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
            let mut pfd = libc::pollfd {
                fd: sock.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
            if rc < 0 {
                if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(format!("poll: {}", io::Error::last_os_error()));
            }
            if rc == 0 {
                return Err("RPC read timed out".into());
            }
            let mut tmp = [0u8; 8192];
            let n = unsafe { libc::recv(sock.as_raw_fd(), tmp.as_mut_ptr().cast(), tmp.len(), 0) };
            if n < 0 {
                if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(format!("recv: {}", io::Error::last_os_error()));
            }
            if n == 0 {
                return Err("EOF reading RPC reply".into());
            }
            let prev = buf.len();
            buf.extend_from_slice(&tmp[..n as usize]);
            if let Some(rel) = buf[prev..].iter().position(|&b| b == b'\n') {
                let nl = prev + rel;
                let v: serde_json::Value = serde_json::from_slice(&buf[..nl])
                    .map_err(|e| format!("bad RPC JSON: {e}"))?;
                return Ok((v, ucred.pid));
            }
            if buf.len() > 4 * 1024 * 1024 {
                return Err("RPC reply too large".into());
            }
        }
    }

    fn wait_for_line(
        proc: &mut ManagedProc,
        needle: &str,
        deadline: Instant,
        what: &str,
    ) -> crate::Res<String> {
        loop {
            if BENCH_INTERRUPTED.load(Ordering::Acquire) {
                return Err("interrupted by signal".into());
            }
            match proc.out_rx.recv_timeout(Duration::from_millis(20)) {
                Ok(line) => {
                    if line.contains(needle) {
                        return Ok(line);
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let err_tail = proc.err_h.take().and_then(|h| h.join().ok()).unwrap_or_default();
                    return Err(format!("{what} exited before '{needle}': {}", err_tail.trim()));
                }
            }
            if let Ok(Some(st)) = proc.child.try_wait() {
                let err_tail = proc.err_h.take().and_then(|h| h.join().ok()).unwrap_or_default();
                return Err(format!("{what} exited early ({st}): {}", err_tail.trim()));
            }
            if Instant::now() >= deadline {
                return Err(format!("{what} timed out waiting for '{needle}'"));
            }
        }
    }

    fn run_bench(exe: &Path) -> crate::Res<BenchReport> {
        let _sig_guard = SigGuard::install();
        let base_dir = crate::base_dir();
        let sim = format!("doctor-{}-{}", std::process::id(), rand_hex4());
        if sim.len() > 32 {
            return Err(format!("generated bench sim name '{sim}' > 32 chars"));
        }
        let sock_path = base_dir.join(&sim).join("control.sock");
        if sock_path.as_os_str().as_encoded_bytes().len() >= 108 {
            return Err(format!(
                "control socket path {} >= 108 bytes",
                sock_path.display()
            ));
        }

        let mut guard = BenchGuard {
            sim: sim.clone(),
            base_dir: base_dir.clone(),
            up_proc: None,
            srv_proc: None,
            engine_pid: None,
            engine_cg_sim: None,
            cleaned: false,
        };

        let t0 = Instant::now();
        let mut up_cmd = Command::new(exe);
        up_cmd.args(["up", "--sim", &sim, "--delay", "0ms", "--bw", "0", "--no-gui"]);
        guard.up_proc = Some(ManagedProc::spawn(&mut up_cmd)?);
        let banner_dl = Instant::now() + Duration::from_secs(15);
        wait_for_line(guard.up_proc.as_mut().unwrap(), "netsim: sim ", banner_dl, "netsim up")?;

        let (info_v, peer_pid) = unix_rpc(&sock_path, r#"{"cmd":"info"}"#, Duration::from_secs(2))?;
        if info_v.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            return Err(format!("info RPC failed: {info_v}"));
        }
        if info_v.get("sim").and_then(|v| v.as_str()) != Some(sim.as_str()) {
            return Err(format!("info.sim mismatch: {info_v}"));
        }
        let run_id = info_v
            .get("run_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("info.run_id missing: {info_v}"))?;
        let info_pid = info_v
            .get("pid")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| format!("info.pid missing: {info_v}"))?;
        if info_pid != peer_pid as i64 {
            return Err(format!(
                "engine pid mismatch: info.pid={info_pid} vs SO_PEERCRED={peer_pid}"
            ));
        }
        guard.engine_pid = Some(peer_pid);
        let cg_path_file = base_dir.join(&sim).join("cgroup.path");
        if let Ok(raw) = std::fs::read_to_string(&cg_path_file) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                guard.engine_cg_sim = Some(PathBuf::from(trimmed));
            }
        }
        if guard.engine_cg_sim.is_none() {
            if let Ok(cg_txt) = std::fs::read_to_string(format!("/proc/{peer_pid}/cgroup")) {
                if let Some(rel) = cg_txt.lines().find_map(|l| l.strip_prefix("0::")) {
                    let mut cg_dir = Path::new("/sys/fs/cgroup").join(rel.trim_start_matches('/'));
                    if cg_dir
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with(".engine-"))
                    {
                        cg_dir.pop();
                    }
                    guard.engine_cg_sim = Some(cg_dir.join("netsim").join(format!("{sim}-{run_id}")));
                }
            }
        }
        let boot_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let exe_str = exe.to_string_lossy().to_string();
        let mut srv_cmd = Command::new(exe);
        srv_cmd.args([
            "exec", "--sim", &sim, "b", "--", &exe_str, "__doctor-bench-worker", "server",
            "10.0.0.2:19999",
        ]);
        guard.srv_proc = Some(ManagedProc::spawn(&mut srv_cmd)?);
        wait_for_line(
            guard.srv_proc.as_mut().unwrap(),
            "READY",
            Instant::now() + Duration::from_secs(5),
            "bench-worker server",
        )?;

        // RTT floor
        let mut rtt_cmd = Command::new(exe);
        rtt_cmd.args([
            "exec", "--sim", &sim, "a", "--", &exe_str, "__doctor-bench-worker", "rtt",
            "10.0.0.2:19999", "100",
        ]);
        let rtt_res = run_bounded(&mut rtt_cmd, Duration::from_secs(10), Some(&BENCH_INTERRUPTED))?;
        if rtt_res.interrupted {
            return Err("interrupted by signal".into());
        }
        if rtt_res.timed_out || !rtt_res.status.is_some_and(|s| s.success()) {
            return Err(format!(
                "rtt bench failed (timed_out={}, status={:?}): {}",
                rtt_res.timed_out,
                rtt_res.status,
                rtt_res.stderr.trim()
            ));
        }
        let rtt_v: serde_json::Value = serde_json::from_str(rtt_res.stdout.trim())
            .map_err(|e| format!("bad rtt JSON ({e}): {}", rtt_res.stdout.trim()))?;

        // TCP throughput
        let mut tp_cmd = Command::new(exe);
        tp_cmd.args([
            "exec", "--sim", &sim, "a", "--", &exe_str, "__doctor-bench-worker", "throughput",
            "10.0.0.2:19999", "2000",
        ]);
        let tp_res = run_bounded(&mut tp_cmd, Duration::from_secs(10), Some(&BENCH_INTERRUPTED))?;
        if tp_res.interrupted {
            return Err("interrupted by signal".into());
        }
        if tp_res.timed_out || !tp_res.status.is_some_and(|s| s.success()) {
            return Err(format!(
                "throughput bench failed (timed_out={}, status={:?}): {}",
                tp_res.timed_out,
                tp_res.status,
                tp_res.stderr.trim()
            ));
        }
        let tp_v: serde_json::Value = serde_json::from_str(tp_res.stdout.trim())
            .map_err(|e| format!("bad throughput JSON ({e}): {}", tp_res.stdout.trim()))?;

        // Engine stats via control.sock
        let (stats_rsp, _) = unix_rpc(
            &sock_path,
            r#"{"cmd":"stats","reset":false}"#,
            Duration::from_secs(5),
        )?;
        if stats_rsp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            return Err(format!("stats RPC failed: {stats_rsp}"));
        }
        let stats_v = stats_rsp.get("stats").unwrap_or(&stats_rsp);
        let ns_to_us = |parent: &str, key: &str| -> Option<f64> {
            stats_v
                .get(parent)
                .and_then(|p| p.get(key))
                .and_then(|v| v.as_u64())
                .map(|ns| ns as f64 / 1000.0)
        };

        let lateness_p50_us = ns_to_us("lateness", "p50_ns");
        let lateness_p99_us = ns_to_us("lateness", "p99_ns");
        let tun_write_p50_us = ns_to_us("tun_write", "p50_ns");
        let tun_write_p99_us = ns_to_us("tun_write", "p99_ns");

        let teardown_ms = guard.cleanup()?;

        Ok(BenchReport {
            boot_ms,
            teardown_ms,
            rtt_iters: rtt_v["iters"].as_u64().unwrap_or(100),
            rtt_warmup: rtt_v["warmup"].as_u64().unwrap_or(5),
            rtt_min_us: rtt_v["min_us"].as_f64().unwrap_or(0.0),
            rtt_p50_us: rtt_v["p50_us"].as_f64().unwrap_or(0.0),
            rtt_p99_us: rtt_v["p99_us"].as_f64().unwrap_or(0.0),
            rtt_max_us: rtt_v["max_us"].as_f64().unwrap_or(0.0),
            throughput_duration_ms: tp_v["duration_ms"].as_u64().unwrap_or(2000),
            throughput_mbps: tp_v["mbps"].as_f64().unwrap_or(0.0),
            lateness_p50_us,
            lateness_p99_us,
            tun_write_p50_us,
            tun_write_p99_us,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok_check(id: &str) -> CheckResult {
        CheckResult {
            id: id.into(),
            status: CheckStatus::Ok,
            summary: "ok".into(),
            detail: None,
            fix: None,
        }
    }

    fn warn_check(id: &str) -> CheckResult {
        CheckResult {
            id: id.into(),
            status: CheckStatus::Warn,
            summary: "warn".into(),
            detail: None,
            fix: None,
        }
    }

    fn fail_check(id: &str) -> CheckResult {
        CheckResult {
            id: id.into(),
            status: CheckStatus::Fail,
            summary: "fail".into(),
            detail: None,
            fix: None,
        }
    }

    #[test]
    fn parses_kernel_os_release_and_meminfo() {
        assert_eq!(parse_kernel_version("6.8.0-45-generic"), Some((6, 8)));
        assert_eq!(parse_kernel_version("5.15.0+kali1"), Some((5, 15)));
        assert_eq!(parse_kernel_version("invalid"), None);

        let os = "NAME=\"Debian GNU/Linux\"\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n";
        assert_eq!(
            parse_os_release_pretty(os).as_deref(),
            Some("Debian GNU/Linux 12 (bookworm)")
        );
        assert_eq!(parse_os_release_pretty("NAME=foo\n"), None);

        let mi = "MemTotal:       16384000 kB\nMemFree:         1024000 kB\nMemAvailable:    8192000 kB\n";
        assert_eq!(parse_meminfo_mib(mi), (16000, 8000));
    }

    #[test]
    fn compute_needed_fds_and_capacity_bottlenecks() {
        // 16 open, 0 machines, 0 nics, 64 clients, 64 http (+16), gui/metrics enabled -> 16 + 0 + 256 + 80 + 128 = 480
        assert_eq!(compute_needed_fds(16, 0, 0, 64, 64, false, None, 0), 480);
        // --no-gui without --metrics-port drops http_fds -> 400
        assert_eq!(compute_needed_fds(16, 0, 0, 64, 64, true, None, 0), 400);
        // 1000 single-NIC machines -> 480 + 3000 = 3480
        assert_eq!(compute_needed_fds(16, 1000, 1000, 64, 64, false, None, 0), 3480);
        // 10 multi-NIC machines with 64 NICs each -> 480 + 20 + 640 = 1140
        assert_eq!(compute_needed_fds(16, 10, 640, 64, 64, false, None, 0), 1140);
        // With gateway max_flows=512 -> adds 16 + 1024 = 1040
        assert_eq!(compute_needed_fds(16, 1, 1, 64, 64, false, Some(512), 0), 480 + 3 + 1040);
        // With 10 services -> adds min(10, 16) * 4 + 10 = 50
        assert_eq!(compute_needed_fds(16, 0, 0, 64, 64, false, None, 10), 480 + 50);
        // With 256 services -> bounded launches 16 * 4 + 256 = 320
        assert_eq!(compute_needed_fds(16, 0, 0, 64, 64, false, None, 256), 480 + 320);

        let base = CapacityInput {
            open_fds_baseline: 16,
            rlimit_nofile_soft: 1024,
            rlimit_nofile_hard: Some(1_048_576),
            fs_nr_open: Some(1_048_576),
            max_net_ns: Some(32_768),
            max_uts_ns: Some(32_768),
            max_user_ns: Some(32_768),
            mem_total_mib: 65_536,
            mem_avail_mib: 32_768,
            cgroup_mem_avail_mib: None,
            run_dir_avail_mib: Some(4096),
            run_dir_avail_inodes: Some(500_000),
            scope_pids_avail: None,
            cgroup_descendants_avail: None,
            cpus: 8,
        };

        // 1. Host RAM bottleneck: (32768 * 75 / 100) / 2 = 12288 < 32768
        let c_ram = compute_capacity(&base);
        assert_eq!(c_ram.max_by_ram_est, 12_288);
        assert_eq!(c_ram.est_max_machines_upper_bound, 12_288);
        assert_eq!(c_ram.bottleneck, "host_ram");
        assert_eq!(c_ram.max_by_nofile_soft, (1024 - 480) / 3);

        // 2. Cgroup memory bottleneck
        let mut cg_mem = base.clone();
        cg_mem.cgroup_mem_avail_mib = Some(1024);
        let c_cgm = compute_capacity(&cg_mem);
        assert_eq!(c_cgm.est_max_machines_upper_bound, (1024 * 75 / 100) / 2);
        assert_eq!(c_cgm.bottleneck, "cgroup_memory");

        // 3. NOFILE hard limit bottleneck
        let mut nf_hard = base.clone();
        nf_hard.rlimit_nofile_hard = Some(1024);
        let c_nf = compute_capacity(&nf_hard);
        assert_eq!(c_nf.est_max_machines_upper_bound, (1024 - 480) / 3);
        assert_eq!(c_nf.bottleneck, "rlimit_nofile_hard");

        // 4. RLIM_INFINITY (None) does not cap capacity
        let mut nf_inf = base.clone();
        nf_inf.rlimit_nofile_hard = None;
        let c_inf = compute_capacity(&nf_inf);
        assert_eq!(c_inf.max_by_nofile_hard, None);
        assert_eq!(c_inf.est_max_machines_upper_bound, 12_288);

        // 5. Netns / utsns ceiling
        let mut ns_ceil = base.clone();
        ns_ceil.max_net_ns = Some(500);
        ns_ceil.max_uts_ns = Some(1000);
        let c_ns = compute_capacity(&ns_ceil);
        assert_eq!(c_ns.max_by_ns_ceiling, Some(500));
        assert_eq!(c_ns.est_max_machines_upper_bound, 500);
        assert_eq!(c_ns.bottleneck, "user.max_net_namespaces");

        // 6. max_user_ns = 0 -> 0
        let mut u0 = base.clone();
        u0.max_user_ns = Some(0);
        let c_u0 = compute_capacity(&u0);
        assert_eq!(c_u0.max_by_ns_ceiling, Some(0));
        assert_eq!(c_u0.est_max_machines_upper_bound, 0);
        assert_eq!(c_u0.bottleneck, "user.max_user_namespaces");

        // 7. cgroup descendants ceiling: (203 - 3) / 2 = 100
        let mut cgd = base;
        cgd.cgroup_descendants_avail = Some(203);
        let c_cgd = compute_capacity(&cgd);
        assert_eq!(c_cgd.max_by_cgroup_dirs, Some(100));
        assert_eq!(c_cgd.est_max_machines_upper_bound, 100);
        assert_eq!(c_cgd.bottleneck, "cgroup.max.descendants");
    }

    #[test]
    fn diagnoses_userns_errors_accurately() {
        let e_nospc = diagnose_userns_error(libc::ENOSPC, None, None, Some(100));
        assert!(e_nospc.contains("ENOSPC") && e_nospc.contains("100"), "{e_nospc}");

        let e_aa = diagnose_userns_error(libc::EPERM, Some(1), Some(1), Some(1000));
        assert!(e_aa.contains("apparmor_restrict_unprivileged_userns=0"), "{e_aa}");

        let e_clone = diagnose_userns_error(libc::EPERM, Some(0), Some(0), Some(1000));
        assert!(e_clone.contains("unprivileged_userns_clone=1"), "{e_clone}");

        let e_other = diagnose_userns_error(libc::EACCES, None, None, None);
        assert!(e_other.contains("permission denied"), "{e_other}");
    }

    #[test]
    fn report_verdict_json_and_exit_codes_are_consistent() {
        let (r_ok, c_ok) = finalize_report(vec![ok_check("tun")], None, BenchStatus::NotRequested, None, None);
        assert!(r_ok.ok);
        assert_eq!(r_ok.verdict, "ready");
        assert_eq!(c_ok, 0);

        let (r_warn, c_warn) = finalize_report(
            vec![ok_check("tun"), warn_check("sock_buf")],
            None,
            BenchStatus::Ok,
            None,
            None,
        );
        assert!(r_warn.ok);
        assert_eq!(r_warn.verdict, "ready_with_warnings");
        assert_eq!(c_warn, 0);

        let (r_blk, c_blk) = finalize_report(
            vec![fail_check("namespaces"), warn_check("sock_buf")],
            None,
            BenchStatus::Skipped,
            Some("skipped".into()),
            None,
        );
        assert!(!r_blk.ok);
        assert_eq!(r_blk.verdict, "blocked");
        assert_eq!(c_blk, 1);

        let (r_bf, c_bf) = finalize_report(
            vec![ok_check("tun")],
            None,
            BenchStatus::Failed,
            Some("timed out".into()),
            None,
        );
        assert!(!r_bf.ok);
        assert_eq!(r_bf.verdict, "bench_failed");
        assert_eq!(c_bf, 1);

        let j = serde_json::to_value(&r_bf).unwrap();
        assert_eq!(j["ok"], false);
        assert_eq!(j["verdict"], "bench_failed");
        assert_eq!(j["bench_status"], "failed");
    }
}
