use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::io_err;
use crate::netfs::linux::{MountClientManager, NetFsServerSupervisor, setup_machine_mounts};
use crate::sim::CgroupControllers;
use crate::topo::{Limits, MachineSpec, SubuidMode, Topology, compute_needed_fds, fmt_ip, netfs_extra_fds};

pub struct Config {
    pub topo: Topology,
    pub delay_s: String,
    pub bw_s: String,
    pub max_inflight_bytes: u64,
    pub no_cgroup: bool,
    pub gui_port: Option<u16>,
    pub no_gui: bool,
    pub metrics_port: Option<u16>,
    pub events_log: Option<PathBuf>,
}

/// One simulated machine: its per-NIC TUNs plus the namespaces its programs must join.
pub(crate) struct Machine {
    pub tuns: Vec<File>,
    pub net: File,
    pub uts: File,
    pub mnt: Option<File>,
}

/// Every resource `up` creates, torn down in this exact declaration order:
/// signal fd, cgroups, userns fd, run dir, and the lock fd last.
/// Machine tuns and net/uts fds are owned by `engine::Args` (and dropped by `Engine::drop` first).
struct SimCleanup {
    sig_fd: i32,
    staging_cg: Option<PathBuf>,
    machine_cg: Vec<PathBuf>,
    cg_sim: Option<PathBuf>,
    cg_base: Option<PathBuf>,
    cg_scope: Option<PathBuf>,
    engine_cg: Option<PathBuf>,
    enabled_on_scope: Vec<&'static str>,
    owned_scope: bool,
    user_ns: Option<File>,
    run_dir: Option<PathBuf>,
    base_dir: Option<PathBuf>,
    sock: Option<PathBuf>,
    owns_lock: bool,
    lock_fd: Option<File>,
}

impl SimCleanup {
    fn new() -> Self {
        SimCleanup {
            sig_fd: -1,
            staging_cg: None,
            machine_cg: Vec::new(),
            cg_sim: None,
            cg_base: None,
            cg_scope: None,
            engine_cg: None,
            enabled_on_scope: Vec::new(),
            owned_scope: false,
            user_ns: None,
            run_dir: None,
            base_dir: None,
            sock: None,
            owns_lock: false,
            lock_fd: None,
        }
    }
}

impl Drop for SimCleanup {
    fn drop(&mut self) {
        if self.sig_fd >= 0 {
            unsafe { libc::close(self.sig_fd) };
            self.sig_fd = -1;
        }
        if let Some(cg_sim) = self.cg_sim.take() {
            let overall_dl = Instant::now() + Duration::from_secs(3);
            if let Err(e) = write_file(&cg_sim.join("cgroup.kill"), "1\n") {
                if e.kind() != ErrorKind::NotFound {
                    eprintln!("netsim: warning: cannot kill {}: {e}", cg_sim.display());
                }
            }
            let pop_dl = overall_dl.min(Instant::now() + Duration::from_secs(2));
            wait_cgroup_event(&cg_sim.join("cgroup.events"), "populated", "0", pop_dl);

            if let Some(staging) = self.staging_cg.take() {
                remove_staging_cgroup(&staging, overall_dl);
            }
            // Remove leaf gen-* dirs then machine dirs; direct rmdir first, unfreeze/kill only on EBUSY.
            for dir in self.machine_cg.drain(..) {
                if let Ok(entries) = std::fs::read_dir(&dir) {
                    for entry in entries.flatten() {
                        let p = entry.path();
                        if entry.file_name().to_string_lossy().starts_with("gen-") && p.is_dir() {
                            remove_cgroup_leaf(&p, overall_dl);
                        }
                    }
                }
                remove_cgroup_leaf(&dir, overall_dl);
            }
            remove_cgroup_leaf(&cg_sim, overall_dl);
        } else {
            self.staging_cg = None;
            self.machine_cg.clear();
        }
        if let Some(d) = self.cg_base.take() {
            let _ = rmdir(&d);
        }
        if let Some(engine_cg) = self.engine_cg.take() {
            if let Some(ref scope) = self.cg_scope {
                if self.owned_scope {
                    if !self.enabled_on_scope.is_empty() {
                        let off = self
                            .enabled_on_scope
                            .iter()
                            .map(|c| format!("-{c}"))
                            .collect::<Vec<_>>()
                            .join(" ");
                        let _ = write_file(&scope.join("cgroup.subtree_control"), &format!("{off}\n"));
                    }
                    let _ = cgroup_move_pid(scope, std::process::id() as i32);
                    if let Err(e) = rmdir(&engine_cg) {
                        if e.kind() != ErrorKind::NotFound {
                            eprintln!("netsim: warning: cannot remove {}: {e}", engine_cg.display());
                        }
                    }
                } else {
                    let empty_sub = std::fs::read_to_string(scope.join("cgroup.subtree_control"))
                        .map(|s| s.trim().is_empty())
                        .unwrap_or(false);
                    if empty_sub {
                        let _ = cgroup_move_pid(scope, std::process::id() as i32);
                        let _ = rmdir(&engine_cg);
                    }
                }
            }
        }
        self.user_ns = None;
        // Run dir, still holding the lock so no other `up` can start here.
        if self.owns_lock {
            if let Some(sock) = self.sock.take() {
                let _ = std::fs::remove_file(sock);
            }
            if let Some(rd) = self.run_dir.take() {
                let machines_dir = rd.join("machines");
                if let Err(e) = remove_tree_nofollow(&machines_dir) {
                    if e.kind() != ErrorKind::NotFound {
                        eprintln!("netsim: warning: cannot remove {}: {e}", machines_dir.display());
                    }
                }
                let services_dir = rd.join("services");
                if let Err(e) = remove_tree_nofollow(&services_dir) {
                    if e.kind() != ErrorKind::NotFound {
                        eprintln!("netsim: warning: cannot remove {}: {e}", services_dir.display());
                    }
                }
                let shares_dir = rd.join("shares");
                if let Err(e) = remove_tree_nofollow(&shares_dir) {
                    if e.kind() != ErrorKind::NotFound {
                        eprintln!("netsim: warning: cannot remove {}: {e}", shares_dir.display());
                    }
                }
                let _ = std::fs::remove_file(rd.join("hosts"));
                let _ = std::fs::remove_file(rd.join("resolv.conf"));
                let _ = std::fs::remove_file(rd.join("cgroup.path"));
                let _ = std::fs::remove_file(rd.join("lock"));
                if let Err(e) = std::fs::remove_dir(&rd) {
                    eprintln!("netsim: warning: cannot remove {}: {e}", rd.display());
                }
            }
            if let Some(b) = self.base_dir.take() {
                let _ = std::fs::remove_dir(&b);
            }
        }
        self.lock_fd = None;
    }
}

fn wait_cgroup_event(events: &Path, key: &str, val: &str, deadline: Instant) {
    loop {
        match std::fs::read_to_string(events) {
            Ok(s) if event_eq(&s, key, val) => break,
            Err(e) if e.kind() == ErrorKind::NotFound => break,
            _ if Instant::now() >= deadline => break,
            _ => std::thread::sleep(Duration::from_millis(5)),
        }
    }
}

fn remove_staging_cgroup(staging: &Path, overall_dl: Instant) {
    loop {
        match rmdir(staging) {
            Ok(()) => return,
            Err(e) if e.kind() == ErrorKind::NotFound => return,
            Err(e) if e.raw_os_error() == Some(libc::EBUSY) && Instant::now() < overall_dl => {
                let _ = write_file(&staging.join("cgroup.kill"), "1\n");
                wait_cgroup_event(&staging.join("cgroup.events"), "populated", "0", overall_dl);
                if matches!(rmdir(staging), Ok(())) {
                    return;
                }
                if Instant::now() >= overall_dl {
                    if let Err(e2) = rmdir(staging) {
                        if e2.kind() != ErrorKind::NotFound {
                            eprintln!("netsim: warning: cannot remove {}: {e2}", staging.display());
                        }
                    }
                    return;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                eprintln!("netsim: warning: cannot remove {}: {e}", staging.display());
                return;
            }
        }
    }
}

fn remove_cgroup_leaf(dir: &Path, overall_dl: Instant) {
    loop {
        match rmdir(dir) {
            Ok(()) => return,
            Err(e) if e.kind() == ErrorKind::NotFound => return,
            Err(e) if e.raw_os_error() == Some(libc::EBUSY) && Instant::now() < overall_dl => {
                let events = dir.join("cgroup.events");
                if event_eq(&std::fs::read_to_string(&events).unwrap_or_default(), "frozen", "1") {
                    let _ = write_file(&dir.join("cgroup.freeze"), "0\n");
                    wait_cgroup_event(&events, "frozen", "0", overall_dl);
                }
                let _ = write_file(&dir.join("cgroup.kill"), "1\n");
                wait_cgroup_event(&events, "populated", "0", overall_dl);
                match rmdir(dir) {
                    Ok(()) => return,
                    Err(e2) if e2.kind() == ErrorKind::NotFound => return,
                    Err(e2) if e2.raw_os_error() == Some(libc::EBUSY) && Instant::now() < overall_dl => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e2) => {
                        eprintln!("netsim: warning: cannot remove {}: {e2}", dir.display());
                        return;
                    }
                }
            }
            Err(e) => {
                eprintln!("netsim: warning: cannot remove {}: {e}", dir.display());
                return;
            }
        }
    }
}

pub(crate) struct OwnedSimCgroup {
    pub cg_base: PathBuf,
    pub cg_sim: PathBuf,
    pub staging_cg: PathBuf,
    pub machine_cg: Vec<PathBuf>,
    pub engine_cg: Option<PathBuf>,
    pub enabled_on_scope: Vec<&'static str>,
    pub controllers: CgroupControllers,
}

fn has_word(txt: &str, want: &str) -> bool {
    txt.split_whitespace().any(|w| w == want)
}

fn write_cgroup_limit_checked(path: &Path, val: &str) -> crate::Res<()> {
    write_file(path, val).map_err(|e| format!("{}: {e}", path.display()))
}

pub(crate) fn cgroup_write_cpu_max(dir: &Path, limit: Option<(u64, u64)>) -> crate::Res<()> {
    let txt = match limit {
        Some((q, p)) => format!("{q} {p}\n"),
        None => "max 100000\n".to_string(),
    };
    write_cgroup_limit_checked(&dir.join("cpu.max"), &txt)
}

pub(crate) fn cgroup_write_memory_max(dir: &Path, limit: Option<u64>) -> crate::Res<()> {
    let txt = match limit {
        Some(bytes) => format!("{bytes}\n"),
        None => "max\n".to_string(),
    };
    write_cgroup_limit_checked(&dir.join("memory.max"), &txt)
}

pub(crate) fn cgroup_write_pids_max(dir: &Path, limit: Option<u64>) -> crate::Res<()> {
    let txt = match limit {
        Some(cap) => format!("{cap}\n"),
        None => "max\n".to_string(),
    };
    write_cgroup_limit_checked(&dir.join("pids.max"), &txt)
}

pub(crate) fn cgroup_read_pids_current(dir: &Path) -> crate::Res<u64> {
    let p = dir.join("pids.current");
    let s = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    s.trim()
        .parse::<u64>()
        .map_err(|e| format!("{}: invalid pids.current '{}': {e}", p.display(), s.trim()))
}

pub(crate) fn cgroup_read_cpu_usage_usec(dir: &Path) -> Option<u64> {
    let s = std::fs::read_to_string(dir.join("cpu.stat")).ok()?;
    s.lines().find_map(|l| {
        let mut it = l.split_whitespace();
        match (it.next(), it.next()) {
            (Some("usage_usec"), Some(v)) => v.parse::<u64>().ok(),
            _ => None,
        }
    })
}

pub(crate) fn cgroup_read_memory_current(dir: &Path) -> Option<u64> {
    let s = std::fs::read_to_string(dir.join("memory.current")).ok()?;
    s.trim().parse::<u64>().ok()
}

pub(crate) fn create_sim_cgroup_tree(
    scope: &Path,
    sim_dir_name: &str,
    engine_dir_name: &str,
    owned_scope: bool,
    machines: &[MachineSpec],
) -> std::io::Result<OwnedSimCgroup> {
    let scope_avail = std::fs::read_to_string(scope.join("cgroup.controllers")).unwrap_or_default();
    let scope_sub_init = std::fs::read_to_string(scope.join("cgroup.subtree_control")).unwrap_or_default();

    let cg_base = scope.join("netsim");
    let mut created_cg_base = false;
    match DirBuilder::new().mode(0o755).create(&cg_base) {
        Ok(()) => created_cg_base = true,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }

    let sim_dir = cg_base.join(sim_dir_name);
    let staging = sim_dir.join(".staging");
    let mut created_sim_dir = false;
    let mut created_staging = false;
    let mut made_machines = Vec::with_capacity(machines.len());
    let mut made_gens = Vec::with_capacity(machines.len());
    let mut engine_cg: Option<PathBuf> = None;
    let mut enabled_on_scope: Vec<&'static str> = Vec::new();

    let cleanup_all = |made_gens: &mut Vec<PathBuf>,
                       made_machines: &mut Vec<PathBuf>,
                       created_staging: bool,
                       created_sim_dir: bool,
                       created_cg_base: bool,
                       engine_cg: &mut Option<PathBuf>,
                       enabled_on_scope: &[&'static str]| {
        for d in made_gens.drain(..).rev() {
            let _ = rmdir(&d);
        }
        for d in made_machines.drain(..).rev() {
            let _ = rmdir(&d);
        }
        if created_staging {
            let _ = rmdir(&staging);
        }
        if created_sim_dir {
            let _ = rmdir(&sim_dir);
        }
        if created_cg_base {
            let _ = rmdir(&cg_base);
        }
        if let Some(ed) = engine_cg.take() {
            if owned_scope && !enabled_on_scope.is_empty() {
                let off = enabled_on_scope
                    .iter()
                    .map(|c| format!("-{c}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                let _ = write_file(&scope.join("cgroup.subtree_control"), &format!("{off}\n"));
            }
            let _ = cgroup_move_pid(scope, std::process::id() as i32);
            let _ = rmdir(&ed);
        }
    };

    let res = (|| -> std::io::Result<()> {
        DirBuilder::new().mode(0o755).create(&sim_dir)?;
        created_sim_dir = true;
        DirBuilder::new().mode(0o755).create(&staging)?;
        created_staging = true;
        for m in machines {
            let mdir = sim_dir.join(&m.name);
            DirBuilder::new().mode(0o755).create(&mdir)?;
            made_machines.push(mdir.clone());
            let g0 = mdir.join("gen-0");
            DirBuilder::new().mode(0o755).create(&g0)?;
            made_gens.push(g0);
        }
        Ok(())
    })();

    if let Err(e) = res {
        cleanup_all(
            &mut made_gens,
            &mut made_machines,
            created_staging,
            created_sim_dir,
            created_cg_base,
            &mut engine_cg,
            &enabled_on_scope,
        );
        return Err(e);
    }

    // Unlock missing controllers on scope when possible.
    let missing: Vec<&'static str> = ["cpu", "memory", "pids"]
        .into_iter()
        .filter(|c| has_word(&scope_avail, c) && !has_word(&scope_sub_init, c))
        .collect();

    if !missing.is_empty() {
        let ed = scope.join(engine_dir_name);
        if DirBuilder::new().mode(0o755).create(&ed).is_ok() {
            if cgroup_move_pid(&ed, std::process::id() as i32).is_ok() {
                engine_cg = Some(ed.clone());
                for &ctrl in &missing {
                    if write_file(&scope.join("cgroup.subtree_control"), &format!("+{ctrl}\n")).is_ok() {
                        enabled_on_scope.push(ctrl);
                    }
                }
                if enabled_on_scope.is_empty() {
                    let _ = cgroup_move_pid(scope, std::process::id() as i32);
                    let _ = rmdir(&ed);
                    engine_cg = None;
                }
            } else {
                let _ = rmdir(&ed);
            }
        }
    }

    let scope_sub_now = std::fs::read_to_string(scope.join("cgroup.subtree_control")).unwrap_or_default();
    let active_on_scope: Vec<&'static str> = ["cpu", "memory", "pids"]
        .into_iter()
        .filter(|c| has_word(&scope_sub_now, c))
        .collect();

    // Propagate active controllers down cg_base -> sim_dir -> each <machine>.
    for &ctrl in &active_on_scope {
        let _ = write_file(&cg_base.join("cgroup.subtree_control"), &format!("+{ctrl}\n"));
        let _ = write_file(&sim_dir.join("cgroup.subtree_control"), &format!("+{ctrl}\n"));
        for mdir in &made_machines {
            let _ = write_file(&mdir.join("cgroup.subtree_control"), &format!("+{ctrl}\n"));
        }
    }

    let sim_sub_now = std::fs::read_to_string(sim_dir.join("cgroup.subtree_control")).unwrap_or_default();
    let check_ctrl = |ctrl: &str, file: &str| -> bool {
        has_word(&sim_sub_now, ctrl) && made_gens.iter().all(|g| g.join(file).exists())
    };
    let controllers = CgroupControllers {
        cpu: check_ctrl("cpu", "cpu.max"),
        memory: check_ctrl("memory", "memory.max"),
        pids: check_ctrl("pids", "pids.max"),
    };

    // Enforce TOML-required controllers and apply initial limits into gen-0.
    let limit_res = (|| -> std::io::Result<()> {
        for (idx, m) in machines.iter().enumerate() {
            let g0 = &made_gens[idx];
            if m.cpu_max.is_some() && !controllers.cpu {
                return Err(std::io::Error::new(
                    ErrorKind::PermissionDenied,
                    format!("machine '{}' requires cpu cgroup controller, which is unavailable in {}", m.name, scope.display()),
                ));
            }
            if m.memory_max.is_some() && !controllers.memory {
                return Err(std::io::Error::new(
                    ErrorKind::PermissionDenied,
                    format!("machine '{}' requires memory cgroup controller, which is unavailable in {}", m.name, scope.display()),
                ));
            }
            if m.pids_max.is_some() && !controllers.pids {
                return Err(std::io::Error::new(
                    ErrorKind::PermissionDenied,
                    format!("machine '{}' requires pids cgroup controller, which is unavailable in {}", m.name, scope.display()),
                ));
            }
            if m.cpu_max.is_some() {
                cgroup_write_cpu_max(g0, m.cpu_max)
                    .map_err(|e| std::io::Error::new(ErrorKind::Other, e))?;
            }
            if m.memory_max.is_some() {
                cgroup_write_memory_max(g0, m.memory_max)
                    .map_err(|e| std::io::Error::new(ErrorKind::Other, e))?;
            }
            if m.pids_max.is_some() {
                cgroup_write_pids_max(g0, m.pids_max)
                    .map_err(|e| std::io::Error::new(ErrorKind::Other, e))?;
            }
        }
        Ok(())
    })();

    if let Err(e) = limit_res {
        cleanup_all(
            &mut made_gens,
            &mut made_machines,
            created_staging,
            created_sim_dir,
            created_cg_base,
            &mut engine_cg,
            &enabled_on_scope,
        );
        return Err(e);
    }

    Ok(OwnedSimCgroup {
        cg_base,
        cg_sim: sim_dir,
        staging_cg: staging,
        machine_cg: made_machines,
        engine_cg,
        enabled_on_scope,
        controllers,
    })
}

fn event_eq(events_txt: &str, key: &str, val: &str) -> bool {
    events_txt.lines().any(|l| {
        let mut it = l.split_whitespace();
        matches!((it.next(), it.next(), it.next()), (Some(k), Some(v), None) if k == key && v == val)
    })
}

pub(crate) fn cgroup_write_freeze(dir: &Path, freeze: bool) -> crate::Res<()> {
    write_file(&dir.join("cgroup.freeze"), if freeze { "1\n" } else { "0\n" })
        .map_err(|e| format!("{}/cgroup.freeze: {e}", dir.display()))
}

pub(crate) fn cgroup_read_frozen(dir: &Path) -> crate::Res<bool> {
    let s = std::fs::read_to_string(dir.join("cgroup.events"))
        .map_err(|e| format!("{}/cgroup.events: {e}", dir.display()))?;
    Ok(event_eq(&s, "frozen", "1"))
}

pub(crate) fn cgroup_wait_frozen(dir: &Path, want: bool, timeout_ms: u64) -> crate::Res<()> {
    let want_val = if want { "1" } else { "0" };
    let events = dir.join("cgroup.events");
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
    let mut sleep_us = 200u64;
    loop {
        let s = std::fs::read_to_string(&events)
            .map_err(|e| format!("{}: {e}", events.display()))?;
        if event_eq(&s, "frozen", want_val) {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!("timed out waiting for frozen={want_val} in {}", events.display()));
        }
        std::thread::sleep(std::time::Duration::from_micros(sleep_us));
        sleep_us = (sleep_us * 2).min(5_000);
    }
}

pub(crate) fn cgroup_kill_and_wait(dir: &Path, timeout_ms: u64) -> crate::Res<()> {
    write_file(&dir.join("cgroup.kill"), "1\n")
        .map_err(|e| format!("{}/cgroup.kill: {e}", dir.display()))?;
    let events = dir.join("cgroup.events");
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
    let mut sleep_us = 200u64;
    loop {
        let s = std::fs::read_to_string(&events)
            .map_err(|e| format!("{}: {e}", events.display()))?;
        if event_eq(&s, "populated", "0") {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!("timed out waiting for populated=0 in {}", events.display()));
        }
        std::thread::sleep(std::time::Duration::from_micros(sleep_us));
        sleep_us = (sleep_us * 2).min(5_000);
    }
}

pub(crate) fn cgroup_retire_gen(dir: &Path) -> crate::Res<()> {
    cgroup_write_freeze(dir, false)?;
    cgroup_wait_frozen(dir, false, 2_000)?;
    rmdir(dir).map_err(|e| format!("rmdir {}: {e}", dir.display()))
}

pub(crate) fn cgroup_create_gen(dir: &Path) -> crate::Res<()> {
    DirBuilder::new()
        .mode(0o755)
        .create(dir)
        .map_err(|e| format!("mkdir {}: {e}", dir.display()))
}

pub(crate) fn cgroup_move_pid(dir: &Path, pid: i32) -> crate::Res<()> {
    let procs = dir.join("cgroup.procs");
    OpenOptions::new()
        .write(true)
        .open(&procs)
        .and_then(|mut f| f.write_all(format!("{pid}\n").as_bytes()))
        .map_err(|e| format!("{}: {e}", procs.display()))
}

pub(crate) fn pid_in_cgroup(pid: i32, dir: &Path) -> crate::Res<bool> {
    let want = dir.display().to_string();
    let s = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .map_err(|e| format!("/proc/{pid}/cgroup: {e}"))?;
    Ok(s.lines()
        .filter_map(|l| l.strip_prefix("0::"))
        .any(|p| format!("/sys/fs/cgroup/{}", p.trim_start_matches('/')) == want))
}

fn rmdir(p: &Path) -> std::io::Result<()> {
    let rc = unsafe { libc::rmdir(c_path(p)?.as_ptr()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn lstat_path(c: &CStr) -> std::io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::lstat(c.as_ptr(), &mut st) } == 0 {
        Ok(st)
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn remove_dir_fd_contents(dir_fd: i32) -> std::io::Result<()> {
    let _ = unsafe { libc::fchmod(dir_fd, 0o700) };
    let dup_fd = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(dup_fd) };
        return Err(e);
    }

    struct DirGuard(*mut libc::DIR);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            unsafe { libc::closedir(self.0) };
        }
    }
    let _guard = DirGuard(dirp);

    loop {
        unsafe {
            *libc::__errno_location() = 0;
        }
        let ent = unsafe { libc::readdir(dirp) };
        if ent.is_null() {
            let err = unsafe { *libc::__errno_location() };
            if err != 0 {
                return Err(std::io::Error::from_raw_os_error(err));
            }
            break;
        }
        let name_c = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        let name_b = name_c.to_bytes();
        if name_b == b"." || name_b == b".." {
            continue;
        }
        let d_type = unsafe { (*ent).d_type };
        let is_dir = if d_type == libc::DT_DIR {
            true
        } else if d_type == libc::DT_UNKNOWN {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstatat(dir_fd, name_c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == ErrorKind::NotFound {
                    continue;
                }
                return Err(e);
            }
            (st.st_mode as u32 & libc::S_IFMT as u32) == libc::S_IFDIR as u32
        } else {
            false
        };

        if is_dir {
            let sub_fd = unsafe {
                libc::openat(
                    dir_fd,
                    name_c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if sub_fd < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == ErrorKind::NotFound {
                    continue;
                }
                return Err(e);
            }
            let res = remove_dir_fd_contents(sub_fd);
            unsafe { libc::close(sub_fd) };
            res?;
            if unsafe { libc::unlinkat(dir_fd, name_c.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() != ErrorKind::NotFound {
                    return Err(e);
                }
            }
        } else if unsafe { libc::unlinkat(dir_fd, name_c.as_ptr(), 0) } != 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() != ErrorKind::NotFound {
                return Err(e);
            }
        }
    }
    Ok(())
}

/// Remove a directory tree (or symlink/file) without ever following symlinks,
/// resetting mode to 0o700 on directories so subordinate-owned 0o555 subdirs delete cleanly.
pub(crate) fn remove_tree_nofollow(path: &Path) -> std::io::Result<()> {
    let c = c_path(path)?;
    let st = match lstat_path(&c) {
        Ok(s) => s,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(e),
        Err(e) => return Err(e),
    };
    if (st.st_mode as u32 & libc::S_IFMT as u32) != libc::S_IFDIR as u32 {
        if unsafe { libc::unlink(c.as_ptr()) } == 0 {
            return Ok(());
        }
        return Err(std::io::Error::last_os_error());
    }
    let dir_fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if dir_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let res = remove_dir_fd_contents(dir_fd);
    unsafe { libc::close(dir_fd) };
    res?;
    if unsafe { libc::rmdir(c.as_ptr()) } != 0 {
        let e = std::io::Error::last_os_error();
        if e.kind() != ErrorKind::NotFound {
            return Err(e);
        }
    }
    Ok(())
}

fn chmod_exact(path: &Path, mode: libc::mode_t) -> std::io::Result<()> {
    let c = c_path(path)?;
    if unsafe { libc::chmod(c.as_ptr(), mode) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

pub(crate) fn create_machine_private_dirs(
    run_dir: &Path,
    machine: &str,
    epoch: u64,
) -> crate::Res<(PathBuf, PathBuf)> {
    let m_dir = run_dir.join("machines").join(machine);
    DirBuilder::new()
        .mode(0o755)
        .recursive(true)
        .create(&m_dir)
        .map_err(|e| format!("{}: {e}", m_dir.display()))?;
    let ep_dir = m_dir.join(format!("ep-{epoch}"));
    DirBuilder::new()
        .mode(0o755)
        .create(&ep_dir)
        .map_err(|e| format!("{}: {e}", ep_dir.display()))?;
    let tmp_dir = ep_dir.join("tmp");
    let run_sub = ep_dir.join("run");
    if let Err(e) = DirBuilder::new()
        .mode(0o755)
        .create(&tmp_dir)
        .and_then(|_| chmod_exact(&tmp_dir, 0o1777))
        .and_then(|_| DirBuilder::new().mode(0o755).create(&run_sub))
        .and_then(|_| chmod_exact(&run_sub, 0o755))
    {
        let _ = remove_tree_nofollow(&ep_dir);
        return Err(format!("{}: {e}", ep_dir.display()));
    }
    Ok((tmp_dir, run_sub))
}

pub(crate) fn retire_machine_private_dirs(
    run_dir: &Path,
    machine: &str,
    epoch: u64,
) -> crate::Res<()> {
    let ep_dir = run_dir.join("machines").join(machine).join(format!("ep-{epoch}"));
    match remove_tree_nofollow(&ep_dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", ep_dir.display())),
    }
}

pub(crate) fn parse_subid_file(
    contents: &str,
    user: &str,
    uid: u32,
    exclude_id: u32,
) -> Option<(u32, u32)> {
    let uid_s = uid.to_string();
    for raw in contents.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split(':');
        let Some(name) = parts.next() else { continue };
        let Some(start_s) = parts.next() else { continue };
        let Some(count_s) = parts.next() else { continue };
        if parts.next().is_some() {
            continue;
        }
        if name != user && name != uid_s {
            continue;
        }
        let Ok(start) = start_s.trim().parse::<u32>() else { continue };
        let Ok(count) = count_s.trim().parse::<u32>() else { continue };
        if count == 0 {
            continue;
        }
        let end = u64::from(start) + u64::from(count);
        if end > u64::from(u32::MAX) {
            continue;
        }
        let excl = u64::from(exclude_id);
        if excl >= u64::from(start) && excl < end {
            continue;
        }
        return Some((start, count.min(65535)));
    }
    None
}

pub(crate) fn lookup_username(uid: u32) -> Option<String> {
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0u8; 4096];
    let mut res: *mut libc::passwd = std::ptr::null_mut();
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            &mut pwd,
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
            &mut res,
        )
    };
    if rc != 0 || res.is_null() || pwd.pw_name.is_null() {
        return None;
    }
    let s = unsafe { CStr::from_ptr(pwd.pw_name) }.to_string_lossy().into_owned();
    if s.is_empty() { None } else { Some(s) }
}

pub(crate) fn find_in_path(bin: &str) -> Option<PathBuf> {
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let cand = dir.join(bin);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    for dir in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
        let cand = Path::new(dir).join(bin);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn pipe2_cloexec() -> crate::Res<(i32, i32)> {
    let mut fds = [-1i32; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(format!("pipe2: {}", io_err(&std::io::Error::last_os_error())));
    }
    Ok((fds[0], fds[1]))
}

unsafe fn parse_raw_fd(bytes: &[u8]) -> Option<i32> {
    if bytes.is_empty() {
        return None;
    }
    let mut val: i32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as i32)?;
    }
    Some(val)
}

unsafe fn close_inherited_fds_except(keep1: i32, keep2: i32) {
    let dirp = libc::opendir(b"/proc/self/fd\0".as_ptr().cast());
    if !dirp.is_null() {
        let dir_fd = libc::dirfd(dirp);
        loop {
            let ent = libc::readdir(dirp);
            if ent.is_null() {
                break;
            }
            let name = CStr::from_ptr((*ent).d_name.as_ptr()).to_bytes();
            if let Some(fd) = parse_raw_fd(name) {
                if fd >= 3 && fd != keep1 && fd != keep2 && fd != dir_fd {
                    libc::close(fd);
                }
            }
        }
        libc::closedir(dirp);
    } else {
        for fd in 3..4096 {
            if fd != keep1 && fd != keep2 {
                libc::close(fd);
            }
        }
    }
}

unsafe fn exec_map_child(prog: *const libc::c_char, argv: &[*const libc::c_char]) -> bool {
    let pid = libc::fork();
    if pid < 0 {
        return false;
    }
    if pid == 0 {
        let null_fd = libc::open(b"/dev/null\0".as_ptr().cast(), libc::O_RDWR);
        if null_fd >= 0 {
            libc::dup2(null_fd, 0);
            libc::dup2(null_fd, 1);
            libc::dup2(null_fd, 2);
            if null_fd > 2 {
                libc::close(null_fd);
            }
        }
        libc::execv(prog, argv.as_ptr());
        libc::_exit(127);
    }
    let mut status: libc::c_int = 0;
    loop {
        let w = libc::waitpid(pid, &mut status, 0);
        if w < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return false;
        }
        return libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0;
    }
}

fn reap_pid(pid: libc::pid_t) {
    let mut status: libc::c_int = 0;
    loop {
        let w = unsafe { libc::waitpid(pid, &mut status, 0) };
        if w < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break;
    }
}

fn unshare_userns_single_map(orig_uid: u32, orig_gid: u32) -> crate::Res<()> {
    match OpenOptions::new().write(true).open("/proc/self/setgroups") {
        Ok(mut f) => f.write_all(b"deny").map_err(|e| format!("/proc/self/setgroups: {e}"))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("/proc/self/setgroups: {e}")),
    }
    write_map("/proc/self/uid_map", &format!("0 {orig_uid} 1\n"))?;
    write_map("/proc/self/gid_map", &format!("0 {orig_gid} 1\n"))?;
    Ok(())
}

fn unshare_userns_diag() -> String {
    let e = std::io::Error::last_os_error();
    let errno = e.raw_os_error().unwrap_or(0);
    let detail = crate::doctor::diagnose_userns_error(
        errno,
        read_u64_sysctl("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"),
        read_u64_sysctl("/proc/sys/kernel/unprivileged_userns_clone"),
        read_u64_sysctl("/proc/sys/user/max_user_namespaces"),
    );
    format!("unshare(CLONE_NEWUSER): {e} ({detail})")
}

fn setup_userns(mode: SubuidMode, orig_uid: u32, orig_gid: u32, sig_fd: i32) -> crate::Res<()> {
    let subid_cfg = if mode == SubuidMode::Off {
        None
    } else {
        let user = lookup_username(orig_uid).unwrap_or_default();
        let subuid_txt = std::fs::read_to_string("/etc/subuid").ok();
        let subgid_txt = std::fs::read_to_string("/etc/subgid").ok();
        let su = subuid_txt
            .as_deref()
            .and_then(|s| parse_subid_file(s, &user, orig_uid, orig_uid));
        let sg = subgid_txt
            .as_deref()
            .and_then(|s| parse_subid_file(s, &user, orig_uid, orig_gid));
        let newuidmap = find_in_path("newuidmap");
        let newgidmap = find_in_path("newgidmap");
        match (su, sg, newuidmap, newgidmap) {
            (Some(su), Some(sg), Some(uidmap_bin), Some(gidmap_bin)) => {
                Some((su, sg, uidmap_bin, gidmap_bin))
            }
            _ => {
                if mode == SubuidMode::Require {
                    return Err(format!(
                        "subuid = \"require\" is set, but valid /etc/subuid & /etc/subgid ranges or newuidmap/newgidmap are unavailable for uid {orig_uid} (run `netsim doctor` to inspect)"
                    ));
                }
                None
            }
        }
    };

    let Some(((su, su_len), (sg, sg_len), uidmap_bin, gidmap_bin)) = subid_cfg else {
        if unsafe { libc::unshare(libc::CLONE_NEWUSER) } != 0 {
            return Err(unshare_userns_diag());
        }
        return unshare_userns_single_map(orig_uid, orig_gid);
    };

    // Prepare CStrings before fork so the helper child performs zero heap allocations.
    let target_pid_c = CString::new(std::process::id().to_string()).unwrap();
    let uidmap_c = c_path(&uidmap_bin).map_err(|e| e.to_string())?;
    let gidmap_c = c_path(&gidmap_bin).map_err(|e| e.to_string())?;
    let zero_c = CString::new("0").unwrap();
    let one_c = CString::new("1").unwrap();
    let orig_uid_c = CString::new(orig_uid.to_string()).unwrap();
    let orig_gid_c = CString::new(orig_gid.to_string()).unwrap();
    let su_c = CString::new(su.to_string()).unwrap();
    let su_len_c = CString::new(su_len.to_string()).unwrap();
    let sg_c = CString::new(sg.to_string()).unwrap();
    let sg_len_c = CString::new(sg_len.to_string()).unwrap();

    let uid_argv = [
        uidmap_c.as_ptr(),
        target_pid_c.as_ptr(),
        zero_c.as_ptr(),
        orig_uid_c.as_ptr(),
        one_c.as_ptr(),
        one_c.as_ptr(),
        su_c.as_ptr(),
        su_len_c.as_ptr(),
        std::ptr::null(),
    ];
    let gid_argv = [
        gidmap_c.as_ptr(),
        target_pid_c.as_ptr(),
        zero_c.as_ptr(),
        orig_gid_c.as_ptr(),
        one_c.as_ptr(),
        one_c.as_ptr(),
        sg_c.as_ptr(),
        sg_len_c.as_ptr(),
        std::ptr::null(),
    ];

    let (go_r, go_w) = pipe2_cloexec()?;
    let (done_r, done_w) = match pipe2_cloexec() {
        Ok(p) => p,
        Err(e) => {
            unsafe {
                libc::close(go_r);
                libc::close(go_w);
            }
            return Err(e);
        }
    };

    let helper_pid = unsafe { libc::fork() };
    if helper_pid < 0 {
        let e = io_err(&std::io::Error::last_os_error());
        unsafe {
            libc::close(go_r);
            libc::close(go_w);
            libc::close(done_r);
            libc::close(done_w);
        }
        return Err(format!("fork subuid helper: {e}"));
    }

    if helper_pid == 0 {
        unsafe {
            libc::setpgid(0, 0);
            let mut empty: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut empty);
            libc::pthread_sigmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
            close_inherited_fds_except(go_r, done_w);
            let mut go_byte = 0u8;
            let r = loop {
                let n = libc::read(go_r, &mut go_byte as *mut u8 as *mut libc::c_void, 1);
                if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break n;
            };
            libc::close(go_r);
            if r != 1 || go_byte != 1 {
                libc::close(done_w);
                libc::_exit(1);
            }
            let ok = exec_map_child(uidmap_c.as_ptr(), &uid_argv)
                && exec_map_child(gidmap_c.as_ptr(), &gid_argv);
            let status_byte = if ok { 0u8 } else { 1u8 };
            let _ = libc::write(done_w, &status_byte as *const u8 as *const libc::c_void, 1);
            libc::close(done_w);
            libc::_exit(if ok { 0 } else { 1 });
        }
    }

    unsafe {
        libc::close(go_r);
        libc::close(done_w);
    }

    if unsafe { libc::unshare(libc::CLONE_NEWUSER) } != 0 {
        let msg = unshare_userns_diag();
        unsafe {
            libc::close(go_w);
            libc::close(done_r);
            libc::kill(-helper_pid, libc::SIGKILL);
        }
        reap_pid(helper_pid);
        return Err(msg);
    }

    let wrote_go = loop {
        let b = 1u8;
        let w = unsafe { libc::write(go_w, &b as *const u8 as *const libc::c_void, 1) };
        if w < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break w == 1;
    };
    unsafe { libc::close(go_w) };

    let mut helper_ok = false;
    let mut interrupted = false;
    if wrote_go {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let rem_ms = deadline.duration_since(now).as_millis().min(i32::MAX as u128) as i32;
            let mut pfds = [
                libc::pollfd { fd: done_r, events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: sig_fd, events: libc::POLLIN, revents: 0 },
            ];
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, rem_ms.max(1)) };
            if rc < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
            if rc == 0 {
                break;
            }
            if (pfds[1].revents & libc::POLLIN) != 0 {
                interrupted = true;
                break;
            }
            if (pfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                let mut status_b = 1u8;
                let n = unsafe {
                    libc::read(done_r, &mut status_b as *mut u8 as *mut libc::c_void, 1)
                };
                if n == 1 && status_b == 0 {
                    helper_ok = true;
                }
                break;
            }
        }
    }
    unsafe { libc::close(done_r) };
    if !helper_ok {
        unsafe { libc::kill(-helper_pid, libc::SIGKILL) };
    }
    reap_pid(helper_pid);

    if interrupted {
        return Err("interrupted during userns subuid setup".into());
    }

    let uid_map = std::fs::read_to_string("/proc/self/uid_map").unwrap_or_default();
    let gid_map = std::fs::read_to_string("/proc/self/gid_map").unwrap_or_default();
    if helper_ok && !uid_map.trim().is_empty() && !gid_map.trim().is_empty() {
        return Ok(());
    }

    if mode == SubuidMode::Auto && uid_map.trim().is_empty() && gid_map.trim().is_empty() {
        eprintln!("netsim: warning: newuidmap/newgidmap failed or timed out; falling back to single-UID userns mapping");
        return unshare_userns_single_map(orig_uid, orig_gid);
    }

    if !uid_map.trim().is_empty() || !gid_map.trim().is_empty() {
        return Err(
            "subuid mapping was partially written before failure; cannot fall back safely".into(),
        );
    }

    Err(format!(
        "subuid = \"require\" failed: newuidmap/newgidmap could not map subordinate ranges for uid {orig_uid}"
    ))
}

pub(crate) fn c_path(p: &Path) -> std::io::Result<CString> {
    CString::new(p.as_os_str().as_encoded_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains a NUL byte"))
}

fn write_file(path: &Path, contents: &str) -> std::io::Result<()> {
    OpenOptions::new().write(true).create(true).truncate(true).open(path)?.write_all(contents.as_bytes())
}

fn secure_dir(path: &Path, uid: u32) -> std::io::Result<()> {
    DirBuilder::new().mode(0o700).recursive(true).create(path)?;
    let fd = unsafe {
        libc::open(
            c_path(path)?.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstat(fd, &mut st) };
    unsafe { libc::close(fd) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if st.st_mode as u32 & libc::S_IFMT as u32 != libc::S_IFDIR as u32 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a directory"));
    }
    if st.st_uid != uid {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "wrong owner"));
    }
    if st.st_mode & 0o077 != 0 {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "permissions too open"));
    }
    Ok(())
}

fn read_u64_sysctl(path: &str) -> Option<u64> {
    std::fs::read_to_string(path).ok()?.trim().parse::<u64>().ok()
}

fn needed_fds_for_up(
    limits: &Limits,
    machines: usize,
    total_nics: usize,
    http_disabled: bool,
    gw_max_flows: Option<usize>,
    services: usize,
    netfs_fds: usize,
) -> crate::Res<(usize, libc::rlim_t)> {
    let open = std::fs::read_dir("/proc/self/fd")
        .map_err(|e| format!("/proc/self/fd: {e}"))?
        .count();
    let needed = compute_needed_fds(
        open,
        machines,
        total_nics,
        limits.max_clients,
        limits.max_http_conns,
        http_disabled,
        gw_max_flows,
        services,
    )
    .saturating_add(netfs_fds);
    let needed_rlim = libc::rlim_t::try_from(needed)
        .map_err(|_| format!("needed fd count {needed} overflows rlim_t"))?;
    Ok((needed, needed_rlim))
}

fn check_fd_hard_limit(
    limits: &Limits,
    machines: usize,
    total_nics: usize,
    http_disabled: bool,
    gw_max_flows: Option<usize>,
    services: usize,
    netfs_fds: usize,
) -> crate::Res<()> {
    let (needed, needed_rlim) =
        needed_fds_for_up(limits, machines, total_nics, http_disabled, gw_max_flows, services, netfs_fds)?;
    let mut rlim: libc::rlimit = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) } != 0 {
        return Err(format!("getrlimit(RLIMIT_NOFILE): {}", io_err(&std::io::Error::last_os_error())));
    }
    if rlim.rlim_max != libc::RLIM_INFINITY && needed_rlim > rlim.rlim_max {
        let nr_open = read_u64_sysctl("/proc/sys/fs/nr_open");
        if let Some(nr) = nr_open {
            if (needed as u64) > nr {
                return Err(format!(
                    "need {needed} open fds for {machines} machines ({total_nics} NICs), but RLIMIT_NOFILE hard limit is {} and fs.nr_open is {nr}; raise fs.nr_open (`sudo sysctl -w fs.nr_open={}`) and raise RLIMIT_NOFILE (`sudo prlimit --pid $$ --nofile={needed}:{needed}` or /etc/security/limits.conf)",
                    rlim.rlim_max,
                    needed.saturating_add(4096)
                ));
            }
        }
        return Err(format!(
            "need {needed} open fds for {machines} machines ({total_nics} NICs), but RLIMIT_NOFILE hard limit is {}; raise hard limit via `sudo prlimit --pid $$ --nofile={needed}:{needed}` or /etc/security/limits.conf (or lower [limits].max_clients / pass --no-gui)",
            rlim.rlim_max
        ));
    }
    Ok(())
}

fn ensure_fd_limit(
    limits: &Limits,
    machines: usize,
    total_nics: usize,
    http_disabled: bool,
    gw_max_flows: Option<usize>,
    services: usize,
    netfs_fds: usize,
) -> crate::Res<()> {
    let (_needed, needed_rlim) =
        needed_fds_for_up(limits, machines, total_nics, http_disabled, gw_max_flows, services, netfs_fds)?;
    let mut rlim: libc::rlimit = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) } != 0 {
        return Err(format!("getrlimit(RLIMIT_NOFILE): {}", io_err(&std::io::Error::last_os_error())));
    }
    if needed_rlim > rlim.rlim_cur {
        if rlim.rlim_max != libc::RLIM_INFINITY && needed_rlim > rlim.rlim_max {
            check_fd_hard_limit(limits, machines, total_nics, http_disabled, gw_max_flows, services, netfs_fds)?;
        }
        let old_cur = rlim.rlim_cur;
        rlim.rlim_cur = needed_rlim;
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rlim) } != 0 {
            return Err(format!(
                "setrlimit(RLIMIT_NOFILE, {needed_rlim}): {}",
                io_err(&std::io::Error::last_os_error())
            ));
        }
        let hard_str = if rlim.rlim_max == libc::RLIM_INFINITY {
            "unlimited".to_string()
        } else {
            rlim.rlim_max.to_string()
        };
        eprintln!("netsim: raised RLIMIT_NOFILE soft limit {old_cur} -> {needed_rlim} (hard={hard_str})");
    }
    Ok(())
}

fn check_ns_limits(machines: usize, gateways: usize) -> crate::Res<()> {
    if read_u64_sysctl("/proc/sys/user/max_user_namespaces") == Some(0) {
        return Err(
            "user namespaces are disabled (user.max_user_namespaces=0); run `sudo sysctl -w user.max_user_namespaces=32768` or `netsim doctor --fix`"
                .into(),
        );
    }
    let total_ns = machines.saturating_add(gateways);
    let m = total_ns as u64;
    let want = m.saturating_add(1024).max(32_768);
    if let Some(lim) = read_u64_sysctl("/proc/sys/user/max_net_namespaces") {
        if m > lim {
            return Err(format!(
                "topology needs {total_ns} network namespaces ({machines} machines, {gateways} gateways), exceeding user.max_net_namespaces={lim}; run `sudo sysctl -w user.max_net_namespaces={want}`"
            ));
        }
    }
    if let Some(lim) = read_u64_sysctl("/proc/sys/user/max_uts_namespaces") {
        if (machines as u64) > lim {
            return Err(format!(
                "topology needs {machines} UTS namespaces, exceeding user.max_uts_namespaces={lim}; run `sudo sysctl -w user.max_uts_namespaces={want}`"
            ));
        }
    }
    Ok(())
}

fn run_with_timeout(cmd: &mut std::process::Command, timeout: std::time::Duration) -> std::io::Result<Option<std::process::ExitStatus>> {
    use std::os::unix::process::CommandExt;
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    unsafe {
        cmd.pre_exec(|| {
            libc::setpgid(0, 0);
            Ok(())
        });
    }
    let mut child = cmd.spawn()?;
    let pgid = child.id() as libc::pid_t;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if std::time::Instant::now() >= deadline {
            unsafe { libc::kill(-pgid, libc::SIGKILL) };
            let _ = child.kill();
            let _ = child.wait();
            return Ok(None);
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn run_id() -> std::io::Result<String> {
    let mut f = File::open("/dev/urandom")?;
    let mut b = [0u8; 16];
    f.read_exact(&mut b)?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

pub(crate) fn reexec(argv: &[&OsStr]) -> ! {
    let c: Vec<CString> = argv.iter().map(|a| c_os(a)).collect();
    let mut ptrs: Vec<*const libc::c_char> = c.iter().map(|s| s.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    unsafe { libc::execvp(c[0].as_ptr(), ptrs.as_ptr()) };
    eprintln!("netsim: cannot exec {}: {}", c[0].to_string_lossy(), io_err(&std::io::Error::last_os_error()));
    std::process::exit(127);
}

fn c_os(s: &OsStr) -> CString {
    CString::new(s.as_encoded_bytes()).unwrap_or_else(|_| CString::new("").unwrap())
}

fn self_argv() -> Vec<OsString> {
    let mut v = vec![OsString::from(std::env::current_exe().unwrap_or_default())];
    v.extend(std::env::args_os().skip(1));
    v
}

pub(crate) fn signal_pending(fd: i32) -> bool {
    let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    loop {
        let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
        if rc < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return false;
        }
        return rc > 0 && (pfd.revents & libc::POLLIN) != 0;
    }
}

fn cgroup_scope() -> std::io::Result<PathBuf> {
    let s = std::fs::read_to_string("/proc/self/cgroup")?;
    let rel = s
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no cgroup v2 line in /proc/self/cgroup"))?;
    Ok(Path::new("/sys/fs/cgroup").join(rel.trim_start_matches('/')))
}

pub fn up(cfg: Config) -> crate::Res<()> {
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
    let orig_cwd = std::env::current_dir().ok();
    let http_disabled = cfg.no_gui && cfg.metrics_port.is_none();
    let gw_max_flows = cfg.topo.gateways.first().map(|g| g.max_flows);
    let needs_limits = cfg
        .topo
        .machines
        .iter()
        .any(|m| m.cpu_max.is_some() || m.memory_max.is_some() || m.pids_max.is_some());
    if cfg.no_cgroup && needs_limits {
        return Err(
            "topology sets cpu/memory/pids machine limits, which cannot be enforced with --no-cgroup"
                .into(),
        );
    }
    let total_mounts: usize = cfg.topo.machines.iter().map(|m| m.mounts.len()).sum();
    let mounted_machines = cfg.topo.machines.iter().filter(|m| !m.mounts.is_empty()).count();
    let netfs_fds = netfs_extra_fds(cfg.topo.shares.len(), total_mounts, mounted_machines);
    check_fd_hard_limit(
        &cfg.topo.limits,
        cfg.topo.machines.len(),
        cfg.topo.total_nics,
        http_disabled,
        gw_max_flows,
        cfg.topo.services.len(),
        netfs_fds,
    )?;
    check_ns_limits(cfg.topo.machines.len(), cfg.topo.gateways.len())?;

    let scoped = std::env::var_os("NETSIM_SCOPED").map(|v| v == "1").unwrap_or(false);
    if !cfg.no_cgroup && !scoped {
        let mut probe_cmd = std::process::Command::new("systemd-run");
        probe_cmd.args(["--user", "--scope", "-p", "Delegate=yes", "--quiet", "--", "true"]);
        let probe = run_with_timeout(&mut probe_cmd, std::time::Duration::from_secs(5));
        match probe {
            Ok(Some(s)) if s.success() => {
                std::env::set_var("NETSIM_SCOPED", "1");
                let mut argv: Vec<&OsStr> = vec![
                    OsStr::new("systemd-run"),
                    OsStr::new("--user"),
                    OsStr::new("--scope"),
                    OsStr::new("-p"),
                    OsStr::new("Delegate=yes"),
                    OsStr::new("--quiet"),
                    OsStr::new("--"),
                ];
                let args = self_argv();
                argv.extend(args.iter().map(OsString::as_os_str));
                reexec(&argv);
            }
            Ok(None) => {
                eprintln!("netsim: warning: systemd-run probe timed out after 5s, running degraded; detached children of `netsim exec` will outlive Ctrl-C");
            }
            _ => {
                eprintln!("netsim: warning: no systemd user scope, running degraded; detached children of `netsim exec` will outlive Ctrl-C");
            }
        }
    }

    ensure_fd_limit(
        &cfg.topo.limits,
        cfg.topo.machines.len(),
        cfg.topo.total_nics,
        http_disabled,
        gw_max_flows,
        cfg.topo.services.len(),
        netfs_fds,
    )?;

    let mut cg = SimCleanup::new();

    // Block signals and read them through signalfd before any resource exists.
    // Include SIGHUP and SIGQUIT so terminal hangups / kill -HUP also trigger clean teardown.
    let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut mask);
        libc::sigaddset(&mut mask, libc::SIGINT);
        libc::sigaddset(&mut mask, libc::SIGTERM);
        libc::sigaddset(&mut mask, libc::SIGHUP);
        libc::sigaddset(&mut mask, libc::SIGQUIT);
        libc::pthread_sigmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut());
    }
    let sig_fd = unsafe { libc::signalfd(-1, &mask, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC) };
    if sig_fd < 0 {
        return Err(format!("signalfd: {}", io_err(&std::io::Error::last_os_error())));
    }
    cg.sig_fd = sig_fd;
    let effective_events_log = cfg
        .events_log
        .clone()
        .or_else(|| cfg.topo.events_log.as_ref().map(PathBuf::from));
    let events_file = effective_events_log
        .as_deref()
        .map(crate::events::open_events_log)
        .transpose()?;
    let gui_listener = crate::gui::server::bind_gui_listener(cfg.gui_port, cfg.no_gui)?;
    let bound_gui_port = gui_listener.as_ref().map(|(_, p)| *p);
    let metrics_listener = match (cfg.no_gui, cfg.metrics_port) {
        (true, Some(p)) => Some(crate::gui::server::bind_metrics_listener(p)?),
        _ => None,
    };
    let bound_metrics_port = metrics_listener.as_ref().map(|(_, p)| *p);
    let rid = run_id().map_err(|e| format!("/dev/urandom: {e}"))?;

    let (orig_uid, orig_gid) = (unsafe { libc::geteuid() }, unsafe { libc::getegid() });
    let base = crate::base_dir();
    secure_dir(&base, orig_uid).map_err(|e| format!("cannot prepare {}: {e}", base.display()))?;
    cg.base_dir = Some(base.clone());
    let sim_name = cfg.topo.sim.clone();
    let run_dir = base.join(&sim_name);
    let lock_path = run_dir.join("lock");
    for _ in 0..5 {
        let _ = DirBuilder::new().mode(0o700).create(&run_dir);
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&lock_path);
        let Ok(lock) = lock else { continue };
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::WouldBlock {
                return Err(format!("sim '{}' is already running", sim_name));
            }
            return Err(format!("flock {}: {e}", lock_path.display()));
        }
        let mut a: libc::stat = unsafe { std::mem::zeroed() };
        let mut b: libc::stat = unsafe { std::mem::zeroed() };
        let same = unsafe { libc::fstat(lock.as_raw_fd(), &mut a) == 0 }
            && c_path(&lock_path).is_ok_and(|p| unsafe { libc::lstat(p.as_ptr(), &mut b) == 0 })
            && a.st_dev == b.st_dev
            && a.st_ino == b.st_ino;
        if same {
            cg.lock_fd = Some(lock);
            cg.owns_lock = true;
            break;
        }
    }
    if !cg.owns_lock {
        return Err(format!("sim '{}': cannot lock {}", sim_name, lock_path.display()));
    }
    cg.run_dir = Some(run_dir.clone());
    // Reap stale state left behind by any previous unclean exit (e.g. SIGKILL) of this sim name.
    // Holding the exclusive flock on run_dir/lock guarantees no live engine owns these paths.
    reap_stale_run_dir(&run_dir);
    let sock = run_dir.join("control.sock");
    let _ = std::fs::remove_file(&sock);
    cg.sock = Some(sock.clone());

    write_file(&run_dir.join("resolv.conf"), &cfg.topo.resolv_for(0))
        .map_err(|e| format!("{}/resolv.conf: {e}", run_dir.display()))?;
    if cfg.topo.dns_machine.is_none() {
        write_file(&run_dir.join("hosts"), &cfg.topo.hosts_for(0))
            .map_err(|e| format!("{}/hosts: {e}", run_dir.display()))?;
    }
    for (mid, m) in cfg.topo.machines.iter().enumerate() {
        let m_dir = run_dir.join("machines").join(&m.name);
        if cfg.topo.dns_machine.is_some() || m.private_dirs {
            DirBuilder::new()
                .mode(0o755)
                .recursive(true)
                .create(&m_dir)
                .map_err(|e| format!("{}: {e}", m_dir.display()))?;
        }
        if cfg.topo.dns_machine.is_some() {
            write_file(&m_dir.join("hosts"), &cfg.topo.hosts_for(mid))
                .map_err(|e| format!("{}: {e}", m_dir.display()))?;
        }
        if m.private_dirs {
            if let Ok(entries) = std::fs::read_dir(&m_dir) {
                for entry in entries.flatten() {
                    if entry.file_name().to_string_lossy().starts_with("ep-") {
                        let _ = remove_tree_nofollow(&entry.path());
                    }
                }
            }
            create_machine_private_dirs(&run_dir, &m.name, 0)?;
        }
    }

    let _ = remove_tree_nofollow(&run_dir.join("shares"));
    let mut share_backing_dirs: Vec<PathBuf> = Vec::with_capacity(cfg.topo.shares.len());
    for sh in &cfg.topo.shares {
        if let Some(ref src) = sh.source {
            let p = Path::new(src);
            if !p.is_dir() {
                return Err(format!(
                    "share '{}' source '{}' does not exist or is not a directory",
                    sh.name, src
                ));
            }
            let canon = std::fs::canonicalize(p)
                .map_err(|e| format!("share '{}' source '{}': {e}", sh.name, src))?;
            share_backing_dirs.push(canon);
        } else {
            let dir = run_dir.join("shares").join(&sh.name);
            DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(&dir)
                .map_err(|e| format!("create share dir {}: {e}", dir.display()))?;
            share_backing_dirs.push(dir);
        }
    }

    let mut cgroup: Option<PathBuf> = None;
    let mut cgroup_controllers = CgroupControllers::default();
    if !cfg.no_cgroup {
        match cgroup_scope() {
            Err(e) => {
                if needs_limits {
                    return Err(format!("topology specifies cpu/memory/pids machine limits, but cgroups are unavailable: {e}"));
                }
                eprintln!("netsim: warning: cgroups unavailable: {e}");
            }
            Ok(scope) => {
                let sim_dir_name = format!("{sim_name}-{rid}");
                let engine_dir_name = format!(".engine-{rid}");
                let owned_scope = !scoped;
                match create_sim_cgroup_tree(
                    &scope,
                    &sim_dir_name,
                    &engine_dir_name,
                    owned_scope,
                    &cfg.topo.machines,
                ) {
                    Err(e) => {
                        if needs_limits {
                            return Err(format!("topology specifies cpu/memory/pids machine limits, but cannot create cgroups: {e}"));
                        }
                        eprintln!("netsim: warning: cannot create machine cgroups ({e}), running degraded");
                    }
                    Ok(owned) => {
                        let _ = write_file(
                            &run_dir.join("cgroup.path"),
                            &format!("{}\n", owned.cg_sim.display()),
                        );
                        cgroup = Some(owned.cg_sim.clone());
                        cgroup_controllers = owned.controllers;
                        cg.staging_cg = Some(owned.staging_cg);
                        cg.machine_cg = owned.machine_cg;
                        cg.cg_sim = Some(owned.cg_sim);
                        cg.cg_base = Some(owned.cg_base);
                        cg.cg_scope = Some(scope);
                        cg.engine_cg = owned.engine_cg;
                        cg.enabled_on_scope = owned.enabled_on_scope;
                        cg.owned_scope = owned_scope;
                    }
                }
            }
        }
    }

    let listen_fd = unix_listen(&sock)?;
    if signal_pending(sig_fd) {
        return Err("interrupted during startup".into());
    }

    let host_local_ips = if cfg.topo.gateways.is_empty() {
        std::collections::HashSet::new()
    } else {
        crate::gateway::linux::collect_host_local_ips()
    };

    setup_userns(cfg.topo.subuid, orig_uid, orig_gid, sig_fd)?;
    cg.user_ns = Some(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC)
            .open("/proc/self/ns/user")
            .map_err(|e| format!("/proc/self/ns/user: {e}"))?,
    );
    if signal_pending(sig_fd) {
        return Err("interrupted during startup".into());
    }

    let mut machines = ParallelMachines(setup_machines_parallel(&cfg.topo.machines, sig_fd)?);
    let mut mount_clients = MountClientManager::new(cfg.topo.machines.len(), cfg.topo.shares.clone());
    let mount_counters = mount_clients.counters_handle();
    for (mid, m_spec) in cfg.topo.machines.iter().enumerate() {
        if m_spec.mounts.is_empty() {
            continue;
        }
        let hosts_path = if cfg.topo.dns_machine.is_some() {
            run_dir.join("machines").join(&m_spec.name).join("hosts")
        } else {
            run_dir.join("hosts")
        };
        let resolv_path = run_dir.join("resolv.conf");
        let (priv_tmp, priv_run) = if m_spec.private_dirs {
            let ep_dir = run_dir.join("machines").join(&m_spec.name).join("ep-0");
            (Some(ep_dir.join("tmp")), Some(ep_dir.join("run")))
        } else {
            (None, None)
        };
        let mounted = setup_machine_mounts(
            &hosts_path,
            &resolv_path,
            priv_tmp.as_deref(),
            priv_run.as_deref(),
            &m_spec.mounts,
        )?;
        let m = machines.0[mid].as_mut().unwrap();
        m.mnt = Some(mounted.mnt_ns);
        mount_clients.start_machine_mounts(mid, &m_spec.name, m, &m_spec.mounts, mounted.fuse_fds)?;
    }

    let ctrl_efd = eventfd()?;
    let wall_offset_ns = crate::events::calibrate_wall_offset_ns();
    let (event_bus, event_writer) = crate::events::EventBus::new(
        cfg.topo.sim.clone(),
        rid.clone(),
        wall_offset_ns,
        events_file,
    );
    let init_services: Vec<crate::service::ServiceRuntimeInfo> = cfg
        .topo
        .services
        .iter()
        .map(|s| crate::service::ServiceRuntimeInfo {
            name: s.name.clone(),
            machine: s.machine.clone(),
            state: crate::service::ServiceState::Starting,
            ready: false,
            pid: None,
            restarts: 0,
            last_exit_code: None,
            log_path: run_dir
                .join("services")
                .join(format!("{}.log", s.name))
                .display()
                .to_string(),
        })
        .collect();
    let service_shared = crate::service::ServiceSharedState::new(init_services);
    let topo_json = gui_listener.as_ref().map(|_| {
        std::sync::Arc::new(crate::gui::TopologyJson::from_topology(
            &cfg.topo,
            &rid,
            bound_gui_port,
        ))
    });
    let ctrl_limits = crate::control::ControlLimits {
        max_clients: cfg.topo.limits.max_clients,
        max_http_conns: cfg.topo.limits.max_http_conns,
        max_sse_clients: cfg.topo.limits.max_sse_clients,
    };
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
    let (req_tx, req_rx) = std::sync::mpsc::channel();
    let req_tx_sup = req_tx.clone();
    let req_tx_netfs = req_tx.clone();
    let svc_shared_ctrl = service_shared.clone();
    let eb_ctrl = Arc::clone(&event_bus);
    let ctrl = match std::thread::Builder::new().name("control".into()).spawn(move || {
        crate::control::serve(
            listen_fd,
            gui_listener,
            metrics_listener,
            shutdown_rx,
            ctrl_efd,
            req_tx,
            topo_json,
            svc_shared_ctrl,
            eb_ctrl,
            ctrl_limits,
            ready_tx,
        )
    }) {
        Ok(h) => h,
        Err(e) => {
            unsafe { libc::close(ctrl_efd) };
            let _ = event_bus.finish_and_join(
                event_writer,
                crate::events::mono_now(),
                serde_json::json!({ "ok": false, "error": "control thread spawn failed" }),
            );
            return Err(format!("control thread: {e}"));
        }
    };
    match ready_rx.recv() {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            let _ = shutdown_tx.send(true);
            let _ = ctrl.join();
            unsafe { libc::close(ctrl_efd) };
            let _ = event_bus.finish_and_join(
                event_writer,
                crate::events::mono_now(),
                serde_json::json!({ "ok": false, "error": &e }),
            );
            return Err(e);
        }
        Err(_) => {
            let _ = shutdown_tx.send(true);
            let _ = ctrl.join();
            unsafe { libc::close(ctrl_efd) };
            let _ = event_bus.finish_and_join(
                event_writer,
                crate::events::mono_now(),
                serde_json::json!({ "ok": false, "error": "control thread exited during startup" }),
            );
            return Err("control thread exited during startup".into());
        }
    }

    let gui_str = match bound_gui_port {
        Some(p) => format!("http://127.0.0.1:{p}"),
        None => "disabled".to_string(),
    };
    let metrics_suffix = match (bound_gui_port, bound_metrics_port) {
        (None, Some(mp)) => format!(", metrics=http://127.0.0.1:{mp}/metrics"),
        _ => String::new(),
    };
    let ready_banner = if cfg.topo.legacy_banner {
        format!(
            "netsim: sim \"{}\" up (run_id={}, a={}, b={}, bw={}, delay={}, mtu={}, link_mtu={}, cgroup={}, gui={}{})",
            cfg.topo.sim,
            rid,
            fmt_ip(cfg.topo.machines[0].primary_ip()),
            fmt_ip(cfg.topo.machines[1].primary_ip()),
            cfg.bw_s,
            cfg.delay_s,
            cfg.topo.machines[0].nics[0].mtu,
            cfg.topo.ports[0].cfg.mtu,
            if cgroup.is_some() { "enabled" } else { "disabled" },
            gui_str,
            metrics_suffix
        )
    } else {
        format!(
            "netsim: sim \"{}\" up (run_id={}, machines={}, switches={}, links={}, cgroup={}, gui={}{})",
            cfg.topo.sim,
            rid,
            cfg.topo.machines.len(),
            cfg.topo.switches.len(),
            cfg.topo.link_count,
            if cgroup.is_some() { "enabled" } else { "disabled" },
            gui_str,
            metrics_suffix
        )
    };

    if signal_pending(sig_fd) {
        let _ = shutdown_tx.send(true);
        let _ = ctrl.join();
        unsafe { libc::close(ctrl_efd) };
        let _ = event_bus.finish_and_join(
            event_writer,
            crate::events::mono_now(),
            serde_json::json!({ "ok": false, "error": "interrupted during startup" }),
        );
        return Err("interrupted during startup".into());
    }

    struct GatewayGuard(Vec<crate::gateway::linux::GatewayHandle>);
    impl Drop for GatewayGuard {
        fn drop(&mut self) {
            for mut gw in self.0.drain(..) {
                gw.shutdown();
            }
        }
    }
    let mut gw_guard = GatewayGuard(Vec::with_capacity(cfg.topo.gateways.len()));
    for (gwid, gw_spec) in cfg.topo.gateways.iter().enumerate() {
        let gw_nid = cfg.topo.node_by_name[&gw_spec.name];
        let min_mtu = cfg
            .topo
            .ports
            .iter()
            .filter(|p| p.src_node == gw_nid || p.dst_node == gw_nid)
            .map(|p| p.cfg.mtu)
            .min()
            .unwrap_or(1500);
        match crate::gateway::linux::spawn_gateway(
            gwid,
            gw_spec.clone(),
            min_mtu,
            host_local_ips.clone(),
            sig_fd,
        ) {
            Ok(h) => gw_guard.0.push(h),
            Err(e) => {
                drop(gw_guard);
                let _ = shutdown_tx.send(true);
                let _ = ctrl.join();
                unsafe { libc::close(ctrl_efd) };
                let _ = event_bus.finish_and_join(
                    event_writer,
                    crate::events::mono_now(),
                    serde_json::json!({ "ok": false, "error": &e }),
                );
                return Err(e);
            }
        }
    }
    let gateways = std::mem::take(&mut gw_guard.0);

    let (machine_watch_tx, machine_watch_rx) = tokio::sync::watch::channel(Vec::new());
    let sup_wake = crate::service::linux::SupervisorWake::new();
    let (engine_ready_tx, engine_ready_rx) = std::sync::mpsc::sync_channel(1);
    let (netfs_ready_tx, mut netfs_sup) = if !cfg.topo.shares.is_empty() {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        match NetFsServerSupervisor::spawn(
            cfg.topo.shares.clone(),
            share_backing_dirs,
            rid.clone(),
            cgroup.is_none(),
            req_tx_netfs,
            ctrl_efd,
            machine_watch_tx.subscribe(),
            Arc::clone(&sup_wake),
            rx,
        ) {
            Ok(h) => (Some(tx), Some(h)),
            Err(e) => {
                drop(gateways);
                let _ = shutdown_tx.send(true);
                let _ = ctrl.join();
                unsafe { libc::close(ctrl_efd) };
                let _ = event_bus.finish_and_join(
                    event_writer,
                    crate::events::mono_now(),
                    serde_json::json!({ "ok": false, "error": &e }),
                );
                return Err(e);
            }
        }
    } else {
        (None, None)
    };

    let mut service_sup = if !cfg.topo.services.is_empty() {
        match crate::service::linux::spawn_service_supervisor(
            cfg.topo.services.clone(),
            rid.clone(),
            run_dir.clone(),
            orig_cwd,
            true,
            req_tx_sup,
            ctrl_efd,
            machine_watch_rx,
            Arc::clone(&sup_wake),
            engine_ready_rx,
            service_shared.clone(),
            Arc::clone(&event_bus),
        ) {
            Ok(h) => Some(h),
            Err(e) => {
                if let Some(mut nsup) = netfs_sup.take() {
                    nsup.shutdown_and_join();
                }
                drop(gateways);
                let _ = shutdown_tx.send(true);
                let _ = ctrl.join();
                unsafe { libc::close(ctrl_efd) };
                let _ = event_bus.finish_and_join(
                    event_writer,
                    crate::events::mono_now(),
                    serde_json::json!({ "ok": false, "error": &e }),
                );
                return Err(e);
            }
        }
    } else {
        drop(engine_ready_rx);
        None
    };

    let user_fd = cg.user_ns.as_ref().map(|f| f.as_raw_fd()).unwrap_or(-1);

    let res = crate::engine::run(
        crate::engine::Args {
            machines: machines.into_inner(),
            user: user_fd,
            sig_fd,
            ctrl_efd,
            topo: cfg.topo,
            max_inflight_bytes: cfg.max_inflight_bytes,
            run_id: rid,
            gui_port: bound_gui_port,
            metrics_port: bound_metrics_port,
            cgroup_dir: cgroup,
            cgroup_controllers,
            gateways,
            run_dir: run_dir.clone(),
            ready_banner,
            event_bus: Arc::clone(&event_bus),
            service_shared,
            machine_watch_tx,
            sup_wake,
            engine_ready_tx,
            netfs_ready_tx,
            mount_clients,
            mount_counters,
        },
        req_rx,
    );

    if let Some(mut sup) = netfs_sup.take() {
        sup.shutdown_and_join();
    }
    if let Some(mut sup) = service_sup.take() {
        sup.shutdown_and_join();
    }
    // Emit sim_down BEFORE closing HTTP/SSE so live /api/events subscribers receive it.
    let ev_res = event_bus.finish_and_join(
        event_writer,
        crate::events::mono_now(),
        serde_json::json!({ "ok": res.is_ok(), "error": res.as_ref().err() }),
    );
    std::thread::sleep(Duration::from_millis(25));
    let _ = shutdown_tx.send(true);
    let _ = ctrl.join();
    unsafe {
        libc::close(ctrl_efd);
    }
    match (res, ev_res) {
        (Ok(()), Ok(())) => Ok(()),
        (Ok(()), Err(e)) => Err(e),
        (Err(e), Ok(())) => Err(e),
        (Err(e), Err(ev_e)) => {
            eprintln!("netsim: warning: {ev_e}");
            Err(e)
        }
    }
}

fn reap_stale_run_dir(run_dir: &Path) {
    let cg_file = run_dir.join("cgroup.path");
    if let Ok(raw) = std::fs::read_to_string(&cg_file) {
        let p = PathBuf::from(raw.trim());
        // Safety guard: only reap paths that live inside /sys/fs/cgroup/.../netsim/<sim>-<rid>.
        if p.starts_with("/sys/fs/cgroup")
            && p.parent().and_then(|d| d.file_name()).and_then(|n| n.to_str()) == Some("netsim")
            && p.is_dir()
        {
            let overall_dl = Instant::now() + Duration::from_secs(3);
            let _ = write_file(&p.join("cgroup.kill"), "1\n");
            wait_cgroup_event(&p.join("cgroup.events"), "populated", "0", overall_dl);
            if let Ok(entries) = std::fs::read_dir(&p) {
                for entry in entries.flatten() {
                    let sub = entry.path();
                    if !sub.is_dir() {
                        continue;
                    }
                    if let Ok(gens) = std::fs::read_dir(&sub) {
                        for g in gens.flatten() {
                            let gp = g.path();
                            if gp.is_dir() {
                                remove_cgroup_leaf(&gp, overall_dl);
                            }
                        }
                    }
                    remove_cgroup_leaf(&sub, overall_dl);
                }
            }
            remove_cgroup_leaf(&p, overall_dl);
        }
        let _ = std::fs::remove_file(&cg_file);
    }
    for sub in ["services", "machines", "shares"] {
        let _ = remove_tree_nofollow(&run_dir.join(sub));
    }
    for f in ["control.sock", "hosts", "resolv.conf"] {
        let _ = std::fs::remove_file(run_dir.join(f));
    }
}

fn eventfd() -> crate::Res<i32> {
    let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if fd < 0 {
        return Err(format!("eventfd: {}", io_err(&std::io::Error::last_os_error())));
    }
    Ok(fd)
}

fn write_map(path: &str, s: &str) -> crate::Res<()> {
    let mut f = OpenOptions::new().write(true).open(path).map_err(|e| format!("{path}: {e}"))?;
    f.write_all(s.as_bytes()).map_err(|e| format!("{path}: {e}"))?;
    Ok(())
}

#[repr(C)]
struct IfReq {
    name: [u8; 16],
    flags: u16,
    _pad: [u8; 22],
}

const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const TUNSETOFFLOAD: libc::c_ulong = 0x4004_54d0;

struct FdGuard(i32);

impl Drop for FdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe { libc::close(self.0) };
            self.0 = -1;
        }
    }
}

struct ParallelMachines(Vec<Option<Machine>>);

impl ParallelMachines {
    fn into_inner(mut self) -> Vec<Option<Machine>> {
        std::mem::take(&mut self.0)
    }
}

impl Drop for ParallelMachines {
    fn drop(&mut self) {
        if !self.0.is_empty() {
            close_machines_parallel(std::mem::take(&mut self.0));
        }
    }
}

/// Tear down machine TUN FDs concurrently so the kernel shares RCU grace periods,
/// retaining net/uts FDs on the calling thread until all TUN-close workers join.
pub(crate) fn close_machines_parallel(machines: Vec<Option<Machine>>) {
    let list: Vec<Machine> = machines.into_iter().flatten().collect();
    let total_tuns: usize = list.iter().map(|m| m.tuns.len()).sum();
    if total_tuns < 8 {
        drop(list);
        return;
    }
    let mut ns_fds: Vec<(File, File, Option<File>)> = Vec::with_capacity(list.len());
    let mut all_tuns: Vec<File> = Vec::with_capacity(total_tuns);
    for m in list {
        ns_fds.push((m.net, m.uts, m.mnt));
        all_tuns.extend(m.tuns);
    }
    let workers = total_tuns.min(64);
    let chunk_size = all_tuns.len().div_ceil(workers);
    let mut handles = Vec::with_capacity(workers);
    while !all_tuns.is_empty() {
        let take = all_tuns.len().min(chunk_size);
        let chunk: Vec<File> = all_tuns.drain(..take).collect();
        match std::thread::Builder::new()
            .name("teardown".into())
            .stack_size(256 * 1024)
            .spawn(move || drop(chunk))
        {
            Ok(h) => handles.push(h),
            Err(_) => {
                drop(all_tuns);
                break;
            }
        }
    }
    for h in handles {
        let _ = h.join();
    }
    drop(ns_fds);
}

struct SetupShared {
    specs: Vec<MachineSpec>,
    next_idx: AtomicUsize,
    cancel: AtomicBool,
    cancel_efd: i32,
    sig_fd: i32,
    first_err: Mutex<Option<String>>,
}

impl SetupShared {
    fn trip_cancel(&self, msg: String) {
        {
            let mut g = self.first_err.lock().unwrap_or_else(|e| e.into_inner());
            if g.is_none() {
                *g = Some(msg);
            }
        }
        if !self.cancel.swap(true, Ordering::AcqRel) {
            let val: u64 = 1;
            unsafe { libc::write(self.cancel_efd, (&val as *const u64).cast(), 8) };
        }
    }
}

fn setup_machines_parallel(machines: &[MachineSpec], sig_fd: i32) -> crate::Res<Vec<Option<Machine>>> {
    let n = machines.len();
    if n == 0 {
        return Ok(Vec::new());
    }
    let workers = n.min(crate::doctor::affinity_cpu_count().clamp(1, 16));
    let cancel_efd = eventfd()?;
    let _efd_guard = FdGuard(cancel_efd);
    let shared = Arc::new(SetupShared {
        specs: machines.to_vec(),
        next_idx: AtomicUsize::new(0),
        cancel: AtomicBool::new(false),
        cancel_efd,
        sig_fd,
        first_err: Mutex::new(None),
    });

    let mut handles = Vec::with_capacity(workers);
    let mut spawn_err: Option<String> = None;
    for w in 0..workers {
        let sh = Arc::clone(&shared);
        match std::thread::Builder::new()
            .name(format!("setup-{w}"))
            .spawn(move || {
                struct UnwindCancel<'a>(&'a SetupShared);
                impl Drop for UnwindCancel<'_> {
                    fn drop(&mut self) {
                        if std::thread::panicking() {
                            self.0.trip_cancel("machine setup worker panicked".into());
                        }
                    }
                }
                let _unwind = UnwindCancel(&sh);
                let mut local = Vec::new();
                loop {
                    if sh.cancel.load(Ordering::Acquire) {
                        break;
                    }
                    if signal_pending(sh.sig_fd) {
                        sh.trip_cancel("interrupted during startup".into());
                        break;
                    }
                    let mid = sh.next_idx.fetch_add(1, Ordering::Relaxed);
                    if mid >= sh.specs.len() {
                        break;
                    }
                    let spec = &sh.specs[mid];
                    match setup_machine(spec, sh.sig_fd, sh.cancel_efd, Duration::from_secs(5)) {
                        Ok(m) => local.push((mid, m)),
                        Err(e) => {
                            sh.trip_cancel(e);
                            break;
                        }
                    }
                }
                local
            }) {
            Ok(h) => handles.push(h),
            Err(e) => {
                spawn_err = Some(format!("spawn setup-{w}: {e}"));
                break;
            }
        }
    }

    if handles.is_empty() {
        return Err(spawn_err.unwrap_or_else(|| "failed to spawn setup worker".into()));
    }

    let mut results: Vec<Option<Machine>> = (0..n).map(|_| None).collect();
    let mut panicked = false;
    for h in handles {
        match h.join() {
            Ok(chunk) => {
                for (mid, m) in chunk {
                    results[mid] = Some(m);
                }
            }
            Err(_) => {
                panicked = true;
            }
        }
    }

    let sig = signal_pending(sig_fd);
    let err = shared.first_err.lock().unwrap_or_else(|e| e.into_inner()).take();
    if err.is_some() || panicked || sig {
        close_machines_parallel(results);
        return Err(err.unwrap_or_else(|| {
            if sig {
                "interrupted during startup".into()
            } else {
                "machine setup worker panicked".into()
            }
        }));
    }
    if results.iter().any(Option::is_none) {
        close_machines_parallel(results);
        return Err("incomplete machine setup".into());
    }
    Ok(results)
}

pub(crate) fn setup_machine(
    spec: &MachineSpec,
    sig_fd: i32,
    cancel_fd: i32,
    timeout: Duration,
) -> crate::Res<Machine> {
    let name = &spec.name;
    if unsafe { libc::unshare(libc::CLONE_NEWNET | libc::CLONE_NEWUTS) } != 0 {
        let e = std::io::Error::last_os_error();
        let hint = if e.raw_os_error() == Some(libc::ENOSPC) {
            " (per-user user.max_net_namespaces or user.max_uts_namespaces ceiling reached)"
        } else {
            ""
        };
        return Err(format!("unshare(CLONE_NEWNET | CLONE_NEWUTS) for {name}: {e}{hint}"));
    }
    let hn = CString::new(name.as_str()).map_err(|_| format!("bad hostname {name}"))?;
    if unsafe { libc::sethostname(hn.as_ptr(), name.len()) } != 0 {
        return Err(format!("sethostname({name}): {}", io_err(&std::io::Error::last_os_error())));
    }
    for p in [
        "/proc/sys/net/ipv6/conf/all/disable_ipv6",
        "/proc/sys/net/ipv6/conf/default/disable_ipv6",
    ] {
        if let Err(e) = write_file(Path::new(p), "1\n") {
            if e.kind() != ErrorKind::NotFound {
                return Err(format!("{p}: {e}"));
            }
        }
    }
    write_file(
        Path::new("/proc/sys/net/ipv4/ip_forward"),
        if spec.ip_forward { "1\n" } else { "0\n" },
    )
    .map_err(|e| format!("ip_forward: {e}"))?;
    if spec.nics.len() > 1 || spec.ip_forward {
        for p in [
            "/proc/sys/net/ipv4/conf/all/rp_filter",
            "/proc/sys/net/ipv4/conf/default/rp_filter",
        ] {
            write_file(Path::new(p), "0\n").map_err(|e| format!("{p}: {e}"))?;
        }
    }

    let mut tuns = Vec::with_capacity(spec.nics.len());
    for nic in &spec.nics {
        let tun = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open("/dev/net/tun")
            .map_err(|e| format!("/dev/net/tun: {e}"))?;
        let mut ifr: IfReq = unsafe { std::mem::zeroed() };
        let nb = nic.name.as_bytes();
        if nb.len() > 15 {
            return Err(format!("NIC name '{}' on {name} exceeds 15 bytes", nic.name));
        }
        ifr.name[..nb.len()].copy_from_slice(nb);
        ifr.name[nb.len()] = 0;
        ifr.flags = (libc::IFF_TUN | libc::IFF_NO_PI) as u16;
        let rc = unsafe { libc::ioctl(tun.as_raw_fd(), TUNSETIFF, &mut ifr as *mut IfReq) };
        if rc != 0 {
            return Err(format!(
                "TUNSETIFF({}) for {name}: {}",
                nic.name,
                io_err(&std::io::Error::last_os_error())
            ));
        }
        let rc = unsafe { libc::ioctl(tun.as_raw_fd(), TUNSETOFFLOAD, 0u64 as libc::c_ulong) };
        if rc != 0 {
            return Err(format!(
                "TUNSETOFFLOAD({}) for {name}: {}",
                nic.name,
                io_err(&std::io::Error::last_os_error())
            ));
        }
        tuns.push(tun);
    }

    let ctx = crate::netlink::CancelCtx {
        sig_fd,
        cancel_fd,
        deadline: Instant::now() + timeout,
    };
    let nic_cfgs: Vec<crate::netlink::NicNetConfig<'_>> = spec
        .nics
        .iter()
        .map(|nic| crate::netlink::NicNetConfig {
            ifname: &nic.name,
            ips: &nic.ips,
            mtu: nic.mtu,
        })
        .collect();
    let route_cfgs: Vec<crate::netlink::RouteNetConfig> = spec
        .routes
        .iter()
        .map(|r| crate::netlink::RouteNetConfig {
            dst: r.dst,
            gw: r.gw,
            onlink: r.onlink,
            nic_idx: r.nic_idx,
        })
        .collect();
    crate::netlink::configure_machine_nics(name, &nic_cfgs, &route_cfgs, &ctx)
        .map_err(|e| format!("netlink config for {name}: {e}"))?;
    Ok(Machine {
        tuns,
        net: open_ns("/proc/thread-self/ns/net")?,
        uts: open_ns("/proc/thread-self/ns/uts")?,
        mnt: None,
    })
}

fn open_ns(p: &str) -> crate::Res<File> {
    OpenOptions::new().read(true).custom_flags(libc::O_CLOEXEC).open(p).map_err(|e| format!("{p}: {e}"))
}

fn unix_listen(path: &Path) -> crate::Res<i32> {
    let p = c_path(path).map_err(|e| e.to_string())?;
    if p.as_bytes().len() >= 108 {
        return Err(format!("socket path {} is too long (max 107 bytes)", p.as_bytes().len() - 1));
    }
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0) };
    if fd < 0 {
        return Err(format!("socket: {}", io_err(&std::io::Error::last_os_error())));
    }
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    unsafe { std::ptr::copy_nonoverlapping(p.as_ptr().cast::<u8>(), addr.sun_path.as_mut_ptr().cast::<u8>(), p.as_bytes().len()) };
    let rc = unsafe {
        libc::bind(
            fd,
            &addr as *const libc::sockaddr_un as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    if rc != 0 || unsafe { libc::listen(fd, 128) } != 0 || unsafe { libc::chmod(p.as_ptr(), 0o600) } != 0 {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(format!("cannot bind {}: {e}", path.display()));
    }
    Ok(fd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topo::{NicSpec, RouteSpec};

    fn mk_spec(name: &str) -> MachineSpec {
        MachineSpec {
            name: name.into(),
            nics: vec![NicSpec {
                name: "tun0".into(),
                ips: vec![([10, 0, 0, 1], 24)],
                mtu: 1500,
                out_port: None,
                link_id: None,
                tun_id: 0,
                default_route: None,
            }],
            ip_forward: false,
            routes: vec![RouteSpec { dst: None, gw: None, onlink: false, nic_idx: 0 }],
            private_dirs: false,
            cpu_max: None,
            memory_max: None,
            pids_max: None,
            mounts: Vec::new(),
        }
    }

    #[test]
    fn create_sim_cgroup_tree_rejects_existing_populated_dir_and_rolls_back_only_own_dirs() {
        let root = std::env::temp_dir().join(format!("netsim-cg-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let existing_leaf = root.join("netsim").join("sim-rid1").join("a").join("gen-0");
        std::fs::create_dir_all(&existing_leaf).unwrap();
        let marker = existing_leaf.join("cgroup.procs");
        std::fs::write(&marker, "12345\n").unwrap();

        let machines = vec![mk_spec("a"), mk_spec("b")];
        let err = match create_sim_cgroup_tree(&root, "sim-rid1", ".engine-rid1", true, &machines) {
            Ok(_) => panic!("expected AlreadyExists"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), "12345\n");

        // Partial failure (duplicate machine name) rolls back only newly created dirs, leaving sibling untouched.
        let dup = vec![mk_spec("a"), mk_spec("a")];
        let err2 = match create_sim_cgroup_tree(&root, "sim-rid2", ".engine-rid2", true, &dup) {
            Ok(_) => panic!("expected AlreadyExists on duplicate machine"),
            Err(e) => e,
        };
        assert_eq!(err2.kind(), ErrorKind::AlreadyExists);
        assert!(!root.join("netsim").join("sim-rid2").exists());
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), "12345\n");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn parse_subid_file_matches_user_uid_and_rejects_invalid_or_overlapping() {
        let txt = "\
# comment
other:100000:65536
alice:200000:65536
";
        assert_eq!(parse_subid_file(txt, "alice", 1000, 1000), Some((200000, 65535)));
        let by_uid = "1000:100000:5000\n";
        assert_eq!(parse_subid_file(by_uid, "nobody_name", 1000, 1000), Some((100000, 5000)));
        // Reject range containing exclude_id, zero count, overflow, malformed lines:
        let bad = "\
alice:bad:65536
alice:100000:0
alice:4294967200:200
alice:900:200
alice:300000:1000
";
        assert_eq!(parse_subid_file(bad, "alice", 1000, 1000), Some((300000, 1000)));
        assert_eq!(parse_subid_file("alice:900:200\n", "alice", 1000, 1000), None);
    }

    #[test]
    fn remove_tree_nofollow_handles_555_dirs_and_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let root = std::env::temp_dir().join(format!("netsim-rmtree-{}", std::process::id()));
        let _ = remove_tree_nofollow(&root);
        let outside = std::env::temp_dir().join(format!("netsim-rmtree-outside-{}", std::process::id()));
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("keep"), "ok").unwrap();

        let ro_sub = root.join("sub555");
        std::fs::create_dir_all(&ro_sub).unwrap();
        std::fs::write(ro_sub.join("inner.txt"), "hello").unwrap();
        symlink(&outside, root.join("sym_dir")).unwrap();
        std::fs::set_permissions(&ro_sub, std::fs::Permissions::from_mode(0o555)).unwrap();

        remove_tree_nofollow(&root).unwrap();
        assert!(!root.exists());
        assert!(outside.join("keep").exists());

        let _ = std::fs::remove_dir_all(&outside);
    }
}
