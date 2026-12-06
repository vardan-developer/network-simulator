use std::ffi::{CString, OsStr, OsString};
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::topo::{Limits, MachineSpec, Topology, compute_needed_fds, fmt_ip};
use crate::io_err;

pub(crate) struct Config {
    pub topo: Topology,
    pub delay_s: String,
    pub bw_s: String,
    pub max_inflight_bytes: u64,
    pub no_cgroup: bool,
    pub gui_port: Option<u16>,
    pub no_gui: bool,
}

/// One simulated machine: its per-NIC TUNs plus the namespaces its programs must join.
pub(crate) struct Machine {
    pub tuns: Vec<File>,
    pub net: File,
    pub uts: File,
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
        self.user_ns = None;
        // Run dir, still holding the lock so no other `up` can start here.
        if self.owns_lock {
            if let Some(sock) = self.sock.take() {
                let _ = std::fs::remove_file(sock);
            }
            if let Some(rd) = self.run_dir.take() {
                let _ = std::fs::remove_dir_all(rd.join("machines"));
                let _ = std::fs::remove_file(rd.join("hosts"));
                let _ = std::fs::remove_file(rd.join("resolv.conf"));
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
}

pub(crate) fn create_sim_cgroup_tree(
    scope: &Path,
    sim_dir_name: &str,
    machines: &[MachineSpec],
) -> std::io::Result<OwnedSimCgroup> {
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
        return Err(e);
    }

    Ok(OwnedSimCgroup {
        cg_base,
        cg_sim: sim_dir,
        staging_cg: staging,
        machine_cg: made_machines,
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
    loop {
        let s = std::fs::read_to_string(&events)
            .map_err(|e| format!("{}: {e}", events.display()))?;
        if event_eq(&s, "frozen", want_val) {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!("timed out waiting for frozen={want_val} in {}", events.display()));
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

pub(crate) fn cgroup_kill_and_wait(dir: &Path, timeout_ms: u64) -> crate::Res<()> {
    write_file(&dir.join("cgroup.kill"), "1\n")
        .map_err(|e| format!("{}/cgroup.kill: {e}", dir.display()))?;
    let events = dir.join("cgroup.events");
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
    loop {
        let s = std::fs::read_to_string(&events)
            .map_err(|e| format!("{}: {e}", events.display()))?;
        if event_eq(&s, "populated", "0") {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!("timed out waiting for populated=0 in {}", events.display()));
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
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
    no_gui: bool,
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
        no_gui,
    );
    let needed_rlim = libc::rlim_t::try_from(needed)
        .map_err(|_| format!("needed fd count {needed} overflows rlim_t"))?;
    Ok((needed, needed_rlim))
}

fn check_fd_hard_limit(
    limits: &Limits,
    machines: usize,
    total_nics: usize,
    no_gui: bool,
) -> crate::Res<()> {
    let (needed, needed_rlim) = needed_fds_for_up(limits, machines, total_nics, no_gui)?;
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
    no_gui: bool,
) -> crate::Res<()> {
    let (_needed, needed_rlim) = needed_fds_for_up(limits, machines, total_nics, no_gui)?;
    let mut rlim: libc::rlimit = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) } != 0 {
        return Err(format!("getrlimit(RLIMIT_NOFILE): {}", io_err(&std::io::Error::last_os_error())));
    }
    if needed_rlim > rlim.rlim_cur {
        if rlim.rlim_max != libc::RLIM_INFINITY && needed_rlim > rlim.rlim_max {
            check_fd_hard_limit(limits, machines, total_nics, no_gui)?;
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

fn check_ns_limits(machines: usize) -> crate::Res<()> {
    if read_u64_sysctl("/proc/sys/user/max_user_namespaces") == Some(0) {
        return Err(
            "user namespaces are disabled (user.max_user_namespaces=0); run `sudo sysctl -w user.max_user_namespaces=32768` or `netsim doctor --fix`"
                .into(),
        );
    }
    let m = machines as u64;
    let want = m.saturating_add(1024).max(32_768);
    if let Some(lim) = read_u64_sysctl("/proc/sys/user/max_net_namespaces") {
        if m > lim {
            return Err(format!(
                "topology needs {machines} network namespaces, exceeding user.max_net_namespaces={lim}; run `sudo sysctl -w user.max_net_namespaces={want}`"
            ));
        }
    }
    if let Some(lim) = read_u64_sysctl("/proc/sys/user/max_uts_namespaces") {
        if m > lim {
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

pub(crate) fn up(cfg: Config) -> crate::Res<()> {
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
    check_fd_hard_limit(
        &cfg.topo.limits,
        cfg.topo.machines.len(),
        cfg.topo.total_nics,
        cfg.no_gui,
    )?;
    check_ns_limits(cfg.topo.machines.len())?;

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
        cfg.no_gui,
    )?;

    let mut cg = SimCleanup::new();

    // Block signals and read them through signalfd before any resource exists.
    let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut mask);
        libc::sigaddset(&mut mask, libc::SIGINT);
        libc::sigaddset(&mut mask, libc::SIGTERM);
        libc::pthread_sigmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut());
    }
    let sig_fd = unsafe { libc::signalfd(-1, &mask, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC) };
    if sig_fd < 0 {
        return Err(format!("signalfd: {}", io_err(&std::io::Error::last_os_error())));
    }
    cg.sig_fd = sig_fd;
    let gui_listener = crate::gui::server::bind_gui_listener(cfg.gui_port, cfg.no_gui)?;
    let bound_gui_port = gui_listener.as_ref().map(|(_, p)| *p);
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
    let sock = run_dir.join("control.sock");
    let _ = std::fs::remove_file(&sock);
    cg.sock = Some(sock.clone());

    write_file(&run_dir.join("resolv.conf"), &cfg.topo.resolv_for(0))
        .map_err(|e| format!("{}/resolv.conf: {e}", run_dir.display()))?;
    if cfg.topo.dns_machine.is_none() {
        write_file(&run_dir.join("hosts"), &cfg.topo.hosts_for(0))
            .map_err(|e| format!("{}/hosts: {e}", run_dir.display()))?;
    } else {
        for (mid, m) in cfg.topo.machines.iter().enumerate() {
            let d = run_dir.join("machines").join(&m.name);
            DirBuilder::new().mode(0o755).recursive(true).create(&d).map_err(|e| format!("{}: {e}", d.display()))?;
            write_file(&d.join("hosts"), &cfg.topo.hosts_for(mid)).map_err(|e| format!("{}: {e}", d.display()))?;
        }
    }

    let mut cgroup: Option<PathBuf> = None;
    if !cfg.no_cgroup {
        match cgroup_scope() {
            Err(e) => eprintln!("netsim: warning: cgroups unavailable: {e}"),
            Ok(scope) => {
                let sim_dir_name = format!("{sim_name}-{rid}");
                match create_sim_cgroup_tree(&scope, &sim_dir_name, &cfg.topo.machines) {
                    Err(e) => {
                        eprintln!("netsim: warning: cannot create machine cgroups ({e}), running degraded");
                    }
                    Ok(owned) => {
                        cgroup = Some(owned.cg_sim.clone());
                        cg.staging_cg = Some(owned.staging_cg);
                        cg.machine_cg = owned.machine_cg;
                        cg.cg_sim = Some(owned.cg_sim);
                        cg.cg_base = Some(owned.cg_base);
                    }
                }
            }
        }
    }

    let listen_fd = unix_listen(&sock)?;
    if signal_pending(sig_fd) {
        return Err("interrupted during startup".into());
    }

    if unsafe { libc::unshare(libc::CLONE_NEWUSER) } != 0 {
        let e = std::io::Error::last_os_error();
        let errno = e.raw_os_error().unwrap_or(0);
        let detail = crate::doctor::diagnose_userns_error(
            errno,
            read_u64_sysctl("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"),
            read_u64_sysctl("/proc/sys/kernel/unprivileged_userns_clone"),
            read_u64_sysctl("/proc/sys/user/max_user_namespaces"),
        );
        return Err(format!("unshare(CLONE_NEWUSER): {e} ({detail})"));
    }
    match OpenOptions::new().write(true).open("/proc/self/setgroups") {
        Ok(mut f) => f.write_all(b"deny").map_err(|e| format!("/proc/self/setgroups: {e}"))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("/proc/self/setgroups: {e}")),
    }
    write_map("/proc/self/uid_map", &format!("0 {orig_uid} 1\n"))?;
    write_map("/proc/self/gid_map", &format!("0 {orig_gid} 1\n"))?;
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

    let machines = ParallelMachines(setup_machines_parallel(&cfg.topo.machines, sig_fd)?);

    let ctrl_efd = eventfd()?;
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
    let ctrl = match std::thread::Builder::new().name("control".into()).spawn(move || {
        crate::control::serve(
            listen_fd,
            gui_listener,
            shutdown_rx,
            ctrl_efd,
            req_tx,
            topo_json,
            ctrl_limits,
            ready_tx,
        )
    }) {
        Ok(h) => h,
        Err(e) => {
            unsafe { libc::close(ctrl_efd) };
            return Err(format!("control thread: {e}"));
        }
    };
    match ready_rx.recv() {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            let _ = shutdown_tx.send(true);
            let _ = ctrl.join();
            unsafe { libc::close(ctrl_efd) };
            return Err(e);
        }
        Err(_) => {
            let _ = shutdown_tx.send(true);
            let _ = ctrl.join();
            unsafe { libc::close(ctrl_efd) };
            return Err("control thread exited during startup".into());
        }
    }

    let gui_str = match bound_gui_port {
        Some(p) => format!("http://127.0.0.1:{p}"),
        None => "disabled".to_string(),
    };
    let ready_banner = if cfg.topo.legacy_banner {
        format!(
            "netsim: sim \"{}\" up (run_id={}, a={}, b={}, bw={}, delay={}, mtu={}, link_mtu={}, cgroup={}, gui={})",
            cfg.topo.sim,
            rid,
            fmt_ip(cfg.topo.machines[0].primary_ip()),
            fmt_ip(cfg.topo.machines[1].primary_ip()),
            cfg.bw_s,
            cfg.delay_s,
            cfg.topo.machines[0].nics[0].mtu,
            cfg.topo.ports[0].cfg.mtu,
            if cgroup.is_some() { "enabled" } else { "disabled" },
            gui_str
        )
    } else {
        format!(
            "netsim: sim \"{}\" up (run_id={}, machines={}, switches={}, links={}, cgroup={}, gui={})",
            cfg.topo.sim,
            rid,
            cfg.topo.machines.len(),
            cfg.topo.switches.len(),
            cfg.topo.link_count,
            if cgroup.is_some() { "enabled" } else { "disabled" },
            gui_str
        )
    };

    if signal_pending(sig_fd) {
        let _ = shutdown_tx.send(true);
        let _ = ctrl.join();
        unsafe { libc::close(ctrl_efd) };
        return Err("interrupted during startup".into());
    }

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
            cgroup_dir: cgroup,
            run_dir: run_dir.clone(),
            ready_banner,
        },
        req_rx,
    );

    let _ = shutdown_tx.send(true);
    let _ = ctrl.join();
    unsafe {
        libc::close(ctrl_efd);
    }
    res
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
    let mut ns_fds: Vec<(File, File)> = Vec::with_capacity(list.len());
    let mut all_tuns: Vec<File> = Vec::with_capacity(total_tuns);
    for m in list {
        ns_fds.push((m.net, m.uts));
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
        write_file(Path::new(p), "1\n").map_err(|e| format!("{p}: {e}"))?;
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
        let err = match create_sim_cgroup_tree(&root, "sim-rid1", &machines) {
            Ok(_) => panic!("expected AlreadyExists"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), "12345\n");

        // Partial failure (duplicate machine name) rolls back only newly created dirs, leaving sibling untouched.
        let dup = vec![mk_spec("a"), mk_spec("a")];
        let err2 = match create_sim_cgroup_tree(&root, "sim-rid2", &dup) {
            Ok(_) => panic!("expected AlreadyExists on duplicate machine"),
            Err(e) => e,
        };
        assert_eq!(err2.kind(), ErrorKind::AlreadyExists);
        assert!(!root.join("netsim").join("sim-rid2").exists());
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), "12345\n");

        let _ = std::fs::remove_dir_all(&root);
    }
}
