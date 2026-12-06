use std::ffi::{CString, OsStr, OsString};
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::topo::{Limits, Topology, compute_needed_fds, fmt_ip};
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

/// One simulated machine: a tun plus the namespaces its programs must join.
pub(crate) struct Machine {
    pub tun: File,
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
        if let Some(d) = self.staging_cg.take() {
            kill_cgroup(&d);
        }
        // Kill whatever the machine generation cgroups and machine cgroups still hold, then remove them.
        for dir in self.machine_cg.drain(..) {
            if let Ok(entries) = std::fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if entry.file_name().to_string_lossy().starts_with("gen-") && p.is_dir() {
                        kill_cgroup(&p);
                    }
                }
            }
            kill_cgroup(&dir);
        }
        if let Some(d) = self.cg_sim.take() {
            if let Err(e) = rmdir(&d) {
                eprintln!("netsim: warning: cannot remove {}: {e}", d.display());
            }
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

fn kill_cgroup(dir: &Path) {
    let _ = write_file(&dir.join("cgroup.kill"), "1\n");
    let events = dir.join("cgroup.events");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        match std::fs::read_to_string(&events) {
            Ok(s) if event_eq(&s, "populated", "0") => break,
            _ if std::time::Instant::now() >= deadline => break,
            _ => std::thread::sleep(std::time::Duration::from_millis(5)),
        }
    }
    if event_eq(&std::fs::read_to_string(&events).unwrap_or_default(), "frozen", "1") {
        let _ = write_file(&dir.join("cgroup.freeze"), "0\n");
        let f_deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        loop {
            match std::fs::read_to_string(&events) {
                Ok(s) if event_eq(&s, "frozen", "0") => break,
                _ if std::time::Instant::now() >= f_deadline => break,
                _ => std::thread::sleep(std::time::Duration::from_millis(5)),
            }
        }
    }
    if let Err(e) = rmdir(dir) {
        eprintln!("netsim: warning: cannot remove {}: {e}", dir.display());
    }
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

fn needed_fds_for_up(limits: &Limits, machines: usize, no_gui: bool) -> crate::Res<(usize, libc::rlim_t)> {
    let open = std::fs::read_dir("/proc/self/fd")
        .map_err(|e| format!("/proc/self/fd: {e}"))?
        .count();
    let needed = compute_needed_fds(open, machines, limits.max_clients, limits.max_http_conns, no_gui);
    let needed_rlim = libc::rlim_t::try_from(needed)
        .map_err(|_| format!("needed fd count {needed} overflows rlim_t"))?;
    Ok((needed, needed_rlim))
}

fn check_fd_hard_limit(limits: &Limits, machines: usize, no_gui: bool) -> crate::Res<()> {
    let (needed, needed_rlim) = needed_fds_for_up(limits, machines, no_gui)?;
    let mut rlim: libc::rlimit = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) } != 0 {
        return Err(format!("getrlimit(RLIMIT_NOFILE): {}", io_err(&std::io::Error::last_os_error())));
    }
    if rlim.rlim_max != libc::RLIM_INFINITY && needed_rlim > rlim.rlim_max {
        let nr_open = read_u64_sysctl("/proc/sys/fs/nr_open");
        if let Some(nr) = nr_open {
            if (needed as u64) > nr {
                return Err(format!(
                    "need {needed} open fds for {machines} machines, but RLIMIT_NOFILE hard limit is {} and fs.nr_open is {nr}; raise fs.nr_open (`sudo sysctl -w fs.nr_open={}`) and raise RLIMIT_NOFILE (`sudo prlimit --pid $$ --nofile={needed}:{needed}` or /etc/security/limits.conf)",
                    rlim.rlim_max,
                    needed.saturating_add(4096)
                ));
            }
        }
        return Err(format!(
            "need {needed} open fds for {machines} machines, but RLIMIT_NOFILE hard limit is {}; raise hard limit via `sudo prlimit --pid $$ --nofile={needed}:{needed}` or /etc/security/limits.conf (or lower [limits].max_clients / pass --no-gui)",
            rlim.rlim_max
        ));
    }
    Ok(())
}

fn ensure_fd_limit(limits: &Limits, machines: usize, no_gui: bool) -> crate::Res<()> {
    let (_needed, needed_rlim) = needed_fds_for_up(limits, machines, no_gui)?;
    let mut rlim: libc::rlimit = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) } != 0 {
        return Err(format!("getrlimit(RLIMIT_NOFILE): {}", io_err(&std::io::Error::last_os_error())));
    }
    if needed_rlim > rlim.rlim_cur {
        if rlim.rlim_max != libc::RLIM_INFINITY && needed_rlim > rlim.rlim_max {
            check_fd_hard_limit(limits, machines, no_gui)?;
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
    check_fd_hard_limit(&cfg.topo.limits, cfg.topo.machines.len(), cfg.no_gui)?;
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

    ensure_fd_limit(&cfg.topo.limits, cfg.topo.machines.len(), cfg.no_gui)?;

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
                let sim_dir = scope.join("netsim").join(&sim_name);
                let staging = sim_dir.join(".staging");
                let mut made_gens = Vec::new();
                let mut made_machines = Vec::new();
                let mut failed = None;
                if let Err(e) = DirBuilder::new().mode(0o755).recursive(true).create(&staging) {
                    failed = Some(e);
                } else {
                    for m in &cfg.topo.machines {
                        let mdir = sim_dir.join(&m.name);
                        let g0 = mdir.join("gen-0");
                        match DirBuilder::new().mode(0o755).recursive(true).create(&g0) {
                            Ok(()) => {
                                made_gens.push(g0);
                                made_machines.push(mdir);
                            }
                            Err(e) => {
                                failed = Some(e);
                                break;
                            }
                        }
                    }
                }
                match failed {
                    Some(e) => {
                        for d in made_gens.drain(..) {
                            let _ = rmdir(&d);
                        }
                        for d in made_machines.drain(..) {
                            let _ = rmdir(&d);
                        }
                        let _ = rmdir(&staging);
                        let _ = rmdir(&sim_dir);
                        let _ = rmdir(&scope.join("netsim"));
                        eprintln!("netsim: warning: cannot create machine cgroups ({e}), running degraded");
                    }
                    None => {
                        cg.staging_cg = Some(staging);
                        cg.machine_cg = made_machines;
                        cg.cg_sim = Some(sim_dir.clone());
                        cg.cg_base = Some(scope.join("netsim"));
                        cgroup = Some(sim_dir);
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

    let mut machines: Vec<Option<Machine>> = Vec::with_capacity(cfg.topo.machines.len());
    for m_spec in &cfg.topo.machines {
        let m_name = m_spec.name.clone();
        let m_ips = m_spec.ips.clone();
        let m_mtu = m_spec.mtu;
        let m = std::thread::spawn(move || setup_machine(&m_name, &m_ips, m_mtu, sig_fd))
            .join()
            .map_err(|_| format!("machine {} setup panicked", m_spec.name))??;
        machines.push(Some(m));
        if signal_pending(sig_fd) {
            return Err("interrupted during startup".into());
        }
    }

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
            cfg.topo.machines[0].mtu,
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

    let user_fd = cg.user_ns.as_ref().map(|f| f.as_raw_fd()).unwrap_or(-1);

    let res = crate::engine::run(
        crate::engine::Args {
            machines,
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

pub(crate) fn setup_machine(name: &str, ips: &[([u8; 4], u8)], mtu: usize, sig_fd: i32) -> crate::Res<Machine> {
    if unsafe { libc::unshare(libc::CLONE_NEWNET | libc::CLONE_NEWUTS) } != 0 {
        let e = std::io::Error::last_os_error();
        let hint = if e.raw_os_error() == Some(libc::ENOSPC) {
            " (per-user user.max_net_namespaces or user.max_uts_namespaces ceiling reached)"
        } else {
            ""
        };
        return Err(format!("unshare(CLONE_NEWNET | CLONE_NEWUTS) for {name}: {e}{hint}"));
    }
    let hn = CString::new(name).map_err(|_| format!("bad hostname {name}"))?;
    if unsafe { libc::sethostname(hn.as_ptr(), name.len()) } != 0 {
        return Err(format!("sethostname({name}): {}", io_err(&std::io::Error::last_os_error())));
    }
    let tun = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open("/dev/net/tun")
        .map_err(|e| format!("/dev/net/tun: {e}"))?;
    let mut ifr: IfReq = unsafe { std::mem::zeroed() };
    ifr.name[..5].copy_from_slice(b"tun0\0");
    ifr.flags = (libc::IFF_TUN | libc::IFF_NO_PI) as u16;
    let rc = unsafe { libc::ioctl(tun.as_raw_fd(), TUNSETIFF, &mut ifr as *mut IfReq) };
    if rc != 0 {
        return Err(format!("TUNSETIFF for {name}: {}", io_err(&std::io::Error::last_os_error())));
    }
    let rc = unsafe { libc::ioctl(tun.as_raw_fd(), TUNSETOFFLOAD, 0u64 as libc::c_ulong) };
    if rc != 0 {
        return Err(format!("TUNSETOFFLOAD for {name}: {}", io_err(&std::io::Error::last_os_error())));
    }
    for p in [
        "/proc/sys/net/ipv6/conf/all/disable_ipv6",
        "/proc/sys/net/ipv6/conf/default/disable_ipv6",
    ] {
        write_file(Path::new(p), "1\n").map_err(|e| format!("{p}: {e}"))?;
    }
    write_file(Path::new("/proc/sys/net/ipv4/ip_forward"), "0\n").map_err(|e| format!("ip_forward: {e}"))?;
    configure_ip(name, ips, mtu, sig_fd)?;
    Ok(Machine {
        tun,
        net: open_ns("/proc/thread-self/ns/net")?,
        uts: open_ns("/proc/thread-self/ns/uts")?,
    })
}

fn open_ns(p: &str) -> crate::Res<File> {
    OpenOptions::new().read(true).custom_flags(libc::O_CLOEXEC).open(p).map_err(|e| format!("{p}: {e}"))
}

fn configure_ip(name: &str, ips: &[([u8; 4], u8)], mtu: usize, sig_fd: i32) -> crate::Res<()> {
    use std::os::unix::process::CommandExt;
    let mut cmd = std::process::Command::new("ip");
    cmd.arg("-batch").arg("-")
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null());
    unsafe {
        cmd.pre_exec(|| {
            let mut m: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut m);
            libc::sigaddset(&mut m, libc::SIGINT);
            libc::sigaddset(&mut m, libc::SIGTERM);
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &m, std::ptr::null_mut());
            Ok(())
        });
    }
    let mut child = cmd.spawn().map_err(|e| format!("spawn ip for {name}: {e}"))?;
    let mut script = format!("link set dev lo up\nlink set dev tun0 mtu {mtu} up\n");
    for (ip, prefix) in ips {
        script.push_str(&format!("addr add {}/{prefix} dev tun0\n", fmt_ip(*ip)));
    }
    script.push_str("route add default dev tun0\n");
    child.stdin.as_mut().unwrap().write_all(script.as_bytes()).map_err(|e| format!("ip -batch stdin for {name}: {e}"))?;
    drop(child.stdin.take());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let status = loop {
        if let Some(s) = child.try_wait().map_err(|e| format!("wait ip for {name}: {e}"))? {
            break Some(s);
        }
        if signal_pending(sig_fd) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("interrupted while configuring {name}"));
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("ip -batch timed out after 5s for {name}"));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    if !status.is_some_and(|s| s.success()) {
        let mut err = String::new();
        if let Some(mut se) = child.stderr.take() {
            let _ = se.read_to_string(&mut err);
        }
        return Err(format!("ip -batch failed for {name} ({status:?}): {}", err.trim()));
    }
    Ok(())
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
