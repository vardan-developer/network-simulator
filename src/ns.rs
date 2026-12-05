use std::ffi::{CString, OsStr, OsString};
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::port::PortConfig;
use crate::{MACHINES, io_err, write_all};

pub(crate) struct Config {
    pub sim: String,
    pub delay_s: String,
    pub bw_s: String,
    pub seed: u64,
    pub spin_ns: u64,
    pub core: Option<u32>,
    pub mtu: usize,
    pub port_cfgs: [PortConfig; 2],
    pub max_inflight_bytes: u64,
    pub no_cgroup: bool,
}

/// One simulated machine: a tun plus the namespaces its programs must join.
pub(crate) struct Machine {
    pub tun: File,
    pub net: File,
    pub uts: File,
}

/// Every resource `up` creates, torn down in this exact declaration order:
/// tun fds, machine cgroups, namespace fds, run dir, and the lock fd last.
struct SimCleanup {
    sig_fd: i32,
    tun: [Option<File>; 2],
    machine_cg: Vec<PathBuf>,
    cg_sim: Option<PathBuf>,
    cg_base: Option<PathBuf>,
    ns: [Option<File>; 3], // user, net[a], uts[a]
    ns_b: Option<[File; 2]>,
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
            tun: [None, None],
            machine_cg: Vec::new(),
            cg_sim: None,
            cg_base: None,
            ns: [None, None, None],
            ns_b: None,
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
            // SAFETY: sig_fd is the signalfd this process created, or -1.
            unsafe { libc::close(self.sig_fd) };
            self.sig_fd = -1;
        }
        // 3. Closing the tuns takes every machine's network down at once.
        self.tun = [None, None];
        // 4. Kill whatever the machine cgroups still hold, then remove them.
        for dir in self.machine_cg.drain(..) {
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
        // 5. Namespace fds.
        self.ns = [None, None, None];
        self.ns_b = None;
        // 6. Run dir, still holding the lock so no other `up` can start here.
        if self.owns_lock {
            if let Some(sock) = self.sock.take() {
                let _ = std::fs::remove_file(sock);
            }
            if let Some(rd) = self.run_dir.take() {
                let _ = std::fs::remove_dir_all(rd.join("machines"));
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

/// `cgroup.kill`, wait for `populated 0`, then `rmdir`. Reports the exact path on failure.
fn kill_cgroup(dir: &Path) {
    let _ = write_file(&dir.join("cgroup.kill"), "1\n");
    let events = dir.join("cgroup.events");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        match std::fs::read_to_string(&events) {
            Ok(s) if s.lines().any(|l| l.starts_with("populated") && l.ends_with(" 0")) => break,
            _ if std::time::Instant::now() >= deadline => break,
            _ => std::thread::sleep(std::time::Duration::from_millis(5)),
        }
    }
    if let Err(e) = rmdir(dir) {
        eprintln!("netsim: warning: cannot remove {}: {e}", dir.display());
    }
}

fn rmdir(p: &Path) -> std::io::Result<()> {
    // SAFETY: p is a NUL-terminated C string path.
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

/// Create `path` (and parents) 0700, then verify it is a real directory owned by `uid`
/// with no group/other bits -- a symlink or a pre-owned dir would leak the run.
fn secure_dir(path: &Path, uid: u32) -> std::io::Result<()> {
    DirBuilder::new().mode(0o700).recursive(true).create(path)?;
    // SAFETY: O_NOFOLLOW on a path we just created; fstat fills a zeroed stat.
    let fd = unsafe { libc::open(c_path(path)?.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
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

/// 128 random bits from /dev/urandom, as hex.
fn run_id() -> std::io::Result<String> {
    let mut f = File::open("/dev/urandom")?;
    let mut b = [0u8; 16];
    f.read_exact(&mut b)?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// Replace this process with `argv[0] argv[1..]`; never returns.
pub(crate) fn reexec(argv: &[&OsStr]) -> ! {
    let c: Vec<CString> = argv.iter().map(|a| c_os(a)).collect();
    let mut ptrs: Vec<*const libc::c_char> = c.iter().map(|s| s.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    // SAFETY: ptrs is NUL-terminated and every CString outlives the call.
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

/// True if a blocked SIGINT/SIGTERM is pending; a nonblocking signalfd read.
fn signal_pending(fd: i32) -> bool {
    let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    // SAFETY: one pollfd, zero timeout.
    if unsafe { libc::poll(&mut pfd, 1, 0) } <= 0 {
        return false;
    }
    let mut buf = [0u8; 128];
    // SAFETY: buf is 128 bytes, the size of struct signalfd_siginfo.
    let r = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<std::ffi::c_void>(), buf.len()) };
    r == 128
}

/// The delegated cgroup v2 directory this process lives in, from the `0::` line.
fn cgroup_scope() -> std::io::Result<PathBuf> {
    let s = std::fs::read_to_string("/proc/self/cgroup")?;
    let rel = s
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no cgroup v2 line in /proc/self/cgroup"))?;
    Ok(Path::new("/sys/fs/cgroup").join(rel.trim_start_matches('/')))
}

pub(crate) fn up(cfg: Config) -> crate::Res<()> {
    // 0. Cgroup scope. --no-cgroup is degraded: the run dir and networking are still
    //    cleaned up, but detached background children of `netsim exec` cannot be killed.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
    let mut cg = SimCleanup::new();
    let scoped = std::env::var_os("NETSIM_SCOPED").map(|v| v == "1").unwrap_or(false);
    if !cfg.no_cgroup && !scoped {
        let probe = std::process::Command::new("systemd-run")
            .args(["--user", "--scope", "-p", "Delegate=yes", "--quiet", "--", "true"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        if matches!(&probe, Ok(s) if s.success()) {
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
        } else {
            eprintln!("netsim: warning: no systemd user scope, running degraded; detached children of `netsim exec` will outlive Ctrl-C");
        }
    }

    // 1. Block signals and read them through signalfd before any resource exists, so a
    //    Ctrl-C during startup cannot race the cleanup.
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
    let rid = run_id().map_err(|e| format!("/dev/urandom: {e}"))?;

    // 2. Run dir, lock, files, cgroups and control.sock, all in the host netns.
    // Both ids must be read before the user namespace exists: afterwards geteuid() and
    // getegid() report the unmapped overflow id, and the maps below would be rejected.
    let (orig_uid, orig_gid) = (unsafe { libc::geteuid() }, unsafe { libc::getegid() });
    let base = crate::base_dir();
    secure_dir(&base, orig_uid).map_err(|e| format!("cannot prepare {}: {e}", base.display()))?;
    cg.base_dir = Some(base.clone());
    let run_dir = base.join(&cfg.sim);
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
                // Someone else holds it: leave their run dir exactly as it is.
                return Err(format!("sim '{}' is already running", cfg.sim));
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
        return Err(format!("sim '{}': cannot lock {}", cfg.sim, lock_path.display()));
    }
    cg.run_dir = Some(run_dir.clone());
    let sock = run_dir.join("control.sock");
    let _ = std::fs::remove_file(&sock);
    cg.sock = Some(sock.clone());

    let hosts = format!("127.0.0.1 localhost\n{} a\n{} b\n", crate::IPS[0], crate::IPS[1]);
    for m in MACHINES {
        let d = run_dir.join("machines").join(m);
        DirBuilder::new().mode(0o755).recursive(true).create(&d).map_err(|e| format!("{}: {e}", d.display()))?;
        write_file(&d.join("hosts"), &hosts).map_err(|e| format!("{}: {e}", d.display()))?;
        write_file(&d.join("resolv.conf"), "# managed by netsim\n").map_err(|e| format!("{}: {e}", d.display()))?;
    }

    let mut cgroup: Option<PathBuf> = None;
    if !cfg.no_cgroup {
        match cgroup_scope() {
            Err(e) => eprintln!("netsim: warning: cgroups unavailable: {e}"),
            Ok(scope) => {
                let sim_dir = scope.join("netsim").join(&cfg.sim);
                let mut made = Vec::new();
                let mut failed = None;
                for m in MACHINES {
                    let d = sim_dir.join(m);
                    match DirBuilder::new().mode(0o755).recursive(true).create(&d) {
                        Ok(()) => made.push(d),
                        Err(e) => {
                            failed = Some(e);
                            break;
                        }
                    }
                }
                match failed {
                    Some(e) => {
                        for d in made.drain(..) {
                            let _ = rmdir(&d);
                        }
                        let _ = rmdir(&sim_dir);
                        let _ = rmdir(&scope.join("netsim"));
                        eprintln!("netsim: warning: cannot create machine cgroups ({e}), running degraded");
                    }
                    None => {
                        cg.machine_cg = made;
                        cg.cg_sim = Some(sim_dir.clone());
                        cg.cg_base = Some(scope.join("netsim"));
                        cgroup = Some(sim_dir);
                    }
                }
            }
        }
    }

    // control.sock is bound in the host netns; the fd keeps working from any namespace.
    let listen_fd = unix_listen(&sock)?;
    if signal_pending(sig_fd) {
        return Err("interrupted during startup".into());
    }

    // 3. User namespace, still single-threaded: inside it we are root, outside we are not.
    if unsafe { libc::unshare(libc::CLONE_NEWUSER) } != 0 {
        return Err(format!("unshare(CLONE_NEWUSER): {}", io_err(&std::io::Error::last_os_error())));
    }
    match OpenOptions::new().write(true).open("/proc/self/setgroups") {
        Ok(mut f) => f.write_all(b"deny").map_err(|e| format!("/proc/self/setgroups: {e}"))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("/proc/self/setgroups: {e}")),
    }
    write_map("/proc/self/uid_map", &format!("0 {orig_uid} 1\n"))?;
    write_map("/proc/self/gid_map", &format!("0 {orig_gid} 1\n"))?;
    cg.ns[0] = Some(
        OpenOptions::new().read(true).custom_flags(libc::O_CLOEXEC).open("/proc/self/ns/user").map_err(|e| format!("/proc/self/ns/user: {e}"))?,
    );
    if signal_pending(sig_fd) {
        return Err("interrupted during startup".into());
    }

    // 4. Each machine gets a short-lived thread: net and uts namespaces are per thread,
    //    so the main thread stays in the host netns.
    for (i, name) in MACHINES.iter().enumerate() {
        let m = std::thread::spawn(move || setup_machine(name, crate::IPS[i], cfg.mtu, sig_fd))
            .join()
            .map_err(|_| format!("machine {name} setup panicked"))??;
        cg.tun[i] = Some(m.tun);
        if i == 0 {
            cg.ns[1] = Some(m.net);
            cg.ns[2] = Some(m.uts);
        } else {
            cg.ns_b = Some([m.net, m.uts]);
        }
        if signal_pending(sig_fd) {
            return Err("interrupted during startup".into());
        }
    }

    // 5. Control thread first, then this thread becomes the engine.
    let ctrl_efd = eventfd()?;
    let shutdown_efd = eventfd()?;
    let (req_tx, req_rx) = std::sync::mpsc::channel();
    let (rsp_tx, rsp_rx) = std::sync::mpsc::channel();
    let ctrl = std::thread::Builder::new()
        .name("control".into())
        .spawn(move || crate::control::serve(listen_fd, shutdown_efd, ctrl_efd, req_tx, rsp_rx))
        .map_err(|e| format!("control thread: {e}"))?;

    println!(
        "netsim: sim \"{}\" up (run_id={}, a={}, b={}, bw={}, delay={}, mtu={}, link_mtu={}, cgroup={})",
        cfg.sim,
        rid,
        crate::IPS[0],
        crate::IPS[1],
        cfg.bw_s,
        cfg.delay_s,
        cfg.mtu,
        cfg.port_cfgs[0].mtu,
        if cgroup.is_some() { "enabled" } else { "disabled" }
    );
    std::io::stdout().flush().ok();

    let res = crate::engine::run(
        crate::engine::Args {
            tun: [raw(&cg.tun[0]), raw(&cg.tun[1])],
            net: [raw(&cg.ns[1]), raw_at(&cg.ns_b, 0)],
            uts: [raw(&cg.ns[2]), raw_at(&cg.ns_b, 1)],
            user: raw(&cg.ns[0]),
            sig_fd,
            ctrl_efd,
            seed: cfg.seed,
            spin_ns: cfg.spin_ns,
            mtu: cfg.mtu,
            port_cfgs: cfg.port_cfgs,
            max_inflight_bytes: cfg.max_inflight_bytes,
            core: cfg.core,
            run_id: rid,
            cgroup_dir: cgroup,
            run_dir: run_dir.clone(),
        },
        req_rx,
        rsp_tx,
    );

    // 6. The engine already stopped accepting exec and dropped its end of the channels;
    //    wake the control thread, join it, close eventfds, and only then let SimCleanup run.
    write_all(shutdown_efd, &1u64.to_ne_bytes()).ok();
    let _ = ctrl.join();
    unsafe {
        libc::close(ctrl_efd);
        libc::close(shutdown_efd);
    }
    res
}

fn raw(f: &Option<File>) -> i32 {
    f.as_ref().map(|f| f.as_raw_fd()).unwrap_or(-1)
}

fn raw_at(f: &Option<[File; 2]>, i: usize) -> i32 {
    f.as_ref().map(|b| b[i].as_raw_fd()).unwrap_or(-1)
}

fn eventfd() -> crate::Res<i32> {
    // SAFETY: eventfd(2) with no inherited fd.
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

/// `struct ifreq` as the kernel sees it: name[16] then a union whose first member is
/// the interface flags short. TUNSETIFF is `_IOW('T', 202, int)`, so the ioctl number
/// encodes size 4 while the argument is still this whole struct.
#[repr(C)]
struct IfReq {
    name: [u8; 16],
    flags: u16,
    _pad: [u8; 22], // glibc's struct ifreq is 40 bytes; the kernel copies at most that
}

const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const TUNSETOFFLOAD: libc::c_ulong = 0x4004_54d0;

fn setup_machine(name: &str, ip: &str, mtu: usize, sig_fd: i32) -> crate::Res<Machine> {
    if unsafe { libc::unshare(libc::CLONE_NEWNET | libc::CLONE_NEWUTS) } != 0 {
        return Err(format!("unshare(net|uts) for {name}: {}", io_err(&std::io::Error::last_os_error())));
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
    // SAFETY: ifr is a valid 32-byte struct ifreq for the duration of the call.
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
    configure_ip(name, ip, mtu, sig_fd)?;
    Ok(Machine {
        tun,
        net: open_ns("/proc/thread-self/ns/net")?,
        uts: open_ns("/proc/thread-self/ns/uts")?,
    })
}

fn open_ns(p: &str) -> crate::Res<File> {
    OpenOptions::new().read(true).custom_flags(libc::O_CLOEXEC).open(p).map_err(|e| format!("{p}: {e}"))
}

/// `ip -batch -` in the new netns. The child unblocks SIGINT/SIGTERM so a Ctrl-C during
/// startup reaches us, not it, and we can kill it ourselves.
fn configure_ip(name: &str, ip: &str, mtu: usize, sig_fd: i32) -> crate::Res<()> {
    use std::os::unix::process::CommandExt;
    let mut cmd = std::process::Command::new("ip");
    cmd.arg("-batch").arg("-")
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null());
    // SAFETY: the child unblocks exactly the two signals it must not inherit blocked.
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
    let script = format!("link set dev lo up\nlink set dev tun0 mtu {mtu} up\naddr add {ip}/24 dev tun0\nroute add default dev tun0\n");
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

/// Bind and listen on an abstract-free unix socket path, nonblocking and CLOEXEC.
fn unix_listen(path: &Path) -> crate::Res<i32> {
    let p = c_path(path).map_err(|e| e.to_string())?;
    if p.as_bytes().len() >= 108 {
        return Err(format!("socket path {} is too long (max 107 bytes)", p.as_bytes().len() - 1));
    }
    // SAFETY: SOCK_CLOEXEC|SOCK_NONBLOCK is one socket call, no fcntl race.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0) };
    if fd < 0 {
        return Err(format!("socket: {}", io_err(&std::io::Error::last_os_error())));
    }
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    // SAFETY: the path (with its NUL) fits in sun_path, checked above.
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