#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

pub const MAX_CONCURRENT_LAUNCHES: usize = 16;
pub const MAX_TAIL_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceState {
    Starting,
    Running,
    Unready,
    Ready,
    Restarting,
    Exited,
    Failed,
}

impl ServiceState {
    pub fn as_str(self) -> &'static str {
        match self {
            ServiceState::Starting => "starting",
            ServiceState::Running => "running",
            ServiceState::Unready => "unready",
            ServiceState::Ready => "ready",
            ServiceState::Restarting => "restarting",
            ServiceState::Exited => "exited",
            ServiceState::Failed => "failed",
        }
    }

    pub fn is_up(self) -> bool {
        matches!(
            self,
            ServiceState::Running | ServiceState::Unready | ServiceState::Ready
        )
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ServiceRuntimeInfo {
    pub name: String,
    pub machine: String,
    pub state: ServiceState,
    pub ready: bool,
    pub pid: Option<u32>,
    pub restarts: u64,
    pub last_exit_code: Option<i32>,
    pub log_path: String,
}

#[derive(Debug, Default)]
pub struct ServiceSharedInner {
    pub services: Vec<ServiceRuntimeInfo>,
    pub stopped: bool,
}

#[derive(Clone, Default)]
pub struct ServiceSharedState {
    inner: Arc<Mutex<ServiceSharedInner>>,
}

impl ServiceSharedState {
    pub fn new(initial: Vec<ServiceRuntimeInfo>) -> Self {
        ServiceSharedState {
            inner: Arc::new(Mutex::new(ServiceSharedInner {
                services: initial,
                stopped: false,
            })),
        }
    }

    pub fn snapshot(&self) -> Vec<ServiceRuntimeInfo> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .services
            .clone()
    }

    pub fn update_one<F>(&self, idx: usize, f: F) -> Option<ServiceRuntimeInfo>
    where
        F: FnOnce(&mut ServiceRuntimeInfo),
    {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.stopped {
            return None;
        }
        let info = g.services.get_mut(idx)?;
        f(info);
        Some(info.clone())
    }

    pub fn finalize_shutdown<F>(&self, f: F) -> Vec<ServiceRuntimeInfo>
    where
        F: FnOnce(&mut [ServiceRuntimeInfo]) -> Vec<ServiceRuntimeInfo>,
    {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let changed = f(&mut g.services);
        g.stopped = true;
        changed
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceExecPayload {
    pub hosts_path: String,
    pub resolv_path: String,
    pub private_tmp_path: Option<String>,
    pub private_run_path: Option<String>,
    pub orig_cwd: Option<String>,
    pub workdir: Option<String>,
    pub cmd: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub service_name: String,
}

/// Parse `/proc/<pid>/net/tcp` or `/proc/<pid>/net/tcp6` contents and check if
/// any socket is in `TCP_LISTEN` (`0A`) bound to `port`.
pub fn proc_net_tcp_has_listen_port(contents: &str, port: u16) -> bool {
    if port == 0 {
        return false;
    }
    for line in contents.lines() {
        let mut cols = line.split_whitespace();
        let Some(sl) = cols.next() else { continue };
        if !sl.ends_with(':') {
            continue;
        }
        let Some(local) = cols.next() else { continue };
        let Some(_rem) = cols.next() else { continue };
        let Some(st) = cols.next() else { continue };

        let Ok(st_num) = u8::from_str_radix(st, 16) else {
            continue;
        };
        if st_num != 0x0A {
            continue;
        }
        let Some((addr_hex, port_hex)) = local.split_once(':') else {
            continue;
        };
        if !matches!(addr_hex.len(), 8 | 32) || !addr_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        if port_hex.is_empty() || port_hex.len() > 4 || !port_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        if u16::from_str_radix(port_hex, 16) == Ok(port) {
            return true;
        }
    }
    false
}

/// Read the last `tail_lines` lines from `file`, bounded to at most `max_bytes`
/// backwards from EOF so files with very long lines never allocate unbounded memory.
pub fn read_tail_lines_from_file(
    file: &mut File,
    tail_lines: usize,
    max_bytes: usize,
) -> std::io::Result<Vec<u8>> {
    if tail_lines == 0 {
        let mut all = Vec::new();
        file.seek(SeekFrom::Start(0))?;
        file.read_to_end(&mut all)?;
        return Ok(all);
    }
    let len = file.seek(SeekFrom::End(0))?;
    if len == 0 {
        return Ok(Vec::new());
    }
    let max_read = (len as usize).min(max_bytes);
    let chunk_size = 64 * 1024usize;
    let mut chunks: Vec<Vec<u8>> = Vec::new();
    let mut read_total = 0usize;
    let mut pos = len;
    let mut newline_count = 0usize;
    let mut saw_trailing_nl = false;

    while pos > 0 && read_total < max_read {
        let to_read = (pos as usize).min(chunk_size).min(max_read - read_total);
        pos -= to_read as u64;
        file.seek(SeekFrom::Start(pos))?;
        let mut buf = vec![0u8; to_read];
        file.read_exact(&mut buf)?;
        if read_total == 0 && buf.last() == Some(&b'\n') {
            saw_trailing_nl = true;
        }
        let target_nl = if saw_trailing_nl { tail_lines + 1 } else { tail_lines };
        for &b in buf.iter().rev() {
            if b == b'\n' {
                newline_count += 1;
            }
        }
        read_total += to_read;
        chunks.push(buf);
        if newline_count >= target_nl {
            break;
        }
    }

    chunks.reverse();
    let mut combined = Vec::with_capacity(read_total);
    for c in chunks {
        combined.extend_from_slice(&c);
    }

    let mut seen = 0usize;
    let target_nl = if combined.last() == Some(&b'\n') {
        tail_lines + 1
    } else {
        tail_lines
    };
    let mut start = 0usize;
    for (idx, &b) in combined.iter().enumerate().rev() {
        if b == b'\n' {
            seen += 1;
            if seen == target_nl {
                start = idx + 1;
                break;
            }
        }
    }
    Ok(combined[start..].to_vec())
}

#[cfg(target_os = "linux")]
pub mod linux {
    use std::ffi::CString;
    use std::fs::DirBuilder;
    use std::io::ErrorKind;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::DirBuilderExt;
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{Receiver, Sender, SyncSender, sync_channel};
    use std::sync::{Arc, Condvar, Mutex};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    use serde_json::json;

    use super::{
        MAX_CONCURRENT_LAUNCHES, ServiceExecPayload, ServiceRuntimeInfo, ServiceSharedState,
        ServiceState, proc_net_tcp_has_listen_port,
    };
    use crate::control::{CtrlMsg, enter_private_mounts_and_cwd};
    use crate::events::{EventBus, mono_now};
    use crate::ns::c_path;
    use crate::sim::MachineState;
    use crate::topo::{RestartPolicy, ServiceSpec};
    use crate::{Res, io_err, write_all};

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct MachineWatchInfo {
        pub state: MachineState,
        pub epoch: u64,
        pub netns_dev: u64,
        pub netns_ino: u64,
    }

    pub struct ServiceAttachOk {
        pub net_fd: OwnedFd,
        pub uts_fd: OwnedFd,
        pub hosts_path: String,
        pub resolv_path: String,
        pub private_tmp_path: Option<String>,
        pub private_run_path: Option<String>,
        pub machine_epoch: u64,
        pub netns_dev: u64,
        pub netns_ino: u64,
    }

    pub enum ServiceAttachErr {
        Transient(String),
        Permanent(String),
    }

    #[repr(C, align(8))]
    struct CmsgBuf([u8; 64]);

    fn fail_helper(fd: i32, msg: &str) -> ! {
        let txt = format!("ERR:{msg}");
        let _ = write_all(fd, txt.as_bytes());
        unsafe { libc::close(fd) };
        std::process::exit(1);
    }

    pub fn service_exec_helper(fd: i32) -> ! {
        if fd < 0 {
            std::process::exit(1);
        }
        let fl = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if fl < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, fl | libc::FD_CLOEXEC) } != 0 {
            fail_helper(fd, "cannot set FD_CLOEXEC on helper socket");
        }

        let mut buf = vec![0u8; 1024 * 1024];
        let mut cbuf = CmsgBuf([0u8; 64]);
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast::<std::ffi::c_void>(),
            iov_len: buf.len(),
        };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.0.as_mut_ptr().cast::<std::ffi::c_void>();
        msg.msg_controllen = cbuf.0.len();

        let r = loop {
            let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
            if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break n;
        };
        if r < 0 {
            fail_helper(fd, &format!("recvmsg: {}", io_err(&std::io::Error::last_os_error())));
        }
        if r == 0 {
            // Supervisor aborted/cancelled before attach completed.
            unsafe { libc::close(fd) };
            std::process::exit(1);
        }
        if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
            fail_helper(fd, "truncated helper launch message");
        }

        let mut fds: Vec<OwnedFd> = Vec::with_capacity(2);
        unsafe {
            let mut hc = libc::CMSG_FIRSTHDR(&msg);
            while !hc.is_null() {
                if (*hc).cmsg_level == libc::SOL_SOCKET && (*hc).cmsg_type == libc::SCM_RIGHTS {
                    let hdr_len = libc::CMSG_LEN(0) as usize;
                    let data_bytes = ((*hc).cmsg_len as usize).saturating_sub(hdr_len);
                    let count = data_bytes / std::mem::size_of::<i32>();
                    let data = libc::CMSG_DATA(hc);
                    for i in 0..count {
                        let mut raw: i32 = 0;
                        std::ptr::copy_nonoverlapping(
                            data.add(i * std::mem::size_of::<i32>()),
                            (&mut raw as *mut i32).cast::<u8>(),
                            std::mem::size_of::<i32>(),
                        );
                        fds.push(OwnedFd::from_raw_fd(raw));
                    }
                } else {
                    fail_helper(fd, "unexpected control message");
                }
                hc = libc::CMSG_NXTHDR(&msg, hc);
            }
        }
        if fds.len() != 2 {
            fail_helper(fd, &format!("expected 2 namespace fds, got {}", fds.len()));
        }

        let payload: ServiceExecPayload = match serde_json::from_slice(&buf[..r as usize]) {
            Ok(p) => p,
            Err(e) => fail_helper(fd, &format!("bad launch payload: {e}")),
        };
        if payload.cmd.is_empty() {
            fail_helper(fd, "empty service command");
        }

        if unsafe { libc::setns(fds[0].as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
            fail_helper(fd, &format!("setns(net): {}", io_err(&std::io::Error::last_os_error())));
        }
        if unsafe { libc::setns(fds[1].as_raw_fd(), libc::CLONE_NEWUTS) } != 0 {
            fail_helper(fd, &format!("setns(uts): {}", io_err(&std::io::Error::last_os_error())));
        }
        drop(fds);

        if let Err(e) = enter_private_mounts_and_cwd(
            &payload.hosts_path,
            &payload.resolv_path,
            payload.private_tmp_path.as_deref(),
            payload.private_run_path.as_deref(),
            payload.orig_cwd.as_deref().map(Path::new),
            payload.workdir.as_deref(),
        ) {
            fail_helper(fd, &e);
        }

        unsafe {
            std::env::remove_var("NETSIM_EXEC_SCOPED");
            std::env::set_var("NETSIM_SERVICE", &payload.service_name);
            for (k, v) in &payload.env {
                std::env::set_var(k, v);
            }
        }

        let c_args: Vec<CString> = match payload
            .cmd
            .iter()
            .map(|s| CString::new(s.as_str()))
            .collect()
        {
            Ok(v) => v,
            Err(_) => fail_helper(fd, "cmd contains NUL byte"),
        };
        let mut ptrs: Vec<*const libc::c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
        ptrs.push(std::ptr::null());
        unsafe { libc::execvp(c_args[0].as_ptr(), ptrs.as_ptr()) };
        fail_helper(
            fd,
            &format!("execvp {}: {}", payload.cmd[0], io_err(&std::io::Error::last_os_error())),
        );
    }

    pub struct SupervisorWake {
        shutdown: AtomicBool,
        mu: Mutex<u64>,
        cv: Condvar,
    }

    impl SupervisorWake {
        pub fn new() -> Arc<Self> {
            Arc::new(SupervisorWake {
                shutdown: AtomicBool::new(false),
                mu: Mutex::new(0),
                cv: Condvar::new(),
            })
        }

        pub fn notify(&self) {
            let mut g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
            *g = g.wrapping_add(1);
            self.cv.notify_all();
        }

        pub fn signal_shutdown(&self) {
            self.shutdown.store(true, Ordering::Release);
            self.notify();
        }

        pub fn is_shutdown(&self) -> bool {
            self.shutdown.load(Ordering::Acquire)
        }

        pub fn gen(&self) -> u64 {
            *self.mu.lock().unwrap_or_else(|e| e.into_inner())
        }
    }

    pub struct ServiceSupervisorHandle {
        wake: Arc<SupervisorWake>,
        join: Option<JoinHandle<()>>,
    }

    impl ServiceSupervisorHandle {
        pub fn shutdown_and_join(&mut self) {
            self.wake.signal_shutdown();
            if let Some(jh) = self.join.take() {
                let _ = jh.join();
            }
        }
    }

    impl Drop for ServiceSupervisorHandle {
        fn drop(&mut self) {
            self.shutdown_and_join();
        }
    }

    enum Phase {
        WaitingStart {
            at: Instant,
        },
        WaitingMachine,
        WaitingRestart {
            at: Instant,
        },
        Launching {
            pid: i32,
            pgid: i32,
            epoch: u64,
            netns_dev: u64,
            netns_ino: u64,
            sup_sock: OwnedFd,
            err_buf: Vec<u8>,
            deadline: Instant,
        },
        Alive {
            pid: i32,
            pgid: i32,
            epoch: u64,
            netns_dev: u64,
            netns_ino: u64,
            probe_deadline: Option<Instant>,
            next_probe: Option<Instant>,
        },
        Done,
    }

    struct TrackedService {
        idx: usize,
        spec: ServiceSpec,
        log_path: PathBuf,
        ever_launched: bool,
        has_attempted_launch: bool,
        phase: Phase,
    }

    fn open_validated_services_dir(run_dir: &Path) -> Res<OwnedFd> {
        let dir = run_dir.join("services");
        if let Err(e) = DirBuilder::new().mode(0o700).create(&dir) {
            if e.kind() != ErrorKind::AlreadyExists {
                return Err(format!("create {}: {e}", dir.display()));
            }
        }
        let c = c_path(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(format!("open {}: {}", dir.display(), io_err(&std::io::Error::last_os_error())));
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            let e = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(format!("fstat {}: {e}", dir.display()));
        }
        let uid = unsafe { libc::geteuid() };
        if st.st_uid != uid {
            unsafe { libc::close(fd) };
            return Err(format!("{} has wrong owner", dir.display()));
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn open_service_log_fd(services_dir_fd: i32, name: &str, log_path: &Path) -> Res<OwnedFd> {
        let fname = format!("{name}.log");
        let c = CString::new(fname.as_str()).map_err(|_| format!("invalid service log name {fname}"))?;
        let flags = libc::O_CREAT | libc::O_APPEND | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let fd = unsafe { libc::openat(services_dir_fd, c.as_ptr(), flags, 0o600 as libc::c_int) };
        if fd < 0 {
            return Err(format!(
                "open {}: {}",
                log_path.display(),
                io_err(&std::io::Error::last_os_error())
            ));
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            let e = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(format!("fstat {}: {e}", log_path.display()));
        }
        if (st.st_mode as u32 & libc::S_IFMT as u32) != libc::S_IFREG as u32 {
            unsafe { libc::close(fd) };
            return Err(format!("service log must be a regular file: {}", log_path.display()));
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn send_launch_frame(fd: i32, payload: &ServiceExecPayload, net_fd: i32, uts_fd: i32) -> Res<()> {
        let json_bytes = serde_json::to_vec(payload).map_err(|e| format!("serialize payload: {e}"))?;
        let mut iov = libc::iovec {
            iov_base: json_bytes.as_ptr().cast::<std::ffi::c_void>() as *mut std::ffi::c_void,
            iov_len: json_bytes.len(),
        };
        let mut cbuf = CmsgBuf([0u8; 64]);
        let fds_raw = [net_fd, uts_fd];
        let payload_len = std::mem::size_of_val(&fds_raw);
        let space = unsafe { libc::CMSG_SPACE(payload_len as _) } as usize;
        assert!(space <= cbuf.0.len());
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.0.as_mut_ptr().cast::<std::ffi::c_void>();
        msg.msg_controllen = space as _;
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(payload_len as _) as _;
            std::ptr::copy_nonoverlapping(
                fds_raw.as_ptr().cast::<u8>(),
                libc::CMSG_DATA(cmsg),
                payload_len,
            );
        }
        loop {
            let n = unsafe { libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL) };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(format!("sendmsg: {e}"));
            }
            if n as usize != json_bytes.len() {
                return Err("short sendmsg to service helper".into());
            }
            return Ok(());
        }
    }

    fn stat_proc_netns(pid: i32) -> Option<(u64, u64)> {
        let path = format!("/proc/{pid}/ns/net");
        let c = CString::new(path).ok()?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::stat(c.as_ptr(), &mut st) } == 0 {
            Some((st.st_dev as u64, st.st_ino as u64))
        } else {
            None
        }
    }

    fn check_tcp_listen(pid: i32, port: u16) -> bool {
        if let Ok(s) = std::fs::read_to_string(format!("/proc/{pid}/net/tcp")) {
            if proc_net_tcp_has_listen_port(&s, port) {
                return true;
            }
        }
        if let Ok(s6) = std::fs::read_to_string(format!("/proc/{pid}/net/tcp6")) {
            if proc_net_tcp_has_listen_port(&s6, port) {
                return true;
            }
        }
        false
    }

    fn decode_wait_status(status: libc::c_int) -> i32 {
        if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else if libc::WIFSIGNALED(status) {
            128 + libc::WTERMSIG(status)
        } else {
            1
        }
    }

    fn reap_nonblock(pid: i32) -> Option<i32> {
        let mut status: libc::c_int = 0;
        loop {
            let rc = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
            if rc < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Some(1);
            }
            if rc == 0 {
                return None;
            }
            return Some(decode_wait_status(status));
        }
    }

    fn reap_blocking(pid: i32) -> i32 {
        let mut status: libc::c_int = 0;
        loop {
            let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
            if rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return if rc > 0 { decode_wait_status(status) } else { 1 };
        }
    }

    fn emit_svc_event(bus: &EventBus, info: &ServiceRuntimeInfo) {
        bus.emit(
            "service_state",
            mono_now(),
            json!({
                "service": info.name,
                "machine": info.machine,
                "state": info.state.as_str(),
                "pid": info.pid,
                "restarts": info.restarts,
                "exit_code": info.last_exit_code,
                "ready": info.ready,
            }),
        );
    }

    fn update_and_emit<F>(shared: &ServiceSharedState, bus: &EventBus, idx: usize, f: F)
    where
        F: FnOnce(&mut ServiceRuntimeInfo),
    {
        if let Some(info) = shared.update_one(idx, f) {
            emit_svc_event(bus, &info);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn spawn_service_supervisor(
        specs: Vec<ServiceSpec>,
        run_id: String,
        run_dir: PathBuf,
        orig_cwd: Option<PathBuf>,
        req_tx: Sender<CtrlMsg>,
        ctrl_efd: i32,
        watch_rx: tokio::sync::watch::Receiver<Vec<MachineWatchInfo>>,
        wake: Arc<SupervisorWake>,
        engine_ready_rx: Receiver<Res<()>>,
        shared: ServiceSharedState,
        event_bus: Arc<EventBus>,
    ) -> Res<ServiceSupervisorHandle> {
        let services_dir_fd = open_validated_services_dir(&run_dir)?;
        let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
        let orig_cwd_str = orig_cwd.map(|p| p.display().to_string());

        let wake_thread = wake.clone();
        let jh = std::thread::Builder::new()
            .name("service-sup".into())
            .spawn(move || {
                supervisor_main(
                    specs,
                    run_id,
                    run_dir,
                    services_dir_fd,
                    exe,
                    orig_cwd_str,
                    req_tx,
                    ctrl_efd,
                    watch_rx,
                    wake_thread,
                    engine_ready_rx,
                    shared,
                    event_bus,
                );
            })
            .map_err(|e| format!("spawn service-sup: {e}"))?;

        Ok(ServiceSupervisorHandle { wake, join: Some(jh) })
    }

    #[allow(clippy::too_many_arguments)]
    fn supervisor_main(
        specs: Vec<ServiceSpec>,
        run_id: String,
        run_dir: PathBuf,
        services_dir_fd: OwnedFd,
        exe: PathBuf,
        orig_cwd_str: Option<String>,
        req_tx: Sender<CtrlMsg>,
        ctrl_efd: i32,
        mut watch_rx: tokio::sync::watch::Receiver<Vec<MachineWatchInfo>>,
        wake: Arc<SupervisorWake>,
        engine_ready_rx: Receiver<Res<()>>,
        shared: ServiceSharedState,
        event_bus: Arc<EventBus>,
    ) {
        // Wait for Engine::setup() + ready banner before spawning any services.
        loop {
            if wake.is_shutdown() {
                return;
            }
            match engine_ready_rx.recv_timeout(Duration::from_millis(25)) {
                Ok(Ok(())) => break,
                Ok(Err(_)) => return,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            }
        }

        let start_time = Instant::now();
        let mut svcs: Vec<TrackedService> = specs
            .into_iter()
            .enumerate()
            .map(|(idx, spec)| {
                let log_path = run_dir.join("services").join(format!("{}.log", spec.name));
                let phase = if spec.start_after_ns == 0 {
                    Phase::WaitingMachine
                } else {
                    Phase::WaitingStart {
                        at: start_time + Duration::from_nanos(spec.start_after_ns),
                    }
                };
                TrackedService {
                    idx,
                    spec,
                    log_path,
                    ever_launched: false,
                    has_attempted_launch: false,
                    phase,
                }
            })
            .collect();

        let mut in_flight_launches = 0usize;

        while !wake.is_shutdown() {
            let wake_gen = wake.gen();
            let now = Instant::now();
            let watch_snapshot = watch_rx.borrow_and_update().clone();

            // 1. Poll Launching helper sockets for execvp EOF or ERR:...
            for svc in &mut svcs {
                if wake.is_shutdown() {
                    break;
                }
                let done_launch = match &mut svc.phase {
                    Phase::Launching {
                        pid,
                        pgid,
                        epoch,
                        netns_dev,
                        netns_ino,
                        sup_sock,
                        err_buf,
                        deadline,
                    } => {
                        let mut tmp = [0u8; 1024];
                        let mut got_eof = false;
                        let mut io_err_msg: Option<String> = None;
                        loop {
                            let n = unsafe {
                                libc::recv(
                                    sup_sock.as_raw_fd(),
                                    tmp.as_mut_ptr().cast::<std::ffi::c_void>(),
                                    tmp.len(),
                                    libc::MSG_DONTWAIT,
                                )
                            };
                            if n < 0 {
                                let e = std::io::Error::last_os_error();
                                match e.raw_os_error() {
                                    Some(libc::EINTR) => continue,
                                    Some(libc::EAGAIN) => break,
                                    _ => {
                                        io_err_msg = Some(e.to_string());
                                        break;
                                    }
                                }
                            } else if n == 0 {
                                got_eof = true;
                                break;
                            } else if err_buf.len() < 4096 {
                                let take = (4096 - err_buf.len()).min(n as usize);
                                err_buf.extend_from_slice(&tmp[..take]);
                            }
                        }

                        if got_eof && err_buf.is_empty() {
                            Some(Ok((*pid, *pgid, *epoch, *netns_dev, *netns_ino)))
                        } else if !err_buf.is_empty() && (got_eof || err_buf.starts_with(b"ERR:")) {
                            let msg = String::from_utf8_lossy(err_buf).to_string();
                            Some(Err((*pid, *pgid, msg)))
                        } else if let Some(emsg) = io_err_msg {
                            Some(Err((*pid, *pgid, emsg)))
                        } else if now >= *deadline {
                            unsafe { libc::kill(-*pgid, libc::SIGKILL) };
                            Some(Err((*pid, *pgid, "launch timed out".into())))
                        } else {
                            None
                        }
                    }
                    _ => None,
                };

                if let Some(res) = done_launch {
                    in_flight_launches = in_flight_launches.saturating_sub(1);
                    match res {
                        Ok((pid, pgid, epoch, netns_dev, netns_ino)) => {
                            svc.ever_launched = true;
                            svc.has_attempted_launch = true;
                            if svc.spec.ready_tcp.is_some() {
                                let dl = now + Duration::from_nanos(svc.spec.ready_timeout_ns);
                                svc.phase = Phase::Alive {
                                    pid,
                                    pgid,
                                    epoch,
                                    netns_dev,
                                    netns_ino,
                                    probe_deadline: Some(dl),
                                    next_probe: Some(now),
                                };
                                // Already in Starting with pid=Some(pid) from attach; probe will emit Ready/Unready.
                            } else {
                                svc.phase = Phase::Alive {
                                    pid,
                                    pgid,
                                    epoch,
                                    netns_dev,
                                    netns_ino,
                                    probe_deadline: None,
                                    next_probe: None,
                                };
                                update_and_emit(&shared, &event_bus, svc.idx, |info| {
                                    info.state = ServiceState::Running;
                                    info.ready = true;
                                    info.pid = Some(pid as u32);
                                });
                            }
                        }
                        Err((pid, _pgid, msg)) => {
                            let code = reap_blocking(pid);
                            let _ = std::fs::OpenOptions::new()
                                .append(true)
                                .open(&svc.log_path)
                                .and_then(|mut f| std::io::Write::write_all(&mut f, format!("netsim service launch error: {msg}\n").as_bytes()));
                            svc.has_attempted_launch = true;
                            handle_child_exit(svc, code, now, &shared, &event_bus);
                        }
                    }
                }
            }

            // 2. Reap exited Alive children (Launching children drain sup_sock in step 1 first).
            for svc in &mut svcs {
                if wake.is_shutdown() {
                    break;
                }
                let exited = match &svc.phase {
                    Phase::Alive { pid, .. } => reap_nonblock(*pid),
                    _ => None,
                };
                if let Some(code) = exited {
                    svc.has_attempted_launch = true;
                    handle_child_exit(svc, code, now, &shared, &event_bus);
                }
            }

            // 3. Probe ready_tcp for Alive services.
            for svc in &mut svcs {
                if wake.is_shutdown() {
                    break;
                }
                let Some(port) = svc.spec.ready_tcp else { continue };
                let mid = svc.spec.machine_id;
                let watch_info = watch_snapshot.get(mid);
                if let Phase::Alive {
                    pid,
                    epoch,
                    netns_dev,
                    netns_ino,
                    ref mut probe_deadline,
                    ref mut next_probe,
                    ..
                } = svc.phase
                {
                    let Some(np) = *next_probe else { continue };
                    if now < np {
                        continue;
                    }
                    let same_gen = watch_info
                        .is_some_and(|w| w.epoch == epoch && w.state == MachineState::Running);
                    if !same_gen {
                        if watch_info.is_some_and(|w| w.epoch != epoch) {
                            *next_probe = None;
                        } else {
                            *next_probe = Some(now + Duration::from_millis(50));
                        }
                        continue;
                    }
                    let ns_ok = stat_proc_netns(pid) == Some((netns_dev, netns_ino));
                    if ns_ok && check_tcp_listen(pid, port) {
                        *probe_deadline = None;
                        *next_probe = None;
                        update_and_emit(&shared, &event_bus, svc.idx, |info| {
                            info.state = ServiceState::Ready;
                            info.ready = true;
                        });
                    } else if probe_deadline.is_some_and(|dl| now >= dl) {
                        *probe_deadline = None;
                        *next_probe = Some(now + Duration::from_millis(250));
                        update_and_emit(&shared, &event_bus, svc.idx, |info| {
                            if info.state != ServiceState::Unready {
                                info.state = ServiceState::Unready;
                                info.ready = false;
                            }
                        });
                    } else {
                        let is_unready = shared.snapshot().get(svc.idx).is_some_and(|i| i.state == ServiceState::Unready);
                        let cadence = if is_unready { 250 } else { 25 };
                        *next_probe = Some(now + Duration::from_millis(cadence));
                    }
                }
            }

            // 4. Advance WaitingStart / WaitingRestart and launch WaitingMachine services.
            for svc in &mut svcs {
                if wake.is_shutdown() {
                    break;
                }
                match svc.phase {
                    Phase::WaitingStart { at } | Phase::WaitingRestart { at } if now >= at => {
                        svc.phase = Phase::WaitingMachine;
                    }
                    _ => {}
                }
                if !matches!(svc.phase, Phase::WaitingMachine) {
                    continue;
                }
                if svc.ever_launched && svc.spec.restart == RestartPolicy::Never {
                    svc.phase = Phase::Done;
                    continue;
                }
                let Some(w) = watch_snapshot.get(svc.spec.machine_id) else { continue };
                if w.state != MachineState::Running {
                    continue;
                }
                if in_flight_launches >= MAX_CONCURRENT_LAUNCHES {
                    continue;
                }

                match launch_service(
                    svc,
                    w.epoch,
                    &run_id,
                    services_dir_fd.as_raw_fd(),
                    &exe,
                    orig_cwd_str.as_deref(),
                    &req_tx,
                    ctrl_efd,
                ) {
                    Ok(LaunchOutcome::Attached {
                        pid,
                        pgid,
                        epoch,
                        netns_dev,
                        netns_ino,
                        sup_sock,
                    }) => {
                        in_flight_launches += 1;
                        let is_restart = svc.has_attempted_launch;
                        svc.phase = Phase::Launching {
                            pid,
                            pgid,
                            epoch,
                            netns_dev,
                            netns_ino,
                            sup_sock,
                            err_buf: Vec::new(),
                            deadline: Instant::now() + Duration::from_secs(10),
                        };
                        update_and_emit(&shared, &event_bus, svc.idx, |info| {
                            if is_restart {
                                info.restarts += 1;
                            }
                            info.state = ServiceState::Starting;
                            info.ready = false;
                            info.pid = Some(pid as u32);
                        });
                    }
                    Ok(LaunchOutcome::Transient(reason)) => {
                        let _ = reason;
                        let delay = Duration::from_nanos(svc.spec.restart_delay_ns);
                        svc.phase = Phase::WaitingRestart {
                            at: Instant::now() + delay,
                        };
                    }
                    Err(e) => {
                        let _ = std::fs::OpenOptions::new()
                            .append(true)
                            .open(&svc.log_path)
                            .and_then(|mut f| std::io::Write::write_all(&mut f, format!("netsim service error: {e}\n").as_bytes()));
                        if svc.spec.restart == RestartPolicy::Never {
                            svc.ever_launched = true;
                            svc.phase = Phase::Done;
                            update_and_emit(&shared, &event_bus, svc.idx, |info| {
                                info.state = ServiceState::Failed;
                                info.ready = false;
                                info.pid = None;
                            });
                        } else {
                            svc.has_attempted_launch = true;
                            svc.phase = Phase::WaitingRestart {
                                at: Instant::now() + Duration::from_nanos(svc.spec.restart_delay_ns),
                            };
                            update_and_emit(&shared, &event_bus, svc.idx, |info| {
                                info.state = ServiceState::Restarting;
                                info.ready = false;
                                info.pid = None;
                            });
                        }
                    }
                }
            }

            if wake.is_shutdown() {
                break;
            }

            // Compute next wakeup sleep duration.
            let mut next_wake: Option<Instant> = None;
            let now2 = Instant::now();
            for svc in &svcs {
                let t = match svc.phase {
                    Phase::WaitingStart { at } | Phase::WaitingRestart { at } => Some(at),
                    Phase::Launching { .. } => Some(now2 + Duration::from_millis(5)),
                    Phase::Alive { next_probe: Some(np), .. } => Some(np),
                    _ => None,
                };
                if let Some(t) = t {
                    next_wake = Some(next_wake.map_or(t, |cur| cur.min(t)));
                }
            }
            let wait_dur = match next_wake {
                Some(t) => t.saturating_duration_since(now2).min(Duration::from_millis(100)),
                None => Duration::from_millis(100),
            };
            if !wait_dur.is_zero() {
                let g = wake.mu.lock().unwrap_or_else(|e| e.into_inner());
                if !wake.is_shutdown() && *g == wake_gen {
                    let _ = wake.cv.wait_timeout(g, wait_dur);
                }
            }
        }

        // Shutdown sequence: cancel timers/probes, SIGTERM -pgid, 500ms shared grace, SIGKILL -pgid + reap, finalize.
        let mut alive: Vec<(usize, i32, i32)> = Vec::new();
        for svc in &mut svcs {
            let phase = std::mem::replace(&mut svc.phase, Phase::Done);
            match phase {
                Phase::Launching { pid, pgid, sup_sock, .. } => {
                    drop(sup_sock);
                    unsafe { libc::kill(-pgid, libc::SIGTERM) };
                    alive.push((svc.idx, pid, pgid));
                }
                Phase::Alive { pid, pgid, .. } => {
                    unsafe { libc::kill(-pgid, libc::SIGTERM) };
                    alive.push((svc.idx, pid, pgid));
                }
                Phase::WaitingStart { .. } | Phase::WaitingMachine | Phase::WaitingRestart { .. } | Phase::Done => {}
            }
        }

        let mut final_exits: Vec<(usize, i32)> = Vec::new();
        let grace_deadline = Instant::now() + Duration::from_millis(500);
        while !alive.is_empty() && Instant::now() < grace_deadline {
            let mut idx = 0;
            while idx < alive.len() {
                let (sidx, pid, _pgid) = alive[idx];
                if let Some(code) = reap_nonblock(pid) {
                    final_exits.push((sidx, code));
                    alive.swap_remove(idx);
                } else {
                    idx += 1;
                }
            }
            if !alive.is_empty() {
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        for (sidx, pid, pgid) in alive {
            unsafe { libc::kill(-pgid, libc::SIGKILL) };
            let code = reap_blocking(pid);
            final_exits.push((sidx, code));
        }

        let changed = shared.finalize_shutdown(|infos| {
            let mut emitted = Vec::new();
            for (sidx, code) in &final_exits {
                if let Some(info) = infos.get_mut(*sidx) {
                    info.pid = None;
                    info.ready = false;
                    info.last_exit_code = Some(*code);
                    info.state = if *code == 0 || *code == 128 + libc::SIGTERM || *code == 128 + libc::SIGKILL {
                        ServiceState::Exited
                    } else {
                        ServiceState::Failed
                    };
                    emitted.push(info.clone());
                }
            }
            for info in infos.iter_mut() {
                if matches!(info.state, ServiceState::Starting | ServiceState::Restarting) {
                    info.pid = None;
                    info.ready = false;
                    info.state = ServiceState::Exited;
                    emitted.push(info.clone());
                }
            }
            emitted
        });
        for info in changed {
            emit_svc_event(&event_bus, &info);
        }
    }

    fn handle_child_exit(
        svc: &mut TrackedService,
        code: i32,
        now: Instant,
        shared: &ServiceSharedState,
        event_bus: &EventBus,
    ) {
        let should_restart = match svc.spec.restart {
            RestartPolicy::Never => false,
            RestartPolicy::OnFailure => code != 0,
            RestartPolicy::Always => true,
        };
        if should_restart {
            svc.phase = Phase::WaitingRestart {
                at: now + Duration::from_nanos(svc.spec.restart_delay_ns),
            };
            update_and_emit(shared, event_bus, svc.idx, |info| {
                info.state = ServiceState::Restarting;
                info.ready = false;
                info.pid = None;
                info.last_exit_code = Some(code);
            });
        } else {
            svc.ever_launched = true;
            svc.phase = Phase::Done;
            let st = if code == 0 {
                ServiceState::Exited
            } else {
                ServiceState::Failed
            };
            update_and_emit(shared, event_bus, svc.idx, |info| {
                info.state = st;
                info.ready = false;
                info.pid = None;
                info.last_exit_code = Some(code);
            });
        }
    }

    enum LaunchOutcome {
        Attached {
            pid: i32,
            pgid: i32,
            epoch: u64,
            netns_dev: u64,
            netns_ino: u64,
            sup_sock: OwnedFd,
        },
        Transient(String),
    }

    #[allow(clippy::too_many_arguments)]
    fn launch_service(
        svc: &TrackedService,
        expected_epoch: u64,
        run_id: &str,
        services_dir_fd: i32,
        exe: &Path,
        orig_cwd: Option<&str>,
        req_tx: &Sender<CtrlMsg>,
        ctrl_efd: i32,
    ) -> Res<LaunchOutcome> {
        let log_fd = open_service_log_fd(services_dir_fd, &svc.spec.name, &svc.log_path)?;
        let log_dup = {
            let d = unsafe { libc::fcntl(log_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
            if d < 0 {
                return Err(format!("dup log fd: {}", io_err(&std::io::Error::last_os_error())));
            }
            unsafe { OwnedFd::from_raw_fd(d) }
        };

        let mut pair = [-1i32; 2];
        if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, pair.as_mut_ptr()) } != 0 {
            return Err(format!("socketpair: {}", io_err(&std::io::Error::last_os_error())));
        }
        let sup_sock = unsafe { OwnedFd::from_raw_fd(pair[0]) };
        let helper_sock = unsafe { OwnedFd::from_raw_fd(pair[1]) };
        let helper_fd = helper_sock.as_raw_fd();

        let mut cmd = Command::new(exe);
        cmd.arg("__service-exec")
            .arg("--fd")
            .arg(helper_fd.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_fd))
            .stderr(Stdio::from(log_dup));

        unsafe {
            cmd.pre_exec(move || {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let mut mask: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut mask);
                libc::pthread_sigmask(libc::SIG_SETMASK, &mask, std::ptr::null_mut());
                libc::signal(libc::SIGINT, libc::SIG_DFL);
                libc::signal(libc::SIGTERM, libc::SIG_DFL);
                libc::signal(libc::SIGPIPE, libc::SIG_DFL);
                let fl = libc::fcntl(helper_fd, libc::F_GETFD);
                if fl < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::fcntl(helper_fd, libc::F_SETFD, fl & !libc::FD_CLOEXEC) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let child = cmd.spawn().map_err(|e| format!("spawn __service-exec: {e}"))?;
        let pid = child.id() as i32;
        let pgid = pid;
        drop(helper_sock);

        let (rsp_tx, rsp_rx): (SyncSender<Result<ServiceAttachOk, ServiceAttachErr>>, _) = sync_channel(1);
        if req_tx
            .send(CtrlMsg::ServiceAttach {
                machine_id: svc.spec.machine_id,
                run_id: run_id.to_string(),
                expected_epoch: Some(expected_epoch),
                pid,
                rsp_tx,
            })
            .is_err()
        {
            drop(sup_sock);
            let _ = reap_blocking(pid);
            return Ok(LaunchOutcome::Transient("engine shutting down".into()));
        }
        if write_all(ctrl_efd, &1u64.to_ne_bytes()).is_err() {
            drop(sup_sock);
            let _ = reap_blocking(pid);
            return Ok(LaunchOutcome::Transient("cannot wake engine".into()));
        }

        let attach_res = match rsp_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(r) => r,
            Err(_) => {
                drop(sup_sock);
                unsafe { libc::kill(-pgid, libc::SIGKILL) };
                let _ = reap_blocking(pid);
                return Ok(LaunchOutcome::Transient("service_attach timed out".into()));
            }
        };

        let att = match attach_res {
            Ok(a) => a,
            Err(ServiceAttachErr::Transient(msg)) => {
                drop(sup_sock);
                let _ = reap_blocking(pid);
                return Ok(LaunchOutcome::Transient(msg));
            }
            Err(ServiceAttachErr::Permanent(msg)) => {
                drop(sup_sock);
                let _ = reap_blocking(pid);
                return Err(msg);
            }
        };

        let payload = ServiceExecPayload {
            hosts_path: att.hosts_path,
            resolv_path: att.resolv_path,
            private_tmp_path: att.private_tmp_path,
            private_run_path: att.private_run_path,
            orig_cwd: orig_cwd.map(str::to_string),
            workdir: svc.spec.workdir.clone(),
            cmd: svc.spec.cmd.clone(),
            env: svc.spec.env.clone(),
            service_name: svc.spec.name.clone(),
        };

        if let Err(e) = send_launch_frame(
            sup_sock.as_raw_fd(),
            &payload,
            att.net_fd.as_raw_fd(),
            att.uts_fd.as_raw_fd(),
        ) {
            drop(sup_sock);
            unsafe { libc::kill(-pgid, libc::SIGKILL) };
            let _ = reap_blocking(pid);
            return Err(e);
        }

        Ok(LaunchOutcome::Attached {
            pid,
            pgid,
            epoch: att.machine_epoch,
            netns_dev: att.netns_dev,
            netns_ino: att.netns_ino,
            sup_sock,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn proc_net_tcp_parses_ipv4_and_ipv6_listen_sockets() {
        let tcp4 = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 00000000 100 0 0 10 0
   1: 0100007F:0CEA 00000000:0000 01 00000000:00000000 00:00000000 00000000  1000        0 12346
   bad line here
   2: ZZZZZZZZ:1F90 00000000:0000 0A 00000000:00000000
";
        assert!(proc_net_tcp_has_listen_port(tcp4, 8080)); // 0x1F90 == 8080
        assert!(!proc_net_tcp_has_listen_port(tcp4, 3306)); // 0x0CEA is state 01, not 0A
        assert!(!proc_net_tcp_has_listen_port(tcp4, 0));

        let tcp6 = "\
  sl  local_address                         remote_address                        st
   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00:00
";
        assert!(proc_net_tcp_has_listen_port(tcp6, 443)); // 0x01BB == 443
        assert!(!proc_net_tcp_has_listen_port(tcp6, 80));
    }

    #[test]
    fn read_tail_lines_respects_count_and_4mib_cap() {
        let dir = std::env::temp_dir().join(format!("netsim-tail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("svc.log");
        {
            let mut f = File::create(&path).unwrap();
            for i in 1..=200 {
                writeln!(f, "line-{i}").unwrap();
            }
        }
        let mut f = File::open(&path).unwrap();
        let tail5 = read_tail_lines_from_file(&mut f, 5, MAX_TAIL_BYTES).unwrap();
        assert_eq!(
            String::from_utf8(tail5).unwrap(),
            "line-196\nline-197\nline-198\nline-199\nline-200\n"
        );
        let full = read_tail_lines_from_file(&mut f, 0, MAX_TAIL_BYTES).unwrap();
        assert_eq!(String::from_utf8(full).unwrap().lines().count(), 200);

        let big = dir.join("big.log");
        {
            let mut f = File::create(&big).unwrap();
            let data = vec![b'a'; 64 * 1024];
            f.write_all(&data).unwrap();
        }
        let mut bf = File::open(&big).unwrap();
        let capped = read_tail_lines_from_file(&mut bf, 10, 1024).unwrap();
        assert_eq!(capped.len(), 1024);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
