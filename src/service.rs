//! Declarative service state machine, readiness probes (`tcp`, `http`, `exec`), restart
//! policies, log-tail reader, and (on Linux) rootless service supervisor.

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
    #[serde(default)]
    pub use_pidns: bool,
    #[serde(default)]
    pub has_mnt_fd: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InitMsg {
    Exited { exit_code: i32 },
    Error { error: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperInitReply {
    pub init_pid: i32,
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
        let target_nl = if saw_trailing_nl {
            tail_lines.saturating_add(1)
        } else {
            tail_lines
        };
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
        tail_lines.saturating_add(1)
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
        HelperInitReply, InitMsg, MAX_CONCURRENT_LAUNCHES, ServiceExecPayload, ServiceRuntimeInfo,
        ServiceSharedState, ServiceState, proc_net_tcp_has_listen_port,
    };
    use crate::control::{CtrlMsg, enter_private_mounts_and_cwd};
    use crate::events::{EventBus, mono_now};
    use crate::ns::c_path;
    use crate::sim::MachineState;
    use crate::topo::{RestartPolicy, ServiceSpec};
    use crate::{Res, io_err, write_all};

    const SHUTDOWN_GRACE: Duration = Duration::from_millis(500);
    const PIDNS_FORCE_EXTRA: Duration = Duration::from_millis(250);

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
        pub mnt_fd: Option<OwnedFd>,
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
    struct CmsgBuf([u8; 128]);

    fn set_cloexec(fd: i32) -> bool {
        let fl = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        fl >= 0 && unsafe { libc::fcntl(fd, libc::F_SETFD, fl | libc::FD_CLOEXEC) } == 0
    }

    pub(super) fn send_seqpacket(fd: i32, bytes: &[u8], fds: &[i32]) -> Res<()> {
        let mut iov = libc::iovec {
            iov_base: bytes.as_ptr().cast::<std::ffi::c_void>() as *mut std::ffi::c_void,
            iov_len: bytes.len(),
        };
        let mut cbuf = CmsgBuf([0u8; 128]);
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        if !fds.is_empty() {
            let payload_len = std::mem::size_of_val(fds);
            let space = unsafe { libc::CMSG_SPACE(payload_len as _) } as usize;
            assert!(space <= cbuf.0.len());
            msg.msg_control = cbuf.0.as_mut_ptr().cast::<std::ffi::c_void>();
            msg.msg_controllen = space as _;
            unsafe {
                let cmsg = libc::CMSG_FIRSTHDR(&msg);
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = libc::CMSG_LEN(payload_len as _) as _;
                std::ptr::copy_nonoverlapping(
                    fds.as_ptr().cast::<u8>(),
                    libc::CMSG_DATA(cmsg),
                    payload_len,
                );
            }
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
            if n as usize != bytes.len() {
                return Err("short sendmsg".into());
            }
            return Ok(());
        }
    }

    pub(super) enum RecvFrame {
        Data {
            bytes: Vec<u8>,
            fds: Vec<OwnedFd>,
            peer_pid: Option<i32>,
        },
        Eof,
        WouldBlock,
        Err(String),
    }

    pub(super) fn recv_seqpacket(fd: i32, max_len: usize, nonblock: bool) -> RecvFrame {
        let mut buf = vec![0u8; max_len];
        let mut cbuf = CmsgBuf([0u8; 128]);
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast::<std::ffi::c_void>(),
            iov_len: buf.len(),
        };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.0.as_mut_ptr().cast::<std::ffi::c_void>();
        msg.msg_controllen = cbuf.0.len();

        let flags = libc::MSG_CMSG_CLOEXEC | if nonblock { libc::MSG_DONTWAIT } else { 0 };
        let r = loop {
            let n = unsafe { libc::recvmsg(fd, &mut msg, flags) };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                if nonblock && e.raw_os_error() == Some(libc::EAGAIN) {
                    return RecvFrame::WouldBlock;
                }
                return RecvFrame::Err(format!("recvmsg: {}", io_err(&e)));
            }
            break n;
        };
        // Adopt all received SCM_RIGHTS FDs into OwnedFd BEFORE validating EOF or truncation
        // flags so truncated frames never leak descriptors.
        let mut fds = Vec::new();
        let mut peer_pid = None;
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
                } else if (*hc).cmsg_level == libc::SOL_SOCKET
                    && (*hc).cmsg_type == libc::SCM_CREDENTIALS
                {
                    let hdr_len = libc::CMSG_LEN(0) as usize;
                    let data_bytes = ((*hc).cmsg_len as usize).saturating_sub(hdr_len);
                    if data_bytes >= std::mem::size_of::<libc::ucred>() {
                        let mut cred: libc::ucred = std::mem::zeroed();
                        std::ptr::copy_nonoverlapping(
                            libc::CMSG_DATA(hc),
                            (&mut cred as *mut libc::ucred).cast::<u8>(),
                            std::mem::size_of::<libc::ucred>(),
                        );
                        if cred.pid > 0 {
                            peer_pid = Some(cred.pid);
                        }
                    }
                }
                hc = libc::CMSG_NXTHDR(&msg, hc);
            }
        }
        if r == 0 {
            drop(fds);
            return RecvFrame::Eof;
        }
        if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
            drop(fds);
            return RecvFrame::Err("truncated seqpacket message".into());
        }
        buf.truncate(r as usize);
        RecvFrame::Data {
            bytes: buf,
            fds,
            peer_pid,
        }
    }

    fn try_pidfd_open(pid: i32) -> Option<OwnedFd> {
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0 as libc::c_uint) };
        if fd >= 0 {
            let fd = fd as i32;
            let _ = set_cloexec(fd);
            Some(unsafe { OwnedFd::from_raw_fd(fd) })
        } else {
            None
        }
    }

    fn send_sigkill_init(init_pidfd: Option<&OwnedFd>, init_pid: i32) {
        if let Some(pfd) = init_pidfd {
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    pfd.as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0 as libc::c_uint,
                )
            };
            if rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                return;
            }
        }
        if init_pid > 0 {
            unsafe { libc::kill(init_pid, libc::SIGKILL) };
        }
    }

    fn fail_helper(fd: i32, msg: &str) -> ! {
        let txt = format!("ERR:{msg}");
        let _ = send_seqpacket(fd, txt.as_bytes(), &[]);
        unsafe { libc::close(fd) };
        unsafe { libc::_exit(1) };
    }

    fn send_init_msg(ctrl_fd: i32, msg: &InitMsg) {
        if let Ok(bytes) = serde_json::to_vec(msg) {
            let _ = send_seqpacket(ctrl_fd, &bytes, &[]);
        }
    }

    fn reset_signals_for_payload() {
        unsafe {
            let mut mask: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut mask);
            libc::sigprocmask(libc::SIG_SETMASK, &mask, std::ptr::null_mut());
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            libc::signal(libc::SIGTERM, libc::SIG_DFL);
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
            libc::signal(libc::SIGCHLD, libc::SIG_DFL);
        }
    }

    fn apply_env_and_exec(payload: &ServiceExecPayload, err_fd: i32) -> ! {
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
            Err(_) => {
                let _ = send_seqpacket(err_fd, b"ERR:cmd contains NUL byte", &[]);
                unsafe { libc::close(err_fd) };
                unsafe { libc::_exit(127) };
            }
        };
        let mut ptrs: Vec<*const libc::c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
        ptrs.push(std::ptr::null());
        unsafe { libc::execvp(c_args[0].as_ptr(), ptrs.as_ptr()) };
        let msg = format!(
            "ERR:execvp {}: {}",
            payload.cmd[0],
            io_err(&std::io::Error::last_os_error())
        );
        let _ = send_seqpacket(err_fd, msg.as_bytes(), &[]);
        unsafe { libc::close(err_fd) };
        unsafe { libc::_exit(127) };
    }

    fn run_pidns_init(
        payload: ServiceExecPayload,
        mnt_fd: Option<OwnedFd>,
        init_ctrl: OwnedFd,
        pay_cred: OwnedFd,
    ) -> ! {
        let ctrl_fd = init_ctrl.as_raw_fd();
        let cred_fd = pay_cred.as_raw_fd();

        let mount_res = if let Some(mfd) = mnt_fd {
            (|| -> Res<()> {
                crate::control::setns_or_err(mfd.as_raw_fd(), libc::CLONE_NEWNS, "mnt")?;
                drop(mfd);
                if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
                    return Err(format!(
                        "unshare(CLONE_NEWNS): {}",
                        io_err(&std::io::Error::last_os_error())
                    ));
                }
                let root = CString::new("/").unwrap();
                if unsafe {
                    libc::mount(
                        std::ptr::null(),
                        root.as_ptr(),
                        std::ptr::null(),
                        libc::MS_REC | libc::MS_SLAVE,
                        std::ptr::null(),
                    )
                } != 0
                {
                    return Err(format!(
                        "mount(/, MS_SLAVE): {}",
                        io_err(&std::io::Error::last_os_error())
                    ));
                }
                crate::control::mount_procfs()?;
                crate::control::apply_cwd(
                    payload.orig_cwd.as_deref().map(Path::new),
                    payload.workdir.as_deref(),
                )
            })()
        } else {
            enter_private_mounts_and_cwd(
                &payload.hosts_path,
                &payload.resolv_path,
                payload.private_tmp_path.as_deref(),
                payload.private_run_path.as_deref(),
                payload.orig_cwd.as_deref().map(Path::new),
                payload.workdir.as_deref(),
                true,
            )
        };
        if let Err(e) = mount_res {
            send_init_msg(ctrl_fd, &InitMsg::Error { error: e });
            drop(pay_cred);
            drop(init_ctrl);
            unsafe { libc::_exit(1) };
        }

        // Check exclusive supervisor control channel before launching payload (catches setup-time STOP or supervisor death).
        let mut pre_pfd = libc::pollfd {
            fd: ctrl_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let pre_rc = unsafe { libc::poll(&mut pre_pfd, 1, 0) };
        if pre_rc > 0 && (pre_pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
            drop(pay_cred);
            drop(init_ctrl);
            unsafe { libc::_exit(0) };
        }

        // Block SIGCHLD/SIGTERM/SIGINT and route them cleanly through signalfd so PID 1 never misses signals.
        let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&mut mask);
            libc::sigaddset(&mut mask, libc::SIGCHLD);
            libc::sigaddset(&mut mask, libc::SIGTERM);
            libc::sigaddset(&mut mask, libc::SIGINT);
            libc::sigprocmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut());
        }
        let sfd_raw = unsafe { libc::signalfd(-1, &mask, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC) };
        if sfd_raw < 0 {
            let e = format!("signalfd: {}", io_err(&std::io::Error::last_os_error()));
            send_init_msg(ctrl_fd, &InitMsg::Error { error: e });
            drop(pay_cred);
            drop(init_ctrl);
            unsafe { libc::_exit(1) };
        }
        let sig_fd = unsafe { OwnedFd::from_raw_fd(sfd_raw) };

        let pay_pid = unsafe { libc::fork() };
        if pay_pid < 0 {
            let e = format!("fork payload: {}", io_err(&std::io::Error::last_os_error()));
            send_init_msg(ctrl_fd, &InitMsg::Error { error: e });
            drop(pay_cred);
            drop(sig_fd);
            drop(init_ctrl);
            unsafe { libc::_exit(1) };
        }
        if pay_pid == 0 {
            // Payload process (PID 2 in service PID namespace): sole writer of pay_cred.
            drop(init_ctrl);
            drop(sig_fd);
            unsafe { libc::setpgid(0, 0) };
            reset_signals_for_payload();
            // Send ready marker on pay_cred so supervisor receives outer-visible payload PID via SCM_CREDENTIALS.
            if let Err(e) = send_seqpacket(cred_fd, b"R", &[]) {
                let _ = send_seqpacket(cred_fd, format!("ERR:{e}").as_bytes(), &[]);
                unsafe { libc::close(cred_fd) };
                unsafe { libc::_exit(127) };
            }
            // pay_cred is FD_CLOEXEC: successful execvp closes it atomically (EOF confirms launch).
            apply_env_and_exec(&payload, cred_fd);
        }

        // PID 1 init: immediately drop pay_cred so payload is the sole writer.
        drop(pay_cred);

        let mut stopping_deadline: Option<Instant> = None;
        let mut main_exited: Option<i32> = None;
        let mut ctrl_open = true;

        let begin_stop = |stopping_deadline: &mut Option<Instant>| {
            if stopping_deadline.is_none() {
                *stopping_deadline = Some(Instant::now() + SHUTDOWN_GRACE);
                // Signal all processes in this PID namespace except PID 1 (covers payload and any setsid() children once).
                unsafe {
                    libc::kill(-1, libc::SIGTERM);
                }
            }
        };

        let reap_children = |main_exited: &mut Option<i32>| {
            loop {
                let mut st: libc::c_int = 0;
                let rc = unsafe { libc::waitpid(-1, &mut st, libc::__WALL | libc::WNOHANG) };
                if rc < 0 {
                    if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    break;
                }
                if rc == 0 {
                    break;
                }
                if rc == pay_pid && main_exited.is_none() {
                    *main_exited = Some(decode_wait_status(st));
                }
            }
        };

        loop {
            reap_children(&mut main_exited);
            if let Some(code) = main_exited {
                if ctrl_open {
                    send_init_msg(ctrl_fd, &InitMsg::Exited { exit_code: code });
                }
                drop(sig_fd);
                drop(init_ctrl);
                // PID 1 exit triggers kernel SIGKILL of every remaining process in this PID namespace.
                unsafe { libc::_exit(0) };
            }

            let timeout_ms: libc::c_int = match stopping_deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        reap_children(&mut main_exited);
                        if let Some(code) = main_exited {
                            if ctrl_open {
                                send_init_msg(ctrl_fd, &InitMsg::Exited { exit_code: code });
                            }
                        }
                        drop(sig_fd);
                        drop(init_ctrl);
                        unsafe { libc::_exit(0) };
                    }
                    let rem = dl.saturating_duration_since(now).as_millis();
                    (rem.clamp(1, 100)) as libc::c_int
                }
                None => 250,
            };

            let mut pfds = [
                libc::pollfd {
                    fd: if ctrl_open { ctrl_fd } else { -1 },
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: sig_fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];

            let prc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms) };
            if prc < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                begin_stop(&mut stopping_deadline);
                continue;
            }

            if ctrl_open && (pfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                match recv_seqpacket(ctrl_fd, 256, true) {
                    RecvFrame::Data { bytes, .. } => {
                        if bytes == b"STOP" {
                            begin_stop(&mut stopping_deadline);
                        }
                    }
                    RecvFrame::Eof | RecvFrame::Err(_) => {
                        // Exclusive supervisor handle closed (e.g. SIGKILL on netsim up): tear down immediately.
                        ctrl_open = false;
                        begin_stop(&mut stopping_deadline);
                    }
                    RecvFrame::WouldBlock => {
                        if (pfds[0].revents & (libc::POLLHUP | libc::POLLERR)) != 0 {
                            ctrl_open = false;
                            begin_stop(&mut stopping_deadline);
                        }
                    }
                }
            }

            if (pfds[1].revents & libc::POLLIN) != 0 {
                let mut si: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
                loop {
                    let n = unsafe {
                        libc::read(
                            sig_fd.as_raw_fd(),
                            (&mut si as *mut libc::signalfd_siginfo).cast::<std::ffi::c_void>(),
                            std::mem::size_of::<libc::signalfd_siginfo>(),
                        )
                    };
                    if n != std::mem::size_of::<libc::signalfd_siginfo>() as isize {
                        break;
                    }
                    let signo = si.ssi_signo as i32;
                    if signo == libc::SIGTERM || signo == libc::SIGINT {
                        begin_stop(&mut stopping_deadline);
                    }
                }
            }
        }
    }

    pub fn service_exec_helper(fd: i32) -> ! {
        if fd < 0 {
            unsafe { libc::_exit(1) };
        }
        if !set_cloexec(fd) {
            fail_helper(fd, "cannot set FD_CLOEXEC on helper socket");
        }

        let (bytes, mut fds) = match recv_seqpacket(fd, 1024 * 1024, false) {
            RecvFrame::Data { bytes, fds, .. } => (bytes, fds),
            RecvFrame::Eof => {
                unsafe { libc::close(fd) };
                unsafe { libc::_exit(1) };
            }
            RecvFrame::WouldBlock => fail_helper(fd, "unexpected EAGAIN"),
            RecvFrame::Err(e) => fail_helper(fd, &e),
        };

        let payload: ServiceExecPayload = match serde_json::from_slice(&bytes) {
            Ok(p) => p,
            Err(e) => fail_helper(fd, &format!("bad launch payload: {e}")),
        };
        if payload.cmd.is_empty() {
            fail_helper(fd, "empty service command");
        }

        let expected_fds =
            2 + usize::from(payload.has_mnt_fd) + if payload.use_pidns { 2 } else { 0 };
        if fds.len() != expected_fds {
            fail_helper(
                fd,
                &format!("expected {expected_fds} launch fds, got {}", fds.len()),
            );
        }

        let net_fd = fds.remove(0);
        let uts_fd = fds.remove(0);
        let mnt_fd = if payload.has_mnt_fd {
            Some(fds.remove(0))
        } else {
            None
        };

        if unsafe { libc::setns(net_fd.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
            fail_helper(
                fd,
                &format!("setns(net): {}", io_err(&std::io::Error::last_os_error())),
            );
        }
        if unsafe { libc::setns(uts_fd.as_raw_fd(), libc::CLONE_NEWUTS) } != 0 {
            fail_helper(
                fd,
                &format!("setns(uts): {}", io_err(&std::io::Error::last_os_error())),
            );
        }
        drop(net_fd);
        drop(uts_fd);

        if !payload.use_pidns {
            // Direct cgroup v2 path: cgroup.kill provides kernel containment without extra init process.
            let mnt_res = if let Some(mfd) = mnt_fd {
                crate::control::setns_or_err(mfd.as_raw_fd(), libc::CLONE_NEWNS, "mnt")
                    .and_then(|()| {
                        drop(mfd);
                        crate::control::apply_cwd(
                            payload.orig_cwd.as_deref().map(Path::new),
                            payload.workdir.as_deref(),
                        )
                    })
            } else {
                enter_private_mounts_and_cwd(
                    &payload.hosts_path,
                    &payload.resolv_path,
                    payload.private_tmp_path.as_deref(),
                    payload.private_run_path.as_deref(),
                    payload.orig_cwd.as_deref().map(Path::new),
                    payload.workdir.as_deref(),
                    false,
                )
            };
            if let Err(e) = mnt_res {
                fail_helper(fd, &e);
            }
            apply_env_and_exec(&payload, fd);
        }

        // Strict --no-cgroup path: create a dedicated per-service PID namespace + PID 1 init shim.
        let init_ctrl = fds.remove(0);
        let pay_cred = fds.remove(0);

        if unsafe { libc::unshare(libc::CLONE_NEWPID) } != 0 {
            fail_helper(
                fd,
                &format!(
                    "strict --no-cgroup containment failed: unshare(CLONE_NEWPID): {}",
                    io_err(&std::io::Error::last_os_error())
                ),
            );
        }

        let helper_pid = unsafe { libc::getpid() };
        let init_outer_pid = unsafe { libc::fork() };
        if init_outer_pid < 0 {
            fail_helper(
                fd,
                &format!("fork pidns init: {}", io_err(&std::io::Error::last_os_error())),
            );
        }
        if init_outer_pid == 0 {
            unsafe {
                // Ensure PID 1 dies immediately (kernel-killing the whole PID namespace) if the
                // outer helper / netsim engine is terminated with SIGKILL.
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                if libc::getppid() != helper_pid && libc::getppid() != 0 {
                    // Inside a new PID namespace getppid() is 0; if parent already died before prctl,
                    // init_ctrl EOF check in run_pidns_init catches it immediately.
                }
                libc::close(fd);
            }
            run_pidns_init(payload, mnt_fd, init_ctrl, pay_cred);
        }

        // Outer helper process: close child endpoints immediately, hand init handle to supervisor,
        // and block waiting for init to exit (pinning init_outer_pid until fully reaped).
        drop(mnt_fd);
        drop(init_ctrl);
        drop(pay_cred);

        let init_pidfd = try_pidfd_open(init_outer_pid);
        let reply = serde_json::to_vec(&HelperInitReply {
            init_pid: init_outer_pid,
        })
        .unwrap_or_default();
        let reply_fds: Vec<i32> = init_pidfd.iter().map(|f| f.as_raw_fd()).collect();
        let _ = send_seqpacket(fd, &reply, &reply_fds);
        drop(init_pidfd);
        unsafe { libc::close(fd) };

        let mut st: libc::c_int = 0;
        loop {
            let rc = unsafe { libc::waitpid(init_outer_pid, &mut st, 0) };
            if rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }
        unsafe { libc::_exit(0) };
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

        pub fn wait_timeout(&self, dur: Duration) {
            let g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
            if self.shutdown.load(Ordering::Acquire) {
                return;
            }
            let _ = self.cv.wait_timeout(g, dur);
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

    enum Containment {
        Direct {
            wait_pid: i32,
            pgid: i32,
        },
        PidNs {
            wait_pid: i32,
            init_pid: i32,
            init_pidfd: Option<OwnedFd>,
            payload_pid: i32,
            ctrl_sock: OwnedFd,
            reported_exit: Option<i32>,
        },
    }

    impl Containment {
        fn wait_pid(&self) -> i32 {
            match self {
                Containment::Direct { wait_pid, .. } => *wait_pid,
                Containment::PidNs { wait_pid, .. } => *wait_pid,
            }
        }

        fn payload_pid(&self) -> i32 {
            match self {
                Containment::Direct { wait_pid, .. } => *wait_pid,
                Containment::PidNs { payload_pid, .. } => *payload_pid,
            }
        }

        fn send_stop(&self) {
            match self {
                Containment::Direct { pgid, .. } => {
                    unsafe { libc::kill(-*pgid, libc::SIGTERM) };
                }
                Containment::PidNs { ctrl_sock, .. } => {
                    let _ = send_seqpacket(ctrl_sock.as_raw_fd(), b"STOP", &[]);
                }
            }
        }

        fn force_kill(&self) {
            match self {
                Containment::Direct { pgid, .. } => {
                    unsafe { libc::kill(-*pgid, libc::SIGKILL) };
                }
                Containment::PidNs {
                    init_pidfd,
                    init_pid,
                    wait_pid,
                    ..
                } => {
                    if *init_pid > 0 {
                        send_sigkill_init(init_pidfd.as_ref(), *init_pid);
                    } else {
                        unsafe { libc::kill(*wait_pid, libc::SIGKILL) };
                    }
                }
            }
        }
    }

    enum LaunchChannel {
        Direct {
            wait_pid: i32,
            pgid: i32,
            sup_sock: OwnedFd,
            err_buf: Vec<u8>,
        },
        PidNs {
            wait_pid: i32,
            sup_sock: OwnedFd,
            ctrl_sock: OwnedFd,
            cred_sock: OwnedFd,
            init_pid: Option<i32>,
            init_pidfd: Option<OwnedFd>,
            payload_pid: Option<i32>,
            cred_eof: bool,
            early_exit: Option<i32>,
        },
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum StopAfter {
        ApplyPolicy,
        EpochReplaced,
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
            epoch: u64,
            netns_dev: u64,
            netns_ino: u64,
            chan: LaunchChannel,
            deadline: Instant,
        },
        Alive {
            containment: Containment,
            epoch: u64,
            netns_dev: u64,
            netns_ino: u64,
            probe_deadline: Option<Instant>,
            next_probe: Option<Instant>,
        },
        Stopping {
            containment: Containment,
            wait_reaped: bool,
            grace_deadline: Instant,
            force_deadline: Instant,
            force_sent: bool,
            final_exit: Option<i32>,
            after: StopAfter,
        },
        Done,
    }

    struct TrackedService {
        idx: usize,
        spec: ServiceSpec,
        log_path: PathBuf,
        ever_launched: bool,
        has_attempted_launch: bool,
        last_launched_epoch: Option<u64>,
        log_initialized: bool,
        last_transient_err: Option<String>,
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
            return Err(format!(
                "open {}: {}",
                dir.display(),
                io_err(&std::io::Error::last_os_error())
            ));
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

    fn open_service_log_fd(
        services_dir_fd: i32,
        name: &str,
        log_path: &Path,
        truncate: bool,
    ) -> Res<OwnedFd> {
        let fname = format!("{name}.log");
        let c =
            CString::new(fname.as_str()).map_err(|_| format!("invalid service log name {fname}"))?;
        let mut flags =
            libc::O_CREAT | libc::O_APPEND | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        if truncate {
            flags |= libc::O_TRUNC;
        }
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
            return Err(format!(
                "service log must be a regular file: {}",
                log_path.display()
            ));
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn append_service_log(log_path: &Path, line: &str) {
        let _ = std::fs::OpenOptions::new()
            .append(true)
            .open(log_path)
            .and_then(|mut f| std::io::Write::write_all(&mut f, line.as_bytes()));
    }

    fn stat_proc_netns(pid: i32) -> Option<(u64, u64)> {
        if pid <= 0 {
            return None;
        }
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
        if pid <= 0 {
            return false;
        }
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

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ReapStatus {
        Running,
        Exited(i32),
        NoChild,
        Err(i32),
    }

    fn reap_nonblock(pid: i32) -> ReapStatus {
        let mut status: libc::c_int = 0;
        loop {
            let rc = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
            if rc < 0 {
                let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if errno == libc::EINTR {
                    continue;
                }
                return if errno == libc::ECHILD {
                    ReapStatus::NoChild
                } else {
                    ReapStatus::Err(errno)
                };
            }
            if rc == 0 {
                return ReapStatus::Running;
            }
            return ReapStatus::Exited(decode_wait_status(status));
        }
    }

    fn reap_blocking(pid: i32) -> Option<i32> {
        let mut status: libc::c_int = 0;
        loop {
            let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
            if rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return if rc > 0 {
                Some(decode_wait_status(status))
            } else {
                None
            };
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

    fn drain_ctrl_msgs(ctrl_fd: i32) -> (Option<i32>, Option<String>, bool) {
        let mut exit_code = None;
        let mut err_msg = None;
        let mut eof = false;
        loop {
            match recv_seqpacket(ctrl_fd, 4096, true) {
                RecvFrame::Data { bytes, .. } => {
                    if let Ok(msg) = serde_json::from_slice::<InitMsg>(&bytes) {
                        match msg {
                            InitMsg::Exited { exit_code: c } => exit_code = Some(c),
                            InitMsg::Error { error } => err_msg = Some(error),
                        }
                    }
                }
                RecvFrame::Eof => {
                    eof = true;
                    break;
                }
                RecvFrame::WouldBlock => break,
                RecvFrame::Err(_) => {
                    eof = true;
                    break;
                }
            }
        }
        (exit_code, err_msg, eof)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn spawn_service_supervisor(
        specs: Vec<ServiceSpec>,
        run_id: String,
        run_dir: PathBuf,
        orig_cwd: Option<PathBuf>,
        use_pidns: bool,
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
                    use_pidns,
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

        Ok(ServiceSupervisorHandle {
            wake,
            join: Some(jh),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn supervisor_main(
        specs: Vec<ServiceSpec>,
        run_id: String,
        run_dir: PathBuf,
        services_dir_fd: OwnedFd,
        exe: PathBuf,
        orig_cwd_str: Option<String>,
        use_pidns: bool,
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
                    last_launched_epoch: None,
                    log_initialized: false,
                    last_transient_err: None,
                    phase,
                }
            })
            .collect();

        let mut in_flight_launches = 0usize;

        while !wake.is_shutdown() {
            let wake_gen = wake.gen();
            let now = Instant::now();
            let watch_snapshot = watch_rx.borrow_and_update().clone();

            // 1. Poll Launching channels (Direct or PidNs) without blocking the supervisor loop.
            for svc in &mut svcs {
                if wake.is_shutdown() {
                    break;
                }
                let mut transition: Option<Result<(), String>> = None;
                if let Phase::Launching { chan, deadline, .. } = &mut svc.phase {
                    match chan {
                        LaunchChannel::Direct {
                            sup_sock, err_buf, wait_pid, ..
                        } => {
                            let mut got_eof = false;
                            let mut io_err_msg = None;
                            loop {
                                match recv_seqpacket(sup_sock.as_raw_fd(), 4096, true) {
                                    RecvFrame::Data { bytes, .. } => {
                                        if err_buf.len() < 4096 {
                                            let take = (4096 - err_buf.len()).min(bytes.len());
                                            err_buf.extend_from_slice(&bytes[..take]);
                                        }
                                    }
                                    RecvFrame::Eof => {
                                        got_eof = true;
                                        break;
                                    }
                                    RecvFrame::WouldBlock => break,
                                    RecvFrame::Err(e) => {
                                        io_err_msg = Some(e);
                                        break;
                                    }
                                }
                            }
                            if got_eof && err_buf.is_empty() {
                                // Verify helper did not die from a signal before execvp closed sup_sock.
                                match reap_nonblock(*wait_pid) {
                                    ReapStatus::Running => transition = Some(Ok(())),
                                    ReapStatus::Exited(code) => {
                                        transition = Some(Err(format!(
                                            "service helper exited before exec (code {code})"
                                        )));
                                    }
                                    ReapStatus::NoChild | ReapStatus::Err(_) => {
                                        transition =
                                            Some(Err("service helper vanished before exec".into()));
                                    }
                                }
                            } else if !err_buf.is_empty()
                                && (got_eof || err_buf.starts_with(b"ERR:"))
                            {
                                transition =
                                    Some(Err(String::from_utf8_lossy(err_buf).to_string()));
                            } else if let Some(emsg) = io_err_msg {
                                transition = Some(Err(emsg));
                            } else if now >= *deadline {
                                transition = Some(Err("launch timed out".into()));
                            }
                        }
                        LaunchChannel::PidNs {
                            sup_sock,
                            ctrl_sock,
                            cred_sock,
                            init_pid,
                            init_pidfd,
                            payload_pid,
                            cred_eof,
                            early_exit,
                            ..
                        } => {
                            let mut launch_err: Option<String> = None;

                            // 1a. Poll helper reply socket for init_pid + optional init_pidfd (or ERR:...).
                            if init_pid.is_none() {
                                match recv_seqpacket(sup_sock.as_raw_fd(), 4096, true) {
                                    RecvFrame::Data { bytes, mut fds, .. } => {
                                        if bytes.starts_with(b"ERR:") {
                                            launch_err =
                                                Some(String::from_utf8_lossy(&bytes).to_string());
                                        } else if let Ok(r) =
                                            serde_json::from_slice::<HelperInitReply>(&bytes)
                                        {
                                            *init_pid = Some(r.init_pid);
                                            if !fds.is_empty() {
                                                *init_pidfd = Some(fds.remove(0));
                                            }
                                        } else {
                                            launch_err =
                                                Some("invalid helper init reply".into());
                                        }
                                    }
                                    RecvFrame::Eof => {
                                        launch_err =
                                            Some("helper exited before starting pidns init".into());
                                    }
                                    RecvFrame::WouldBlock => {}
                                    RecvFrame::Err(e) => launch_err = Some(e),
                                }
                            }

                            // 1b. Poll init control socket for setup errors or fast payload exit.
                            if launch_err.is_none() {
                                let (ec, em, ctrl_eof) = drain_ctrl_msgs(ctrl_sock.as_raw_fd());
                                if let Some(e) = em {
                                    launch_err = Some(e);
                                }
                                if let Some(c) = ec {
                                    *early_exit = Some(c);
                                }
                                if ctrl_eof && early_exit.is_none() && payload_pid.is_none() {
                                    launch_err = Some("pidns init closed control socket unexpectedly".into());
                                }
                            }

                            // 1c. Poll payload credential/exec socket for b"R" + SCM_CREDENTIALS then EOF.
                            if launch_err.is_none() && !*cred_eof {
                                loop {
                                    match recv_seqpacket(cred_sock.as_raw_fd(), 4096, true) {
                                        RecvFrame::Data {
                                            bytes, peer_pid, ..
                                        } => {
                                            if bytes == b"R" {
                                                if let Some(pp) = peer_pid {
                                                    *payload_pid = Some(pp);
                                                } else {
                                                    launch_err = Some(
                                                        "missing SCM_CREDENTIALS payload PID".into(),
                                                    );
                                                    break;
                                                }
                                            } else if bytes.starts_with(b"ERR:") {
                                                launch_err = Some(
                                                    String::from_utf8_lossy(&bytes).to_string(),
                                                );
                                                break;
                                            } else {
                                                launch_err =
                                                    Some("unexpected payload handshake frame".into());
                                                break;
                                            }
                                        }
                                        RecvFrame::Eof => {
                                            *cred_eof = true;
                                            if payload_pid.is_none() {
                                                launch_err = Some(
                                                    "payload closed handshake before exec".into(),
                                                );
                                            }
                                            break;
                                        }
                                        RecvFrame::WouldBlock => break,
                                        RecvFrame::Err(e) => {
                                            launch_err = Some(e);
                                            break;
                                        }
                                    }
                                }
                            }

                            if let Some(err) = launch_err {
                                transition = Some(Err(err));
                            } else if init_pid.is_some() && payload_pid.is_some() && *cred_eof {
                                transition = Some(Ok(()));
                            } else if now >= *deadline {
                                transition = Some(Err("launch timed out".into()));
                            }
                        }
                    }
                }

                if let Some(res) = transition {
                    in_flight_launches = in_flight_launches.saturating_sub(1);
                    let old_phase = std::mem::replace(&mut svc.phase, Phase::Done);
                    let Phase::Launching {
                        epoch,
                        netns_dev,
                        netns_ino,
                        chan,
                        ..
                    } = old_phase
                    else {
                        unreachable!();
                    };

                    match res {
                        Ok(()) => {
                            let containment = match chan {
                                LaunchChannel::Direct { wait_pid, pgid, .. } => {
                                    Containment::Direct { wait_pid, pgid }
                                }
                                LaunchChannel::PidNs {
                                    wait_pid,
                                    ctrl_sock,
                                    init_pid,
                                    init_pidfd,
                                    payload_pid,
                                    early_exit,
                                    ..
                                } => Containment::PidNs {
                                    wait_pid,
                                    init_pid: init_pid.unwrap_or(0),
                                    init_pidfd,
                                    payload_pid: payload_pid.unwrap_or(0),
                                    ctrl_sock,
                                    reported_exit: early_exit,
                                },
                            };
                            let pub_pid = containment.payload_pid();
                            svc.ever_launched = true;
                            svc.has_attempted_launch = true;

                            if svc.spec.ready_tcp.is_some() {
                                let dl = now + Duration::from_nanos(svc.spec.ready_timeout_ns);
                                svc.phase = Phase::Alive {
                                    containment,
                                    epoch,
                                    netns_dev,
                                    netns_ino,
                                    probe_deadline: Some(dl),
                                    next_probe: Some(now),
                                };
                                // Publish outer-visible payload PID (may differ from helper wait_pid in pidns mode).
                                update_and_emit(&shared, &event_bus, svc.idx, |info| {
                                    info.state = ServiceState::Starting;
                                    info.ready = false;
                                    info.pid = (pub_pid > 0).then_some(pub_pid as u32);
                                });
                            } else {
                                svc.phase = Phase::Alive {
                                    containment,
                                    epoch,
                                    netns_dev,
                                    netns_ino,
                                    probe_deadline: None,
                                    next_probe: None,
                                };
                                update_and_emit(&shared, &event_bus, svc.idx, |info| {
                                    info.state = ServiceState::Running;
                                    info.ready = true;
                                    info.pid = (pub_pid > 0).then_some(pub_pid as u32);
                                });
                            }
                        }
                        Err(msg) => {
                            append_service_log(
                                &svc.log_path,
                                &format!("netsim service launch error: {msg}\n"),
                            );
                            svc.has_attempted_launch = true;
                            let containment = match chan {
                                LaunchChannel::Direct { wait_pid, pgid, .. } => {
                                    Containment::Direct { wait_pid, pgid }
                                }
                                LaunchChannel::PidNs {
                                    wait_pid,
                                    ctrl_sock,
                                    init_pid,
                                    init_pidfd,
                                    payload_pid,
                                    early_exit,
                                    ..
                                } => Containment::PidNs {
                                    wait_pid,
                                    init_pid: init_pid.unwrap_or(0),
                                    init_pidfd,
                                    payload_pid: payload_pid.unwrap_or(0),
                                    ctrl_sock,
                                    reported_exit: early_exit,
                                },
                            };
                            containment.send_stop();
                            let gd = now + SHUTDOWN_GRACE;
                            svc.phase = Phase::Stopping {
                                containment,
                                wait_reaped: false,
                                grace_deadline: gd,
                                force_deadline: gd + PIDNS_FORCE_EXTRA,
                                force_sent: false,
                                final_exit: Some(1),
                                after: StopAfter::ApplyPolicy,
                            };
                        }
                    }
                }
            }

            // 2. Poll Alive services for payload exit, init disconnect, or stale machine epoch.
            for svc in &mut svcs {
                if wake.is_shutdown() {
                    break;
                }
                let mid = svc.spec.machine_id;
                let watch_info = watch_snapshot.get(mid);

                let mut stop_reason: Option<(Option<i32>, bool, StopAfter)> = None;
                if let Phase::Alive {
                    containment, epoch, ..
                } = &mut svc.phase
                {
                    if watch_info.is_some_and(|w| w.epoch != *epoch) {
                        stop_reason = Some((None, false, StopAfter::EpochReplaced));
                    } else {
                        match containment {
                            Containment::Direct { wait_pid, .. } => match reap_nonblock(*wait_pid) {
                                ReapStatus::Running => {}
                                ReapStatus::Exited(code) => {
                                    stop_reason = Some((Some(code), true, StopAfter::ApplyPolicy));
                                }
                                ReapStatus::NoChild | ReapStatus::Err(_) => {
                                    stop_reason = Some((None, true, StopAfter::ApplyPolicy));
                                }
                            },
                            Containment::PidNs {
                                wait_pid,
                                ctrl_sock,
                                reported_exit,
                                ..
                            } => {
                                let (ec, _em, _eof) = drain_ctrl_msgs(ctrl_sock.as_raw_fd());
                                if let Some(c) = ec {
                                    *reported_exit = Some(c);
                                }
                                if let Some(code) = *reported_exit {
                                    // Main payload exited: clear pid/ready immediately and wait for PID 1 teardown to finish.
                                    let wr = matches!(
                                        reap_nonblock(*wait_pid),
                                        ReapStatus::Exited(_) | ReapStatus::NoChild
                                    );
                                    stop_reason = Some((Some(code), wr, StopAfter::ApplyPolicy));
                                } else {
                                    match reap_nonblock(*wait_pid) {
                                        ReapStatus::Running => {}
                                        ReapStatus::Exited(_)
                                        | ReapStatus::NoChild
                                        | ReapStatus::Err(_) => {
                                            // Drain one last time in case exited msg raced with exit.
                                            let (ec2, _, _) =
                                                drain_ctrl_msgs(ctrl_sock.as_raw_fd());
                                            let final_ec = ec2.or(*reported_exit);
                                            stop_reason =
                                                Some((final_ec, true, StopAfter::ApplyPolicy));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                if let Some((exit_code, wait_reaped, after)) = stop_reason {
                    let old_phase = std::mem::replace(&mut svc.phase, Phase::Done);
                    let Phase::Alive { containment, .. } = old_phase else {
                        unreachable!();
                    };
                    svc.has_attempted_launch = true;

                    // Clear pid and ready immediately on main exit / epoch stop so status never looks live during cleanup.
                    if after == StopAfter::EpochReplaced {
                        containment.send_stop();
                    } else if let Containment::Direct { pgid, .. } = &containment {
                        // Even after leader exits in Direct mode, signal any remaining process-group children cleanly.
                        unsafe { libc::kill(-*pgid, libc::SIGTERM) };
                    }
                    let gd = now + SHUTDOWN_GRACE;
                    let fd = match containment {
                        Containment::Direct { .. } => gd,
                        Containment::PidNs { .. } => gd + PIDNS_FORCE_EXTRA,
                    };
                    let direct_done = matches!(containment, Containment::Direct { .. })
                        && wait_reaped
                        && after == StopAfter::ApplyPolicy;
                    if (matches!(containment, Containment::PidNs { .. }) && wait_reaped)
                        || direct_done
                    {
                        if let Containment::Direct { pgid, .. } = &containment {
                            unsafe { libc::kill(-*pgid, libc::SIGKILL) };
                        }
                        finish_stopped_service(svc, exit_code, after, now, &shared, &event_bus);
                    } else {
                        update_and_emit(&shared, &event_bus, svc.idx, |info| {
                            info.pid = None;
                            info.ready = false;
                            if exit_code.is_some() {
                                info.last_exit_code = exit_code;
                            }
                        });
                        svc.phase = Phase::Stopping {
                            containment,
                            wait_reaped,
                            grace_deadline: gd,
                            force_deadline: fd,
                            force_sent: false,
                            final_exit: exit_code,
                            after,
                        };
                    }
                }
            }

            // 2b. Advance asynchronous Stopping services (never blocks supervisor loop).
            for svc in &mut svcs {
                if wake.is_shutdown() {
                    break;
                }
                let mut done_stop: Option<(Option<i32>, StopAfter)> = None;
                if let Phase::Stopping {
                    containment,
                    wait_reaped,
                    grace_deadline,
                    force_deadline,
                    force_sent,
                    final_exit,
                    after,
                } = &mut svc.phase
                {
                    if let Containment::PidNs {
                        ctrl_sock,
                        reported_exit,
                        ..
                    } = containment
                    {
                        let (ec, _, _) = drain_ctrl_msgs(ctrl_sock.as_raw_fd());
                        if let Some(c) = ec {
                            *reported_exit = Some(c);
                            if final_exit.is_none() {
                                *final_exit = Some(c);
                            }
                        }
                    }

                    if !*wait_reaped {
                        match reap_nonblock(containment.wait_pid()) {
                            ReapStatus::Running => {}
                            ReapStatus::Exited(code) => {
                                *wait_reaped = true;
                                if matches!(containment, Containment::Direct { .. })
                                    && final_exit.is_none()
                                {
                                    *final_exit = Some(code);
                                }
                            }
                            ReapStatus::NoChild | ReapStatus::Err(_) => {
                                *wait_reaped = true;
                            }
                        }
                    }

                    let kill_at = match containment {
                        Containment::Direct { .. } => *grace_deadline,
                        Containment::PidNs { .. } => *force_deadline,
                    };
                    if !*force_sent && now >= kill_at {
                        // In Direct mode, send SIGKILL to -pgid even if leader was already reaped (kills surviving group children).
                        containment.force_kill();
                        *force_sent = true;
                    }

                    let cleaned = match containment {
                        Containment::Direct { .. } => {
                            *wait_reaped && (*force_sent || now >= *grace_deadline)
                        }
                        Containment::PidNs { .. } => *wait_reaped,
                    };
                    if cleaned {
                        if let Containment::Direct { pgid, .. } = containment {
                            if !*force_sent {
                                unsafe { libc::kill(-*pgid, libc::SIGKILL) };
                            }
                        }
                        done_stop = Some((*final_exit, *after));
                    }
                }

                if let Some((exit_code, after)) = done_stop {
                    finish_stopped_service(svc, exit_code, after, now, &shared, &event_bus);
                }
            }

            // 3. Probe ready_tcp for Alive services.
            for svc in &mut svcs {
                if wake.is_shutdown() {
                    break;
                }
                let Some(port) = svc.spec.ready_tcp else {
                    continue;
                };
                let mid = svc.spec.machine_id;
                let watch_info = watch_snapshot.get(mid);
                if let Phase::Alive {
                    ref containment,
                    epoch,
                    netns_dev,
                    netns_ino,
                    ref mut probe_deadline,
                    ref mut next_probe,
                } = svc.phase
                {
                    let Some(np) = *next_probe else { continue };
                    if now < np {
                        continue;
                    }
                    let same_gen = watch_info
                        .is_some_and(|w| w.epoch == epoch && w.state == MachineState::Running);
                    if !same_gen {
                        *next_probe = Some(now + Duration::from_millis(50));
                        continue;
                    }
                    let probe_pid = containment.payload_pid();
                    let ns_ok = stat_proc_netns(probe_pid) == Some((netns_dev, netns_ino));
                    if ns_ok && check_tcp_listen(probe_pid, port) {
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
                        let is_unready = shared
                            .snapshot()
                            .get(svc.idx)
                            .is_some_and(|i| i.state == ServiceState::Unready);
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
                if matches!(svc.phase, Phase::Done) {
                    if let Some(w) = watch_snapshot.get(svc.spec.machine_id) {
                        if w.state == MachineState::Running
                            && svc.last_launched_epoch.is_some_and(|e| w.epoch > e)
                        {
                            // Machine rebooted into a new epoch after crash/restart: start service fresh.
                            svc.ever_launched = false;
                            svc.phase = Phase::WaitingMachine;
                        }
                    }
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
                let Some(w) = watch_snapshot.get(svc.spec.machine_id) else {
                    continue;
                };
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
                    use_pidns,
                    &req_tx,
                    ctrl_efd,
                ) {
                    Ok(LaunchOutcome::Attached {
                        epoch,
                        netns_dev,
                        netns_ino,
                        chan,
                    }) => {
                        in_flight_launches += 1;
                        let is_restart = svc.has_attempted_launch;
                        svc.last_launched_epoch = Some(epoch);
                        svc.last_transient_err = None;
                        let init_pub_pid = match &chan {
                            LaunchChannel::Direct { wait_pid, .. } => Some(*wait_pid as u32),
                            LaunchChannel::PidNs { .. } => None,
                        };
                        svc.phase = Phase::Launching {
                            epoch,
                            netns_dev,
                            netns_ino,
                            chan,
                            deadline: Instant::now() + Duration::from_secs(10),
                        };
                        update_and_emit(&shared, &event_bus, svc.idx, |info| {
                            if is_restart {
                                info.restarts += 1;
                            }
                            info.state = ServiceState::Starting;
                            info.ready = false;
                            info.pid = init_pub_pid;
                        });
                    }
                    Ok(LaunchOutcome::Transient(reason)) => {
                        if svc.last_transient_err.as_deref() != Some(reason.as_str()) {
                            append_service_log(
                                &svc.log_path,
                                &format!("netsim service launch deferred: {reason}\n"),
                            );
                            svc.last_transient_err = Some(reason);
                        }
                        let delay = Duration::from_nanos(svc.spec.restart_delay_ns);
                        svc.phase = Phase::WaitingRestart {
                            at: Instant::now() + delay,
                        };
                    }
                    Err(e) => {
                        append_service_log(&svc.log_path, &format!("netsim service error: {e}\n"));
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
                    Phase::Launching { .. } | Phase::Stopping { .. } => {
                        Some(now2 + Duration::from_millis(5))
                    }
                    Phase::Alive {
                        next_probe: Some(np),
                        ..
                    } => Some(np),
                    _ => None,
                };
                if let Some(t) = t {
                    next_wake = Some(next_wake.map_or(t, |cur| cur.min(t)));
                }
            }
            let wait_dur = match next_wake {
                Some(t) => t
                    .saturating_duration_since(now2)
                    .min(Duration::from_millis(100)),
                None => Duration::from_millis(100),
            };
            if !wait_dur.is_zero() {
                let g = wake.mu.lock().unwrap_or_else(|e| e.into_inner());
                if !wake.is_shutdown() && *g == wake_gen {
                    let _ = wake.cv.wait_timeout(g, wait_dur);
                }
            }
        }

        // Shutdown sequence: one shared monotonic grace deadline across ALL services.
        // Preserves Direct -pgid KILL even after early leader exit, and waits for PidNs init teardown.
        struct ShutdownEntry {
            sidx: usize,
            containment: Containment,
            wait_reaped: bool,
            exit_code: Option<i32>,
        }

        let mut entries: Vec<ShutdownEntry> = Vec::new();
        for svc in &mut svcs {
            let phase = std::mem::replace(&mut svc.phase, Phase::Done);
            match phase {
                Phase::Launching { chan, .. } => {
                    let containment = match chan {
                        LaunchChannel::Direct { wait_pid, pgid, .. } => {
                            Containment::Direct { wait_pid, pgid }
                        }
                        LaunchChannel::PidNs {
                            wait_pid,
                            sup_sock,
                            ctrl_sock,
                            mut init_pid,
                            mut init_pidfd,
                            payload_pid,
                            early_exit,
                            ..
                        } => {
                            if init_pid.is_none() {
                                if let RecvFrame::Data { bytes, mut fds, .. } =
                                    recv_seqpacket(sup_sock.as_raw_fd(), 4096, true)
                                {
                                    if let Ok(r) = serde_json::from_slice::<HelperInitReply>(&bytes) {
                                        init_pid = Some(r.init_pid);
                                        if !fds.is_empty() {
                                            init_pidfd = Some(fds.remove(0));
                                        }
                                    }
                                }
                            }
                            Containment::PidNs {
                                wait_pid,
                                init_pid: init_pid.unwrap_or(0),
                                init_pidfd,
                                payload_pid: payload_pid.unwrap_or(0),
                                ctrl_sock,
                                reported_exit: early_exit,
                            }
                        }
                    };
                    containment.send_stop();
                    entries.push(ShutdownEntry {
                        sidx: svc.idx,
                        containment,
                        wait_reaped: false,
                        exit_code: None,
                    });
                }
                Phase::Alive { containment, .. } => {
                    containment.send_stop();
                    entries.push(ShutdownEntry {
                        sidx: svc.idx,
                        containment,
                        wait_reaped: false,
                        exit_code: None,
                    });
                }
                Phase::Stopping {
                    containment,
                    wait_reaped,
                    final_exit,
                    ..
                } => {
                    containment.send_stop();
                    entries.push(ShutdownEntry {
                        sidx: svc.idx,
                        containment,
                        wait_reaped,
                        exit_code: final_exit,
                    });
                }
                Phase::WaitingStart { .. }
                | Phase::WaitingMachine
                | Phase::WaitingRestart { .. }
                | Phase::Done => {}
            }
        }

        let grace_deadline = Instant::now() + SHUTDOWN_GRACE;
        let force_deadline = grace_deadline + PIDNS_FORCE_EXTRA;
        let mut direct_killed = false;

        loop {
            let now = Instant::now();
            let mut any_unreaped = false;
            for ent in &mut entries {
                if let Containment::PidNs {
                    ctrl_sock,
                    reported_exit,
                    ..
                } = &mut ent.containment
                {
                    let (ec, _, _) = drain_ctrl_msgs(ctrl_sock.as_raw_fd());
                    if let Some(c) = ec {
                        *reported_exit = Some(c);
                        ent.exit_code = Some(c);
                    }
                }
                if !ent.wait_reaped {
                    match reap_nonblock(ent.containment.wait_pid()) {
                        ReapStatus::Running => {
                            any_unreaped = true;
                        }
                        ReapStatus::Exited(code) => {
                            ent.wait_reaped = true;
                            if matches!(ent.containment, Containment::Direct { .. })
                                && ent.exit_code.is_none()
                            {
                                ent.exit_code = Some(code);
                            }
                        }
                        ReapStatus::NoChild | ReapStatus::Err(_) => {
                            ent.wait_reaped = true;
                        }
                    }
                }
            }

            if !direct_killed && now >= grace_deadline {
                // Always SIGKILL every Direct -pgid (even if its leader exited early!).
                for ent in &entries {
                    if matches!(ent.containment, Containment::Direct { .. }) {
                        ent.containment.force_kill();
                    }
                }
                direct_killed = true;
            }

            if !any_unreaped {
                // Ensure any Direct groups whose leaders exited early also receive final SIGKILL.
                if !direct_killed {
                    for ent in &entries {
                        if matches!(ent.containment, Containment::Direct { .. }) {
                            ent.containment.force_kill();
                        }
                    }
                }
                break;
            }

            if now >= force_deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        for ent in &mut entries {
            if !ent.wait_reaped {
                ent.containment.force_kill();
                let code = reap_blocking(ent.containment.wait_pid());
                if matches!(ent.containment, Containment::Direct { .. }) && ent.exit_code.is_none() {
                    ent.exit_code = code;
                }
                ent.wait_reaped = true;
            }
        }

        let changed = shared.finalize_shutdown(|infos| {
            let mut emitted = Vec::new();
            for ent in &entries {
                if let Some(info) = infos.get_mut(ent.sidx) {
                    info.pid = None;
                    info.ready = false;
                    info.last_exit_code = ent.exit_code;
                    info.state = match ent.exit_code {
                        Some(c)
                            if c == 0
                                || c == 128 + libc::SIGTERM
                                || c == 128 + libc::SIGKILL =>
                        {
                            ServiceState::Exited
                        }
                        None => ServiceState::Exited,
                        Some(_) => ServiceState::Failed,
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

    fn finish_stopped_service(
        svc: &mut TrackedService,
        exit_code: Option<i32>,
        after: StopAfter,
        now: Instant,
        shared: &ServiceSharedState,
        event_bus: &EventBus,
    ) {
        let should_restart = match after {
            // Machine crashed/restarted: always bring declared services back on the new boot epoch,
            // even when restart = "never" (which governs unexpected self-exits within the same boot).
            StopAfter::EpochReplaced => {
                svc.ever_launched = false;
                true
            }
            StopAfter::ApplyPolicy => match svc.spec.restart {
                RestartPolicy::Never => false,
                RestartPolicy::OnFailure => exit_code != Some(0),
                RestartPolicy::Always => true,
            },
        };
        if should_restart {
            svc.phase = Phase::WaitingRestart {
                at: now + Duration::from_nanos(svc.spec.restart_delay_ns),
            };
            update_and_emit(shared, event_bus, svc.idx, |info| {
                info.state = ServiceState::Restarting;
                info.ready = false;
                info.pid = None;
                info.last_exit_code = exit_code;
            });
        } else {
            svc.ever_launched = true;
            svc.phase = Phase::Done;
            let st = if exit_code == Some(0) {
                ServiceState::Exited
            } else {
                ServiceState::Failed
            };
            update_and_emit(shared, event_bus, svc.idx, |info| {
                info.state = st;
                info.ready = false;
                info.pid = None;
                info.last_exit_code = exit_code;
            });
        }
    }

    enum LaunchOutcome {
        Attached {
            epoch: u64,
            netns_dev: u64,
            netns_ino: u64,
            chan: LaunchChannel,
        },
        Transient(String),
    }

    fn make_seqpacket_pair() -> Res<(OwnedFd, OwnedFd)> {
        let mut pair = [-1i32; 2];
        if unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                pair.as_mut_ptr(),
            )
        } != 0
        {
            return Err(format!(
                "socketpair: {}",
                io_err(&std::io::Error::last_os_error())
            ));
        }
        Ok(unsafe { (OwnedFd::from_raw_fd(pair[0]), OwnedFd::from_raw_fd(pair[1])) })
    }

    #[allow(clippy::too_many_arguments)]
    fn launch_service(
        svc: &mut TrackedService,
        expected_epoch: u64,
        run_id: &str,
        services_dir_fd: i32,
        exe: &Path,
        orig_cwd: Option<&str>,
        use_pidns: bool,
        req_tx: &Sender<CtrlMsg>,
        ctrl_efd: i32,
    ) -> Res<LaunchOutcome> {
        let truncate = !svc.log_initialized;
        let log_fd = open_service_log_fd(services_dir_fd, &svc.spec.name, &svc.log_path, truncate)?;
        svc.log_initialized = true;
        let log_dup = {
            let d = unsafe { libc::fcntl(log_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
            if d < 0 {
                return Err(format!(
                    "dup log fd: {}",
                    io_err(&std::io::Error::last_os_error())
                ));
            }
            unsafe { OwnedFd::from_raw_fd(d) }
        };

        let (sup_sock, helper_sock) = make_seqpacket_pair()?;
        let helper_fd = helper_sock.as_raw_fd();
        let parent_pid = unsafe { libc::getpid() };

        let mut cmd = Command::new(exe);
        cmd.arg("__service-exec")
            .arg("--fd")
            .arg(helper_fd.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_fd))
            .stderr(Stdio::from(log_dup));

        unsafe {
            cmd.pre_exec(move || {
                // Kill helper immediately if netsim engine/supervisor dies (e.g. SIGKILL).
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                if libc::getppid() != parent_pid {
                    libc::_exit(1);
                }
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let mut mask: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut mask);
                libc::pthread_sigmask(libc::SIG_SETMASK, &mask, std::ptr::null_mut());
                libc::signal(libc::SIGINT, libc::SIG_DFL);
                libc::signal(libc::SIGTERM, libc::SIG_DFL);
                libc::signal(libc::SIGHUP, libc::SIG_DFL);
                libc::signal(libc::SIGQUIT, libc::SIG_DFL);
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

        let child = cmd
            .spawn()
            .map_err(|e| format!("spawn __service-exec: {e}"))?;
        let pid = child.id() as i32;
        let pgid = pid;
        drop(helper_sock);

        let (rsp_tx, rsp_rx): (SyncSender<Result<ServiceAttachOk, ServiceAttachErr>>, _) =
            sync_channel(1);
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

        let has_mnt_fd = att.mnt_fd.is_some();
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
            use_pidns,
            has_mnt_fd,
        };
        let payload_bytes =
            serde_json::to_vec(&payload).map_err(|e| format!("serialize payload: {e}"))?;

        if !use_pidns {
            let mut send_fds = vec![att.net_fd.as_raw_fd(), att.uts_fd.as_raw_fd()];
            if let Some(ref mfd) = att.mnt_fd {
                send_fds.push(mfd.as_raw_fd());
            }
            if let Err(e) = send_seqpacket(sup_sock.as_raw_fd(), &payload_bytes, &send_fds) {
                drop(sup_sock);
                unsafe { libc::kill(-pgid, libc::SIGKILL) };
                let _ = reap_blocking(pid);
                return Err(e);
            }
            Ok(LaunchOutcome::Attached {
                epoch: att.machine_epoch,
                netns_dev: att.netns_dev,
                netns_ino: att.netns_ino,
                chan: LaunchChannel::Direct {
                    wait_pid: pid,
                    pgid,
                    sup_sock,
                    err_buf: Vec::new(),
                },
            })
        } else {
            let (sup_ctrl, init_ctrl) = match make_seqpacket_pair() {
                Ok(p) => p,
                Err(e) => {
                    drop(sup_sock);
                    unsafe { libc::kill(-pgid, libc::SIGKILL) };
                    let _ = reap_blocking(pid);
                    return Err(e);
                }
            };
            let (sup_cred, pay_cred) = match make_seqpacket_pair() {
                Ok(p) => p,
                Err(e) => {
                    drop(init_ctrl);
                    drop(sup_ctrl);
                    drop(sup_sock);
                    unsafe { libc::kill(-pgid, libc::SIGKILL) };
                    let _ = reap_blocking(pid);
                    return Err(e);
                }
            };
            let one: libc::c_int = 1;
            if unsafe {
                libc::setsockopt(
                    sup_cred.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_PASSCRED,
                    (&one as *const libc::c_int).cast::<std::ffi::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            } != 0
            {
                let e = format!(
                    "setsockopt(SO_PASSCRED): {}",
                    io_err(&std::io::Error::last_os_error())
                );
                drop(sup_sock);
                unsafe { libc::kill(-pgid, libc::SIGKILL) };
                let _ = reap_blocking(pid);
                return Err(e);
            }

            let mut send_fds = vec![att.net_fd.as_raw_fd(), att.uts_fd.as_raw_fd()];
            if let Some(ref mfd) = att.mnt_fd {
                send_fds.push(mfd.as_raw_fd());
            }
            send_fds.push(init_ctrl.as_raw_fd());
            send_fds.push(pay_cred.as_raw_fd());
            if let Err(e) = send_seqpacket(sup_sock.as_raw_fd(), &payload_bytes, &send_fds) {
                drop(init_ctrl);
                drop(pay_cred);
                drop(sup_sock);
                unsafe { libc::kill(-pgid, libc::SIGKILL) };
                let _ = reap_blocking(pid);
                return Err(e);
            }
            // Drop child endpoints immediately so supervisor holds sup_ctrl and sup_cred exclusively.
            drop(init_ctrl);
            drop(pay_cred);

            Ok(LaunchOutcome::Attached {
                epoch: att.machine_epoch,
                netns_dev: att.netns_dev,
                netns_ino: att.netns_ino,
                chan: LaunchChannel::PidNs {
                    wait_pid: pid,
                    sup_sock,
                    ctrl_sock: sup_ctrl,
                    cred_sock: sup_cred,
                    init_pid: None,
                    init_pidfd: None,
                    payload_pid: None,
                    cred_eof: false,
                    early_exit: None,
                },
            })
        }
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
   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00:00000000  1000        0 12345 1 00000000 100 0 0 10 0
   1: 0100007F:0CEA 00000000:0000 01 00000000:00000000 00:00000000 00:00000000  1000        0 12346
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

    #[cfg(target_os = "linux")]
    #[test]
    fn recv_frame_closes_fds_on_truncated_message() {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        let mut sv = [-1i32; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                    0,
                    sv.as_mut_ptr(),
                )
            },
            0
        );
        let s0 = unsafe { OwnedFd::from_raw_fd(sv[0]) };
        let s1 = unsafe { OwnedFd::from_raw_fd(sv[1]) };
        let mut p = [-1i32; 2];
        assert_eq!(
            unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) },
            0
        );
        let pr = unsafe { OwnedFd::from_raw_fd(p[0]) };
        let pw = unsafe { OwnedFd::from_raw_fd(p[1]) };
        // Send payload larger than recv_seqpacket's 8-byte buffer alongside the pipe write end.
        linux::send_seqpacket(s0.as_raw_fd(), b"0123456789abcdef", &[pw.as_raw_fd()]).unwrap();
        drop(pw);
        match linux::recv_seqpacket(s1.as_raw_fd(), 8, false) {
            linux::RecvFrame::Err(e) => assert!(e.contains("truncated"), "got: {e}"),
            _ => panic!("expected truncated RecvFrame::Err"),
        }
        // If recv_seqpacket closed the received write end, reading pr immediately observes EOF (0).
        // If it leaked the FD, non-blocking read returns -1 (EAGAIN).
        let mut b = [0u8; 1];
        let n = unsafe { libc::read(pr.as_raw_fd(), b.as_mut_ptr().cast(), 1) };
        assert_eq!(n, 0, "FD leaked on truncated service recv_frame");
    }
}
