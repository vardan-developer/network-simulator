use std::ffi::{CString, OsStr};
use std::io::{Error, ErrorKind, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::FileTypeExt;
use std::path::Path;
use std::sync::mpsc::{Receiver, Sender};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::ns::reexec;
use crate::topo::valid_sim;
use crate::{Res, base_dir, io_err, run_dir_of, write_all};

pub(crate) enum CtrlReq {
    Info,
    Stats { reset: bool },
    ExecBegin { machine: String },
    ExecAttach { machine: String, run_id: String, pid: i32 },
    FaultDown { a: String, b: String, index: Option<usize> },
    FaultLs,
    FaultClear { id: Option<u64> },
}

#[derive(Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case", deny_unknown_fields)]
enum RawCtrlReq {
    Info,
    Stats {
        #[serde(default)]
        reset: bool,
    },
    ExecBegin { machine: String },
    ExecAttach { machine: String, run_id: String },
    FaultDown {
        a: String,
        b: String,
        #[serde(default)]
        index: Option<usize>,
    },
    FaultLs,
    FaultClear {
        #[serde(default)]
        id: Option<u64>,
    },
}

pub(crate) struct CtrlRsp {
    pub line: String,
    pub fds: Vec<OwnedFd>,
}

impl CtrlRsp {
    pub(crate) fn json(v: &Value) -> Self {
        CtrlRsp { line: format!("{}\n", serde_json::to_string(v).unwrap()), fds: Vec::new() }
    }

    pub(crate) fn err(msg: impl Into<String>) -> Self {
        CtrlRsp { line: err_line(&msg.into()), fds: Vec::new() }
    }

    pub(crate) fn fds(v: Value, fds: Vec<OwnedFd>) -> Self {
        CtrlRsp { line: format!("{}\n", serde_json::to_string(&v).unwrap()), fds }
    }
}

const DEADLINE: Duration = Duration::from_secs(2);
const PROBE_TIMEOUT: Duration = Duration::from_millis(300);
const MAX_LINE: usize = 4096;
const MAX_REPLY_BYTES: usize = 32 * 1024 * 1024;

#[repr(C, align(8))]
struct CmsgBuf([u8; 64]);

// ---------------------------------------------------------------- control thread

pub(crate) fn serve(
    listen_fd: i32,
    shutdown_efd: i32,
    ctrl_efd: i32,
    req_tx: Sender<CtrlReq>,
    rsp_rx: Receiver<CtrlRsp>,
) {
    loop {
        let mut pfds = [
            libc::pollfd { fd: listen_fd, events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: shutdown_efd, events: libc::POLLIN, revents: 0 },
        ];
        let n = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
        if n < 0 {
            if Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }
        if pfds[1].revents & libc::POLLIN != 0 {
            break;
        }
        if pfds[0].revents & libc::POLLIN == 0 {
            continue;
        }
        let fd = unsafe {
            libc::accept4(
                listen_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            )
        };
        if fd < 0 {
            continue;
        }
        let client = unsafe { OwnedFd::from_raw_fd(fd) };
        handle_client(client.as_raw_fd(), shutdown_efd, ctrl_efd, &req_tx, &rsp_rx);
    }
    unsafe { libc::close(listen_fd) };
}

fn handle_client(
    fd: i32,
    shutdown_efd: i32,
    ctrl_efd: i32,
    req_tx: &Sender<CtrlReq>,
    rsp_rx: &Receiver<CtrlRsp>,
) {
    let deadline = Instant::now() + DEADLINE;
    let mut pending_machine: Option<String> = None;
    loop {
        let Some(line) = read_line(fd, shutdown_efd, deadline) else { return };
        let raw: RawCtrlReq = match serde_json::from_slice(&line) {
            Ok(v) => v,
            Err(e) => {
                bad(fd, shutdown_efd, deadline, &format!("bad request: {e}"));
                return;
            }
        };
        let req = match raw {
            RawCtrlReq::Info => CtrlReq::Info,
            RawCtrlReq::Stats { reset } => CtrlReq::Stats { reset },
            RawCtrlReq::ExecBegin { machine } => CtrlReq::ExecBegin { machine },
            RawCtrlReq::ExecAttach { machine, run_id } => {
                let Some(expected) = pending_machine.take() else {
                    bad(fd, shutdown_efd, deadline, "exec_attach requires prior exec_begin");
                    return;
                };
                if machine != expected {
                    bad(fd, shutdown_efd, deadline, "exec_attach machine does not match exec_begin");
                    return;
                }
                match peer_pid(fd) {
                    Some(pid) => CtrlReq::ExecAttach { machine, run_id, pid },
                    None => {
                        bad(fd, shutdown_efd, deadline, "SO_PEERCRED failed");
                        return;
                    }
                }
            }
            RawCtrlReq::FaultDown { a, b, index } => CtrlReq::FaultDown { a, b, index },
            RawCtrlReq::FaultLs => CtrlReq::FaultLs,
            RawCtrlReq::FaultClear { id } => CtrlReq::FaultClear { id },
        };
        let begin_machine = match &req {
            CtrlReq::ExecBegin { machine } => Some(machine.clone()),
            _ => None,
        };
        let last = matches!(
            req,
            CtrlReq::ExecAttach { .. }
                | CtrlReq::Stats { .. }
                | CtrlReq::Info
                | CtrlReq::FaultDown { .. }
                | CtrlReq::FaultLs
                | CtrlReq::FaultClear { .. }
        );
        if req_tx.send(req).is_err() {
            bad(fd, shutdown_efd, deadline, "sim is shutting down");
            return;
        }
        if write_all(ctrl_efd, &1u64.to_ne_bytes()).is_err() {
            bad(fd, shutdown_efd, deadline, "cannot wake the engine");
            return;
        }
        let rsp = match rsp_rx.recv() {
            Ok(r) => r,
            Err(_) => {
                bad(fd, shutdown_efd, deadline, "sim is shutting down");
                return;
            }
        };
        if let Some(m) = begin_machine {
            if rsp.line.contains("\"ok\":true") {
                pending_machine = Some(m);
            }
        }
        let ok = write_frame(fd, shutdown_efd, deadline, &rsp.line, &rsp.fds).is_ok();
        if last || !ok {
            return;
        }
    }
}

fn bad(fd: i32, shutdown_efd: i32, deadline: Instant, msg: &str) {
    let _ = write_frame(fd, shutdown_efd, deadline, &err_line(msg), &[]);
}

fn err_line(msg: &str) -> String {
    format!("{}\n", serde_json::to_string(&json!({ "ok": false, "error": msg })).unwrap())
}

fn poll_until(fd: i32, events: i16, shutdown_efd: i32, deadline: Instant) -> bool {
    loop {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else { return false };
        let ms = rem.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
        let mut pfds = [
            libc::pollfd { fd, events, revents: 0 },
            libc::pollfd { fd: shutdown_efd, events: libc::POLLIN, revents: 0 },
        ];
        let n = unsafe { libc::poll(pfds.as_mut_ptr(), 2, ms) };
        if n < 0 {
            if Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return false;
        }
        if n == 0 || pfds[1].revents & libc::POLLIN != 0 {
            return false;
        }
        return pfds[0].revents != 0;
    }
}

fn write_frame(
    fd: i32,
    shutdown_efd: i32,
    deadline: Instant,
    line: &str,
    fds: &[OwnedFd],
) -> std::io::Result<()> {
    let b = line.as_bytes();
    let mut off = 0usize;
    if !fds.is_empty() {
        let raw_fds: Vec<i32> = fds.iter().map(|f| f.as_raw_fd()).collect();
        let data_len = (raw_fds.len() * std::mem::size_of::<i32>()) as u32;
        let mut cbuf = CmsgBuf([0u8; 64]);
        let space = unsafe { libc::CMSG_SPACE(data_len) as usize };
        assert!(space <= cbuf.0.len());
        loop {
            if !poll_until(fd, libc::POLLOUT, shutdown_efd, deadline) {
                return Err(Error::new(ErrorKind::TimedOut, "write deadline/shutdown"));
            }
            let w = unsafe {
                let mut iov = libc::iovec {
                    iov_base: b.as_ptr().cast::<std::ffi::c_void>() as *mut std::ffi::c_void,
                    iov_len: b.len(),
                };
                let mut msg: libc::msghdr = std::mem::zeroed();
                msg.msg_iov = &mut iov;
                msg.msg_iovlen = 1;
                msg.msg_control = cbuf.0.as_mut_ptr().cast::<std::ffi::c_void>();
                msg.msg_controllen = space;
                let hc = libc::CMSG_FIRSTHDR(&msg);
                (*hc).cmsg_level = libc::SOL_SOCKET;
                (*hc).cmsg_type = libc::SCM_RIGHTS;
                (*hc).cmsg_len = libc::CMSG_LEN(data_len) as _;
                std::ptr::copy_nonoverlapping(
                    raw_fds.as_ptr().cast::<u8>(),
                    libc::CMSG_DATA(hc),
                    data_len as usize,
                );
                libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL)
            };
            if w < 0 {
                let e = Error::last_os_error();
                if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock) {
                    continue;
                }
                return Err(e);
            }
            if w == 0 {
                return Err(Error::from(ErrorKind::WriteZero));
            }
            off = w as usize;
            break;
        }
    }
    while off < b.len() {
        if !poll_until(fd, libc::POLLOUT, shutdown_efd, deadline) {
            return Err(Error::new(ErrorKind::TimedOut, "write deadline/shutdown"));
        }
        let n = unsafe {
            libc::send(
                fd,
                b[off..].as_ptr().cast::<std::ffi::c_void>(),
                b.len() - off,
                libc::MSG_NOSIGNAL,
            )
        };
        if n < 0 {
            let e = Error::last_os_error();
            if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock) {
                continue;
            }
            return Err(e);
        }
        if n == 0 {
            return Err(Error::from(ErrorKind::WriteZero));
        }
        off += n as usize;
    }
    Ok(())
}

fn read_line(fd: i32, shutdown_efd: i32, deadline: Instant) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    loop {
        if let Some(p) = buf.iter().position(|&b| b == b'\n') {
            return Some(buf[..p].to_vec());
        }
        if buf.len() >= MAX_LINE {
            return None;
        }
        if !poll_until(fd, libc::POLLIN, shutdown_efd, deadline) {
            return None;
        }
        let mut tmp = [0u8; 1024];
        let cap = (MAX_LINE - buf.len()).min(tmp.len());
        let r = unsafe { libc::read(fd, tmp.as_mut_ptr().cast::<std::ffi::c_void>(), cap) };
        if r < 0 {
            let e = Error::last_os_error();
            if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock) {
                continue;
            }
            return None;
        }
        if r == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..r as usize]);
    }
}

fn peer_pid(fd: i32) -> Option<i32> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut std::ffi::c_void,
            &mut len,
        )
    };
    (rc == 0 && cred.pid > 0).then_some(cred.pid)
}

// ---------------------------------------------------------------- sim discovery & ls (read-only)

struct SimInfo {
    sim: String,
    run_id: String,
    machines: u64,
    switches: u64,
    links: u64,
}

fn poll_fd(fd: i32, events: i16, deadline: Instant) -> bool {
    loop {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else { return false };
        let ms = rem.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
        let mut pfd = libc::pollfd { fd, events, revents: 0 };
        let n = unsafe { libc::poll(&mut pfd, 1, ms) };
        if n < 0 {
            if Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return false;
        }
        return n > 0 && pfd.revents != 0;
    }
}

fn probe_sim(sim_dir: &Path) -> Option<SimInfo> {
    let meta = std::fs::symlink_metadata(sim_dir).ok()?;
    if !meta.file_type().is_dir() {
        return None;
    }
    let sock_path = sim_dir.join("control.sock");
    let smeta = std::fs::symlink_metadata(&sock_path).ok()?;
    if !smeta.file_type().is_socket() {
        return None;
    }
    let path_str = sock_path.to_str()?;
    let p = CString::new(path_str).ok()?;
    if p.as_bytes().len() >= 108 {
        return None;
    }

    let deadline = Instant::now() + PROBE_TIMEOUT;
    let fd = unsafe {
        libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0)
    };
    if fd < 0 {
        return None;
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
    let rc = unsafe {
        libc::connect(
            sock.as_raw_fd(),
            &addr as *const libc::sockaddr_un as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        let e = Error::last_os_error();
        if e.raw_os_error() != Some(libc::EINPROGRESS) && e.kind() != ErrorKind::WouldBlock {
            return None;
        }
        if !poll_fd(sock.as_raw_fd(), libc::POLLOUT, deadline) {
            return None;
        }
        let mut so_err: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let grc = unsafe {
            libc::getsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&mut so_err as *mut libc::c_int).cast(),
                &mut len,
            )
        };
        if grc != 0 || so_err != 0 {
            return None;
        }
    }

    let req = b"{\"cmd\":\"info\"}\n";
    let mut off = 0;
    while off < req.len() {
        if !poll_fd(sock.as_raw_fd(), libc::POLLOUT, deadline) {
            return None;
        }
        let w = unsafe {
            libc::send(
                sock.as_raw_fd(),
                req[off..].as_ptr().cast::<std::ffi::c_void>(),
                req.len() - off,
                libc::MSG_NOSIGNAL,
            )
        };
        if w < 0 {
            let e = Error::last_os_error();
            if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock) {
                continue;
            }
            return None;
        }
        if w == 0 {
            return None;
        }
        off += w as usize;
    }

    let mut buf = Vec::new();
    loop {
        if let Some(nl) = buf.iter().position(|&b| b == b'\n') {
            let v: Value = serde_json::from_slice(&buf[..nl]).ok()?;
            if !v.get("ok").and_then(|o| o.as_bool()).unwrap_or(false) {
                return None;
            }
            return Some(SimInfo {
                sim: v.get("sim")?.as_str()?.to_string(),
                run_id: v.get("run_id")?.as_str()?.to_string(),
                machines: v.get("machines")?.as_u64()?,
                switches: v.get("switches")?.as_u64()?,
                links: v.get("links")?.as_u64()?,
            });
        }
        if buf.len() >= MAX_LINE {
            return None;
        }
        if !poll_fd(sock.as_raw_fd(), libc::POLLIN, deadline) {
            return None;
        }
        let mut tmp = [0u8; 512];
        let r = unsafe { libc::recv(sock.as_raw_fd(), tmp.as_mut_ptr().cast::<std::ffi::c_void>(), tmp.len(), 0) };
        if r < 0 {
            let e = Error::last_os_error();
            if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock) {
                continue;
            }
            return None;
        }
        if r == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..r as usize]);
    }
}

fn discover_live_sims() -> Vec<SimInfo> {
    let base = base_dir();
    let Ok(meta) = std::fs::symlink_metadata(&base) else {
        return Vec::new();
    };
    if !meta.file_type().is_dir() {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(&base) else {
        return Vec::new();
    };
    let mut live = Vec::new();
    for entry in entries.flatten() {
        if let Some(info) = probe_sim(&entry.path()) {
            live.push(info);
        }
    }
    live.sort_by(|a, b| a.sim.cmp(&b.sim));
    live
}

fn resolve_sim(sim: Option<&str>) -> Res<String> {
    if let Some(s) = sim {
        if !valid_sim(s) {
            return Err(format!("--sim must be 1..=32 chars of [A-Za-z0-9._-], got '{s}'"));
        }
        return Ok(s.to_string());
    }
    let live = discover_live_sims();
    if live.iter().any(|s| s.sim == "default") {
        return Ok("default".to_string());
    }
    if live.len() == 1 {
        return Ok(live[0].sim.clone());
    }
    if live.is_empty() {
        return Err("no running sims found (start one with `netsim up` or pass --sim)".into());
    }
    let names: Vec<&str> = live.iter().map(|s| s.sim.as_str()).collect();
    Err(format!("multiple sims running ({}); specify --sim <name>", names.join(", ")))
}

pub(crate) fn ls_client() -> Res<()> {
    let live = discover_live_sims();
    if live.is_empty() {
        println!("no running sims");
    } else {
        for s in live {
            println!(
                "{}\trun_id={}\tmachines={}\tswitches={}\tlinks={}",
                s.sim, s.run_id, s.machines, s.switches, s.links
            );
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- clients

fn connect(sim: &str) -> Res<OwnedFd> {
    let path = format!("{}/control.sock", run_dir_of(sim));
    let p = CString::new(path.clone()).map_err(|_| format!("bad socket path {path}"))?;
    if p.as_bytes().len() >= 108 {
        return Err(format!("socket path {path} is too long"));
    }
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(format!("socket: {}", io_err(&Error::last_os_error())));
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
    let rc = unsafe {
        libc::connect(
            sock.as_raw_fd(),
            &addr as *const libc::sockaddr_un as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        let e = Error::last_os_error();
        return Err(format!("cannot reach {path}: {} (is `netsim up --sim {sim}` running?)", io_err(&e)));
    }
    Ok(sock)
}

fn send_cmd(fd: i32, v: &Value) -> Res<()> {
    write_all(fd, format!("{}\n", serde_json::to_string(v).unwrap()).as_bytes())
        .map_err(|e| format!("write: {e}"))
}

fn read_frame(fd: i32) -> Res<(Value, Vec<OwnedFd>)> {
    let mut fds: Vec<OwnedFd> = Vec::new();
    let mut buf = Vec::new();
    loop {
        let mut tmp = [0u8; 8192];
        let mut cbuf = CmsgBuf([0u8; 64]);
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: tmp.as_mut_ptr().cast::<std::ffi::c_void>(),
            iov_len: tmp.len(),
        };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.0.as_mut_ptr().cast::<std::ffi::c_void>();
        msg.msg_controllen = cbuf.0.len();
        let r = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if r < 0 {
            let e = Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(format!("read: {e}"));
        }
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
                    return Err("unexpected control message".into());
                }
                hc = libc::CMSG_NXTHDR(&msg, hc);
            }
        }
        if msg.msg_flags & libc::MSG_CTRUNC != 0 {
            return Err("truncated control message (MSG_CTRUNC)".into());
        }
        if r == 0 {
            return Err("sim closed the connection".into());
        }
        buf.extend_from_slice(&tmp[..r as usize]);
        if buf.contains(&b'\n') {
            break;
        }
        if buf.len() > MAX_REPLY_BYTES {
            return Err("reply too large".into());
        }
    }
    let nl = buf.iter().position(|&b| b == b'\n').unwrap_or(buf.len());
    let v: Value = serde_json::from_slice(&buf[..nl]).map_err(|e| format!("bad reply: {e}"))?;
    if !v.get("ok").and_then(|o| o.as_bool()).unwrap_or(false) {
        return Err(v.get("error").and_then(|e| e.as_str()).unwrap_or("unknown error").to_string());
    }
    Ok((v, fds))
}

fn run_simple_cmd(sim: Option<&str>, req: &Value) -> Res<Value> {
    let sim = resolve_sim(sim)?;
    let sock = connect(&sim)?;
    send_cmd(sock.as_raw_fd(), req)?;
    let (v, fds) = read_frame(sock.as_raw_fd())?;
    if !fds.is_empty() {
        return Err(format!("unexpected {} fds in reply", fds.len()));
    }
    Ok(v)
}

pub(crate) fn stats_client(sim: Option<&str>, reset: bool) -> Res<()> {
    let v = run_simple_cmd(sim, &json!({ "cmd": "stats", "reset": reset }))?;
    println!("{}", serde_json::to_string_pretty(v.get("stats").unwrap_or(&v)).unwrap());
    Ok(())
}

pub(crate) fn fault_down_client(
    sim: Option<&str>,
    a: &str,
    b: &str,
    index: Option<usize>,
) -> Res<()> {
    let v = run_simple_cmd(sim, &json!({ "cmd": "fault_down", "a": a, "b": b, "index": index }))?;
    println!("{}", serde_json::to_string(&v).unwrap());
    Ok(())
}

pub(crate) fn fault_ls_client(sim: Option<&str>) -> Res<()> {
    let v = run_simple_cmd(sim, &json!({ "cmd": "fault_ls" }))?;
    println!("{}", serde_json::to_string(&v).unwrap());
    Ok(())
}

pub(crate) fn fault_clear_client(sim: Option<&str>, id: Option<u64>) -> Res<()> {
    let v = run_simple_cmd(sim, &json!({ "cmd": "fault_clear", "id": id }))?;
    println!("{}", serde_json::to_string(&v).unwrap());
    Ok(())
}

pub(crate) fn exec_client(sim: Option<&str>, machine: &str, cmd: Vec<String>) -> Res<()> {
    let sim = resolve_sim(sim)?;
    let sock = connect(&sim)?;
    send_cmd(sock.as_raw_fd(), &json!({ "cmd": "exec_begin", "machine": machine }))?;
    let (v, fds1) = read_frame(sock.as_raw_fd())?;
    if !fds1.is_empty() {
        return Err(format!("unexpected {} fds in exec_begin reply", fds1.len()));
    }
    let run_id = v.get("run_id").and_then(|r| r.as_str()).unwrap_or("").to_string();
    let cgroup_dir = v.get("cgroup_dir").and_then(|c| c.as_str()).map(str::to_string);

    if let Some(dir) = cgroup_dir {
        let procs = Path::new(&dir).join("cgroup.procs");
        let moved = std::fs::OpenOptions::new()
            .append(true)
            .open(&procs)
            .and_then(|mut f| f.write_all(format!("{}\n", std::process::id()).as_bytes()));
        if let Err(e) = moved {
            let denied = matches!(e.raw_os_error(), Some(libc::EACCES) | Some(libc::EPERM));
            let already = std::env::var_os("NETSIM_EXEC_SCOPED").map(|v| v == "1").unwrap_or(false);
            drop(sock);
            if !denied || already {
                return Err(format!("{}: {e}", procs.display()));
            }
            std::env::set_var("NETSIM_EXEC_SCOPED", "1");
            let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
            let mut argv: Vec<&OsStr> = vec![
                OsStr::new("systemd-run"),
                OsStr::new("--user"),
                OsStr::new("--scope"),
                OsStr::new("--quiet"),
                OsStr::new("--"),
                exe.as_os_str(),
            ];
            let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
            argv.extend(args.iter().map(std::ffi::OsString::as_os_str));
            reexec(&argv);
        }
    }

    send_cmd(
        sock.as_raw_fd(),
        &json!({ "cmd": "exec_attach", "machine": machine, "run_id": run_id }),
    )?;
    let (v, fds) = read_frame(sock.as_raw_fd())?;
    drop(sock);
    if fds.len() != 3 {
        return Err(format!("expected 3 namespace fds, got {}", fds.len()));
    }
    let hosts = v.get("hosts_path").and_then(|p| p.as_str()).unwrap_or("").to_string();
    let resolv = v.get("resolv_path").and_then(|p| p.as_str()).unwrap_or("").to_string();

    setns_or_err(fds[0].as_raw_fd(), libc::CLONE_NEWUSER, "user")?;
    setns_or_err(fds[1].as_raw_fd(), libc::CLONE_NEWNET, "net")?;
    setns_or_err(fds[2].as_raw_fd(), libc::CLONE_NEWUTS, "uts")?;
    drop(fds);

    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        return Err(format!("unshare(CLONE_NEWNS): {}", io_err(&Error::last_os_error())));
    }
    mount_path(None, "/", libc::MS_REC | libc::MS_PRIVATE)?;
    mount_path(Some(&hosts), "/etc/hosts", libc::MS_BIND)?;
    mount_path(Some(&resolv), "/etc/resolv.conf", libc::MS_BIND)?;

    std::env::remove_var("NETSIM_EXEC_SCOPED");
    let c: Vec<CString> = cmd
        .iter()
        .map(|s| CString::new(s.as_str()).unwrap_or_else(|_| CString::new("").unwrap()))
        .collect();
    let mut ptrs: Vec<*const libc::c_char> = c.iter().map(|s| s.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    unsafe { libc::execvp(c[0].as_ptr(), ptrs.as_ptr()) };
    Err(format!("execvp {}: {}", cmd[0], io_err(&Error::last_os_error())))
}

fn setns_or_err(fd: i32, flags: libc::c_int, what: &str) -> Res<()> {
    let rc = unsafe { libc::setns(fd, flags) };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!("setns({what}): {}", io_err(&Error::last_os_error())))
    }
}

fn mount_path(source: Option<&str>, target: &str, flags: libc::c_ulong) -> Res<()> {
    let s = match source {
        Some(s) => Some(CString::new(s).map_err(|_| format!("bad path {s}"))?),
        None => None,
    };
    let t = CString::new(target).map_err(|_| format!("bad path {target}"))?;
    let rc = unsafe {
        libc::mount(
            s.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
            t.as_ptr(),
            std::ptr::null(),
            flags,
            std::ptr::null_mut(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!(
            "mount({} -> {target}): {}",
            source.unwrap_or("none"),
            io_err(&Error::last_os_error())
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_frame_handles_over_64kib_reply() {
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) }, 0);
        let rfd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let wfd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let payload = "x".repeat(128 * 1024);
        let line = format!("{{\"ok\":true,\"data\":\"{payload}\"}}\n");
        let writer = std::thread::spawn(move || {
            write_all(wfd.as_raw_fd(), line.as_bytes()).unwrap();
        });
        let (v, rec_fds) = read_frame(rfd.as_raw_fd()).unwrap();
        writer.join().unwrap();
        assert!(rec_fds.is_empty());
        assert_eq!(v["data"].as_str().unwrap().len(), 128 * 1024);
    }

    #[test]
    fn raw_ctrl_req_rejects_unknown_fields() {
        assert!(serde_json::from_slice::<RawCtrlReq>(br#"{"cmd":"fault_clear","idd":7}"#).is_err());
        assert!(
            serde_json::from_slice::<RawCtrlReq>(
                br#"{"cmd":"fault_down","a":"x","b":"y","index":"bad"}"#
            )
            .is_err()
        );
        assert!(matches!(
            serde_json::from_slice::<RawCtrlReq>(br#"{"cmd":"fault_clear","id":7}"#).unwrap(),
            RawCtrlReq::FaultClear { id: Some(7) }
        ));
    }
}
