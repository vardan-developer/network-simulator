use std::fmt;
#[cfg(target_os = "linux")]
use std::ffi::CString;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

const NLMSG_HDRLEN: usize = 16;
const NLMSGERR_MIN_LEN: usize = 36;
const RTA_HDRLEN: usize = 4;

#[allow(dead_code)]
const NLMSG_NOOP: u16 = 1;
const NLMSG_ERROR: u16 = 2;
#[allow(dead_code)]
const NLMSG_DONE: u16 = 3;

const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
#[allow(dead_code)]
const NLM_F_CAPPED: u16 = 0x100;
#[allow(dead_code)]
const NLM_F_ACK_TLVS: u16 = 0x200;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;

const RTM_NEWLINK: u16 = 16;
const RTM_NEWADDR: u16 = 20;
const RTM_NEWROUTE: u16 = 24;

const IFLA_MTU: u16 = 4;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;

const RT_TABLE_MAIN: u8 = 254;
const RTPROT_BOOT: u8 = 3;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RTN_UNICAST: u8 = 1;
const RTNH_F_ONLINK: u32 = 0x04;

const IFF_UP: u32 = 0x1;
const AF_UNSPEC: u8 = 0;
const AF_INET_U8: u8 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NetlinkError {
    pub op: &'static str,
    pub errno: Option<i32>,
    pub detail: String,
}

impl fmt::Display for NetlinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.errno {
            Some(e) => write!(f, "{}: {} (errno={e})", self.op, self.detail),
            None => write!(f, "{}: {}", self.op, self.detail),
        }
    }
}

#[inline]
pub(crate) fn nlmsg_align(n: usize) -> Option<usize> {
    n.checked_add(3).map(|v| v & !3)
}

#[inline]
pub(crate) fn rta_align(n: usize) -> Option<usize> {
    n.checked_add(3).map(|v| v & !3)
}

fn push_nlmsghdr(buf: &mut Vec<u8>, msg_type: u16, flags: u16, seq: u32) {
    buf.extend_from_slice(&0u32.to_ne_bytes());
    buf.extend_from_slice(&msg_type.to_ne_bytes());
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes());
}

fn push_rtattr(buf: &mut Vec<u8>, rta_type: u16, payload: &[u8]) {
    let raw_len = RTA_HDRLEN
        .checked_add(payload.len())
        .expect("rtattr length overflow");
    let rta_len = u16::try_from(raw_len).expect("rtattr length exceeds u16::MAX");
    let aligned = rta_align(raw_len).expect("rtattr align overflow");
    buf.extend_from_slice(&rta_len.to_ne_bytes());
    buf.extend_from_slice(&rta_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    buf.resize(buf.len() + (aligned - raw_len), 0);
}

fn patch_nlmsg_len(buf: &mut [u8]) {
    let len = u32::try_from(buf.len()).expect("nlmsg length exceeds u32::MAX");
    buf[0..4].copy_from_slice(&len.to_ne_bytes());
}

/// Build an `RTM_NEWLINK` message bringing `ifindex` up and optionally setting `IFLA_MTU`.
pub(crate) fn encode_link_set_up(seq: u32, ifindex: i32, mtu: Option<u32>) -> Vec<u8> {
    let mut buf = Vec::with_capacity(48);
    push_nlmsghdr(&mut buf, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
    // struct ifinfomsg (16 bytes)
    buf.push(AF_UNSPEC);
    buf.push(0);
    buf.extend_from_slice(&0u16.to_ne_bytes());
    buf.extend_from_slice(&ifindex.to_ne_bytes());
    buf.extend_from_slice(&IFF_UP.to_ne_bytes());
    buf.extend_from_slice(&IFF_UP.to_ne_bytes());
    if let Some(m) = mtu {
        push_rtattr(&mut buf, IFLA_MTU, &m.to_ne_bytes());
    }
    patch_nlmsg_len(&mut buf);
    buf
}

/// Build an `RTM_NEWADDR` message adding an IPv4 address/prefix to `ifindex`.
pub(crate) fn encode_addr_add_v4(seq: u32, ifindex: u32, ip: [u8; 4], prefix: u8) -> Vec<u8> {
    let mut buf = Vec::with_capacity(48);
    push_nlmsghdr(
        &mut buf,
        RTM_NEWADDR,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        seq,
    );
    // struct ifaddrmsg (8 bytes)
    buf.push(AF_INET_U8);
    buf.push(prefix);
    buf.push(0);
    buf.push(RT_SCOPE_UNIVERSE);
    buf.extend_from_slice(&ifindex.to_ne_bytes());
    push_rtattr(&mut buf, IFA_LOCAL, &ip);
    push_rtattr(&mut buf, IFA_ADDRESS, &ip);
    patch_nlmsg_len(&mut buf);
    buf
}

/// Build an `RTM_NEWROUTE` message installing an IPv4 unicast route in `RT_TABLE_MAIN`.
pub(crate) fn encode_route_add_v4(
    seq: u32,
    dst: Option<([u8; 4], u8)>,
    gw: Option<[u8; 4]>,
    onlink: bool,
    oif: u32,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    push_nlmsghdr(
        &mut buf,
        RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        seq,
    );
    // struct rtmsg (12 bytes)
    buf.push(AF_INET_U8);
    buf.push(dst.map_or(0, |(_, p)| p));
    buf.push(0);
    buf.push(0);
    buf.push(RT_TABLE_MAIN);
    buf.push(RTPROT_BOOT);
    buf.push(if gw.is_some() { RT_SCOPE_UNIVERSE } else { RT_SCOPE_LINK });
    buf.push(RTN_UNICAST);
    let rtm_flags = if onlink { RTNH_F_ONLINK } else { 0u32 };
    buf.extend_from_slice(&rtm_flags.to_ne_bytes());
    if let Some((net, p)) = dst {
        if p > 0 {
            push_rtattr(&mut buf, RTA_DST, &net);
        }
    }
    if let Some(g) = gw {
        push_rtattr(&mut buf, RTA_GATEWAY, &g);
    }
    push_rtattr(&mut buf, RTA_OIF, &oif.to_ne_bytes());
    patch_nlmsg_len(&mut buf);
    buf
}

/// Parse one netlink datagram looking for an `NLMSG_ERROR` ACK matching `expected_seq`.
pub(crate) fn parse_nlmsg_ack(buf: &[u8], expected_seq: u32) -> Result<Option<i32>, String> {
    let mut off = 0usize;
    while off < buf.len() {
        let rem = buf.len() - off;
        if rem < NLMSG_HDRLEN {
            return Err(format!("truncated nlmsghdr at offset {off} ({rem} bytes)"));
        }
        let nlmsg_len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
        let nlmsg_type = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
        let outer_seq = u32::from_ne_bytes(buf[off + 8..off + 12].try_into().unwrap());
        if nlmsg_len < NLMSG_HDRLEN {
            return Err(format!("invalid nlmsg_len {nlmsg_len} < {NLMSG_HDRLEN}"));
        }
        let end = off
            .checked_add(nlmsg_len)
            .ok_or_else(|| format!("nlmsg_len {nlmsg_len} overflows offset {off}"))?;
        if end > buf.len() {
            return Err(format!(
                "truncated nlmsg at offset {off}: len {nlmsg_len} exceeds buf len {}",
                buf.len()
            ));
        }
        if nlmsg_type == NLMSG_ERROR {
            if nlmsg_len < NLMSGERR_MIN_LEN {
                return Err(format!(
                    "truncated NLMSG_ERROR len {nlmsg_len} < {NLMSGERR_MIN_LEN}"
                ));
            }
            let err_code = i32::from_ne_bytes(buf[off + 16..off + 20].try_into().unwrap());
            let embedded_seq = u32::from_ne_bytes(buf[off + 28..off + 32].try_into().unwrap());
            if outer_seq == expected_seq {
                if embedded_seq != expected_seq {
                    return Err(format!(
                        "NLMSG_ERROR embedded seq {embedded_seq} != expected {expected_seq}"
                    ));
                }
                return Ok(Some(err_code));
            }
        }
        let aligned = nlmsg_align(nlmsg_len)
            .ok_or_else(|| format!("nlmsg_len {nlmsg_len} alignment overflow"))?;
        off = off
            .checked_add(aligned)
            .ok_or_else(|| format!("nlmsg aligned offset overflow at {off}"))?;
    }
    Ok(None)
}

#[cfg(target_os = "linux")]
pub(crate) struct CancelCtx {
    pub sig_fd: i32,
    pub cancel_fd: i32,
    pub deadline: Instant,
}

#[cfg(target_os = "linux")]
impl CancelCtx {
    pub(crate) fn probe(timeout: Duration) -> Self {
        Self {
            sig_fd: -1,
            cancel_fd: -1,
            deadline: Instant::now() + timeout,
        }
    }
}

#[cfg(target_os = "linux")]
fn check_cancel(ctx: &CancelCtx, op: &'static str) -> Result<(), NetlinkError> {
    if Instant::now() >= ctx.deadline {
        return Err(NetlinkError {
            op,
            errno: Some(libc::ETIMEDOUT),
            detail: "netlink operation timed out".into(),
        });
    }
    if ctx.sig_fd < 0 && ctx.cancel_fd < 0 {
        return Ok(());
    }
    let mut pfds = [libc::pollfd { fd: -1, events: 0, revents: 0 }; 2];
    let mut nfds = 0usize;
    let mut sig_idx = None;
    let mut cancel_idx = None;
    if ctx.sig_fd >= 0 {
        sig_idx = Some(nfds);
        pfds[nfds] = libc::pollfd { fd: ctx.sig_fd, events: libc::POLLIN, revents: 0 };
        nfds += 1;
    }
    if ctx.cancel_fd >= 0 {
        cancel_idx = Some(nfds);
        pfds[nfds] = libc::pollfd { fd: ctx.cancel_fd, events: libc::POLLIN, revents: 0 };
        nfds += 1;
    }
    loop {
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds as libc::nfds_t, 0) };
        if rc < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Ok(());
        }
        if let Some(i) = sig_idx {
            if (pfds[i].revents & libc::POLLIN) != 0 {
                return Err(NetlinkError {
                    op,
                    errno: Some(libc::EINTR),
                    detail: "interrupted during startup".into(),
                });
            }
        }
        if let Some(i) = cancel_idx {
            if (pfds[i].revents & libc::POLLIN) != 0 {
                return Err(NetlinkError {
                    op,
                    errno: Some(libc::ECANCELED),
                    detail: "cancelled by peer setup failure".into(),
                });
            }
        }
        return Ok(());
    }
}

#[cfg(target_os = "linux")]
fn poll_ready(nl_fd: i32, events: i16, ctx: &CancelCtx, op: &'static str) -> Result<(), NetlinkError> {
    let mut pfds = [libc::pollfd { fd: -1, events: 0, revents: 0 }; 3];
    pfds[0] = libc::pollfd { fd: nl_fd, events, revents: 0 };
    let mut nfds = 1usize;
    let mut sig_idx = None;
    let mut cancel_idx = None;
    if ctx.sig_fd >= 0 {
        sig_idx = Some(nfds);
        pfds[nfds] = libc::pollfd { fd: ctx.sig_fd, events: libc::POLLIN, revents: 0 };
        nfds += 1;
    }
    if ctx.cancel_fd >= 0 {
        cancel_idx = Some(nfds);
        pfds[nfds] = libc::pollfd { fd: ctx.cancel_fd, events: libc::POLLIN, revents: 0 };
        nfds += 1;
    }
    loop {
        let Some(rem) = ctx.deadline.checked_duration_since(Instant::now()) else {
            return Err(NetlinkError {
                op,
                errno: Some(libc::ETIMEDOUT),
                detail: "netlink operation timed out".into(),
            });
        };
        if rem.is_zero() {
            return Err(NetlinkError {
                op,
                errno: Some(libc::ETIMEDOUT),
                detail: "netlink operation timed out".into(),
            });
        }
        let ms = rem.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
        for p in &mut pfds[..nfds] {
            p.revents = 0;
        }
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds as libc::nfds_t, ms) };
        if rc < 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(NetlinkError {
                op,
                errno: e.raw_os_error(),
                detail: e.to_string(),
            });
        }
        if let Some(i) = sig_idx {
            if (pfds[i].revents & libc::POLLIN) != 0 {
                return Err(NetlinkError {
                    op,
                    errno: Some(libc::EINTR),
                    detail: "interrupted during startup".into(),
                });
            }
        }
        if let Some(i) = cancel_idx {
            if (pfds[i].revents & libc::POLLIN) != 0 {
                return Err(NetlinkError {
                    op,
                    errno: Some(libc::ECANCELED),
                    detail: "cancelled by peer setup failure".into(),
                });
            }
        }
        if (pfds[0].revents & (events | libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            return Ok(());
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn if_index(name: &str) -> Result<u32, NetlinkError> {
    let cname = CString::new(name).map_err(|_| NetlinkError {
        op: "if_nametoindex",
        errno: Some(libc::EINVAL),
        detail: format!("interface name {name:?} contains NUL byte"),
    })?;
    let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if idx == 0 {
        let e = std::io::Error::last_os_error();
        return Err(NetlinkError {
            op: "if_nametoindex",
            errno: e.raw_os_error(),
            detail: format!("{name}: {e}"),
        });
    }
    Ok(idx)
}

#[cfg(target_os = "linux")]
pub(crate) struct NetlinkSocket {
    fd: OwnedFd,
    next_seq: u32,
}

#[cfg(target_os = "linux")]
impl NetlinkSocket {
    pub(crate) fn open() -> Result<Self, NetlinkError> {
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                libc::NETLINK_ROUTE,
            )
        };
        if raw < 0 {
            let e = std::io::Error::last_os_error();
            return Err(NetlinkError {
                op: "socket(AF_NETLINK)",
                errno: e.raw_os_error(),
                detail: e.to_string(),
            });
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_pid = 0;
        addr.nl_groups = 0;
        let rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            let e = std::io::Error::last_os_error();
            return Err(NetlinkError {
                op: "bind(AF_NETLINK)",
                errno: e.raw_os_error(),
                detail: e.to_string(),
            });
        }
        Ok(Self { fd, next_seq: 1 })
    }

    fn alloc_seq(&mut self) -> u32 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        seq
    }

    fn send_and_ack(
        &mut self,
        op: &'static str,
        msg: &[u8],
        expected_seq: u32,
        ctx: &CancelCtx,
    ) -> Result<(), NetlinkError> {
        let mut dst: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        dst.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        dst.nl_pid = 0;
        dst.nl_groups = 0;

        check_cancel(ctx, op)?;
        loop {
            let sent = unsafe {
                libc::sendto(
                    self.fd.as_raw_fd(),
                    msg.as_ptr().cast(),
                    msg.len(),
                    0,
                    (&dst as *const libc::sockaddr_nl).cast(),
                    std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if sent < 0 {
                let e = std::io::Error::last_os_error();
                let raw = e.raw_os_error().unwrap_or(0);
                if raw == libc::EINTR {
                    check_cancel(ctx, op)?;
                    continue;
                }
                if raw == libc::EAGAIN || raw == libc::EWOULDBLOCK {
                    poll_ready(self.fd.as_raw_fd(), libc::POLLOUT, ctx, op)?;
                    continue;
                }
                return Err(NetlinkError {
                    op,
                    errno: e.raw_os_error(),
                    detail: e.to_string(),
                });
            }
            if sent as usize != msg.len() {
                return Err(NetlinkError {
                    op,
                    errno: Some(libc::EIO),
                    detail: format!("short netlink send ({sent} != {})", msg.len()),
                });
            }
            break;
        }

        let mut buf = [0u8; 8192];
        loop {
            poll_ready(self.fd.as_raw_fd(), libc::POLLIN, ctx, op)?;
            let mut src: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len(),
            };
            let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
            hdr.msg_name = (&mut src as *mut libc::sockaddr_nl).cast();
            hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
            hdr.msg_iov = &mut iov;
            hdr.msg_iovlen = 1;

            let n = unsafe { libc::recvmsg(self.fd.as_raw_fd(), &mut hdr, 0) };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                let raw = e.raw_os_error().unwrap_or(0);
                if raw == libc::EINTR || raw == libc::EAGAIN || raw == libc::EWOULDBLOCK {
                    continue;
                }
                return Err(NetlinkError {
                    op,
                    errno: e.raw_os_error(),
                    detail: e.to_string(),
                });
            }
            if (hdr.msg_flags & libc::MSG_TRUNC) != 0 {
                return Err(NetlinkError {
                    op,
                    errno: Some(libc::EMSGSIZE),
                    detail: "truncated netlink ACK datagram (MSG_TRUNC)".into(),
                });
            }
            if (hdr.msg_namelen as usize) < std::mem::size_of::<libc::sockaddr_nl>()
                || src.nl_family != libc::AF_NETLINK as libc::sa_family_t
                || src.nl_pid != 0
            {
                continue;
            }
            match parse_nlmsg_ack(&buf[..n as usize], expected_seq) {
                Ok(Some(0)) => return Ok(()),
                Ok(Some(code)) if code < 0 => {
                    let errno = code.saturating_neg();
                    return Err(NetlinkError {
                        op,
                        errno: Some(errno),
                        detail: std::io::Error::from_raw_os_error(errno).to_string(),
                    });
                }
                Ok(Some(code)) => {
                    return Err(NetlinkError {
                        op,
                        errno: None,
                        detail: format!("unexpected positive nlmsgerr {code}"),
                    });
                }
                Ok(None) => continue,
                Err(detail) => {
                    return Err(NetlinkError {
                        op,
                        errno: Some(libc::EPROTO),
                        detail,
                    });
                }
            }
        }
    }

    pub(crate) fn link_set_up(
        &mut self,
        ifindex: i32,
        mtu: Option<u32>,
        ctx: &CancelCtx,
    ) -> Result<(), NetlinkError> {
        let seq = self.alloc_seq();
        let msg = encode_link_set_up(seq, ifindex, mtu);
        self.send_and_ack("RTM_NEWLINK", &msg, seq, ctx)
    }

    pub(crate) fn addr_add_v4(
        &mut self,
        ifindex: u32,
        ip: [u8; 4],
        prefix: u8,
        ctx: &CancelCtx,
    ) -> Result<(), NetlinkError> {
        let seq = self.alloc_seq();
        let msg = encode_addr_add_v4(seq, ifindex, ip, prefix);
        self.send_and_ack("RTM_NEWADDR", &msg, seq, ctx)
    }

    pub(crate) fn route_add_v4(
        &mut self,
        dst: Option<([u8; 4], u8)>,
        gw: Option<[u8; 4]>,
        onlink: bool,
        oif: u32,
        ctx: &CancelCtx,
    ) -> Result<(), NetlinkError> {
        let seq = self.alloc_seq();
        let msg = encode_route_add_v4(seq, dst, gw, onlink, oif);
        self.send_and_ack("RTM_NEWROUTE", &msg, seq, ctx)
    }
}

#[cfg(target_os = "linux")]
pub(crate) struct NicNetConfig<'a> {
    pub ifname: &'a str,
    pub ips: &'a [([u8; 4], u8)],
    pub mtu: usize,
}

#[cfg(target_os = "linux")]
pub(crate) struct RouteNetConfig {
    pub dst: Option<([u8; 4], u8)>,
    pub gw: Option<[u8; 4]>,
    pub onlink: bool,
    pub nic_idx: usize,
}

#[cfg(target_os = "linux")]
pub(crate) fn configure_machine_nics(
    name: &str,
    nics: &[NicNetConfig<'_>],
    routes: &[RouteNetConfig],
    ctx: &CancelCtx,
) -> Result<(), NetlinkError> {
    let lo_idx = if_index("lo")?;
    let lo_i32 = i32::try_from(lo_idx).map_err(|_| NetlinkError {
        op: "if_nametoindex",
        errno: Some(libc::ERANGE),
        detail: format!("{name}: lo ifindex {lo_idx} overflows i32"),
    })?;

    let mut nic_mtus = Vec::with_capacity(nics.len());
    let mut nic_u32s = Vec::with_capacity(nics.len());
    let mut nic_i32s = Vec::with_capacity(nics.len());
    for nic in nics {
        let mtu_u32 = u32::try_from(nic.mtu).map_err(|_| NetlinkError {
            op: "RTM_NEWLINK",
            errno: Some(libc::EINVAL),
            detail: format!("{name}: {} mtu {} overflows u32", nic.ifname, nic.mtu),
        })?;
        let if_idx = if_index(nic.ifname)?;
        let if_i32 = i32::try_from(if_idx).map_err(|_| NetlinkError {
            op: "if_nametoindex",
            errno: Some(libc::ERANGE),
            detail: format!("{name}: {} ifindex {if_idx} overflows i32", nic.ifname),
        })?;
        nic_mtus.push(mtu_u32);
        nic_u32s.push(if_idx);
        nic_i32s.push(if_i32);
    }

    let mut nl = NetlinkSocket::open()?;
    nl.link_set_up(lo_i32, None, ctx)?;
    for (idx, nic) in nics.iter().enumerate() {
        nl.link_set_up(nic_i32s[idx], Some(nic_mtus[idx]), ctx)?;
        for &(ip, prefix) in nic.ips {
            nl.addr_add_v4(nic_u32s[idx], ip, prefix, ctx)?;
        }
    }
    for r in routes {
        nl.route_add_v4(r.dst, r.gw, r.onlink, nic_u32s[r.nic_idx], ctx)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn configure_machine_net(
    name: &str,
    ifname: &str,
    ips: &[([u8; 4], u8)],
    mtu: usize,
    ctx: &CancelCtx,
) -> Result<(), NetlinkError> {
    configure_machine_nics(
        name,
        &[NicNetConfig { ifname, ips, mtu }],
        &[RouteNetConfig { dst: None, gw: None, onlink: false, nic_idx: 0 }],
        ctx,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_nlmsghdr(len: u32, ty: u16, flags: u16, seq: u32, pid: u32) -> [u8; 16] {
        let mut h = [0u8; 16];
        h[0..4].copy_from_slice(&len.to_ne_bytes());
        h[4..6].copy_from_slice(&ty.to_ne_bytes());
        h[6..8].copy_from_slice(&flags.to_ne_bytes());
        h[8..12].copy_from_slice(&seq.to_ne_bytes());
        h[12..16].copy_from_slice(&pid.to_ne_bytes());
        h
    }

    fn mk_nlmsgerr(outer_seq: u32, outer_flags: u16, err: i32, embedded_seq: u32, trailing: &[u8]) -> Vec<u8> {
        let total = NLMSGERR_MIN_LEN + trailing.len();
        let aligned = nlmsg_align(total).unwrap();
        let mut out = Vec::with_capacity(aligned);
        out.extend_from_slice(&mk_nlmsghdr(total as u32, NLMSG_ERROR, outer_flags, outer_seq, 0));
        out.extend_from_slice(&err.to_ne_bytes());
        out.extend_from_slice(&mk_nlmsghdr(16, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, embedded_seq, 0));
        out.extend_from_slice(trailing);
        out.resize(aligned, 0);
        out
    }

    #[test]
    fn encodes_link_set_up_with_and_without_mtu() {
        let lo = encode_link_set_up(7, 1, None);
        assert_eq!(lo.len(), 32);
        assert_eq!(u32::from_ne_bytes(lo[0..4].try_into().unwrap()), 32);
        assert_eq!(u16::from_ne_bytes(lo[4..6].try_into().unwrap()), RTM_NEWLINK);
        assert_eq!(u16::from_ne_bytes(lo[6..8].try_into().unwrap()), NLM_F_REQUEST | NLM_F_ACK);
        assert_eq!(u32::from_ne_bytes(lo[8..12].try_into().unwrap()), 7);
        assert_eq!(i32::from_ne_bytes(lo[20..24].try_into().unwrap()), 1);
        assert_eq!(u32::from_ne_bytes(lo[24..28].try_into().unwrap()), IFF_UP);
        assert_eq!(u32::from_ne_bytes(lo[28..32].try_into().unwrap()), IFF_UP);

        let tun = encode_link_set_up(9, 2, Some(9000));
        assert_eq!(tun.len(), 40);
        assert_eq!(u32::from_ne_bytes(tun[0..4].try_into().unwrap()), 40);
        assert_eq!(i32::from_ne_bytes(tun[20..24].try_into().unwrap()), 2);
        assert_eq!(u16::from_ne_bytes(tun[32..34].try_into().unwrap()), 8);
        assert_eq!(u16::from_ne_bytes(tun[34..36].try_into().unwrap()), IFLA_MTU);
        assert_eq!(u32::from_ne_bytes(tun[36..40].try_into().unwrap()), 9000);
    }

    #[test]
    fn encodes_addr_add_v4_exact_layout() {
        let msg = encode_addr_add_v4(3, 5, [10, 0, 1, 2], 24);
        assert_eq!(msg.len(), 40);
        assert_eq!(u32::from_ne_bytes(msg[0..4].try_into().unwrap()), 40);
        assert_eq!(u16::from_ne_bytes(msg[4..6].try_into().unwrap()), RTM_NEWADDR);
        assert_eq!(
            u16::from_ne_bytes(msg[6..8].try_into().unwrap()),
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL
        );
        assert_eq!(msg[16], AF_INET_U8);
        assert_eq!(msg[17], 24);
        assert_eq!(msg[18], 0);
        assert_eq!(msg[19], RT_SCOPE_UNIVERSE);
        assert_eq!(u32::from_ne_bytes(msg[20..24].try_into().unwrap()), 5);
        assert_eq!(u16::from_ne_bytes(msg[24..26].try_into().unwrap()), 8);
        assert_eq!(u16::from_ne_bytes(msg[26..28].try_into().unwrap()), IFA_LOCAL);
        assert_eq!(&msg[28..32], &[10, 0, 1, 2]);
        assert_eq!(u16::from_ne_bytes(msg[32..34].try_into().unwrap()), 8);
        assert_eq!(u16::from_ne_bytes(msg[34..36].try_into().unwrap()), IFA_ADDRESS);
        assert_eq!(&msg[36..40], &[10, 0, 1, 2]);
    }

    #[test]
    fn encodes_route_add_v4_default_prefix_and_gateway() {
        // Default route: no RTA_DST, RT_SCOPE_LINK, RTA_OIF, rtm_flags = 0
        let def = encode_route_add_v4(4, None, None, false, 2);
        assert_eq!(def.len(), 36);
        assert_eq!(u16::from_ne_bytes(def[4..6].try_into().unwrap()), RTM_NEWROUTE);
        assert_eq!(def[16], AF_INET_U8);
        assert_eq!(def[17], 0);
        assert_eq!(def[20], RT_TABLE_MAIN);
        assert_eq!(def[21], RTPROT_BOOT);
        assert_eq!(def[22], RT_SCOPE_LINK);
        assert_eq!(def[23], RTN_UNICAST);
        assert_eq!(u32::from_ne_bytes(def[24..28].try_into().unwrap()), 0);
        assert_eq!(u16::from_ne_bytes(def[28..30].try_into().unwrap()), 8);
        assert_eq!(u16::from_ne_bytes(def[30..32].try_into().unwrap()), RTA_OIF);
        assert_eq!(u32::from_ne_bytes(def[32..36].try_into().unwrap()), 2);

        // Zero-len dst omits RTA_DST
        let def2 = encode_route_add_v4(4, Some(([0, 0, 0, 0], 0)), None, false, 2);
        assert_eq!(def, def2);

        // Prefix route + gateway + onlink=false -> rtm_flags = 0
        let r = encode_route_add_v4(5, Some(([10, 2, 0, 0], 16)), Some([10, 1, 0, 1]), false, 3);
        assert_eq!(r.len(), 52);
        assert_eq!(r[17], 16);
        assert_eq!(r[22], RT_SCOPE_UNIVERSE);
        assert_eq!(u32::from_ne_bytes(r[24..28].try_into().unwrap()), 0);
        assert_eq!(u16::from_ne_bytes(r[28..30].try_into().unwrap()), 8);
        assert_eq!(u16::from_ne_bytes(r[30..32].try_into().unwrap()), RTA_DST);
        assert_eq!(&r[32..36], &[10, 2, 0, 0]);
        assert_eq!(u16::from_ne_bytes(r[36..38].try_into().unwrap()), 8);
        assert_eq!(u16::from_ne_bytes(r[38..40].try_into().unwrap()), RTA_GATEWAY);
        assert_eq!(&r[40..44], &[10, 1, 0, 1]);
        assert_eq!(u16::from_ne_bytes(r[44..46].try_into().unwrap()), 8);
        assert_eq!(u16::from_ne_bytes(r[46..48].try_into().unwrap()), RTA_OIF);
        assert_eq!(u32::from_ne_bytes(r[48..52].try_into().unwrap()), 3);

        // Prefix route + gateway + onlink=true -> rtm_flags = RTNH_F_ONLINK at bytes 24..28
        let r_on = encode_route_add_v4(6, Some(([10, 2, 0, 0], 16)), Some([10, 1, 0, 1]), true, 3);
        assert_eq!(u32::from_ne_bytes(r_on[24..28].try_into().unwrap()), RTNH_F_ONLINK);
    }

    #[test]
    fn rtattr_pads_odd_payload_to_4_bytes() {
        let mut buf = Vec::new();
        push_rtattr(&mut buf, 99, b"tun0\0");
        assert_eq!(buf.len(), 12);
        assert_eq!(u16::from_ne_bytes(buf[0..2].try_into().unwrap()), 9);
        assert_eq!(u16::from_ne_bytes(buf[2..4].try_into().unwrap()), 99);
        assert_eq!(&buf[4..9], b"tun0\0");
        assert_eq!(&buf[9..12], &[0, 0, 0]);
    }

    #[test]
    fn parses_ack_errors_and_rejects_malformed_frames() {
        // Valid 36-byte ACK
        let ack = mk_nlmsgerr(10, 0, 0, 10, &[]);
        assert_eq!(parse_nlmsg_ack(&ack, 10), Ok(Some(0)));

        // Valid 36-byte error (-EEXIST)
        let eexist = mk_nlmsgerr(11, 0, -17, 11, &[]);
        assert_eq!(parse_nlmsg_ack(&eexist, 11), Ok(Some(-17)));

        // Reject 20-byte truncated NLMSG_ERROR (no false ACK!)
        let mut short_err = Vec::new();
        short_err.extend_from_slice(&mk_nlmsghdr(20, NLMSG_ERROR, 0, 12, 0));
        short_err.extend_from_slice(&0i32.to_ne_bytes());
        assert!(parse_nlmsg_ack(&short_err, 12).is_err());

        // Reject truncated header
        assert!(parse_nlmsg_ack(&[0u8; 8], 1).is_err());

        // Reject nlmsg_len > buf.len()
        let over_len = mk_nlmsghdr(64, NLMSG_ERROR, 0, 13, 0).to_vec();
        assert!(parse_nlmsg_ack(&over_len, 13).is_err());

        // Reject overflow nlmsg_len (u32::MAX)
        let mut overflow = vec![0u8; 40];
        overflow[0..16].copy_from_slice(&mk_nlmsghdr(u32::MAX, NLMSG_ERROR, 0, 14, 0));
        assert!(parse_nlmsg_ack(&overflow, 14).is_err());

        // Skip NLMSG_NOOP + stale seq, return matching ACK
        let mut multi = Vec::new();
        multi.extend_from_slice(&mk_nlmsghdr(16, NLMSG_NOOP, 0, 1, 0));
        multi.extend_from_slice(&mk_nlmsgerr(9, 0, -22, 9, &[]));
        multi.extend_from_slice(&mk_nlmsgerr(15, 0, 0, 15, &[]));
        assert_eq!(parse_nlmsg_ack(&multi, 15), Ok(Some(0)));
        assert_eq!(parse_nlmsg_ack(&multi, 99), Ok(None));

        // Accept NLM_F_CAPPED + NLM_F_ACK_TLVS trailing extack attribute
        let mut extack = Vec::new();
        push_rtattr(&mut extack, 1, b"ok\0");
        let capped = mk_nlmsgerr(16, NLM_F_CAPPED | NLM_F_ACK_TLVS, -22, 16, &extack);
        assert_eq!(parse_nlmsg_ack(&capped, 16), Ok(Some(-22)));

        // NetlinkError formatting
        let ne = NetlinkError {
            op: "RTM_NEWADDR",
            errno: Some(17),
            detail: "File exists".into(),
        };
        assert_eq!(ne.to_string(), "RTM_NEWADDR: File exists (errno=17)");
    }
}
