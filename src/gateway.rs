#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::{HashSet, VecDeque};
use std::net::Ipv4Addr;
use std::str::FromStr;
use std::time::{Duration, Instant};

use crate::packet::{checksum, parse_ipv4};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DestAction {
    LocalEcho,
    Allow([u8; 4], u16),
    Deny,
}

#[derive(Debug, Clone)]
pub struct DestPolicy {
    pub gw_ip: [u8; 4],
    pub allow_host: bool,
    pub allow_internet: bool,
    pub pinned_dns: Option<[u8; 4]>,
    pub host_local_ips: HashSet<[u8; 4]>,
}

/// Returns `true` for any IPv4 address outside public global unicast space.
pub fn is_non_public_ipv4(ip: [u8; 4]) -> bool {
    ip[0] == 0 // 0.0.0.0/8 ("this" network)
        || ip[0] == 10 // 10.0.0.0/8 (RFC 1918)
        || (ip[0] == 100 && (ip[1] & 0xc0) == 64) // 100.64.0.0/10 (RFC 6598 CGNAT)
        || ip[0] == 127 // 127.0.0.0/8 (loopback)
        || (ip[0] == 169 && ip[1] == 254) // 169.254.0.0/16 (link-local / IMDS)
        || (ip[0] == 172 && (ip[1] & 0xf0) == 16) // 172.16.0.0/12 (RFC 1918)
        || (ip[0] == 192 && ip[1] == 0 && ip[2] == 0) // 192.0.0.0/24 (IETF protocol)
        || (ip[0] == 192 && ip[1] == 0 && ip[2] == 2) // 192.0.2.0/24 (TEST-NET-1)
        || (ip[0] == 192 && ip[1] == 168) // 192.168.0.0/16 (RFC 1918)
        || (ip[0] == 198 && (ip[1] & 0xfe) == 18) // 198.18.0.0/15 (benchmarking)
        || (ip[0] == 198 && ip[1] == 51 && ip[2] == 100) // 198.51.100.0/24 (TEST-NET-2)
        || (ip[0] == 203 && ip[1] == 0 && ip[2] == 113) // 203.0.113.0/24 (TEST-NET-3)
        || (ip[0] & 0xf0) == 0xe0 // 224.0.0.0/4 (multicast)
        || (ip[0] & 0xf0) == 0xf0 // 240.0.0.0/4 (reserved + broadcast)
}

pub fn classify_dest(policy: &DestPolicy, dst_ip: [u8; 4], proto: u8, dst_port: u16) -> DestAction {
    if dst_ip == policy.gw_ip {
        if proto == 1 {
            return DestAction::LocalEcho;
        }
        if (proto == 17 || proto == 6) && dst_port == 53 {
            return match policy.pinned_dns {
                Some(dns_ip) => DestAction::Allow(dns_ip, 53),
                None => DestAction::Deny,
            };
        }
        if policy.allow_host && (proto == 6 || proto == 17) {
            return DestAction::Allow([127, 0, 0, 1], dst_port);
        }
        return DestAction::Deny;
    }

    if !policy.allow_internet {
        return DestAction::Deny;
    }
    if policy.host_local_ips.contains(&dst_ip) || is_non_public_ipv4(dst_ip) {
        return DestAction::Deny;
    }
    DestAction::Allow(dst_ip, dst_port)
}

pub fn parse_host_resolv_conf(contents: &str) -> Option<[u8; 4]> {
    for raw_line in contents.lines() {
        let line = raw_line.split(['#', ';']).next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut it = line.split_whitespace();
        if it.next() == Some("nameserver") {
            if let Some(ip_str) = it.next() {
                if let Ok(ip) = Ipv4Addr::from_str(ip_str) {
                    return Some(ip.octets());
                }
            }
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    Malformed,
    BadChecksum,
    UnsupportedProto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportMeta {
    Tcp {
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        doff: usize,
        flags: u8,
    },
    Udp {
        src_port: u16,
        dst_port: u16,
        udp_len: usize,
    },
    Icmp {
        icmp_type: u8,
        icmp_code: u8,
        id: u16,
        seq: u16,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedPacket {
    pub ihl: usize,
    pub total_len: usize,
    pub proto: u8,
    pub src: [u8; 4],
    pub dst: [u8; 4],
    pub transport: TransportMeta,
}

/// Compute exact RFC 1071 transport checksum (IPv4 pseudo-header + transport segment).
pub fn transport_checksum(src: [u8; 4], dst: [u8; 4], proto: u8, segment: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    sum += u16::from_be_bytes([src[0], src[1]]) as u32;
    sum += u16::from_be_bytes([src[2], src[3]]) as u32;
    sum += u16::from_be_bytes([dst[0], dst[1]]) as u32;
    sum += u16::from_be_bytes([dst[2], dst[3]]) as u32;
    sum += proto as u32;
    sum += (segment.len() as u16) as u32;

    let mut chunks = segment.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&b) = chunks.remainder().first() {
        sum += (b as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Strict IPv4 + L4 validation (rejects fragments, bad IP/TCP/UDP/ICMP checksums, and bad lengths).
pub fn validate_packet(pkt: &[u8]) -> Result<ValidatedPacket, DropReason> {
    let meta = parse_ipv4(pkt).map_err(|_| DropReason::Malformed)?;
    let pkt = &pkt[..meta.total_len];
    if meta.mf || meta.frag_offset != 0 {
        return Err(DropReason::Malformed);
    }
    if checksum(&pkt[..meta.ihl]) != 0 {
        return Err(DropReason::BadChecksum);
    }

    let transport = match meta.proto {
        6 => {
            if meta.total_len < meta.ihl + 20 {
                return Err(DropReason::Malformed);
            }
            let tcp = &pkt[meta.ihl..meta.total_len];
            let doff = ((tcp[12] >> 4) as usize) * 4;
            if doff < 20 || meta.ihl + doff > meta.total_len {
                return Err(DropReason::Malformed);
            }
            if transport_checksum(meta.src, meta.dst, 6, tcp) != 0 {
                return Err(DropReason::BadChecksum);
            }
            TransportMeta::Tcp {
                src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
                dst_port: u16::from_be_bytes([tcp[2], tcp[3]]),
                seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
                ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
                doff,
                flags: tcp[13],
            }
        }
        17 => {
            if meta.total_len < meta.ihl + 8 {
                return Err(DropReason::Malformed);
            }
            let udp = &pkt[meta.ihl..meta.total_len];
            let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
            if udp_len < 8 || meta.ihl + udp_len > meta.total_len {
                return Err(DropReason::Malformed);
            }
            let udp_slice = &pkt[meta.ihl..meta.ihl + udp_len];
            if udp_slice[6] != 0 || udp_slice[7] != 0 {
                if transport_checksum(meta.src, meta.dst, 17, udp_slice) != 0 {
                    return Err(DropReason::BadChecksum);
                }
            }
            TransportMeta::Udp {
                src_port: u16::from_be_bytes([udp_slice[0], udp_slice[1]]),
                dst_port: u16::from_be_bytes([udp_slice[2], udp_slice[3]]),
                udp_len,
            }
        }
        1 => {
            if meta.total_len < meta.ihl + 8 {
                return Err(DropReason::Malformed);
            }
            let icmp = &pkt[meta.ihl..meta.total_len];
            if checksum(icmp) != 0 {
                return Err(DropReason::BadChecksum);
            }
            TransportMeta::Icmp {
                icmp_type: icmp[0],
                icmp_code: icmp[1],
                id: u16::from_be_bytes([icmp[4], icmp[5]]),
                seq: u16::from_be_bytes([icmp[6], icmp[7]]),
            }
        }
        _ => return Err(DropReason::UnsupportedProto),
    };

    Ok(ValidatedPacket {
        ihl: meta.ihl,
        total_len: meta.total_len,
        proto: meta.proto,
        src: meta.src,
        dst: meta.dst,
        transport,
    })
}

#[inline]
fn rfc1624_update_words(old_cksum: u16, pairs: &[(u16, u16)]) -> u16 {
    let mut s = (!old_cksum) as u32;
    for &(ow, nw) in pairs {
        s += (!ow as u32) + (nw as u32);
    }
    while (s >> 16) != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

#[inline]
fn ip_words(ip: [u8; 4]) -> [u16; 2] {
    [u16::from_be_bytes([ip[0], ip[1]]), u16::from_be_bytes([ip[2], ip[3]])]
}

/// Incrementally rewrite IPv4 src/dst and TCP/UDP src/dst ports using RFC 1624.
pub fn rewrite_ipv4_nat(
    pkt: &mut [u8],
    new_src: [u8; 4],
    new_dst: [u8; 4],
    new_sport: u16,
    new_dport: u16,
) {
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    let proto = pkt[9];
    let old_src = [pkt[12], pkt[13], pkt[14], pkt[15]];
    let old_dst = [pkt[16], pkt[17], pkt[18], pkt[19]];

    let os = ip_words(old_src);
    let od = ip_words(old_dst);
    let ns = ip_words(new_src);
    let nd = ip_words(new_dst);

    pkt[12..16].copy_from_slice(&new_src);
    pkt[16..20].copy_from_slice(&new_dst);
    let old_ip_cksum = u16::from_be_bytes([pkt[10], pkt[11]]);
    let new_ip_cksum = rfc1624_update_words(
        old_ip_cksum,
        &[(os[0], ns[0]), (os[1], ns[1]), (od[0], nd[0]), (od[1], nd[1])],
    );
    pkt[10..12].copy_from_slice(&new_ip_cksum.to_be_bytes());

    let old_sport = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let old_dport = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    pkt[ihl..ihl + 2].copy_from_slice(&new_sport.to_be_bytes());
    pkt[ihl + 2..ihl + 4].copy_from_slice(&new_dport.to_be_bytes());

    let pairs = [
        (os[0], ns[0]),
        (os[1], ns[1]),
        (od[0], nd[0]),
        (od[1], nd[1]),
        (old_sport, new_sport),
        (old_dport, new_dport),
    ];

    if proto == 6 {
        let old_tcp_cksum = u16::from_be_bytes([pkt[ihl + 16], pkt[ihl + 17]]);
        let new_tcp_cksum = rfc1624_update_words(old_tcp_cksum, &pairs);
        pkt[ihl + 16..ihl + 18].copy_from_slice(&new_tcp_cksum.to_be_bytes());
    } else if proto == 17 {
        let old_udp_cksum = u16::from_be_bytes([pkt[ihl + 6], pkt[ihl + 7]]);
        if old_udp_cksum != 0 {
            let mut new_udp_cksum = rfc1624_update_words(old_udp_cksum, &pairs);
            if new_udp_cksum == 0 {
                new_udp_cksum = 0xffff;
            }
            pkt[ihl + 6..ihl + 8].copy_from_slice(&new_udp_cksum.to_be_bytes());
        }
    }
}

/// Synthesize an RFC 793 TCP RST (or RST|ACK) response for a validated TCP packet.
pub fn synthesize_tcp_rst(pkt: &[u8], vp: &ValidatedPacket) -> Option<Vec<u8>> {
    let TransportMeta::Tcp { src_port, dst_port, seq, ack, doff, flags } = vp.transport else {
        return None;
    };
    let _ = pkt;
    if (flags & 0x04) != 0 {
        return None;
    }
    let payload_len = vp.total_len.saturating_sub(vp.ihl + doff) as u32;
    let syn_len = if (flags & 0x02) != 0 { 1 } else { 0 };
    let fin_len = if (flags & 0x01) != 0 { 1 } else { 0 };
    let seg_len = payload_len.wrapping_add(syn_len).wrapping_add(fin_len);

    let (out_seq, out_ack, out_flags) = if (flags & 0x10) != 0 {
        (ack, 0u32, 0x04u8)
    } else {
        (0u32, seq.wrapping_add(seg_len), 0x14u8)
    };

    let mut out = vec![0u8; 40];
    out[0] = 0x45;
    out[2..4].copy_from_slice(&40u16.to_be_bytes());
    out[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    out[8] = 64;
    out[9] = 6;
    out[12..16].copy_from_slice(&vp.dst);
    out[16..20].copy_from_slice(&vp.src);
    let ip_cksum = checksum(&out[..20]);
    out[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    out[20..22].copy_from_slice(&dst_port.to_be_bytes());
    out[22..24].copy_from_slice(&src_port.to_be_bytes());
    out[24..28].copy_from_slice(&out_seq.to_be_bytes());
    out[28..32].copy_from_slice(&out_ack.to_be_bytes());
    out[32] = 5 << 4;
    out[33] = out_flags;
    let tcp_cksum = transport_checksum(vp.dst, vp.src, 6, &out[20..40]);
    out[36..38].copy_from_slice(&tcp_cksum.to_be_bytes());
    Some(out)
}

pub fn build_udp_ipv4_packet(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    ip_id: u16,
) -> Option<Vec<u8>> {
    let total_len = 20usize.checked_add(8)?.checked_add(payload.len())?;
    if total_len > u16::MAX as usize {
        return None;
    }
    let udp_len = (8 + payload.len()) as u16;
    let mut out = vec![0u8; total_len];
    out[0] = 0x45;
    out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    out[4..6].copy_from_slice(&ip_id.to_be_bytes());
    out[6..8].copy_from_slice(&0x0000u16.to_be_bytes());
    out[8] = 64;
    out[9] = 17;
    out[12..16].copy_from_slice(&src_ip);
    out[16..20].copy_from_slice(&dst_ip);
    let ip_cksum = checksum(&out[..20]);
    out[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    out[20..22].copy_from_slice(&src_port.to_be_bytes());
    out[22..24].copy_from_slice(&dst_port.to_be_bytes());
    out[24..26].copy_from_slice(&udp_len.to_be_bytes());
    out[28..].copy_from_slice(payload);
    let mut udp_cksum = transport_checksum(src_ip, dst_ip, 17, &out[20..]);
    if udp_cksum == 0 {
        udp_cksum = 0xffff;
    }
    out[26..28].copy_from_slice(&udp_cksum.to_be_bytes());
    Some(out)
}

/// Build one or more IPv4 packets carrying a UDP datagram, fragmenting per RFC 791
/// whenever the total IPv4 datagram exceeds `mtu` so oversized UDP replies arrive intact.
pub fn build_udp_ipv4_packets(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    ip_id: u16,
    mtu: usize,
) -> Vec<Vec<u8>> {
    let Some(full) = build_udp_ipv4_packet(src_ip, dst_ip, src_port, dst_port, payload, ip_id)
    else {
        return Vec::new();
    };
    let eff_mtu = mtu.max(68);
    if full.len() <= eff_mtu {
        return vec![full];
    }
    let l4 = &full[20..];
    let max_frag_payload = ((eff_mtu - 20) & !7).max(8);
    let mut frags = Vec::with_capacity(l4.len().div_ceil(max_frag_payload));
    let mut off = 0usize;
    while off < l4.len() {
        let take = (l4.len() - off).min(max_frag_payload);
        let more = off + take < l4.len();
        let frag_total = 20 + take;
        let mut p = vec![0u8; frag_total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(frag_total as u16).to_be_bytes());
        p[4..6].copy_from_slice(&ip_id.to_be_bytes());
        let flags_off = ((off / 8) as u16) | if more { 0x2000 } else { 0 };
        p[6..8].copy_from_slice(&flags_off.to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&src_ip);
        p[16..20].copy_from_slice(&dst_ip);
        let ip_cksum = checksum(&p[..20]);
        p[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
        p[20..].copy_from_slice(&l4[off..off + take]);
        frags.push(p);
        off += take;
    }
    frags
}

/// Rewrite an inbound ICMP Type 3 Code 4 (Fragmentation Needed) packet generated by a simulated
/// link back toward the gateway's internal TCP listener so Linux PMTUD lowers MSS/MTU properly.
///
/// Uses header-only IPv4 parsing (`parse_ipv4_header`) on the quoted inner packet because RFC
/// 792/1812 ICMP errors quote only the original IPv4 header + 8 bytes of L4, not the full
/// original `total_len`.
pub fn rewrite_reverse_frag_needed(
    pkt: &[u8],
    lookup_nat: impl FnOnce(([u8; 4], u16, [u8; 4], u16)) -> Option<([u8; 4], u16)>,
    listener_port: u16,
) -> Option<Vec<u8>> {
    let outer = parse_ipv4(pkt).ok()?;
    if outer.proto != 1 || pkt.len() < outer.ihl + 8 + 20 + 8 {
        return None;
    }
    let icmp_off = outer.ihl;
    if pkt[icmp_off] != 3 || pkt[icmp_off + 1] != 4 {
        return None;
    }
    let inner_off = icmp_off + 8;
    let inner = crate::packet::parse_ipv4_header(&pkt[inner_off..]).ok()?;
    if inner.proto != 6 || pkt.len() < inner_off + inner.ihl + 4 {
        return None;
    }
    let l4_off = inner_off + inner.ihl;
    // Inner packet was sent by gw -> client: inner.src == orig_dst_ip, inner.dst == orig_src_ip.
    let orig_dst_ip = inner.src;
    let orig_src_ip = inner.dst;
    let orig_dst_port = u16::from_be_bytes([pkt[l4_off], pkt[l4_off + 1]]);
    let orig_src_port = u16::from_be_bytes([pkt[l4_off + 2], pkt[l4_off + 3]]);
    let client_key = (orig_src_ip, orig_src_port, orig_dst_ip, orig_dst_port);
    let nat_src = lookup_nat(client_key)?;

    let mut out = pkt.to_vec();
    let inner_end = out.len();
    let inner_slice = &mut out[inner_off..inner_end];
    let old_isrc = [inner_slice[12], inner_slice[13], inner_slice[14], inner_slice[15]];
    let old_idst = [inner_slice[16], inner_slice[17], inner_slice[18], inner_slice[19]];
    let ois = ip_words(old_isrc);
    let oid = ip_words(old_idst);
    let nis = ip_words(GW_LISTENER_IP);
    let nid = ip_words(nat_src.0);
    inner_slice[12..16].copy_from_slice(&GW_LISTENER_IP);
    inner_slice[16..20].copy_from_slice(&nat_src.0);
    let old_ihc = u16::from_be_bytes([inner_slice[10], inner_slice[11]]);
    let new_ihc = rfc1624_update_words(
        old_ihc,
        &[(ois[0], nis[0]), (ois[1], nis[1]), (oid[0], nid[0]), (oid[1], nid[1])],
    );
    inner_slice[10..12].copy_from_slice(&new_ihc.to_be_bytes());
    inner_slice[inner.ihl..inner.ihl + 2].copy_from_slice(&listener_port.to_be_bytes());
    inner_slice[inner.ihl + 2..inner.ihl + 4].copy_from_slice(&nat_src.1.to_be_bytes());

    out[12..16].copy_from_slice(&nat_src.0);
    out[16..20].copy_from_slice(&GW_LISTENER_IP);
    out[10..12].copy_from_slice(&[0, 0]);
    let outer_ip_cksum = checksum(&out[..outer.ihl]);
    out[10..12].copy_from_slice(&outer_ip_cksum.to_be_bytes());

    out[icmp_off + 2..icmp_off + 4].copy_from_slice(&[0, 0]);
    let icmp_cksum = checksum(&out[icmp_off..]);
    out[icmp_off + 2..icmp_off + 4].copy_from_slice(&icmp_cksum.to_be_bytes());
    Some(out)
}

const NAT_IP_START: u32 = 0x647f_0002; // 100.127.0.2
const NAT_IP_END: u32 = 0x647f_fffe; // 100.127.255.254
const NAT_PORT_START: u16 = 10_000;
const NAT_PORT_END: u16 = 60_000;
const QUARANTINE_DUR: Duration = Duration::from_secs(60);
pub(crate) const GW_LISTENER_IP: [u8; 4] = [100, 127, 0, 1];

pub struct NatTupleAllocator {
    cur_ip: u32,
    cur_port: u16,
    active: HashSet<([u8; 4], u16)>,
    quarantined: HashSet<([u8; 4], u16)>,
    quarantine_q: VecDeque<(([u8; 4], u16), Instant)>,
}

impl NatTupleAllocator {
    pub fn new() -> Self {
        NatTupleAllocator {
            cur_ip: NAT_IP_START,
            cur_port: NAT_PORT_START,
            active: HashSet::new(),
            quarantined: HashSet::new(),
            quarantine_q: VecDeque::new(),
        }
    }

    fn sweep_quarantine(&mut self, now: Instant) {
        while let Some(&(tuple, exp)) = self.quarantine_q.front() {
            if now < exp {
                break;
            }
            self.quarantine_q.pop_front();
            self.quarantined.remove(&tuple);
        }
    }

    fn advance(&mut self) {
        if self.cur_port < NAT_PORT_END {
            self.cur_port += 1;
            return;
        }
        self.cur_port = NAT_PORT_START;
        loop {
            self.cur_ip = if self.cur_ip >= NAT_IP_END {
                NAT_IP_START
            } else {
                self.cur_ip + 1
            };
            let last_octet = self.cur_ip & 0xff;
            if last_octet != 0 && last_octet != 0xff && self.cur_ip != 0x647f_0001 {
                break;
            }
        }
    }

    pub fn allocate(&mut self, now: Instant) -> Option<([u8; 4], u16)> {
        self.sweep_quarantine(now);
        let budget = self.active.len() + self.quarantined.len() + 64;
        for _ in 0..budget {
            let cand = (self.cur_ip.to_be_bytes(), self.cur_port);
            self.advance();
            if !self.active.contains(&cand) && !self.quarantined.contains(&cand) {
                self.active.insert(cand);
                return Some(cand);
            }
        }
        None
    }

    pub fn release(&mut self, tuple: ([u8; 4], u16), now: Instant) {
        self.active.remove(&tuple);
        if self.quarantined.insert(tuple) {
            self.quarantine_q.push_back((tuple, now + QUARANTINE_DUR));
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) mod linux {
    use super::*;
    use std::collections::HashMap;
    use std::fs::OpenOptions;
    use std::io::ErrorKind;
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, mpsc};
    use std::thread::JoinHandle;

    use tokio::io::unix::AsyncFd;
    use tokio::io::{AsyncWriteExt, Interest};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};
    use tokio::sync::{mpsc as tmpsc, watch};

    use crate::Res;
    use crate::io_err;
    use crate::packet::build_icmp_error;
    use crate::topo::{GatewayDnsMode, GatewaySpec};

    pub const GW_QUEUE_MAX_PKTS: usize = 4_096;
    pub const GW_TO_ENGINE_MAX_BYTES: usize = 16 * 1024 * 1024;
    pub const ENGINE_TO_GW_MAX_BYTES: usize = 16 * 1024 * 1024;
    pub const TUN_GW_WRITE_MAX_BYTES: usize = 8 * 1024 * 1024;

    #[derive(Default)]
    pub struct GatewayLiveCounters {
        pub active_tcp_flows: AtomicU64,
        pub active_udp_flows: AtomicU64,
        pub drop_policy: AtomicU64,
        pub drop_overload: AtomicU64,
    }

    pub struct QueueBudget {
        pkts: AtomicUsize,
        bytes: AtomicUsize,
        max_pkts: usize,
        max_bytes: usize,
    }

    impl QueueBudget {
        pub fn new(max_pkts: usize, max_bytes: usize) -> Self {
            QueueBudget {
                pkts: AtomicUsize::new(0),
                bytes: AtomicUsize::new(0),
                max_pkts,
                max_bytes,
            }
        }

        pub fn try_reserve(&self, len: usize) -> bool {
            let mut cur_p = self.pkts.load(Ordering::Acquire);
            loop {
                if cur_p >= self.max_pkts {
                    return false;
                }
                match self.pkts.compare_exchange_weak(
                    cur_p,
                    cur_p + 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(v) => cur_p = v,
                }
            }
            let mut cur_b = self.bytes.load(Ordering::Acquire);
            loop {
                if cur_b.saturating_add(len) > self.max_bytes {
                    self.pkts.fetch_sub(1, Ordering::AcqRel);
                    return false;
                }
                match self.bytes.compare_exchange_weak(
                    cur_b,
                    cur_b + len,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => return true,
                    Err(v) => cur_b = v,
                }
            }
        }

        pub fn release(&self, len: usize) {
            self.bytes.fetch_sub(len, Ordering::AcqRel);
            self.pkts.fetch_sub(1, Ordering::AcqRel);
        }
    }

    pub enum ToGatewayMsg {
        Packet {
            in_port: usize,
            orig_src: Option<(usize, u64)>,
            pkt: Vec<u8>,
        },
        ReverseIcmpFragNeeded {
            pkt: Vec<u8>,
        },
        InvalidateMachine {
            mid: usize,
        },
    }

    impl ToGatewayMsg {
        fn pkt_len(&self) -> usize {
            match self {
                ToGatewayMsg::Packet { pkt, .. } | ToGatewayMsg::ReverseIcmpFragNeeded { pkt } => {
                    pkt.len()
                }
                ToGatewayMsg::InvalidateMachine { .. } => 0,
            }
        }
    }

    pub struct FromGatewayMsg {
        pub gwid: usize,
        pub preferred_port: Option<usize>,
        pub orig_src: Option<(usize, u64)>,
        pub pkt: Vec<u8>,
    }

    pub struct GatewayHandle {
        pub counters: Arc<GatewayLiveCounters>,
        to_gw_tx: Option<mpsc::Sender<ToGatewayMsg>>,
        to_gw_budget: Arc<QueueBudget>,
        to_gw_efd: OwnedFd,
        pub from_gw_rx: mpsc::Receiver<FromGatewayMsg>,
        from_gw_budget: Arc<QueueBudget>,
        pub from_gw_efd: OwnedFd,
        shutdown_tx: watch::Sender<bool>,
        thread: Option<JoinHandle<()>>,
    }

    impl GatewayHandle {
        pub fn send_to_gateway(&self, msg: ToGatewayMsg) {
            let Some(ref tx) = self.to_gw_tx else {
                return;
            };
            let len = msg.pkt_len();
            if len > 0 && !self.to_gw_budget.try_reserve(len) {
                self.counters.drop_overload.fetch_add(1, Ordering::Relaxed);
                return;
            }
            if tx.send(msg).is_err() {
                if len > 0 {
                    self.to_gw_budget.release(len);
                }
                return;
            }
            let _ = crate::write_all(self.to_gw_efd.as_raw_fd(), &1u64.to_ne_bytes());
        }

        pub fn try_recv_reply(&self) -> Option<FromGatewayMsg> {
            match self.from_gw_rx.try_recv() {
                Ok(msg) => {
                    self.from_gw_budget.release(msg.pkt.len());
                    Some(msg)
                }
                Err(_) => None,
            }
        }

        pub fn reset_counters(&self) {
            self.counters.drop_policy.store(0, Ordering::Relaxed);
            self.counters.drop_overload.store(0, Ordering::Relaxed);
        }

        pub fn shutdown(&mut self) {
            let _ = self.shutdown_tx.send(true);
            self.to_gw_tx = None;
            let _ = crate::write_all(self.to_gw_efd.as_raw_fd(), &1u64.to_ne_bytes());
            if let Some(h) = self.thread.take() {
                let _ = h.join();
            }
        }
    }

    impl Drop for GatewayHandle {
        fn drop(&mut self) {
            self.shutdown();
        }
    }

    /// Collect all IPv4 addresses configured on host interfaces in the current network namespace.
    pub fn collect_host_local_ips() -> HashSet<[u8; 4]> {
        let mut out = HashSet::new();
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if unsafe { libc::getifaddrs(&mut ifap) } != 0 || ifap.is_null() {
            return out;
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = unsafe { &*cur };
            if !ifa.ifa_addr.is_null() {
                let fam = unsafe { (*ifa.ifa_addr).sa_family as i32 };
                if fam == libc::AF_INET {
                    let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                    out.insert(sin.sin_addr.s_addr.to_ne_bytes());
                }
            }
            cur = ifa.ifa_next;
        }
        unsafe { libc::freeifaddrs(ifap) };
        out
    }

    fn make_eventfd() -> Res<OwnedFd> {
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if fd < 0 {
            Err(format!("eventfd: {}", io_err(&std::io::Error::last_os_error())))
        } else {
            Ok(unsafe { OwnedFd::from_raw_fd(fd) })
        }
    }

    #[repr(C)]
    struct IfReq {
        name: [u8; 16],
        flags: u16,
        _pad: [u8; 22],
    }

    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    const TUNSETOFFLOAD: libc::c_ulong = 0x4004_54d0;

    struct GwNetnsSetup {
        tun_gw: OwnedFd,
        listener: std::net::TcpListener,
        listener_port: u16,
        netns_fd: OwnedFd,
    }

    fn setup_gateway_netns(gw_mtu: usize, sig_fd: i32) -> Res<GwNetnsSetup> {
        if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
            return Err(format!(
                "gateway unshare(CLONE_NEWNET): {}",
                io_err(&std::io::Error::last_os_error())
            ));
        }
        for p in [
            "/proc/sys/net/ipv6/conf/all/disable_ipv6",
            "/proc/sys/net/ipv6/conf/default/disable_ipv6",
        ] {
            std::fs::write(p, "1\n").map_err(|e| format!("gateway {p}: {e}"))?;
        }
        std::fs::write("/proc/sys/net/ipv4/ip_forward", "0\n")
            .map_err(|e| format!("gateway ip_forward: {e}"))?;

        let tun_file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open("/dev/net/tun")
            .map_err(|e| format!("gateway /dev/net/tun: {e}"))?;
        let mut ifr: IfReq = unsafe { std::mem::zeroed() };
        ifr.name[..5].copy_from_slice(b"tun0\0");
        ifr.flags = (libc::IFF_TUN | libc::IFF_NO_PI) as u16;
        if unsafe { libc::ioctl(tun_file.as_raw_fd(), TUNSETIFF, &mut ifr as *mut IfReq) } != 0 {
            return Err(format!(
                "gateway TUNSETIFF(tun0): {}",
                io_err(&std::io::Error::last_os_error())
            ));
        }
        if unsafe { libc::ioctl(tun_file.as_raw_fd(), TUNSETOFFLOAD, 0u64 as libc::c_ulong) } != 0 {
            return Err(format!(
                "gateway TUNSETOFFLOAD(tun0): {}",
                io_err(&std::io::Error::last_os_error())
            ));
        }

        let ctx = crate::netlink::CancelCtx {
            sig_fd,
            cancel_fd: -1,
            deadline: Instant::now() + Duration::from_secs(5),
        };
        let nic_cfg = [crate::netlink::NicNetConfig {
            ifname: "tun0",
            ips: &[(GW_LISTENER_IP, 16)],
            mtu: gw_mtu,
        }];
        let route_cfg = [crate::netlink::RouteNetConfig {
            dst: None,
            gw: None,
            onlink: false,
            nic_idx: 0,
        }];
        crate::netlink::configure_machine_nics("gateway", &nic_cfg, &route_cfg, &ctx)
            .map_err(|e| format!("gateway netlink config: {e}"))?;

        // Bind TCP listener inside netns_gw with TCP_MAXSEG clamped BEFORE listen().
        let lfd = unsafe {
            libc::socket(
                libc::AF_INET,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if lfd < 0 {
            return Err(format!(
                "gateway listener socket: {}",
                io_err(&std::io::Error::last_os_error())
            ));
        }
        let owned_lfd = unsafe { OwnedFd::from_raw_fd(lfd) };
        let one: libc::c_int = 1;
        unsafe {
            libc::setsockopt(
                owned_lfd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        let max_seg: libc::c_int = gw_mtu.saturating_sub(40).clamp(536, 65495) as libc::c_int;
        if unsafe {
            libc::setsockopt(
                owned_lfd.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_MAXSEG,
                (&max_seg as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        } != 0
        {
            return Err(format!(
                "gateway setsockopt(TCP_MAXSEG={max_seg}): {}",
                io_err(&std::io::Error::last_os_error())
            ));
        }
        let sin = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(GW_LISTENER_IP) },
            sin_zero: [0; 8],
        };
        if unsafe {
            libc::bind(
                owned_lfd.as_raw_fd(),
                (&sin as *const libc::sockaddr_in).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        } != 0
        {
            return Err(format!(
                "gateway bind(100.127.0.1:0): {}",
                io_err(&std::io::Error::last_os_error())
            ));
        }
        if unsafe { libc::listen(owned_lfd.as_raw_fd(), 128) } != 0 {
            return Err(format!(
                "gateway listen: {}",
                io_err(&std::io::Error::last_os_error())
            ));
        }
        let mut bound_sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut blen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        if unsafe {
            libc::getsockname(
                owned_lfd.as_raw_fd(),
                (&mut bound_sin as *mut libc::sockaddr_in).cast(),
                &mut blen,
            )
        } != 0
        {
            return Err(format!(
                "gateway getsockname: {}",
                io_err(&std::io::Error::last_os_error())
            ));
        }
        let listener_port = u16::from_be(bound_sin.sin_port);
        let listener = unsafe { std::net::TcpListener::from_raw_fd(owned_lfd.as_raw_fd()) };
        std::mem::forget(owned_lfd);

        let netns_file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC)
            .open("/proc/thread-self/ns/net")
            .map_err(|e| format!("gateway /proc/thread-self/ns/net: {e}"))?;

        Ok(GwNetnsSetup {
            tun_gw: OwnedFd::from(tun_file),
            listener,
            listener_port,
            netns_fd: OwnedFd::from(netns_file),
        })
    }

    pub fn spawn_gateway(
        gwid: usize,
        spec: GatewaySpec,
        min_gw_link_mtu: usize,
        host_local_ips: HashSet<[u8; 4]>,
        sig_fd: i32,
    ) -> Res<GatewayHandle> {
        let gw_mtu = min_gw_link_mtu.clamp(576, 65535);
        let pinned_dns = match spec.dns {
            GatewayDnsMode::Off => None,
            GatewayDnsMode::Ip(ip) => Some(ip),
            GatewayDnsMode::Auto => std::fs::read_to_string(Path::new("/etc/resolv.conf"))
                .ok()
                .and_then(|s| parse_host_resolv_conf(&s)),
        };

        let policy = DestPolicy {
            gw_ip: spec.ip,
            allow_host: spec.allow_host,
            allow_internet: spec.allow_internet,
            pinned_dns,
            host_local_ips,
        };

        // Run netns_gw setup on a dedicated short-lived thread so the gateway Tokio thread
        // stays in the host network namespace (for TcpStream::connect, UdpSocket, ICMP).
        let netns_setup = std::thread::Builder::new()
            .name("gw-netns-setup".into())
            .spawn(move || setup_gateway_netns(gw_mtu, sig_fd))
            .map_err(|e| format!("spawn gw-netns-setup: {e}"))?
            .join()
            .map_err(|_| "gw-netns-setup panicked".to_string())??;

        let to_gw_efd = make_eventfd()?;
        let from_gw_efd = make_eventfd()?;
        let to_gw_efd_dup = unsafe { libc::fcntl(to_gw_efd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if to_gw_efd_dup < 0 {
            return Err(format!("dup to_gw_efd: {}", io_err(&std::io::Error::last_os_error())));
        }
        let to_gw_efd_worker = unsafe { OwnedFd::from_raw_fd(to_gw_efd_dup) };

        let from_gw_efd_dup =
            unsafe { libc::fcntl(from_gw_efd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if from_gw_efd_dup < 0 {
            return Err(format!("dup from_gw_efd: {}", io_err(&std::io::Error::last_os_error())));
        }
        let from_gw_efd_worker = unsafe { OwnedFd::from_raw_fd(from_gw_efd_dup) };

        let (to_gw_tx, to_gw_rx) = mpsc::channel();
        let (from_gw_tx, from_gw_rx) = mpsc::channel();
        let to_gw_budget = Arc::new(QueueBudget::new(GW_QUEUE_MAX_PKTS, ENGINE_TO_GW_MAX_BYTES));
        let from_gw_budget = Arc::new(QueueBudget::new(GW_QUEUE_MAX_PKTS, GW_TO_ENGINE_MAX_BYTES));
        let counters = Arc::new(GatewayLiveCounters::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let w_to_budget = Arc::clone(&to_gw_budget);
        let w_from_budget = Arc::clone(&from_gw_budget);
        let w_counters = Arc::clone(&counters);
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Res<()>>(1);

        let thread = std::thread::Builder::new()
            .name("gateway".into())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .enable_time()
                    .build()
                {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("gateway tokio runtime: {e}")));
                        return;
                    }
                };
                rt.block_on(run_gateway_loop(
                    gwid,
                    spec.max_flows,
                    gw_mtu,
                    policy,
                    netns_setup,
                    to_gw_rx,
                    w_to_budget,
                    to_gw_efd_worker,
                    from_gw_tx,
                    w_from_budget,
                    from_gw_efd_worker,
                    w_counters,
                    shutdown_rx,
                    ready_tx,
                ));
            })
            .map_err(|e| format!("spawn gateway thread: {e}"))?;

        match ready_rx.recv() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                let _ = shutdown_tx.send(true);
                let _ = thread.join();
                return Err(e);
            }
            Err(_) => {
                let _ = shutdown_tx.send(true);
                let _ = thread.join();
                return Err("gateway thread exited during startup".into());
            }
        }

        Ok(GatewayHandle {
            counters,
            to_gw_tx: Some(to_gw_tx),
            to_gw_budget,
            to_gw_efd,
            from_gw_rx,
            from_gw_budget,
            from_gw_efd,
            shutdown_tx,
            thread: Some(thread),
        })
    }

    type TcpClientKey = ([u8; 4], u16, [u8; 4], u16); // (src_ip, src_port, orig_dst_ip, orig_dst_port)
    type NatTuple = ([u8; 4], u16);
    type UdpFlowKey = ([u8; 4], u16, [u8; 4], u16);

    enum TcpFlowState {
        Connecting {
            syn_pkt: Vec<u8>,
            orig_syn: Vec<u8>,
        },
        AwaitingAccept {
            host_stream: Option<TcpStream>,
            deadline: tokio::time::Instant,
        },
        Relaying,
        Closing {
            deadline: tokio::time::Instant,
        },
    }

    struct TcpFlow {
        client_key: TcpClientKey,
        preferred_port: usize,
        orig_src: Option<(usize, u64)>,
        flow_gen: u64,
        abort_handle: Option<tokio::task::AbortHandle>,
        state: TcpFlowState,
    }

    enum InternalEvent {
        TcpConnectDone {
            nat_src: NatTuple,
            flow_gen: u64,
            res: std::io::Result<TcpStream>,
        },
        TcpRelayDone {
            nat_src: NatTuple,
            flow_gen: u64,
        },
        UdpDone {
            key: UdpFlowKey,
            flow_gen: u64,
        },
        IcmpDone {
            flow_gen: u64,
        },
    }

    struct UdpFlow {
        flow_gen: u64,
        orig_src: Option<(usize, u64)>,
        tx: tmpsc::Sender<Vec<u8>>,
        abort_handle: Option<tokio::task::AbortHandle>,
        replied: Arc<AtomicBool>,
        last_active_ms: Arc<AtomicU64>,
    }

    struct GatewayState {
        gwid: usize,
        max_flows: usize,
        gw_mtu: usize,
        boot_at: Instant,
        policy: DestPolicy,
        listener_port: u16,
        tuples: NatTupleAllocator,
        next_gen: u64,
        tcp_by_nat: HashMap<NatTuple, TcpFlow>,
        tcp_by_client: HashMap<TcpClientKey, NatTuple>,
        udp_flows: HashMap<UdpFlowKey, UdpFlow>,
        icmp_active: HashSet<u64>,
        tun_write_q: VecDeque<Vec<u8>>,
        tun_write_bytes: usize,
        icmp_id: u16,
        ip_id: u16,
        counters: Arc<GatewayLiveCounters>,
        from_gw_tx: mpsc::Sender<FromGatewayMsg>,
        from_gw_budget: Arc<QueueBudget>,
        from_gw_efd: OwnedFd,
        internal_tx: tmpsc::UnboundedSender<InternalEvent>,
        shutdown_rx: watch::Receiver<bool>,
        tasks: tokio::task::JoinSet<()>,
    }

    impl GatewayState {
        fn now_ms(&self) -> u64 {
            self.boot_at.elapsed().as_millis() as u64
        }

        fn active_flow_count(&self) -> usize {
            self.tcp_by_nat.len() + self.udp_flows.len() + self.icmp_active.len()
        }

        /// Reclaim one idle or completed flow slot when at `max_flows` capacity so rapid
        /// request/response traffic (such as >8.5 DNS lookups/s) never starves on stale slots.
        fn try_evict_idle_flow(&mut self) -> bool {
            // 1. Prefer evicting the TCP flow in Closing state with the earliest deadline.
            let closing_victim = self
                .tcp_by_nat
                .iter()
                .filter_map(|(&nat_src, f)| match f.state {
                    TcpFlowState::Closing { deadline } => Some((nat_src, deadline)),
                    _ => None,
                })
                .min_by_key(|&(_, dl)| dl)
                .map(|(nat_src, _)| nat_src);
            if let Some(nat_src) = closing_victim {
                self.retire_tcp_flow(nat_src);
                return true;
            }
            // 2. Otherwise evict the oldest already-replied (or >2s idle) UDP flow.
            let now_ms = self.now_ms();
            let udp_victim = self
                .udp_flows
                .iter()
                .filter_map(|(&key, uf)| {
                    let replied = uf.replied.load(Ordering::Relaxed);
                    let last_ms = uf.last_active_ms.load(Ordering::Relaxed);
                    let idle_ms = now_ms.saturating_sub(last_ms);
                    if replied || idle_ms >= 2_000 {
                        Some((key, !replied, last_ms))
                    } else {
                        None
                    }
                })
                .min_by_key(|&(_, not_replied, last_ms)| (not_replied, last_ms))
                .map(|(k, _, _)| k);
            if let Some(key) = udp_victim {
                if let Some(uf) = self.udp_flows.remove(&key) {
                    if let Some(h) = uf.abort_handle {
                        h.abort();
                    }
                    self.update_flow_gauges();
                    return true;
                }
            }
            false
        }

        fn invalidate_machine(&mut self, mid: usize) {
            let tcp_victims: Vec<NatTuple> = self
                .tcp_by_nat
                .iter()
                .filter(|(_, f)| f.orig_src.is_some_and(|(m, _)| m == mid))
                .map(|(&nat_src, _)| nat_src)
                .collect();
            for nat_src in tcp_victims {
                self.retire_tcp_flow(nat_src);
            }
            let udp_victims: Vec<UdpFlowKey> = self
                .udp_flows
                .iter()
                .filter(|(_, u)| u.orig_src.is_some_and(|(m, _)| m == mid))
                .map(|(&k, _)| k)
                .collect();
            for k in udp_victims {
                if let Some(uf) = self.udp_flows.remove(&k) {
                    if let Some(h) = uf.abort_handle {
                        h.abort();
                    }
                }
            }
            self.update_flow_gauges();
        }

        fn update_flow_gauges(&self) {
            self.counters
                .active_tcp_flows
                .store(self.tcp_by_nat.len() as u64, Ordering::Relaxed);
            self.counters
                .active_udp_flows
                .store(self.udp_flows.len() as u64, Ordering::Relaxed);
        }

        fn send_reply_to_engine(
            &self,
            preferred_port: Option<usize>,
            orig_src: Option<(usize, u64)>,
            pkt: Vec<u8>,
        ) {
            let len = pkt.len();
            if !self.from_gw_budget.try_reserve(len) {
                self.counters.drop_overload.fetch_add(1, Ordering::Relaxed);
                return;
            }
            if self
                .from_gw_tx
                .send(FromGatewayMsg {
                    gwid: self.gwid,
                    preferred_port,
                    orig_src,
                    pkt,
                })
                .is_err()
            {
                self.from_gw_budget.release(len);
                return;
            }
            let _ = crate::write_all(self.from_gw_efd.as_raw_fd(), &1u64.to_ne_bytes());
        }

        fn enqueue_tun_write(&mut self, pkt: Vec<u8>) {
            let len = pkt.len();
            if self.tun_write_q.len() >= GW_QUEUE_MAX_PKTS
                || self.tun_write_bytes.saturating_add(len) > TUN_GW_WRITE_MAX_BYTES
            {
                self.counters.drop_overload.fetch_add(1, Ordering::Relaxed);
                return;
            }
            self.tun_write_bytes += len;
            self.tun_write_q.push_back(pkt);
        }

        fn retire_tcp_flow(&mut self, nat_src: NatTuple) {
            if let Some(flow) = self.tcp_by_nat.remove(&nat_src) {
                if let Some(h) = flow.abort_handle {
                    h.abort();
                }
                self.tcp_by_client.remove(&flow.client_key);
                self.tuples.release(nat_src, Instant::now());
                self.update_flow_gauges();
            }
        }

        fn handle_from_engine(&mut self, msg: ToGatewayMsg) {
            match msg {
                ToGatewayMsg::Packet { in_port, orig_src, pkt } => {
                    self.handle_outbound_packet(in_port, orig_src, pkt);
                }
                ToGatewayMsg::ReverseIcmpFragNeeded { pkt } => {
                    self.handle_reverse_frag_needed(pkt);
                }
                ToGatewayMsg::InvalidateMachine { mid } => {
                    self.invalidate_machine(mid);
                }
            }
        }

        fn handle_reverse_frag_needed(&mut self, pkt: Vec<u8>) {
            let listener_port = self.listener_port;
            if let Some(out) = rewrite_reverse_frag_needed(
                &pkt,
                |client_key| self.tcp_by_client.get(&client_key).copied(),
                listener_port,
            ) {
                self.enqueue_tun_write(out);
            }
        }

        fn handle_outbound_packet(
            &mut self,
            in_port: usize,
            orig_src: Option<(usize, u64)>,
            pkt: Vec<u8>,
        ) {
            let vp = match validate_packet(&pkt) {
                Ok(v) => v,
                Err(_) => {
                    self.counters.drop_policy.fetch_add(1, Ordering::Relaxed);
                    return;
                }
            };

            match vp.transport {
                TransportMeta::Tcp { src_port, dst_port, flags, .. } => {
                    let client_key = (vp.src, src_port, vp.dst, dst_port);
                    if let Some(&nat_src) = self.tcp_by_client.get(&client_key) {
                        let stale_epoch = self
                            .tcp_by_nat
                            .get(&nat_src)
                            .is_some_and(|f| f.orig_src != orig_src);
                        if stale_epoch {
                            self.retire_tcp_flow(nat_src);
                        } else if let Some(flow) = self.tcp_by_nat.get_mut(&nat_src) {
                            let is_rst = (flags & 0x04) != 0;
                            match flow.state {
                                TcpFlowState::Connecting { .. } => {
                                    if is_rst {
                                        // Invalidates flow_gen by removing before connect completes.
                                        self.retire_tcp_flow(nat_src);
                                    }
                                    return;
                                }
                                TcpFlowState::AwaitingAccept { .. }
                                | TcpFlowState::Relaying
                                | TcpFlowState::Closing { .. } => {
                                    let mut fwd = pkt;
                                    rewrite_ipv4_nat(
                                        &mut fwd,
                                        nat_src.0,
                                        GW_LISTENER_IP,
                                        nat_src.1,
                                        self.listener_port,
                                    );
                                    self.enqueue_tun_write(fwd);
                                    if is_rst {
                                        if let Some(f) = self.tcp_by_nat.get_mut(&nat_src) {
                                            if let Some(h) = f.abort_handle.take() {
                                                h.abort();
                                            }
                                            f.state = TcpFlowState::Closing {
                                                deadline: tokio::time::Instant::now()
                                                    + Duration::from_secs(2),
                                            };
                                        }
                                    }
                                    return;
                                }
                            }
                        }
                    }

                    // Unknown TCP flow.
                    let is_syn = (flags & 0x02) != 0;
                    let is_ack = (flags & 0x10) != 0;
                    let is_rst = (flags & 0x04) != 0;
                    if is_rst {
                        return;
                    }
                    let target = match classify_dest(&self.policy, vp.dst, 6, dst_port) {
                        DestAction::Allow(ip, p) => SocketAddrV4::new(Ipv4Addr::from(ip), p),
                        DestAction::Deny | DestAction::LocalEcho => {
                            self.counters.drop_policy.fetch_add(1, Ordering::Relaxed);
                            if let Some(rst) = synthesize_tcp_rst(&pkt, &vp) {
                                self.send_reply_to_engine(Some(in_port), orig_src, rst);
                            }
                            return;
                        }
                    };
                    if !is_syn || is_ack {
                        if let Some(rst) = synthesize_tcp_rst(&pkt, &vp) {
                            self.send_reply_to_engine(Some(in_port), orig_src, rst);
                        }
                        return;
                    }
                    if self.active_flow_count() >= self.max_flows && !self.try_evict_idle_flow() {
                        self.counters.drop_overload.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    let Some(nat_src) = self.tuples.allocate(Instant::now()) else {
                        self.counters.drop_overload.fetch_add(1, Ordering::Relaxed);
                        return;
                    };
                    self.next_gen += 1;
                    let flow_gen = self.next_gen;

                    let mut syn_pkt = pkt.clone();
                    rewrite_ipv4_nat(
                        &mut syn_pkt,
                        nat_src.0,
                        GW_LISTENER_IP,
                        nat_src.1,
                        self.listener_port,
                    );

                    let tx = self.internal_tx.clone();
                    let mut srx = self.shutdown_rx.clone();
                    let abort_handle = self.tasks.spawn(async move {
                        let res = tokio::select! {
                            biased;
                            _ = srx.changed() => return,
                            r = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(target)) => {
                                match r {
                                    Ok(res) => res,
                                    Err(_) => Err(std::io::Error::new(ErrorKind::TimedOut, "connect timeout")),
                                }
                            }
                        };
                        let _ = tx.send(InternalEvent::TcpConnectDone { nat_src, flow_gen, res });
                    });

                    self.tcp_by_client.insert(client_key, nat_src);
                    self.tcp_by_nat.insert(
                        nat_src,
                        TcpFlow {
                            client_key,
                            preferred_port: in_port,
                            orig_src,
                            flow_gen,
                            abort_handle: Some(abort_handle),
                            state: TcpFlowState::Connecting {
                                syn_pkt,
                                orig_syn: pkt,
                            },
                        },
                    );
                    self.update_flow_gauges();
                }
                TransportMeta::Udp { src_port, dst_port, udp_len } => {
                    let target = match classify_dest(&self.policy, vp.dst, 17, dst_port) {
                        DestAction::Allow(ip, p) => SocketAddrV4::new(Ipv4Addr::from(ip), p),
                        DestAction::Deny | DestAction::LocalEcho => {
                            self.counters.drop_policy.fetch_add(1, Ordering::Relaxed);
                            return;
                        }
                    };
                    let key = (vp.src, src_port, vp.dst, dst_port);
                    let payload = pkt[vp.ihl + 8..vp.ihl + udp_len].to_vec();
                    let now_ms = self.now_ms();
                    if let Some(uf) = self.udp_flows.get(&key) {
                        if uf.orig_src == orig_src {
                            uf.last_active_ms.store(now_ms, Ordering::Relaxed);
                            if uf.tx.try_send(payload).is_err() {
                                self.counters.drop_overload.fetch_add(1, Ordering::Relaxed);
                            }
                            return;
                        }
                        if let Some(old) = self.udp_flows.remove(&key) {
                            if let Some(h) = old.abort_handle {
                                h.abort();
                            }
                            self.update_flow_gauges();
                        }
                    }
                    if self.active_flow_count() >= self.max_flows && !self.try_evict_idle_flow() {
                        self.counters.drop_overload.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    self.next_gen += 1;
                    let flow_gen = self.next_gen;
                    let (utx, mut urx) = tmpsc::channel::<Vec<u8>>(64);
                    let _ = utx.try_send(payload);
                    let replied = Arc::new(AtomicBool::new(false));
                    let last_active_ms = Arc::new(AtomicU64::new(now_ms));
                    let replied_t = Arc::clone(&replied);
                    let last_active_t = Arc::clone(&last_active_ms);
                    let boot_at = self.boot_at;
                    let gw_mtu = self.gw_mtu;

                    let gwid = self.gwid;
                    let int_tx = self.internal_tx.clone();
                    let f_tx = self.from_gw_tx.clone();
                    let f_budget = Arc::clone(&self.from_gw_budget);
                    let f_efd = self.from_gw_efd.as_raw_fd();
                    let ctrs = Arc::clone(&self.counters);
                    let mut srx = self.shutdown_rx.clone();
                    let mut ip_id = self.ip_id;
                    self.ip_id = self.ip_id.wrapping_add(1);

                    let abort_handle = self.tasks.spawn(async move {
                        let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
                            let _ = int_tx.send(InternalEvent::UdpDone { key, flow_gen });
                            return;
                        };
                        if sock.connect(target).await.is_err() {
                            let _ = int_tx.send(InternalEvent::UdpDone { key, flow_gen });
                            return;
                        }
                        let mut rbuf = vec![0u8; 65_535];
                        let is_dns = key.3 == 53;
                        let mut idle = Duration::from_secs(60);
                        let mut deadline = tokio::time::Instant::now() + idle;
                        loop {
                            tokio::select! {
                                biased;
                                _ = srx.changed() => break,
                                _ = tokio::time::sleep_until(deadline) => break,
                                out_opt = urx.recv() => {
                                    let Some(data) = out_opt else { break };
                                    if sock.send(&data).await.is_err() {
                                        break;
                                    }
                                    last_active_t.store(boot_at.elapsed().as_millis() as u64, Ordering::Relaxed);
                                    deadline = tokio::time::Instant::now() + idle;
                                }
                                recv_res = sock.recv(&mut rbuf) => {
                                    match recv_res {
                                        Ok(n) => {
                                            replied_t.store(true, Ordering::Relaxed);
                                            last_active_t.store(boot_at.elapsed().as_millis() as u64, Ordering::Relaxed);
                                            if is_dns {
                                                idle = Duration::from_secs(5);
                                            }
                                            deadline = tokio::time::Instant::now() + idle;
                                            ip_id = ip_id.wrapping_add(1);
                                            let frags = build_udp_ipv4_packets(
                                                key.2, key.0, key.3, key.1, &rbuf[..n], ip_id, gw_mtu,
                                            );
                                            let mut closed = false;
                                            for reply in frags {
                                                let rlen = reply.len();
                                                if f_budget.try_reserve(rlen) {
                                                    if f_tx.send(FromGatewayMsg {
                                                        gwid,
                                                        preferred_port: Some(in_port),
                                                        orig_src,
                                                        pkt: reply,
                                                    }).is_err() {
                                                        f_budget.release(rlen);
                                                        closed = true;
                                                        break;
                                                    }
                                                    let _ = crate::write_all(f_efd, &1u64.to_ne_bytes());
                                                } else {
                                                    ctrs.drop_overload.fetch_add(1, Ordering::Relaxed);
                                                    break;
                                                }
                                            }
                                            if closed {
                                                break;
                                            }
                                        }
                                        Err(_) => break,
                                    }
                                }
                            }
                        }
                        let _ = int_tx.send(InternalEvent::UdpDone { key, flow_gen });
                    });

                    self.udp_flows.insert(
                        key,
                        UdpFlow {
                            flow_gen,
                            orig_src,
                            tx: utx,
                            abort_handle: Some(abort_handle),
                            replied,
                            last_active_ms,
                        },
                    );
                    self.update_flow_gauges();
                }
                TransportMeta::Icmp { icmp_type, icmp_code, id: orig_icmp_id, .. } => {
                    match classify_dest(&self.policy, vp.dst, 1, 0) {
                        DestAction::LocalEcho => {
                            if icmp_type == 8 && icmp_code == 0 {
                                if let Some(reply) = crate::packet::build_icmp_echo_reply(
                                    &pkt,
                                    self.policy.gw_ip,
                                    &mut self.icmp_id,
                                ) {
                                    self.send_reply_to_engine(Some(in_port), orig_src, reply);
                                }
                            }
                        }
                        DestAction::Allow(target_ip, _) => {
                            if icmp_type != 8 || icmp_code != 0 {
                                return;
                            }
                            if self.active_flow_count() >= self.max_flows
                                && !self.try_evict_idle_flow()
                            {
                                self.counters.drop_overload.fetch_add(1, Ordering::Relaxed);
                                return;
                            }
                            self.next_gen += 1;
                            let flow_gen = self.next_gen;
                            self.icmp_active.insert(flow_gen);
                            let icmp_payload = pkt[vp.ihl..vp.total_len].to_vec();
                            let src_ip = vp.src;
                            let dst_ip = vp.dst;
                            let gwid = self.gwid;
                            let int_tx = self.internal_tx.clone();
                            let f_tx = self.from_gw_tx.clone();
                            let f_budget = Arc::clone(&self.from_gw_budget);
                            let f_efd = self.from_gw_efd.as_raw_fd();
                            let ctrs = Arc::clone(&self.counters);
                            let mut srx = self.shutdown_rx.clone();
                            let ip_id = self.ip_id;
                            self.ip_id = self.ip_id.wrapping_add(1);

                            self.tasks.spawn(async move {
                                let _ = run_icmp_ping(
                                    gwid,
                                    in_port,
                                    orig_src,
                                    src_ip,
                                    dst_ip,
                                    target_ip,
                                    orig_icmp_id,
                                    icmp_payload,
                                    ip_id,
                                    f_tx,
                                    f_budget,
                                    f_efd,
                                    ctrs,
                                    &mut srx,
                                )
                                .await;
                                let _ = int_tx.send(InternalEvent::IcmpDone { flow_gen });
                            });
                        }
                        DestAction::Deny => {
                            self.counters.drop_policy.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }

        fn handle_from_tun(&mut self, pkt: &[u8]) {
            let Ok(vp) = validate_packet(pkt) else {
                return;
            };
            let TransportMeta::Tcp { dst_port, .. } = vp.transport else {
                return;
            };
            if vp.src != GW_LISTENER_IP {
                return;
            }
            let nat_src = (vp.dst, dst_port);
            let Some(flow) = self.tcp_by_nat.get(&nat_src) else {
                return;
            };
            let mut reply = pkt.to_vec();
            rewrite_ipv4_nat(
                &mut reply,
                flow.client_key.2,
                flow.client_key.0,
                flow.client_key.3,
                flow.client_key.1,
            );
            self.send_reply_to_engine(Some(flow.preferred_port), flow.orig_src, reply);
        }

        fn handle_internal(&mut self, ev: InternalEvent) {
            match ev {
                InternalEvent::TcpConnectDone { nat_src, flow_gen, res } => {
                    let Some(flow) = self.tcp_by_nat.get_mut(&nat_src) else {
                        return;
                    };
                    if flow.flow_gen != flow_gen {
                        return;
                    }
                    let TcpFlowState::Connecting { syn_pkt, orig_syn, .. } =
                        std::mem::replace(&mut flow.state, TcpFlowState::Relaying)
                    else {
                        return;
                    };
                    match res {
                        Ok(host_stream) => {
                            let _ = host_stream.set_nodelay(true);
                            flow.state = TcpFlowState::AwaitingAccept {
                                host_stream: Some(host_stream),
                                deadline: tokio::time::Instant::now() + Duration::from_secs(5),
                            };
                            self.enqueue_tun_write(syn_pkt);
                        }
                        Err(e) => {
                            let preferred_port = flow.preferred_port;
                            let orig_src = flow.orig_src;
                            let gw_ip = self.policy.gw_ip;
                            if e.kind() == ErrorKind::ConnectionRefused {
                                if let Ok(vp) = validate_packet(&orig_syn) {
                                    if let Some(rst) = synthesize_tcp_rst(&orig_syn, &vp) {
                                        self.send_reply_to_engine(
                                            Some(preferred_port),
                                            orig_src,
                                            rst,
                                        );
                                    }
                                }
                            } else {
                                let bcast = HashSet::new();
                                if let Some(icmp) = build_icmp_error(
                                    &orig_syn,
                                    3,
                                    1,
                                    [0; 4],
                                    gw_ip,
                                    &bcast,
                                    &mut self.icmp_id,
                                ) {
                                    self.send_reply_to_engine(
                                        Some(preferred_port),
                                        orig_src,
                                        icmp,
                                    );
                                }
                            }
                            self.retire_tcp_flow(nat_src);
                        }
                    }
                }
                InternalEvent::TcpRelayDone { nat_src, flow_gen } => {
                    if let Some(flow) = self.tcp_by_nat.get_mut(&nat_src) {
                        if flow.flow_gen == flow_gen {
                            flow.state = TcpFlowState::Closing {
                                deadline: tokio::time::Instant::now() + Duration::from_secs(10),
                            };
                        }
                    }
                }
                InternalEvent::UdpDone { key, flow_gen } => {
                    if self.udp_flows.get(&key).is_some_and(|u| u.flow_gen == flow_gen) {
                        self.udp_flows.remove(&key);
                        self.update_flow_gauges();
                    }
                }
                InternalEvent::IcmpDone { flow_gen } => {
                    self.icmp_active.remove(&flow_gen);
                }
            }
        }

        fn handle_accept(&mut self, gw_stream: TcpStream, peer: SocketAddrV4) {
            let nat_src = (peer.ip().octets(), peer.port());
            let Some(flow) = self.tcp_by_nat.get_mut(&nat_src) else {
                drop(gw_stream);
                return;
            };
            let TcpFlowState::AwaitingAccept { ref mut host_stream, .. } = flow.state else {
                drop(gw_stream);
                return;
            };
            let Some(host_stream) = host_stream.take() else {
                drop(gw_stream);
                return;
            };
            let _ = gw_stream.set_nodelay(true);
            let flow_gen = flow.flow_gen;
            flow.state = TcpFlowState::Relaying;

            let int_tx = self.internal_tx.clone();
            let mut srx = self.shutdown_rx.clone();
            let abort_handle = self.tasks.spawn(async move {
                let (mut gr, mut gw) = gw_stream.into_split();
                let (mut hr, mut hw) = host_stream.into_split();
                let c2s = async {
                    let _ = tokio::io::copy(&mut gr, &mut hw).await;
                    let _ = hw.shutdown().await;
                };
                let s2c = async {
                    let _ = tokio::io::copy(&mut hr, &mut gw).await;
                    let _ = gw.shutdown().await;
                };
                tokio::select! {
                    biased;
                    _ = srx.changed() => {
                        let _ = int_tx.send(InternalEvent::TcpRelayDone { nat_src, flow_gen });
                        return;
                    }
                    _ = async { tokio::join!(c2s, s2c); } => {}
                }
                // Wait for the gateway-side kernel TCP send buffer (TIOCOUTQ) to drain
                // over slow simulated links before starting the 10s Closing countdown,
                // preventing premature truncation of slow downloads.
                if let Ok(reunited) = gr.reunite(gw) {
                    let fd = reunited.as_raw_fd();
                    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(120);
                    loop {
                        let mut outq: libc::c_int = 0;
                        let rc = unsafe { libc::ioctl(fd, libc::TIOCOUTQ, &mut outq) };
                        if rc != 0 || outq <= 0 {
                            break;
                        }
                        if reunited.take_error().ok().flatten().is_some() {
                            break;
                        }
                        if tokio::time::Instant::now() >= drain_deadline {
                            break;
                        }
                        tokio::select! {
                            biased;
                            _ = srx.changed() => break,
                            _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                        }
                    }
                }
                let _ = int_tx.send(InternalEvent::TcpRelayDone { nat_src, flow_gen });
            });
            flow.abort_handle = Some(abort_handle);
        }

        fn sweep_tcp_deadlines(&mut self, now: tokio::time::Instant) -> Option<tokio::time::Instant> {
            let mut expired = Vec::new();
            let mut next_dl: Option<tokio::time::Instant> = None;
            for (&nat_src, flow) in &self.tcp_by_nat {
                let dl = match flow.state {
                    TcpFlowState::AwaitingAccept { deadline, .. }
                    | TcpFlowState::Closing { deadline } => Some(deadline),
                    TcpFlowState::Connecting { .. } | TcpFlowState::Relaying => None,
                };
                if let Some(d) = dl {
                    if now >= d {
                        expired.push(nat_src);
                    } else {
                        next_dl = Some(next_dl.map_or(d, |m| m.min(d)));
                    }
                }
            }
            for nat_src in expired {
                self.retire_tcp_flow(nat_src);
            }
            next_dl
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_icmp_ping(
        gwid: usize,
        in_port: usize,
        orig_src: Option<(usize, u64)>,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        target_ip: [u8; 4],
        orig_icmp_id: u16,
        icmp_payload: Vec<u8>,
        ip_id: u16,
        from_gw_tx: mpsc::Sender<FromGatewayMsg>,
        from_gw_budget: Arc<QueueBudget>,
        from_gw_efd: i32,
        counters: Arc<GatewayLiveCounters>,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) {
        let fd = unsafe {
            libc::socket(
                libc::AF_INET,
                libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::IPPROTO_ICMP,
            )
        };
        if fd < 0 {
            counters.drop_policy.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let sin = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(target_ip) },
            sin_zero: [0; 8],
        };
        if unsafe {
            libc::connect(
                owned.as_raw_fd(),
                (&sin as *const libc::sockaddr_in).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        } != 0
        {
            return;
        }
        let Ok(afd) = (unsafe { AsyncFd::register(owned) }) else { return };
        let sent = loop {
            match afd.try_io(Interest::WRITABLE, |inner| {
                let n = unsafe {
                    libc::send(
                        inner.as_raw_fd(),
                        icmp_payload.as_ptr().cast(),
                        icmp_payload.len(),
                        0,
                    )
                };
                if n < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(_) => break true,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    tokio::select! {
                        biased;
                        _ = shutdown_rx.changed() => break false,
                        r = afd.writable() => if r.is_err() { break false; },
                    }
                }
                Err(_) => break false,
            }
        };
        if !sent {
            return;
        }
        let mut rbuf = vec![0u8; 4096];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let n = tokio::select! {
                biased;
                _ = shutdown_rx.changed() => return,
                _ = tokio::time::sleep_until(deadline) => return,
                r = afd.readable() => match r {
                    Ok(mut guard) => {
                        match guard.try_io(|inner| {
                            let n = unsafe {
                                libc::recv(inner.get_ref().as_raw_fd(), rbuf.as_mut_ptr().cast(), rbuf.len(), 0)
                            };
                            if n < 0 { Err(std::io::Error::last_os_error()) } else { Ok(n as usize) }
                        }) {
                            Ok(Ok(n)) => n,
                            Ok(Err(_)) => return,
                            Err(_wb) => continue,
                        }
                    }
                    Err(_) => return,
                }
            };
            if n < 8 || rbuf[0] != 0 || rbuf[1] != 0 {
                continue;
            }
            let total_len = 20 + n;
            let mut out = Vec::with_capacity(total_len);
            out.extend_from_slice(&[0x45, 0x00]);
            out.extend_from_slice(&(total_len as u16).to_be_bytes());
            out.extend_from_slice(&ip_id.to_be_bytes());
            out.extend_from_slice(&[0x40, 0x00, 64, 1, 0x00, 0x00]);
            out.extend_from_slice(&dst_ip);
            out.extend_from_slice(&src_ip);
            let ip_cksum = checksum(&out[..20]);
            out[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
            out.extend_from_slice(&rbuf[..n]);
            out[24..26].copy_from_slice(&orig_icmp_id.to_be_bytes());
            out[22..24].copy_from_slice(&[0, 0]);
            let icmp_cksum = checksum(&out[20..]);
            out[22..24].copy_from_slice(&icmp_cksum.to_be_bytes());

            if from_gw_budget.try_reserve(out.len()) {
                let len = out.len();
                if from_gw_tx
                    .send(FromGatewayMsg {
                        gwid,
                        preferred_port: Some(in_port),
                        orig_src,
                        pkt: out,
                    })
                    .is_err()
                {
                    from_gw_budget.release(len);
                    return;
                }
                let _ = crate::write_all(from_gw_efd, &1u64.to_ne_bytes());
            } else {
                counters.drop_overload.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_gateway_loop(
        gwid: usize,
        max_flows: usize,
        gw_mtu: usize,
        policy: DestPolicy,
        netns_setup: GwNetnsSetup,
        to_gw_rx: mpsc::Receiver<ToGatewayMsg>,
        to_gw_budget: Arc<QueueBudget>,
        to_gw_efd: OwnedFd,
        from_gw_tx: mpsc::Sender<FromGatewayMsg>,
        from_gw_budget: Arc<QueueBudget>,
        from_gw_efd: OwnedFd,
        counters: Arc<GatewayLiveCounters>,
        mut shutdown_rx: watch::Receiver<bool>,
        ready_tx: mpsc::SyncSender<Res<()>>,
    ) {
        let _netns_pin = netns_setup.netns_fd;
        if let Err(e) = netns_setup.listener.set_nonblocking(true) {
            let _ = ready_tx.send(Err(format!("gateway listener nonblocking: {e}")));
            return;
        }
        let listener = match TcpListener::from_std(netns_setup.listener) {
            Ok(l) => l,
            Err(e) => {
                let _ = ready_tx.send(Err(format!("gateway tokio listener: {e}")));
                return;
            }
        };
        let tun_afd = match unsafe { AsyncFd::register(netns_setup.tun_gw) } {
            Ok(a) => a,
            Err(e) => {
                let _ = ready_tx.send(Err(format!("gateway tun AsyncFd: {e}")));
                return;
            }
        };
        let efd_afd = match unsafe { AsyncFd::register_with_interest(to_gw_efd, Interest::READABLE) } {
            Ok(a) => a,
            Err(e) => {
                let _ = ready_tx.send(Err(format!("gateway efd AsyncFd: {e}")));
                return;
            }
        };

        let (internal_tx, mut internal_rx) = tmpsc::unbounded_channel();
        let mut st = GatewayState {
            gwid,
            max_flows,
            gw_mtu,
            boot_at: Instant::now(),
            policy,
            listener_port: netns_setup.listener_port,
            tuples: NatTupleAllocator::new(),
            next_gen: 0,
            tcp_by_nat: HashMap::new(),
            tcp_by_client: HashMap::new(),
            udp_flows: HashMap::new(),
            icmp_active: HashSet::new(),
            tun_write_q: VecDeque::new(),
            tun_write_bytes: 0,
            icmp_id: 0,
            ip_id: 0,
            counters,
            from_gw_tx,
            from_gw_budget,
            from_gw_efd,
            internal_tx,
            shutdown_rx: shutdown_rx.clone(),
            tasks: tokio::task::JoinSet::new(),
        };

        let _ = ready_tx.send(Ok(()));

        let mut tun_rbuf = vec![0u8; 65_536];
        loop {
            while st.tasks.try_join_next().is_some() {}
            if *shutdown_rx.borrow() {
                break;
            }

            // Flush any queued packets into tun_gw before sleeping.
            while let Some(front) = st.tun_write_q.front() {
                let res = tun_afd.try_io(Interest::WRITABLE, |inner| {
                    let w = unsafe {
                        libc::write(
                            inner.as_raw_fd(),
                            front.as_ptr().cast(),
                            front.len(),
                        )
                    };
                    if w < 0 {
                        Err(std::io::Error::last_os_error())
                    } else {
                        Ok(w as usize)
                    }
                });
                match res {
                    Ok(_) => {
                        if let Some(popped) = st.tun_write_q.pop_front() {
                            st.tun_write_bytes -= popped.len();
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(_) => {
                        if let Some(popped) = st.tun_write_q.pop_front() {
                            st.tun_write_bytes -= popped.len();
                        }
                    }
                }
            }

            let next_dl = st.sweep_tcp_deadlines(tokio::time::Instant::now());
            let has_tun_writes = !st.tun_write_q.is_empty();

            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => break,
                _ = async {
                    if let Some(dl) = next_dl {
                        tokio::time::sleep_until(dl).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
                res = efd_afd.readable() => {
                    if let Ok(mut guard) = res {
                        let _ = guard.try_io(|inner| {
                            let mut b = [0u8; 8];
                            let r = unsafe { libc::read(inner.get_ref().as_raw_fd(), b.as_mut_ptr().cast(), 8) };
                            if r < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
                        });
                        while let Ok(msg) = to_gw_rx.try_recv() {
                            let len = msg.pkt_len();
                            if len > 0 {
                                to_gw_budget.release(len);
                            }
                            st.handle_from_engine(msg);
                        }
                    }
                }
                ev_opt = internal_rx.recv() => {
                    if let Some(ev) = ev_opt {
                        st.handle_internal(ev);
                        while let Ok(ev2) = internal_rx.try_recv() {
                            st.handle_internal(ev2);
                        }
                    }
                }
                acc_res = listener.accept() => {
                    if let Ok((stream, addr)) = acc_res {
                        if let std::net::SocketAddr::V4(v4) = addr {
                            st.handle_accept(stream, v4);
                        }
                    }
                }
                res = tun_afd.readable() => {
                    if let Ok(mut guard) = res {
                        let _ = guard.try_io(|inner| {
                            for _ in 0..64 {
                                let n = unsafe {
                                    libc::read(inner.get_ref().as_raw_fd(), tun_rbuf.as_mut_ptr().cast(), tun_rbuf.len())
                                };
                                if n < 0 {
                                    return Err(std::io::Error::last_os_error());
                                }
                                if n == 0 {
                                    break;
                                }
                                st.handle_from_tun(&tun_rbuf[..n as usize]);
                            }
                            Ok(())
                        });
                    }
                }
                _ = async {
                    if has_tun_writes {
                        let _ = tun_afd.writable().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
            }
        }

        // Shutdown: drain bounded by 2s deadline, then abort stragglers & drop descriptors.
        drop(listener);
        let mut tasks = st.tasks;
        let drain = async {
            while tasks.join_next().await.is_some() {}
        };
        if tokio::time::timeout(Duration::from_secs(2), drain).await.is_err() {
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }
        drop(st.udp_flows);
        drop(st.tcp_by_nat);
        drop(tun_afd);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_tcp_syn(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
        let total_len = (20 + 20 + payload.len()) as u16;
        let mut pkt = vec![0u8; total_len as usize];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        let ip_c = checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_c.to_be_bytes());

        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[24..28].copy_from_slice(&seq.to_be_bytes());
        pkt[32] = 5 << 4;
        pkt[33] = 0x02; // SYN
        pkt[34..36].copy_from_slice(&64240u16.to_be_bytes());
        pkt[40..].copy_from_slice(payload);
        let tcp_c = transport_checksum(src, dst, 6, &pkt[20..]);
        pkt[36..38].copy_from_slice(&tcp_c.to_be_bytes());
        pkt
    }

    #[test]
    fn incremental_rfc1624_rewrite_matches_full_checksums_both_directions() {
        // TCP forward and reverse
        let mut tcp = make_tcp_syn([10, 0, 0, 1], [100, 64, 0, 1], 43210, 8080, 0x1122_3344, b"hello");
        assert!(validate_packet(&tcp).is_ok());
        rewrite_ipv4_nat(&mut tcp, [100, 127, 0, 2], [100, 127, 0, 1], 10000, 45678);
        assert_eq!(checksum(&tcp[..20]), 0);
        assert_eq!(transport_checksum([100, 127, 0, 2], [100, 127, 0, 1], 6, &tcp[20..]), 0);
        assert!(validate_packet(&tcp).is_ok());

        // Reverse rewrite back to client
        rewrite_ipv4_nat(&mut tcp, [100, 64, 0, 1], [10, 0, 0, 1], 8080, 43210);
        assert_eq!(checksum(&tcp[..20]), 0);
        assert_eq!(transport_checksum([100, 64, 0, 1], [10, 0, 0, 1], 6, &tcp[20..]), 0);
        assert!(validate_packet(&tcp).is_ok());

        // UDP forward & reverse including 0x0000 -> 0xffff check and odd payload length
        let mut udp = build_udp_ipv4_packet([10, 0, 0, 1], [100, 64, 0, 1], 5000, 53, b"odd", 1).unwrap();
        assert!(validate_packet(&udp).is_ok());
        rewrite_ipv4_nat(&mut udp, [100, 127, 0, 9], [127, 0, 0, 53], 12345, 53);
        assert_eq!(checksum(&udp[..20]), 0);
        assert_eq!(transport_checksum([100, 127, 0, 9], [127, 0, 0, 53], 17, &udp[20..]), 0);
        assert!(validate_packet(&udp).is_ok());

        // Force a UDP packet whose rewritten checksum lands on 0x0000 -> must become 0xffff!
        let mut udp_zero = build_udp_ipv4_packet([10, 0, 0, 1], [10, 0, 0, 2], 1, 2, &[0, 0], 1).unwrap();
        let target_src = [100, 127, 0, 2];
        let target_dst = [100, 127, 0, 1];
        // Build the target packet, zero its UDP checksum field, and pick fix_word = transport_checksum(...)
        // so that (!fix_word_sum + fix_word) == 0xffff -> ~0xffff == 0x0000.
        let mut probe = build_udp_ipv4_packet(target_src, target_dst, 10000, 20000, &[0, 0], 1).unwrap();
        probe[26..28].copy_from_slice(&[0, 0]);
        let fix_word = transport_checksum(target_src, target_dst, 17, &probe[20..]);
        udp_zero[28..30].copy_from_slice(&fix_word.to_be_bytes());
        udp_zero[26..28].copy_from_slice(&[0, 0]);
        let orig_c = transport_checksum([10, 0, 0, 1], [10, 0, 0, 2], 17, &udp_zero[20..]);
        udp_zero[26..28].copy_from_slice(&orig_c.to_be_bytes());
        rewrite_ipv4_nat(&mut udp_zero, target_src, target_dst, 10000, 20000);
        assert_eq!(u16::from_be_bytes([udp_zero[26], udp_zero[27]]), 0xffff);
        assert_eq!(transport_checksum(target_src, target_dst, 17, &udp_zero[20..]), 0);
    }

    #[test]
    fn strict_validation_rejects_fragments_bad_checksums_and_bad_lengths() {
        let syn = make_tcp_syn([10, 0, 0, 1], [1, 1, 1, 1], 1234, 80, 100, b"hi");
        assert!(validate_packet(&syn).is_ok());

        // Fragmented (MF=1)
        let mut frag = syn.clone();
        frag[6] |= 0x20;
        frag[10..12].copy_from_slice(&[0, 0]);
        let hc = checksum(&frag[..20]);
        frag[10..12].copy_from_slice(&hc.to_be_bytes());
        assert_eq!(validate_packet(&frag), Err(DropReason::Malformed));

        // Bad IP checksum
        let mut bad_ip = syn.clone();
        bad_ip[10] ^= 1;
        assert_eq!(validate_packet(&bad_ip), Err(DropReason::BadChecksum));

        // Bad TCP checksum
        let mut bad_tcp = syn.clone();
        bad_tcp[37] ^= 1;
        assert_eq!(validate_packet(&bad_tcp), Err(DropReason::BadChecksum));

        // Invalid TCP data offset (< 20)
        let mut bad_doff = syn.clone();
        bad_doff[32] = 4 << 4;
        bad_doff[36..38].copy_from_slice(&[0, 0]);
        let tc = transport_checksum([10, 0, 0, 1], [1, 1, 1, 1], 6, &bad_doff[20..]);
        bad_doff[36..38].copy_from_slice(&tc.to_be_bytes());
        assert_eq!(validate_packet(&bad_doff), Err(DropReason::Malformed));

        // Invalid UDP length
        let mut bad_udp = build_udp_ipv4_packet([10, 0, 0, 1], [1, 1, 1, 1], 5000, 53, b"abc", 1).unwrap();
        bad_udp[24..26].copy_from_slice(&7u16.to_be_bytes());
        assert_eq!(validate_packet(&bad_udp), Err(DropReason::Malformed));
    }

    #[test]
    fn rfc793_rst_synthesis_with_and_without_ack() {
        // SYN (no ACK) -> RST|ACK, seq=0, ack=in_seq+1
        let syn = make_tcp_syn([10, 0, 0, 1], [100, 64, 0, 1], 4000, 9999, 500, b"");
        let vp = validate_packet(&syn).unwrap();
        let rst = synthesize_tcp_rst(&syn, &vp).unwrap();
        let rvp = validate_packet(&rst).unwrap();
        assert_eq!(rvp.src, [100, 64, 0, 1]);
        assert_eq!(rvp.dst, [10, 0, 0, 1]);
        assert_eq!(
            rvp.transport,
            TransportMeta::Tcp {
                src_port: 9999,
                dst_port: 4000,
                seq: 0,
                ack: 501,
                doff: 20,
                flags: 0x14,
            }
        );

        // ACK with payload -> RST only, seq=in_ack, ack=0
        let mut ack_pkt = make_tcp_syn([10, 0, 0, 1], [100, 64, 0, 1], 4000, 9999, 500, b"abc");
        ack_pkt[33] = 0x10; // ACK
        ack_pkt[28..32].copy_from_slice(&777u32.to_be_bytes());
        ack_pkt[36..38].copy_from_slice(&[0, 0]);
        let tc = transport_checksum([10, 0, 0, 1], [100, 64, 0, 1], 6, &ack_pkt[20..]);
        ack_pkt[36..38].copy_from_slice(&tc.to_be_bytes());
        let vp2 = validate_packet(&ack_pkt).unwrap();
        let rst2 = synthesize_tcp_rst(&ack_pkt, &vp2).unwrap();
        let rvp2 = validate_packet(&rst2).unwrap();
        assert_eq!(
            rvp2.transport,
            TransportMeta::Tcp {
                src_port: 9999,
                dst_port: 4000,
                seq: 777,
                ack: 0,
                doff: 20,
                flags: 0x04,
            }
        );
    }

    #[test]
    fn dest_policy_blocks_host_lan_and_ssrf_and_allows_pinned_dns() {
        let mut host_locals = HashSet::new();
        host_locals.insert([192, 168, 122, 50]);
        host_locals.insert([203, 0, 113, 9]);
        host_locals.insert([198, 51, 100, 2]);
        host_locals.insert([1, 2, 3, 4]); // simulate host LAN/public interface IP!

        let pol_no_host = DestPolicy {
            gw_ip: [100, 64, 0, 254],
            allow_host: false,
            allow_internet: true,
            pinned_dns: Some([127, 0, 0, 53]),
            host_local_ips: host_locals.clone(),
        };
        assert_eq!(classify_dest(&pol_no_host, [100, 64, 0, 254], 1, 0), DestAction::LocalEcho);
        assert_eq!(
            classify_dest(&pol_no_host, [100, 64, 0, 254], 17, 53),
            DestAction::Allow([127, 0, 0, 53], 53)
        );
        assert_eq!(classify_dest(&pol_no_host, [100, 64, 0, 254], 6, 8080), DestAction::Deny);
        assert_eq!(classify_dest(&pol_no_host, [127, 0, 0, 1], 6, 8080), DestAction::Deny);
        assert_eq!(classify_dest(&pol_no_host, [1, 2, 3, 4], 6, 8080), DestAction::Deny);
        assert_eq!(classify_dest(&pol_no_host, [169, 254, 169, 254], 6, 80), DestAction::Deny);
        assert_eq!(classify_dest(&pol_no_host, [100, 64, 0, 1], 6, 80), DestAction::Deny);
        assert_eq!(classify_dest(&pol_no_host, [192, 168, 1, 1], 6, 80), DestAction::Deny);
        assert_eq!(classify_dest(&pol_no_host, [1, 1, 1, 1], 6, 443), DestAction::Allow([1, 1, 1, 1], 443));

        let pol_host_only = DestPolicy {
            gw_ip: [100, 64, 0, 254],
            allow_host: true,
            allow_internet: false,
            pinned_dns: None,
            host_local_ips: host_locals,
        };
        assert_eq!(classify_dest(&pol_host_only, [100, 64, 0, 254], 6, 8080), DestAction::Allow([127, 0, 0, 1], 8080));
        assert_eq!(classify_dest(&pol_host_only, [100, 64, 0, 254], 17, 53), DestAction::Deny);
        assert_eq!(classify_dest(&pol_host_only, [1, 1, 1, 1], 6, 443), DestAction::Deny);
    }

    #[test]
    fn tuple_allocator_monotonic_and_quarantined() {
        let mut alloc = NatTupleAllocator::new();
        let t0 = Instant::now();
        let a = alloc.allocate(t0).unwrap();
        let b = alloc.allocate(t0).unwrap();
        assert_ne!(a, b);
        alloc.release(a, t0);
        let c = alloc.allocate(t0 + Duration::from_secs(10)).unwrap();
        assert_ne!(c, a);
        assert_ne!(c, b);
    }

    #[test]
    fn host_resolv_conf_parser_extracts_first_ipv4() {
        let txt = "# comment\nnameserver ::1\n; semi\nnameserver 127.0.0.53\nnameserver 1.1.1.1\n";
        assert_eq!(parse_host_resolv_conf(txt), Some([127, 0, 0, 53]));
        assert_eq!(parse_host_resolv_conf("search example.com\n"), None);
    }

    #[test]
    fn reverse_frag_needed_rewrites_truncated_icmp_quote() {
        // Build a 1400-byte TCP segment from remote server 1.1.1.1:443 -> client 10.0.0.1:50000
        let payload = vec![0xAB; 1360];
        let orig_tcp = make_tcp_syn([1, 1, 1, 1], [10, 0, 0, 1], 443, 50000, 1000, &payload);
        assert_eq!(orig_tcp.len(), 1400);

        // Simulate a 1200-byte link MTU generating an RFC 792/1812 ICMP Type 3 Code 4 error
        // (quotes only IPv4 header + first 8 bytes of TCP, so inner total_len=1400 > quoted bytes!).
        let bcast = HashSet::new();
        let mut icmp_id = 1u16;
        let icmp_pkt = crate::packet::build_icmp_error(
            &orig_tcp,
            3,
            4,
            [0, 0, (1200u16 >> 8) as u8, (1200u16 & 0xff) as u8],
            [100, 64, 0, 2],
            &bcast,
            &mut icmp_id,
        )
        .expect("ICMP Frag Needed packet should be built");

        // Verify raw parse_ipv4 would reject the truncated inner header (the B3 root cause),
        // while rewrite_reverse_frag_needed succeeds using parse_ipv4_header!
        assert!(parse_ipv4(&icmp_pkt[28..]).is_err());

        let nat_tuple = ([100, 127, 0, 2], 12345u16);
        let rewritten = rewrite_reverse_frag_needed(
            &icmp_pkt,
            |client_key| {
                assert_eq!(client_key, ([10, 0, 0, 1], 50000, [1, 1, 1, 1], 443));
                Some(nat_tuple)
            },
            31337,
        )
        .expect("rewrite_reverse_frag_needed must accept RFC 1812 truncated quotes");

        // Outer IPv4: src=nat_tuple.0, dst=100.127.0.1, valid checksum
        let outer = parse_ipv4(&rewritten).unwrap();
        assert_eq!(outer.src, nat_tuple.0);
        assert_eq!(outer.dst, GW_LISTENER_IP);
        assert_eq!(checksum(&rewritten[..outer.ihl]), 0);
        // ICMP checksum valid and next-hop MTU preserved
        assert_eq!(checksum(&rewritten[outer.ihl..]), 0);
        assert_eq!(u16::from_be_bytes([rewritten[outer.ihl + 6], rewritten[outer.ihl + 7]]), 1200);
        // Quoted inner IPv4 header: src=100.127.0.1, dst=nat_tuple.0, valid header checksum, rewritten TCP ports
        let inner_off = outer.ihl + 8;
        let inner = crate::packet::parse_ipv4_header(&rewritten[inner_off..]).unwrap();
        assert_eq!(inner.src, GW_LISTENER_IP);
        assert_eq!(inner.dst, nat_tuple.0);
        assert_eq!(checksum(&rewritten[inner_off..inner_off + inner.ihl]), 0);
        let l4 = inner_off + inner.ihl;
        assert_eq!(u16::from_be_bytes([rewritten[l4], rewritten[l4 + 1]]), 31337);
        assert_eq!(u16::from_be_bytes([rewritten[l4 + 2], rewritten[l4 + 3]]), 12345);
    }

    #[test]
    fn udp_reply_fragments_cleanly_above_mtu() {
        let payload: Vec<u8> = (0..3000u32).map(|i| (i % 251) as u8).collect();
        let frags = build_udp_ipv4_packets([1, 1, 1, 1], [10, 0, 0, 1], 53, 44444, &payload, 0x1234, 1200);
        assert_eq!(frags.len(), 3);
        let mut reassembled = Vec::new();
        for (idx, f) in frags.iter().enumerate() {
            assert!(f.len() <= 1200);
            assert_eq!(checksum(&f[..20]), 0);
            let flags_off = u16::from_be_bytes([f[6], f[7]]);
            let mf = (flags_off & 0x2000) != 0;
            let off_bytes = ((flags_off & 0x1fff) as usize) * 8;
            assert_eq!(off_bytes, reassembled.len());
            assert_eq!(mf, idx + 1 < frags.len());
            reassembled.extend_from_slice(&f[20..]);
        }
        assert_eq!(reassembled.len(), 8 + payload.len());
        assert_eq!(&reassembled[8..], &payload[..]);
    }
}
