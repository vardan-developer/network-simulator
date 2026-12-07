//! Zero-allocation IPv4 packet parser, RFC 1624 incremental checksums, ECN/TTL mutations,
//! ICMP error synthesis, and SipHash-2-4 5-tuple ECMP flow hashing.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PktErr {
    NonIpv4,
    Malformed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Meta {
    pub ihl: usize,
    pub total_len: usize,
    pub ip_id: u16,
    pub df: bool,
    pub mf: bool,
    pub frag_offset: u16,
    pub proto: u8,
    pub src: [u8; 4],
    pub dst: [u8; 4],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowKind {
    Ports(u16, u16),
    Fragment(u16),
    IcmpEcho(u16),
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowKey {
    pub src: [u8; 4],
    pub dst: [u8; 4],
    pub proto: u8,
    pub kind: FlowKind,
}

/// Validate an IPv4 header and extract its metadata without touching packet bytes.
pub fn parse_ipv4(pkt: &[u8]) -> Result<Ipv4Meta, PktErr> {
    let meta = parse_ipv4_header(pkt)?;
    if meta.total_len > pkt.len() {
        return Err(PktErr::Malformed);
    }
    Ok(meta)
}

/// Validate only the IPv4 header bytes (allowing truncated payloads such as RFC 792/1812 ICMP quotes).
pub fn parse_ipv4_header(pkt: &[u8]) -> Result<Ipv4Meta, PktErr> {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return Err(PktErr::NonIpv4);
    }
    let ihl = (pkt[0] & 0x0f) as usize * 4;
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if ihl < 20 || ihl > pkt.len() || total_len < ihl {
        return Err(PktErr::Malformed);
    }
    let flags_frag = u16::from_be_bytes([pkt[6], pkt[7]]);
    Ok(Ipv4Meta {
        ihl,
        total_len,
        ip_id: u16::from_be_bytes([pkt[4], pkt[5]]),
        df: (flags_frag & 0x4000) != 0,
        mf: (flags_frag & 0x2000) != 0,
        frag_offset: flags_frag & 0x1fff,
        proto: pkt[9],
        src: [pkt[12], pkt[13], pkt[14], pkt[15]],
        dst: [pkt[16], pkt[17], pkt[18], pkt[19]],
    })
}

/// Extract an ECMP flow key from an IPv4 packet bounded by `meta.total_len`.
pub fn extract_flow_key(pkt: &[u8], meta: &Ipv4Meta) -> FlowKey {
    let pkt = &pkt[..meta.total_len];
    let kind = if meta.mf || meta.frag_offset != 0 {
        FlowKind::Fragment(meta.ip_id)
    } else {
        match meta.proto {
            6 | 17 | 33 | 132 | 136 => {
                if pkt.len() >= meta.ihl + 4 {
                    FlowKind::Ports(
                        u16::from_be_bytes([pkt[meta.ihl], pkt[meta.ihl + 1]]),
                        u16::from_be_bytes([pkt[meta.ihl + 2], pkt[meta.ihl + 3]]),
                    )
                } else {
                    FlowKind::Other
                }
            }
            1 => {
                if pkt.len() >= meta.ihl + 8 && matches!(pkt[meta.ihl], 0 | 8) && pkt[meta.ihl + 1] == 0 {
                    FlowKind::IcmpEcho(u16::from_be_bytes([pkt[meta.ihl + 4], pkt[meta.ihl + 5]]))
                } else {
                    FlowKind::Other
                }
            }
            _ => FlowKind::Other,
        }
    };
    FlowKey { src: meta.src, dst: meta.dst, proto: meta.proto, kind }
}

#[inline]
fn sipround(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);

    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;

    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;

    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

/// Standard Aumasson-Bernstein SipHash-2-4 over a 16-byte message `[m0, m1]`.
pub fn siphash24_16(k0: u64, k1: u64, m0: u64, m1: u64) -> u64 {
    let mut v0 = k0 ^ 0x736f6d6570736575;
    let mut v1 = k1 ^ 0x646f72616e646f6d;
    let mut v2 = k0 ^ 0x6c7967656e657261;
    let mut v3 = k1 ^ 0x7465646279746573;

    for m in [m0, m1, 16u64 << 56] {
        v3 ^= m;
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }

    v2 ^= 0xff;
    for _ in 0..4 {
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    v0 ^ v1 ^ v2 ^ v3
}

pub fn siphash24_flow(salt: [u64; 2], key: FlowKey) -> u64 {
    let m0 = ((u32::from_be_bytes(key.src) as u64) << 32) | (u32::from_be_bytes(key.dst) as u64);
    let (tag, a, b) = match key.kind {
        FlowKind::Other => (0u8, 0u16, 0u16),
        FlowKind::Ports(sp, dp) => (1u8, sp, dp),
        FlowKind::Fragment(id) => (2u8, id, 0u16),
        FlowKind::IcmpEcho(id) => (3u8, id, 0u16),
    };
    let m1 = ((key.proto as u64) << 40)
        | ((tag as u64) << 32)
        | ((a as u64) << 16)
        | (b as u64);
    siphash24_16(salt[0], salt[1], m0, m1)
}

pub fn select_ecmp_hop(salt: [u64; 2], key: FlowKey, hops: &[usize]) -> usize {
    debug_assert!(!hops.is_empty());
    if hops.len() == 1 {
        return hops[0];
    }
    let h = siphash24_flow(salt, key);
    let idx = (((h as u128) * (hops.len() as u128)) >> 64) as usize;
    hops[idx]
}

/// Decrement IPv4 TTL and incrementally fix header checksum; returns `false` if TTL <= 1.
pub fn decrement_ttl(pkt: &mut [u8]) -> bool {
    if pkt.len() < 20 || pkt[8] <= 1 {
        return false;
    }
    let old_word = u16::from_be_bytes([pkt[8], pkt[9]]);
    pkt[8] -= 1;
    let new_word = u16::from_be_bytes([pkt[8], pkt[9]]);
    update_ipv4_checksum_word(pkt, old_word, new_word);
    true
}

/// RFC 1071 one's-complement checksum (handles an odd trailing byte).
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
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

/// Incrementally update the IPv4 header checksum using RFC 1624 Eq. 3.
pub fn update_ipv4_checksum_word(pkt: &mut [u8], old_word: u16, new_word: u16) {
    let hc = u16::from_be_bytes([pkt[10], pkt[11]]);
    let mut s = (!hc as u32) + (!old_word as u32) + (new_word as u32);
    s = (s & 0xffff) + (s >> 16);
    s = (s & 0xffff) + (s >> 16);
    let new_hc = !(s as u16);
    pkt[10..12].copy_from_slice(&new_hc.to_be_bytes());
}

/// Mark ECN Congestion Experienced (`0b11`) if the packet carries ECT(0) or ECT(1).
pub fn mark_ecn_ce(pkt: &mut [u8]) -> bool {
    if pkt.len() < 20 || !matches!(pkt[1] & 0b11, 0b01 | 0b10) {
        return false;
    }
    let old_word = u16::from_be_bytes([pkt[0], pkt[1]]);
    pkt[1] = (pkt[1] & 0xfc) | 0b11;
    let new_word = u16::from_be_bytes([pkt[0], pkt[1]]);
    update_ipv4_checksum_word(pkt, old_word, new_word);
    true
}

pub fn is_multicast(ip: [u8; 4]) -> bool {
    (ip[0] & 0xf0) == 0xe0
}

fn build_icmp_outer_ipv4(total_len: u16, router_ip: [u8; 4], dst_ip: [u8; 4], icmp_id: &mut u16) -> Vec<u8> {
    let id = *icmp_id;
    *icmp_id = icmp_id.wrapping_add(1);
    let mut out = Vec::with_capacity(total_len as usize);
    out.extend_from_slice(&[0x45, 0x00]);
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x00, 0x00, 64, 1, 0x00, 0x00]);
    out.extend_from_slice(&router_ip);
    out.extend_from_slice(&dst_ip);
    let ip_cksum = checksum(&out[..20]);
    out[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
    out
}

/// Build an RFC 1812 ICMP error packet, or `None` if suppressed.
pub fn build_icmp_error(
    pkt: &[u8],
    icmp_type: u8,
    icmp_code: u8,
    rest_of_hdr: [u8; 4],
    router_ip: [u8; 4],
    broadcast_ips: &HashSet<[u8; 4]>,
    icmp_id: &mut u16,
) -> Option<Vec<u8>> {
    let meta = parse_ipv4(pkt).ok()?;
    let pkt = &pkt[..meta.total_len];
    if checksum(&pkt[..meta.ihl]) != 0 || meta.frag_offset != 0 {
        return None;
    }
    let src = meta.src;
    let dst = meta.dst;
    if src[0] == 0
        || src[0] == 127
        || is_multicast(src)
        || src == [255, 255, 255, 255]
        || broadcast_ips.contains(&src)
    {
        return None;
    }
    if is_multicast(dst) || dst == [255, 255, 255, 255] || broadcast_ips.contains(&dst) {
        return None;
    }
    if meta.proto == 1 && (pkt.len() <= meta.ihl || matches!(pkt[meta.ihl], 3 | 4 | 5 | 11 | 12)) {
        return None;
    }

    let qlen = pkt.len().min(meta.ihl + 8);
    let quote = &pkt[..qlen];
    let total_len = (20 + 8 + qlen) as u16;
    let mut out = build_icmp_outer_ipv4(total_len, router_ip, src, icmp_id);
    out.extend_from_slice(&[icmp_type, icmp_code, 0, 0]);
    out.extend_from_slice(&rest_of_hdr);
    out.extend_from_slice(quote);
    let icmp_cksum = checksum(&out[20..]);
    out[22..24].copy_from_slice(&icmp_cksum.to_be_bytes());
    Some(out)
}

/// Build an RFC 1812 ICMP Fragmentation Needed (`type=3, code=4`) packet, or `None` if suppressed.
pub fn build_icmp_frag_needed(
    pkt: &[u8],
    next_mtu: u16,
    router_ip: [u8; 4],
    broadcast_ips: &HashSet<[u8; 4]>,
    icmp_id: &mut u16,
) -> Option<Vec<u8>> {
    build_icmp_error(
        pkt,
        3,
        4,
        [0, 0, (next_mtu >> 8) as u8, next_mtu as u8],
        router_ip,
        broadcast_ips,
        icmp_id,
    )
}

/// Build an ICMP Echo Reply (`type=0, code=0`) for a valid unfragmented Echo Request.
pub fn build_icmp_echo_reply(pkt: &[u8], router_ip: [u8; 4], icmp_id: &mut u16) -> Option<Vec<u8>> {
    let meta = parse_ipv4(pkt).ok()?;
    let pkt = &pkt[..meta.total_len];
    if checksum(&pkt[..meta.ihl]) != 0 {
        return None;
    }
    if meta.proto != 1 || meta.mf || meta.frag_offset != 0 || pkt.len() < meta.ihl + 8 {
        return None;
    }
    if pkt[meta.ihl] != 8 || pkt[meta.ihl + 1] != 0 {
        return None;
    }
    if checksum(&pkt[meta.ihl..]) != 0 {
        return None;
    }
    let src = meta.src;
    if src[0] == 0 || src[0] == 127 || is_multicast(src) || src == [255, 255, 255, 255] {
        return None;
    }
    let icmp_rest = &pkt[meta.ihl + 4..];
    let total_len = (20 + 4 + icmp_rest.len()) as u16;
    let mut out = build_icmp_outer_ipv4(total_len, router_ip, src, icmp_id);
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(icmp_rest);
    let icmp_cksum = checksum(&out[20..]);
    out[22..24].copy_from_slice(&icmp_cksum.to_be_bytes());
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTER: [u8; 4] = [100, 64, 0, 1];

    fn bcast_set() -> HashSet<[u8; 4]> {
        HashSet::from([[10, 0, 0, 255], [192, 168, 1, 255]])
    }

    fn make_ipv4(ihl_words: u8, tos: u8, flags_frag: u16, proto: u8, src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let ihl = (ihl_words as usize) * 4;
        let total_len = (ihl + payload.len()) as u16;
        let mut p = vec![0u8; ihl + payload.len()];
        p[0] = (4 << 4) | (ihl_words & 0x0f);
        p[1] = tos;
        p[2..4].copy_from_slice(&total_len.to_be_bytes());
        p[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        p[6..8].copy_from_slice(&flags_frag.to_be_bytes());
        p[8] = 64;
        p[9] = proto;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        for (i, b) in p[20..ihl].iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(1);
        }
        p[ihl..].copy_from_slice(payload);
        let c = checksum(&p[..ihl]);
        p[10..12].copy_from_slice(&c.to_be_bytes());
        p
    }

    #[test]
    fn parse_ipv4_variants_and_options() {
        let p = make_ipv4(7, 0x2a, 0x4000, 6, [10, 0, 0, 1], [10, 0, 0, 2], &[1, 2, 3, 4]);
        let m = parse_ipv4(&p).unwrap();
        assert_eq!(m.ihl, 28);
        assert_eq!(m.total_len, 32);
        assert!(m.df);
        assert_eq!(m.frag_offset, 0);
        assert_eq!(m.proto, 6);
        assert_eq!(m.src, [10, 0, 0, 1]);
        assert_eq!(m.dst, [10, 0, 0, 2]);

        let mut padded = p.clone();
        padded.extend_from_slice(&[0xff; 10]);
        assert_eq!(parse_ipv4(&padded).unwrap().total_len, 32);

        assert_eq!(parse_ipv4(&[0u8; 19]), Err(PktErr::NonIpv4));
        assert_eq!(parse_ipv4(&[0x65; 20]), Err(PktErr::NonIpv4));
        let mut bad_ihl = p.clone();
        bad_ihl[0] = 0x44;
        assert_eq!(parse_ipv4(&bad_ihl), Err(PktErr::Malformed));
        let mut bad_tot = p.clone();
        bad_tot[2..4].copy_from_slice(&24u16.to_be_bytes());
        assert_eq!(parse_ipv4(&bad_tot), Err(PktErr::Malformed));
        assert_eq!(parse_ipv4(&p[..31]), Err(PktErr::Malformed));
    }

    #[test]
    fn checksum_odd_length_and_rfc1624_edge_cases() {
        assert_eq!(checksum(&[0x00, 0x01, 0xf2]), 0x0dfeu16);

        // Verify RFC 1624 Eq. 3 matches full RFC 1071 recomputation across DSCP/ECN & options.
        for &ihl_words in &[5u8, 7u8] {
            for tos_before in [0x00u8, 0x01, 0x02, 0x29, 0xfd, 0xfe] {
                let mut pkt = make_ipv4(ihl_words, tos_before, 0x4000, 17, [10, 0, 0, 1], [10, 0, 0, 2], b"hello");
                let old_word = u16::from_be_bytes([pkt[0], pkt[1]]);
                let new_tos = (tos_before & 0xfc) | 0b11;
                pkt[1] = new_tos;
                let new_word = u16::from_be_bytes([pkt[0], pkt[1]]);
                update_ipv4_checksum_word(&mut pkt, old_word, new_word);
                assert_eq!(checksum(&pkt[..(ihl_words as usize * 4)]), 0);
            }
        }

        // Explicit hc = 0x0000 and hc = 0xFFFF edge cases (sum of other words = 0xFFFF).
        let mut z = [0u8; 20];
        z[0] = 0x45;
        z[1] = 0x01;
        z[2..4].copy_from_slice(&20u16.to_be_bytes());
        z[8] = 64;
        z[9] = 17;
        z[12..16].copy_from_slice(&[10, 0, 0, 1]);
        z[16..20].copy_from_slice(&[10, 0, 0, 2]);
        let cur_sum = (!checksum(&z)) as u32;
        let delta = (0xffffu32 - cur_sum) as u16;
        z[4..6].copy_from_slice(&delta.to_be_bytes());
        let hc = checksum(&z);
        assert_eq!(hc, 0x0000);
        z[10..12].copy_from_slice(&hc.to_be_bytes());
        assert!(mark_ecn_ce(&mut z));
        assert_eq!(checksum(&z), 0);

        // Explicit 0xFFFF (-0) in checksum field: reset z[1]=0x01 so sum of other words = 0xFFFF.
        z[1] = 0x01;
        z[10..12].copy_from_slice(&0xffffu16.to_be_bytes());
        assert!(mark_ecn_ce(&mut z));
        assert_eq!(checksum(&z), 0);
        let mut expected = z.clone();
        expected[10..12].copy_from_slice(&[0, 0]);
        assert_eq!(u16::from_be_bytes([z[10], z[11]]), checksum(&expected));
    }

    #[test]
    fn ecn_marking_preserves_dscp_and_skips_non_ect_or_ce() {
        // Not-ECT (0b00)
        let mut p0 = make_ipv4(5, 0b101010_00, 0, 6, [10, 0, 0, 1], [10, 0, 0, 2], b"abc");
        let orig = p0.clone();
        assert!(!mark_ecn_ce(&mut p0));
        assert_eq!(p0, orig);

        // Already CE (0b11)
        let mut p3 = make_ipv4(5, 0b101010_11, 0, 6, [10, 0, 0, 1], [10, 0, 0, 2], b"abc");
        let orig3 = p3.clone();
        assert!(!mark_ecn_ce(&mut p3));
        assert_eq!(p3, orig3);

        // ECT(1) (0b01) -> CE (0b11)
        let mut p1 = make_ipv4(5, 0b101010_01, 0, 6, [10, 0, 0, 1], [10, 0, 0, 2], b"abc");
        assert!(mark_ecn_ce(&mut p1));
        assert_eq!(p1[1], 0b101010_11);
        assert_eq!(checksum(&p1[..20]), 0);

        // ECT(0) (0b10) -> CE (0b11) with IP options (ihl=28)
        let mut p2 = make_ipv4(7, 0b001010_10, 0, 6, [10, 0, 0, 1], [10, 0, 0, 2], b"abc");
        assert!(mark_ecn_ce(&mut p2));
        assert_eq!(p2[1], 0b001010_11);
        assert_eq!(checksum(&p2[..28]), 0);
    }

    #[test]
    fn icmp_frag_needed_rfc1812_generation_and_suppression() {
        let mut id = 0xffffu16;
        let bcast = bcast_set();
        // Normal TCP-like packet with IP options (ihl=28) and >8B payload
        let pkt = make_ipv4(7, 0, 0x4000, 6, [10, 0, 0, 1], [10, 0, 0, 2], b"0123456789abcdef");
        let icmp = build_icmp_frag_needed(&pkt, 1200, ROUTER, &bcast, &mut id).unwrap();
        assert_eq!(id, 0); // wrapped from 0xffff
        assert_eq!(icmp.len(), 20 + 8 + 28 + 8);
        assert_eq!(checksum(&icmp[..20]), 0);
        assert_eq!(checksum(&icmp[20..]), 0);
        assert_eq!(&icmp[12..16], &ROUTER);
        assert_eq!(&icmp[16..20], &[10, 0, 0, 1]);
        assert_eq!(icmp[20], 3);
        assert_eq!(icmp[21], 4);
        assert_eq!(u16::from_be_bytes([icmp[26], icmp[27]]), 1200);
        assert_eq!(&icmp[28..], &pkt[..36]);

        // Odd & short quote (total_len = 25)
        let short_odd = make_ipv4(5, 0, 0x4000, 17, [10, 0, 0, 1], [10, 0, 0, 2], b"12345");
        let icmp_odd = build_icmp_frag_needed(&short_odd, 1200, ROUTER, &bcast, &mut id).unwrap();
        assert_eq!(icmp_odd.len(), 20 + 8 + 25);
        assert_eq!(checksum(&icmp_odd[..20]), 0);
        assert_eq!(checksum(&icmp_odd[20..]), 0);

        // First fragment (MF=1, frag_offset=0) IS allowed
        let first_frag = make_ipv4(5, 0, 0x6000, 17, [10, 0, 0, 1], [10, 0, 0, 2], b"1234567890");
        assert!(parse_ipv4(&first_frag).unwrap().mf);
        assert!(build_icmp_frag_needed(&first_frag, 1200, ROUTER, &bcast, &mut id).is_some());

        // ICMP echo request (type=8) IS allowed
        let echo = make_ipv4(5, 0, 0x4000, 1, [10, 0, 0, 1], [10, 0, 0, 2], &[8, 0, 0, 0, 0, 1, 0, 1]);
        assert!(build_icmp_frag_needed(&echo, 1200, ROUTER, &bcast, &mut id).is_some());

        // Suppressions:
        // 1. Non-initial fragment (frag_offset != 0)
        let non_first = make_ipv4(5, 0, 0x4001, 17, [10, 0, 0, 1], [10, 0, 0, 2], b"1234567890");
        assert!(build_icmp_frag_needed(&non_first, 1200, ROUTER, &bcast, &mut id).is_none());

        // 2. Bad IPv4 header checksum
        let mut bad_ck = pkt.clone();
        bad_ck[10] ^= 0x01;
        assert!(build_icmp_frag_needed(&bad_ck, 1200, ROUTER, &bcast, &mut id).is_none());

        // 3. ICMP errors (3,4,5,11,12) and missing ICMP type
        for t in [3u8, 4, 5, 11, 12] {
            let err_pkt = make_ipv4(5, 0, 0x4000, 1, [10, 0, 0, 1], [10, 0, 0, 2], &[t, 0, 0, 0, 0, 0, 0, 0]);
            assert!(build_icmp_frag_needed(&err_pkt, 1200, ROUTER, &bcast, &mut id).is_none());
        }
        let no_icmp_type = make_ipv4(5, 0, 0x4000, 1, [10, 0, 0, 1], [10, 0, 0, 2], &[]);
        assert!(build_icmp_frag_needed(&no_icmp_type, 1200, ROUTER, &bcast, &mut id).is_none());

        // 4. Invalid src IPs (including topology broadcast_ips)
        for bad_src in [
            [0, 1, 2, 3],
            [127, 0, 0, 1],
            [224, 0, 0, 1],
            [255, 255, 255, 255],
            [10, 0, 0, 255],
            [192, 168, 1, 255],
        ] {
            let p = make_ipv4(5, 0, 0x4000, 6, bad_src, [10, 0, 0, 2], b"12345678");
            assert!(build_icmp_frag_needed(&p, 1200, ROUTER, &bcast, &mut id).is_none());
        }

        // 5. Invalid dst IPs (including topology broadcast_ips)
        for bad_dst in [[224, 0, 0, 1], [255, 255, 255, 255], [10, 0, 0, 255], [192, 168, 1, 255]] {
            let p = make_ipv4(5, 0, 0x4000, 6, [10, 0, 0, 1], bad_dst, b"12345678");
            assert!(build_icmp_frag_needed(&p, 1200, ROUTER, &bcast, &mut id).is_none());
        }
    }

    #[test]
    fn decrement_ttl_matches_full_checksum_including_options() {
        for &ihl_words in &[5u8, 7u8] {
            let mut p = make_ipv4(ihl_words, 0, 0x4000, 17, [10, 0, 0, 1], [10, 0, 0, 2], b"hi");
            p[8] = 2;
            p[10..12].copy_from_slice(&[0, 0]);
            let c = checksum(&p[..ihl_words as usize * 4]);
            p[10..12].copy_from_slice(&c.to_be_bytes());

            assert!(decrement_ttl(&mut p));
            assert_eq!(p[8], 1);
            assert_eq!(checksum(&p[..ihl_words as usize * 4]), 0);

            assert!(!decrement_ttl(&mut p));
            assert_eq!(p[8], 1);
            p[8] = 0;
            assert!(!decrement_ttl(&mut p));
        }
    }

    #[test]
    fn icmp_error_types_and_echo_reply_validation() {
        let mut id = 10u16;
        let bcast = bcast_set();
        let udp = make_ipv4(5, 0, 0x4000, 17, [192, 168, 1, 20], ROUTER, b"0123456789");
        for (t, c) in [(11u8, 0u8), (3, 0), (3, 3), (3, 2)] {
            let err = build_icmp_error(&udp, t, c, [0; 4], ROUTER, &bcast, &mut id).unwrap();
            assert_eq!(err[8], 64);
            assert_eq!(checksum(&err[..20]), 0);
            assert_eq!(checksum(&err[20..]), 0);
            assert_eq!(err[20], t);
            assert_eq!(err[21], c);
            assert_eq!(&err[28..], &udp[..28]);
        }

        // Valid Echo Request -> Echo Reply with TTL 64 and identical id/seq/payload
        let mut echo_payload = vec![8, 0, 0, 0, 0x12, 0x34, 0x00, 0x05, b'a', b'b', b'c'];
        let ec = checksum(&echo_payload);
        echo_payload[2..4].copy_from_slice(&ec.to_be_bytes());
        let mut echo_pkt = make_ipv4(5, 0, 0x4000, 1, [10, 0, 0, 1], ROUTER, &echo_payload);
        echo_pkt[8] = 1; // TTL=1 at switch local delivery must STILL produce TTL=64 reply
        echo_pkt[10..12].copy_from_slice(&[0, 0]);
        let ic = checksum(&echo_pkt[..20]);
        echo_pkt[10..12].copy_from_slice(&ic.to_be_bytes());

        let reply = build_icmp_echo_reply(&echo_pkt, ROUTER, &mut id).unwrap();
        assert_eq!(reply[8], 64);
        assert_eq!(checksum(&reply[..20]), 0);
        assert_eq!(checksum(&reply[20..]), 0);
        assert_eq!(reply[20], 0);
        assert_eq!(reply[21], 0);
        assert_eq!(&reply[24..], &echo_payload[4..]);

        // Bad IPv4 checksum -> None
        let mut bad_ip = echo_pkt.clone();
        bad_ip[10] ^= 0xff;
        assert!(build_icmp_echo_reply(&bad_ip, ROUTER, &mut id).is_none());

        // Bad ICMP checksum -> None
        let mut bad_icmp = echo_pkt.clone();
        bad_icmp[22] ^= 0xff;
        assert!(build_icmp_echo_reply(&bad_icmp, ROUTER, &mut id).is_none());

        // Fragmented Echo (MF=1 or offset != 0) -> None
        let frag_mf = make_ipv4(5, 0, 0x2000, 1, [10, 0, 0, 1], ROUTER, &echo_payload);
        assert!(build_icmp_echo_reply(&frag_mf, ROUTER, &mut id).is_none());
        let frag_off = make_ipv4(5, 0, 0x0001, 1, [10, 0, 0, 1], ROUTER, &echo_payload);
        assert!(build_icmp_echo_reply(&frag_off, ROUTER, &mut id).is_none());

        // Echo Reply (type=0) or ICMP error (type=3) or non-zero Echo code -> None
        let mut echo_rep = echo_payload.clone();
        echo_rep[0] = 0;
        echo_rep[2..4].copy_from_slice(&[0, 0]);
        let rc = checksum(&echo_rep);
        echo_rep[2..4].copy_from_slice(&rc.to_be_bytes());
        assert!(build_icmp_echo_reply(&make_ipv4(5, 0, 0, 1, [10, 0, 0, 1], ROUTER, &echo_rep), ROUTER, &mut id).is_none());

        let mut bad_code = echo_payload.clone();
        bad_code[1] = 1;
        bad_code[2..4].copy_from_slice(&[0, 0]);
        let bc = checksum(&bad_code);
        bad_code[2..4].copy_from_slice(&bc.to_be_bytes());
        assert!(build_icmp_echo_reply(&make_ipv4(5, 0, 0, 1, [10, 0, 0, 1], ROUTER, &bad_code), ROUTER, &mut id).is_none());
    }

    #[test]
    fn siphash24_reference_and_flow_vectors() {
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let msg: [u8; 16] = core::array::from_fn(|i| i as u8);
        let k0 = u64::from_le_bytes(key[0..8].try_into().unwrap());
        let k1 = u64::from_le_bytes(key[8..16].try_into().unwrap());
        let m0 = u64::from_le_bytes(msg[0..8].try_into().unwrap());
        let m1 = u64::from_le_bytes(msg[8..16].try_into().unwrap());
        assert_eq!(siphash24_16(k0, k1, m0, m1), 0x3f2acc7f57c29bdb);

        let fk = FlowKey {
            src: [1, 2, 3, 4],
            dst: [5, 6, 7, 8],
            proto: 17,
            kind: FlowKind::Ports(0x1122, 0x3344),
        };
        assert_eq!(siphash24_flow([k0, k1], fk), 0xcf69fe0592ac3911);
    }

    #[test]
    fn ecmp_flow_key_variants_and_fragments() {
        for proto in [6u8, 17, 33, 132, 136] {
            let mut l4 = vec![0x12, 0x34, 0xab, 0xcd, 0, 0, 0, 0];
            let p = make_ipv4(7, 0, 0x4000, proto, [10, 0, 0, 1], [10, 0, 0, 2], &l4);
            let m = parse_ipv4(&p).unwrap();
            assert_eq!(
                extract_flow_key(&p, &m),
                FlowKey { src: [10, 0, 0, 1], dst: [10, 0, 0, 2], proto, kind: FlowKind::Ports(0x1234, 0xabcd) }
            );
            // Truncated L4 (< 4 bytes) -> Other
            l4.truncate(3);
            let pt = make_ipv4(5, 0, 0x4000, proto, [10, 0, 0, 1], [10, 0, 0, 2], &l4);
            let mt = parse_ipv4(&pt).unwrap();
            assert_eq!(extract_flow_key(&pt, &mt).kind, FlowKind::Other);
        }

        // Trailing buffer padding past meta.total_len must be ignored even if total_len < ihl + 4
        let mut short_padded = make_ipv4(5, 0, 0x4000, 17, [10, 0, 0, 1], [10, 0, 0, 2], &[0x11, 0x22]);
        let ms = parse_ipv4(&short_padded).unwrap();
        short_padded.extend_from_slice(&[0x33, 0x44, 0x55, 0x66]);
        assert_eq!(extract_flow_key(&short_padded, &ms).kind, FlowKind::Other);

        // Fragments: first (mf=1, offset=0) and later (offset>0) all hash ip_id
        let mut f0 = make_ipv4(5, 0, 0x2000, 17, [10, 0, 0, 1], [10, 0, 0, 2], &[0x12, 0x34, 0x56, 0x78]);
        f0[4..6].copy_from_slice(&0x9988u16.to_be_bytes());
        let mf0 = parse_ipv4(&f0).unwrap();
        let mut f1 = make_ipv4(5, 0, 0x2010, 17, [10, 0, 0, 1], [10, 0, 0, 2], &[0xaa, 0xbb, 0xcc, 0xdd]);
        f1[4..6].copy_from_slice(&0x9988u16.to_be_bytes());
        let mf1 = parse_ipv4(&f1).unwrap();
        let mut f2 = make_ipv4(5, 0, 0x0020, 17, [10, 0, 0, 1], [10, 0, 0, 2], &[0xee, 0xff]);
        f2[4..6].copy_from_slice(&0x9988u16.to_be_bytes());
        let mf2 = parse_ipv4(&f2).unwrap();
        let expected = FlowKind::Fragment(0x9988);
        assert_eq!(extract_flow_key(&f0, &mf0).kind, expected);
        assert_eq!(extract_flow_key(&f1, &mf1).kind, expected);
        assert_eq!(extract_flow_key(&f2, &mf2).kind, expected);

        // ICMP Echo Request/Reply hashes Echo ID (ignores seq); ICMP error hashes Other
        for icmp_type in [8u8, 0u8] {
            let e1 = make_ipv4(5, 0, 0x4000, 1, [10, 0, 0, 1], [10, 0, 0, 2], &[icmp_type, 0, 0, 0, 0x42, 0x43, 0, 1]);
            let e2 = make_ipv4(5, 0, 0x4000, 1, [10, 0, 0, 1], [10, 0, 0, 2], &[icmp_type, 0, 0, 0, 0x42, 0x43, 0, 99]);
            assert_eq!(extract_flow_key(&e1, &parse_ipv4(&e1).unwrap()).kind, FlowKind::IcmpEcho(0x4243));
            assert_eq!(extract_flow_key(&e2, &parse_ipv4(&e2).unwrap()).kind, FlowKind::IcmpEcho(0x4243));
        }
        let icmp_err = make_ipv4(5, 0, 0x4000, 1, [10, 0, 0, 1], [10, 0, 0, 2], &[3, 0, 0, 0, 0x42, 0x43, 0, 1]);
        assert_eq!(extract_flow_key(&icmp_err, &parse_ipv4(&icmp_err).unwrap()).kind, FlowKind::Other);

        // Other protocol (GRE 47) -> Other
        let gre = make_ipv4(5, 0, 0x4000, 47, [10, 0, 0, 1], [10, 0, 0, 2], &[1, 2, 3, 4]);
        assert_eq!(extract_flow_key(&gre, &parse_ipv4(&gre).unwrap()).kind, FlowKind::Other);
    }
}
