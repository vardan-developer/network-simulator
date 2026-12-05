#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PktErr {
    NonIpv4,
    Malformed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Meta {
    pub ihl: usize,
    pub total_len: usize,
    pub df: bool,
    pub frag_offset: u16,
    pub proto: u8,
    pub src: [u8; 4],
    pub dst: [u8; 4],
}

/// Validate an IPv4 header and extract its metadata without touching packet bytes.
pub fn parse_ipv4(pkt: &[u8]) -> Result<Ipv4Meta, PktErr> {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return Err(PktErr::NonIpv4);
    }
    let ihl = (pkt[0] & 0x0f) as usize * 4;
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if ihl < 20 || total_len < ihl || total_len > pkt.len() {
        return Err(PktErr::Malformed);
    }
    let flags_frag = u16::from_be_bytes([pkt[6], pkt[7]]);
    Ok(Ipv4Meta {
        ihl,
        total_len,
        df: (flags_frag & 0x4000) != 0,
        frag_offset: flags_frag & 0x1fff,
        proto: pkt[9],
        src: [pkt[12], pkt[13], pkt[14], pkt[15]],
        dst: [pkt[16], pkt[17], pkt[18], pkt[19]],
    })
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

fn is_multicast(ip: [u8; 4]) -> bool {
    (ip[0] & 0xf0) == 0xe0
}

fn is_directed_broadcast(ip: [u8; 4], prefix: ([u8; 4], u8)) -> bool {
    let (net, len) = prefix;
    if len >= 31 {
        return false;
    }
    let mask = if len == 0 { 0u32 } else { !0u32 << (32 - len) };
    let bcast = (u32::from_be_bytes(net) & mask) | !mask;
    u32::from_be_bytes(ip) == bcast
}

/// Build an RFC 1812 ICMP Fragmentation Needed (`type=3, code=4`) packet, or `None` if suppressed.
pub fn build_icmp_frag_needed(
    pkt: &[u8],
    next_mtu: u16,
    router_ip: [u8; 4],
    src_prefix: ([u8; 4], u8),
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
        || is_directed_broadcast(src, src_prefix)
    {
        return None;
    }
    if is_multicast(dst) || dst == [255, 255, 255, 255] || is_directed_broadcast(dst, src_prefix) {
        return None;
    }
    if meta.proto == 1 && (pkt.len() <= meta.ihl || matches!(pkt[meta.ihl], 3 | 4 | 5 | 11 | 12)) {
        return None;
    }

    let qlen = pkt.len().min(meta.ihl + 8);
    let quote = &pkt[..qlen];
    let total_len = (20 + 8 + qlen) as u16;
    let id = *icmp_id;
    *icmp_id = icmp_id.wrapping_add(1);

    let mut out = Vec::with_capacity(total_len as usize);
    out.extend_from_slice(&[0x45, 0x00]);
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x00, 0x00, 64, 1, 0x00, 0x00]);
    out.extend_from_slice(&router_ip);
    out.extend_from_slice(&src);
    let ip_cksum = checksum(&out[..20]);
    out[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    out.extend_from_slice(&[3, 4, 0, 0, 0, 0]);
    out.extend_from_slice(&next_mtu.to_be_bytes());
    out.extend_from_slice(quote);
    let icmp_cksum = checksum(&out[20..]);
    out[22..24].copy_from_slice(&icmp_cksum.to_be_bytes());
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTER: [u8; 4] = [100, 64, 0, 1];
    const PREFIX: ([u8; 4], u8) = ([10, 0, 0, 0], 24);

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
        // Normal TCP-like packet with IP options (ihl=28) and >8B payload
        let pkt = make_ipv4(7, 0, 0x4000, 6, [10, 0, 0, 1], [10, 0, 0, 2], b"0123456789abcdef");
        let icmp = build_icmp_frag_needed(&pkt, 1200, ROUTER, PREFIX, &mut id).unwrap();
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
        let icmp_odd = build_icmp_frag_needed(&short_odd, 1200, ROUTER, PREFIX, &mut id).unwrap();
        assert_eq!(icmp_odd.len(), 20 + 8 + 25);
        assert_eq!(checksum(&icmp_odd[..20]), 0);
        assert_eq!(checksum(&icmp_odd[20..]), 0);

        // First fragment (MF=1, frag_offset=0) IS allowed
        let first_frag = make_ipv4(5, 0, 0x6000, 17, [10, 0, 0, 1], [10, 0, 0, 2], b"1234567890");
        assert!(build_icmp_frag_needed(&first_frag, 1200, ROUTER, PREFIX, &mut id).is_some());

        // ICMP echo request (type=8) IS allowed
        let echo = make_ipv4(5, 0, 0x4000, 1, [10, 0, 0, 1], [10, 0, 0, 2], &[8, 0, 0, 0, 0, 1, 0, 1]);
        assert!(build_icmp_frag_needed(&echo, 1200, ROUTER, PREFIX, &mut id).is_some());

        // Suppressions:
        // 1. Non-initial fragment (frag_offset != 0)
        let non_first = make_ipv4(5, 0, 0x4001, 17, [10, 0, 0, 1], [10, 0, 0, 2], b"1234567890");
        assert!(build_icmp_frag_needed(&non_first, 1200, ROUTER, PREFIX, &mut id).is_none());

        // 2. Bad IPv4 header checksum
        let mut bad_ck = pkt.clone();
        bad_ck[10] ^= 0x01;
        assert!(build_icmp_frag_needed(&bad_ck, 1200, ROUTER, PREFIX, &mut id).is_none());

        // 3. ICMP errors (3,4,5,11,12) and missing ICMP type
        for t in [3u8, 4, 5, 11, 12] {
            let err_pkt = make_ipv4(5, 0, 0x4000, 1, [10, 0, 0, 1], [10, 0, 0, 2], &[t, 0, 0, 0, 0, 0, 0, 0]);
            assert!(build_icmp_frag_needed(&err_pkt, 1200, ROUTER, PREFIX, &mut id).is_none());
        }
        let no_icmp_type = make_ipv4(5, 0, 0x4000, 1, [10, 0, 0, 1], [10, 0, 0, 2], &[]);
        assert!(build_icmp_frag_needed(&no_icmp_type, 1200, ROUTER, PREFIX, &mut id).is_none());

        // 4. Invalid src IPs
        for bad_src in [
            [0, 1, 2, 3],
            [127, 0, 0, 1],
            [224, 0, 0, 1],
            [255, 255, 255, 255],
            [10, 0, 0, 255],
        ] {
            let p = make_ipv4(5, 0, 0x4000, 6, bad_src, [10, 0, 0, 2], b"12345678");
            assert!(build_icmp_frag_needed(&p, 1200, ROUTER, PREFIX, &mut id).is_none());
        }

        // 5. Invalid dst IPs
        for bad_dst in [[224, 0, 0, 1], [255, 255, 255, 255], [10, 0, 0, 255]] {
            let p = make_ipv4(5, 0, 0x4000, 6, [10, 0, 0, 1], bad_dst, b"12345678");
            assert!(build_icmp_frag_needed(&p, 1200, ROUTER, PREFIX, &mut id).is_none());
        }
    }
}
