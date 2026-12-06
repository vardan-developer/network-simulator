//! Classic libpcap (`LINKTYPE_RAW`, link-layer type 101) global/packet header encoder and
//! non-blocking streaming ring buffer for `netsim pcap`.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::io::{self, ErrorKind, Read};

#[cfg(target_os = "linux")]
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

pub const PCAP_MAGIC: u32 = 0xa1b2_c3d4;
pub const PCAP_VERSION_MAJOR: u16 = 2;
pub const PCAP_VERSION_MINOR: u16 = 4;
pub const PCAP_LINKTYPE_RAW: u32 = 101;
pub const PCAP_DEFAULT_SNAPLEN: u32 = 65_535;
pub const PCAP_MIN_SNAPLEN: u32 = 64;
pub const PCAP_MAX_SNAPLEN: u32 = 65_535;
pub const PCAP_GLOBAL_HDR_LEN: usize = 24;
pub const PCAP_REC_HDR_LEN: usize = 16;
pub const PCAP_CHAN_CAP: usize = 2048;
pub const PCAP_MAX_TAP_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcapFrame {
    pub ts_sec: u32,
    pub ts_usec: u32,
    pub orig_len: u32,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TapSend {
    Sent,
    Full,
    Closed,
}

pub trait PcapSink: Send {
    /// Reserves capacity BEFORE cloning `pkt[..incl_len]`, so a Full/Closed tap allocates 0 bytes!
    fn try_send_slice(
        &mut self,
        ts_sec: u32,
        ts_usec: u32,
        orig_len: u32,
        payload: &[u8],
    ) -> TapSend;
    fn is_closed(&self) -> bool;
}

pub fn validate_snaplen(snaplen: u32) -> Result<u32, String> {
    if (PCAP_MIN_SNAPLEN..=PCAP_MAX_SNAPLEN).contains(&snaplen) {
        Ok(snaplen)
    } else {
        Err(format!(
            "--snaplen must be {PCAP_MIN_SNAPLEN}..={PCAP_MAX_SNAPLEN}, got {snaplen}"
        ))
    }
}

/// Checked `i128` wall-clock timestamp converter (zero per-packet syscalls, saturates at `u32::MAX` in 2106).
pub fn split_wall_ts(mono_ns: u64, wall_offset_ns: i128) -> (u32, u32) {
    let wall_ns: i128 = (mono_ns as i128).saturating_add(wall_offset_ns).max(0);
    let secs_i128 = wall_ns / 1_000_000_000;
    if secs_i128 > u32::MAX as i128 {
        (u32::MAX, 999_999)
    } else {
        let usec = ((wall_ns % 1_000_000_000) / 1_000) as u32;
        (secs_i128 as u32, usec)
    }
}

pub fn encode_global_header(snaplen: u32) -> [u8; PCAP_GLOBAL_HDR_LEN] {
    let mut out = [0u8; PCAP_GLOBAL_HDR_LEN];
    out[0..4].copy_from_slice(&PCAP_MAGIC.to_le_bytes());
    out[4..6].copy_from_slice(&PCAP_VERSION_MAJOR.to_le_bytes());
    out[6..8].copy_from_slice(&PCAP_VERSION_MINOR.to_le_bytes());
    out[8..12].copy_from_slice(&0i32.to_le_bytes());
    out[12..16].copy_from_slice(&0u32.to_le_bytes());
    out[16..20].copy_from_slice(&snaplen.to_le_bytes());
    out[20..24].copy_from_slice(&PCAP_LINKTYPE_RAW.to_le_bytes());
    out
}

pub fn encode_record_into(out: &mut Vec<u8>, frame: &PcapFrame) {
    out.clear();
    out.reserve(PCAP_REC_HDR_LEN + frame.data.len());
    let incl_len = frame.data.len() as u32;
    out.extend_from_slice(&frame.ts_sec.to_le_bytes());
    out.extend_from_slice(&frame.ts_usec.to_le_bytes());
    out.extend_from_slice(&incl_len.to_le_bytes());
    out.extend_from_slice(&frame.orig_len.to_le_bytes());
    out.extend_from_slice(&frame.data);
}

pub fn decode_global_header(
    buf: &[u8; PCAP_GLOBAL_HDR_LEN],
    expected_snaplen: Option<u32>,
) -> Result<u32, String> {
    let magic = u32::from_le_bytes(buf[0..4].try_into().unwrap());
    if magic != PCAP_MAGIC {
        return Err(format!("invalid pcap magic: 0x{magic:08x}"));
    }
    let maj = u16::from_le_bytes(buf[4..6].try_into().unwrap());
    let min = u16::from_le_bytes(buf[6..8].try_into().unwrap());
    if (maj, min) != (PCAP_VERSION_MAJOR, PCAP_VERSION_MINOR) {
        return Err(format!("unsupported pcap version {maj}.{min}"));
    }
    let snaplen = u32::from_le_bytes(buf[16..20].try_into().unwrap());
    validate_snaplen(snaplen)?;
    if let Some(exp) = expected_snaplen {
        if snaplen != exp {
            return Err(format!("pcap snaplen mismatch: expected {exp}, got {snaplen}"));
        }
    }
    let network = u32::from_le_bytes(buf[20..24].try_into().unwrap());
    if network != PCAP_LINKTYPE_RAW {
        return Err(format!(
            "unsupported pcap linktype {network} (expected {PCAP_LINKTYPE_RAW})"
        ));
    }
    Ok(snaplen)
}

pub fn decode_record_header(
    buf: &[u8; PCAP_REC_HDR_LEN],
    snaplen: u32,
) -> Result<(u32, u32, u32, u32), String> {
    let ts_sec = u32::from_le_bytes(buf[0..4].try_into().unwrap());
    let ts_usec = u32::from_le_bytes(buf[4..8].try_into().unwrap());
    let incl_len = u32::from_le_bytes(buf[8..12].try_into().unwrap());
    let orig_len = u32::from_le_bytes(buf[12..16].try_into().unwrap());
    if ts_usec >= 1_000_000 {
        return Err(format!("invalid pcap record ts_usec={ts_usec}"));
    }
    if incl_len > snaplen {
        return Err(format!("pcap record incl_len ({incl_len}) > snaplen ({snaplen})"));
    }
    if incl_len > orig_len {
        return Err(format!("pcap record incl_len ({incl_len}) > orig_len ({orig_len})"));
    }
    Ok((ts_sec, ts_usec, incl_len, orig_len))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExactRead {
    Complete,
    CleanEof,
}

/// Persistent-buffer reader so bytes arriving in the same socket read as the
/// newline-terminated JSON ack are NEVER dropped before reading the binary pcap stream.
pub struct BufferedReader<R> {
    reader: R,
    buf: Vec<u8>,
    pos: usize,
}

impl<R: Read> BufferedReader<R> {
    pub fn new(reader: R) -> Self {
        BufferedReader {
            reader,
            buf: Vec::with_capacity(16 * 1024),
            pos: 0,
        }
    }

    pub fn reader(&self) -> &R {
        &self.reader
    }

    pub fn reader_mut(&mut self) -> &mut R {
        &mut self.reader
    }

    fn compact_if_needed(&mut self) {
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos >= 65_536 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }

    pub fn read_line_nl(&mut self, max_bytes: usize) -> io::Result<Vec<u8>> {
        let mut tmp = [0u8; 8192];
        loop {
            let unread = &self.buf[self.pos..];
            if let Some(rel) = unread.iter().position(|&b| b == b'\n') {
                if rel > max_bytes {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "handshake line exceeds max bytes",
                    ));
                }
                let line = unread[..rel].to_vec();
                self.pos += rel + 1;
                self.compact_if_needed();
                return Ok(line);
            }
            if unread.len() > max_bytes {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "handshake line exceeds max bytes",
                ));
            }
            let n = self.reader.read(&mut tmp)?;
            if n == 0 {
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "sim closed the connection",
                ));
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }

    /// Reads exactly `dst.len()` bytes. Returns `CleanEof` ONLY if 0 bytes were
    /// buffered and the first underlying `read()` returned 0.
    pub fn read_exact_or_clean_eof(&mut self, dst: &mut [u8]) -> io::Result<ExactRead> {
        let need = dst.len();
        if need == 0 {
            return Ok(ExactRead::Complete);
        }
        let mut filled = 0usize;
        let avail = self.buf.len() - self.pos;
        if avail > 0 {
            let take = avail.min(need);
            dst[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            filled += take;
            self.compact_if_needed();
        }
        if filled == need {
            return Ok(ExactRead::Complete);
        }
        let mut tmp = [0u8; 65_536];
        while filled < need {
            let n = self.reader.read(&mut tmp)?;
            if n == 0 {
                if filled == 0 {
                    return Ok(ExactRead::CleanEof);
                }
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "unexpected EOF mid-record",
                ));
            }
            let take = n.min(need - filled);
            dst[filled..filled + take].copy_from_slice(&tmp[..take]);
            filled += take;
            if take < n {
                self.buf.extend_from_slice(&tmp[take..n]);
            }
        }
        Ok(ExactRead::Complete)
    }

    pub fn read_exact_strict(&mut self, dst: &mut [u8]) -> io::Result<()> {
        match self.read_exact_or_clean_eof(dst)? {
            ExactRead::Complete => Ok(()),
            ExactRead::CleanEof => Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "unexpected EOF",
            )),
        }
    }
}

#[cfg(target_os = "linux")]
pub struct TrackedPcapFrame {
    pub frame: PcapFrame,
    budget: Arc<AtomicUsize>,
    reserved: usize,
}

#[cfg(target_os = "linux")]
impl Drop for TrackedPcapFrame {
    fn drop(&mut self) {
        if self.reserved > 0 {
            self.budget.fetch_sub(self.reserved, Ordering::AcqRel);
        }
    }
}

#[cfg(target_os = "linux")]
pub struct TokioPcapSink {
    tx: tokio::sync::mpsc::Sender<TrackedPcapFrame>,
    budget: Arc<AtomicUsize>,
    max_bytes: usize,
}

#[cfg(target_os = "linux")]
impl TokioPcapSink {
    pub fn channel(
        cap: usize,
        max_bytes: usize,
    ) -> (Self, tokio::sync::mpsc::Receiver<TrackedPcapFrame>, Arc<AtomicUsize>) {
        let (tx, rx) = tokio::sync::mpsc::channel(cap);
        let budget = Arc::new(AtomicUsize::new(0));
        let sink = TokioPcapSink {
            tx,
            budget: Arc::clone(&budget),
            max_bytes,
        };
        (sink, rx, budget)
    }
}

#[cfg(target_os = "linux")]
impl PcapSink for TokioPcapSink {
    fn try_send_slice(
        &mut self,
        ts_sec: u32,
        ts_usec: u32,
        orig_len: u32,
        payload: &[u8],
    ) -> TapSend {
        if self.tx.is_closed() {
            return TapSend::Closed;
        }
        let len = payload.len();
        if len > 0 {
            let mut cur = self.budget.load(Ordering::Acquire);
            loop {
                let Some(next) = cur.checked_add(len).filter(|&n| n <= self.max_bytes) else {
                    return TapSend::Full;
                };
                match self.budget.compare_exchange_weak(
                    cur,
                    next,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
        }
        let tracked = TrackedPcapFrame {
            frame: PcapFrame {
                ts_sec,
                ts_usec,
                orig_len,
                data: payload.to_vec(),
            },
            budget: Arc::clone(&self.budget),
            reserved: len,
        };
        match self.tx.try_send(tracked) {
            Ok(()) => TapSend::Sent,
            Err(tokio::sync::mpsc::error::TrySendError::Full(t)) => {
                drop(t);
                TapSend::Full
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(t)) => {
                drop(t);
                TapSend::Closed
            }
        }
    }

    fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ChunkedReader {
        chunks: Vec<Vec<u8>>,
        idx: usize,
    }

    impl Read for ChunkedReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.idx >= self.chunks.len() {
                return Ok(0);
            }
            let chunk = &mut self.chunks[self.idx];
            let take = chunk.len().min(buf.len());
            buf[..take].copy_from_slice(&chunk[..take]);
            chunk.drain(..take);
            if chunk.is_empty() {
                self.idx += 1;
            }
            Ok(take)
        }
    }

    #[test]
    fn global_and_record_headers_encode_decode_and_truncate() {
        let gh = encode_global_header(128);
        assert_eq!(gh.len(), 24);
        assert_eq!(decode_global_header(&gh, Some(128)).unwrap(), 128);
        assert!(decode_global_header(&gh, Some(65535)).is_err());

        let mut bad_magic = gh;
        bad_magic[0] ^= 1;
        assert!(decode_global_header(&bad_magic, None).is_err());

        let mut bad_ver = gh;
        bad_ver[4] = 9;
        assert!(decode_global_header(&bad_ver, None).is_err());

        let mut bad_net = gh;
        bad_net[20] = 1; // LINKTYPE_ETHERNET instead of 101
        assert!(decode_global_header(&bad_net, None).is_err());

        let frame = PcapFrame {
            ts_sec: 1_700_000_000,
            ts_usec: 123_456,
            orig_len: 1500,
            data: vec![0x45; 128],
        };
        let mut rec = Vec::new();
        encode_record_into(&mut rec, &frame);
        assert_eq!(rec.len(), 16 + 128);
        let hdr: [u8; 16] = rec[..16].try_into().unwrap();
        assert_eq!(
            decode_record_header(&hdr, 128).unwrap(),
            (1_700_000_000, 123_456, 128, 1500)
        );
        // Validation rejects incl_len > snaplen, incl_len > orig_len, ts_usec >= 1_000_000
        assert!(decode_record_header(&hdr, 64).is_err());
        let mut bad_orig = hdr;
        bad_orig[12..16].copy_from_slice(&64u32.to_le_bytes());
        assert!(decode_record_header(&bad_orig, 128).is_err());
        let mut bad_usec = hdr;
        bad_usec[4..8].copy_from_slice(&1_000_000u32.to_le_bytes());
        assert!(decode_record_header(&bad_usec, 128).is_err());
    }

    #[test]
    fn checked_i128_wall_timestamps_across_2038_2106_and_negative() {
        // Negative clamp
        assert_eq!(split_wall_ts(100, -1_000), (0, 0));

        // 2038 boundary: 0x7fff_ffff -> 0x8000_0000
        let pre_2038 = (0x7fff_ffff_i128) * 1_000_000_000;
        assert_eq!(split_wall_ts(0, pre_2038), (0x7fff_ffff, 0));
        assert_eq!(
            split_wall_ts(1_000_000_500, pre_2038),
            (0x8000_0000, 0)
        );
        assert_eq!(
            split_wall_ts(1_000_001_000, pre_2038),
            (0x8000_0000, 1)
        );

        // Equal-microsecond monotonicity
        let t1 = split_wall_ts(1_000_001_200, pre_2038);
        let t2 = split_wall_ts(1_000_001_900, pre_2038);
        assert!(t1 <= t2);

        // 2106 u32::MAX saturation (never wraps to 0)
        let past_2106 = (u32::MAX as i128 + 100) * 1_000_000_000;
        assert_eq!(split_wall_ts(1_000, past_2106), (u32::MAX, 999_999));
    }

    #[test]
    fn persistent_buffer_handles_single_write_ack_header_and_records() {
        let mut wire = Vec::new();
        wire.extend_from_slice(br#"{"ok":true,"tap_id":1,"port":"a->b","snaplen":65535}"#);
        wire.push(b'\n');
        wire.extend_from_slice(&encode_global_header(65535));
        let f1 = PcapFrame { ts_sec: 10, ts_usec: 1, orig_len: 20, data: vec![0x45; 20] };
        let f2 = PcapFrame { ts_sec: 11, ts_usec: 2, orig_len: 40, data: vec![0x45; 40] };
        let mut rec = Vec::new();
        encode_record_into(&mut rec, &f1);
        wire.extend_from_slice(&rec);
        encode_record_into(&mut rec, &f2);
        wire.extend_from_slice(&rec);

        // Case 1: Single read returns JSON ack + global header + 2 full packet records.
        let mut br = BufferedReader::new(ChunkedReader { chunks: vec![wire.clone()], idx: 0 });
        let line = br.read_line_nl(4096).unwrap();
        assert!(std::str::from_utf8(&line).unwrap().contains("\"tap_id\":1"));

        let mut gh = [0u8; 24];
        br.read_exact_strict(&mut gh).unwrap();
        let snap = decode_global_header(&gh, Some(65535)).unwrap();
        assert_eq!(snap, 65535);

        let mut got = Vec::new();
        loop {
            let mut rh = [0u8; 16];
            match br.read_exact_or_clean_eof(&mut rh).unwrap() {
                ExactRead::CleanEof => break,
                ExactRead::Complete => {
                    let (ts_sec, ts_usec, incl_len, orig_len) =
                        decode_record_header(&rh, snap).unwrap();
                    let mut body = vec![0u8; incl_len as usize];
                    br.read_exact_strict(&mut body).unwrap();
                    got.push(PcapFrame { ts_sec, ts_usec, orig_len, data: body });
                }
            }
        }
        assert_eq!(got, vec![f1.clone(), f2.clone()]);

        // Case 2: 1-byte fragmented reads work identically.
        let byte_chunks: Vec<Vec<u8>> = wire.iter().map(|&b| vec![b]).collect();
        let mut br2 = BufferedReader::new(ChunkedReader { chunks: byte_chunks, idx: 0 });
        let _ = br2.read_line_nl(4096).unwrap();
        let mut gh2 = [0u8; 24];
        br2.read_exact_strict(&mut gh2).unwrap();
        let mut got2 = Vec::new();
        loop {
            let mut rh = [0u8; 16];
            match br2.read_exact_or_clean_eof(&mut rh).unwrap() {
                ExactRead::CleanEof => break,
                ExactRead::Complete => {
                    let (ts_sec, ts_usec, incl_len, orig_len) =
                        decode_record_header(&rh, 65535).unwrap();
                    let mut body = vec![0u8; incl_len as usize];
                    br2.read_exact_strict(&mut body).unwrap();
                    got2.push(PcapFrame { ts_sec, ts_usec, orig_len, data: body });
                }
            }
        }
        assert_eq!(got2, vec![f1, f2]);

        // Case 3: Mid-record EOF is detected as UnexpectedEof.
        let truncated = wire[..wire.len() - 5].to_vec();
        let mut br3 = BufferedReader::new(ChunkedReader { chunks: vec![truncated], idx: 0 });
        let _ = br3.read_line_nl(4096).unwrap();
        let mut gh3 = [0u8; 24];
        br3.read_exact_strict(&mut gh3).unwrap();
        let mut rh = [0u8; 16];
        assert_eq!(br3.read_exact_or_clean_eof(&mut rh).unwrap(), ExactRead::Complete);
        let (_, _, incl1, _) = decode_record_header(&rh, 65535).unwrap();
        let mut b1 = vec![0u8; incl1 as usize];
        br3.read_exact_strict(&mut b1).unwrap();
        assert_eq!(br3.read_exact_or_clean_eof(&mut rh).unwrap(), ExactRead::Complete);
        let (_, _, incl2, _) = decode_record_header(&rh, 65535).unwrap();
        let mut b2 = vec![0u8; incl2 as usize];
        let err = br3.read_exact_strict(&mut b2).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tokio_pcap_sink_releases_budget_on_full_and_receiver_cancel() {
        let (mut sink, mut rx, budget) = TokioPcapSink::channel(2, 100);
        assert_eq!(sink.try_send_slice(1, 0, 60, &[1u8; 60]), TapSend::Sent);
        assert_eq!(budget.load(Ordering::Acquire), 60);
        // Exceeds 100B cap -> Full without allocating/leaking budget
        assert_eq!(sink.try_send_slice(1, 1, 50, &[2u8; 50]), TapSend::Full);
        assert_eq!(budget.load(Ordering::Acquire), 60);
        // Fits within 100B cap -> Sent
        assert_eq!(sink.try_send_slice(1, 2, 40, &[3u8; 40]), TapSend::Sent);
        assert_eq!(budget.load(Ordering::Acquire), 100);
        // Channel cap (2) exceeded -> Full, budget unchanged
        assert_eq!(sink.try_send_slice(1, 3, 0, &[]), TapSend::Full);
        assert_eq!(budget.load(Ordering::Acquire), 100);

        let f1 = rx.try_recv().unwrap();
        drop(f1);
        assert_eq!(budget.load(Ordering::Acquire), 40);

        // Dropping receiver releases queued frames and marks sink closed.
        drop(rx);
        assert_eq!(budget.load(Ordering::Acquire), 0);
        assert!(sink.is_closed());
        assert_eq!(sink.try_send_slice(1, 4, 10, &[4u8; 10]), TapSend::Closed);
        assert_eq!(budget.load(Ordering::Acquire), 0);
    }
}
