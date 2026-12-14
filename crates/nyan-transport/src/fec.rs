//! GF(256) Cauchy Reed-Solomon Erasure FEC and zero-HoL media datagram framing/reassembly.
//!
//! Wire-compatible with Android `FecCodec.kt` & `ReliableUdpChannel.kt`:
//! - Primitive polynomial `0x11D` (x^8 + x^4 + x^3 + x^2 + 1), generator `2`.
//! - Systematic Cauchy encoding matrix `C[p][d] = gf_inv(p ^ (M + d))` guarantees every square
//!   submatrix is invertible for any `K + M <= 255`.
//! - Independent per-shard AES-256-GCM encryption using high-bit disjoint nonce space
//!   `(1u64 << 63) | media_pkt_seq` so reliable stream nonces (`0..2^63-1`) never collide.

use nyan_crypto::Aes256GcmCipher;
use nyan_wire::MsgType;
use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

pub const PKT_MEDIA_DATAGRAM: u8 = 7;
pub const PKT_MEDIA_ACK: u8 = 8;

/// Max plaintext shard payload per UDP media datagram (leaves room for 18B NU header + 5B FEC meta + 16B GCM tag <= 1160B).
pub const MAX_MEDIA_SHARD_BYTES: usize = 1100;
pub const MAX_DATA_SHARDS: usize = 128;
pub const MAX_PARITY_SHARDS: usize = 32;
pub const MEDIA_DATAGRAM_META_SIZE: usize = 5; // u8 parity_shards + u32 BE orig_frame_len
pub const MEDIA_NONCE_HIGH_BIT: u64 = 1u64 << 63;

struct GfTables {
    exp: [u8; 512],
    log: [u8; 256],
}

fn gf_tables() -> &'static GfTables {
    static TABLES: OnceLock<GfTables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x: u16 = 1;
        for i in 0..255usize {
            exp[i] = x as u8;
            log[x as usize] = i as u8;
            x <<= 1;
            if (x & 0x100) != 0 {
                x ^= 0x11D;
            }
        }
        for i in 255..512usize {
            exp[i] = exp[i - 255];
        }
        GfTables { exp, log }
    })
}

#[inline]
pub fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let t = gf_tables();
    t.exp[t.log[a as usize] as usize + t.log[b as usize] as usize]
}

#[inline]
pub fn gf_inv(a: u8) -> u8 {
    debug_assert!(a != 0);
    if a == 0 {
        return 0;
    }
    let t = gf_tables();
    t.exp[255 - t.log[a as usize] as usize]
}

#[inline]
fn cauchy_coeff(parity_row: usize, data_col: usize, parity_count: usize) -> u8 {
    let x = parity_row as u8;
    let y = (parity_count + data_col) as u8;
    gf_inv(x ^ y)
}

/// Computes adaptive FEC parity shard count given data shard count, measured loss rate, and keyframe hint.
pub fn recommended_fec_parity(data_shards: usize, loss_rate: f32, is_keyframe: bool) -> usize {
    if data_shards == 0 || data_shards > MAX_DATA_SHARDS {
        return 0;
    }
    let loss = loss_rate.clamp(0.0, 0.5);
    let raw = if loss < 0.005 {
        // Zero overhead on clean P-frames; 1 cheap parity packet on multi-packet keyframes
        if is_keyframe && data_shards >= 2 {
            1
        } else {
            0
        }
    } else if loss < 0.02 {
        ((data_shards as f32 * 0.12).ceil() as usize).max(1)
    } else if loss < 0.05 {
        ((data_shards as f32 * 0.22).ceil() as usize).max(1)
    } else {
        ((data_shards as f32 * 0.35).ceil() as usize).max(2)
    };
    let max_allowed = MAX_PARITY_SHARDS.min(255usize.saturating_sub(data_shards));
    raw.min(max_allowed)
}

/// Splits `payload` into `K` equal-sized data shards plus `M` Cauchy RS parity shards.
/// Returns `(data_shards_count, parity_shards_count, all_shards)` where `all_shards.len() == K + M`.
pub fn fec_encode_frame(payload: &[u8], parity_shards: usize) -> Option<(usize, usize, Vec<Vec<u8>>)> {
    if payload.is_empty() {
        return None;
    }
    let data_shards = payload.len().div_ceil(MAX_MEDIA_SHARD_BYTES);
    if data_shards == 0 || data_shards > MAX_DATA_SHARDS {
        return None;
    }
    let shard_len = payload.len().div_ceil(data_shards);
    let m = parity_shards.min(MAX_PARITY_SHARDS).min(255 - data_shards);

    let mut shards = Vec::with_capacity(data_shards + m);
    for d in 0..data_shards {
        let mut s = vec![0u8; shard_len];
        let start = d * shard_len;
        let end = (start + shard_len).min(payload.len());
        if start < end {
            s[..end - start].copy_from_slice(&payload[start..end]);
        }
        shards.push(s);
    }

    for p in 0..m {
        let mut parity = vec![0u8; shard_len];
        for d in 0..data_shards {
            let c = cauchy_coeff(p, d, m);
            let src = &shards[d];
            if c == 1 {
                for (dst_b, &src_b) in parity.iter_mut().zip(src.iter()) {
                    *dst_b ^= src_b;
                }
            } else if c != 0 {
                for (dst_b, &src_b) in parity.iter_mut().zip(src.iter()) {
                    *dst_b ^= gf_mul(c, src_b);
                }
            }
        }
        shards.push(parity);
    }

    Some((data_shards, m, shards))
}

/// Reconstructs the original `orig_len`-byte frame from any `>= K` received shards.
/// `received` has length `K + M`, with `Some(shard_bytes)` for received indices.
/// Returns `(recovered_payload, used_fec)` where `used_fec` is true if any data shard was rebuilt from parity.
pub fn fec_decode_frame(
    data_shards: usize,
    parity_shards: usize,
    orig_len: usize,
    received: &[Option<Vec<u8>>],
) -> Option<(Vec<u8>, bool)> {
    if data_shards == 0 || data_shards > MAX_DATA_SHARDS || received.len() < data_shards {
        return None;
    }

    // Fast path: all K data shards present — zero matrix math!
    if received[..data_shards].iter().all(|s| s.is_some()) {
        let mut out = Vec::with_capacity(orig_len);
        for d in 0..data_shards {
            let s = received[d].as_ref()?;
            let remain = orig_len.saturating_sub(out.len());
            if remain == 0 {
                break;
            }
            let take = remain.min(s.len());
            out.extend_from_slice(&s[..take]);
        }
        if out.len() == orig_len {
            return Some((out, false));
        }
        return None;
    }

    // Collect exactly K available shards
    let mut avail_idx = Vec::with_capacity(data_shards);
    let mut shard_len = 0usize;
    for (idx, slot) in received.iter().enumerate() {
        if let Some(bytes) = slot {
            if shard_len == 0 {
                shard_len = bytes.len();
            } else if bytes.len() != shard_len {
                return None;
            }
            avail_idx.push(idx);
            if avail_idx.len() == data_shards {
                break;
            }
        }
    }
    if avail_idx.len() < data_shards || shard_len == 0 {
        return None;
    }

    // Build K x K encoding submatrix A and augment with identity I -> Gauss-Jordan invert into A_inv
    let k = data_shards;
    let m = parity_shards;
    let mut mat = vec![0u8; k * k];
    let mut inv = vec![0u8; k * k];
    for row in 0..k {
        inv[row * k + row] = 1;
        let idx = avail_idx[row];
        if idx < k {
            mat[row * k + idx] = 1;
        } else {
            let p = idx - k;
            if p >= m {
                return None;
            }
            for col in 0..k {
                mat[row * k + col] = cauchy_coeff(p, col, m);
            }
        }
    }

    // Gauss-Jordan elimination over GF(256)
    for col in 0..k {
        let mut pivot = col;
        while pivot < k && mat[pivot * k + col] == 0 {
            pivot += 1;
        }
        if pivot == k {
            return None; // Singular (impossible for valid Cauchy)
        }
        if pivot != col {
            for c in 0..k {
                mat.swap(col * k + c, pivot * k + c);
                inv.swap(col * k + c, pivot * k + c);
            }
        }
        let inv_diag = gf_inv(mat[col * k + col]);
        if inv_diag != 1 {
            for c in 0..k {
                mat[col * k + c] = gf_mul(mat[col * k + c], inv_diag);
                inv[col * k + c] = gf_mul(inv[col * k + c], inv_diag);
            }
        }
        for row in 0..k {
            if row == col {
                continue;
            }
            let factor = mat[row * k + col];
            if factor != 0 {
                for c in 0..k {
                    let mv = gf_mul(factor, mat[col * k + c]);
                    mat[row * k + c] ^= mv;
                    let iv = gf_mul(factor, inv[col * k + c]);
                    inv[row * k + c] ^= iv;
                }
            }
        }
    }

    // Reassemble original K data shards
    let mut out = Vec::with_capacity(orig_len);
    let mut rebuilt = vec![0u8; shard_len];
    for d in 0..k {
        let remain = orig_len.saturating_sub(out.len());
        if remain == 0 {
            break;
        }
        if let Some(direct) = received[d].as_ref() {
            let take = remain.min(direct.len());
            out.extend_from_slice(&direct[..take]);
        } else {
            rebuilt.fill(0);
            for (r, &src_idx) in avail_idx.iter().enumerate() {
                let coeff = inv[d * k + r];
                if coeff == 0 {
                    continue;
                }
                let src = received[src_idx].as_ref()?;
                if coeff == 1 {
                    for (dst_b, &src_b) in rebuilt.iter_mut().zip(src.iter()) {
                        *dst_b ^= src_b;
                    }
                } else {
                    for (dst_b, &src_b) in rebuilt.iter_mut().zip(src.iter()) {
                        *dst_b ^= gf_mul(coeff, src_b);
                    }
                }
            }
            let take = remain.min(shard_len);
            out.extend_from_slice(&rebuilt[..take]);
        }
    }

    if out.len() == orig_len {
        Some((out, true))
    } else {
        None
    }
}

/// Builds the 14-byte AAD for an encrypted `PKT_MEDIA_DATAGRAM` shard.
pub fn build_media_shard_aad(
    msg_type_code: u16,
    media_frame_id: u32,
    media_pkt_seq: u32,
    shard_idx: u8,
    data_shards: u8,
) -> [u8; 14] {
    let mut aad = [0u8; 14];
    aad[0] = b'M';
    aad[1] = b'D';
    aad[2..4].copy_from_slice(&msg_type_code.to_be_bytes());
    aad[4..8].copy_from_slice(&media_frame_id.to_be_bytes());
    aad[8..12].copy_from_slice(&media_pkt_seq.to_be_bytes());
    aad[12] = shard_idx;
    aad[13] = data_shards;
    aad
}

/// Encodes `(msg_type_code, shard_idx, data_shards)` into the 32-bit `sack_mask` header slot.
#[inline]
pub fn pack_media_header_meta(msg_type_code: u16, shard_idx: u8, data_shards: u8) -> u32 {
    ((msg_type_code as u32) << 16) | ((shard_idx as u32) << 8) | (data_shards as u32)
}

/// Decodes `(msg_type_code, shard_idx, data_shards)` from the 32-bit `sack_mask` header slot.
#[inline]
pub fn unpack_media_header_meta(meta: u32) -> (u16, u8, u8) {
    (
        ((meta >> 16) & 0xFFFF) as u16,
        ((meta >> 8) & 0xFF) as u8,
        (meta & 0xFF) as u8,
    )
}

#[derive(Debug, Clone)]
pub struct ReassembledMediaFrame {
    pub media_frame_id: u32,
    pub msg_type: MsgType,
    pub payload: Vec<u8>,
    pub fec_recovered: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct MediaDatagramStats {
    pub highest_completed_frame_id: u32,
    pub received_datagrams_delta: u32,
    pub lost_datagrams_delta: u32,
    pub fec_recovered_frames_delta: u32,
}

struct PendingMediaFrame {
    msg_type: MsgType,
    data_shards: usize,
    parity_shards: usize,
    orig_len: usize,
    shards: Vec<Option<Vec<u8>>>,
    received_count: usize,
    created_at: Instant,
}

/// Bounded zero-HoL reassembly buffer for `PKT_MEDIA_DATAGRAM` frames with GF(256) RS-FEC recovery.
pub struct MediaDatagramReassembler {
    pending: BTreeMap<u32, PendingMediaFrame>,
    highest_completed_video_frame_id: u32,
    highest_completed_frame_id: u32,
    highest_seen_pkt_seq: Option<u32>,
    rx_pkts_since_ack: u32,
    lost_pkts_since_ack: u32,
    fec_recovered_since_ack: u32,
}

impl Default for MediaDatagramReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl MediaDatagramReassembler {
    pub fn new() -> Self {
        Self {
            pending: BTreeMap::new(),
            highest_completed_video_frame_id: 0,
            highest_completed_frame_id: 0,
            highest_seen_pkt_seq: None,
            rx_pkts_since_ack: 0,
            lost_pkts_since_ack: 0,
            fec_recovered_since_ack: 0,
        }
    }

    /// Decrypts and ingests one `PKT_MEDIA_DATAGRAM` payload; returns a completed/FEC-recovered frame immediately.
    pub fn ingest_shard(
        &mut self,
        cipher: &Aes256GcmCipher,
        media_pkt_seq: u32,
        media_frame_id: u32,
        header_meta: u32,
        payload: &[u8],
    ) -> Option<ReassembledMediaFrame> {
        if payload.len() <= MEDIA_DATAGRAM_META_SIZE + 16 {
            return None;
        }
        let (msg_type_code, shard_idx_u8, data_shards_u8) = unpack_media_header_meta(header_meta);
        let msg_type = MsgType::from_code(msg_type_code)?;
        let data_shards = data_shards_u8 as usize;
        let shard_idx = shard_idx_u8 as usize;
        let parity_shards = payload[0] as usize;
        let orig_len = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]) as usize;
        let total_shards = data_shards.checked_add(parity_shards)?;

        if data_shards == 0
            || data_shards > MAX_DATA_SHARDS
            || parity_shards > MAX_PARITY_SHARDS
            || shard_idx >= total_shards
            || orig_len == 0
            || orig_len > data_shards * MAX_MEDIA_SHARD_BYTES
        {
            return None;
        }

        // Authenticate & decrypt shard independently using high-bit disjoint nonce domain
        let aad = build_media_shard_aad(
            msg_type_code,
            media_frame_id,
            media_pkt_seq,
            shard_idx_u8,
            data_shards_u8,
        );
        let nonce_seq = MEDIA_NONCE_HIGH_BIT | (media_pkt_seq as u64);
        let plain_shard = cipher
            .decrypt(nonce_seq, &aad, &payload[MEDIA_DATAGRAM_META_SIZE..])
            .ok()?;

        // Track packet-level reception & gaps for loss-rate telemetry
        self.rx_pkts_since_ack = self.rx_pkts_since_ack.saturating_add(1);
        match self.highest_seen_pkt_seq {
            None => self.highest_seen_pkt_seq = Some(media_pkt_seq),
            Some(prev) => {
                let diff = media_pkt_seq.wrapping_sub(prev);
                if diff > 0 && diff < 10_000 {
                    if diff > 1 {
                        self.lost_pkts_since_ack =
                            self.lost_pkts_since_ack.saturating_add(diff - 1);
                    }
                    self.highest_seen_pkt_seq = Some(media_pkt_seq);
                } else if diff == 0 || diff >= 10_000 {
                    // Out-of-order late arrival: refund 1 previously counted gap if any
                    self.lost_pkts_since_ack = self.lost_pkts_since_ack.saturating_sub(1);
                }
            }
        }

        // Drop stale video shards older than an already-completed video frame (zero-HoL!)
        if msg_type == MsgType::VideoFrame
            && media_frame_id <= self.highest_completed_video_frame_id
        {
            return None;
        }

        let now = Instant::now();
        // Purge expired incomplete frames (> 180ms old) or excess queue entries
        self.pending
            .retain(|_, f| now.duration_since(f.created_at) < Duration::from_millis(180));
        while self.pending.len() >= 12 {
            if let Some(&oldest_id) = self.pending.keys().next() {
                if oldest_id == media_frame_id {
                    break;
                }
                self.pending.remove(&oldest_id);
            } else {
                break;
            }
        }

        let entry = self
            .pending
            .entry(media_frame_id)
            .or_insert_with(|| PendingMediaFrame {
                msg_type,
                data_shards,
                parity_shards,
                orig_len,
                shards: vec![None; total_shards],
                received_count: 0,
                created_at: now,
            });

        if entry.data_shards != data_shards
            || entry.parity_shards != parity_shards
            || entry.orig_len != orig_len
            || entry.shards.len() != total_shards
        {
            return None;
        }

        if entry.shards[shard_idx].is_none() {
            entry.shards[shard_idx] = Some(plain_shard);
            entry.received_count += 1;
        }

        if entry.received_count >= entry.data_shards {
            let done = self.pending.remove(&media_frame_id)?;
            if let Some((decoded, used_fec)) =
                fec_decode_frame(done.data_shards, done.parity_shards, done.orig_len, &done.shards)
            {
                if used_fec {
                    self.fec_recovered_since_ack = self.fec_recovered_since_ack.saturating_add(1);
                }
                if media_frame_id > self.highest_completed_frame_id {
                    self.highest_completed_frame_id = media_frame_id;
                }
                if done.msg_type == MsgType::VideoFrame
                    && media_frame_id > self.highest_completed_video_frame_id
                {
                    self.highest_completed_video_frame_id = media_frame_id;
                    // Immediately discard any older incomplete video frames so display latency stays minimal
                    self.pending
                        .retain(|&id, f| f.msg_type != MsgType::VideoFrame || id > media_frame_id);
                }
                return Some(ReassembledMediaFrame {
                    media_frame_id,
                    msg_type: done.msg_type,
                    payload: decoded,
                    fec_recovered: used_fec,
                });
            }
        }

        None
    }

    pub fn take_ack_stats(&mut self) -> Option<MediaDatagramStats> {
        if self.rx_pkts_since_ack == 0 && self.lost_pkts_since_ack == 0 {
            return None;
        }
        let stats = MediaDatagramStats {
            highest_completed_frame_id: self.highest_completed_frame_id,
            received_datagrams_delta: self.rx_pkts_since_ack,
            lost_datagrams_delta: self.lost_pkts_since_ack,
            fec_recovered_frames_delta: self.fec_recovered_since_ack,
        };
        self.rx_pkts_since_ack = 0;
        self.lost_pkts_since_ack = 0;
        self.fec_recovered_since_ack = 0;
        Some(stats)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cauchy_rs_fec_recovers_arbitrary_multi_packet_losses() {
        let orig: Vec<u8> = (0..18_765usize)
            .map(|i| ((i * 73 + 19) & 0xFF) as u8)
            .collect();
        let (k, m, shards) = fec_encode_frame(&orig, 5).unwrap();
        assert_eq!(k, 18);
        assert_eq!(m, 5);
        assert_eq!(shards.len(), k + m);

        // Drop 5 arbitrary data shards (burst + scattered) — exact RS recovery threshold!
        let mut received: Vec<Option<Vec<u8>>> = shards.into_iter().map(Some).collect();
        for drop_idx in [0usize, 3, 4, 11, 17] {
            received[drop_idx] = None;
        }

        let (restored, used_fec) = fec_decode_frame(k, m, orig.len(), &received).unwrap();
        assert!(used_fec);
        assert_eq!(restored, orig);
    }

    #[test]
    fn encrypted_media_datagram_reassembler_recovers_with_zero_hol_blocking() {
        let key = [0x5Au8; 32];
        let salt = [0x11, 0x22, 0x33, 0x44];
        let enc = Aes256GcmCipher::new(&key, &salt).unwrap();
        let dec = Aes256GcmCipher::new(&key, &salt).unwrap();

        let frame1 = vec![0xAAu8; 4_500];
        let frame2 = (0..6_200usize).map(|i| (i & 0xFF) as u8).collect::<Vec<_>>();

        let (k1, m1, shards1) = fec_encode_frame(&frame1, 1).unwrap();
        let (k2, m2, shards2) = fec_encode_frame(&frame2, 2).unwrap();

        let mut reassembler = MediaDatagramReassembler::new();
        let mut pkt_seq = 1u32;

        // Frame 1 loses 2 shards (exceeding M=1 -> unrecoverable)
        for (idx, shard) in shards1.iter().enumerate() {
            let seq = pkt_seq;
            pkt_seq += 1;
            if idx == 0 || idx == 1 {
                continue;
            }
            let meta = pack_media_header_meta(MsgType::VideoFrame.code(), idx as u8, k1 as u8);
            let aad = build_media_shard_aad(MsgType::VideoFrame.code(), 1, seq, idx as u8, k1 as u8);
            let ct = enc.encrypt(MEDIA_NONCE_HIGH_BIT | seq as u64, &aad, shard).unwrap();
            let mut body = Vec::with_capacity(5 + ct.len());
            body.push(m1 as u8);
            body.extend_from_slice(&(frame1.len() as u32).to_be_bytes());
            body.extend_from_slice(&ct);
            assert!(reassembler.ingest_shard(&dec, seq, 1, meta, &body).is_none());
        }

        // Frame 2 loses 2 shards (within M=2) -> recovers immediately WITHOUT waiting for Frame 1!
        let mut got_frame2 = None;
        for (idx, shard) in shards2.iter().enumerate() {
            let seq = pkt_seq;
            pkt_seq += 1;
            if idx == 1 || idx == 3 {
                continue;
            }
            let meta = pack_media_header_meta(MsgType::VideoFrame.code(), idx as u8, k2 as u8);
            let aad = build_media_shard_aad(MsgType::VideoFrame.code(), 2, seq, idx as u8, k2 as u8);
            let ct = enc.encrypt(MEDIA_NONCE_HIGH_BIT | seq as u64, &aad, shard).unwrap();
            let mut body = Vec::with_capacity(5 + ct.len());
            body.push(m2 as u8);
            body.extend_from_slice(&(frame2.len() as u32).to_be_bytes());
            body.extend_from_slice(&ct);
            if let Some(done) = reassembler.ingest_shard(&dec, seq, 2, meta, &body) {
                got_frame2 = Some(done);
                break;
            }
        }

        let done = got_frame2.expect("Frame 2 must recover via RS-FEC without HoL blocking on Frame 1");
        assert_eq!(done.media_frame_id, 2);
        assert_eq!(done.msg_type, MsgType::VideoFrame);
        assert!(done.fec_recovered);
        assert_eq!(done.payload, frame2);
    }
}
