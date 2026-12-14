//! 4-tier strict priority frame queue (`Critical > Audio > Video > Bulk`) and O(N) wire framing.
//!
//! Key low-latency behaviors:
//! - `MouseAction::Move` coalescing inside `Critical` without reordering across clicks or keys.
//! - Keyframe preemption inside `Video` (a newly queued IDR drops stale unsent video frames).
//! - Bounded `Audio` queue (~160ms cap) so audio never accumulates multi-second lag.
//! - `media_backlog_bytes()` explicitly excludes `Bulk` (file transfers & clipboard) so file
//!   transfers never trigger video throttling or freeze frames.

use nyan_wire::{
    MouseAction, MsgType, PacketPriority, FRAME_HEADER_SIZE, FRAME_MAGIC, MAX_PACKET_PAYLOAD_SIZE,
};
use std::collections::VecDeque;
use thiserror::Error;

const MAX_QUEUED_AUDIO_FRAMES: usize = 8;
/// In `VideoFrameMsg` wire layout: frame_id(8) + ts(8) + codec(1) + w(2) + h(2) + mon(4) = offset 25.
const VIDEO_FRAME_KEYFRAME_OFFSET: usize = 25;

#[derive(Debug, Clone)]
pub struct QueuedFrame {
    pub msg_type: MsgType,
    pub payload: Vec<u8>,
    pub priority: PacketPriority,
    pub encrypt: bool,
    pub is_key_frame: bool,
    pub is_mouse_move: bool,
}

#[derive(Debug, Default)]
pub struct PriorityFrameQueue {
    tiers: [VecDeque<QueuedFrame>; PacketPriority::COUNT],
    tier_bytes: [usize; PacketPriority::COUNT],
    dropped_stale_video_frames: u64,
    coalesced_mouse_moves: u64,
    dropped_stale_audio_frames: u64,
}

impl PriorityFrameQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn enqueue(&mut self, msg_type: MsgType, payload: Vec<u8>, encrypt: bool) {
        self.enqueue_with_priority(msg_type, payload, msg_type.priority(), encrypt);
    }

    pub fn enqueue_with_priority(
        &mut self,
        msg_type: MsgType,
        payload: Vec<u8>,
        priority: PacketPriority,
        encrypt: bool,
    ) {
        let is_mouse_move = msg_type == MsgType::MouseEvent
            && payload.first().copied() == Some(MouseAction::Move as u8);
        let is_key_frame = msg_type == MsgType::VideoFrame
            && payload.get(VIDEO_FRAME_KEYFRAME_OFFSET).copied() == Some(1);

        let tier_idx = priority.index();

        // 1. Coalesce consecutive MouseAction::Move events in Critical without crossing clicks/keys.
        if is_mouse_move {
            let queue = &mut self.tiers[tier_idx];
            let mut replace_idx = None;
            for (idx, item) in queue.iter().enumerate().rev() {
                if item.is_mouse_move && item.encrypt == encrypt {
                    replace_idx = Some(idx);
                    break;
                }
                // Stop coalescing across clicks, wheels, keys, or special actions to preserve ordering.
                if matches!(
                    item.msg_type,
                    MsgType::MouseEvent | MsgType::KeyEvent | MsgType::SpecialAction
                ) {
                    break;
                }
            }
            if let Some(idx) = replace_idx {
                let old_len = queue[idx].payload.len();
                let new_len = payload.len();
                queue[idx].payload = payload;
                self.tier_bytes[tier_idx] = self.tier_bytes[tier_idx]
                    .saturating_sub(old_len)
                    .saturating_add(new_len);
                self.coalesced_mouse_moves += 1;
                return;
            }
        }

        // 2. Keyframe preemption: a fresh VideoFrame keyframe obsoletes all unsent queued video frames.
        if msg_type == MsgType::VideoFrame && is_key_frame {
            let queue = &mut self.tiers[tier_idx];
            let mut kept = VecDeque::with_capacity(queue.len());
            let mut removed_bytes = 0usize;
            while let Some(item) = queue.pop_front() {
                if item.msg_type == MsgType::VideoFrame {
                    removed_bytes = removed_bytes.saturating_add(item.payload.len());
                    self.dropped_stale_video_frames += 1;
                } else {
                    kept.push_back(item);
                }
            }
            *queue = kept;
            self.tier_bytes[tier_idx] = self.tier_bytes[tier_idx].saturating_sub(removed_bytes);
        }

        // 3. Bound Audio queue so audio never builds multi-second latency on a stalled link.
        if msg_type == MsgType::AudioFrame {
            let queue = &mut self.tiers[tier_idx];
            while queue.len() >= MAX_QUEUED_AUDIO_FRAMES {
                if let Some(old) = queue.pop_front() {
                    self.tier_bytes[tier_idx] =
                        self.tier_bytes[tier_idx].saturating_sub(old.payload.len());
                    self.dropped_stale_audio_frames += 1;
                }
            }
        }

        let len = payload.len();
        self.tiers[tier_idx].push_back(QueuedFrame {
            msg_type,
            payload,
            priority,
            encrypt,
            is_key_frame,
            is_mouse_move,
        });
        self.tier_bytes[tier_idx] = self.tier_bytes[tier_idx].saturating_add(len);
    }

    /// Strict priority pop: Critical -> Audio -> Video -> Bulk.
    pub fn pop_next(&mut self) -> Option<QueuedFrame> {
        self.pop_next_with_bulk_gate(true)
    }

    /// Strict priority pop with optional Bulk gating so background file transfers
    /// never flood narrow 3–5 Mbps links while real-time video is actively streaming.
    pub fn pop_next_with_bulk_gate(&mut self, allow_bulk: bool) -> Option<QueuedFrame> {
        let limit = if allow_bulk {
            PacketPriority::COUNT
        } else {
            PacketPriority::Bulk.index()
        };
        for idx in 0..limit {
            if let Some(frame) = self.tiers[idx].pop_front() {
                self.tier_bytes[idx] = self.tier_bytes[idx].saturating_sub(frame.payload.len());
                return Some(frame);
            }
        }
        None
    }

    pub fn is_empty(&self) -> bool {
        self.tiers.iter().all(|q| q.is_empty())
    }

    pub fn len(&self) -> usize {
        self.tiers.iter().map(|q| q.len()).sum()
    }

    /// Queued media & control bytes (`Critical + Audio + Video`), explicitly excluding `Bulk`.
    pub fn media_backlog_bytes(&self) -> usize {
        self.tier_bytes[PacketPriority::Critical.index()]
            + self.tier_bytes[PacketPriority::Audio.index()]
            + self.tier_bytes[PacketPriority::Video.index()]
    }

    pub fn bulk_queued_bytes(&self) -> usize {
        self.tier_bytes[PacketPriority::Bulk.index()]
    }

    pub fn total_queued_bytes(&self) -> usize {
        self.tier_bytes.iter().sum()
    }

    pub fn dropped_stale_video_frames(&self) -> u64 {
        self.dropped_stale_video_frames
    }

    pub fn coalesced_mouse_moves(&self) -> u64 {
        self.coalesced_mouse_moves
    }

    pub fn dropped_stale_audio_frames(&self) -> u64 {
        self.dropped_stale_audio_frames
    }

    pub fn clear(&mut self) {
        for q in &mut self.tiers {
            q.clear();
        }
        self.tier_bytes = [0; PacketPriority::COUNT];
    }
}

/// Encodes a single framed packet `[4B "NYAN" BE][2B type BE][4B body_len BE][body]`.
pub fn encode_wire_frame(msg_type: MsgType, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(FRAME_HEADER_SIZE + body.len());
    out.extend_from_slice(&FRAME_MAGIC.to_be_bytes());
    out.extend_from_slice(&msg_type.code().to_be_bytes());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FramingError {
    #[error("invalid frame magic 0x{0:08X}")]
    InvalidMagic(u32),
    #[error("frame payload length {0} exceeds maximum")]
    PayloadTooLarge(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawWireFrame {
    pub msg_type_code: u16,
    pub body: Vec<u8>,
}

/// O(N) amortized cursor-based wire frame decoder (no repeated `Vec::drain` on every packet).
#[derive(Debug, Default)]
pub struct FrameDecoder {
    buf: Vec<u8>,
    read_pos: usize,
}

impl FrameDecoder {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(64 * 1024),
            read_pos: 0,
        }
    }

    pub fn push(&mut self, data: &[u8]) {
        if !data.is_empty() {
            self.buf.extend_from_slice(data);
        }
    }

    pub fn buffered_len(&self) -> usize {
        self.buf.len().saturating_sub(self.read_pos)
    }

    pub fn next_frame(&mut self) -> Result<Option<RawWireFrame>, FramingError> {
        let avail = self.buffered_len();
        if avail < FRAME_HEADER_SIZE {
            return Ok(None);
        }

        let header = &self.buf[self.read_pos..self.read_pos + FRAME_HEADER_SIZE];
        let magic = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        if magic != FRAME_MAGIC {
            return Err(FramingError::InvalidMagic(magic));
        }

        let msg_type_code = u16::from_be_bytes([header[4], header[5]]);
        let body_len = u32::from_be_bytes([header[6], header[7], header[8], header[9]]);
        // Encrypted payload adds 16B AES-GCM tag on top of MAX_PACKET_PAYLOAD_SIZE.
        let max_allowed = (MAX_PACKET_PAYLOAD_SIZE as u32) + 64;
        if body_len > max_allowed {
            return Err(FramingError::PayloadTooLarge(body_len));
        }

        let total = FRAME_HEADER_SIZE + body_len as usize;
        if avail < total {
            return Ok(None);
        }

        let body_start = self.read_pos + FRAME_HEADER_SIZE;
        let body = self.buf[body_start..body_start + body_len as usize].to_vec();
        self.read_pos += total;

        self.maybe_compact();
        Ok(Some(RawWireFrame {
            msg_type_code,
            body,
        }))
    }

    fn maybe_compact(&mut self) {
        if self.read_pos == self.buf.len() {
            self.buf.clear();
            self.read_pos = 0;
        } else if self.read_pos >= 64 * 1024 && self.read_pos * 2 >= self.buf.len() {
            let remaining = self.buf.len() - self.read_pos;
            self.buf.copy_within(self.read_pos.., 0);
            self.buf.truncate(remaining);
            self.read_pos = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nyan_wire::{
        serialize_mouse_event, serialize_video_frame, MouseEventMsg, VideoCodecType, VideoFrameMsg,
    };

    fn make_video(id: u64, key: bool, size: usize) -> Vec<u8> {
        serialize_video_frame(&VideoFrameMsg {
            frame_id: id,
            timestamp_ms: id as i64 * 33,
            codec: VideoCodecType::H264,
            width: 1280,
            height: 720,
            monitor_index: 0,
            is_key_frame: key,
            payload: vec![0xAA; size],
        })
    }

    #[test]
    fn four_tier_priority_and_bulk_isolation() {
        let mut q = PriorityFrameQueue::new();
        q.enqueue(MsgType::FileTransferChunk, vec![1; 64 * 1024], true);
        q.enqueue(MsgType::VideoFrame, make_video(1, false, 4_000), true);
        q.enqueue(MsgType::AudioFrame, vec![2; 200], true);
        q.enqueue(MsgType::KeyEvent, vec![3; 12], true);

        // Bulk must NOT pollute media_backlog_bytes!
        assert_eq!(q.bulk_queued_bytes(), 64 * 1024);
        assert!(q.media_backlog_bytes() < 5_000);

        assert_eq!(q.pop_next().unwrap().msg_type, MsgType::KeyEvent);
        assert_eq!(q.pop_next().unwrap().msg_type, MsgType::AudioFrame);
        assert_eq!(q.pop_next().unwrap().msg_type, MsgType::VideoFrame);
        assert_eq!(q.pop_next().unwrap().msg_type, MsgType::FileTransferChunk);
        assert!(q.is_empty());
    }

    #[test]
    fn mouse_move_coalesces_without_crossing_clicks() {
        let mut q = PriorityFrameQueue::new();
        let mv1 = serialize_mouse_event(&MouseEventMsg {
            action: MouseAction::Move,
            norm_x: 0.1,
            norm_y: 0.1,
            wheel_delta: 0,
        });
        let mv2 = serialize_mouse_event(&MouseEventMsg {
            action: MouseAction::Move,
            norm_x: 0.2,
            norm_y: 0.2,
            wheel_delta: 0,
        });
        let click = serialize_mouse_event(&MouseEventMsg {
            action: MouseAction::LeftDown,
            norm_x: 0.2,
            norm_y: 0.2,
            wheel_delta: 0,
        });
        let mv3 = serialize_mouse_event(&MouseEventMsg {
            action: MouseAction::Move,
            norm_x: 0.8,
            norm_y: 0.8,
            wheel_delta: 0,
        });
        let mv4 = serialize_mouse_event(&MouseEventMsg {
            action: MouseAction::Move,
            norm_x: 0.9,
            norm_y: 0.9,
            wheel_delta: 0,
        });

        q.enqueue(MsgType::MouseEvent, mv1, true);
        q.enqueue(MsgType::MouseEvent, mv2.clone(), true);
        q.enqueue(MsgType::MouseEvent, click.clone(), true);
        q.enqueue(MsgType::MouseEvent, mv3, true);
        q.enqueue(MsgType::MouseEvent, mv4.clone(), true);

        assert_eq!(q.coalesced_mouse_moves(), 2);
        assert_eq!(q.pop_next().unwrap().payload, mv2);
        assert_eq!(q.pop_next().unwrap().payload, click);
        assert_eq!(q.pop_next().unwrap().payload, mv4);
        assert!(q.is_empty());
    }

    #[test]
    fn keyframe_preempts_stale_video_frames() {
        let mut q = PriorityFrameQueue::new();
        q.enqueue(MsgType::VideoFrame, make_video(1, false, 2000), true);
        q.enqueue(MsgType::VideoFrame, make_video(2, false, 2000), true);
        q.enqueue(MsgType::VideoFrame, make_video(3, true, 5000), true);

        assert_eq!(q.dropped_stale_video_frames(), 2);
        let popped = q.pop_next().unwrap();
        assert!(popped.is_key_frame);
        assert!(q.is_empty());
    }

    #[test]
    fn frame_decoder_handles_fragmented_and_batched_streams() {
        let mut wire = encode_wire_frame(MsgType::Ping, &[1, 2, 3, 4, 5, 6, 7, 8]);
        wire.extend_from_slice(&encode_wire_frame(MsgType::Pong, &[9, 10]));

        let mut dec = FrameDecoder::new();
        let mut decoded = Vec::new();
        for chunk in wire.chunks(3) {
            dec.push(chunk);
            while let Some(f) = dec.next_frame().unwrap() {
                decoded.push(f);
            }
        }
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].msg_type_code, MsgType::Ping.code());
        assert_eq!(decoded[0].body, vec![1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(decoded[1].msg_type_code, MsgType::Pong.code());
        assert_eq!(decoded[1].body, vec![9, 10]);
    }
}
