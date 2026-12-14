use nyan_wire::{QualityPreset, VideoCodecType, VideoFrameMsg};

/// 2D rectangle in pixel coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PixelRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl PixelRect {
    pub const fn new(x: u32, y: u32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    pub const fn right(&self) -> u32 {
        self.x + self.width
    }

    pub const fn bottom(&self) -> u32 {
        self.y + self.height
    }

    pub const fn area(&self) -> u64 {
        self.width as u64 * self.height as u64
    }

    pub const fn is_empty(&self) -> bool {
        self.width == 0 || self.height == 0
    }
}

/// Raw captured desktop frame in 32-bit BGRA (B, G, R, A/0xFF).
#[derive(Debug, Clone, Default)]
pub struct CapturedFrame {
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub monitor_index: i32,
    pub timestamp_ms: i64,
    pub bgra: Vec<u8>,
    pub dirty_rects: Vec<PixelRect>,
    pub full_dirty: bool,
}

/// Encoded video packet ready to be wrapped into `VideoFrameMsg`.
#[derive(Debug, Clone)]
pub struct EncodedVideoPacket {
    pub codec: VideoCodecType,
    pub width: u32,
    pub height: u32,
    pub is_key_frame: bool,
    pub payload: Vec<u8>,
}

/// Decoded BGRA frame plus dirty sub-rectangles for partial GPU texture uploads.
#[derive(Debug, Clone)]
pub struct DecodedVideoFrame {
    pub width: u32,
    pub height: u32,
    pub bgra: Vec<u8>,
    pub dirty_rects: Vec<PixelRect>,
    pub full_frame: bool,
}

/// Video encoder abstraction shared across software (TileDelta) and hardware/platform (MF H.264) encoders.
pub trait VideoEncoder: Send {
    fn configure(&mut self, width: u32, height: u32, fps: u8, quality: QualityPreset) -> bool;
    fn encode(&mut self, frame: &CapturedFrame, force_key_frame: bool)
        -> Option<EncodedVideoPacket>;
    /// Sets absolute target bitrate in bits per second (supports down to 150 kbps for low bandwidth).
    fn set_target_bitrate_bps(&mut self, _bps: u32) {}
    /// Sets dynamic resolution scale (`0.375..=1.0`) to preserve FPS & latency under low bandwidth.
    fn set_render_scale(&mut self, _scale: f32) {}
    /// Sets dynamic visual quality level (`15..=100`): lower values trade sharpness/QP for lower latency & stable FPS.
    fn set_dynamic_quality(&mut self, _quality_level: u8) {}
    /// Emits a crisp full-resolution refresh after low-Q / downscaled motion settles idle, if supported.
    fn encode_progressive_refresh(&mut self, _frame: &CapturedFrame) -> Option<EncodedVideoPacket> {
        None
    }
    fn needs_progressive_refresh(&self) -> bool {
        false
    }
    fn reset(&mut self);
    fn codec_type(&self) -> VideoCodecType;
}

/// Video decoder abstraction outputting BGRA frames (and optional partial dirty rects).
pub trait VideoDecoder: Send {
    fn decode(&mut self, frame: &VideoFrameMsg) -> Option<DecodedVideoFrame>;
    fn reset(&mut self);
    fn codec_type(&self) -> VideoCodecType;
}

/// Default JPEG quality target per quality preset.
pub const fn jpeg_quality_for_preset(preset: QualityPreset) -> u8 {
    match preset {
        QualityPreset::Smooth => 48,
        QualityPreset::Balanced => 72,
        QualityPreset::High => 85,
        QualityPreset::Ultra => 94,
    }
}

/// Recommended H.264 target bitrate ceiling (bps) for a quality preset, resolution, and target FPS.
/// Tuned for remote desktop efficiency (lower ceilings than cinema video to minimize burst bufferbloat).
pub fn h264_bitrate_for_preset(preset: QualityPreset, width: u32, height: u32, fps: u8) -> u32 {
    let pixels = (width.max(1) as f64) * (height.max(1) as f64);
    let ref_scale = (pixels / (1920.0 * 1080.0)).clamp(0.30, 2.8);
    // Remote desktop inter-frame compression scales sub-linearly with FPS up to 120 FPS
    let fps_scale = ((fps.clamp(10, 120) as f64) / 30.0)
        .powf(0.60)
        .clamp(0.55, 2.35);

    let base_bps = match preset {
        QualityPreset::Smooth => 1_200_000.0,
        QualityPreset::Balanced => 3_000_000.0,
        QualityPreset::High => 6_000_000.0,
        QualityPreset::Ultra => 12_000_000.0,
    };

    (base_bps * ref_scale * fps_scale).clamp(250_000.0, 35_000_000.0) as u32
}

/// Codec-aware target bitrate ceiling (HEVC saves ~30%, AV1 saves ~42% over H.264 for equal perceptual quality).
pub fn codec_bitrate_for_preset(
    codec: VideoCodecType,
    preset: QualityPreset,
    width: u32,
    height: u32,
    fps: u8,
) -> u32 {
    let base = h264_bitrate_for_preset(preset, width, height, fps) as f64;
    let factor = match codec {
        VideoCodecType::Av1 => 0.58,
        VideoCodecType::Hevc => 0.70,
        VideoCodecType::H264 | VideoCodecType::TileDelta => 1.0,
    };
    (base * factor).clamp(150_000.0, 25_000_000.0) as u32
}

/// Scans an Annex-B H.264 bitstream for SPS (7) or IDR slice (5).
pub fn h264_contains_keyframe(annex_b: &[u8]) -> bool {
    let n = annex_b.len();
    let mut i = 0;
    while i + 4 < n {
        if annex_b[i] == 0 && annex_b[i + 1] == 0 {
            let nal_pos = if annex_b[i + 2] == 1 {
                Some(i + 3)
            } else if annex_b[i + 2] == 0 && annex_b[i + 3] == 1 {
                Some(i + 4)
            } else {
                None
            };
            if let Some(pos) = nal_pos {
                if pos < n {
                    let nal_type = annex_b[pos] & 0x1F;
                    if nal_type == 5 || nal_type == 7 {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

/// Scans an Annex-B H.265/HEVC bitstream for VPS (32), SPS (33), IDR_W_RADL (19), IDR_N_LP (20), or CRA (21).
pub fn hevc_contains_keyframe(annex_b: &[u8]) -> bool {
    let n = annex_b.len();
    let mut i = 0;
    while i + 4 < n {
        if annex_b[i] == 0 && annex_b[i + 1] == 0 {
            let nal_pos = if annex_b[i + 2] == 1 {
                Some(i + 3)
            } else if annex_b[i + 2] == 0 && annex_b[i + 3] == 1 {
                Some(i + 4)
            } else {
                None
            };
            if let Some(pos) = nal_pos {
                if pos < n {
                    let nal_type = (annex_b[pos] >> 1) & 0x3F;
                    if matches!(nal_type, 19 | 20 | 21 | 32 | 33) {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

/// Scans an AV1 OBU temporal unit for a Sequence Header OBU (type 1) or an uncompressed Key Frame header.
pub fn av1_contains_keyframe(obu: &[u8]) -> bool {
    let mut pos = 0usize;
    while pos < obu.len() {
        let hdr = obu[pos];
        if (hdr & 0x80) != 0 {
            // Forbidden bit set: not valid OBU framing
            break;
        }
        let obu_type = (hdr >> 3) & 0x0F;
        let has_extension = (hdr & 0x04) != 0;
        let has_size = (hdr & 0x02) != 0;
        pos += 1;
        if has_extension {
            if pos >= obu.len() {
                break;
            }
            pos += 1;
        }

        let payload_len = if has_size {
            let mut val: u64 = 0;
            let mut shift = 0u32;
            let mut valid = false;
            while pos < obu.len() && shift < 56 {
                let b = obu[pos];
                pos += 1;
                val |= ((b & 0x7F) as u64) << shift;
                if (b & 0x80) == 0 {
                    valid = true;
                    break;
                }
                shift += 7;
            }
            if !valid {
                break;
            }
            val as usize
        } else {
            obu.len().saturating_sub(pos)
        };

        if obu_type == 1 {
            // OBU_SEQUENCE_HEADER
            return true;
        }
        if (obu_type == 3 || obu_type == 6) && pos < obu.len() {
            // OBU_FRAME_HEADER (3) or OBU_FRAME (6):
            // bit 7 = show_existing_frame (must be 0), bits 6..5 = frame_type (0 = KEY_FRAME)
            let b0 = obu[pos];
            if (b0 & 0xE0) == 0 {
                return true;
            }
        }
        if payload_len > obu.len().saturating_sub(pos) {
            break;
        }
        pos += payload_len;
    }
    false
}

pub fn video_payload_contains_keyframe(codec: VideoCodecType, payload: &[u8]) -> bool {
    match codec {
        VideoCodecType::H264 => h264_contains_keyframe(payload),
        VideoCodecType::Hevc => hevc_contains_keyframe(payload),
        VideoCodecType::Av1 => av1_contains_keyframe(payload),
        VideoCodecType::TileDelta => payload.first().copied().unwrap_or(0) & 1 != 0,
    }
}

/// Computes even, macroblock-friendly scaled dimensions for Dynamic Resolution Scaling (DRS).
pub fn scaled_dimensions(src_w: u32, src_h: u32, scale: f32) -> (u32, u32) {
    let s = scale.clamp(0.35, 1.0);
    if (s - 1.0).abs() < 0.02 {
        return ((src_w & !1).max(64), (src_h & !1).max(64));
    }
    // Align scaled dimensions to multiples of 8 (even for NV12 + SIMD friendly)
    let w = (((src_w as f32 * s).round() as u32) & !7).max(320).min(src_w & !1);
    let h = (((src_h as f32 * s).round() as u32) & !7).max(180).min(src_h & !1);
    (w.max(64), h.max(64))
}

/// Fast sampled + full frame equality check to skip encoding 100% identical static frames (e.g. GDI).
pub fn frames_identical_bgra(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    if a.is_empty() {
        return true;
    }
    // Fast probe at 16 evenly spaced cache lines before full comparison
    let step = (a.len() / 16).max(64);
    let mut i = 0;
    while i + 8 <= a.len() {
        if a[i..i + 8] != b[i..i + 8] {
            return false;
        }
        i += step;
    }
    a == b
}
