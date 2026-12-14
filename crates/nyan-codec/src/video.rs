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
    /// Sets dynamic resolution scale (`0.50..=1.0`) to preserve FPS & latency under low bandwidth.
    fn set_render_scale(&mut self, _scale: f32) {}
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
    // Remote desktop inter-frame compression scales sub-linearly with FPS (~sqrt(fps/30))
    let fps_scale = ((fps.clamp(10, 60) as f64) / 30.0).powf(0.65).clamp(0.55, 1.65);

    let base_bps = match preset {
        QualityPreset::Smooth => 1_200_000.0,
        QualityPreset::Balanced => 3_000_000.0,
        QualityPreset::High => 6_000_000.0,
        QualityPreset::Ultra => 12_000_000.0,
    };

    (base_bps * ref_scale * fps_scale).clamp(250_000.0, 25_000_000.0) as u32
}

/// Computes even, macroblock-friendly scaled dimensions for Dynamic Resolution Scaling (DRS).
pub fn scaled_dimensions(src_w: u32, src_h: u32, scale: f32) -> (u32, u32) {
    let s = scale.clamp(0.45, 1.0);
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
