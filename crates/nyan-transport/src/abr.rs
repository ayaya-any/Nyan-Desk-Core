//! Closed-loop Adaptive Bitrate, Dynamic Resolution Scaling (DRS), and FPS preservation
//! controller engineered for low-bandwidth, low-latency remote desktop streaming.
//!
//! Design goals:
//! - React to *queuing delay* (`rtt - min_rtt`), OWD inflation, in-flight frames, and media
//!   send backlog — NEVER punish high base RTT links that have clean queues.
//! - Preserve frame rate first: lower bitrate and engage Dynamic Resolution Scaling (`1.0 -> 0.75 -> 0.50`)
//!   before stepping down FPS.
//! - Skip capture/encode *before* the encoder when transport backlog overflows, without ever
//!   forcing an IDR keyframe storm upon recovery.
//! - Dynamically scale Opus audio bitrate (`48 -> 32 -> 24 -> 16 kbps`) and TCP `SO_SNDBUF`
//!   (`32 KB..1 MB`) so audio stays glitch-free and high-BDP relays can saturate 30 Mbps+ without bloat.

use nyan_wire::{
    DynamicQualityMode, NetworkFeedbackMsg, QualityPreset, VideoCodecType,
    FEEDBACK_FLAG_CONGESTED, FEEDBACK_FLAG_DECODER_SLOW,
};
use std::collections::VecDeque;

const MIN_VIDEO_BITRATE_BPS: u32 = 150_000;
const MIN_RTT_WINDOW_MS: i64 = 20_000;
const SENT_HISTORY_CAP: usize = 256;

/// Real-time link health classification derived from queuing delay, packet loss, and send backlog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NetworkQualityGrade {
    #[default]
    Excellent,
    Good,
    Fair,
    Poor,
    Critical,
}

impl NetworkQualityGrade {
    pub const fn label_zh(self) -> &'static str {
        match self {
            Self::Excellent => "网络极佳",
            Self::Good => "网络良好",
            Self::Fair => "轻度波动",
            Self::Poor => "弱网降质",
            Self::Critical => "重度拥塞",
        }
    }
}

/// Snapshot of underlying transport congestion metrics (populated by `ReliableUdpChannel`
/// or left zeroed for plain TCP).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct TransportTelemetry {
    pub estimated_rtt_ms: u32,
    pub min_rtt_ms: u32,
    pub queuing_delay_ms: u32,
    pub estimated_bandwidth_bps: u32,
    pub loss_rate: f32,
    pub cwnd_packets: f32,
    pub fec_recovered_frames: u64,
}

/// Output control decision produced by `AdaptiveBitrateController::evaluate`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AdaptDecision {
    pub target_video_bitrate_bps: u32,
    pub render_scale: f32,
    pub scaled_width: u32,
    pub scaled_height: u32,
    pub effective_fps: u8,
    pub target_audio_bitrate_bps: u32,
    pub should_skip_encode: bool,
    pub media_backpressure_bytes: usize,
    pub recommended_tcp_sndbuf_bytes: usize,
    pub queuing_delay_ms: u32,
    pub estimated_bandwidth_bps: u32,
    pub in_flight_frames: usize,
    pub fec_overhead_ratio: f32,
    pub dynamic_quality_mode: DynamicQualityMode,
    pub effective_quality: QualityPreset,
    /// Continuous visual quality level (`15..=100`) driving encoder QP / QualityVsSpeed / JPEG Q.
    pub quality_level: u8,
    pub network_grade: NetworkQualityGrade,
    pub allow_still_frame: bool,
    pub still_frame_max_bytes: usize,
}

#[derive(Debug, Clone, Copy)]
struct SentFrameRecord {
    frame_id: u64,
    _sent_ms: i64,
    bytes: usize,
}

pub struct AdaptiveBitrateController {
    quality: QualityPreset,
    dynamic_quality_mode: DynamicQualityMode,
    active_codec: VideoCodecType,
    target_fps: u8,
    source_width: u32,
    source_height: u32,
    audio_enabled: bool,

    // Current control targets
    target_video_bitrate_bps: u32,
    render_scale: f32,
    effective_fps: u8,
    effective_quality: QualityPreset,
    quality_level: u8,
    network_grade: NetworkQualityGrade,
    target_audio_bitrate_bps: u32,

    // Windowed min-RTT & frame-loop-delay tracking (clock-skew-free)
    rtt_samples: VecDeque<(i64, u32)>,
    frame_delay_samples: VecDeque<(i64, u32)>,
    latest_rtt_ms: u32,
    min_rtt_ms: u32,
    queuing_delay_ms: u32,
    owd_queuing_ms: u32,

    // Sent frame tracking for exact in-flight calculation
    sent_frames: VecDeque<SentFrameRecord>,
    last_acked_frame_id: u64,
    in_flight_frames: usize,
    in_flight_bytes: usize,

    // Bandwidth estimation (fused from receiver goodput + UDP delivery rate)
    recv_goodput_bps: u32,
    udp_bwe_bps: u32,
    estimated_bandwidth_bps: u32,
    loss_rate: f32,
    decoder_slow: bool,
    remote_congested: bool,
    decoded_fps_x10: u16,

    // Cooldowns & hysteresis timestamps (ms)
    last_feedback_ms: i64,
    feedback_interval_ms: u32,
    last_bitrate_step_ms: i64,
    last_scale_change_ms: i64,
    last_fps_change_ms: i64,
    clean_since_ms: i64,
    congested_since_ms: i64,
    consecutive_skips: u32,
    has_feedback: bool,
    ever_congested: bool,
}

impl AdaptiveBitrateController {
    pub fn new(
        quality: QualityPreset,
        target_fps: u8,
        source_width: u32,
        source_height: u32,
        audio_enabled: bool,
    ) -> Self {
        let clamped_fps = target_fps.clamp(10, 120);
        let init_bps = Self::preset_init_bitrate(quality, source_width, source_height, clamped_fps);
        Self {
            quality,
            dynamic_quality_mode: DynamicQualityMode::Balanced,
            active_codec: VideoCodecType::H264,
            target_fps: clamped_fps,
            source_width: source_width.max(320),
            source_height: source_height.max(240),
            audio_enabled,
            target_video_bitrate_bps: init_bps,
            render_scale: 1.0,
            effective_fps: clamped_fps,
            effective_quality: quality,
            quality_level: Self::preset_base_quality_level(quality),
            network_grade: NetworkQualityGrade::Excellent,
            target_audio_bitrate_bps: 48_000,
            rtt_samples: VecDeque::with_capacity(64),
            frame_delay_samples: VecDeque::with_capacity(64),
            latest_rtt_ms: 0,
            min_rtt_ms: 0,
            queuing_delay_ms: 0,
            owd_queuing_ms: 0,
            sent_frames: VecDeque::with_capacity(SENT_HISTORY_CAP),
            last_acked_frame_id: 0,
            in_flight_frames: 0,
            in_flight_bytes: 0,
            recv_goodput_bps: 0,
            udp_bwe_bps: 0,
            estimated_bandwidth_bps: init_bps,
            loss_rate: 0.0,
            decoder_slow: false,
            remote_congested: false,
            decoded_fps_x10: (clamped_fps as u16) * 10,
            last_feedback_ms: 0,
            feedback_interval_ms: 220,
            last_bitrate_step_ms: 0,
            last_scale_change_ms: 0,
            last_fps_change_ms: 0,
            clean_since_ms: 0,
            congested_since_ms: 0,
            consecutive_skips: 0,
            has_feedback: false,
            ever_congested: false,
        }
    }

    pub fn set_config(
        &mut self,
        quality: QualityPreset,
        target_fps: u8,
        source_width: u32,
        source_height: u32,
        audio_enabled: bool,
    ) {
        self.quality = quality;
        self.target_fps = target_fps.clamp(10, 120);
        self.source_width = source_width.max(320);
        self.source_height = source_height.max(240);
        self.audio_enabled = audio_enabled;

        let max_bps = self.preset_max_bitrate();
        self.target_video_bitrate_bps = self
            .target_video_bitrate_bps
            .clamp(MIN_VIDEO_BITRATE_BPS, max_bps);
        self.effective_fps = self.effective_fps.min(self.target_fps).max(10);
        if self.dynamic_quality_mode == DynamicQualityMode::Off {
            self.render_scale = 1.0;
            self.effective_quality = self.quality;
            self.quality_level = Self::preset_base_quality_level(self.quality);
        }
    }

    pub fn set_dynamic_quality_mode(&mut self, mode: DynamicQualityMode) {
        self.dynamic_quality_mode = mode;
        if mode == DynamicQualityMode::Off {
            self.render_scale = 1.0;
            self.effective_quality = self.quality;
            self.quality_level = Self::preset_base_quality_level(self.quality);
        }
    }

    pub fn set_video_codec(&mut self, codec: VideoCodecType) {
        self.active_codec = codec;
    }

    fn codec_efficiency_factor(codec: VideoCodecType) -> f64 {
        match codec {
            VideoCodecType::Av1 => 0.58,
            VideoCodecType::Hevc => 0.70,
            VideoCodecType::H264 | VideoCodecType::TileDelta => 1.0,
        }
    }

    fn preset_base_quality_level(quality: QualityPreset) -> u8 {
        match quality {
            QualityPreset::Smooth => 55,
            QualityPreset::Balanced => 75,
            QualityPreset::High => 88,
            QualityPreset::Ultra => 96,
        }
    }

    fn quality_level_to_preset(level: u8, cap: QualityPreset) -> QualityPreset {
        let inferred = if level >= 88 {
            QualityPreset::Ultra
        } else if level >= 74 {
            QualityPreset::High
        } else if level >= 52 {
            QualityPreset::Balanced
        } else {
            QualityPreset::Smooth
        };
        if (inferred as u8) <= (cap as u8) {
            inferred
        } else {
            cap
        }
    }

    pub fn set_source_dimensions(&mut self, width: u32, height: u32) {
        self.source_width = width.max(320);
        self.source_height = height.max(240);
    }

    fn resolution_factor(width: u32, height: u32) -> f64 {
        let pixels = (width.max(320) as f64) * (height.max(240) as f64);
        let ref_1080p = 1920.0 * 1080.0;
        (pixels / ref_1080p).sqrt().clamp(0.55, 2.2)
    }

    fn fps_factor(fps: u8) -> f64 {
        match fps {
            0..=18 => 0.70,
            19..=35 => 1.0,
            36..=65 => 1.35,
            66..=95 => 1.60,
            _ => 1.80,
        }
    }

    /// Uncapped visual quality sweet-spot bitrate for a preset/resolution/FPS tuple
    /// (used as the reference denominator for dynamic quality_level calculation).
    fn preset_sweet_spot_bitrate(
        quality: QualityPreset,
        width: u32,
        height: u32,
        fps: u8,
    ) -> u32 {
        let base = match quality {
            QualityPreset::Smooth => 1_800_000.0,
            QualityPreset::Balanced => 3_500_000.0,
            QualityPreset::High => 6_000_000.0,
            QualityPreset::Ultra => 10_000_000.0,
        };
        let scaled = base * Self::resolution_factor(width, height) * Self::fps_factor(fps);
        (scaled as u32).clamp(MIN_VIDEO_BITRATE_BPS, 30_000_000)
    }

    /// Safe cold-start initial bitrate: capped to 2.2–6.0 Mbps so connecting with Ultra/High 120 FPS
    /// on a 3–5 Mbps relay never floods the 1 MB relay socket buffer with a multi-second backlog,
    /// while clean 10–30 Mbps links ramp rapidly via BBR-style clean startup probing.
    fn preset_init_bitrate(
        quality: QualityPreset,
        width: u32,
        height: u32,
        fps: u8,
    ) -> u32 {
        let sweet = Self::preset_sweet_spot_bitrate(quality, width, height, fps);
        let cold_start_cap = match quality {
            QualityPreset::Smooth => 2_200_000,
            QualityPreset::Balanced => 3_500_000,
            QualityPreset::High => 5_000_000,
            QualityPreset::Ultra => 6_000_000,
        };
        sweet.min(cold_start_cap).max(MIN_VIDEO_BITRATE_BPS)
    }

    pub fn preset_max_bitrate(&self) -> u32 {
        let base = match self.quality {
            QualityPreset::Smooth => 2_800_000.0,
            QualityPreset::Balanced => 5_500_000.0,
            QualityPreset::High => 10_000_000.0,
            QualityPreset::Ultra => 18_000_000.0,
        };
        let scaled = base
            * Self::resolution_factor(self.source_width, self.source_height)
            * Self::fps_factor(self.target_fps);
        (scaled as u32).clamp(MIN_VIDEO_BITRATE_BPS, 35_000_000)
    }

    pub fn on_frame_encoded(&mut self, frame_id: u64, now_ms: i64, bytes: usize) {
        if self.sent_frames.len() >= SENT_HISTORY_CAP {
            if let Some(old) = self.sent_frames.pop_front() {
                self.in_flight_bytes = self.in_flight_bytes.saturating_sub(old.bytes);
            }
        }
        self.sent_frames.push_back(SentFrameRecord {
            frame_id,
            _sent_ms: now_ms,
            bytes,
        });
        self.in_flight_bytes = self.in_flight_bytes.saturating_add(bytes);
        self.in_flight_frames = self.sent_frames.len();
        self.consecutive_skips = 0;
    }

    pub fn on_ping_rtt(&mut self, rtt_ms: u32, now_ms: i64) {
        self.record_rtt(rtt_ms, now_ms);
    }

    fn record_rtt(&mut self, rtt_ms: u32, now_ms: i64) {
        if rtt_ms == 0 {
            return;
        }
        self.latest_rtt_ms = if self.latest_rtt_ms == 0 {
            rtt_ms
        } else {
            // Smooth lightly so one transient spike doesn't dominate
            ((self.latest_rtt_ms as u64 * 3 + rtt_ms as u64) / 4) as u32
        };

        self.rtt_samples.push_back((now_ms, rtt_ms));
        while let Some(&(ts, _)) = self.rtt_samples.front() {
            if now_ms - ts > MIN_RTT_WINDOW_MS {
                self.rtt_samples.pop_front();
            } else {
                break;
            }
        }
        self.min_rtt_ms = self
            .rtt_samples
            .iter()
            .map(|&(_, r)| r)
            .min()
            .unwrap_or(rtt_ms);
        self.queuing_delay_ms = self.latest_rtt_ms.saturating_sub(self.min_rtt_ms);
    }

    pub fn on_network_feedback(&mut self, fb: &NetworkFeedbackMsg, now_ms: i64) {
        if self.has_feedback && now_ms > self.last_feedback_ms {
            let delta = (now_ms - self.last_feedback_ms).clamp(50, 1000) as u32;
            self.feedback_interval_ms = (self.feedback_interval_ms * 3 + delta) / 4;
        }
        self.last_feedback_ms = now_ms;
        self.has_feedback = true;
        if fb.rtt_ms > 0 {
            self.record_rtt(fb.rtt_ms as u32, now_ms);
        }

        // Track whether the client actually advanced to a newer frame before updating last_acked_frame_id.
        // Clients emit periodic 200ms NetworkFeedback even while the desktop is completely idle;
        // reusing a stale frame's timestamp would inflate loop_delay up to 10s and trigger false congestion!
        let is_new_frame_ack = fb.last_received_frame_id > self.last_acked_frame_id;
        if fb.last_received_frame_id >= self.last_acked_frame_id {
            self.last_acked_frame_id = fb.last_received_frame_id;
            while let Some(front) = self.sent_frames.front() {
                if front.frame_id <= self.last_acked_frame_id {
                    let popped = self.sent_frames.pop_front().unwrap();
                    self.in_flight_bytes = self.in_flight_bytes.saturating_sub(popped.bytes);
                } else {
                    break;
                }
            }
            self.in_flight_frames = self.sent_frames.len();
        }

        // Clock-skew-free frame round-trip delay using sender's echoed timestamp (ONLY on new frames).
        if is_new_frame_ack && fb.last_frame_timestamp_ms > 0 && now_ms >= fb.last_frame_timestamp_ms {
            let loop_delay = (now_ms - fb.last_frame_timestamp_ms).min(10_000) as u32;
            self.frame_delay_samples.push_back((now_ms, loop_delay));
            while let Some(&(ts, _)) = self.frame_delay_samples.front() {
                if now_ms - ts > MIN_RTT_WINDOW_MS {
                    self.frame_delay_samples.pop_front();
                } else {
                    break;
                }
            }
            let min_loop = self
                .frame_delay_samples
                .iter()
                .map(|&(_, d)| d)
                .min()
                .unwrap_or(loop_delay);
            self.owd_queuing_ms = loop_delay.saturating_sub(min_loop);
        } else if !is_new_frame_ack && self.in_flight_frames == 0 {
            // Desktop idle and all sent frames are already ACKed -> decay any residual queuing delay.
            self.owd_queuing_ms /= 2;
        }

        // Receiver-measured goodput (bytes actually received over last telemetry window).
        if fb.recv_bitrate_bps > 0 {
            self.recv_goodput_bps = if self.recv_goodput_bps == 0 {
                fb.recv_bitrate_bps
            } else if fb.recv_bitrate_bps < self.recv_goodput_bps {
                // Fast downward track
                ((self.recv_goodput_bps as u64 * 55 + fb.recv_bitrate_bps as u64 * 45) / 100)
                    as u32
            } else {
                // Smooth upward track
                ((self.recv_goodput_bps as u64 * 75 + fb.recv_bitrate_bps as u64 * 25) / 100)
                    as u32
            };
        }

        self.decoded_fps_x10 = fb.decoded_fps_x10;
        self.decoder_slow = (fb.flags & FEEDBACK_FLAG_DECODER_SLOW) != 0 || fb.decode_time_ms > 28;
        self.remote_congested = (fb.flags & FEEDBACK_FLAG_CONGESTED) != 0;
        self.refresh_fused_bwe();
    }

    pub fn on_transport_telemetry(&mut self, t: &TransportTelemetry, now_ms: i64) {
        if t.estimated_rtt_ms > 0 {
            self.record_rtt(t.estimated_rtt_ms, now_ms);
        }
        if t.queuing_delay_ms > self.queuing_delay_ms {
            self.queuing_delay_ms = t.queuing_delay_ms;
        }
        if t.estimated_bandwidth_bps > 0 {
            self.udp_bwe_bps = t.estimated_bandwidth_bps;
        }
        self.loss_rate = t.loss_rate.clamp(0.0, 1.0);
        self.refresh_fused_bwe();
    }

    fn refresh_fused_bwe(&mut self) {
        self.estimated_bandwidth_bps = match (self.recv_goodput_bps, self.udp_bwe_bps) {
            (0, 0) => self.target_video_bitrate_bps,
            (r, 0) => r,
            (0, u) => u,
            (r, u) => r.min(u),
        };
    }

    /// Evaluates current network and queue conditions and produces the next frame's
    /// bitrate, resolution scale, FPS, audio bitrate, and skip decision.
    pub fn evaluate(&mut self, now_ms: i64, media_backlog_bytes: usize) -> AdaptDecision {
        let max_bps = self.preset_max_bitrate();
        let total_media_bps =
            self.target_video_bitrate_bps + if self.audio_enabled { self.target_audio_bitrate_bps } else { 0 };

        // Media backpressure threshold scales with current bitrate (~220 ms of queue budget, clamped 32..768 KB)
        // so 15–30 Mbps high-FPS keyframe bursts never trigger false mild/severe congestion while low-BW stays tight.
        let media_backpressure_bytes =
            ((total_media_bps as usize / 8) * 220 / 1000).clamp(32 * 1024, 768 * 1024);

        // Effective queuing delay combines RTT inflation and frame-loop delay inflation.
        // Note: high constant base RTT (e.g., 150ms transatlantic fiber) has ~0 queuing delay!
        let effective_queue_ms = self.queuing_delay_ms.max(self.owd_queuing_ms / 2);

        // Compute BDP-expected frames in flight so high-RTT + 120 FPS links don't false-trigger!
        let base_rtt = self.min_rtt_ms.max(20) as u64;
        let fb_period = self.feedback_interval_ms.max(100) as u64;
        let expected_bdp_frames =
            (((self.effective_fps as u64) * (base_rtt + fb_period) + 999) / 1000).max(2) as usize;
        let excess_in_flight = self.in_flight_frames.saturating_sub(expected_bdp_frames);

        let latency_first = self.dynamic_quality_mode == DynamicQualityMode::LatencyFirst;
        let dq_off = self.dynamic_quality_mode == DynamicQualityMode::Off;

        let severe_q_ms = if latency_first { 55 } else { 90 };
        let mild_q_ms = if latency_first { 20 } else { 35 };
        let severe_loss = if latency_first { 0.035 } else { 0.06 };
        let mild_loss = if latency_first { 0.01 } else { 0.02 };
        let severe_backlog = if latency_first { 0.80 } else { 1.0 };
        let mild_backlog = if latency_first { 0.40 } else { 0.55 };

        let backlog_ratio = media_backlog_bytes as f32 / media_backpressure_bytes.max(1) as f32;
        // Scale excess-frame thresholds with effective FPS (~80–110 ms mild, ~160–220 ms severe)
        // so 90–120 FPS links do not false-trigger on tiny 50 ms jitter.
        let in_flight_mild_thresh = if latency_first {
            (self.effective_fps as usize * 80 / 1000).max(3)
        } else {
            (self.effective_fps as usize * 110 / 1000).max(4)
        };
        let in_flight_severe_thresh = if latency_first {
            (self.effective_fps as usize * 160 / 1000).max(6)
        } else {
            (self.effective_fps as usize * 220 / 1000).max(8)
        };
        let in_flight_congested = self.has_feedback && excess_in_flight >= in_flight_mild_thresh;
        let in_flight_severe = self.has_feedback && excess_in_flight >= in_flight_severe_thresh;

        let severe_congestion = effective_queue_ms >= severe_q_ms
            || backlog_ratio >= severe_backlog
            || self.loss_rate >= severe_loss
            || in_flight_severe
            || self.remote_congested;

        let mild_congestion = !severe_congestion
            && (effective_queue_ms >= mild_q_ms
                || backlog_ratio >= mild_backlog
                || self.loss_rate >= mild_loss
                || in_flight_congested);

        let is_clean = !severe_congestion
            && !mild_congestion
            && effective_queue_ms <= if latency_first { 14 } else { 20 }
            && backlog_ratio <= 0.25
            && self.loss_rate < 0.01
            && !self.decoder_slow;

        self.network_grade = if severe_congestion
            && (effective_queue_ms >= severe_q_ms * 2 || self.loss_rate >= 0.08 || backlog_ratio >= 1.35)
        {
            NetworkQualityGrade::Critical
        } else if severe_congestion {
            NetworkQualityGrade::Poor
        } else if mild_congestion {
            NetworkQualityGrade::Fair
        } else if is_clean && effective_queue_ms <= 8 && self.loss_rate < 0.002 {
            NetworkQualityGrade::Excellent
        } else {
            NetworkQualityGrade::Good
        };

        if is_clean {
            if self.clean_since_ms == 0 {
                self.clean_since_ms = now_ms;
            }
            self.congested_since_ms = 0;
        } else if severe_congestion || mild_congestion {
            if self.congested_since_ms == 0 {
                self.congested_since_ms = now_ms;
            }
            self.clean_since_ms = 0;
            self.ever_congested = true;
        }

        // 1. Video bitrate control (rate-limited to avoid frame-by-frame jitter)
        let since_last_step = now_ms - self.last_bitrate_step_ms;
        let min_bps = if dq_off {
            (max_bps * 40 / 100).max(MIN_VIDEO_BITRATE_BPS)
        } else {
            MIN_VIDEO_BITRATE_BPS
        };
        let clean_startup = !self.ever_congested && self.has_feedback && is_clean;
        let sustained_clean =
            self.clean_since_ms > 0 && now_ms - self.clean_since_ms >= 900;
        let severe_step_ms = if latency_first { 160 } else { 250 };
        let mild_step_ms = if latency_first { 240 } else { 350 };
        let probe_step_ms = if clean_startup {
            280
        } else if sustained_clean {
            if latency_first { 420 } else { 350 }
        } else if latency_first {
            550
        } else {
            450
        };

        // Verified-goodput drain floor: when draining a transient relay queue (local backlog is
        // low and packet loss is negligible), step well below verified receiver goodput so the
        // queue empties fast WITHOUT collapsing a 3 Mbps link down to 200 kbps!
        let drain_floor = if self.recv_goodput_bps >= MIN_VIDEO_BITRATE_BPS
            && backlog_ratio < 0.75
            && self.loss_rate < 0.025
        {
            let ratio = if latency_first { 0.58 } else { 0.68 };
            Some(((self.recv_goodput_bps as f64) * ratio) as u32)
        } else {
            None
        };

        if severe_congestion && (self.last_bitrate_step_ms == 0 || since_last_step >= severe_step_ms) {
            let cut_factor = if latency_first { 0.62 } else { 0.72 };
            let mut next = ((self.target_video_bitrate_bps as f64) * cut_factor) as u32;
            if self.estimated_bandwidth_bps >= MIN_VIDEO_BITRATE_BPS {
                let cap = ((self.estimated_bandwidth_bps as f64) * if latency_first { 0.72 } else { 0.80 }) as u32;
                next = next.min(cap);
            }
            if let Some(floor) = drain_floor {
                next = next.max(floor.min(self.target_video_bitrate_bps));
            }
            self.target_video_bitrate_bps = next.clamp(min_bps, max_bps);
            self.last_bitrate_step_ms = now_ms;
        } else if mild_congestion && (self.last_bitrate_step_ms == 0 || since_last_step >= mild_step_ms) {
            let cut_factor = if latency_first { 0.82 } else { 0.88 };
            let mut next = ((self.target_video_bitrate_bps as f64) * cut_factor) as u32;
            if self.estimated_bandwidth_bps >= MIN_VIDEO_BITRATE_BPS {
                let cap = ((self.estimated_bandwidth_bps as f64) * if latency_first { 0.85 } else { 0.90 }) as u32;
                next = next.min(cap);
            }
            if let Some(floor) = drain_floor {
                next = next.max(floor.min(self.target_video_bitrate_bps));
            }
            self.target_video_bitrate_bps = next.clamp(min_bps, max_bps);
            self.last_bitrate_step_ms = now_ms;
        } else if is_clean {
            if self.last_bitrate_step_ms == 0 {
                // Anchor initial timestamp without prematurely bumping cold-start bitrate on frame #0
                self.last_bitrate_step_ms = now_ms;
            } else if since_last_step >= probe_step_ms {
                let probe_pct = if clean_startup {
                    0.35
                } else if sustained_clean {
                    if latency_first { 0.18 } else { 0.22 }
                } else if latency_first {
                    0.08
                } else {
                    0.10
                };
                let min_step = if clean_startup {
                    250_000
                } else if sustained_clean {
                    120_000
                } else {
                    50_000
                };
                let step_bps =
                    ((self.target_video_bitrate_bps as f64 * probe_pct) as u32).max(min_step);
                let mut next = self.target_video_bitrate_bps.saturating_add(step_bps);
                if (clean_startup || sustained_clean) && self.recv_goodput_bps > next {
                    // Blend smoothly toward verified receiver goodput so sharpness recovers rapidly once clean
                    let blend = ((next as u64 * 55 + self.recv_goodput_bps as u64 * 45) / 100) as u32;
                    next = next.max(blend);
                }
                if self.udp_bwe_bps >= MIN_VIDEO_BITRATE_BPS {
                    let probe_ceiling = ((self.udp_bwe_bps as f64) * 1.30) as u32;
                    next = next.min(probe_ceiling.max(self.target_video_bitrate_bps + 30_000));
                }
                self.target_video_bitrate_bps = next.clamp(min_bps, max_bps);
                self.last_bitrate_step_ms = now_ms;
            }
        }

        // 2. Dynamic Quality Level (15..=100) + Codec-aware Multi-Tier Dynamic Resolution Scaling (DRS)
        let base_q_level = Self::preset_base_quality_level(self.quality);
        if dq_off {
            self.render_scale = 1.0;
            self.quality_level = base_q_level;
            self.effective_quality = self.quality;
        } else {
            // Compute continuous dynamic quality score relative to codec-adjusted preset sweet spot
            let ref_bps = (Self::preset_sweet_spot_bitrate(
                self.quality,
                self.source_width,
                self.source_height,
                self.target_fps,
            ) as f64
                * Self::codec_efficiency_factor(self.active_codec))
                .max(MIN_VIDEO_BITRATE_BPS as f64) as f32;
            let bps_ratio = (self.target_video_bitrate_bps as f32 / ref_bps).clamp(0.05, 1.0);
            let mut target_q = ((base_q_level as f32) * (0.32 + 0.68 * bps_ratio.sqrt())).round() as i32;
            if severe_congestion {
                target_q -= if latency_first { 22 } else { 14 };
            } else if mild_congestion {
                target_q -= if latency_first { 10 } else { 6 };
            }
            let min_q_floor = if latency_first { 18 } else { 28 };
            let clamped_q = target_q.clamp(min_q_floor, base_q_level as i32) as u8;
            // Drop quality rapidly under congestion; recover smoothly when clean
            if clamped_q < self.quality_level {
                let drop_step = if severe_congestion { 12 } else { 6 };
                self.quality_level = self.quality_level.saturating_sub(drop_step).max(clamped_q);
            } else if clamped_q > self.quality_level && is_clean {
                self.quality_level = (self.quality_level + 3).min(clamped_q);
            }
            self.effective_quality = Self::quality_level_to_preset(self.quality_level, self.quality);

            // Multi-tier DRS ladder with codec efficiency factor (AV1/HEVC preserve crispness at lower bitrates)
            let eff_mult = Self::resolution_factor(self.source_width, self.source_height)
                * Self::codec_efficiency_factor(self.active_codec)
                * if latency_first { 1.25 } else { 1.0 };

            let down_to_85_bps = (2_100_000.0 * eff_mult) as u32;
            let up_to_100_bps = (2_650_000.0 * eff_mult) as u32;
            let down_to_75_bps = (1_400_000.0 * eff_mult) as u32;
            let up_to_85_bps = (1_850_000.0 * eff_mult) as u32;
            let down_to_625_bps = (880_000.0 * eff_mult) as u32;
            let up_to_75_bps = (1_180_000.0 * eff_mult) as u32;
            let down_to_50_bps = (550_000.0 * eff_mult) as u32;
            let up_to_625_bps = (760_000.0 * eff_mult) as u32;
            let down_to_375_bps = (280_000.0 * eff_mult) as u32;
            let up_to_50_bps = (420_000.0 * eff_mult) as u32;

            let down_cooldown = if latency_first { 700 } else { 1_100 };
            let up_cooldown = if latency_first { 4_500 } else { 3_500 };
            let clean_hold = if latency_first { 3_500 } else { 2_500 };

            let since_scale = now_ms - self.last_scale_change_ms;
            let can_scale_down = self.last_scale_change_ms == 0 || since_scale >= down_cooldown;
            let can_scale_up = self.last_scale_change_ms == 0
                || (since_scale >= up_cooldown && self.clean_since_ms > 0 && now_ms - self.clean_since_ms >= clean_hold);

            if can_scale_down {
                let next_down = if self.render_scale > 0.92
                    && (self.target_video_bitrate_bps < down_to_85_bps
                        || (latency_first && severe_congestion)
                        || (self.decoder_slow && effective_queue_ms >= 35))
                {
                    if self.target_video_bitrate_bps < down_to_75_bps {
                        Some(0.75)
                    } else {
                        Some(0.85)
                    }
                } else if self.render_scale > 0.80
                    && self.render_scale <= 0.92
                    && (self.target_video_bitrate_bps < down_to_75_bps || self.decoder_slow)
                {
                    Some(0.75)
                } else if self.render_scale > 0.68
                    && self.render_scale <= 0.80
                    && (self.target_video_bitrate_bps < down_to_625_bps || self.decoder_slow)
                {
                    if self.target_video_bitrate_bps < down_to_50_bps {
                        Some(0.50)
                    } else {
                        Some(0.625)
                    }
                } else if self.render_scale > 0.55
                    && self.render_scale <= 0.68
                    && (self.target_video_bitrate_bps < down_to_50_bps || self.decoder_slow)
                {
                    Some(0.50)
                } else if latency_first
                    && self.source_width >= 1600
                    && self.render_scale > 0.42
                    && self.render_scale <= 0.55
                    && self.target_video_bitrate_bps < down_to_375_bps
                    && severe_congestion
                {
                    Some(0.375)
                } else {
                    None
                };

                if let Some(s) = next_down {
                    self.render_scale = s;
                    self.last_scale_change_ms = now_ms;
                }
            }

            if can_scale_up && is_clean {
                let next_up = if self.render_scale < 0.45 && self.target_video_bitrate_bps >= up_to_50_bps {
                    Some(0.50)
                } else if self.render_scale < 0.58 && self.target_video_bitrate_bps >= up_to_625_bps {
                    Some(0.625)
                } else if self.render_scale < 0.70 && self.target_video_bitrate_bps >= up_to_75_bps {
                    Some(0.75)
                } else if self.render_scale < 0.80 && self.target_video_bitrate_bps >= up_to_85_bps {
                    Some(0.85)
                } else if self.render_scale < 0.95 && self.target_video_bitrate_bps >= up_to_100_bps {
                    Some(1.0)
                } else {
                    None
                };
                if let Some(s) = next_up {
                    self.render_scale = s;
                    self.last_scale_change_ms = now_ms;
                }
            }
        }

        // 3. FPS preservation: trade quality/resolution first, keep target_fps (up to 120 FPS) unless truly starved!
        let since_fps = now_ms - self.last_fps_change_ms;
        let desired_fps = if self.decoder_slow {
            self.target_fps.min(24)
        } else if latency_first {
            // LatencyFirst keeps full FPS down to much lower bitrates because DRS & QP absorb the cut
            if self.target_video_bitrate_bps < 190_000
                || (effective_queue_ms >= 200 && self.congested_since_ms > 0 && now_ms - self.congested_since_ms >= 2_000)
            {
                self.target_fps.min(24)
            } else if self.target_video_bitrate_bps < 320_000 && self.target_fps > 30 {
                30
            } else if self.target_video_bitrate_bps < 700_000 && self.target_fps > 60 {
                60
            } else if self.target_video_bitrate_bps < 1_500_000 && self.target_fps > 90 {
                90
            } else {
                self.target_fps
            }
        } else if self.target_video_bitrate_bps < 260_000
            || (effective_queue_ms >= 160 && self.congested_since_ms > 0 && now_ms - self.congested_since_ms >= 1_500)
        {
            self.target_fps.min(20)
        } else if self.target_video_bitrate_bps < 420_000 {
            self.target_fps.min(30)
        } else if self.target_video_bitrate_bps < 750_000 && self.target_fps > 45 {
            45
        } else if self.target_video_bitrate_bps < 1_400_000 && self.target_fps > 60 {
            60
        } else if self.target_video_bitrate_bps < 2_500_000 && self.target_fps > 90 {
            90
        } else {
            self.target_fps
        };

        if desired_fps < self.effective_fps && (self.last_fps_change_ms == 0 || since_fps >= 1_000) {
            self.effective_fps = desired_fps.max(15.min(self.target_fps));
            self.last_fps_change_ms = now_ms;
        } else if desired_fps > self.effective_fps
            && is_clean
            && (self.last_fps_change_ms == 0 || since_fps >= 2_500)
        {
            self.effective_fps = desired_fps;
            self.last_fps_change_ms = now_ms;
        }

        // 4. Dynamic Opus audio bitrate scaling (never starve video or stutter audio)
        self.target_audio_bitrate_bps = if self.target_video_bitrate_bps >= 1_500_000 {
            48_000
        } else if self.target_video_bitrate_bps >= 700_000 {
            32_000
        } else if self.target_video_bitrate_bps >= 350_000 {
            24_000
        } else {
            16_000
        };

        // 5. Pre-encode skip when queue or BDP-excess in-flight budget is full.
        // IMPORTANT: Skipping *before* encoding preserves H.264/HEVC/AV1 DPB — NEVER force IDR on recovery!
        let overloaded = media_backlog_bytes > media_backpressure_bytes
            || (self.has_feedback && excess_in_flight > in_flight_severe_thresh);
        let should_skip_encode = if overloaded && self.consecutive_skips < 3 {
            self.consecutive_skips += 1;
            true
        } else {
            if !overloaded {
                self.consecutive_skips = 0;
            }
            false
        };

        // 6. Dynamic TCP SO_SNDBUF sizing (~2x BDP, clamped 32 KB..1 MB) so 30 Mbps cross-region relays saturate cleanly.
        let rtt_for_bdp = self.min_rtt_ms.max(25) as usize;
        let bdp_bytes = (total_media_bps as usize / 8) * rtt_for_bdp / 1000;
        let recommended_tcp_sndbuf_bytes = (bdp_bytes * 2).clamp(32 * 1024, 1024 * 1024);

        let (scaled_width, scaled_height) =
            Self::compute_even_dimensions(self.source_width, self.source_height, self.render_scale);

        // Adaptive FEC overhead reservation so RS parity never pushes total wire rate over bottleneck
        let fec_overhead_ratio = if self.loss_rate < 0.005 {
            0.0
        } else if self.loss_rate < 0.02 {
            0.12
        } else if self.loss_rate < 0.05 {
            0.22
        } else {
            0.35
        };
        let net_video_bps = if fec_overhead_ratio > 0.0 {
            ((self.target_video_bitrate_bps as f32) / (1.0 + fec_overhead_ratio))
                .round()
                .max(MIN_VIDEO_BITRATE_BPS as f32) as u32
        } else {
            self.target_video_bitrate_bps
        };

        // Gate Stage 2 Hybrid 4:4:4 crisp still-frame refresh so poor links never stall on a large burst
        let allow_still_frame = dq_off
            || matches!(
                self.network_grade,
                NetworkQualityGrade::Excellent | NetworkQualityGrade::Good | NetworkQualityGrade::Fair
            );
        let still_frame_max_bytes = if !allow_still_frame {
            0
        } else if self.network_grade == NetworkQualityGrade::Fair {
            ((net_video_bps / 8) / 5).clamp(36_000, 128_000) as usize
        } else {
            ((net_video_bps / 8) / 3).clamp(48_000, 384_000) as usize
        };

        AdaptDecision {
            target_video_bitrate_bps: net_video_bps,
            render_scale: self.render_scale,
            scaled_width,
            scaled_height,
            effective_fps: self.effective_fps,
            target_audio_bitrate_bps: self.target_audio_bitrate_bps,
            should_skip_encode,
            media_backpressure_bytes,
            recommended_tcp_sndbuf_bytes,
            queuing_delay_ms: effective_queue_ms,
            estimated_bandwidth_bps: self.estimated_bandwidth_bps,
            in_flight_frames: self.in_flight_frames,
            fec_overhead_ratio,
            dynamic_quality_mode: self.dynamic_quality_mode,
            effective_quality: self.effective_quality,
            quality_level: self.quality_level,
            network_grade: self.network_grade,
            allow_still_frame,
            still_frame_max_bytes,
        }
    }

    pub fn compute_even_dimensions(width: u32, height: u32, scale: f32) -> (u32, u32) {
        let s = scale.clamp(0.25, 1.0);
        let sw = (((width as f32 * s).round() as u32) & !1).max(320);
        let sh = (((height as f32 * s).round() as u32) & !1).max(180);
        (sw.min(width & !1).max(2), sh.min(height & !1).max(2))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn high_rtt_clean_link_preserves_60fps_and_full_resolution() {
        let mut abr = AdaptiveBitrateController::new(QualityPreset::High, 60, 1920, 1080, true);
        let mut now = 1_000i64;
        let mut last_decision = None;
        for i in 1..=120u64 {
            now += 16;
            abr.on_frame_encoded(i, now, 12_000);
            if i % 10 == 0 {
                // Steady 155ms RTT (high base RTT, near-zero queuing delay), plenty of bandwidth
                let fb = NetworkFeedbackMsg {
                    last_received_frame_id: i - 1,
                    last_frame_timestamp_ms: now - 160,
                    recv_bitrate_bps: 10_000_000,
                    decoded_fps_x10: 600,
                    rtt_ms: 155,
                    decode_time_ms: 4,
                    flags: 0,
                };
                abr.on_network_feedback(&fb, now);
            }
            last_decision = Some(abr.evaluate(now, 8_192));
        }
        let d = last_decision.unwrap();
        assert_eq!(d.effective_fps, 60, "high RTT with clean queue must keep 60 FPS");
        assert_eq!(d.render_scale, 1.0, "high RTT with clean queue must keep 100% scale");
        assert_eq!(d.target_audio_bitrate_bps, 48_000);
        assert!(!d.should_skip_encode);
    }

    #[test]
    fn narrow_500kbps_link_lowers_bitrate_engages_drs_and_preserves_fps() {
        let mut abr = AdaptiveBitrateController::new(QualityPreset::Balanced, 30, 1920, 1080, true);
        let mut now = 1_000i64;
        // Establish baseline min RTT = 30ms
        abr.on_ping_rtt(30, now);

        let mut d = abr.evaluate(now, 0);
        for i in 1..=250u64 {
            now += 33;
            if !d.should_skip_encode {
                abr.on_frame_encoded(i, now, (d.target_video_bitrate_bps as usize / 8 / 30).max(800));
            }
            if i % 6 == 0 {
                // Simulate 500 kbps bottleneck: RTT rises when bitrate > 500k, settles near 35ms once adapted
                let rtt = if d.target_video_bitrate_bps > 550_000 { 140 } else { 42 };
                let fb = NetworkFeedbackMsg {
                    last_received_frame_id: i.saturating_sub(2),
                    last_frame_timestamp_ms: now - rtt as i64,
                    recv_bitrate_bps: 480_000,
                    decoded_fps_x10: 300,
                    rtt_ms: rtt,
                    decode_time_ms: 5,
                    flags: 0,
                };
                abr.on_network_feedback(&fb, now);
            }
            let simulated_backlog = if d.target_video_bitrate_bps > 550_000 { 90_000 } else { 10_000 };
            d = abr.evaluate(now, simulated_backlog);
        }

        assert!(
            d.target_video_bitrate_bps <= 700_000,
            "expected bitrate adapted near 500 kbps, got {}",
            d.target_video_bitrate_bps
        );
        assert!(
            d.render_scale <= 0.75,
            "expected DRS engaged on narrow link, got {}",
            d.render_scale
        );
        assert!(
            d.effective_fps >= 20,
            "expected playable FPS preserved, got {}",
            d.effective_fps
        );
        assert!(
            d.target_audio_bitrate_bps <= 32_000,
            "expected Opus bitrate scaled down, got {}",
            d.target_audio_bitrate_bps
        );
        assert!(
            d.recommended_tcp_sndbuf_bytes <= 64 * 1024,
            "expected small TCP send buffer on low-BW link, got {}",
            d.recommended_tcp_sndbuf_bytes
        );
    }

    #[test]
    fn severe_backlog_skips_without_stuck_starvation() {
        let mut abr = AdaptiveBitrateController::new(QualityPreset::Smooth, 30, 1280, 720, true);
        let d1 = abr.evaluate(1_000, 300_000);
        let d2 = abr.evaluate(1_033, 300_000);
        let d3 = abr.evaluate(1_066, 300_000);
        let d4 = abr.evaluate(1_099, 300_000);
        assert!(d1.should_skip_encode);
        assert!(d2.should_skip_encode);
        assert!(d3.should_skip_encode);
        // After 3 consecutive skips, allow a probe frame through so pipeline never deadlocks
        assert!(!d4.should_skip_encode);
    }

    #[test]
    fn dynamic_quality_off_locks_full_resolution_and_quality() {
        let mut abr = AdaptiveBitrateController::new(QualityPreset::High, 30, 1920, 1080, true);
        abr.set_dynamic_quality_mode(DynamicQualityMode::Off);
        let mut now = 1_000i64;
        abr.on_ping_rtt(25, now);

        let mut d = abr.evaluate(now, 0);
        for i in 1..=120u64 {
            now += 33;
            abr.on_frame_encoded(i, now, 12_000);
            if i % 6 == 0 {
                let fb = NetworkFeedbackMsg {
                    last_received_frame_id: i.saturating_sub(3),
                    last_frame_timestamp_ms: now - 160,
                    recv_bitrate_bps: 400_000,
                    decoded_fps_x10: 250,
                    rtt_ms: 160,
                    decode_time_ms: 8,
                    flags: 0,
                };
                abr.on_network_feedback(&fb, now);
            }
            d = abr.evaluate(now, 100_000);
        }
        assert_eq!(d.render_scale, 1.0, "Off mode must never downscale resolution");
        assert_eq!(d.effective_quality, QualityPreset::High);
        assert_eq!(d.quality_level, 88);
    }

    #[test]
    fn latency_first_mode_aggressively_lowers_quality_to_preserve_fps_and_low_delay() {
        let mut abr = AdaptiveBitrateController::new(QualityPreset::Ultra, 30, 1920, 1080, true);
        abr.set_dynamic_quality_mode(DynamicQualityMode::LatencyFirst);
        let mut now = 1_000i64;
        abr.on_ping_rtt(25, now);

        let mut d = abr.evaluate(now, 0);
        for i in 1..=180u64 {
            now += 33;
            if !d.should_skip_encode {
                abr.on_frame_encoded(i, now, (d.target_video_bitrate_bps as usize / 8 / 30).max(600));
            }
            if i % 6 == 0 {
                let rtt = if d.target_video_bitrate_bps > 420_000 { 110 } else { 32 };
                let fb = NetworkFeedbackMsg {
                    last_received_frame_id: i.saturating_sub(1),
                    last_frame_timestamp_ms: now - rtt as i64,
                    recv_bitrate_bps: 380_000,
                    decoded_fps_x10: 300,
                    rtt_ms: rtt,
                    decode_time_ms: 5,
                    flags: 0,
                };
                abr.on_network_feedback(&fb, now);
            }
            let backlog = if d.target_video_bitrate_bps > 420_000 { 80_000 } else { 6_000 };
            d = abr.evaluate(now, backlog);
        }
        assert!(d.render_scale <= 0.625, "LatencyFirst should downscale aggressively, got {}", d.render_scale);
        assert!(d.quality_level <= 50, "LatencyFirst should cut quality_level sharply, got {}", d.quality_level);
        assert!(
            matches!(d.effective_quality, QualityPreset::Smooth | QualityPreset::Balanced),
            "effective_quality should step down from Ultra, got {:?}",
            d.effective_quality
        );
        assert_eq!(d.effective_fps, 30, "LatencyFirst should preserve full 30 FPS by trading visual quality");

        // Now simulate network recovery: clean 25ms RTT & 12 Mbps available -> quality & scale recover smoothly!
        for i in 181..=650u64 {
            now += 33;
            abr.on_frame_encoded(i, now, 10_000);
            if i % 6 == 0 {
                let fb = NetworkFeedbackMsg {
                    last_received_frame_id: i,
                    last_frame_timestamp_ms: now - 25,
                    recv_bitrate_bps: 12_000_000,
                    decoded_fps_x10: 300,
                    rtt_ms: 25,
                    decode_time_ms: 4,
                    flags: 0,
                };
                abr.on_network_feedback(&fb, now);
            }
            d = abr.evaluate(now, 2_000);
        }
        assert!(d.render_scale >= 0.75, "DRS should recover when network cleans up, got {}", d.render_scale);
        assert!(d.quality_level >= 70, "quality_level should recover when network cleans up, got {}", d.quality_level);
        assert!(d.allow_still_frame);
    }

    #[test]
    fn relay_30mbps_120fps_sustains_full_fps_and_high_bitrate_without_false_backpressure() {
        let mut abr = AdaptiveBitrateController::new(QualityPreset::Ultra, 120, 1920, 1080, true);
        let mut now = 1_000i64;
        abr.on_ping_rtt(80, now);

        let mut d = abr.evaluate(now, 0);
        for i in 1..=600u64 {
            now += 8;
            // Realistic keyframe burst proportional to current target bitrate (~90 ms of video, up to 260 KB at 25+ Mbps)
            let p_bytes = (d.target_video_bitrate_bps as usize / 8 / 120).max(2_000);
            let key_bytes = ((d.target_video_bitrate_bps as usize / 8) * 90 / 1000).clamp(24_000, 260_000);
            let frame_bytes = if i % 120 == 1 { key_bytes } else { p_bytes };
            abr.on_frame_encoded(i, now, frame_bytes);
            if i % 24 == 0 {
                let fb = NetworkFeedbackMsg {
                    last_received_frame_id: i.saturating_sub(12),
                    last_frame_timestamp_ms: now - 82,
                    recv_bitrate_bps: 30_000_000,
                    decoded_fps_x10: 1200,
                    rtt_ms: 82,
                    decode_time_ms: 2,
                    flags: 0,
                };
                abr.on_network_feedback(&fb, now);
            }
            let burst_backlog = if i % 120 == 1 { key_bytes } else { 24_000 };
            d = abr.evaluate(now, burst_backlog);
        }

        assert_eq!(d.effective_fps, 120, "30 Mbps clean relay must preserve full 120 FPS");
        assert_eq!(d.render_scale, 1.0, "30 Mbps clean relay must preserve 100% resolution");
        assert!(
            d.target_video_bitrate_bps >= 25_000_000,
            "30 Mbps Ultra 120 FPS should ramp above 25 Mbps, got {}",
            d.target_video_bitrate_bps
        );
        assert!(
            d.media_backpressure_bytes >= 500 * 1024,
            "media backpressure budget must accommodate 25+ Mbps bursts, got {}",
            d.media_backpressure_bytes
        );
        assert!(
            d.recommended_tcp_sndbuf_bytes >= 480 * 1024,
            "80ms RTT 25+ Mbps relay requires >480 KB SO_SNDBUF, got {}",
            d.recommended_tcp_sndbuf_bytes
        );
        assert!(!d.should_skip_encode);
    }

    #[test]
    fn cold_start_ultra_120fps_on_3mbps_link_avoids_collapse_and_stays_playable() {
        let mut abr = AdaptiveBitrateController::new(QualityPreset::Ultra, 120, 1920, 1080, true);
        let init = abr.evaluate(1_000, 0);
        assert!(
            init.target_video_bitrate_bps <= 6_000_000,
            "Ultra 120 FPS must cold-start <= 6 Mbps to avoid flooding 3–5 Mbps relays, got {}",
            init.target_video_bitrate_bps
        );

        let mut now = 1_000i64;
        abr.on_ping_rtt(30, now);
        let mut d = init;
        for i in 1..=300u64 {
            now += 10;
            abr.on_frame_encoded(i, now, (d.target_video_bitrate_bps as usize / 8 / 100).max(1_000));
            if i % 20 == 0 {
                // Transient relay queue spike on a real 3 Mbps link (delivered goodput stays ~2.8 Mbps)
                let rtt = if i <= 120 { 130 } else { 32 };
                let fb = NetworkFeedbackMsg {
                    last_received_frame_id: i.saturating_sub(2),
                    last_frame_timestamp_ms: now - rtt as i64,
                    recv_bitrate_bps: 2_800_000,
                    decoded_fps_x10: 900,
                    rtt_ms: rtt,
                    decode_time_ms: 3,
                    flags: 0,
                };
                abr.on_network_feedback(&fb, now);
            }
            d = abr.evaluate(now, 8_000);
        }
        assert!(
            d.target_video_bitrate_bps >= 1_700_000,
            "3 Mbps link drain floor must prevent bitrate collapse below 1.7 Mbps, got {}",
            d.target_video_bitrate_bps
        );
        assert!(
            d.effective_fps >= 60,
            "3 Mbps link should preserve >= 60 FPS after drain, got {}",
            d.effective_fps
        );
    }

    #[test]
    fn idle_desktop_repeated_feedback_does_not_trigger_congestion() {
        let mut abr = AdaptiveBitrateController::new(QualityPreset::High, 60, 1920, 1080, true);
        let mut now = 1_000i64;
        abr.on_ping_rtt(20, now);
        abr.on_frame_encoded(1, now, 8_000);
        now += 25;
        abr.on_network_feedback(
            &NetworkFeedbackMsg {
                last_received_frame_id: 1,
                last_frame_timestamp_ms: 1_000,
                recv_bitrate_bps: 8_000_000,
                decoded_fps_x10: 600,
                rtt_ms: 20,
                decode_time_ms: 3,
                flags: 0,
            },
            now,
        );
        let baseline = abr.evaluate(now, 0);
        assert!(baseline.allow_still_frame);

        // Simulate 2 seconds of idle desktop where client resends same frame_id=1 every 200ms
        for _ in 0..10 {
            now += 200;
            abr.on_network_feedback(
                &NetworkFeedbackMsg {
                    last_received_frame_id: 1,
                    last_frame_timestamp_ms: 1_000,
                    recv_bitrate_bps: 20_000,
                    decoded_fps_x10: 0,
                    rtt_ms: 20,
                    decode_time_ms: 0,
                    flags: 0,
                },
                now,
            );
            let d = abr.evaluate(now, 0);
            assert!(
                d.allow_still_frame,
                "Idle desktop must NOT block StillFrame after repeated stale feedback"
            );
            assert_ne!(
                d.network_grade,
                NetworkQualityGrade::Critical,
                "Idle desktop must NOT degrade to Critical"
            );
            assert!(
                d.render_scale >= 0.95,
                "Idle desktop must NOT trigger DRS downscaling, got {}",
                d.render_scale
            );
        }
    }
}
