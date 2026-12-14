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
//!   (`32..256 KB`) so audio stays glitch-free and kernel send buffers never bloat latency.

use nyan_wire::{
    NetworkFeedbackMsg, QualityPreset, FEEDBACK_FLAG_CONGESTED, FEEDBACK_FLAG_DECODER_SLOW,
};
use std::collections::VecDeque;

const MIN_VIDEO_BITRATE_BPS: u32 = 150_000;
const MIN_RTT_WINDOW_MS: i64 = 20_000;
const SENT_HISTORY_CAP: usize = 128;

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
}

#[derive(Debug, Clone, Copy)]
struct SentFrameRecord {
    frame_id: u64,
    _sent_ms: i64,
    bytes: usize,
}

pub struct AdaptiveBitrateController {
    quality: QualityPreset,
    target_fps: u8,
    source_width: u32,
    source_height: u32,
    audio_enabled: bool,

    // Current control targets
    target_video_bitrate_bps: u32,
    render_scale: f32,
    effective_fps: u8,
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
}

impl AdaptiveBitrateController {
    pub fn new(
        quality: QualityPreset,
        target_fps: u8,
        source_width: u32,
        source_height: u32,
        audio_enabled: bool,
    ) -> Self {
        let clamped_fps = target_fps.clamp(10, 60);
        let init_bps = Self::preset_init_bitrate(quality, source_width, source_height, clamped_fps);
        Self {
            quality,
            target_fps: clamped_fps,
            source_width: source_width.max(320),
            source_height: source_height.max(240),
            audio_enabled,
            target_video_bitrate_bps: init_bps,
            render_scale: 1.0,
            effective_fps: clamped_fps,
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
        self.target_fps = target_fps.clamp(10, 60);
        self.source_width = source_width.max(320);
        self.source_height = source_height.max(240);
        self.audio_enabled = audio_enabled;

        let max_bps = self.preset_max_bitrate();
        self.target_video_bitrate_bps = self
            .target_video_bitrate_bps
            .clamp(MIN_VIDEO_BITRATE_BPS, max_bps);
        self.effective_fps = self.effective_fps.min(self.target_fps).max(10);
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
            _ => 1.35,
        }
    }

    fn preset_init_bitrate(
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
        (scaled as u32).clamp(MIN_VIDEO_BITRATE_BPS, 24_000_000)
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
        (scaled as u32).clamp(MIN_VIDEO_BITRATE_BPS, 28_000_000)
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

        // Prune all sent frames <= last_received_frame_id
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

        // Clock-skew-free frame round-trip delay using sender's echoed timestamp.
        if fb.last_frame_timestamp_ms > 0 && now_ms >= fb.last_frame_timestamp_ms {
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

        // Media backpressure threshold scales with current bitrate (~160 ms of queue budget, clamped 32..192 KB).
        let media_backpressure_bytes =
            ((total_media_bps as usize / 8) * 160 / 1000).clamp(32 * 1024, 192 * 1024);

        // Effective queuing delay combines RTT inflation and frame-loop delay inflation.
        // Note: high constant base RTT (e.g., 150ms transatlantic fiber) has ~0 queuing delay!
        let effective_queue_ms = self.queuing_delay_ms.max(self.owd_queuing_ms / 2);

        // Compute BDP-expected frames in flight so high-RTT + 60 FPS links don't false-trigger!
        let base_rtt = self.min_rtt_ms.max(20) as u64;
        let fb_period = self.feedback_interval_ms.max(100) as u64;
        let expected_bdp_frames =
            (((self.effective_fps as u64) * (base_rtt + fb_period) + 999) / 1000).max(2) as usize;
        let excess_in_flight = self.in_flight_frames.saturating_sub(expected_bdp_frames);

        let backlog_ratio = media_backlog_bytes as f32 / media_backpressure_bytes.max(1) as f32;
        let in_flight_congested = self.has_feedback && excess_in_flight >= 4;
        let in_flight_severe = self.has_feedback && excess_in_flight >= 8;

        let severe_congestion = effective_queue_ms >= 90
            || backlog_ratio >= 1.0
            || self.loss_rate >= 0.06
            || in_flight_severe
            || self.remote_congested;

        let mild_congestion = !severe_congestion
            && (effective_queue_ms >= 35
                || backlog_ratio >= 0.55
                || self.loss_rate >= 0.02
                || in_flight_congested);

        let is_clean = !severe_congestion
            && !mild_congestion
            && effective_queue_ms <= 20
            && backlog_ratio <= 0.25
            && self.loss_rate < 0.01
            && !self.decoder_slow;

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
        }

        // 1. Video bitrate control (rate-limited to avoid frame-by-frame jitter)
        let since_last_step = now_ms - self.last_bitrate_step_ms;
        if severe_congestion && (self.last_bitrate_step_ms == 0 || since_last_step >= 250) {
            let mut next = ((self.target_video_bitrate_bps as f64) * 0.72) as u32;
            // Anchor to measured goodput if available so we drain the queue fast.
            if self.estimated_bandwidth_bps >= MIN_VIDEO_BITRATE_BPS {
                let cap = ((self.estimated_bandwidth_bps as f64) * 0.80) as u32;
                next = next.min(cap);
            }
            self.target_video_bitrate_bps = next.clamp(MIN_VIDEO_BITRATE_BPS, max_bps);
            self.last_bitrate_step_ms = now_ms;
        } else if mild_congestion && (self.last_bitrate_step_ms == 0 || since_last_step >= 350) {
            let mut next = ((self.target_video_bitrate_bps as f64) * 0.88) as u32;
            if self.estimated_bandwidth_bps >= MIN_VIDEO_BITRATE_BPS {
                let cap = ((self.estimated_bandwidth_bps as f64) * 0.90) as u32;
                next = next.min(cap);
            }
            self.target_video_bitrate_bps = next.clamp(MIN_VIDEO_BITRATE_BPS, max_bps);
            self.last_bitrate_step_ms = now_ms;
        } else if is_clean && (self.last_bitrate_step_ms == 0 || since_last_step >= 500) {
            // Smooth AIMD probe: +6% + 40 kbps per 500ms step, bounded by preset max.
            let step_bps = ((self.target_video_bitrate_bps as f64 * 0.06) as u32).max(40_000);
            let mut next = self.target_video_bitrate_bps.saturating_add(step_bps);
            // If UDP BWE is actively measured and reliable, don't blindly overshoot by >30%.
            if self.udp_bwe_bps >= MIN_VIDEO_BITRATE_BPS {
                let probe_ceiling = ((self.udp_bwe_bps as f64) * 1.30) as u32;
                next = next.min(probe_ceiling.max(self.target_video_bitrate_bps + 30_000));
            }
            self.target_video_bitrate_bps = next.clamp(MIN_VIDEO_BITRATE_BPS, max_bps);
            self.last_bitrate_step_ms = now_ms;
        }

        // 2. Dynamic Resolution Scaling (DRS) with hysteresis & cooldowns
        // Scale pixel thresholds proportionally to source resolution.
        let res_mult = Self::resolution_factor(self.source_width, self.source_height);
        let down_to_75_bps = (1_400_000.0 * res_mult) as u32;
        let up_to_100_bps = (2_000_000.0 * res_mult) as u32;
        let down_to_50_bps = (550_000.0 * res_mult) as u32;
        let up_to_75_bps = (900_000.0 * res_mult) as u32;

        let since_scale = now_ms - self.last_scale_change_ms;
        let can_scale_down = self.last_scale_change_ms == 0 || since_scale >= 1_200;
        let can_scale_up = self.last_scale_change_ms == 0
            || (since_scale >= 4_000 && self.clean_since_ms > 0 && now_ms - self.clean_since_ms >= 3_000);

        if can_scale_down {
            if self.render_scale > 0.85
                && (self.target_video_bitrate_bps < down_to_75_bps
                    || (self.decoder_slow && effective_queue_ms >= 40))
            {
                self.render_scale = 0.75;
                self.last_scale_change_ms = now_ms;
            } else if self.render_scale > 0.60
                && self.render_scale <= 0.85
                && (self.target_video_bitrate_bps < down_to_50_bps || self.decoder_slow)
            {
                self.render_scale = 0.50;
                self.last_scale_change_ms = now_ms;
            }
        }
        if can_scale_up && is_clean {
            if self.render_scale < 0.60 && self.target_video_bitrate_bps >= up_to_75_bps {
                self.render_scale = 0.75;
                self.last_scale_change_ms = now_ms;
            } else if self.render_scale >= 0.60
                && self.render_scale < 0.95
                && self.target_video_bitrate_bps >= up_to_100_bps
            {
                self.render_scale = 1.0;
                self.last_scale_change_ms = now_ms;
            }
        }

        // 3. FPS preservation: keep target_fps unless genuinely bandwidth-starved or decoder-bound.
        let since_fps = now_ms - self.last_fps_change_ms;
        let desired_fps = if self.decoder_slow {
            self.target_fps.min(24)
        } else if self.target_video_bitrate_bps < 260_000
            || (effective_queue_ms >= 160 && self.congested_since_ms > 0 && now_ms - self.congested_since_ms >= 1_500)
        {
            self.target_fps.min(20)
        } else if self.target_video_bitrate_bps < 420_000 {
            self.target_fps.min(30)
        } else if self.target_video_bitrate_bps < 750_000 && self.target_fps > 45 {
            45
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
        // IMPORTANT: Skipping *before* encoding preserves H.264 DPB — NEVER force IDR on recovery!
        let overloaded = media_backlog_bytes > media_backpressure_bytes
            || (self.has_feedback && excess_in_flight > 6);
        let should_skip_encode = if overloaded && self.consecutive_skips < 3 {
            self.consecutive_skips += 1;
            true
        } else {
            if !overloaded {
                self.consecutive_skips = 0;
            }
            false
        };

        // 6. Dynamic TCP SO_SNDBUF sizing (~2x BDP, clamped 32..256 KB) to avoid kernel bloat.
        let rtt_for_bdp = self.min_rtt_ms.max(25) as usize;
        let bdp_bytes = (total_media_bps as usize / 8) * rtt_for_bdp / 1000;
        let recommended_tcp_sndbuf_bytes = (bdp_bytes * 2).clamp(32 * 1024, 256 * 1024);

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
}
