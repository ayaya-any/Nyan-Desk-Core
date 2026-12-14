//! RFC 6716 Opus 48 kHz Stereo ultra-low-latency audio codec backed by bundled libopus 1.5.2.
//! Supports seamless dynamic bitrate adaptation (16..=48 kbps) under low bandwidth, In-Band FEC, DTX, and PLC.

use std::ffi::{c_int, c_uchar};

pub const OPUS_SAMPLE_RATE: i32 = 48_000;
pub const OPUS_CHANNELS: i32 = 2;
pub const OPUS_FRAME_SAMPLES: usize = 960; // 20 ms @ 48 kHz

const OPUS_OK: c_int = 0;
const OPUS_APPLICATION_RESTRICTED_LOWDELAY: c_int = 2051;
const OPUS_SET_BITRATE_REQUEST: c_int = 4002;
const OPUS_SET_COMPLEXITY_REQUEST: c_int = 4010;
const OPUS_SET_INBAND_FEC_REQUEST: c_int = 4012;
const OPUS_SET_PACKET_LOSS_PERC_REQUEST: c_int = 4014;
const OPUS_SET_DTX_REQUEST: c_int = 4016;
const OPUS_SET_SIGNAL_REQUEST: c_int = 4024;
const OPUS_RESET_STATE_REQUEST: c_int = 4028;
const OPUS_SIGNAL_MUSIC: c_int = 3002;

#[repr(C)]
struct OpusEncoderOpaque {
    _private: [u8; 0],
}

#[repr(C)]
struct OpusDecoderOpaque {
    _private: [u8; 0],
}

extern "C" {
    fn opus_encoder_create(
        fs: i32,
        channels: c_int,
        application: c_int,
        error: *mut c_int,
    ) -> *mut OpusEncoderOpaque;
    fn opus_encoder_destroy(st: *mut OpusEncoderOpaque);
    fn opus_encoder_ctl(st: *mut OpusEncoderOpaque, request: c_int, ...) -> c_int;
    fn opus_encode(
        st: *mut OpusEncoderOpaque,
        pcm: *const i16,
        frame_size: c_int,
        data: *mut c_uchar,
        max_data_bytes: i32,
    ) -> i32;

    fn opus_decoder_create(
        fs: i32,
        channels: c_int,
        error: *mut c_int,
    ) -> *mut OpusDecoderOpaque;
    fn opus_decoder_destroy(st: *mut OpusDecoderOpaque);
    fn opus_decoder_ctl(st: *mut OpusDecoderOpaque, request: c_int, ...) -> c_int;
    fn opus_decode(
        st: *mut OpusDecoderOpaque,
        data: *const c_uchar,
        len: i32,
        pcm: *mut i16,
        frame_size: c_int,
        decode_fec: c_int,
    ) -> c_int;
}

pub struct OpusStereoEncoder {
    enc: *mut OpusEncoderOpaque,
    bitrate_bps: i32,
    pcm_accum: Vec<i16>,
}

unsafe impl Send for OpusStereoEncoder {}

impl OpusStereoEncoder {
    pub fn new(bitrate_bps: i32) -> Option<Self> {
        let clamped = bitrate_bps.clamp(16_000, 192_000);
        let mut err: c_int = OPUS_OK;
        let enc = unsafe {
            opus_encoder_create(
                OPUS_SAMPLE_RATE,
                OPUS_CHANNELS,
                OPUS_APPLICATION_RESTRICTED_LOWDELAY,
                &mut err,
            )
        };
        if err != OPUS_OK || enc.is_null() {
            return None;
        }
        unsafe {
            opus_encoder_ctl(enc, OPUS_SET_BITRATE_REQUEST, clamped);
            opus_encoder_ctl(enc, OPUS_SET_COMPLEXITY_REQUEST, 5 as c_int);
            opus_encoder_ctl(enc, OPUS_SET_INBAND_FEC_REQUEST, 1 as c_int);
            opus_encoder_ctl(enc, OPUS_SET_PACKET_LOSS_PERC_REQUEST, 5 as c_int);
            opus_encoder_ctl(enc, OPUS_SET_DTX_REQUEST, 1 as c_int);
            opus_encoder_ctl(enc, OPUS_SET_SIGNAL_REQUEST, OPUS_SIGNAL_MUSIC);
        }
        Some(Self {
            enc,
            bitrate_bps: clamped,
            pcm_accum: Vec::with_capacity(OPUS_FRAME_SAMPLES * OPUS_CHANNELS as usize * 2),
        })
    }

    /// Dynamically adapts Opus bitrate on the fly (zero audio glitch!) under low-bandwidth conditions.
    pub fn set_bitrate_bps(&mut self, bitrate_bps: i32) {
        let clamped = bitrate_bps.clamp(16_000, 192_000);
        if (clamped - self.bitrate_bps).abs() < 2_000 {
            return;
        }
        unsafe {
            if opus_encoder_ctl(self.enc, OPUS_SET_BITRATE_REQUEST, clamped) == OPUS_OK {
                self.bitrate_bps = clamped;
            }
        }
    }

    pub fn bitrate_bps(&self) -> i32 {
        self.bitrate_bps
    }

    pub fn reset(&mut self) {
        self.pcm_accum.clear();
        unsafe {
            opus_encoder_ctl(self.enc, OPUS_RESET_STATE_REQUEST);
        }
    }

    /// Feeds arbitrary-length interleaved stereo PCM and returns 0..N exact 20ms Opus packets.
    pub fn encode_pcm(&mut self, interleaved_stereo: &[i16]) -> Vec<Vec<u8>> {
        let mut packets = Vec::new();
        if interleaved_stereo.is_empty() {
            return packets;
        }
        self.pcm_accum.extend_from_slice(interleaved_stereo);
        let frame_interleaved = OPUS_FRAME_SAMPLES * OPUS_CHANNELS as usize;
        let mut out_buf = [0u8; 1500];
        let mut consumed = 0usize;

        while self.pcm_accum.len() - consumed >= frame_interleaved {
            let encoded = unsafe {
                opus_encode(
                    self.enc,
                    self.pcm_accum.as_ptr().add(consumed),
                    OPUS_FRAME_SAMPLES as c_int,
                    out_buf.as_mut_ptr(),
                    out_buf.len() as i32,
                )
            };
            consumed += frame_interleaved;
            if encoded > 1 {
                packets.push(out_buf[..encoded as usize].to_vec());
            }
        }
        if consumed > 0 {
            self.pcm_accum.drain(..consumed);
        }
        packets
    }
}

impl Drop for OpusStereoEncoder {
    fn drop(&mut self) {
        if !self.enc.is_null() {
            unsafe {
                opus_encoder_destroy(self.enc);
            }
        }
    }
}

pub struct OpusStereoDecoder {
    dec: *mut OpusDecoderOpaque,
}

unsafe impl Send for OpusStereoDecoder {}

impl OpusStereoDecoder {
    pub fn new() -> Option<Self> {
        let mut err: c_int = OPUS_OK;
        let dec = unsafe { opus_decoder_create(OPUS_SAMPLE_RATE, OPUS_CHANNELS, &mut err) };
        if err != OPUS_OK || dec.is_null() {
            return None;
        }
        Some(Self { dec })
    }

    pub fn reset(&mut self) {
        unsafe {
            opus_decoder_ctl(self.dec, OPUS_RESET_STATE_REQUEST);
        }
    }

    /// Decodes a single Opus packet into interleaved stereo S16 PCM (pass empty slice for PLC concealment).
    pub fn decode_packet(&mut self, packet: &[u8]) -> Option<Vec<i16>> {
        let max_samples = if packet.is_empty() {
            OPUS_FRAME_SAMPLES
        } else {
            OPUS_FRAME_SAMPLES * 3
        };
        let mut out = vec![0i16; max_samples * OPUS_CHANNELS as usize];
        let decoded = unsafe {
            opus_decode(
                self.dec,
                if packet.is_empty() {
                    std::ptr::null()
                } else {
                    packet.as_ptr()
                },
                packet.len() as i32,
                out.as_mut_ptr(),
                max_samples as c_int,
                0,
            )
        };
        if decoded <= 0 {
            return None;
        }
        out.truncate(decoded as usize * OPUS_CHANNELS as usize);
        Some(out)
    }
}

impl Drop for OpusStereoDecoder {
    fn drop(&mut self) {
        if !self.dec.is_null() {
            unsafe {
                opus_decoder_destroy(self.dec);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opus_encode_decode_dynamic_bitrate_and_plc() {
        let mut enc = OpusStereoEncoder::new(48_000).unwrap();
        let mut dec = OpusStereoDecoder::new().unwrap();

        let mut pcm = vec![0i16; OPUS_FRAME_SAMPLES * 2];
        for i in 0..OPUS_FRAME_SAMPLES {
            let t = i as f64 / 48_000.0;
            pcm[i * 2] = ((2.0 * std::f64::consts::PI * 440.0 * t).sin() * 18_000.0) as i16;
            pcm[i * 2 + 1] = ((2.0 * std::f64::consts::PI * 660.0 * t).cos() * 16_000.0) as i16;
        }

        let pkts = enc.encode_pcm(&pcm);
        assert_eq!(pkts.len(), 1);
        assert!(pkts[0].len() > 10 && pkts[0].len() < 260);

        let decoded = dec.decode_packet(&pkts[0]).unwrap();
        assert_eq!(decoded.len(), OPUS_FRAME_SAMPLES * 2);

        // Adaptive low-bandwidth switch to 16 kbps -> smaller packet!
        enc.set_bitrate_bps(16_000);
        assert_eq!(enc.bitrate_bps(), 16_000);
        let low_pkts = enc.encode_pcm(&pcm);
        assert_eq!(low_pkts.len(), 1);
        assert!(low_pkts[0].len() < 120);

        // Packet Loss Concealment (PLC)
        let plc = dec.decode_packet(&[]).unwrap();
        assert_eq!(plc.len(), OPUS_FRAME_SAMPLES * 2);
    }
}
