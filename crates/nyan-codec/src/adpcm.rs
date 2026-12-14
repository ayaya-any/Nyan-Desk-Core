//! Stereo IMA-ADPCM 4:1 codec with explicit 10-byte little-endian packed header.
//! Bit-for-bit compatible with Android `ImaAdpcmStereoDecoder.kt` and legacy C++ `AudioCodec.cpp`.

pub const IMA_ADPCM_HEADER_SIZE: usize = 10;

const INDEX_TABLE: [i32; 16] = [-1, -1, -1, -1, 2, 4, 6, 8, -1, -1, -1, -1, 2, 4, 6, 8];

const STEP_TABLE: [i32; 89] = [
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66,
    73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449,
    494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272,
    2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493,
    10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
];

#[derive(Clone, Copy)]
struct AdpcmState {
    predictor: i32,
    index: usize,
}

fn encode_sample(sample: i16, st: &mut AdpcmState) -> u8 {
    let mut diff = sample as i32 - st.predictor;
    let mut code = 0u8;
    if diff < 0 {
        code = 8;
        diff = -diff;
    }

    let mut step = STEP_TABLE[st.index];
    let mut vpdiff = step >> 3;

    if diff >= step {
        code |= 4;
        diff -= step;
        vpdiff += step;
    }
    step >>= 1;
    if diff >= step {
        code |= 2;
        diff -= step;
        vpdiff += step;
    }
    step >>= 1;
    if diff >= step {
        code |= 1;
        vpdiff += step;
    }

    if (code & 8) != 0 {
        st.predictor -= vpdiff;
    } else {
        st.predictor += vpdiff;
    }
    st.predictor = st.predictor.clamp(-32768, 32767);
    st.index = (st.index as i32 + INDEX_TABLE[code as usize]).clamp(0, 88) as usize;
    code
}

fn decode_sample(code: u8, st: &mut AdpcmState) -> i16 {
    let step = STEP_TABLE[st.index];
    let mut vpdiff = step >> 3;
    if (code & 4) != 0 {
        vpdiff += step;
    }
    if (code & 2) != 0 {
        vpdiff += step >> 1;
    }
    if (code & 1) != 0 {
        vpdiff += step >> 2;
    }
    if (code & 8) != 0 {
        st.predictor -= vpdiff;
    } else {
        st.predictor += vpdiff;
    }
    st.predictor = st.predictor.clamp(-32768, 32767);
    st.index = (st.index as i32 + INDEX_TABLE[(code & 0x0F) as usize]).clamp(0, 88) as usize;
    st.predictor as i16
}

pub fn encode_ima_adpcm_stereo(interleaved_stereo: &[i16]) -> Vec<u8> {
    let frames = interleaved_stereo.len() / 2;
    if frames == 0 {
        return Vec::new();
    }
    let body_frames = frames.saturating_sub(1);
    let mut out = vec![0u8; IMA_ADPCM_HEADER_SIZE + body_frames];
    out[0..4].copy_from_slice(&(frames as u32).to_le_bytes());
    out[4..6].copy_from_slice(&interleaved_stereo[0].to_le_bytes());
    out[6..8].copy_from_slice(&interleaved_stereo[1].to_le_bytes());
    out[8] = 0;
    out[9] = 0;

    let mut st_l = AdpcmState {
        predictor: interleaved_stereo[0] as i32,
        index: 0,
    };
    let mut st_r = AdpcmState {
        predictor: interleaved_stereo[1] as i32,
        index: 0,
    };

    for i in 1..frames {
        let nl = encode_sample(interleaved_stereo[i * 2], &mut st_l);
        let nr = encode_sample(interleaved_stereo[i * 2 + 1], &mut st_r);
        out[IMA_ADPCM_HEADER_SIZE + i - 1] = (nl & 0x0F) | ((nr & 0x0F) << 4);
    }
    out
}

pub fn decode_ima_adpcm_stereo(packet: &[u8]) -> Option<Vec<i16>> {
    if packet.len() < IMA_ADPCM_HEADER_SIZE {
        return None;
    }
    let frame_count = u32::from_le_bytes([packet[0], packet[1], packet[2], packet[3]]) as usize;
    if frame_count == 0 || frame_count > 48_000 {
        return None;
    }
    let body_frames = frame_count.saturating_sub(1);
    if packet.len() < IMA_ADPCM_HEADER_SIZE + body_frames {
        return None;
    }

    let pred_l = i16::from_le_bytes([packet[4], packet[5]]);
    let pred_r = i16::from_le_bytes([packet[6], packet[7]]);
    let idx_l = (packet[8] as usize).min(88);
    let idx_r = (packet[9] as usize).min(88);

    let mut out = vec![0i16; frame_count * 2];
    out[0] = pred_l;
    out[1] = pred_r;

    let mut st_l = AdpcmState {
        predictor: pred_l as i32,
        index: idx_l,
    };
    let mut st_r = AdpcmState {
        predictor: pred_r as i32,
        index: idx_r,
    };

    for i in 1..frame_count {
        let packed = packet[IMA_ADPCM_HEADER_SIZE + i - 1];
        out[i * 2] = decode_sample(packed & 0x0F, &mut st_l);
        out[i * 2 + 1] = decode_sample((packed >> 4) & 0x0F, &mut st_r);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ima_adpcm_stereo_roundtrip_accuracy() {
        let frames = 960usize;
        let mut pcm = vec![0i16; frames * 2];
        for i in 0..frames {
            let t = i as f64 / 48_000.0;
            pcm[i * 2] = ((2.0 * std::f64::consts::PI * 440.0 * t).sin() * 18_000.0) as i16;
            pcm[i * 2 + 1] = ((2.0 * std::f64::consts::PI * 880.0 * t).cos() * 16_000.0) as i16;
        }
        let encoded = encode_ima_adpcm_stereo(&pcm);
        assert_eq!(encoded.len(), IMA_ADPCM_HEADER_SIZE + frames - 1);
        let decoded = decode_ima_adpcm_stereo(&encoded).unwrap();
        assert_eq!(decoded.len(), pcm.len());
        let mean_err: f64 = pcm
            .iter()
            .zip(decoded.iter())
            .map(|(&a, &b)| (a as f64 - b as f64).abs())
            .sum::<f64>()
            / pcm.len() as f64;
        assert!(mean_err < 400.0, "mean error too high: {mean_err}");
    }
}
