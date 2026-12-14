//! C-ABI and Android JNI bindings for `Nyan-Desk-Core`.
//!
//! Enables Android (`com.nyandesk.android.core.NativeCore`) to share the exact same Rust
//! implementations of NyanWire v2 framing/telemetry, AES-256-GCM / ECDSA-P256 / HKDF crypto,
//! TileDelta v2 decoding, IMA-ADPCM decoding, and 4-tier QoS queue scheduling.

#![allow(clippy::missing_safety_doc)]

use jni_sys::{jbyte, jbyteArray, jint, jlong, JNIEnv};
use nyan_codec::{decode_ima_adpcm_stereo, TileDeltaDecoder, VideoDecoder};
use nyan_crypto::{
    build_frame_aad, build_identity_challenge_message, derive_session_keys, sha256,
    verify_ecdsa_p256_challenge, Aes256GcmCipher,
};
use nyan_transport::PriorityFrameQueue;
use nyan_wire::{
    deserialize_network_feedback, serialize_network_feedback, MsgType, NetworkFeedbackMsg,
    VideoCodecType, VideoFrameMsg, PROTOCOL_VERSION,
};
use std::ptr;
use std::slice;

/// Opaque handle for an AES-256-GCM cipher instance.
pub struct NyanCipherHandle {
    cipher: Aes256GcmCipher,
}

/// Opaque handle for a reusable TileDelta v2 decoder.
pub struct NyanTileDecoderHandle {
    decoder: TileDeltaDecoder,
}

/// Opaque handle for a 4-tier QoS priority queue.
pub struct NyanQosQueueHandle {
    queue: PriorityFrameQueue,
}

#[no_mangle]
pub extern "C" fn nyan_core_protocol_version() -> u32 {
    PROTOCOL_VERSION
}

#[no_mangle]
pub unsafe extern "C" fn nyan_crypto_sha256(
    input_ptr: *const u8,
    input_len: usize,
    out_32: *mut u8,
) -> i32 {
    if out_32.is_null() || (input_len > 0 && input_ptr.is_null()) {
        return -1;
    }
    let input = if input_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(input_ptr, input_len)
    };
    let digest = sha256(input);
    ptr::copy_nonoverlapping(digest.as_ptr(), out_32, 32);
    0
}

#[no_mangle]
pub unsafe extern "C" fn nyan_crypto_derive_session_keys(
    shared_secret_ptr: *const u8,
    shared_secret_len: usize,
    server_nonce_ptr: *const u8,
    server_nonce_len: usize,
    client_nonce_ptr: *const u8,
    client_nonce_len: usize,
    out_104: *mut u8,
) -> i32 {
    if shared_secret_ptr.is_null()
        || server_nonce_ptr.is_null()
        || client_nonce_ptr.is_null()
        || out_104.is_null()
    {
        return -1;
    }
    let shared = slice::from_raw_parts(shared_secret_ptr, shared_secret_len);
    let sn = slice::from_raw_parts(server_nonce_ptr, server_nonce_len);
    let cn = slice::from_raw_parts(client_nonce_ptr, client_nonce_len);
    let Ok(keys) = derive_session_keys(shared, sn, cn) else {
        return -2;
    };
    let out = slice::from_raw_parts_mut(out_104, 104);
    out[0..32].copy_from_slice(&keys.c2s_key);
    out[32..36].copy_from_slice(&keys.c2s_salt);
    out[36..68].copy_from_slice(&keys.s2c_key);
    out[68..72].copy_from_slice(&keys.s2c_salt);
    out[72..104].copy_from_slice(&keys.auth_key);
    0
}

#[no_mangle]
pub unsafe extern "C" fn nyan_crypto_verify_identity(
    identity_pub64_ptr: *const u8,
    server_ecdh_pub64_ptr: *const u8,
    server_nonce32_ptr: *const u8,
    host_device_id_ptr: *const u8,
    host_device_id_len: usize,
    signature64_ptr: *const u8,
) -> i32 {
    if identity_pub64_ptr.is_null()
        || server_ecdh_pub64_ptr.is_null()
        || server_nonce32_ptr.is_null()
        || signature64_ptr.is_null()
        || (host_device_id_len > 0 && host_device_id_ptr.is_null())
    {
        return 0;
    }
    let id_pub = slice::from_raw_parts(identity_pub64_ptr, 64);
    let ecdh_pub = slice::from_raw_parts(server_ecdh_pub64_ptr, 64);
    let nonce = slice::from_raw_parts(server_nonce32_ptr, 32);
    let dev_bytes = if host_device_id_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(host_device_id_ptr, host_device_id_len)
    };
    let Ok(dev_str) = std::str::from_utf8(dev_bytes) else {
        return 0;
    };
    let sig = slice::from_raw_parts(signature64_ptr, 64);
    let challenge = build_identity_challenge_message(ecdh_pub, nonce, dev_str);
    i32::from(verify_ecdsa_p256_challenge(id_pub, &challenge, sig))
}

#[no_mangle]
pub unsafe extern "C" fn nyan_cipher_create(
    key32_ptr: *const u8,
    salt4_ptr: *const u8,
) -> *mut NyanCipherHandle {
    if key32_ptr.is_null() || salt4_ptr.is_null() {
        return ptr::null_mut();
    }
    let key = slice::from_raw_parts(key32_ptr, 32);
    let salt = slice::from_raw_parts(salt4_ptr, 4);
    match Aes256GcmCipher::new(key, salt) {
        Ok(cipher) => Box::into_raw(Box::new(NyanCipherHandle { cipher })),
        Err(_) => ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn nyan_cipher_destroy(handle: *mut NyanCipherHandle) {
    if !handle.is_null() {
        drop(Box::from_raw(handle));
    }
}

/// Encrypts `plain[..plain_len]` into `out_buf[..out_cap]` (needs `plain_len + 16`).
/// Returns ciphertext length (>= 0) or negative error code.
#[no_mangle]
pub unsafe extern "C" fn nyan_cipher_encrypt_frame(
    handle: *const NyanCipherHandle,
    msg_type_code: u16,
    seq: u64,
    plain_ptr: *const u8,
    plain_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if handle.is_null() || out_ptr.is_null() || (plain_len > 0 && plain_ptr.is_null()) {
        return -1;
    }
    let plain = if plain_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(plain_ptr, plain_len)
    };
    let aad = build_frame_aad(msg_type_code, seq);
    let Ok(ct) = (*handle).cipher.encrypt(seq, &aad, plain) else {
        return -2;
    };
    if ct.len() > out_cap {
        return -3;
    }
    ptr::copy_nonoverlapping(ct.as_ptr(), out_ptr, ct.len());
    ct.len() as i32
}

/// Decrypts `cipher[..cipher_len]` into `out_buf[..out_cap]`.
/// Returns plaintext length (>= 0) or negative error code.
#[no_mangle]
pub unsafe extern "C" fn nyan_cipher_decrypt_frame(
    handle: *const NyanCipherHandle,
    msg_type_code: u16,
    seq: u64,
    cipher_ptr: *const u8,
    cipher_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if handle.is_null() || cipher_ptr.is_null() || (cipher_len > 16 && out_ptr.is_null()) {
        return -1;
    }
    let ct = slice::from_raw_parts(cipher_ptr, cipher_len);
    let aad = build_frame_aad(msg_type_code, seq);
    let Ok(plain) = (*handle).cipher.decrypt(seq, &aad, ct) else {
        return -2;
    };
    if plain.len() > out_cap {
        return -3;
    }
    if !plain.is_empty() {
        ptr::copy_nonoverlapping(plain.as_ptr(), out_ptr, plain.len());
    }
    plain.len() as i32
}

/// Serializes a 27-byte `NetworkFeedbackMsg` into `out_27`.
#[no_mangle]
pub unsafe extern "C" fn nyan_feedback_serialize(
    last_received_frame_id: u64,
    last_frame_timestamp_ms: i64,
    recv_bitrate_bps: u32,
    decoded_fps_x10: u16,
    rtt_ms: u16,
    decode_time_ms: u16,
    flags: u8,
    out_27: *mut u8,
) -> i32 {
    if out_27.is_null() {
        return -1;
    }
    let msg = NetworkFeedbackMsg {
        last_received_frame_id,
        last_frame_timestamp_ms,
        recv_bitrate_bps,
        decoded_fps_x10,
        rtt_ms,
        decode_time_ms,
        flags,
    };
    let bytes = serialize_network_feedback(&msg);
    if bytes.len() != 27 {
        return -2;
    }
    ptr::copy_nonoverlapping(bytes.as_ptr(), out_27, 27);
    27
}

#[no_mangle]
pub extern "C" fn nyan_tile_decoder_create() -> *mut NyanTileDecoderHandle {
    Box::into_raw(Box::new(NyanTileDecoderHandle {
        decoder: TileDeltaDecoder::new(),
    }))
}

#[no_mangle]
pub unsafe extern "C" fn nyan_tile_decoder_destroy(handle: *mut NyanTileDecoderHandle) {
    if !handle.is_null() {
        drop(Box::from_raw(handle));
    }
}

/// Decodes a TileDelta payload into internal reusable BGRA canvas.
/// Copies BGRA bytes into `out_bgra` if capacity suffices.
/// Returns required/copied BGRA byte size (> 0) or negative error code.
#[no_mangle]
pub unsafe extern "C" fn nyan_tile_decoder_decode(
    handle: *mut NyanTileDecoderHandle,
    frame_width: u16,
    frame_height: u16,
    payload_ptr: *const u8,
    payload_len: usize,
    out_bgra_ptr: *mut u8,
    out_bgra_cap: usize,
) -> i32 {
    if handle.is_null() || payload_ptr.is_null() || payload_len == 0 || frame_width == 0 || frame_height == 0 {
        return -1;
    }
    let payload = slice::from_raw_parts(payload_ptr, payload_len);
    let vf = VideoFrameMsg {
        frame_id: 0,
        timestamp_ms: 0,
        codec: VideoCodecType::TileDelta,
        width: frame_width,
        height: frame_height,
        monitor_index: 0,
        is_key_frame: false,
        payload: payload.to_vec(),
    };
    let Some(decoded) = (*handle).decoder.decode(&vf) else {
        return -2;
    };
    if !out_bgra_ptr.is_null() && out_bgra_cap >= decoded.bgra.len() {
        ptr::copy_nonoverlapping(decoded.bgra.as_ptr(), out_bgra_ptr, decoded.bgra.len());
    } else if !out_bgra_ptr.is_null() {
        return -3;
    }
    decoded.bgra.len() as i32
}

#[no_mangle]
pub unsafe extern "C" fn nyan_adpcm_decode(
    in_ptr: *const u8,
    in_len: usize,
    out_pcm_ptr: *mut i16,
    out_pcm_cap_samples: usize,
) -> i32 {
    if in_ptr.is_null() || out_pcm_ptr.is_null() {
        return -1;
    }
    let input = slice::from_raw_parts(in_ptr, in_len);
    let Some(samples) = decode_ima_adpcm_stereo(input) else {
        return -2;
    };
    if samples.len() > out_pcm_cap_samples {
        return -3;
    }
    ptr::copy_nonoverlapping(samples.as_ptr(), out_pcm_ptr, samples.len());
    samples.len() as i32
}

#[no_mangle]
pub extern "C" fn nyan_qos_queue_create() -> *mut NyanQosQueueHandle {
    Box::into_raw(Box::new(NyanQosQueueHandle {
        queue: PriorityFrameQueue::new(),
    }))
}

#[no_mangle]
pub unsafe extern "C" fn nyan_qos_queue_destroy(handle: *mut NyanQosQueueHandle) {
    if !handle.is_null() {
        drop(Box::from_raw(handle));
    }
}

#[no_mangle]
pub unsafe extern "C" fn nyan_qos_queue_enqueue(
    handle: *mut NyanQosQueueHandle,
    msg_type_code: u16,
    payload_ptr: *const u8,
    payload_len: usize,
    encrypt: u8,
) -> i32 {
    if handle.is_null() || (payload_len > 0 && payload_ptr.is_null()) {
        return -1;
    }
    let Some(msg_type) = MsgType::from_code(msg_type_code) else {
        return -2;
    };
    let payload = if payload_len == 0 {
        Vec::new()
    } else {
        slice::from_raw_parts(payload_ptr, payload_len).to_vec()
    };
    (*handle).queue.enqueue(msg_type, payload, encrypt != 0);
    0
}

#[no_mangle]
pub unsafe extern "C" fn nyan_qos_queue_media_backlog(handle: *const NyanQosQueueHandle) -> usize {
    if handle.is_null() {
        return 0;
    }
    (*handle).queue.media_backlog_bytes()
}

// ---------------------------------------------------------------------------
// JNI Entrypoints for `com.nyandesk.android.core.NativeCore`
// ---------------------------------------------------------------------------

#[no_mangle]
pub unsafe extern "system" fn Java_com_nyandesk_android_core_NativeCore_nativeProtocolVersion(
    _env: *mut JNIEnv,
    _class: jni_sys::jclass,
) -> jint {
    PROTOCOL_VERSION as jint
}

#[no_mangle]
pub unsafe extern "system" fn Java_com_nyandesk_android_core_NativeCore_nativeCreateTileDecoder(
    _env: *mut JNIEnv,
    _class: jni_sys::jclass,
) -> jlong {
    nyan_tile_decoder_create() as jlong
}

#[no_mangle]
pub unsafe extern "system" fn Java_com_nyandesk_android_core_NativeCore_nativeDestroyTileDecoder(
    _env: *mut JNIEnv,
    _class: jni_sys::jclass,
    handle: jlong,
) {
    nyan_tile_decoder_destroy(handle as *mut NyanTileDecoderHandle);
}

#[no_mangle]
pub unsafe extern "system" fn Java_com_nyandesk_android_core_NativeCore_nativeSerializeNetworkFeedback(
    env: *mut JNIEnv,
    _class: jni_sys::jclass,
    last_received_frame_id: jlong,
    last_frame_timestamp_ms: jlong,
    recv_bitrate_bps: jint,
    decoded_fps_x10: jint,
    rtt_ms: jint,
    decode_time_ms: jint,
    flags: jint,
) -> jbyteArray {
    if env.is_null() {
        return ptr::null_mut();
    }
    let msg = NetworkFeedbackMsg {
        last_received_frame_id: last_received_frame_id as u64,
        last_frame_timestamp_ms: last_frame_timestamp_ms as i64,
        recv_bitrate_bps: recv_bitrate_bps.max(0) as u32,
        decoded_fps_x10: decoded_fps_x10.clamp(0, u16::MAX as i32) as u16,
        rtt_ms: rtt_ms.clamp(0, u16::MAX as i32) as u16,
        decode_time_ms: decode_time_ms.clamp(0, u16::MAX as i32) as u16,
        flags: (flags & 0xFF) as u8,
    };
    let bytes = serialize_network_feedback(&msg);
    let funcs = *env;
    let arr = ((*funcs).v1_1.NewByteArray)(env, bytes.len() as jni_sys::jsize);
    if !arr.is_null() {
        ((*funcs).v1_1.SetByteArrayRegion)(
            env,
            arr,
            0,
            bytes.len() as jni_sys::jsize,
            bytes.as_ptr() as *const jbyte,
        );
    }
    arr
}

/// Pure-Rust helper verifying feedback binary contract for host tests.
pub fn parse_feedback_bytes(raw: &[u8]) -> Option<NetworkFeedbackMsg> {
    deserialize_network_feedback(raw).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nyan_codec::{CapturedFrame, TileDeltaEncoder, VideoEncoder};
    use nyan_crypto::EcdsaIdentityKeyPair;
    use nyan_wire::QualityPreset;

    #[test]
    fn ffi_crypto_cipher_identity_and_feedback_roundtrip() {
        assert_eq!(nyan_core_protocol_version(), 2);

        // 1. Identity signature verification through C-ABI
        let id_kp = EcdsaIdentityKeyPair::generate().unwrap();
        let ecdh_pub = [0x42u8; 64];
        let nonce = [0x11u8; 32];
        let dev_id = "123456789";
        let challenge = build_identity_challenge_message(&ecdh_pub, &nonce, dev_id);
        let sig = id_kp.sign_challenge_message(&challenge).unwrap();

        let ok = unsafe {
            nyan_crypto_verify_identity(
                id_kp.public_key_raw64().as_ptr(),
                ecdh_pub.as_ptr(),
                nonce.as_ptr(),
                dev_id.as_ptr(),
                dev_id.len(),
                sig.as_ptr(),
            )
        };
        assert_eq!(ok, 1);

        // 2. Session key derivation & AES-256-GCM roundtrip through C-ABI
        let mut mat = [0u8; 104];
        let rc = unsafe {
            nyan_crypto_derive_session_keys(
                [0xAAu8; 32].as_ptr(),
                32,
                [0x01u8; 32].as_ptr(),
                32,
                [0x02u8; 32].as_ptr(),
                32,
                mat.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0);

        let cipher = unsafe { nyan_cipher_create(mat.as_ptr(), mat[32..36].as_ptr()) };
        assert!(!cipher.is_null());
        let plain = b"nyan-android-ffi-secret-frame";
        let mut ct = vec![0u8; plain.len() + 16];
        let ct_len = unsafe {
            nyan_cipher_encrypt_frame(
                cipher,
                MsgType::Ping.code(),
                7,
                plain.as_ptr(),
                plain.len(),
                ct.as_mut_ptr(),
                ct.len(),
            )
        };
        assert_eq!(ct_len as usize, plain.len() + 16);

        let mut dec = vec![0u8; plain.len()];
        let pt_len = unsafe {
            nyan_cipher_decrypt_frame(
                cipher,
                MsgType::Ping.code(),
                7,
                ct.as_ptr(),
                ct_len as usize,
                dec.as_mut_ptr(),
                dec.len(),
            )
        };
        assert_eq!(pt_len as usize, plain.len());
        assert_eq!(&dec, plain);
        unsafe { nyan_cipher_destroy(cipher) };

        // 3. NetworkFeedback serialization through C-ABI
        let mut fb_bytes = [0u8; 27];
        let fb_len = unsafe {
            nyan_feedback_serialize(99, 123456, 850_000, 300, 42, 6, 0x01, fb_bytes.as_mut_ptr())
        };
        assert_eq!(fb_len, 27);
        let parsed = parse_feedback_bytes(&fb_bytes).unwrap();
        assert_eq!(parsed.last_received_frame_id, 99);
        assert_eq!(parsed.recv_bitrate_bps, 850_000);
        assert_eq!(parsed.rtt_ms, 42);
    }

    #[test]
    fn ffi_tile_decoder_and_qos_queue_roundtrip() {
        let mut enc = TileDeltaEncoder::new();
        assert!(enc.configure(128, 64, 30, QualityPreset::Balanced));
        let mut bgra = vec![0u8; 128 * 64 * 4];
        for (i, px) in bgra.chunks_exact_mut(4).enumerate() {
            px[0] = (i % 256) as u8;
            px[1] = 120;
            px[2] = 200;
            px[3] = 255;
        }
        let cap = CapturedFrame {
            width: 128,
            height: 64,
            stride: 128 * 4,
            monitor_index: 0,
            timestamp_ms: 100,
            bgra,
            dirty_rects: Vec::new(),
            full_dirty: true,
        };
        let encoded = enc.encode(&cap, true).unwrap();

        let dec_h = nyan_tile_decoder_create();
        let mut out = vec![0u8; 128 * 64 * 4];
        let n = unsafe {
            nyan_tile_decoder_decode(
                dec_h,
                encoded.width as u16,
                encoded.height as u16,
                encoded.payload.as_ptr(),
                encoded.payload.len(),
                out.as_mut_ptr(),
                out.len(),
            )
        };
        assert_eq!(n as usize, 128 * 64 * 4);
        unsafe { nyan_tile_decoder_destroy(dec_h) };

        // QoS queue handle
        let q = nyan_qos_queue_create();
        unsafe {
            assert_eq!(
                nyan_qos_queue_enqueue(q, MsgType::FileTransferChunk.code(), [1u8; 4096].as_ptr(), 4096, 1),
                0
            );
            assert_eq!(
                nyan_qos_queue_enqueue(q, MsgType::AudioFrame.code(), [2u8; 100].as_ptr(), 100, 1),
                0
            );
            // Bulk must not count toward media backlog
            assert_eq!(nyan_qos_queue_media_backlog(q), 100);
            nyan_qos_queue_destroy(q);
        }
    }
}
