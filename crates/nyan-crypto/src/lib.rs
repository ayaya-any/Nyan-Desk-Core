//! Shared cryptographic primitives for NyanWire v2.
//!
//! Wire-compatible with Android `NyanCrypto.kt` and Windows CNG `Crypto.cpp`:
//! - ECDH P-256 public keys are exchanged as raw 64-byte `(X || Y)` without `0x04` prefix;
//!   shared secret is `SHA-256(Z)` matching `BCRYPT_KDF_HASH(SHA256)`.
//! - ECDSA P-256 host identity signatures use 64-byte IEEE P1363 `(R || S)` over the
//!   SHA-256 digest of `"NyanDesk-Identity-v2:" || ecdh_pub64 || server_nonce32 || device_id`.
//! - Passwords use RFC 2898 PBKDF2-HMAC-SHA256 with 10,000 iterations.
//! - Session traffic uses AES-256-GCM with 12-byte nonce `salt4 || seq64_BE`,
//!   10-byte AAD `msg_type16_BE || seq64_BE`, and 16-byte tag appended to ciphertext.

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, ECDH_P256};
use ring::digest::{self, SHA256};
use ring::hmac;
use ring::pbkdf2::{self, PBKDF2_HMAC_SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{
    self, EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING,
};
use std::num::NonZeroU32;
use thiserror::Error;

pub const PASSWORD_KDF_ITERATIONS: u32 = 10_000;
pub const AES_GCM_TAG_SIZE: usize = 16;
pub const AES_GCM_NONCE_SIZE: usize = 12;

const SESSION_KEYS_INFO: &[u8] = b"NyanDesk-v1-SessionKeys";
const PATH_UPGRADE_KEYS_INFO: &[u8] = b"NyanDesk-v2-PathUpgradeKeys";
const PATH_UPGRADE_MAC_PREFIX: &[u8] = b"NyanDesk-v2-PathUpgradeMac:";
const TEMP_PW_PREFIX: &[u8] = b"NyanDesk-TempPw-v2:";
const SAME_ACCOUNT_PREFIX: &[u8] = b"NyanDesk-SameAccount-v2:";
const IDENTITY_CHALLENGE_PREFIX: &[u8] = b"NyanDesk-Identity-v2:";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptoError {
    #[error("random number generation failed")]
    RngFailed,
    #[error("invalid key or parameter length")]
    InvalidLength,
    #[error("key generation or import failed")]
    KeyError,
    #[error("key agreement failed")]
    KeyAgreementFailed,
    #[error("signature generation failed")]
    SignFailed,
    #[error("AEAD encryption failed")]
    EncryptFailed,
    #[error("AEAD authentication/decryption failed")]
    DecryptFailed,
}

pub type CryptoResult<T> = Result<T, CryptoError>;

pub fn random_bytes(len: usize) -> CryptoResult<Vec<u8>> {
    let mut buf = vec![0u8; len];
    if len > 0 {
        SystemRandom::new()
            .fill(&mut buf)
            .map_err(|_| CryptoError::RngFailed)?;
    }
    Ok(buf)
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let d = digest::digest(&SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&k, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// RFC 5869 HKDF-SHA256 supporting arbitrary output length (e.g., 104 bytes for SessionKeys).
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], out_len: usize) -> CryptoResult<Vec<u8>> {
    if out_len == 0 || out_len > 255 * 32 {
        return Err(CryptoError::InvalidLength);
    }
    let zero_salt = [0u8; 32];
    let actual_salt = if salt.is_empty() { &zero_salt[..] } else { salt };
    let prk = hmac_sha256(actual_salt, ikm);

    let mut okm = Vec::with_capacity(out_len);
    let mut prev: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while okm.len() < out_len {
        let mut input = Vec::with_capacity(prev.len() + info.len() + 1);
        input.extend_from_slice(&prev);
        input.extend_from_slice(info);
        input.push(counter);
        let block = hmac_sha256(&prk, &input);
        prev.clear();
        prev.extend_from_slice(&block);
        let copy = block.len().min(out_len - okm.len());
        okm.extend_from_slice(&block[..copy]);
        counter = counter.wrapping_add(1);
    }
    Ok(okm)
}

pub fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out_len: usize,
) -> CryptoResult<Vec<u8>> {
    let iters = NonZeroU32::new(iterations).ok_or(CryptoError::InvalidLength)?;
    if out_len == 0 {
        return Err(CryptoError::InvalidLength);
    }
    let mut out = vec![0u8; out_len];
    pbkdf2::derive(PBKDF2_HMAC_SHA256, iters, salt, password, &mut out);
    Ok(out)
}

pub fn constant_time_equal(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

pub fn hash_password(password: &str, salt: &[u8]) -> Vec<u8> {
    pbkdf2_hmac_sha256(password.as_bytes(), salt, PASSWORD_KDF_ITERATIONS, 32)
        .unwrap_or_default()
}

pub fn hash_temp_password(password: &str, host_device_id: &str) -> Vec<u8> {
    let mut salt = Vec::with_capacity(TEMP_PW_PREFIX.len() + host_device_id.len());
    salt.extend_from_slice(TEMP_PW_PREFIX);
    salt.extend_from_slice(host_device_id.as_bytes());
    pbkdf2_hmac_sha256(password.as_bytes(), &salt, PASSWORD_KDF_ITERATIONS, 32)
        .unwrap_or_default()
}

pub fn hash_same_account_token(account_auth_token: &str) -> [u8; 32] {
    let mut input = Vec::with_capacity(SAME_ACCOUNT_PREFIX.len() + account_auth_token.len());
    input.extend_from_slice(SAME_ACCOUNT_PREFIX);
    input.extend_from_slice(account_auth_token.as_bytes());
    sha256(&input)
}

pub fn format_sha256_fingerprint(raw_bytes: &[u8]) -> String {
    if raw_bytes.is_empty() {
        return String::new();
    }
    let digest = sha256(raw_bytes);
    digest
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub fn normalize_fingerprint(fp: &str) -> String {
    fp.trim()
        .to_ascii_uppercase()
        .chars()
        .filter(|c| c.is_ascii_hexdigit() || *c == ':')
        .collect()
}

/// Builds the exact unhashed challenge message:
/// `"NyanDesk-Identity-v2:" || server_ecdh_pub64 || server_nonce32 || host_device_id_utf8`.
///
/// Signing/verifying this message with `ECDSA_P256_SHA256_FIXED` hashes it once with SHA-256
/// and signs the resulting 32-byte digest in 64-byte IEEE P1363 `(R || S)` format, which is
/// bit-for-bit identical to Android `NONEwithECDSA(SHA256(msg))` and Windows CNG `BCryptSignHash`.
pub fn build_identity_challenge_message(
    server_ecdh_pub64: &[u8],
    server_nonce32: &[u8],
    host_device_id: &str,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(
        IDENTITY_CHALLENGE_PREFIX.len()
            + server_ecdh_pub64.len()
            + server_nonce32.len()
            + host_device_id.len(),
    );
    msg.extend_from_slice(IDENTITY_CHALLENGE_PREFIX);
    msg.extend_from_slice(server_ecdh_pub64);
    msg.extend_from_slice(server_nonce32);
    msg.extend_from_slice(host_device_id.as_bytes());
    msg
}

/// Long-term ECDSA-P256 host identity key pair (TOFU anti-MITM).
pub struct EcdsaIdentityKeyPair {
    key_pair: EcdsaKeyPair,
    pkcs8_der: Vec<u8>,
    pub_raw64: [u8; 64],
}

impl EcdsaIdentityKeyPair {
    pub fn generate() -> CryptoResult<Self> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| CryptoError::KeyError)?;
        Self::from_pkcs8(pkcs8.as_ref())
    }

    pub fn from_pkcs8(pkcs8_der: &[u8]) -> CryptoResult<Self> {
        let rng = SystemRandom::new();
        let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8_der, &rng)
            .map_err(|_| CryptoError::KeyError)?;
        let pub_bytes = key_pair.public_key().as_ref();
        if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
            return Err(CryptoError::KeyError);
        }
        let mut pub_raw64 = [0u8; 64];
        pub_raw64.copy_from_slice(&pub_bytes[1..65]);
        Ok(Self {
            key_pair,
            pkcs8_der: pkcs8_der.to_vec(),
            pub_raw64,
        })
    }

    pub fn export_pkcs8(&self) -> &[u8] {
        &self.pkcs8_der
    }

    pub fn public_key_raw64(&self) -> &[u8; 64] {
        &self.pub_raw64
    }

    pub fn fingerprint(&self) -> String {
        format_sha256_fingerprint(&self.pub_raw64)
    }

    /// Signs the unhashed challenge message (`build_identity_challenge_message`), returning 64-byte IEEE P1363 `(R || S)`.
    pub fn sign_challenge_message(&self, challenge_msg: &[u8]) -> CryptoResult<[u8; 64]> {
        let rng = SystemRandom::new();
        let sig = self
            .key_pair
            .sign(&rng, challenge_msg)
            .map_err(|_| CryptoError::SignFailed)?;
        if sig.as_ref().len() != 64 {
            return Err(CryptoError::SignFailed);
        }
        let mut out = [0u8; 64];
        out.copy_from_slice(sig.as_ref());
        Ok(out)
    }
}

/// Verifies a 64-byte IEEE P1363 ECDSA-P256 signature over `build_identity_challenge_message(...)`.
pub fn verify_ecdsa_p256_challenge(
    peer_public_key64: &[u8],
    challenge_msg: &[u8],
    signature64: &[u8],
) -> bool {
    if peer_public_key64.len() != 64 || signature64.len() != 64 {
        return false;
    }
    let mut uncompressed = [0u8; 65];
    uncompressed[0] = 0x04;
    uncompressed[1..65].copy_from_slice(peer_public_key64);

    let pub_key = signature::UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &uncompressed);
    pub_key.verify(challenge_msg, signature64).is_ok()
}

/// Ephemeral ECDH-P256 key pair for per-session forward secrecy.
pub struct EcdhKeyPair {
    private_key: EphemeralPrivateKey,
    pub_raw64: [u8; 64],
}

impl EcdhKeyPair {
    pub fn generate() -> CryptoResult<Self> {
        let rng = SystemRandom::new();
        let private_key =
            EphemeralPrivateKey::generate(&ECDH_P256, &rng).map_err(|_| CryptoError::KeyError)?;
        let pub_key = private_key
            .compute_public_key()
            .map_err(|_| CryptoError::KeyError)?;
        let raw = pub_key.as_ref();
        if raw.len() != 65 || raw[0] != 0x04 {
            return Err(CryptoError::KeyError);
        }
        let mut pub_raw64 = [0u8; 64];
        pub_raw64.copy_from_slice(&raw[1..65]);
        Ok(Self {
            private_key,
            pub_raw64,
        })
    }

    pub fn public_key_raw64(&self) -> &[u8; 64] {
        &self.pub_raw64
    }

    /// Consumes the ephemeral private key and derives `SHA-256(Z)` (32 bytes), matching CNG & Android.
    pub fn derive_shared_secret(self, peer_public_key64: &[u8]) -> CryptoResult<[u8; 32]> {
        if peer_public_key64.len() != 64 {
            return Err(CryptoError::InvalidLength);
        }
        let mut uncompressed = [0u8; 65];
        uncompressed[0] = 0x04;
        uncompressed[1..65].copy_from_slice(peer_public_key64);
        let peer_pub = UnparsedPublicKey::new(&ECDH_P256, &uncompressed);

        agreement::agree_ephemeral(self.private_key, &peer_pub, |z| sha256(z))
            .map_err(|_| CryptoError::KeyAgreementFailed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionKeys {
    pub c2s_key: [u8; 32],
    pub c2s_salt: [u8; 4],
    pub s2c_key: [u8; 32],
    pub s2c_salt: [u8; 4],
    pub auth_key: [u8; 32],
}

pub fn derive_session_keys(
    shared_secret: &[u8],
    server_nonce: &[u8],
    client_nonce: &[u8],
) -> CryptoResult<SessionKeys> {
    let mut salt = Vec::with_capacity(server_nonce.len() + client_nonce.len());
    salt.extend_from_slice(server_nonce);
    salt.extend_from_slice(client_nonce);
    let material = hkdf_sha256(shared_secret, &salt, SESSION_KEYS_INFO, 104)?;

    let mut keys = SessionKeys {
        c2s_key: [0u8; 32],
        c2s_salt: [0u8; 4],
        s2c_key: [0u8; 32],
        s2c_salt: [0u8; 4],
        auth_key: [0u8; 32],
    };
    keys.c2s_key.copy_from_slice(&material[0..32]);
    keys.c2s_salt.copy_from_slice(&material[32..36]);
    keys.s2c_key.copy_from_slice(&material[36..68]);
    keys.s2c_salt.copy_from_slice(&material[68..72]);
    keys.auth_key.copy_from_slice(&material[72..104]);
    Ok(keys)
}

pub fn compute_auth_proof(
    auth_key: &[u8],
    password_digest: &[u8],
    server_nonce: &[u8],
    client_nonce: &[u8],
) -> [u8; 32] {
    let mut data =
        Vec::with_capacity(password_digest.len() + server_nonce.len() + client_nonce.len());
    data.extend_from_slice(password_digest);
    data.extend_from_slice(server_nonce);
    data.extend_from_slice(client_nonce);
    hmac_sha256(auth_key, &data)
}

/// Derives cryptographically fresh AES-256-GCM keys & salts for a hot-upgraded P2P transport epoch
/// from the existing authenticated session's `auth_key`, preventing any AES-GCM nonce reuse across
/// Relay -> P2P hot swaps without requiring re-authentication.
pub fn derive_path_upgrade_keys(
    auth_key: &[u8; 32],
    epoch: u32,
    session_token: &str,
) -> CryptoResult<SessionKeys> {
    let mut salt = Vec::with_capacity(4 + session_token.len());
    salt.extend_from_slice(&epoch.to_be_bytes());
    salt.extend_from_slice(session_token.as_bytes());
    let material = hkdf_sha256(auth_key, &salt, PATH_UPGRADE_KEYS_INFO, 104)?;

    let mut keys = SessionKeys {
        c2s_key: [0u8; 32],
        c2s_salt: [0u8; 4],
        s2c_key: [0u8; 32],
        s2c_salt: [0u8; 4],
        auth_key: [0u8; 32],
    };
    keys.c2s_key.copy_from_slice(&material[0..32]);
    keys.c2s_salt.copy_from_slice(&material[32..36]);
    keys.s2c_key.copy_from_slice(&material[36..68]);
    keys.s2c_salt.copy_from_slice(&material[68..72]);
    keys.auth_key.copy_from_slice(&material[72..104]);
    Ok(keys)
}

/// Computes a 32-byte mutual authentication proof exchanged over a freshly punched P2P channel
/// before hot-swapping out the active Relay transport (`role_tag`: `0 = Host`, `1 = Client`).
pub fn compute_path_upgrade_proof(
    auth_key: &[u8; 32],
    epoch: u32,
    role_tag: u8,
    session_token: &str,
) -> [u8; 32] {
    let mut data = Vec::with_capacity(PATH_UPGRADE_MAC_PREFIX.len() + 5 + session_token.len());
    data.extend_from_slice(PATH_UPGRADE_MAC_PREFIX);
    data.extend_from_slice(&epoch.to_be_bytes());
    data.push(role_tag);
    data.extend_from_slice(session_token.as_bytes());
    hmac_sha256(auth_key, &data)
}

/// Builds the 10-byte AAD `[msg_type_u16_BE || seq_u64_BE]` used by `SecureConnection`.
#[inline]
pub fn build_frame_aad(msg_type: u16, seq: u64) -> [u8; 10] {
    let mut aad = [0u8; 10];
    aad[0..2].copy_from_slice(&msg_type.to_be_bytes());
    aad[2..10].copy_from_slice(&seq.to_be_bytes());
    aad
}

/// Hardware-accelerated AES-256-GCM stream cipher (nonce = `salt4 || seq64_BE`, 16B tag appended).
pub struct Aes256GcmCipher {
    key: LessSafeKey,
    salt4: [u8; 4],
}

impl Aes256GcmCipher {
    pub fn new(key32: &[u8], salt4: &[u8]) -> CryptoResult<Self> {
        if key32.len() != 32 || salt4.len() != 4 {
            return Err(CryptoError::InvalidLength);
        }
        let unbound =
            UnboundKey::new(&AES_256_GCM, key32).map_err(|_| CryptoError::KeyError)?;
        let mut s = [0u8; 4];
        s.copy_from_slice(salt4);
        Ok(Self {
            key: LessSafeKey::new(unbound),
            salt4: s,
        })
    }

    #[inline]
    fn build_nonce(&self, seq: u64) -> Nonce {
        let mut raw = [0u8; AES_GCM_NONCE_SIZE];
        raw[0..4].copy_from_slice(&self.salt4);
        raw[4..12].copy_from_slice(&seq.to_be_bytes());
        Nonce::assume_unique_for_key(raw)
    }

    pub fn encrypt(&self, seq: u64, aad: &[u8], plaintext: &[u8]) -> CryptoResult<Vec<u8>> {
        let mut buf = Vec::with_capacity(plaintext.len() + AES_GCM_TAG_SIZE);
        buf.extend_from_slice(plaintext);
        self.key
            .seal_in_place_append_tag(self.build_nonce(seq), Aad::from(aad), &mut buf)
            .map_err(|_| CryptoError::EncryptFailed)?;
        Ok(buf)
    }

    pub fn decrypt(&self, seq: u64, aad: &[u8], cipher_and_tag: &[u8]) -> CryptoResult<Vec<u8>> {
        if cipher_and_tag.len() < AES_GCM_TAG_SIZE {
            return Err(CryptoError::DecryptFailed);
        }
        let mut buf = cipher_and_tag.to_vec();
        let plain_len = self
            .key
            .open_in_place(self.build_nonce(seq), Aad::from(aad), &mut buf)
            .map_err(|_| CryptoError::DecryptFailed)?
            .len();
        buf.truncate(plain_len);
        Ok(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecdh_and_aes_gcm_round_trip() {
        let alice = EcdhKeyPair::generate().unwrap();
        let bob = EcdhKeyPair::generate().unwrap();
        let alice_pub = *alice.public_key_raw64();
        let bob_pub = *bob.public_key_raw64();

        let s_a = alice.derive_shared_secret(&bob_pub).unwrap();
        let s_b = bob.derive_shared_secret(&alice_pub).unwrap();
        assert_eq!(s_a, s_b);

        let s_nonce = random_bytes(32).unwrap();
        let c_nonce = random_bytes(32).unwrap();
        let keys = derive_session_keys(&s_a, &s_nonce, &c_nonce).unwrap();
        assert_ne!(keys.c2s_key, keys.s2c_key);

        let enc = Aes256GcmCipher::new(&keys.c2s_key, &keys.c2s_salt).unwrap();
        let dec = Aes256GcmCipher::new(&keys.c2s_key, &keys.c2s_salt).unwrap();

        let aad = build_frame_aad(0x0200, 42);
        let plain = b"Hello Nyan-Desk Rust Core!";
        let ct = enc.encrypt(42, &aad, plain).unwrap();
        assert_eq!(ct.len(), plain.len() + AES_GCM_TAG_SIZE);
        assert_eq!(dec.decrypt(42, &aad, &ct).unwrap(), plain);

        // Tamper & wrong sequence must fail
        let mut tampered = ct.clone();
        tampered[0] ^= 0x01;
        assert!(dec.decrypt(42, &aad, &tampered).is_err());
        assert!(dec.decrypt(43, &aad, &ct).is_err());

        // Empty payload
        let empty_ct = enc.encrypt(99, &aad, b"").unwrap();
        assert!(dec.decrypt(99, &aad, &empty_ct).unwrap().is_empty());
    }

    #[test]
    fn ecdsa_identity_p1363_and_pkcs8_persistence() {
        let id = EcdsaIdentityKeyPair::generate().unwrap();
        assert!(id.fingerprint().contains(':'));

        let reloaded = EcdsaIdentityKeyPair::from_pkcs8(id.export_pkcs8()).unwrap();
        assert_eq!(reloaded.public_key_raw64(), id.public_key_raw64());
        assert_eq!(reloaded.fingerprint(), id.fingerprint());

        let ecdh_pub = random_bytes(64).unwrap();
        let nonce = random_bytes(32).unwrap();
        let msg = build_identity_challenge_message(&ecdh_pub, &nonce, "123456789");
        let sig = reloaded.sign_challenge_message(&msg).unwrap();
        assert_eq!(sig.len(), 64);
        assert!(verify_ecdsa_p256_challenge(id.public_key_raw64(), &msg, &sig));

        let mut bad_sig = sig;
        bad_sig[7] ^= 0x55;
        assert!(!verify_ecdsa_p256_challenge(
            id.public_key_raw64(),
            &msg,
            &bad_sig
        ));
    }

    #[test]
    fn pbkdf2_matches_rfc6070_single_iter() {
        let dk1 = pbkdf2_hmac_sha256(b"password", b"salt", 1, 32).unwrap();
        let expected = hmac_sha256(b"password", b"salt\x00\x00\x00\x01");
        assert_eq!(dk1.as_slice(), expected.as_slice());

        let d1 = hash_temp_password("Nyan99", "111222333");
        let d2 = hash_temp_password("Nyan99", "111222333");
        let d3 = hash_temp_password("Nyan99", "999888777");
        assert_eq!(d1, d2);
        assert_ne!(d1, d3);
    }
}
