//! Dual-target (`ssr` + `wasm32` `hydrate`) `SLOT4-SAS4-PIN4` (`K7M4-9R2W-T8X3`)
//! hybrid post-quantum `X25519 + ML-KEM-768` (`X-Wing`) pairing primitives (`6.8`).
//!
//! 100% standalone & hermetic with byte-for-byte wire parity against
//! `../s3nomi_app/rust/src/claim_pairing/relay.rs`:
//! - Crockford Base32 `SLOT4-SAS4-PIN4` normalization (`O/o -> 0`, `I/i/L/l -> 1`, `U/u` rejected)
//! - Non-zero / non-small-order / contributory `X25519` public key validation
//! - FIPS 203 §7.2 `ML-KEM-768` canonical `< 3329` encapsulation key & ciphertext validation
//! - `74`-byte `s3nomi-pair-sas-v3` `pin4`-keyed SAS transcript & constant-time SAS check before encapsulation
//! - `1,260`-byte `s3nomi-pair-xwing-seal-v3` hybrid AEAD key derivation + `ChaCha20Poly1305` (`nonce = 0`, `aad = b"S3P\x03:" || slot4`)

use super::{VaultKitError, ct_eq_bytes};
use chacha20poly1305::{AeadInPlace, ChaCha20Poly1305, KeyInit, Nonce};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Canonical 32-character Crockford Base32 alphabet (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`).
pub const CROCKFORD32_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// X25519 scalar and public key length (`32` bytes).
pub const X25519_KEY_LEN: usize = 32;

/// FIPS 203 ML-KEM-768 encapsulation key length (`1,184` bytes).
pub const MLKEM768_EK_LEN: usize = ml_kem_768::EK_LEN;

/// FIPS 203 ML-KEM-768 decapsulation key length (`2,400` bytes).
pub const MLKEM768_DK_LEN: usize = ml_kem_768::DK_LEN;

/// FIPS 203 ML-KEM-768 ciphertext length (`1,088` bytes).
pub const MLKEM768_CT_LEN: usize = ml_kem_768::CT_LEN;

/// Domain separation context for the `74`-byte `pin4`-keyed SAS transcript (`s3nomi-pair-sas-v3`).
pub const PAIR_SAS_KDF_CONTEXT: &str = "s3nomi-pair-sas-v3";

/// Domain separation context for the `1,260`-byte hybrid `X-Wing` AEAD key (`s3nomi-pair-xwing-seal-v3`).
pub const PAIR_XWING_SEAL_KDF_CONTEXT: &str = "s3nomi-pair-xwing-seal-v3";

/// 5-byte AAD prefix (`b"S3P\x03:"`) followed by 4-byte ASCII `slot4`.
pub const PAIR_AEAD_AAD_PREFIX: &[u8; 5] = b"S3P\x03:";

/// Relay decoded AEAD ciphertext cap (`1,048,576` bytes / `1 MiB` for `S3G\x01` Guardian rescue bundles,
/// bounded server-side by `PairingRelayStore`'s global `32 MiB` RAM cap).
pub const MAX_PAIR_SEALED_CIPHERTEXT_BYTES: usize = 1_048_576;

/// Bounded plaintext limit (`1,048,560` bytes) so sealed `ChaCha20Poly1305` ciphertext + 16B tag `<= 1,048,576` B.
pub const MAX_PAIR_PLAINTEXT_BYTES: usize = MAX_PAIR_SEALED_CIPHERTEXT_BYTES - 16;

/// Known Curve25519 small-order Montgomery `u`-coordinates (little-endian, bit 255 masked to 0).
const LOW_ORDER_X25519_POINTS: [[u8; 32]; 7] = [
    // 0
    [0u8; 32],
    // 1
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    // 325606250916557431795983626356110631294008115727848805560023387167927233504 (order 8)
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    // 39382357235489614581723060781553021112529911719440698176882885853963445705823 (order 8)
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    // p - 1
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // p
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // p + 1
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

struct GetrandomRng;

impl fips203::RngCore for GetrandomRng {
    fn next_u32(&mut self) -> u32 {
        let mut buf = [0u8; 4];
        self.fill_bytes(&mut buf);
        u32::from_le_bytes(buf)
    }

    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf);
        u64::from_le_bytes(buf)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        if let Err(err) = self.try_fill_bytes(dest) {
            let _ = err;
            dest.fill(0);
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), fips203::RngError> {
        getrandom::getrandom(dest).map_err(|e| {
            let code =
                std::num::NonZeroU32::new(e.code().get()).unwrap_or(std::num::NonZeroU32::MIN);
            fips203::RngError::from(code)
        })
    }
}

impl fips203::CryptoRng for GetrandomRng {}

/// Parsed and normalized `SLOT4-SAS4-PIN4` (`K7M4-9R2W-T8X3`) pairing code with automatic
/// zeroization of `pin4` and formatted code on drop, and redacted `Debug`.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct NormalizedPairCode {
    pub slot4: [u8; 4],
    pub sas4: [u8; 4],
    pub pin4: [u8; 4],
    pub formatted: String,
}

impl fmt::Debug for NormalizedPairCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NormalizedPairCode")
            .field("slot4", &std::str::from_utf8(&self.slot4).unwrap_or("????"))
            .field("sas4", &std::str::from_utf8(&self.sas4).unwrap_or("????"))
            .field("pin4", &"***REDACTED***")
            .field("formatted", &"***REDACTED***")
            .finish()
    }
}

#[inline]
fn normalize_crockford_char(b: u8) -> Option<u8> {
    let upper = b.to_ascii_uppercase();
    let mapped = match upper {
        b'O' => b'0',
        b'I' | b'L' => b'1',
        b'U' => return None,
        other => other,
    };
    if CROCKFORD32_ALPHABET.contains(&mapped) {
        Some(mapped)
    } else {
        None
    }
}

/// Normalizes a 4-character Crockford Base32 group (`slot4`, `sas4`, or `pin4`).
pub fn normalize_crockford_4(raw: &str, label: &str) -> Result<[u8; 4], VaultKitError> {
    let mut out = Zeroizing::new([0u8; 4]);
    let mut idx = 0usize;
    for ch in raw.chars() {
        if ch.is_ascii_whitespace() {
            continue;
        }
        if !ch.is_ascii() {
            return Err(VaultKitError::pairing_code_invalid(format!(
                "Invalid non-ASCII character in pairing {label}"
            )));
        }
        let mapped = normalize_crockford_char(ch as u8).ok_or_else(|| {
            VaultKitError::pairing_code_invalid(format!(
                "Invalid Crockford Base32 character in pairing {label}"
            ))
        })?;
        if idx >= 4 {
            return Err(VaultKitError::pairing_code_invalid(format!(
                "Pairing {label} must be exactly 4 Crockford Base32 characters"
            )));
        }
        out[idx] = mapped;
        idx += 1;
    }
    if idx != 4 {
        return Err(VaultKitError::pairing_code_invalid(format!(
            "Pairing {label} must be exactly 4 Crockford Base32 characters"
        )));
    }
    Ok(*out)
}

/// Normalizes a 12-character `SLOT4-SAS4-PIN4` pairing code (`K7M4-9R2W-T8X3`), stripping `'-'`
/// and ASCII whitespace, uppercasing, mapping `O/o -> 0` and `I/i/L/l -> 1`, and rejecting
/// `U/u`, non-ASCII, invalid characters, or lengths `!= 12`.
pub fn normalize_crockford_pair_code_12(raw: &str) -> Result<NormalizedPairCode, VaultKitError> {
    let mut chars = Zeroizing::new([0u8; 12]);
    let mut idx = 0usize;
    for ch in raw.chars() {
        if ch == '-' || ch.is_ascii_whitespace() {
            continue;
        }
        if !ch.is_ascii() {
            return Err(VaultKitError::pairing_code_invalid(
                "Pairing code must use ASCII Crockford Base32 characters",
            ));
        }
        let mapped = normalize_crockford_char(ch as u8).ok_or_else(|| {
            VaultKitError::pairing_code_invalid(
                "Pairing code contains invalid Crockford Base32 character",
            )
        })?;
        if idx >= 12 {
            return Err(VaultKitError::pairing_code_invalid(
                "Pairing code must be exactly 12 Crockford Base32 characters",
            ));
        }
        chars[idx] = mapped;
        idx += 1;
    }
    if idx != 12 {
        return Err(VaultKitError::pairing_code_invalid(
            "Pairing code must be exactly 12 Crockford Base32 characters",
        ));
    }

    let mut slot4 = [0u8; 4];
    let mut sas4 = [0u8; 4];
    let mut pin4 = [0u8; 4];
    slot4.copy_from_slice(&chars[0..4]);
    sas4.copy_from_slice(&chars[4..8]);
    pin4.copy_from_slice(&chars[8..12]);

    let mut formatted = String::with_capacity(14);
    for (g_idx, group) in [&slot4, &sas4, &pin4].into_iter().enumerate() {
        if g_idx > 0 {
            formatted.push('-');
        }
        for &b in group {
            formatted.push(b as char);
        }
    }

    Ok(NormalizedPairCode {
        slot4,
        sas4,
        pin4,
        formatted,
    })
}

/// Generates 4 uppercase CSPRNG Crockford Base32 characters (20 bits) inside [`Zeroizing`].
pub fn generate_csprng_crockford_4() -> Result<Zeroizing<[u8; 4]>, VaultKitError> {
    let mut rand_bytes = Zeroizing::new([0u8; 4]);
    getrandom::getrandom(&mut rand_bytes[..]).map_err(|e| {
        VaultKitError::crypto_rng_error(format!("CSPRNG failure generating Crockford group: {e}"))
    })?;
    let mut out = Zeroizing::new([0u8; 4]);
    for i in 0..4 {
        out[i] = CROCKFORD32_ALPHABET[(rand_bytes[i] & 0x1F) as usize];
    }
    Ok(out)
}

/// Validates an untrusted 32-byte X25519 public key, rejecting all-zero encodings, all 7 known
/// Curve25519 small-order points (ignoring bit 255 per RFC 7748), and any point annihilated by
/// cofactor clearing (`x25519([0u8; 32], pk) == [0u8; 32]`) in constant time.
pub fn validate_x25519_public_key(
    pk_bytes: &[u8; X25519_KEY_LEN],
) -> Result<x25519_dalek::PublicKey, VaultKitError> {
    if ct_eq_bytes(pk_bytes, &[0u8; 32]) {
        return Err(VaultKitError::malformed_input(
            "X25519 public key cannot be all zeros",
        ));
    }

    let mut masked = *pk_bytes;
    masked[31] &= 0x7F;
    let mut is_low_order = false;
    for low in &LOW_ORDER_X25519_POINTS {
        is_low_order |= ct_eq_bytes(&masked, low);
    }
    if is_low_order {
        return Err(VaultKitError::malformed_input(
            "X25519 public key is a disallowed small-order point",
        ));
    }

    // Clamping `[0u8; 32]` produces scalar `2^254`, which annihilates every small-order point on
    // Curve25519 and its quadratic twist while never annihilating prime-order points.
    let cofactor_probe = x25519_dalek::x25519([0u8; 32], *pk_bytes);
    if ct_eq_bytes(&cofactor_probe, &[0u8; 32]) {
        return Err(VaultKitError::malformed_input(
            "X25519 public key failed contributory order check",
        ));
    }

    Ok(x25519_dalek::PublicKey::from(*pk_bytes))
}

/// Generates a fresh FIPS 203 `ML-KEM-768` `(EncapsKey, DecapsKey)` pair using `getrandom`.
pub fn generate_mlkem768_keypair()
-> Result<(ml_kem_768::EncapsKey, ml_kem_768::DecapsKey), VaultKitError> {
    let mut rng = GetrandomRng;
    ml_kem_768::KG::try_keygen_with_rng(&mut rng)
        .map_err(|e| VaultKitError::crypto_rng_error(format!("ML-KEM-768 keygen failed: {e}")))
}

/// Validates an untrusted 1,184-byte ML-KEM-768 encapsulation key against FIPS 203 §7.2
/// (`< 3329` canonical polynomial coefficient modulus check).
pub fn validate_mlkem768_encaps_key(
    ek_bytes: &[u8; MLKEM768_EK_LEN],
) -> Result<ml_kem_768::EncapsKey, VaultKitError> {
    ml_kem_768::EncapsKey::try_from_bytes(*ek_bytes).map_err(|_| {
        VaultKitError::malformed_input(
            "ML-KEM-768 encapsulation key failed FIPS 203 canonical modulus validation",
        )
    })
}

/// Validates an untrusted 1,088-byte ML-KEM-768 ciphertext (`fips203::ml_kem_768::CipherText`).
pub fn validate_mlkem768_ciphertext(
    ct_bytes: &[u8; MLKEM768_CT_LEN],
) -> Result<ml_kem_768::CipherText, VaultKitError> {
    ml_kem_768::CipherText::try_from_bytes(*ct_bytes)
        .map_err(|_| VaultKitError::malformed_input("Malformed ML-KEM-768 ciphertext"))
}

/// Computes the byte-exact `74 B` `pin4`-keyed Short Authentication String (`sas4`) synchronized
/// 1:1 with `../s3nomi_app/rust/src/claim_pairing/relay.rs`.
///
/// Transcript (`74` bytes):
/// `pin4_ascii_4B || b":" || slot4_ascii_4B || b":" || app_x25519_pk_raw_32B || blake3::hash(&app_mlkem768_ek_raw_1184B)`
pub fn compute_pair_sas4(
    pin4: &[u8; 4],
    slot4: &[u8; 4],
    app_x25519_pk: &[u8; X25519_KEY_LEN],
    app_mlkem768_ek: &[u8; MLKEM768_EK_LEN],
) -> [u8; 4] {
    let ek_hash = blake3::hash(app_mlkem768_ek);
    let mut transcript = Zeroizing::new([0u8; 74]);
    transcript[0..4].copy_from_slice(pin4);
    transcript[4] = b':';
    transcript[5..9].copy_from_slice(slot4);
    transcript[9] = b':';
    transcript[10..42].copy_from_slice(app_x25519_pk);
    transcript[42..74].copy_from_slice(ek_hash.as_bytes());

    let d = Zeroizing::new(blake3::derive_key(PAIR_SAS_KDF_CONTEXT, &*transcript));
    let idx0 = ((d[0] >> 3) & 0x1F) as usize;
    let idx1 = (((d[0] << 2) | (d[1] >> 6)) & 0x1F) as usize;
    let idx2 = ((d[1] >> 1) & 0x1F) as usize;
    let idx3 = (((d[1] << 4) | (d[2] >> 4)) & 0x1F) as usize;

    [
        CROCKFORD32_ALPHABET[idx0],
        CROCKFORD32_ALPHABET[idx1],
        CROCKFORD32_ALPHABET[idx2],
        CROCKFORD32_ALPHABET[idx3],
    ]
}

/// Derives the `32`-byte `ChaCha20Poly1305` AEAD key from the byte-exact `1,260 B` `X-Wing`
/// hybrid transcript synchronized 1:1 with `../s3nomi_app/rust/src/claim_pairing/relay.rs`.
#[allow(clippy::too_many_arguments)]
pub fn derive_pair_xwing_aead_key(
    ss_mlkem768: &[u8; 32],
    ss_x25519: &[u8; 32],
    mlkem768_ct: &[u8; MLKEM768_CT_LEN],
    sender_x25519_pk: &[u8; X25519_KEY_LEN],
    app_x25519_pk: &[u8; X25519_KEY_LEN],
    app_mlkem768_ek: &[u8; MLKEM768_EK_LEN],
    slot4: &[u8; 4],
    sas4: &[u8; 4],
    pin4: &[u8; 4],
) -> Zeroizing<[u8; 32]> {
    let ek_hash = blake3::hash(app_mlkem768_ek);
    let mut transcript = Zeroizing::new([0u8; 1260]);
    transcript[0..32].copy_from_slice(ss_mlkem768);
    transcript[32..64].copy_from_slice(ss_x25519);
    transcript[64..1152].copy_from_slice(mlkem768_ct);
    transcript[1152..1184].copy_from_slice(sender_x25519_pk);
    transcript[1184..1216].copy_from_slice(app_x25519_pk);
    transcript[1216..1248].copy_from_slice(ek_hash.as_bytes());
    transcript[1248..1252].copy_from_slice(slot4);
    transcript[1252..1256].copy_from_slice(sas4);
    transcript[1256..1260].copy_from_slice(pin4);

    Zeroizing::new(blake3::derive_key(
        PAIR_XWING_SEAL_KDF_CONTEXT,
        &*transcript,
    ))
}

/// Builds the 9-byte AEAD AAD `b"S3P\x03:" || slot4_ascii_4B`.
#[inline]
pub fn build_pair_aead_aad(slot4: &[u8; 4]) -> [u8; 9] {
    [
        PAIR_AEAD_AAD_PREFIX[0],
        PAIR_AEAD_AAD_PREFIX[1],
        PAIR_AEAD_AAD_PREFIX[2],
        PAIR_AEAD_AAD_PREFIX[3],
        PAIR_AEAD_AAD_PREFIX[4],
        slot4[0],
        slot4[1],
        slot4[2],
        slot4[3],
    ]
}

/// Sealed ephemeral output produced by [`seal_pair_envelope_local`] with automatic zeroization.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SealedPairCiphertext {
    pub sender_x25519_pk: [u8; X25519_KEY_LEN],
    pub mlkem768_ct: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

impl fmt::Debug for SealedPairCiphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedPairCiphertext")
            .field("sender_x25519_pk_len", &self.sender_x25519_pk.len())
            .field("mlkem768_ct_len", &self.mlkem768_ct.len())
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

/// Validates peer keys, verifies `sas4` in constant time **before** encapsulation, runs hybrid
/// `X25519 + ML-KEM-768` encapsulation, and AEAD-seals `plaintext` (`1..=1,048,560` bytes,
/// `MAX_PAIR_PLAINTEXT_BYTES`, so `ciphertext <= 1,048,576` bytes,
/// `MAX_PAIR_SEALED_CIPHERTEXT_BYTES`, `1 MiB`) under the `1,260 B` transcript.
pub fn seal_pair_envelope_local(
    app_x25519_pk: &[u8; X25519_KEY_LEN],
    app_mlkem768_ek: &[u8; MLKEM768_EK_LEN],
    slot4: &[u8; 4],
    sas4: &[u8; 4],
    pin4: &[u8; 4],
    plaintext: &[u8],
) -> Result<SealedPairCiphertext, VaultKitError> {
    if plaintext.is_empty() || plaintext.len() > MAX_PAIR_PLAINTEXT_BYTES {
        return Err(VaultKitError::payload_too_large(format!(
            "Pairing plaintext ({} bytes) must be within 1..={MAX_PAIR_PLAINTEXT_BYTES} bytes",
            plaintext.len()
        )));
    }
    let app_pk = validate_x25519_public_key(app_x25519_pk)?;
    let app_ek = validate_mlkem768_encaps_key(app_mlkem768_ek)?;

    let expected_sas4 = compute_pair_sas4(pin4, slot4, app_x25519_pk, app_mlkem768_ek);
    if !ct_eq_bytes(&expected_sas4, sas4) {
        return Err(VaultKitError::pairing_sas_mismatch(
            "SAS verification failed — aborted before key encapsulation",
        ));
    }

    let mut sender_sk_raw = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut sender_sk_raw[..]).map_err(|e| {
        VaultKitError::crypto_rng_error(format!("CSPRNG failure generating sender X25519 key: {e}"))
    })?;
    let sender_sk = x25519_dalek::StaticSecret::from(*sender_sk_raw);
    let sender_pk = x25519_dalek::PublicKey::from(&sender_sk);
    let sender_pk_bytes = sender_pk.to_bytes();
    validate_x25519_public_key(&sender_pk_bytes)?;

    let shared_x25519 = sender_sk.diffie_hellman(&app_pk);
    if !shared_x25519.was_contributory() || ct_eq_bytes(shared_x25519.as_bytes(), &[0u8; 32]) {
        return Err(VaultKitError::internal(
            "X25519 key agreement produced non-contributory all-zero secret",
        ));
    }
    let ss_x25519 = Zeroizing::new(shared_x25519.to_bytes());

    let mut rng = GetrandomRng;
    let (ssk_kem, ct_kem) = app_ek
        .try_encaps_with_rng(&mut rng)
        .map_err(|e| VaultKitError::internal(format!("ML-KEM-768 encapsulation failed: {e}")))?;
    let ss_mlkem = Zeroizing::new(ssk_kem.into_bytes());
    let ct_bytes = ct_kem.into_bytes();

    let aead_key = derive_pair_xwing_aead_key(
        &ss_mlkem,
        &ss_x25519,
        &ct_bytes,
        &sender_pk_bytes,
        app_x25519_pk,
        app_mlkem768_ek,
        slot4,
        sas4,
        pin4,
    );
    let aad = build_pair_aead_aad(slot4);
    let cipher = ChaCha20Poly1305::new((&*aead_key).into());
    let nonce = Nonce::from_slice(&[0u8; 12]);

    let ct_total = plaintext
        .len()
        .checked_add(16)
        .ok_or_else(|| VaultKitError::payload_too_large("Pairing ciphertext overflow"))?;
    let mut sealed = Zeroizing::new(Vec::new());
    if sealed.try_reserve_exact(ct_total).is_err() {
        return Err(VaultKitError::payload_too_large(
            "Unable to reserve pairing ciphertext buffer",
        ));
    }
    sealed.extend_from_slice(plaintext);
    let tag = cipher
        .encrypt_in_place_detached(nonce, &aad, &mut sealed[..])
        .map_err(|e| VaultKitError::internal(format!("Pairing AEAD seal failed: {e}")))?;
    sealed.extend_from_slice(tag.as_slice());

    Ok(SealedPairCiphertext {
        sender_x25519_pk: sender_pk_bytes,
        mlkem768_ct: ct_bytes.to_vec(),
        ciphertext: std::mem::take(&mut *sealed),
    })
}

/// Decapsulates and AEAD-unseals a relay ciphertext in `Zeroizing` memory, mapping AEAD tag
/// failure (including honeypot seals lacking `pin4`) to `VaultKitErrorCode::PairingSasMismatch`.
#[allow(clippy::too_many_arguments)]
pub fn unseal_pair_ciphertext_local(
    app_x25519_sk: &[u8; X25519_KEY_LEN],
    app_x25519_pk: &[u8; X25519_KEY_LEN],
    app_mlkem768_dk: &[u8; MLKEM768_DK_LEN],
    app_mlkem768_ek: &[u8; MLKEM768_EK_LEN],
    slot4: &[u8; 4],
    sas4: &[u8; 4],
    pin4: &[u8; 4],
    sender_x25519_pk: &[u8; X25519_KEY_LEN],
    mlkem768_ct: &[u8; MLKEM768_CT_LEN],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultKitError> {
    if ciphertext.len() < 17 || ciphertext.len() > MAX_PAIR_SEALED_CIPHERTEXT_BYTES {
        return Err(VaultKitError::pairing_sas_mismatch(
            "Pairing ciphertext length is outside valid bounds",
        ));
    }

    let sender_pk = validate_x25519_public_key(sender_x25519_pk).map_err(|_| {
        VaultKitError::pairing_sas_mismatch(
            "Sender X25519 public key failed contributory validation",
        )
    })?;
    let app_sk = x25519_dalek::StaticSecret::from(*app_x25519_sk);
    let shared_x25519 = app_sk.diffie_hellman(&sender_pk);
    if !shared_x25519.was_contributory() || ct_eq_bytes(shared_x25519.as_bytes(), &[0u8; 32]) {
        return Err(VaultKitError::pairing_sas_mismatch(
            "Sender X25519 key exchange produced non-contributory secret",
        ));
    }
    let ss_x25519 = Zeroizing::new(shared_x25519.to_bytes());

    let dk = ml_kem_768::DecapsKey::try_from_bytes(*app_mlkem768_dk)
        .map_err(|_| VaultKitError::internal("Invalid local ML-KEM-768 decapsulation key"))?;
    let ct = validate_mlkem768_ciphertext(mlkem768_ct)
        .map_err(|_| VaultKitError::pairing_sas_mismatch("Malformed ML-KEM-768 ciphertext"))?;
    let ssk_kem = dk
        .try_decaps(&ct)
        .map_err(|_| VaultKitError::pairing_sas_mismatch("ML-KEM-768 decapsulation failed"))?;
    let ss_mlkem = Zeroizing::new(ssk_kem.into_bytes());

    let aead_key = derive_pair_xwing_aead_key(
        &ss_mlkem,
        &ss_x25519,
        mlkem768_ct,
        sender_x25519_pk,
        app_x25519_pk,
        app_mlkem768_ek,
        slot4,
        sas4,
        pin4,
    );
    let aad = build_pair_aead_aad(slot4);
    let cipher = ChaCha20Poly1305::new((&*aead_key).into());
    let nonce = Nonce::from_slice(&[0u8; 12]);

    let mut plain = Zeroizing::new(Vec::new());
    if plain.try_reserve_exact(ciphertext.len()).is_err() {
        return Err(VaultKitError::payload_too_large(
            "Unable to reserve pairing unseal buffer",
        ));
    }
    plain.extend_from_slice(ciphertext);
    cipher
        .decrypt_in_place(nonce, &aad, &mut *plain)
        .map_err(|_| {
            VaultKitError::pairing_sas_mismatch(
                "Pairing AEAD authentication failed (PIN/SAS mismatch or tampered relay payload)",
            )
        })?;
    Ok(plain)
}
