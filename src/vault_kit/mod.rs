//! Pure-Rust dual-target (`ssr` + `wasm32` `hydrate`) `v = 1` Vault Kit codec,
//! standard 24-word English BIP-39 mnemonic codec, CSPRNG 256-bit vault key generator,
//! and zero-network single-`<path>` ISO/IEC 18004 SVG QR encoder (`6.7`).
//!
//! 100% standalone & hermetic with byte-for-byte wire parity against `s3nomi_app`.

use std::fmt;
use zeroize::Zeroizing;

pub mod bip39;
pub mod envelope;
pub mod pairing;
pub mod qr;

#[cfg(test)]
mod tests;

pub use bip39::{
    BIP39_24_WORD_COUNT, BIP39_ENGLISH_WORDS, decode_bip39_24_words, encode_bip39_24_words,
    is_bip39_english_word,
};
pub use envelope::{
    KIT_JSON_VERSION_V1, KIT_QR_URI_PREFIX_V1, KIT_TOKEN_PREFIX_V1, KitMode, MAX_KIT_INPUT_BYTES,
    ParsedRecoveryKitV1, ProfilePathMode, ct_eq_bytes, decode_base64url_nopad_bounded,
    encode_base64url_nopad, ensure_endpoint_secure_transport, validate_bucket_name,
    validate_tenant_name,
};
pub use pairing::*;
pub use qr::{
    QR_ALPHANUMERIC_ALPHABET, QR_QUIET_ZONE_MODULES, QrCodeMatrix, encode_qr_alphanumeric_m,
    encode_qr_byte_m, encode_qr_matrix, encode_qr_svg_path_zeroizing, render_claim_qr_svg_shell,
};

/// Structured error codes returned by `vault_kit` codecs and validators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultKitErrorCode {
    MissingVaultKey,
    InvalidEndpoint,
    InsecureEndpoint,
    InvalidTenantName,
    InvalidBucketName,
    AuthFailed,
    PayloadTooLarge,
    InvalidChecksum,
    MalformedInput,
    QrCapacityExceeded,
    CryptoRngError,
    PairingCodeInvalid,
    PairingSasMismatch,
    Internal,
}

/// Error returned by `vault_kit` validation, encoding, or decoding operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultKitError {
    pub code: VaultKitErrorCode,
    pub message: String,
}

impl VaultKitError {
    pub fn new(code: VaultKitErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn missing_vault_key(message: impl Into<String>) -> Self {
        Self::new(VaultKitErrorCode::MissingVaultKey, message)
    }

    pub fn invalid_endpoint(message: impl Into<String>) -> Self {
        Self::new(VaultKitErrorCode::InvalidEndpoint, message)
    }

    pub fn insecure_endpoint(message: impl Into<String>) -> Self {
        Self::new(VaultKitErrorCode::InsecureEndpoint, message)
    }

    pub fn invalid_tenant_name(message: impl Into<String>) -> Self {
        Self::new(VaultKitErrorCode::InvalidTenantName, message)
    }

    pub fn invalid_bucket_name(message: impl Into<String>) -> Self {
        Self::new(VaultKitErrorCode::InvalidBucketName, message)
    }

    pub fn auth_failed(message: impl Into<String>) -> Self {
        Self::new(VaultKitErrorCode::AuthFailed, message)
    }

    pub fn payload_too_large(message: impl Into<String>) -> Self {
        Self::new(VaultKitErrorCode::PayloadTooLarge, message)
    }

    pub fn invalid_checksum(message: impl Into<String>) -> Self {
        Self::new(VaultKitErrorCode::InvalidChecksum, message)
    }

    pub fn malformed_input(message: impl Into<String>) -> Self {
        Self::new(VaultKitErrorCode::MalformedInput, message)
    }

    pub fn qr_capacity_exceeded(message: impl Into<String>) -> Self {
        Self::new(VaultKitErrorCode::QrCapacityExceeded, message)
    }

    pub fn crypto_rng_error(message: impl Into<String>) -> Self {
        Self::new(VaultKitErrorCode::CryptoRngError, message)
    }

    pub fn pairing_code_invalid(message: impl Into<String>) -> Self {
        Self::new(VaultKitErrorCode::PairingCodeInvalid, message)
    }

    pub fn pairing_sas_mismatch(message: impl Into<String>) -> Self {
        Self::new(VaultKitErrorCode::PairingSasMismatch, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(VaultKitErrorCode::Internal, message)
    }
}

impl fmt::Display for VaultKitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for VaultKitError {}

/// Generates a fresh, non-zero 256-bit (32-byte) CSPRNG Vault Key wrapped in [`Zeroizing`].
///
/// Retries up to 4 times if the OS/Web Crypto RNG ever returns all zeros, failing closed with
/// [`VaultKitErrorCode::CryptoRngError`] if a non-zero key cannot be minted.
///
/// **Security invariant**: Call ONLY inside client-side hydrated WASM `/welcome` Keyless
/// High-Assurance Mode — NEVER call this on the server to mint customer vault keys.
pub fn generate_nonzero_vault_key() -> Result<Zeroizing<[u8; 32]>, VaultKitError> {
    let mut key = Zeroizing::new([0u8; 32]);
    for _ in 0..4 {
        getrandom::getrandom(&mut key[..]).map_err(|e| {
            VaultKitError::crypto_rng_error(format!(
                "CSPRNG failure generating 256-bit vault key: {e}"
            ))
        })?;
        if !ct_eq_bytes(&*key, &[0u8; 32]) {
            return Ok(key);
        }
    }
    Err(VaultKitError::crypto_rng_error(
        "CSPRNG repeatedly returned an all-zero 256-bit vault key",
    ))
}
