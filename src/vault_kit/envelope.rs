//! Canonical `v = 1` `.s3nomi-kit` / `s3nomi-kit-v1:` token / `s3nomi://claim/v1#` QR URI codec (`6.7`).
//!
//! Byte-for-byte wire-compatible with `../s3nomi_app/rust/src/local_profile/kit_codec.rs`:
//! compact UTF-8 JSON protected by a 4-byte `blake3::hash(json)[..4]` CRC trailer verified
//! in constant time via `subtle::ConstantTimeEq`, strict `#[serde(deny_unknown_fields)]`,
//! redacted `Debug`, and deterministic `Zeroize` / `ZeroizeOnDrop` scrubbing.

use super::{VaultKitError, VaultKitErrorCode};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Canonical kit wire schema version.
pub const KIT_JSON_VERSION_V1: u8 = 1;

/// Compact setup-token prefix (`s3nomi-kit-v1:<base64url_nopad(json || blake3(json)[..4])>`).
pub const KIT_TOKEN_PREFIX_V1: &str = "s3nomi-kit-v1:";

/// Claim QR URI prefix (`s3nomi://claim/v1#<base64url_nopad(json || blake3(json)[..4])>`).
pub const KIT_QR_URI_PREFIX_V1: &str = "s3nomi://claim/v1#";

/// Bounded ceiling on `.s3nomi-kit` / token / QR URI inputs (`64 KiB`).
pub const MAX_KIT_INPUT_BYTES: usize = 64 * 1024;

const BASE64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Constant-time equality over equal-length byte slices using [`subtle::ConstantTimeEq`].
#[inline]
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Returns `true` for Unicode bidirectional formatting/override/isolate/mark codepoints.
#[inline]
pub fn is_unicode_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// Returns `true` for zero-width spoofing, invisible Unicode `Cf` format characters,
/// and Unicode Tag codepoints.
#[inline]
pub fn is_zero_width_spoof_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200D}'
            | '\u{2060}'..='\u{2064}'
            | '\u{206A}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

#[inline]
fn has_forbidden_cred_char(c: char) -> bool {
    c.is_control() || is_unicode_bidi_control(c) || is_zero_width_spoof_char(c)
}

#[inline]
fn decode_base64url_sextet(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn fallible_zeroizing_vec(cap: usize, label: &str) -> Result<Zeroizing<Vec<u8>>, VaultKitError> {
    let mut v = Vec::new();
    if cap > 0 && v.try_reserve_exact(cap).is_err() {
        return Err(VaultKitError::payload_too_large(format!(
            "Unable to reserve {cap} bytes for {label}"
        )));
    }
    Ok(Zeroizing::new(v))
}

/// Encodes arbitrary bytes into canonical RFC 4648 §5 `base64url` without `'='` padding inside
/// [`Zeroizing<String>`].
pub fn encode_base64url_nopad(bytes: &[u8]) -> Result<Zeroizing<String>, VaultKitError> {
    let out_len = (bytes.len().saturating_mul(4)).div_ceil(3);
    let mut out = fallible_zeroizing_vec(out_len, "base64url encode buffer")?;

    let mut idx = 0usize;
    while idx + 3 <= bytes.len() {
        let b0 = bytes[idx];
        let b1 = bytes[idx + 1];
        let b2 = bytes[idx + 2];
        out.push(BASE64URL_ALPHABET[(b0 >> 2) as usize]);
        out.push(BASE64URL_ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize]);
        out.push(BASE64URL_ALPHABET[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize]);
        out.push(BASE64URL_ALPHABET[(b2 & 0x3f) as usize]);
        idx += 3;
    }

    let rem = bytes.len() - idx;
    if rem == 1 {
        let b0 = bytes[idx];
        out.push(BASE64URL_ALPHABET[(b0 >> 2) as usize]);
        out.push(BASE64URL_ALPHABET[((b0 & 0x03) << 4) as usize]);
    } else if rem == 2 {
        let b0 = bytes[idx];
        let b1 = bytes[idx + 1];
        out.push(BASE64URL_ALPHABET[(b0 >> 2) as usize]);
        out.push(BASE64URL_ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize]);
        out.push(BASE64URL_ALPHABET[((b1 & 0x0f) << 2) as usize]);
    }

    let raw_vec = std::mem::take(&mut *out);
    let s = String::from_utf8(raw_vec)
        .map_err(|_| VaultKitError::malformed_input("base64url alphabet produced invalid UTF-8"))?;
    Ok(Zeroizing::new(s))
}

/// Strictly decodes canonical RFC 4648 §5 `base64url` (without `'='` padding, whitespace, or
/// non-zero trailing padding bits) up to `max_decoded_bytes` into [`Zeroizing<Vec<u8>>`].
pub fn decode_base64url_nopad_bounded(
    encoded: &str,
    max_decoded_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, VaultKitError> {
    let src = encoded.as_bytes();
    let rem = src.len() % 4;
    if rem == 1 {
        return Err(VaultKitError::malformed_input(
            "Malformed base64url token length",
        ));
    }
    let decoded_len = (src.len() / 4) * 3
        + match rem {
            0 => 0,
            2 => 1,
            3 => 2,
            _ => unreachable!(),
        };
    if decoded_len > max_decoded_bytes {
        return Err(VaultKitError::payload_too_large(format!(
            "Decoded base64url payload ({decoded_len} bytes) exceeds {max_decoded_bytes}-byte limit"
        )));
    }

    let mut out = fallible_zeroizing_vec(decoded_len, "base64url decode buffer")?;
    let full_quads = src.len() / 4;
    for q in 0..full_quads {
        let base = q * 4;
        let s0 = decode_base64url_sextet(src[base])
            .ok_or_else(|| VaultKitError::malformed_input("Invalid base64url character"))?;
        let s1 = decode_base64url_sextet(src[base + 1])
            .ok_or_else(|| VaultKitError::malformed_input("Invalid base64url character"))?;
        let s2 = decode_base64url_sextet(src[base + 2])
            .ok_or_else(|| VaultKitError::malformed_input("Invalid base64url character"))?;
        let s3 = decode_base64url_sextet(src[base + 3])
            .ok_or_else(|| VaultKitError::malformed_input("Invalid base64url character"))?;
        out.push((s0 << 2) | (s1 >> 4));
        out.push((s1 << 4) | (s2 >> 2));
        out.push((s2 << 6) | s3);
    }

    let tail = full_quads * 4;
    if rem == 2 {
        let s0 = decode_base64url_sextet(src[tail])
            .ok_or_else(|| VaultKitError::malformed_input("Invalid base64url character"))?;
        let s1 = decode_base64url_sextet(src[tail + 1])
            .ok_or_else(|| VaultKitError::malformed_input("Invalid base64url character"))?;
        if (s1 & 0x0f) != 0 {
            return Err(VaultKitError::malformed_input(
                "Non-canonical trailing bits in base64url token",
            ));
        }
        out.push((s0 << 2) | (s1 >> 4));
    } else if rem == 3 {
        let s0 = decode_base64url_sextet(src[tail])
            .ok_or_else(|| VaultKitError::malformed_input("Invalid base64url character"))?;
        let s1 = decode_base64url_sextet(src[tail + 1])
            .ok_or_else(|| VaultKitError::malformed_input("Invalid base64url character"))?;
        let s2 = decode_base64url_sextet(src[tail + 2])
            .ok_or_else(|| VaultKitError::malformed_input("Invalid base64url character"))?;
        if (s2 & 0x03) != 0 {
            return Err(VaultKitError::malformed_input(
                "Non-canonical trailing bits in base64url token",
            ));
        }
        out.push((s0 << 2) | (s1 >> 4));
        out.push((s1 << 4) | (s2 >> 2));
    }

    Ok(out)
}

/// Mode tag (`"m"`) inside a canonical `v = 1` kit payload.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KitMode {
    #[default]
    Claim,
    Conn,
    Rotate,
}

impl Zeroize for KitMode {
    fn zeroize(&mut self) {
        *self = Self::Claim;
    }
}

impl KitMode {
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Claim => "claim",
            Self::Conn => "conn",
            Self::Rotate => "rotate",
        }
    }

    pub fn from_wire_str(raw: &str) -> Result<Self, VaultKitError> {
        match raw {
            "claim" => Ok(Self::Claim),
            "conn" => Ok(Self::Conn),
            "rotate" => Ok(Self::Rotate),
            _ => Err(VaultKitError::malformed_input(
                "Invalid recovery kit mode (expected 'claim', 'conn', or 'rotate')",
            )),
        }
    }
}

/// Keyless object-key path obfuscation mode (`"pm"`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProfilePathMode {
    #[default]
    Siv,
    Cleartext,
}

impl Zeroize for ProfilePathMode {
    fn zeroize(&mut self) {
        *self = Self::Siv;
    }
}

impl ProfilePathMode {
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Siv => "siv",
            Self::Cleartext => "cleartext",
        }
    }

    pub fn from_wire_str(raw: &str) -> Result<Self, VaultKitError> {
        match raw {
            "siv" => Ok(Self::Siv),
            "cleartext" => Ok(Self::Cleartext),
            _ => Err(VaultKitError::malformed_input(
                "Invalid profile path mode (expected 'siv' or 'cleartext')",
            )),
        }
    }
}

fn extract_embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    if !v6.is_loopback() && !v6.is_unspecified() && v6.to_ipv4().is_some() {
        return v6.to_ipv4();
    }
    let segs = v6.segments();
    if segs[0..6] == [0, 0, 0, 0, 0xffff, 0] || segs[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        return Some(Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32)));
    }
    None
}

fn validate_endpoint_ipv4(v4: Ipv4Addr) -> Result<(), VaultKitError> {
    if v4.octets()[0] == 0 {
        return Err(VaultKitError::invalid_endpoint(format!(
            "Forbidden: Unspecified IPv4 address ({v4}) is rejected"
        )));
    }
    if v4.is_link_local() {
        return Err(VaultKitError::invalid_endpoint(format!(
            "Forbidden: Cloud metadata service or link-local IP ({v4}) is rejected"
        )));
    }
    if v4 == Ipv4Addr::new(100, 100, 100, 200) {
        return Err(VaultKitError::invalid_endpoint(
            "Forbidden: Cloud metadata service IP (100.100.100.200) is rejected",
        ));
    }
    if v4.is_multicast() || v4.is_broadcast() {
        return Err(VaultKitError::invalid_endpoint(format!(
            "Forbidden: Multicast or broadcast IPv4 address ({v4}) is rejected"
        )));
    }
    Ok(())
}

fn validate_endpoint_ipv6(v6: Ipv6Addr) -> Result<(), VaultKitError> {
    if v6.is_unspecified() {
        return Err(VaultKitError::invalid_endpoint(
            "Forbidden: Unspecified IPv6 address (::) is rejected",
        ));
    }
    if v6.is_multicast() {
        return Err(VaultKitError::invalid_endpoint(format!(
            "Forbidden: Multicast IPv6 address ({v6}) is rejected"
        )));
    }
    let segs = v6.segments();
    if (segs[0] & 0xffc0) == 0xfe80 {
        return Err(VaultKitError::invalid_endpoint(format!(
            "Forbidden: Link-local IPv6 address ({v6}) is rejected"
        )));
    }
    if segs[0] == 0xfd00 && segs[1] == 0x0ec2 {
        return Err(VaultKitError::invalid_endpoint(format!(
            "Forbidden: Cloud metadata service IPv6 address ({v6}) is rejected"
        )));
    }
    if let Some(v4) = extract_embedded_ipv4(v6) {
        validate_endpoint_ipv4(v4)?;
    }
    Ok(())
}

fn validate_endpoint_domain(domain: &str) -> Result<(), VaultKitError> {
    let clean = domain.trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        return Err(VaultKitError::invalid_endpoint(
            "Endpoint must include a host name or IP address",
        ));
    }
    if clean.starts_with('.')
        || clean.contains("..")
        || clean
            .split('.')
            .any(|lbl| lbl.is_empty() || lbl.starts_with('-') || lbl.ends_with('-'))
        || !clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Err(VaultKitError::invalid_endpoint(format!(
            "Invalid endpoint host name ({domain})"
        )));
    }
    if matches!(
        clean.as_str(),
        "metadata.google.internal"
            | "metadata.goog"
            | "metadata"
            | "instance-data"
            | "instance-data.ec2.internal"
            | "metadata.azure.internal"
    ) || clean.ends_with(".metadata.google.internal")
        || clean.ends_with(".metadata.goog")
        || clean.contains("169.254.169.254")
    {
        return Err(VaultKitError::invalid_endpoint(format!(
            "Forbidden: Cloud metadata service host ({domain}) is rejected"
        )));
    }
    Ok(())
}

fn is_noncanonical_numeric_host(host: &str) -> bool {
    if host.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    host.contains('.')
        && host.split('.').all(|seg| {
            !seg.is_empty()
                && (seg.bytes().all(|b| b.is_ascii_digit())
                    || ((seg.starts_with("0x") || seg.starts_with("0X"))
                        && seg.len() > 2
                        && seg[2..].bytes().all(|b| b.is_ascii_hexdigit())))
        })
}

/// Validates an S3nomi gateway endpoint URL against SSRF, cloud metadata IPs/hosts,
/// non-canonical IPv4 encodings, userinfo, and path/query/fragment injection, requiring
/// HTTPS or loopback HTTP/HTTPS transport.
pub fn ensure_endpoint_secure_transport(endpoint: &str) -> Result<(), VaultKitError> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        return Err(VaultKitError::invalid_endpoint("Endpoint cannot be empty"));
    }
    if trimmed.contains('\0') {
        return Err(VaultKitError::invalid_endpoint(
            "Forbidden: Endpoint contains null bytes",
        ));
    }
    if trimmed.chars().any(|c| {
        c.is_whitespace() || (c as u32) < 0x20 || c == '\x7f' || has_forbidden_cred_char(c)
    }) {
        return Err(VaultKitError::invalid_endpoint(
            "Endpoint cannot contain whitespace or control characters",
        ));
    }

    let (is_https, rest) = if trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        (true, &trimmed[8..])
    } else if trimmed
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        (false, &trimmed[7..])
    } else {
        return Err(VaultKitError::invalid_endpoint(
            "Endpoint must start with http:// or https://",
        ));
    };

    if rest.contains('?') {
        return Err(VaultKitError::invalid_endpoint(
            "Endpoint URL cannot contain a query string",
        ));
    }
    if rest.contains('#') {
        return Err(VaultKitError::invalid_endpoint(
            "Endpoint URL cannot contain a URL fragment",
        ));
    }
    if rest.contains('\\') {
        return Err(VaultKitError::invalid_endpoint(
            "Forbidden: Endpoint authority cannot contain backslashes",
        ));
    }

    let (authority, path_tail) = match rest.find('/') {
        Some(idx) => (&rest[..idx], Some(&rest[idx + 1..])),
        None => (rest, None),
    };
    if let Some(tail) = path_tail
        && !tail.is_empty()
    {
        return Err(VaultKitError::invalid_endpoint(
            "Endpoint URL cannot contain a path component",
        ));
    }
    if authority.is_empty() {
        return Err(VaultKitError::invalid_endpoint(
            "Endpoint must include a host name or IP address",
        ));
    }
    if authority.contains('@') {
        return Err(VaultKitError::invalid_endpoint(
            "Forbidden: Endpoint URL cannot contain userinfo credentials",
        ));
    }

    let is_loopback = if let Some(inner) = authority.strip_prefix('[') {
        let Some(end_bracket) = inner.find(']') else {
            return Err(VaultKitError::invalid_endpoint(
                "Malformed IPv6 bracketed authority in endpoint URL",
            ));
        };
        let v6_raw = &inner[..end_bracket];
        let after_bracket = &inner[end_bracket + 1..];
        if !after_bracket.is_empty() {
            let Some(port_s) = after_bracket.strip_prefix(':') else {
                return Err(VaultKitError::invalid_endpoint(
                    "Invalid port suffix after IPv6 address in endpoint URL",
                ));
            };
            if port_s.is_empty()
                || !port_s.bytes().all(|b| b.is_ascii_digit())
                || port_s.parse::<u16>().is_err()
            {
                return Err(VaultKitError::invalid_endpoint(
                    "Invalid port number in endpoint URL",
                ));
            }
        }
        let v6 = v6_raw.parse::<Ipv6Addr>().map_err(|e| {
            VaultKitError::invalid_endpoint(format!("Invalid IPv6 host in endpoint URL: {e}"))
        })?;
        validate_endpoint_ipv6(v6)?;
        IpAddr::V6(v6).is_loopback()
    } else {
        if authority.bytes().filter(|&b| b == b':').count() > 1 {
            return Err(VaultKitError::invalid_endpoint(
                "Invalid host/port syntax in endpoint URL",
            ));
        }
        let raw_host = match authority.split_once(':') {
            Some((h, port_s)) => {
                if port_s.is_empty()
                    || !port_s.bytes().all(|b| b.is_ascii_digit())
                    || port_s.parse::<u16>().is_err()
                {
                    return Err(VaultKitError::invalid_endpoint(
                        "Invalid port number in endpoint URL",
                    ));
                }
                h
            }
            None => authority,
        };
        if raw_host.is_empty() {
            return Err(VaultKitError::invalid_endpoint(
                "Endpoint must include a host name or IP address",
            ));
        }
        if let Ok(v4) = raw_host.parse::<Ipv4Addr>() {
            validate_endpoint_ipv4(v4)?;
            IpAddr::V4(v4).is_loopback()
        } else if is_noncanonical_numeric_host(raw_host) {
            return Err(VaultKitError::invalid_endpoint(format!(
                "Forbidden: Non-canonical IPv4 address encoding ({raw_host}) is rejected"
            )));
        } else {
            validate_endpoint_domain(raw_host)?;
            raw_host
                .trim_end_matches('.')
                .eq_ignore_ascii_case("localhost")
        }
    };

    if !is_https && !is_loopback {
        return Err(VaultKitError::insecure_endpoint(
            "Gateway endpoint is not secure (HTTPS or loopback required)",
        ));
    }
    Ok(())
}

/// Validates a bucket name against gateway rules (`1..=63` bytes, no whitespace/controls/path separators).
pub fn validate_bucket_name(name: &str) -> Result<(), VaultKitError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 63 {
        return Err(VaultKitError::invalid_bucket_name(
            "Bucket name must be between 1 and 63 bytes long",
        ));
    }
    if trimmed == "__batch__" || trimmed == "__system__" {
        return Err(VaultKitError::invalid_bucket_name(format!(
            "Bucket name '{trimmed}' is reserved by S3nomi"
        )));
    }
    if trimmed == "." || trimmed.contains("..") {
        return Err(VaultKitError::invalid_bucket_name(
            "Bucket name cannot be '.' or contain '..'",
        ));
    }
    if trimmed.contains('\0') || trimmed.contains('/') || trimmed.contains('\\') {
        return Err(VaultKitError::invalid_bucket_name(
            "Bucket name cannot contain path separators or null bytes",
        ));
    }
    if name.chars().any(has_forbidden_cred_char)
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(VaultKitError::invalid_bucket_name(
            "Bucket name cannot contain whitespace or control characters",
        ));
    }
    Ok(())
}

/// Validates a tenant identifier (`1..=63` ASCII `[A-Za-z0-9._-]`, not starting with `'-'`).
pub fn validate_tenant_name(name: &str) -> Result<(), VaultKitError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 63 {
        return Err(VaultKitError::invalid_tenant_name(
            "Tenant name must be between 1 and 63 bytes long",
        ));
    }
    if trimmed == "__batch__" || trimmed == "__system__" || trimmed == "__autonomi_batch__" {
        return Err(VaultKitError::invalid_tenant_name(format!(
            "Tenant name '{trimmed}' is reserved by S3nomi"
        )));
    }
    if trimmed == "." || trimmed.contains("..") {
        return Err(VaultKitError::invalid_tenant_name(
            "Tenant name cannot be '.' or contain '..'",
        ));
    }
    if trimmed.starts_with('-') {
        return Err(VaultKitError::invalid_tenant_name(
            "Tenant name cannot start with a hyphen",
        ));
    }
    if name.chars().any(has_forbidden_cred_char)
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(VaultKitError::invalid_tenant_name(
            "Tenant name may only contain ASCII alphanumeric characters, hyphens, underscores, or dots",
        ));
    }
    Ok(())
}

fn validate_s3_credential_pair(access_key: &str, secret_key: &str) -> Result<(), VaultKitError> {
    if access_key.trim().is_empty()
        || access_key.chars().any(has_forbidden_cred_char)
        || secret_key.trim().is_empty()
        || secret_key.chars().any(has_forbidden_cred_char)
    {
        return Err(VaultKitError::auth_failed(
            "S3 access_key and secret_key must be non-empty without control, bidi, or zero-width characters",
        ));
    }
    Ok(())
}

fn decode_base64url_32_nonzero(
    raw: &str,
    label: &str,
) -> Result<Zeroizing<[u8; 32]>, VaultKitError> {
    let trimmed = raw.trim();
    if trimmed.len() != 43 {
        return Err(VaultKitError::missing_vault_key(format!(
            "{label} must be a 43-character base64url_nopad 32-byte key"
        )));
    }
    let decoded = decode_base64url_nopad_bounded(trimmed, 32).map_err(|_| {
        VaultKitError::missing_vault_key(format!("Malformed base64url encoding in {label}"))
    })?;
    if decoded.len() != 32 {
        return Err(VaultKitError::missing_vault_key(format!(
            "Decoded {label} must be exactly 32 bytes"
        )));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&decoded);
    if ct_eq_bytes(&*key, &[0u8; 32]) {
        return Err(VaultKitError::missing_vault_key(format!(
            "All-zero {label} is rejected"
        )));
    }
    Ok(key)
}

/// Decoded and validated `v = 1` recovery / connection / rotation kit (`6.7`, matching `s3nomi_app`).
#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ParsedRecoveryKitV1 {
    pub mode: KitMode,
    pub endpoint: String,
    pub tenant: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
    pub vault_key: Option<[u8; 32]>,
    pub path_mode: ProfilePathMode,
}

impl fmt::Debug for ParsedRecoveryKitV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedRecoveryKitV1")
            .field("mode", &self.mode)
            .field("endpoint", &self.endpoint)
            .field("tenant", &self.tenant)
            .field("bucket", &self.bucket)
            .field("access_key", &"***REDACTED***")
            .field("secret_key", &"***REDACTED***")
            .field(
                "vault_key",
                &self.vault_key.as_ref().map(|_| "***REDACTED***"),
            )
            .field("path_mode", &self.path_mode)
            .finish()
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct KitWireJsonV1 {
    v: u8,
    m: String,
    ep: String,
    tid: String,
    #[serde(default)]
    bkt: String,
    ak: String,
    sk: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vk: Option<String>,
    #[serde(default = "default_pm_wire")]
    pm: String,
}

fn default_pm_wire() -> String {
    ProfilePathMode::Siv.as_wire_str().to_string()
}

fn strip_ascii_prefix_ci<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    let head = input.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        Some(&input[prefix.len()..])
    } else {
        None
    }
}

impl ParsedRecoveryKitV1 {
    /// Validates all kit fields against strict transport, tenant, bucket, credential, and mode invariants.
    pub fn validate(&self) -> Result<(), VaultKitError> {
        if self.endpoint.trim() != self.endpoint
            || self.endpoint.chars().any(has_forbidden_cred_char)
        {
            return Err(VaultKitError::invalid_endpoint(
                "Endpoint cannot have leading/trailing whitespace or control characters",
            ));
        }
        ensure_endpoint_secure_transport(&self.endpoint)?;

        if self.tenant.trim() != self.tenant {
            return Err(VaultKitError::invalid_tenant_name(
                "Tenant ID cannot have leading or trailing whitespace",
            ));
        }
        validate_tenant_name(&self.tenant)?;

        match self.mode {
            KitMode::Claim | KitMode::Conn => {
                if self.bucket.trim() != self.bucket {
                    return Err(VaultKitError::invalid_bucket_name(
                        "Bucket name cannot have leading or trailing whitespace",
                    ));
                }
                validate_bucket_name(&self.bucket)?;
            }
            KitMode::Rotate => {
                if !self.bucket.is_empty() {
                    if self.bucket.trim() != self.bucket {
                        return Err(VaultKitError::invalid_bucket_name(
                            "Bucket name cannot have leading or trailing whitespace",
                        ));
                    }
                    validate_bucket_name(&self.bucket)?;
                }
            }
        }

        validate_s3_credential_pair(&self.access_key, &self.secret_key)?;

        match self.mode {
            KitMode::Claim => {
                let Some(ref vk) = self.vault_key else {
                    return Err(VaultKitError::missing_vault_key(
                        "Claim kit must include a non-zero 32-byte vault key 'vk'",
                    ));
                };
                if ct_eq_bytes(vk, &[0u8; 32]) {
                    return Err(VaultKitError::missing_vault_key(
                        "All-zero vault key 'vk' is rejected",
                    ));
                }
            }
            KitMode::Conn | KitMode::Rotate => {
                if self.vault_key.is_some() {
                    return Err(VaultKitError::malformed_input(format!(
                        "Kit mode '{}' must omit vault key 'vk'",
                        self.mode.as_wire_str()
                    )));
                }
            }
        }

        Ok(())
    }

    /// Serializes this kit into canonical compact UTF-8 JSON inside [`Zeroizing<Vec<u8>>`].
    pub fn to_canonical_json_bytes(&self) -> Result<Zeroizing<Vec<u8>>, VaultKitError> {
        self.validate()?;
        let vk = match self.vault_key {
            Some(ref key) => Some(encode_base64url_nopad(key)?.to_string()),
            None => None,
        };
        let wire = KitWireJsonV1 {
            v: KIT_JSON_VERSION_V1,
            m: self.mode.as_wire_str().to_string(),
            ep: self.endpoint.clone(),
            tid: self.tenant.clone(),
            bkt: self.bucket.clone(),
            ak: self.access_key.clone(),
            sk: self.secret_key.clone(),
            vk,
            pm: self.path_mode.as_wire_str().to_string(),
        };
        let bytes = Zeroizing::new(serde_json::to_vec(&wire).map_err(|e| {
            VaultKitError::malformed_input(format!("Failed serializing recovery kit JSON: {e}"))
        })?);
        Ok(bytes)
    }

    /// Serializes this kit into canonical compact UTF-8 JSON inside [`Zeroizing<String>`].
    pub fn to_canonical_json_string(&self) -> Result<Zeroizing<String>, VaultKitError> {
        let mut bytes = self.to_canonical_json_bytes()?;
        let raw_vec = std::mem::take(&mut *bytes);
        let s = String::from_utf8(raw_vec).map_err(|_| {
            VaultKitError::malformed_input("Serialized recovery kit JSON is not valid UTF-8")
        })?;
        Ok(Zeroizing::new(s))
    }

    fn to_checksummed_b64u_payload(&self) -> Result<Zeroizing<String>, VaultKitError> {
        let json_bytes = self.to_canonical_json_bytes()?;
        let hash = blake3::hash(&json_bytes);
        let mut framed = Zeroizing::new(Vec::with_capacity(json_bytes.len() + 4));
        framed.extend_from_slice(&json_bytes);
        framed.extend_from_slice(&hash.as_bytes()[..4]);
        encode_base64url_nopad(&framed)
    }

    /// Emits `s3nomi-kit-v1:<base64url_nopad(json || blake3(json)[..4])>`.
    pub fn to_setup_token(&self) -> Result<Zeroizing<String>, VaultKitError> {
        let payload = self.to_checksummed_b64u_payload()?;
        let mut out = Zeroizing::new(String::with_capacity(
            KIT_TOKEN_PREFIX_V1.len() + payload.len(),
        ));
        out.push_str(KIT_TOKEN_PREFIX_V1);
        out.push_str(&payload);
        Ok(out)
    }

    /// Emits `s3nomi://claim/v1#<base64url_nopad(json || blake3(json)[..4])>`.
    pub fn to_claim_qr_uri(&self) -> Result<Zeroizing<String>, VaultKitError> {
        let payload = self.to_checksummed_b64u_payload()?;
        let mut out = Zeroizing::new(String::with_capacity(
            KIT_QR_URI_PREFIX_V1.len() + payload.len(),
        ));
        out.push_str(KIT_QR_URI_PREFIX_V1);
        out.push_str(&payload);
        Ok(out)
    }

    /// Parses and validates canonical kit JSON bytes (`#[serde(deny_unknown_fields)]`).
    pub fn from_canonical_json_bytes(raw: &[u8]) -> Result<Self, VaultKitError> {
        if raw.len() > MAX_KIT_INPUT_BYTES {
            return Err(VaultKitError::payload_too_large(format!(
                "Recovery kit JSON ({} bytes) exceeds {MAX_KIT_INPUT_BYTES}-byte limit",
                raw.len()
            )));
        }
        let mut parsed: KitWireJsonV1 = serde_json::from_slice(raw).map_err(|_| {
            VaultKitError::malformed_input(
                "Recovery kit JSON is malformed or contains unknown fields",
            )
        })?;
        if parsed.v != KIT_JSON_VERSION_V1 {
            return Err(VaultKitError::malformed_input(format!(
                "Unsupported recovery kit version {} (expected {KIT_JSON_VERSION_V1})",
                parsed.v
            )));
        }
        let mode = KitMode::from_wire_str(&parsed.m)?;
        let path_mode = ProfilePathMode::from_wire_str(&parsed.pm)?;

        let vault_key = match (mode, parsed.vk.as_deref()) {
            (KitMode::Claim, Some(raw_vk)) => {
                Some(*decode_base64url_32_nonzero(raw_vk, "recovery kit 'vk'")?)
            }
            (KitMode::Claim, None) => {
                return Err(VaultKitError::missing_vault_key(
                    "Claim kit is missing required 'vk' field",
                ));
            }
            (KitMode::Conn | KitMode::Rotate, Some(_)) => {
                return Err(VaultKitError::new(
                    VaultKitErrorCode::MalformedInput,
                    format!("Kit mode '{}' forbids 'vk' field", mode.as_wire_str()),
                ));
            }
            (KitMode::Conn | KitMode::Rotate, None) => None,
        };

        let kit = Self {
            mode,
            endpoint: std::mem::take(&mut parsed.ep),
            tenant: std::mem::take(&mut parsed.tid),
            bucket: std::mem::take(&mut parsed.bkt),
            access_key: std::mem::take(&mut parsed.ak),
            secret_key: std::mem::take(&mut parsed.sk),
            vault_key,
            path_mode,
        };
        kit.validate()?;
        Ok(kit)
    }

    /// Parses raw `.s3nomi-kit` JSON, `s3nomi-kit-v1:...` setup token, or `s3nomi://claim/v1#...` QR URI bytes.
    pub fn parse_bytes(raw: &[u8]) -> Result<Self, VaultKitError> {
        if raw.len() > MAX_KIT_INPUT_BYTES {
            return Err(VaultKitError::payload_too_large(format!(
                "Recovery kit input ({} bytes) exceeds {MAX_KIT_INPUT_BYTES}-byte limit",
                raw.len()
            )));
        }
        let as_str = std::str::from_utf8(raw).map_err(|_| {
            VaultKitError::malformed_input("Recovery kit or token input must be valid UTF-8")
        })?;
        Self::parse_str(as_str)
    }

    /// Parses raw `.s3nomi-kit` JSON, `s3nomi-kit-v1:...` setup token, or `s3nomi://claim/v1#...` QR URI text.
    pub fn parse_str(raw: &str) -> Result<Self, VaultKitError> {
        if raw.len() > MAX_KIT_INPUT_BYTES {
            return Err(VaultKitError::payload_too_large(format!(
                "Recovery kit input ({} bytes) exceeds {MAX_KIT_INPUT_BYTES}-byte limit",
                raw.len()
            )));
        }
        let trimmed = raw.trim().trim_start_matches('\u{FEFF}').trim();
        if trimmed.is_empty() {
            return Err(VaultKitError::malformed_input(
                "Recovery kit or setup token input cannot be empty",
            ));
        }
        if trimmed.starts_with('{') {
            return Self::from_canonical_json_bytes(trimmed.as_bytes());
        }

        let b64_payload = strip_ascii_prefix_ci(trimmed, KIT_TOKEN_PREFIX_V1)
            .or_else(|| strip_ascii_prefix_ci(trimmed, KIT_QR_URI_PREFIX_V1))
            .ok_or_else(|| {
                VaultKitError::malformed_input(
                    "Unrecognized recovery kit format (expected JSON, 's3nomi-kit-v1:', or 's3nomi://claim/v1#')",
                )
            })?;

        if b64_payload.is_empty() || b64_payload.chars().any(char::is_whitespace) {
            return Err(VaultKitError::malformed_input(
                "Malformed recovery setup token payload",
            ));
        }

        let decoded = decode_base64url_nopad_bounded(b64_payload, MAX_KIT_INPUT_BYTES)?;
        if decoded.len() < 6 {
            return Err(VaultKitError::malformed_input(
                "Truncated recovery token (missing JSON payload or 4-byte checksum)",
            ));
        }
        let split_at = decoded.len() - 4;
        let json_bytes = &decoded[..split_at];
        let tag4 = &decoded[split_at..];
        let expected_hash = blake3::hash(json_bytes);
        if !ct_eq_bytes(tag4, &expected_hash.as_bytes()[..4]) {
            return Err(VaultKitError::invalid_checksum(
                "Recovery token checksum verification failed (corrupted or truncated token)",
            ));
        }
        Self::from_canonical_json_bytes(json_bytes)
    }
}
