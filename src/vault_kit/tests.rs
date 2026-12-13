use super::*;
use crate::vault_kit::bip39::{decode_bip39_24_words_raw, encode_bip39_24_words_raw};
use crate::vault_kit::qr::test_decoder::{decode_qr_matrix, decode_svg_path_qr};
use sha2::{Digest, Sha256};

fn sample_claim_kit() -> ParsedRecoveryKitV1 {
    ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: "https://s3.s3nomi.net".to_string(),
        tenant: "cus_CaseSensitiveSalt99".to_string(),
        bucket: "sn-a7k9m2p4q8r3t5v2".to_string(),
        access_key: "AKIAKEYLESSCLAIM0001".to_string(),
        secret_key: "SECRET_KEYLESS_CLAIM_0123456789ABCDEFGHI".to_string(),
        vault_key: Some([0x4Du8; 32]),
        path_mode: ProfilePathMode::Siv,
    }
}

fn sample_conn_kit() -> ParsedRecoveryKitV1 {
    ParsedRecoveryKitV1 {
        mode: KitMode::Conn,
        endpoint: "https://s3.s3nomi.net".to_string(),
        tenant: "cus_PassphraseSalt88".to_string(),
        bucket: "sn-b8l3n4p5q6r7t9v1".to_string(),
        access_key: "AKIACONNMODE00000002".to_string(),
        secret_key: "SECRET_CONN_MODE_0123456789ABCDEFGHIJKLM".to_string(),
        vault_key: None,
        path_mode: ProfilePathMode::Siv,
    }
}

fn sample_rotate_kit_empty_bucket() -> ParsedRecoveryKitV1 {
    ParsedRecoveryKitV1 {
        mode: KitMode::Rotate,
        endpoint: "https://s3.s3nomi.net".to_string(),
        tenant: "sn-a7k9m2p4q8r3t5v2".to_string(),
        bucket: String::new(),
        access_key: "AKIAROTATED000000003".to_string(),
        secret_key: "SECRET_ROTATED_MODE_0123456789ABCDEFGHIJ".to_string(),
        vault_key: None,
        path_mode: ProfilePathMode::Siv,
    }
}

#[test]
fn kit_codec_roundtrip_claim_conn_rotate_json_token_qr_and_rejections() {
    // 1. "claim" mode canonical JSON (`"v":1`, `"m":"claim"`, `"vk"`, `"pm":"siv"` / `"cleartext"`),
    //    `s3nomi-kit-v1:` token, and `s3nomi://claim/v1#` QR URI round-trip.
    for pm in [ProfilePathMode::Siv, ProfilePathMode::Cleartext] {
        let mut claim = sample_claim_kit();
        claim.path_mode = pm;
        let json_bytes = claim.to_canonical_json_bytes().expect("claim json");
        let json_str = std::str::from_utf8(&json_bytes).expect("utf8");
        assert!(json_str.starts_with(r#"{"v":1,"m":"claim","ep":"https://s3.s3nomi.net""#));
        assert!(json_str.contains(&format!(r#""pm":"{}""#, pm.as_wire_str())));
        assert!(json_str.contains(r#""vk":""#));
        assert_eq!(
            ParsedRecoveryKitV1::parse_bytes(&json_bytes).unwrap(),
            claim
        );

        let token = claim.to_setup_token().expect("setup token");
        assert!(token.starts_with(KIT_TOKEN_PREFIX_V1));
        assert_eq!(ParsedRecoveryKitV1::parse_str(&token).unwrap(), claim);

        let qr_uri = claim.to_claim_qr_uri().expect("qr uri");
        assert!(qr_uri.starts_with(KIT_QR_URI_PREFIX_V1));
        assert_eq!(
            ParsedRecoveryKitV1::parse_str(&format!("  {}  ", qr_uri.as_str())).unwrap(),
            claim
        );

        // 1-bit flip in decoded payload / CRC fails constant-time BLAKE3 CRC verification.
        let b64 = token.strip_prefix(KIT_TOKEN_PREFIX_V1).unwrap();
        let mut raw_framed = decode_base64url_nopad_bounded(b64, MAX_KIT_INPUT_BYTES).unwrap();
        let crc_idx = raw_framed.len() - 1;
        raw_framed[crc_idx] ^= 0x01;
        let tampered_b64 = encode_base64url_nopad(&raw_framed).unwrap();
        let tampered_tok = format!("{KIT_TOKEN_PREFIX_V1}{}", tampered_b64.as_str());
        assert_eq!(
            ParsedRecoveryKitV1::parse_str(&tampered_tok)
                .unwrap_err()
                .code,
            VaultKitErrorCode::InvalidChecksum
        );
    }

    // 2. "conn" mode omits "vk", defaults omitted "pm" to "siv".
    let conn = sample_conn_kit();
    let conn_json = conn.to_canonical_json_string().unwrap();
    assert!(!conn_json.contains(r#""vk""#));
    assert_eq!(ParsedRecoveryKitV1::parse_str(&conn_json).unwrap(), conn);

    let conn_no_pm = br#"{"v":1,"m":"conn","ep":"https://s3.s3nomi.net","tid":"alice-vault","bkt":"my-bkt","ak":"AK1","sk":"SK1"}"#;
    let parsed_conn = ParsedRecoveryKitV1::parse_bytes(conn_no_pm).unwrap();
    assert_eq!(parsed_conn.mode, KitMode::Conn);
    assert_eq!(parsed_conn.path_mode, ProfilePathMode::Siv);
    assert!(parsed_conn.vault_key.is_none());

    // 3. "rotate" mode omits "vk", serializes `"bkt":""` when empty (NEVER "your-existing-bucket").
    let rotate = sample_rotate_kit_empty_bucket();
    let rotate_json = rotate.to_canonical_json_string().unwrap();
    assert!(rotate_json.contains(r#""m":"rotate""#));
    assert!(rotate_json.contains(r#""bkt":""#));
    assert!(!rotate_json.contains(r#""vk""#));
    assert!(!rotate_json.contains("your-existing-bucket"));
    assert_eq!(
        ParsedRecoveryKitV1::parse_str(&rotate_json).unwrap(),
        rotate
    );

    // 4. Reject unknown fields (`#[serde(deny_unknown_fields)]`), wrong version, missing/zero vk,
    //    vk in conn/rotate, insecure non-loopback http://, SSRF endpoints, and control/bidi/ZW chars.
    let unknown_field = br#"{"v":1,"m":"conn","ep":"https://s3.s3nomi.net","tid":"alice","bkt":"b","ak":"a","sk":"s","extra":1}"#;
    assert_eq!(
        ParsedRecoveryKitV1::parse_bytes(unknown_field)
            .unwrap_err()
            .code,
        VaultKitErrorCode::MalformedInput
    );

    let bad_ver = br#"{"v":2,"m":"conn","ep":"https://s3.s3nomi.net","tid":"alice","bkt":"b","ak":"a","sk":"s"}"#;
    assert_eq!(
        ParsedRecoveryKitV1::parse_bytes(bad_ver).unwrap_err().code,
        VaultKitErrorCode::MalformedInput
    );

    let claim_no_vk = br#"{"v":1,"m":"claim","ep":"https://s3.s3nomi.net","tid":"alice","bkt":"b","ak":"a","sk":"s"}"#;
    assert_eq!(
        ParsedRecoveryKitV1::parse_bytes(claim_no_vk)
            .unwrap_err()
            .code,
        VaultKitErrorCode::MissingVaultKey
    );

    let zero_vk_b64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let claim_zero_vk = format!(
        r#"{{"v":1,"m":"claim","ep":"https://s3.s3nomi.net","tid":"alice","bkt":"b","ak":"a","sk":"s","vk":"{zero_vk_b64}"}}"#
    );
    assert_eq!(
        ParsedRecoveryKitV1::parse_str(&claim_zero_vk)
            .unwrap_err()
            .code,
        VaultKitErrorCode::MissingVaultKey
    );

    let conn_with_vk = br#"{"v":1,"m":"conn","ep":"https://s3.s3nomi.net","tid":"alice","bkt":"b","ak":"a","sk":"s","vk":"TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAA"}"#;
    assert!(ParsedRecoveryKitV1::parse_bytes(conn_with_vk).is_err());

    let rotate_with_vk = br#"{"v":1,"m":"rotate","ep":"https://s3.s3nomi.net","tid":"alice","bkt":"","ak":"a","sk":"s","vk":"TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAA"}"#;
    assert!(ParsedRecoveryKitV1::parse_bytes(rotate_with_vk).is_err());

    // Loopback HTTP allowed; non-loopback HTTP & SSRF metadata rejected.
    for ok_loopback in [
        "http://127.0.0.1:8080",
        "http://[::1]:8080",
        "http://localhost:9000",
    ] {
        let mut k = sample_conn_kit();
        k.endpoint = ok_loopback.to_string();
        assert!(k.validate().is_ok(), "loopback must pass: {ok_loopback}");
    }

    let insecure = br#"{"v":1,"m":"conn","ep":"http://s3.s3nomi.net","tid":"alice","bkt":"b","ak":"a","sk":"s"}"#;
    assert_eq!(
        ParsedRecoveryKitV1::parse_bytes(insecure).unwrap_err().code,
        VaultKitErrorCode::InsecureEndpoint
    );

    for ssrf in [
        "https://169.254.169.254",
        "https://100.100.100.200",
        "https://metadata.google.internal",
        "https://[::ffff:169.254.169.254]",
        "http://0177.0.0.1:8080",
        "http://2130706433:8080",
        "https://user:pass@s3.s3nomi.net",
        "https://s3.s3nomi.net/v1",
    ] {
        assert_eq!(
            ensure_endpoint_secure_transport(ssrf).unwrap_err().code,
            VaultKitErrorCode::InvalidEndpoint,
            "must reject SSRF/malformed endpoint: {ssrf}"
        );
    }

    // Control, bidi override, and zero-width spoof chars rejected in ak/sk/ep/tid/bkt.
    for bad_ak in ["AK\u{202e}1", "AK\u{200b}1", "AK\x071", "AK\n1"] {
        let payload = serde_json::json!({
            "v": 1,
            "m": "conn",
            "ep": "https://s3.s3nomi.net",
            "tid": "alice",
            "bkt": "bkt-1",
            "ak": bad_ak,
            "sk": "SK1",
        })
        .to_string();
        assert_eq!(
            ParsedRecoveryKitV1::parse_str(&payload).unwrap_err().code,
            VaultKitErrorCode::AuthFailed
        );
    }

    // Redacted Debug never prints ak, sk, or vk.
    let claim = sample_claim_kit();
    let dbg = format!("{claim:?}");
    assert!(!dbg.contains("AKIAKEYLESSCLAIM0001"));
    assert!(!dbg.contains("SECRET_KEYLESS_CLAIM"));
    assert!(!dbg.contains("4d4d"));
    assert!(dbg.contains("***REDACTED***"));
}

#[test]
fn single_path_qr_encoder_and_roundtrip_decoder_across_claim_conn_and_rotate() {
    for (label, kit) in [
        ("claim", sample_claim_kit()),
        ("conn", sample_conn_kit()),
        ("rotate", sample_rotate_kit_empty_bucket()),
    ] {
        let qr_uri = kit.to_claim_qr_uri().expect(label);
        let matrix = encode_qr_matrix(&qr_uri).expect(label);
        let decoded_matrix = decode_qr_matrix(&matrix).expect(label);
        assert_eq!(
            decoded_matrix.as_str(),
            qr_uri.as_str(),
            "{label} matrix mismatch"
        );
        assert_eq!(
            ParsedRecoveryKitV1::parse_str(&decoded_matrix).unwrap(),
            kit,
            "{label} matrix -> kit mismatch"
        );

        let svg =
            render_claim_qr_svg_shell(&qr_uri, "test-qr-svg", "test-qr-title", "S3nomi Pairing QR")
                .expect(label);
        assert!(svg.contains(r#"class="qr-svg""#));
        assert!(svg.contains(r#"role="img""#));
        assert!(svg.contains(r#"aria-labelledby="test-qr-title""#));
        assert!(svg.contains(r#"focusable="false""#));
        assert!(svg.contains(r#"<title id="test-qr-title">S3nomi Pairing QR</title>"#));
        assert_eq!(
            svg.matches("<path ").count(),
            1,
            "{label} must emit 1 <path>"
        );
        assert_eq!(
            svg.matches("<rect ").count(),
            1,
            "{label} must emit 1 quiet-zone <rect>"
        );
        assert!(svg.contains(r##"fill="#ffffff" aria-hidden="true""##));
        assert!(
            svg.contains(r##"fill="#000000" shape-rendering="crispEdges" aria-hidden="true""##)
        );

        let decoded_svg = decode_svg_path_qr(&svg).expect(label);
        assert_eq!(
            decoded_svg.as_str(),
            qr_uri.as_str(),
            "{label} svg mismatch"
        );
        assert_eq!(
            ParsedRecoveryKitV1::parse_str(&decoded_svg).unwrap(),
            kit,
            "{label} svg -> kit mismatch"
        );
    }

    // Alphanumeric mode round-trip (`0-9A-Z $%*+-./:`) also decodes cleanly.
    let alpha_uri = "S3NOMI://GUARDIAN/V1/ABCDEFGHIJKLMN0123456789-$%*+./:";
    let alpha_matrix = encode_qr_matrix(alpha_uri).unwrap();
    assert_eq!(decode_qr_matrix(&alpha_matrix).unwrap().as_str(), alpha_uri);
}

#[test]
fn bip39_english_wordlist_sha256_and_official_256bit_vectors() {
    assert_eq!(BIP39_ENGLISH_WORDS.len(), 2048);
    assert_eq!(BIP39_ENGLISH_WORDS[0], "abandon");
    assert_eq!(BIP39_ENGLISH_WORDS[2047], "zoo");
    for pair in BIP39_ENGLISH_WORDS.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    let joined = BIP39_ENGLISH_WORDS.join("\n") + "\n";
    let expected_sha256: [u8; 32] = [
        0x2f, 0x5e, 0xed, 0x53, 0xa4, 0x72, 0x7b, 0x4b, 0xf8, 0x88, 0x0d, 0x8f, 0x3f, 0x19, 0x9e,
        0xfc, 0x90, 0xe5, 0x85, 0x03, 0x64, 0x6d, 0x9f, 0xf8, 0xef, 0xf3, 0xa2, 0xed, 0x3b, 0x24,
        0xdb, 0xda,
    ];
    assert_eq!(
        Sha256::digest(joined.as_bytes()).as_slice(),
        &expected_sha256
    );

    // Raw 0x00..00 vector vs public API rejection
    let zeros_words = encode_bip39_24_words_raw(&[0x00u8; 32]);
    let zeros_phrase = zeros_words
        .iter()
        .map(|w| w.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        zeros_phrase,
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"
    );
    assert_eq!(
        *decode_bip39_24_words_raw(&zeros_phrase).unwrap(),
        [0x00u8; 32]
    );
    assert_eq!(
        encode_bip39_24_words(&[0x00u8; 32]).unwrap_err().code,
        VaultKitErrorCode::MissingVaultKey
    );
    assert_eq!(
        decode_bip39_24_words(&zeros_phrase).unwrap_err().code,
        VaultKitErrorCode::MissingVaultKey
    );

    // 0x00..01 non-zero vector round-trips cleanly
    let mut one_lsb = [0x00u8; 32];
    one_lsb[31] = 0x01;
    let one_words = encode_bip39_24_words(&one_lsb).unwrap();
    assert_eq!(one_words.len(), 24);
    let one_phrase = one_words
        .iter()
        .map(|w| w.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(*decode_bip39_24_words(&one_phrase).unwrap(), one_lsb);

    // Official 0x7f..7f, 0x80..80, 0xff..ff vectors
    let vec_7f = encode_bip39_24_words(&[0x7Fu8; 32]).unwrap();
    let phrase_7f = vec_7f
        .iter()
        .map(|w| w.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        phrase_7f,
        "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title"
    );
    assert_eq!(*decode_bip39_24_words(&phrase_7f).unwrap(), [0x7Fu8; 32]);

    let vec_80 = encode_bip39_24_words(&[0x80u8; 32]).unwrap();
    let phrase_80 = vec_80
        .iter()
        .map(|w| w.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        phrase_80,
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless"
    );
    assert_eq!(*decode_bip39_24_words(&phrase_80).unwrap(), [0x80u8; 32]);

    let vec_ff = encode_bip39_24_words(&[0xFFu8; 32]).unwrap();
    let phrase_ff = vec_ff
        .iter()
        .map(|w| w.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        phrase_ff,
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote"
    );
    assert_eq!(*decode_bip39_24_words(&phrase_ff).unwrap(), [0xFFu8; 32]);

    // 1-bit / checksum corruption rejected with InvalidChecksum
    let mut bad_csum: Vec<&str> = vec_7f.iter().map(|w| w.as_str()).collect();
    bad_csum[23] = "abandon";
    assert_eq!(
        decode_bip39_24_words(&bad_csum.join(" ")).unwrap_err().code,
        VaultKitErrorCode::InvalidChecksum
    );

    assert!(is_bip39_english_word("ABANDON"));
    assert!(is_bip39_english_word("Zebra"));
    assert!(!is_bip39_english_word("notabip39word"));
}

#[test]
fn generate_nonzero_vault_key_mints_distinct_nonzero_keys() {
    let k1 = generate_nonzero_vault_key().expect("vk1");
    let k2 = generate_nonzero_vault_key().expect("vk2");
    assert_ne!(*k1, [0u8; 32]);
    assert_ne!(*k2, [0u8; 32]);
    assert_ne!(*k1, *k2);
}
