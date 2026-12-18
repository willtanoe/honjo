//! Ed25519 verification, SHA-256 helpers, base64 decoding, and canonical JSON for signed Hub artifacts.
//! Public keys are injected at compile time via `HONJO_JOB_PUBKEY` and `HONJO_RELEASE_PUBKEY`
//! (raw 32-byte Ed25519 keys, base64). Release builds refuse to compile without both keys.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

/// Development-only fallback used by debug/test builds that do not inject a key.
#[cfg(debug_assertions)]
const DEV_PUBLIC_KEY_B64: &str = "lNqxXqA9QrVzvQL1Ecr5qORyMkBMNTig4t1j4PEtcVM=";

#[cfg(all(not(debug_assertions), honjo_missing_job_pubkey))]
compile_error!("HONJO_JOB_PUBKEY must be set when building the agent in release mode");
#[cfg(all(not(debug_assertions), honjo_missing_release_pubkey))]
compile_error!("HONJO_RELEASE_PUBKEY must be set when building the agent in release mode");

#[cfg(debug_assertions)]
const JOB_PUBKEY_B64: &str = match option_env!("HONJO_JOB_PUBKEY") {
    Some(key) => key,
    None => DEV_PUBLIC_KEY_B64,
};
#[cfg(not(debug_assertions))]
const JOB_PUBKEY_B64: &str = match option_env!("HONJO_JOB_PUBKEY") {
    Some(key) => key,
    None => "",
};

#[cfg(debug_assertions)]
const RELEASE_PUBKEY_B64: &str = match option_env!("HONJO_RELEASE_PUBKEY") {
    Some(key) => key,
    None => DEV_PUBLIC_KEY_B64,
};
#[cfg(not(debug_assertions))]
const RELEASE_PUBKEY_B64: &str = match option_env!("HONJO_RELEASE_PUBKEY") {
    Some(key) => key,
    None => "",
};

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() || !trimmed.len().is_multiple_of(4) {
        return Err(String::from("invalid base64 length"));
    }
    let mut out = Vec::with_capacity(trimmed.len() / 4 * 3);
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c0 = b64_val(bytes[i])?;
        let c1 = b64_val(bytes[i + 1])?;
        let b2 = bytes[i + 2];
        let b3 = bytes[i + 3];
        let pad2 = b2 == b'=';
        let pad3 = b3 == b'=';
        if pad2 && !pad3 {
            return Err(String::from("invalid base64 padding"));
        }
        let v2 = if pad2 { 0 } else { b64_val(b2)? };
        let v3 = if pad3 { 0 } else { b64_val(b3)? };
        out.push((c0 << 2) | (c1 >> 4));
        if !pad2 {
            out.push((c1 << 4) | (v2 >> 2));
        }
        if !pad3 {
            out.push((v2 << 6) | v3);
        }
        i += 4;
    }
    Ok(out)
}

fn b64_val(byte: u8) -> Result<u8, String> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(String::from("invalid base64 character")),
    }
}

fn decode_public_key(key_b64: &str, label: &str) -> Result<VerifyingKey, String> {
    let raw = decode_base64(key_b64)?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| format!("{label} public key must be 32 bytes"))?;
    VerifyingKey::from_bytes(&arr).map_err(|e| format!("invalid {label} public key: {e}"))
}

/// Public key used to verify human-approved ExecutionBundle jobs (HONJO_JOB_PUBKEY).
pub fn job_public_key() -> Result<VerifyingKey, String> {
    decode_public_key(JOB_PUBKEY_B64, "job")
}

/// Public key used to verify self-update release manifests (HONJO_RELEASE_PUBKEY).
pub fn release_public_key() -> Result<VerifyingKey, String> {
    decode_public_key(RELEASE_PUBKEY_B64, "release")
}

/// Verifies a base64 Ed25519 signature over canonical JSON of the object minus `signature`.
pub fn verify_canonical_signature(
    unsigned_value: &serde_json::Value,
    signature_b64: &str,
) -> Result<(), String> {
    let payload = canonical_json(unsigned_value)?;
    verify_canonical_signature_with_key(&payload, signature_b64, &job_public_key()?)
}

pub fn verify_canonical_signature_with_key(
    payload: &[u8],
    signature_b64: &str,
    key: &VerifyingKey,
) -> Result<(), String> {
    let sig_bytes = decode_base64(signature_b64)?;
    if sig_bytes.len() != 64 {
        return Err(String::from("Ed25519 signature must be 64 bytes"));
    }
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| String::from("invalid signature length"))?;
    let signature = Signature::from_bytes(&sig_arr);
    key.verify(payload, &signature)
        .map_err(|_| String::from("Ed25519 signature verification failed"))
}

/// Deterministic lexicographical JSON (sorted object keys, no whitespace) matching Hub stableStringify.
pub fn canonical_json(value: &serde_json::Value) -> Result<Vec<u8>, String> {
    // serde_json::Map is backed by BTreeMap unless preserve_order is enabled, so keys serialize sorted.
    serde_json::to_vec(value).map_err(|e| format!("canonical JSON serialization failed: {e}"))
}

pub fn canonical_json_string(value: &serde_json::Value) -> Result<String, String> {
    serde_json::to_string(value).map_err(|e| format!("canonical JSON serialization failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_base64_and_hashes_sha256() {
        assert_eq!(decode_base64("aGVsbG8=").expect("b64"), b"hello");
        assert_eq!(
            sha256_hex(b"hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn canonical_json_sorts_nested_keys() {
        let value: serde_json::Value =
            serde_json::from_str(r#"{"b":1,"a":{"z":true,"c":"x"}}"#).expect("json");
        assert_eq!(
            canonical_json_string(&value).expect("canonical"),
            r#"{"a":{"c":"x","z":true},"b":1}"#
        );
    }

    #[test]
    fn embedded_job_and_release_public_keys_are_valid() {
        assert!(job_public_key().is_ok());
        assert!(release_public_key().is_ok());
    }
}
