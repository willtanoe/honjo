//! Signed self-update with hardcoded Ed25519 public key, SHA-256 verification, atomic swap,
//! agent.prev retention, and automatic rollback when the post-restart health check fails.

use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use crate::contracts::SelfUpdateManifest;
use crate::crypto::{
    canonical_json, release_public_key, sha256_hex, verify_canonical_signature_with_key,
};
use crate::time::parse_rfc3339_to_unix;

pub const AGENT_BINARY_NAME: &str = "honjo-agent";
pub const PREV_BINARY_NAME: &str = "agent.prev";
pub const PENDING_MARKER_NAME: &str = ".update-pending.json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateOutcome {
    Applied { version: String },
    RolledBack { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct PendingUpdate {
    version: String,
    previous_binary: String,
    current_binary: String,
    current_sha256: String,
    #[serde(default)]
    previous_sha256: Option<String>,
}

pub fn verify_manifest(
    manifest: &SelfUpdateManifest,
    expected_node_id: &str,
    now_unix: u64,
) -> Result<(), String> {
    if manifest.schema_version != "1.0.0" {
        return Err(String::from("unsupported self-update schema_version"));
    }
    if expected_node_id.trim().is_empty() {
        return Err(String::from("invalid expected_node_id"));
    }
    if manifest.node_id != expected_node_id {
        return Err(String::from("self-update manifest node_id mismatch"));
    }
    if !is_valid_version(&manifest.version) {
        return Err(String::from("invalid self-update version"));
    }
    if manifest.download_path != format!("/api/agent/updates/{}/download", manifest.version) {
        return Err(String::from(
            "self-update download_path does not match version",
        ));
    }
    if manifest.sha256.len() != 64 || !manifest.sha256.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(String::from("invalid self-update sha256"));
    }
    let issued = parse_rfc3339_to_unix(&manifest.issued_at)
        .map_err(|e| format!("invalid issued_at: {e}"))?;
    let expires = parse_rfc3339_to_unix(&manifest.expires_at)
        .map_err(|e| format!("invalid expires_at: {e}"))?;
    if expires < issued {
        return Err(String::from("self-update expires_at precedes issued_at"));
    }
    if now_unix > expires {
        return Err(String::from("self-update manifest expired"));
    }

    let mut unsigned = serde_json::to_value(manifest)
        .map_err(|e| format!("failed to serialize self-update manifest: {e}"))?;
    let signature = manifest.signature.clone();
    if let Some(obj) = unsigned.as_object_mut() {
        obj.remove("signature");
    }
    let payload = canonical_json(&unsigned)?;
    let key = release_public_key()?;
    verify_canonical_signature_with_key(&payload, &signature, &key)
}

/// Applies a verified update into `install_dir`, retaining `agent.prev` and rolling back if the
/// post-update health check fails.
pub fn apply_signed_update<F>(
    manifest: &SelfUpdateManifest,
    artifact: &[u8],
    current_version: &str,
    expected_node_id: &str,
    now_unix: u64,
    install_dir: &Path,
    health_check: F,
) -> Result<UpdateOutcome, String>
where
    F: Fn(&Path) -> bool,
{
    verify_manifest(manifest, expected_node_id, now_unix)?;
    if compare_versions(&manifest.version, current_version) <= 0 {
        return Err(format!(
            "self-update version {} is not newer than current {}",
            manifest.version, current_version
        ));
    }
    let artifact_sha = sha256_hex(artifact);
    if artifact_sha != manifest.sha256.to_ascii_lowercase() {
        return Err(String::from("self-update artifact sha256 mismatch"));
    }
    if artifact.is_empty() || artifact.len() > 64 * 1024 * 1024 {
        return Err(String::from("self-update artifact size out of bounds"));
    }

    fs::create_dir_all(install_dir).map_err(|e| format!("failed to create install dir: {e}"))?;
    let current_bin = install_dir.join(AGENT_BINARY_NAME);
    let prev_bin = install_dir.join(PREV_BINARY_NAME);
    let marker_path = install_dir.join(PENDING_MARKER_NAME);
    let tmp_bin = install_dir.join(format!(
        ".{AGENT_BINARY_NAME}.new-{}-{}",
        std::process::id(),
        now_unix
    ));

    write_executable(&tmp_bin, artifact)?;

    // Preserve the currently running binary before touching the live path.
    let mut previous_sha256: Option<String> = None;
    if current_bin.exists() {
        let old_bytes = fs::read(&current_bin)
            .map_err(|e| format!("failed to read current binary for checksum: {e}"))?;
        previous_sha256 = Some(sha256_hex(&old_bytes));
        let backup_tmp = install_dir.join(format!(
            ".{PREV_BINARY_NAME}.tmp-{}-{}",
            std::process::id(),
            now_unix
        ));
        let _ = fs::remove_file(&backup_tmp);
        fs::copy(&current_bin, &backup_tmp)
            .map_err(|e| format!("failed to copy current binary for rollback: {e}"))?;
        let _ = fs::remove_file(&prev_bin);
        fs::rename(&backup_tmp, &prev_bin)
            .map_err(|e| format!("failed to publish agent.prev: {e}"))?;
    }

    let pending = PendingUpdate {
        version: manifest.version.clone(),
        previous_binary: prev_bin.to_string_lossy().to_string(),
        current_binary: current_bin.to_string_lossy().to_string(),
        current_sha256: artifact_sha,
        previous_sha256,
    };
    let pending_bytes = serde_json::to_vec(&pending)
        .map_err(|e| format!("failed to serialize update marker: {e}"))?;
    // Write the marker before the swap so a crash immediately after rename still triggers rollback.
    write_restricted_file(&marker_path, &pending_bytes)
        .map_err(|e| format!("failed to write update marker: {e}"))?;

    if let Err(e) = fs::rename(&tmp_bin, &current_bin) {
        let _ = fs::remove_file(&tmp_bin);
        let _ = fs::remove_file(&marker_path);
        return Err(format!("atomic rename of updated binary failed: {e}"));
    }

    if health_check(&current_bin) {
        let _ = fs::remove_file(&marker_path);
        return Ok(UpdateOutcome::Applied {
            version: manifest.version.clone(),
        });
    }

    let reason = String::from("post-update health check failed");
    restore_previous_binary(&current_bin, &prev_bin)?;
    let _ = fs::remove_file(&marker_path);
    Ok(UpdateOutcome::RolledBack { reason })
}

/// Runs at startup: if a previous update left a pending marker, verify the marker paths stay
/// inside `install_dir`, check SHA-256 digests against the marker, and roll back to agent.prev
/// when the health check fails.
pub fn reconcile_pending_update<F>(
    install_dir: &Path,
    health_check: F,
) -> Result<UpdateOutcome, String>
where
    F: Fn(&Path) -> bool,
{
    let marker_path = install_dir.join(PENDING_MARKER_NAME);
    if !marker_path.is_file() {
        return Err(String::from("no pending update marker"));
    }
    let marker_meta = fs::symlink_metadata(&marker_path)
        .map_err(|e| format!("failed to stat update marker: {e}"))?;
    if marker_meta.file_type().is_symlink() {
        return Err(String::from("update marker must not be a symlink"));
    }
    let raw = fs::read(&marker_path).map_err(|e| format!("failed to read update marker: {e}"))?;
    let pending: PendingUpdate =
        serde_json::from_slice(&raw).map_err(|e| format!("invalid update marker: {e}"))?;

    let canonical_install_dir = fs::canonicalize(install_dir)
        .map_err(|e| format!("failed to canonicalize install_dir: {e}"))?;
    let current_bin = validate_marker_binary_path(
        &canonical_install_dir,
        &pending.current_binary,
        AGENT_BINARY_NAME,
        true,
    )?;
    let prev_bin = validate_marker_binary_path(
        &canonical_install_dir,
        &pending.previous_binary,
        PREV_BINARY_NAME,
        false,
    )?;

    if !is_valid_sha256_hex(&pending.current_sha256) {
        return Err(String::from("invalid current_sha256 in update marker"));
    }
    verify_file_sha256(&current_bin, &pending.current_sha256, "current binary")?;

    if health_check(&current_bin) {
        let _ = fs::remove_file(&marker_path);
        return Ok(UpdateOutcome::Applied {
            version: pending.version,
        });
    }

    if let Some(expected_prev_sha) = &pending.previous_sha256 {
        if !is_valid_sha256_hex(expected_prev_sha) {
            return Err(String::from("invalid previous_sha256 in update marker"));
        }
        verify_file_sha256(&prev_bin, expected_prev_sha, "agent.prev")?;
    }

    restore_previous_binary(&current_bin, &prev_bin)?;
    let _ = fs::remove_file(&marker_path);
    Ok(UpdateOutcome::RolledBack {
        reason: String::from("post-restart health check failed"),
    })
}

fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit())
}

fn verify_file_sha256(path: &Path, expected_hex: &str, label: &str) -> Result<(), String> {
    let bytes = fs::read(path).map_err(|e| format!("failed to read {label}: {e}"))?;
    let actual = sha256_hex(&bytes);
    if actual != expected_hex.to_ascii_lowercase() {
        return Err(format!("{label} sha256 mismatch against update marker"));
    }
    Ok(())
}

fn validate_marker_binary_path(
    canonical_install_dir: &Path,
    raw_path: &str,
    expected_name: &str,
    must_exist: bool,
) -> Result<PathBuf, String> {
    if raw_path.trim().is_empty() {
        return Err(format!("update marker missing path for {expected_name}"));
    }
    let candidate = Path::new(raw_path);
    if candidate
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "update marker path for {expected_name} must not contain '..'"
        ));
    }
    if candidate.file_name().and_then(|n| n.to_str()) != Some(expected_name) {
        return Err(format!(
            "update marker path for {expected_name} has unexpected filename"
        ));
    }

    let expected_path = canonical_install_dir.join(expected_name);
    if candidate.exists() || must_exist {
        let meta = fs::symlink_metadata(candidate)
            .map_err(|e| format!("failed to inspect {expected_name}: {e}"))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "update marker path for {expected_name} must not be a symlink"
            ));
        }
        let canonical_candidate = fs::canonicalize(candidate)
            .map_err(|e| format!("failed to canonicalize {expected_name}: {e}"))?;
        if canonical_candidate.parent() != Some(canonical_install_dir)
            || canonical_candidate != expected_path
        {
            return Err(format!(
                "update marker path for {expected_name} escapes install_dir"
            ));
        }
        return Ok(canonical_candidate);
    }

    let parent = candidate
        .parent()
        .ok_or_else(|| format!("update marker path for {expected_name} has no parent"))?;
    let canonical_parent = fs::canonicalize(parent)
        .map_err(|e| format!("failed to canonicalize parent for {expected_name}: {e}"))?;
    if canonical_parent != canonical_install_dir {
        return Err(format!(
            "update marker path for {expected_name} escapes install_dir"
        ));
    }
    Ok(expected_path)
}

fn write_restricted_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let _ = fs::remove_file(path);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("failed to create file: {e}"))?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(path);
        return Err(format!("failed to write file: {e}"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed to chmod marker file: {e}"))?;
    }
    Ok(())
}

fn restore_previous_binary(current_bin: &Path, prev_bin: &Path) -> Result<(), String> {
    if !prev_bin.is_file() {
        return Err(String::from("agent.prev missing; cannot roll back update"));
    }
    let failed_bin = current_bin.with_file_name(format!("agent.failed-{}", std::process::id()));
    let _ = fs::remove_file(&failed_bin);
    if current_bin.exists() {
        let _ = fs::rename(current_bin, &failed_bin);
    }
    if let Err(e) = fs::rename(prev_bin, current_bin) {
        // Try to put the failed binary back so the agent stays runnable.
        let _ = fs::rename(&failed_bin, current_bin);
        return Err(format!("failed to restore agent.prev: {e}"));
    }
    Ok(())
}

/// Spawns the candidate binary with the fixed `--health-check` flag (no shell).
pub fn run_health_check(binary: &Path) -> bool {
    Command::new(binary)
        .arg("--health-check")
        .status()
        .is_ok_and(|s| s.success())
}

fn write_executable(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("failed to create update temp binary: {e}"))?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(path);
        return Err(format!("failed to write update temp binary: {e}"));
    }
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("failed to chmod updated binary: {e}"))?;
    }
    Ok(())
}

pub fn is_valid_version(version: &str) -> bool {
    let parts: Vec<&str> = version.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.chars().all(|c| c.is_ascii_digit())
                && (p == &"0" || !p.starts_with('0'))
        })
}

pub fn compare_versions(a: &str, b: &str) -> i32 {
    let parse = |v: &str| -> [u64; 3] {
        let mut out = [0u64; 3];
        for (i, part) in v.split('.').take(3).enumerate() {
            out[i] = part.parse::<u64>().unwrap_or(0);
        }
        out
    };
    let pa = parse(a);
    let pb = parse(b);
    for i in 0..3 {
        if pa[i] != pb[i] {
            return if pa[i] < pb[i] { -1 } else { 1 };
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::decode_base64;
    use ed25519_dalek::{Signer, SigningKey};
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Test-only seed matching the compiled-in dev Hub public key above.
    const TEST_HUB_PRIVATE_SEED_B64: &str = "s5uzB15yeguWXpEw/AGWHTU+qQYBrkR+f+EFNMnZbvQ=";

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir =
            std::env::temp_dir().join(format!("honjo-update-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn base64_encode(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = u32::from(chunk[0]);
            let b1 = chunk.get(1).copied().map_or(0, u32::from);
            let b2 = chunk.get(2).copied().map_or(0, u32::from);
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    fn test_signing_key() -> SigningKey {
        let seed = decode_base64(TEST_HUB_PRIVATE_SEED_B64).expect("seed");
        let arr: [u8; 32] = seed.try_into().expect("32 bytes");
        SigningKey::from_bytes(&arr)
    }

    fn signed_manifest(version: &str, sha256: &str, now_unix: u64) -> SelfUpdateManifest {
        let key = test_signing_key();
        let mut manifest = SelfUpdateManifest {
            schema_version: String::from("1.0.0"),
            node_id: String::from("node-01"),
            version: String::from(version),
            sha256: String::from(sha256),
            download_path: format!("/api/agent/updates/{version}/download"),
            issued_at: crate::time::format_unix_for_test(now_unix),
            expires_at: crate::time::format_unix_for_test(now_unix + 900),
            signature: String::new(),
        };
        let mut unsigned = serde_json::to_value(&manifest).expect("json");
        if let Some(obj) = unsigned.as_object_mut() {
            obj.remove("signature");
        }
        let payload = canonical_json(&unsigned).expect("canonical");
        let sig = key.sign(&payload);
        manifest.signature = base64_encode(&sig.to_bytes());
        manifest
    }

    fn base_time() -> u64 {
        1_797_591_600
    }

    #[test]
    fn verifies_hub_signed_manifest_fixture_with_embedded_key() {
        let raw = r#"{"schema_version":"1.0.0","node_id":"node-01","version":"0.3.0","sha256":"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824","download_path":"/api/agent/updates/0.3.0/download","issued_at":"2026-12-18T11:00:00Z","expires_at":"2026-12-18T11:15:00Z","signature":"DRqXtO4EUPvLSmbcniqiF8ZlV2MNkLiJiIKsbXCcL9NTnMLYgcELAFDvWplsucJ4v8x51DbqDDv/wANtoPrTDA=="}"#;
        let manifest: SelfUpdateManifest = serde_json::from_str(raw).expect("manifest");
        assert!(verify_manifest(&manifest, "node-01", 1_797_591_600).is_ok());
        assert!(verify_manifest(&manifest, "node-02", 1_797_591_600).is_err());
        let mut tampered = manifest.clone();
        tampered.sha256 = "0".repeat(64);
        assert!(verify_manifest(&tampered, "node-01", 1_797_591_600).is_err());
    }

    #[test]
    fn applies_update_atomically_and_retains_agent_prev() {
        let dir = temp_dir("apply");
        let current = dir.join(AGENT_BINARY_NAME);
        fs::write(&current, b"old-binary").expect("write old");
        let new_bytes = b"new-binary-bytes";
        let manifest = signed_manifest("0.3.0", &sha256_hex(new_bytes), base_time());

        let outcome = apply_signed_update(
            &manifest,
            new_bytes,
            "0.2.0",
            "node-01",
            base_time(),
            &dir,
            |_| true,
        )
        .expect("apply");
        assert_eq!(
            outcome,
            UpdateOutcome::Applied {
                version: String::from("0.3.0")
            }
        );
        assert_eq!(fs::read(&current).expect("new"), new_bytes);
        assert_eq!(
            fs::read(dir.join(PREV_BINARY_NAME)).expect("prev"),
            b"old-binary"
        );
        assert!(!dir.join(PENDING_MARKER_NAME).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_bad_checksum_and_bad_signature() {
        let dir = temp_dir("reject");
        fs::write(dir.join(AGENT_BINARY_NAME), b"old").expect("old");
        let new_bytes = b"new-bytes";
        let manifest = signed_manifest("0.3.0", &sha256_hex(new_bytes), base_time());

        let err = apply_signed_update(
            &manifest,
            b"tampered",
            "0.2.0",
            "node-01",
            base_time(),
            &dir,
            |_| true,
        )
        .expect_err("checksum mismatch");
        assert!(err.contains("sha256"));

        let mut bad_sig = manifest.clone();
        bad_sig.signature = base64_encode(&[1u8; 64]);
        let err = apply_signed_update(
            &bad_sig,
            new_bytes,
            "0.2.0",
            "node-01",
            base_time(),
            &dir,
            |_| true,
        )
        .expect_err("signature mismatch");
        assert!(err.contains("signature"));
        assert_eq!(fs::read(dir.join(AGENT_BINARY_NAME)).expect("old"), b"old");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rolls_back_to_agent_prev_when_health_check_fails() {
        let dir = temp_dir("rollback");
        let current = dir.join(AGENT_BINARY_NAME);
        fs::write(&current, b"old-binary").expect("write old");
        let new_bytes = b"broken-binary";
        let manifest = signed_manifest("0.3.0", &sha256_hex(new_bytes), base_time());

        let outcome = apply_signed_update(
            &manifest,
            new_bytes,
            "0.2.0",
            "node-01",
            base_time(),
            &dir,
            |_| false,
        )
        .expect("apply");
        match outcome {
            UpdateOutcome::RolledBack { reason } => assert!(reason.contains("health")),
            other => panic!("expected rollback, got {other:?}"),
        }
        assert_eq!(fs::read(&current).expect("restored"), b"old-binary");
        assert!(!dir.join(PENDING_MARKER_NAME).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconcile_validates_marker_paths_and_checksums() {
        let dir = temp_dir("marker-validate");
        let outside = temp_dir("marker-outside");
        let current = dir.join(AGENT_BINARY_NAME);
        let prev = dir.join(PREV_BINARY_NAME);
        fs::write(&current, b"valid-new").expect("write current");
        fs::write(&prev, b"valid-old").expect("write prev");

        // 1) Reject '..' path traversal
        let traversal_marker = PendingUpdate {
            version: String::from("0.3.0"),
            previous_binary: prev.to_string_lossy().to_string(),
            current_binary: dir
                .join("..")
                .join(AGENT_BINARY_NAME)
                .to_string_lossy()
                .to_string(),
            current_sha256: sha256_hex(b"valid-new"),
            previous_sha256: Some(sha256_hex(b"valid-old")),
        };
        fs::write(
            dir.join(PENDING_MARKER_NAME),
            serde_json::to_vec(&traversal_marker).expect("json"),
        )
        .expect("marker");
        let err = reconcile_pending_update(&dir, |_| true).expect_err("must reject traversal");
        assert!(err.contains(".."));

        // 2) Reject path outside install_dir
        let outside_bin = outside.join(AGENT_BINARY_NAME);
        fs::write(&outside_bin, b"evil").expect("outside bin");
        let outside_marker = PendingUpdate {
            version: String::from("0.3.0"),
            previous_binary: prev.to_string_lossy().to_string(),
            current_binary: outside_bin.to_string_lossy().to_string(),
            current_sha256: sha256_hex(b"evil"),
            previous_sha256: Some(sha256_hex(b"valid-old")),
        };
        fs::write(
            dir.join(PENDING_MARKER_NAME),
            serde_json::to_vec(&outside_marker).expect("json"),
        )
        .expect("marker");
        let err = reconcile_pending_update(&dir, |_| true).expect_err("must reject outside path");
        assert!(err.contains("escapes install_dir"));

        // 3) Reject sha256 mismatch before running health_check
        let bad_sha_marker = PendingUpdate {
            version: String::from("0.3.0"),
            previous_binary: prev.to_string_lossy().to_string(),
            current_binary: current.to_string_lossy().to_string(),
            current_sha256: "0".repeat(64),
            previous_sha256: Some(sha256_hex(b"valid-old")),
        };
        fs::write(
            dir.join(PENDING_MARKER_NAME),
            serde_json::to_vec(&bad_sha_marker).expect("json"),
        )
        .expect("marker");
        let err = reconcile_pending_update(&dir, |_| panic!("health_check must not run"))
            .expect_err("must reject sha256 mismatch");
        assert!(err.contains("sha256 mismatch"));

        // 4) Valid marker inside install_dir passes checksum and applies
        let ok_marker = PendingUpdate {
            version: String::from("0.3.0"),
            previous_binary: prev.to_string_lossy().to_string(),
            current_binary: current.to_string_lossy().to_string(),
            current_sha256: sha256_hex(b"valid-new"),
            previous_sha256: Some(sha256_hex(b"valid-old")),
        };
        fs::write(
            dir.join(PENDING_MARKER_NAME),
            serde_json::to_vec(&ok_marker).expect("json"),
        )
        .expect("marker");
        let outcome = reconcile_pending_update(&dir, |_| true).expect("valid reconcile");
        assert_eq!(
            outcome,
            UpdateOutcome::Applied {
                version: String::from("0.3.0")
            }
        );

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn rejects_expired_manifest_and_older_version() {
        let dir = temp_dir("expired");
        let new_bytes = b"x";
        let manifest = signed_manifest("0.3.0", &sha256_hex(new_bytes), base_time());
        let err = apply_signed_update(
            &manifest,
            new_bytes,
            "0.2.0",
            "node-01",
            base_time() + 1000,
            &dir,
            |_| true,
        )
        .expect_err("expired");
        assert!(err.contains("expired"));

        let err = apply_signed_update(
            &manifest,
            new_bytes,
            "0.3.0",
            "node-01",
            base_time(),
            &dir,
            |_| true,
        )
        .expect_err("older");
        assert!(err.contains("not newer"));
        let _ = fs::remove_dir_all(&dir);
    }
}
