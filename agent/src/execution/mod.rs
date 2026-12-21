//! Executes Hub-approved, Ed25519-signed ExecutionBundles without shell or arbitrary commands.
//! Re-verifies signature, TTL, and precondition digest immediately before any state mutation.

pub mod state;

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use ed25519_dalek::VerifyingKey;
use reqwest::redirect::Policy as RedirectPolicy;
use reqwest::Client;

use crate::contracts::{ExecutionBundle, ExecutionPostCheck, ExecutionResult, SCHEMA_VERSION};
use crate::crypto::{
    canonical_json, job_public_key, sha256_hex, verify_canonical_signature_with_key,
};
use crate::diagnostics::path_guard;
use crate::time::{now_rfc3339, parse_rfc3339_to_unix};

pub const VAULT_ROOT_REL: &str = "var/lib/agent-vault";
const ALLOWED_SERVICES: &[&str] = &["nginx", "lsws", "apache2", "php-fpm"];
const PKG_NAME_MAX_LEN: usize = 128;

/// Hardcoded system operations behind the ExecutionAction allowlist.
/// No shell is ever invoked; every binary path and argument list is fixed.
pub trait SystemOps: Send + Sync {
    fn patch_packages(&self, manager: &str, packages: &[String]) -> Result<(), String>;
    fn rollback_packages(&self, manager: &str, prior: &[(String, String)]) -> Result<(), String>;
    fn reload_service(&self, service: &str) -> Result<(), String>;
    fn restart_service(&self, service: &str) -> Result<(), String> {
        self.reload_service(service)
    }
    fn service_active(&self, service: &str) -> Result<bool, String>;
}

pub struct RealSystemOps;

impl SystemOps for RealSystemOps {
    fn patch_packages(&self, manager: &str, packages: &[String]) -> Result<(), String> {
        if packages.is_empty() || packages.iter().any(|p| !is_valid_package_name(p)) {
            return Err(String::from("refusing to patch invalid package names"));
        }
        match manager {
            "dpkg" => run_fixed(
                "/usr/bin/apt-get",
                &[
                    "-y",
                    "--no-install-recommends",
                    "install",
                    "--only-upgrade",
                    "--",
                ],
                packages,
                &[("DEBIAN_FRONTEND", "noninteractive")],
            ),
            "apk" => run_fixed(
                "/sbin/apk",
                &["add", "--upgrade", "--no-cache", "--"],
                packages,
                &[],
            ),
            "rpm" => run_fixed("/usr/bin/dnf", &["-y", "upgrade"], packages, &[]),
            other => Err(format!("unsupported package manager '{other}'")),
        }
    }

    fn rollback_packages(&self, manager: &str, prior: &[(String, String)]) -> Result<(), String> {
        let specs: Vec<String> = prior
            .iter()
            .map(|(name, version)| format!("{name}={version}"))
            .collect();
        if specs.is_empty()
            || prior
                .iter()
                .any(|(n, v)| !is_valid_package_name(n) || !is_valid_package_version(v))
        {
            return Err(String::from(
                "refusing to roll back invalid package versions",
            ));
        }
        match manager {
            "dpkg" => run_fixed(
                "/usr/bin/apt-get",
                &[
                    "-y",
                    "--no-install-recommends",
                    "--allow-downgrades",
                    "install",
                    "--",
                ],
                &specs,
                &[("DEBIAN_FRONTEND", "noninteractive")],
            ),
            "apk" => run_fixed("/sbin/apk", &["add", "--no-cache", "--"], &specs, &[]),
            "rpm" => run_fixed("/usr/bin/dnf", &["-y", "downgrade"], &specs, &[]),
            other => Err(format!("unsupported package manager '{other}'")),
        }
    }

    fn reload_service(&self, service: &str) -> Result<(), String> {
        if !ALLOWED_SERVICES.contains(&service) {
            return Err(format!("service '{service}' is not allowlisted"));
        }
        run_fixed("/usr/bin/systemctl", &["reload", service], &[], &[])
    }

    fn restart_service(&self, service: &str) -> Result<(), String> {
        if !ALLOWED_SERVICES.contains(&service) {
            return Err(format!("service '{service}' is not allowlisted"));
        }
        run_fixed("/usr/bin/systemctl", &["restart", service], &[], &[])
    }

    fn service_active(&self, service: &str) -> Result<bool, String> {
        if !ALLOWED_SERVICES.contains(&service) {
            return Err(format!("service '{service}' is not allowlisted"));
        }
        let status = Command::new("/usr/bin/systemctl")
            .args(["is-active", "--quiet", service])
            .status()
            .map_err(|e| format!("failed to invoke systemctl: {e}"))?;
        Ok(status.success())
    }
}

fn run_fixed(
    binary: &str,
    fixed_args: &[&str],
    extra_args: &[String],
    env: &[(&str, &str)],
) -> Result<(), String> {
    let mut command = Command::new(binary);
    command.args(fixed_args);
    for arg in extra_args {
        command.arg(arg);
    }
    for (key, value) in env {
        command.env(key, value);
    }
    let output = command
        .output()
        .map_err(|e| format!("failed to invoke {binary}: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let trimmed = stderr.trim();
        return Err(format!(
            "{binary} exited with status {}: {}",
            output.status, trimmed
        ));
    }
    Ok(())
}

/// Production entry point: verifies with the compiled-in Hub key and executes with fixed-argv system ops.
pub async fn execute_execution_bundle(
    fs_root: &Path,
    bundle: &ExecutionBundle,
    now_unix: u64,
    expected_node_id: &str,
) -> ExecutionResult {
    let key = match job_public_key() {
        Ok(k) => k,
        Err(reason) => {
            return build_result(bundle, "aborted_drift", reason, "0".repeat(64), false, None);
        }
    };
    execute_execution_bundle_with_key(
        fs_root,
        bundle,
        now_unix,
        expected_node_id,
        &key,
        &RealSystemOps,
    )
    .await
}

pub async fn execute_execution_bundle_with_key(
    fs_root: &Path,
    bundle: &ExecutionBundle,
    now_unix: u64,
    expected_node_id: &str,
    key: &VerifyingKey,
    ops: &dyn SystemOps,
) -> ExecutionResult {
    let verification =
        verify_bundle_signature_and_ttl(bundle, fs_root, now_unix, expected_node_id, key);
    if let Err(reason) = verification {
        let status = if reason.starts_with("invalid ") || reason.starts_with("unsupported") {
            "failed"
        } else {
            "aborted_drift"
        };
        return build_result(bundle, status, reason, "0".repeat(64), false, None);
    }

    let observed = match state::observe_precondition_digest(fs_root, bundle) {
        Ok(digest) => digest,
        Err(reason) => {
            return build_result(
                bundle,
                "aborted_drift",
                format!("precondition state unavailable: {reason}"),
                "0".repeat(64),
                false,
                None,
            );
        }
    };

    if !observed.eq_ignore_ascii_case(&bundle.precondition_digest) {
        return build_result(
            bundle,
            "aborted_drift",
            format!(
                "precondition_digest drift: expected {}, observed {}",
                bundle.precondition_digest, observed
            ),
            observed,
            false,
            None,
        );
    }

    match bundle.action_type.as_str() {
        "quarantine_file" => execute_quarantine(fs_root, bundle, &observed).await,
        "restore_vault" => execute_restore(fs_root, bundle, &observed).await,
        "patch_pkg" => execute_patch_pkg(fs_root, bundle, &observed, ops).await,
        "reload_svc" => execute_reload_svc(fs_root, bundle, &observed, ops).await,
        other => build_result(
            bundle,
            "failed",
            format!("action_type '{other}' is not in ExecutionAction allowlist"),
            observed,
            false,
            None,
        ),
    }
}

fn verify_bundle_signature_and_ttl(
    bundle: &ExecutionBundle,
    fs_root: &Path,
    now_unix: u64,
    expected_node_id: &str,
    key: &VerifyingKey,
) -> Result<(), String> {
    if bundle.schema_version != SCHEMA_VERSION {
        return Err(String::from("unsupported schema_version"));
    }
    if bundle.status != "approved" {
        return Err(format!("bundle status '{}' is not approved", bundle.status));
    }
    if !is_valid_uuid(&bundle.job_id) {
        return Err(String::from("invalid job_id"));
    }
    if bundle.node_id.is_empty() || bundle.node_id.len() > 128 {
        return Err(String::from("invalid node_id"));
    }
    if expected_node_id.trim().is_empty() {
        return Err(String::from("invalid expected_node_id"));
    }
    if !expected_node_id.eq_ignore_ascii_case(&bundle.node_id) {
        return Err(format!(
            "node_id mismatch: bundle targets '{}', agent is '{expected_node_id}'",
            bundle.node_id
        ));
    }
    let issued_unix =
        parse_rfc3339_to_unix(&bundle.issued_at).map_err(|e| format!("expired-or-invalid: {e}"))?;
    let expires_unix = parse_rfc3339_to_unix(&bundle.expires_at)
        .map_err(|e| format!("expired-or-invalid: {e}"))?;
    if expires_unix < issued_unix {
        return Err(String::from("invalid TTL window"));
    }
    if now_unix > expires_unix {
        return Err(String::from("expired: bundle TTL elapsed"));
    }
    if bundle.precondition_digest.len() != 64
        || !bundle
            .precondition_digest
            .chars()
            .all(|c| c.is_ascii_hexdigit())
    {
        return Err(String::from("invalid precondition_digest format"));
    }
    validate_action_params(bundle, fs_root)?;

    let mut unsigned =
        serde_json::to_value(bundle).map_err(|e| format!("invalid bundle serialization: {e}"))?;
    let signature = bundle.signature.clone();
    if let Some(obj) = unsigned.as_object_mut() {
        obj.remove("signature");
    }
    let payload = canonical_json(&unsigned)?;
    verify_canonical_signature_with_key(&payload, &signature, key)?;
    Ok(())
}

fn validate_action_params(bundle: &ExecutionBundle, fs_root: &Path) -> Result<(), String> {
    match bundle.action_type.as_str() {
        "quarantine_file" => {
            let target = bundle.action_params.target_path.as_deref().ok_or_else(|| {
                String::from("invalid quarantine_file params: missing target_path")
            })?;
            let _ = path_guard::validate_strict_posix_path(target)?;
            if bundle.domain.is_none() {
                return Err(String::from(
                    "invalid quarantine_file params: missing domain",
                ));
            }
            let _ = fs_root;
            Ok(())
        }
        "restore_vault" => {
            let vault_job_id = bundle
                .action_params
                .vault_job_id
                .as_deref()
                .ok_or_else(|| {
                    String::from("invalid restore_vault params: missing vault_job_id")
                })?;
            if !is_valid_uuid(vault_job_id) {
                return Err(String::from("invalid restore_vault params: vault_job_id"));
            }
            Ok(())
        }
        "patch_pkg" => {
            let pkgs = bundle
                .action_params
                .package_names
                .as_deref()
                .ok_or_else(|| String::from("invalid patch_pkg params: missing package_names"))?;
            if pkgs.is_empty() || pkgs.len() > 200 {
                return Err(String::from(
                    "invalid patch_pkg params: need 1..=200 packages",
                ));
            }
            for pkg in pkgs {
                if !is_valid_package_name(pkg) {
                    return Err(format!("invalid patch_pkg params: package '{pkg}'"));
                }
            }
            Ok(())
        }
        "reload_svc" => {
            let svc = bundle
                .action_params
                .service_name
                .as_deref()
                .ok_or_else(|| String::from("invalid reload_svc params: missing service_name"))?;
            if !ALLOWED_SERVICES.contains(&svc) {
                return Err(format!("invalid reload_svc params: service '{svc}'"));
            }
            Ok(())
        }
        other => Err(format!("unsupported action_type '{other}'")),
    }
}

async fn execute_quarantine(
    fs_root: &Path,
    bundle: &ExecutionBundle,
    observed_digest: &str,
) -> ExecutionResult {
    let Some(target_path) = bundle.action_params.target_path.as_deref() else {
        return build_result(
            bundle,
            "failed",
            String::from("missing target_path"),
            observed_digest.to_string(),
            false,
            None,
        );
    };
    let clean_target = match path_guard::validate_strict_posix_path(target_path) {
        Ok(p) => p,
        Err(reason) => {
            return build_result(
                bundle,
                "failed",
                reason,
                observed_digest.to_string(),
                false,
                None,
            );
        }
    };
    let disk_target = match state::quarantine_target(fs_root, bundle) {
        Ok(path) => path,
        Err(reason) => {
            return build_result(
                bundle,
                "aborted_drift",
                format!("target failed scoped docroot revalidation: {reason}"),
                observed_digest.to_string(),
                false,
                None,
            );
        }
    };
    let meta = match fs::symlink_metadata(&disk_target) {
        Ok(m) => m,
        Err(e) => {
            return build_result(
                bundle,
                "aborted_drift",
                format!("target unavailable before quarantine: {e}"),
                observed_digest.to_string(),
                false,
                None,
            );
        }
    };
    if !meta.file_type().is_file() {
        return build_result(
            bundle,
            "failed",
            String::from("target_path is not a regular file"),
            observed_digest.to_string(),
            false,
            None,
        );
    }
    let mut target_file = match fs::File::open(&disk_target) {
        Ok(f) => f,
        Err(e) => {
            return build_result(
                bundle,
                "failed",
                format!("failed to open target file: {e}"),
                observed_digest.to_string(),
                false,
                None,
            );
        }
    };
    let (file_sha, file_size) = match path_guard::streaming_sha256(
        &mut target_file,
        path_guard::MAX_EXECUTION_FILE_BYTES,
    ) {
        Ok(v) => v,
        Err(e) => {
            return build_result(
                bundle,
                "failed",
                format!("failed to hash target file: {e}"),
                observed_digest.to_string(),
                false,
                None,
            );
        }
    };
    drop(target_file);
    // Close the TOCTOU gap between digest observation and mutation.
    let current_digest = state::quarantine_state_digest(bundle, &file_sha);
    if !current_digest.eq_ignore_ascii_case(&bundle.precondition_digest) {
        return build_result(
            bundle,
            "aborted_drift",
            String::from("target file content changed immediately before quarantine"),
            current_digest,
            false,
            None,
        );
    }

    let vault_dir = fs_root.join(VAULT_ROOT_REL).join(&bundle.job_id);
    if let Err(e) = fs::create_dir_all(&vault_dir) {
        return build_result(
            bundle,
            "failed",
            format!("failed to create vault directory: {e}"),
            observed_digest.to_string(),
            false,
            None,
        );
    }
    set_dir_mode_0700(&vault_dir);
    let vault_file = vault_dir.join("payload.bin");
    let metadata_path = vault_dir.join("metadata.json");

    let meta_record = QuarantineMetadata {
        job_id: bundle.job_id.clone(),
        original_path: clean_target.clone(),
        uid: file_uid(&meta),
        gid: file_gid(&meta),
        mode: file_mode(&meta),
        size_bytes: file_size,
        sha256: file_sha.clone(),
        quarantined_at: now_rfc3339(),
    };
    let metadata_json = match serde_json::to_vec_pretty(&meta_record) {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_dir(&vault_dir);
            return build_result(
                bundle,
                "failed",
                format!("failed to serialize vault metadata: {e}"),
                observed_digest.to_string(),
                false,
                None,
            );
        }
    };
    if let Err(e) = write_atomic(&metadata_path, &metadata_json, 0o600) {
        let _ = fs::remove_dir(&vault_dir);
        return build_result(
            bundle,
            "failed",
            format!("failed to write vault metadata: {e}"),
            observed_digest.to_string(),
            false,
            None,
        );
    }

    let moved = match fs::rename(&disk_target, &vault_file) {
        Ok(()) => Ok(()),
        Err(err) if err.raw_os_error() == Some(18) => {
            // EXDEV: vault is on another filesystem; preserve data with bounded stream write-then-unlink.
            fs::File::open(&disk_target)
                .map_err(|e| e.to_string())
                .and_then(|mut src| {
                    write_atomic_stream(
                        &vault_file,
                        &mut src,
                        path_guard::MAX_EXECUTION_FILE_BYTES,
                        0o600,
                    )
                })
                .and_then(|()| fs::remove_file(&disk_target).map_err(|e| e.to_string()))
        }
        Err(err) => Err(err.to_string()),
    };
    if let Err(reason) = moved {
        let _ = fs::remove_file(&vault_file);
        let _ = fs::remove_file(&metadata_path);
        let _ = fs::remove_dir(&vault_dir);
        return build_result(
            bundle,
            "failed",
            format!("failed to move file into vault: {reason}"),
            observed_digest.to_string(),
            false,
            None,
        );
    }
    set_file_mode_0600(&vault_file);

    let post_check_ok = !disk_target.exists()
        && vault_file.is_file()
        && fs::File::open(&vault_file).is_ok_and(|mut f| {
            path_guard::streaming_sha256(&mut f, path_guard::MAX_EXECUTION_FILE_BYTES)
                .is_ok_and(|(h, _)| h == file_sha)
        });
    if !post_check_ok {
        let rollback_ok = restore_vault_payload(&vault_file, &disk_target, &meta_record).is_ok();
        if rollback_ok {
            let _ = fs::remove_file(&vault_file);
            let _ = fs::remove_file(&metadata_path);
            let _ = fs::remove_dir(&vault_dir);
        }
        return build_result(
            bundle,
            if rollback_ok { "rolled_back" } else { "failed" },
            if rollback_ok {
                String::from("quarantine post-check failed; file restored from vault")
            } else {
                format!(
                    "quarantine post-check and rollback failed; vault preserved at /{VAULT_ROOT_REL}/{} for manual recovery",
                    bundle.job_id
                )
            },
            observed_digest.to_string(),
            rollback_ok,
            None,
        );
    }

    build_result(
        bundle,
        "verified",
        format!(
            "quarantined {clean_target} to /{VAULT_ROOT_REL}/{}/payload.bin",
            bundle.job_id
        ),
        observed_digest.to_string(),
        false,
        Some(ExecutionPostCheck {
            http_status: None,
            service_active: None,
            detail: String::from("target absent from docroot; vault payload sha256 verified"),
        }),
    )
}

async fn execute_restore(
    fs_root: &Path,
    bundle: &ExecutionBundle,
    observed_digest: &str,
) -> ExecutionResult {
    let Some(vault_job_id) = bundle.action_params.vault_job_id.as_deref() else {
        return build_result(
            bundle,
            "failed",
            String::from("missing vault_job_id"),
            observed_digest.to_string(),
            false,
            None,
        );
    };
    let vault_dir = fs_root.join(VAULT_ROOT_REL).join(vault_job_id);
    let metadata_raw = match fs::read(vault_dir.join("metadata.json")) {
        Ok(v) => v,
        Err(e) => {
            return build_result(
                bundle,
                "failed",
                format!("failed to read vault metadata: {e}"),
                observed_digest.to_string(),
                false,
                None,
            );
        }
    };
    let metadata: QuarantineMetadata = match serde_json::from_slice(&metadata_raw) {
        Ok(m) => m,
        Err(e) => {
            return build_result(
                bundle,
                "failed",
                format!("invalid vault metadata: {e}"),
                observed_digest.to_string(),
                false,
                None,
            );
        }
    };
    let clean_target = match path_guard::validate_strict_posix_path(&metadata.original_path) {
        Ok(p) => p,
        Err(reason) => {
            return build_result(
                bundle,
                "failed",
                format!("vault metadata original_path rejected: {reason}"),
                observed_digest.to_string(),
                false,
                None,
            );
        }
    };
    let Some(expected_domain) = bundle.domain.as_deref().filter(|d| !d.trim().is_empty()) else {
        return build_result(
            bundle,
            "failed",
            String::from("restore_vault requires bundle.domain scope"),
            observed_digest.to_string(),
            false,
            None,
        );
    };
    if let Err(reason) =
        state::validate_restore_target_for_domain(fs_root, expected_domain, &clean_target)
    {
        return build_result(
            bundle,
            "failed",
            format!("vault metadata original_path scope rejected: {reason}"),
            observed_digest.to_string(),
            false,
            None,
        );
    }
    let disk_target = path_guard::map_onto_fs_root(fs_root, &clean_target);
    if disk_target.exists() {
        return build_result(
            bundle,
            "aborted_drift",
            String::from("original target path already exists; refusing to overwrite"),
            observed_digest.to_string(),
            false,
            None,
        );
    }
    let vault_file = vault_dir.join("payload.bin");
    let vault_sha = match fs::File::open(&vault_file).and_then(|mut f| {
        path_guard::streaming_sha256(&mut f, path_guard::MAX_EXECUTION_FILE_BYTES)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }) {
        Ok((h, _)) => h,
        Err(e) => {
            return build_result(
                bundle,
                "failed",
                format!("failed to read vault payload: {e}"),
                observed_digest.to_string(),
                false,
                None,
            );
        }
    };
    if vault_sha != metadata.sha256 {
        return build_result(
            bundle,
            "aborted_drift",
            String::from("vault payload sha256 mismatch"),
            observed_digest.to_string(),
            false,
            None,
        );
    }
    if let Some(parent) = disk_target.parent() {
        if let Err(e) = fs::create_dir_all(parent) {
            return build_result(
                bundle,
                "failed",
                format!("failed to create restore parent: {e}"),
                observed_digest.to_string(),
                false,
                None,
            );
        }
    }
    let restore_write_res = fs::File::open(&vault_file)
        .map_err(|e| e.to_string())
        .and_then(|mut src| {
            write_atomic_stream(
                &disk_target,
                &mut src,
                path_guard::MAX_EXECUTION_FILE_BYTES,
                metadata.mode,
            )
        });
    if let Err(e) = restore_write_res {
        return build_result(
            bundle,
            "failed",
            format!("failed to restore target: {e}"),
            observed_digest.to_string(),
            false,
            None,
        );
    }
    if let Err(e) = apply_owner_and_mode(&disk_target, metadata.uid, metadata.gid, metadata.mode) {
        let _ = fs::remove_file(&disk_target);
        return build_result(
            bundle,
            "failed",
            format!("failed to restore ownership/permissions: {e}"),
            observed_digest.to_string(),
            false,
            None,
        );
    }

    let post_check_ok = disk_target.is_file()
        && fs::File::open(&disk_target).is_ok_and(|mut f| {
            path_guard::streaming_sha256(&mut f, path_guard::MAX_EXECUTION_FILE_BYTES)
                .is_ok_and(|(h, _)| h == metadata.sha256)
        });
    if !post_check_ok {
        let rollback_ok = fs::remove_file(&disk_target).is_ok();
        return build_result(
            bundle,
            if rollback_ok { "rolled_back" } else { "failed" },
            if rollback_ok {
                String::from(
                    "restore post-check failed; removed partial restore and kept vault payload",
                )
            } else {
                String::from("restore post-check failed and rollback removal failed")
            },
            observed_digest.to_string(),
            rollback_ok,
            None,
        );
    }

    let _ = fs::remove_file(&vault_file);
    let _ = fs::remove_file(vault_dir.join("metadata.json"));
    let _ = fs::remove_dir(&vault_dir);

    build_result(
        bundle,
        "verified",
        format!("restored {clean_target} from vault {vault_job_id}"),
        observed_digest.to_string(),
        false,
        Some(ExecutionPostCheck {
            http_status: None,
            service_active: None,
            detail: String::from("restored file sha256, uid/gid and permissions applied"),
        }),
    )
}

async fn execute_patch_pkg(
    fs_root: &Path,
    bundle: &ExecutionBundle,
    observed_digest: &str,
    ops: &dyn SystemOps,
) -> ExecutionResult {
    let Some(pkgs) = bundle.action_params.package_names.as_deref() else {
        return build_result(
            bundle,
            "failed",
            String::from("missing package_names"),
            observed_digest.to_string(),
            false,
            None,
        );
    };
    let manager = match state::package_manager(fs_root) {
        Ok(m) => m,
        Err(reason) => {
            return build_result(
                bundle,
                "failed",
                reason,
                observed_digest.to_string(),
                false,
                None,
            );
        }
    };
    let prior_versions = match state::installed_package_versions(fs_root) {
        Ok(map) => map,
        Err(reason) => {
            return build_result(
                bundle,
                "failed",
                reason,
                observed_digest.to_string(),
                false,
                None,
            );
        }
    };
    let prior: Vec<(String, String)> = pkgs
        .iter()
        .filter_map(|name| prior_versions.get(name).map(|v| (name.clone(), v.clone())))
        .collect();
    if prior.len() != pkgs.len() {
        return build_result(
            bundle,
            "aborted_drift",
            String::from("one or more requested packages missing from pre-patch snapshot"),
            observed_digest.to_string(),
            false,
            None,
        );
    }

    if let Err(reason) = ops.patch_packages(manager, pkgs) {
        let rollback_ok = ops.rollback_packages(manager, &prior).is_ok();
        return build_result(
            bundle,
            if rollback_ok { "rolled_back" } else { "failed" },
            if rollback_ok {
                format!("package patch failed; rolled back to previous versions: {reason}")
            } else {
                format!("package patch failed: {reason}")
            },
            observed_digest.to_string(),
            rollback_ok,
            None,
        );
    }

    let post_versions = state::installed_package_versions(fs_root);
    let all_present = post_versions
        .as_ref()
        .is_ok_and(|map| pkgs.iter().all(|name| map.contains_key(name)));
    let all_changed = post_versions.as_ref().is_ok_and(|map| {
        pkgs.iter().all(|name| {
            prior_versions
                .get(name)
                .zip(map.get(name))
                .is_some_and(|(before, after)| before != after)
        })
    });
    if !all_present || !all_changed {
        let rollback_ok = ops.rollback_packages(manager, &prior).is_ok();
        return build_result(
            bundle,
            if rollback_ok { "rolled_back" } else { "failed" },
            if rollback_ok {
                String::from("package post-check failed (not all packages changed); rolled back to previous versions")
            } else {
                String::from("package post-check failed (not all packages changed)")
            },
            observed_digest.to_string(),
            rollback_ok,
            Some(ExecutionPostCheck {
                http_status: None,
                service_active: None,
                detail: String::from(
                    "post-check failed: not all requested package versions changed as expected",
                ),
            }),
        );
    }

    build_result(
        bundle,
        "verified",
        format!("patched packages: {}", pkgs.join(", ")),
        observed_digest.to_string(),
        false,
        Some(ExecutionPostCheck {
            http_status: None,
            service_active: None,
            detail: String::from(
                "post-check verified package versions changed and remain installed",
            ),
        }),
    )
}

async fn execute_reload_svc(
    fs_root: &Path,
    bundle: &ExecutionBundle,
    observed_digest: &str,
    ops: &dyn SystemOps,
) -> ExecutionResult {
    let _ = fs_root;
    let Some(svc) = bundle.action_params.service_name.as_deref() else {
        return build_result(
            bundle,
            "failed",
            String::from("missing service_name"),
            observed_digest.to_string(),
            false,
            None,
        );
    };
    let was_active = ops.service_active(svc).unwrap_or(false);
    if let Err(reason) = ops.reload_service(svc) {
        let recovery_ok = was_active
            && ops.restart_service(svc).is_ok()
            && ops.service_active(svc).unwrap_or(false);
        return build_result(
            bundle,
            if recovery_ok { "rolled_back" } else { "failed" },
            if recovery_ok {
                format!("reload failed for '{svc}'; service restarted to active state ({reason})")
            } else {
                reason
            },
            observed_digest.to_string(),
            recovery_ok,
            None,
        );
    }
    let active = match ops.service_active(svc) {
        Ok(a) => a,
        Err(reason) => {
            let recovery_ok = was_active
                && ops.restart_service(svc).is_ok()
                && ops.service_active(svc).unwrap_or(false);
            return build_result(
                bundle,
                if recovery_ok { "rolled_back" } else { "failed" },
                if recovery_ok {
                    format!(
                        "service post-check errored for '{svc}'; recovered via restart ({reason})"
                    )
                } else {
                    format!("service post-check failed: {reason}")
                },
                observed_digest.to_string(),
                recovery_ok,
                None,
            );
        }
    };
    let http_probe = probe_http(bundle.domain.as_deref()).await;
    let (http_status, http_ok, probe_detail) = match http_probe {
        Ok(None) => (
            None,
            true,
            String::from("no domain scope; HTTP probe skipped"),
        ),
        Ok(Some(status)) => (Some(status), status < 500, format!("http_status={status}")),
        Err(reason) => (None, false, reason),
    };
    let post_check = ExecutionPostCheck {
        http_status,
        service_active: Some(active),
        detail: if active && http_ok {
            format!("service active after reload; {probe_detail}")
        } else {
            format!("post-reload verification failed; {probe_detail}")
        },
    };
    if !active || !http_ok {
        let recovery_ok = was_active
            && ops.restart_service(svc).is_ok()
            && ops.service_active(svc).unwrap_or(false);
        return build_result(
            bundle,
            if recovery_ok { "rolled_back" } else { "failed" },
            if recovery_ok {
                format!(
                    "reload_svc post-check failed for '{svc}' (active={active}, {probe_detail}); recovered via restart"
                )
            } else {
                format!(
                    "reload_svc post-check failed for '{svc}' (active={active}, {probe_detail})"
                )
            },
            observed_digest.to_string(),
            recovery_ok,
            Some(post_check),
        );
    }
    build_result(
        bundle,
        "verified",
        format!("reloaded allowlisted service '{svc}'"),
        observed_digest.to_string(),
        false,
        Some(post_check),
    )
}

async fn probe_http(domain: Option<&str>) -> Result<Option<u16>, String> {
    let Some(domain) = domain else {
        return Ok(None);
    };
    let client = Client::builder()
        .redirect(RedirectPolicy::none())
        .connect_timeout(Duration::from_secs(4))
        .timeout(Duration::from_secs(6))
        .build()
        .map_err(|e| format!("http probe client setup failed: {e}"))?;
    let resp = client
        .get(format!("http://{domain}/"))
        .send()
        .await
        .map_err(|e| format!("http probe failed: {e}"))?;
    Ok(Some(resp.status().as_u16()))
}

fn restore_vault_payload(
    vault_file: &Path,
    disk_target: &Path,
    meta: &QuarantineMetadata,
) -> Result<(), String> {
    let bytes = fs::read(vault_file).map_err(|e| format!("failed to read vault payload: {e}"))?;
    if sha256_hex(&bytes) != meta.sha256 {
        return Err(String::from("vault payload hash mismatch"));
    }
    write_atomic(disk_target, &bytes, meta.mode)?;
    apply_owner_and_mode(disk_target, meta.uid, meta.gid, meta.mode)
}

fn write_atomic_stream<R: std::io::Read>(
    path: &Path,
    reader: &mut R,
    max_bytes: u64,
    mode: u32,
) -> Result<(), String> {
    let tmp = path.with_file_name(format!(
        ".{}.honjo-tmp-{}-{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| format!("failed to create temp file: {e}"))?;
    use std::io::Write;
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    let res: Result<(), String> = (|| {
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| format!("failed to read source stream: {e}"))?;
            if n == 0 {
                break;
            }
            total = total
                .checked_add(n as u64)
                .ok_or_else(|| String::from("file size overflow"))?;
            if total > max_bytes {
                return Err(format!(
                    "file exceeds maximum allowed size of {max_bytes} bytes"
                ));
            }
            file.write_all(&buf[..n])
                .map_err(|e| format!("failed to write temp file: {e}"))?;
        }
        file.sync_all()
            .map_err(|e| format!("failed to sync temp file: {e}"))?;
        Ok(())
    })();
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    drop(file);
    set_file_mode_raw(&tmp, mode);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to rename temp file into place: {e}"));
    }
    Ok(())
}

fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let tmp = path.with_file_name(format!(
        ".{}.honjo-tmp-{}-{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| format!("failed to create temp file: {e}"))?;
    use std::io::Write;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to write temp file: {e}"));
    }
    drop(file);
    set_file_mode_raw(&tmp, mode);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to rename temp file into place: {e}"));
    }
    Ok(())
}

fn set_file_mode_0600(path: &Path) {
    set_file_mode_raw(path, 0o600);
}

#[cfg(unix)]
fn set_dir_mode_0700(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn set_dir_mode_0700(_path: &Path) {}

#[cfg(unix)]
fn set_file_mode_raw(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o7777));
}

#[cfg(not(unix))]
fn set_file_mode_raw(_path: &Path, _mode: u32) {}

#[cfg(unix)]
fn apply_owner_and_mode(path: &Path, uid: u32, gid: u32, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o7777))
        .map_err(|e| format!("chmod failed: {e}"))?;
    std::os::unix::fs::chown(path, Some(uid), Some(gid))
        .map_err(|e| format!("chown failed: {e}"))?;
    Ok(())
}

#[cfg(not(unix))]
fn apply_owner_and_mode(_path: &Path, _uid: u32, _gid: u32, _mode: u32) -> Result<(), String> {
    Ok(())
}

fn build_result(
    bundle: &ExecutionBundle,
    status: &str,
    detail: String,
    observed_digest: String,
    rollback_performed: bool,
    post_check: Option<ExecutionPostCheck>,
) -> ExecutionResult {
    ExecutionResult {
        schema_version: String::from(SCHEMA_VERSION),
        job_id: bundle.job_id.clone(),
        status: String::from(status),
        action_type: bundle.action_type.clone(),
        completed_at: now_rfc3339(),
        detail: cap_detail(detail),
        precondition_digest_observed: observed_digest,
        rollback_performed,
        post_check,
    }
}

fn cap_detail(mut detail: String) -> String {
    if detail.len() > 4000 {
        let mut end = 4000;
        while end > 0 && !detail.is_char_boundary(end) {
            end -= 1;
        }
        detail.truncate(end);
    }
    detail
}

fn is_valid_uuid(val: &str) -> bool {
    if val.len() != 36 {
        return false;
    }
    for (idx, ch) in val.chars().enumerate() {
        let is_hyphen_pos = matches!(idx, 8 | 13 | 18 | 23);
        if is_hyphen_pos {
            if ch != '-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn is_valid_package_name(pkg: &str) -> bool {
    if pkg.is_empty() || pkg.len() > PKG_NAME_MAX_LEN {
        return false;
    }
    let mut chars = pkg.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '_' | '-'))
}

fn is_valid_package_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 128
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '_' | '-' | ':' | '~'))
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct QuarantineMetadata {
    job_id: String,
    original_path: String,
    uid: u32,
    gid: u32,
    mode: u32,
    size_bytes: u64,
    sha256: String,
    quarantined_at: String,
}

#[cfg(unix)]
fn file_mode(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode()
}

#[cfg(not(unix))]
fn file_mode(_meta: &fs::Metadata) -> u32 {
    0o644
}

#[cfg(unix)]
fn file_uid(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::MetadataExt;
    meta.uid()
}

#[cfg(not(unix))]
fn file_uid(_meta: &fs::Metadata) -> u32 {
    0
}

#[cfg(unix)]
fn file_gid(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::MetadataExt;
    meta.gid()
}

#[cfg(not(unix))]
fn file_gid(_meta: &fs::Metadata) -> u32 {
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collector::service_configs::service_config_digest;
    use crate::contracts::ExecutionActionParams;
    use crate::crypto::canonical_json;
    use crate::execution::state::{
        quarantine_state_digest, reload_state_digest, restore_state_digest,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("honjo-exec-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp root");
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

    fn sign_bundle(bundle: &ExecutionBundle, key: &SigningKey) -> ExecutionBundle {
        let mut unsigned = serde_json::to_value(bundle).expect("json");
        if let Some(obj) = unsigned.as_object_mut() {
            obj.remove("signature");
        }
        let payload = canonical_json(&unsigned).expect("canonical");
        let sig = key.sign(&payload);
        let mut signed = bundle.clone();
        signed.signature = base64_encode(&sig.to_bytes());
        signed
    }

    fn test_key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn unsigned_bundle(action_type: &str, params: ExecutionActionParams) -> ExecutionBundle {
        ExecutionBundle {
            schema_version: String::from("1.0.0"),
            job_id: String::from("550e8400-e29b-41d4-a716-446655440000"),
            node_id: String::from("node-01"),
            status: String::from("approved"),
            action_type: String::from(action_type),
            action_params: params,
            domain: Some(String::from("tenant-a.example.com")),
            precondition_digest: "0".repeat(64),
            issued_at: String::from("2026-12-18T11:00:00Z"),
            expires_at: String::from("2026-12-18T11:15:00Z"),
            approved_by: String::from("ops-admin"),
            signature: String::new(),
        }
    }

    #[derive(Default)]
    struct FakeOps {
        active: bool,
        fail_patch: bool,
        fail_reload: bool,
        patch_root: Option<PathBuf>,
        patched: Mutex<Vec<String>>,
        rolled_back: Mutex<Vec<String>>,
    }

    impl SystemOps for FakeOps {
        fn patch_packages(&self, _manager: &str, packages: &[String]) -> Result<(), String> {
            if self.fail_patch {
                return Err(String::from("fake patch failure"));
            }
            if let Some(root) = &self.patch_root {
                let status_path = root.join("var/lib/dpkg/status");
                let content = fs::read_to_string(&status_path).map_err(|e| e.to_string())?;
                let updated = content.replace("Version: 1.0\n", "Version: 2.0\n");
                fs::write(&status_path, updated).map_err(|e| e.to_string())?;
            }
            self.patched
                .lock()
                .expect("lock")
                .extend(packages.iter().cloned());
            Ok(())
        }

        fn rollback_packages(
            &self,
            _manager: &str,
            prior: &[(String, String)],
        ) -> Result<(), String> {
            self.rolled_back
                .lock()
                .expect("lock")
                .extend(prior.iter().map(|(n, _)| n.clone()));
            Ok(())
        }

        fn reload_service(&self, _service: &str) -> Result<(), String> {
            if self.fail_reload {
                Err(String::from("fake reload failure"))
            } else {
                Ok(())
            }
        }

        fn service_active(&self, _service: &str) -> Result<bool, String> {
            Ok(self.active)
        }
    }

    fn setup_domain(root: &Path, domain: &str, docroot_rel: &str) {
        let vhost_dir = root.join("etc/nginx/sites-enabled");
        fs::create_dir_all(&vhost_dir).expect("vhost dir");
        fs::create_dir_all(root.join(docroot_rel)).expect("docroot");
        fs::write(
            vhost_dir.join("tenant.conf"),
            format!("server {{\n  server_name {domain};\n  root /{docroot_rel};\n}}\n"),
        )
        .expect("vhost");
    }

    #[test]
    fn verifies_hub_signed_bundle_with_embedded_public_key() {
        let raw = r#"{"schema_version":"1.0.0","job_id":"550e8400-e29b-41d4-a716-446655440000","node_id":"node-01","status":"approved","action_type":"reload_svc","action_params":{"service_name":"nginx"},"domain":null,"precondition_digest":"bb29102437ff443a4a79427c66b5e260f96bee52be6eb32186c6f52dde2297dd","issued_at":"2026-12-18T11:00:00Z","expires_at":"2026-12-18T11:15:00Z","approved_by":"ops-admin","signature":"w3P5M3V1EJXcYAg4nZAr66PPfx6Qj3T+lGYpzoR8qWOoQoA65mQAbz2wXunTkyn1+KxoqVfD9iI2ALZhY4MBAg=="}"#;
        let bundle: ExecutionBundle = serde_json::from_str(raw).expect("bundle");
        let key = job_public_key().expect("embedded key");
        assert!(verify_bundle_signature_and_ttl(
            &bundle,
            Path::new("/tmp"),
            1_797_591_600,
            "node-01",
            &key
        )
        .is_ok());
        assert!(verify_bundle_signature_and_ttl(
            &bundle,
            Path::new("/tmp"),
            1_797_591_600,
            "node-02",
            &key
        )
        .is_err());
        let mut tampered = bundle.clone();
        tampered.approved_by = String::from("someone-else");
        assert!(verify_bundle_signature_and_ttl(
            &tampered,
            Path::new("/tmp"),
            1_797_591_600,
            "node-01",
            &key
        )
        .is_err());
    }

    #[test]
    fn canonical_json_matches_hub_signing_payload() {
        let bundle = unsigned_bundle(
            "quarantine_file",
            ExecutionActionParams {
                target_path: Some(String::from("/var/www/tenant-a/public_html/shell.php")),
                package_names: None,
                service_name: None,
                vault_job_id: None,
            },
        );
        let mut value = serde_json::to_value(&bundle).expect("json");
        if let Some(obj) = value.as_object_mut() {
            obj.remove("signature");
        }
        assert_eq!(
            crate::crypto::canonical_json_string(&value).expect("canonical"),
            r#"{"action_params":{"target_path":"/var/www/tenant-a/public_html/shell.php"},"action_type":"quarantine_file","approved_by":"ops-admin","domain":"tenant-a.example.com","expires_at":"2026-12-18T11:15:00Z","issued_at":"2026-12-18T11:00:00Z","job_id":"550e8400-e29b-41d4-a716-446655440000","node_id":"node-01","precondition_digest":"0000000000000000000000000000000000000000000000000000000000000000","schema_version":"1.0.0","status":"approved"}"#
        );
    }

    #[tokio::test]
    async fn patch_pkg_verifies_post_check_and_rolls_back_on_failure() {
        let root = temp_root("patch");
        let dpkg_dir = root.join("var/lib/dpkg");
        fs::create_dir_all(&dpkg_dir).expect("dpkg dir");
        fs::write(
            dpkg_dir.join("status"),
            "Package: nginx\nStatus: install ok installed\nVersion: 1.0\n\nPackage: bash\nStatus: install ok installed\nVersion: 5.2\n",
        )
        .expect("status");

        let params = ExecutionActionParams {
            target_path: None,
            package_names: Some(vec![String::from("nginx")]),
            service_name: None,
            vault_job_id: None,
        };
        let mut bundle = unsigned_bundle("patch_pkg", params);
        bundle.domain = None;
        let digest = state::observe_precondition_digest(&root, &bundle).expect("digest");
        bundle.precondition_digest = digest;
        let key = test_key();
        let signed = sign_bundle(&bundle, &key);

        let ops = FakeOps {
            patch_root: Some(root.clone()),
            ..FakeOps::default()
        };
        let result = execute_execution_bundle_with_key(
            &root,
            &signed,
            1_797_591_600,
            "node-01",
            &key.verifying_key(),
            &ops,
        )
        .await;
        assert_eq!(result.status, "verified", "detail={}", result.detail);
        let status = fs::read_to_string(dpkg_dir.join("status")).expect("status");
        assert!(status.contains("Version: 2.0"));

        let fail_ops = FakeOps {
            fail_patch: true,
            ..FakeOps::default()
        };
        // Rebuild digest for the current (already-patched) package state.
        let mut bundle2 = unsigned_bundle("patch_pkg", signed.action_params.clone());
        bundle2.domain = None;
        bundle2.precondition_digest =
            state::observe_precondition_digest(&root, &bundle2).expect("digest2");
        let signed2 = sign_bundle(&bundle2, &key);
        let result = execute_execution_bundle_with_key(
            &root,
            &signed2,
            1_797_591_600,
            "node-01",
            &key.verifying_key(),
            &fail_ops,
        )
        .await;
        assert_eq!(result.status, "rolled_back", "detail={}", result.detail);
        assert!(result.rollback_performed);
        assert_eq!(
            fail_ops.rolled_back.lock().expect("lock").as_slice(),
            &[String::from("nginx")]
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn rejects_invalid_signature_expired_ttl_and_digest_drift() {
        let root = temp_root("verify");
        setup_domain(
            &root,
            "tenant-a.example.com",
            "var/www/tenant-a/public_html",
        );
        let target = root.join("var/www/tenant-a/public_html/shell.php");
        fs::write(&target, "<?php echo 1;").expect("write");
        let key = test_key();
        let params = ExecutionActionParams {
            target_path: Some(String::from("/var/www/tenant-a/public_html/shell.php")),
            package_names: None,
            service_name: None,
            vault_job_id: None,
        };
        let mut bundle = unsigned_bundle("quarantine_file", params);
        let file_sha = sha256_hex(&fs::read(&target).expect("read"));
        bundle.precondition_digest = quarantine_state_digest(&bundle, &file_sha);

        let mut bad_sig = bundle.clone();
        bad_sig.signature = base64_encode(&[0u8; 64]);
        let res = execute_execution_bundle_with_key(
            &root,
            &bad_sig,
            1_797_591_600,
            "node-01",
            &key.verifying_key(),
            &FakeOps::default(),
        )
        .await;
        assert_eq!(res.status, "aborted_drift");
        assert!(target.exists());

        let signed = sign_bundle(&bundle, &key);
        let res = execute_execution_bundle_with_key(
            &root,
            &signed,
            1_797_592_501,
            "node-01",
            &key.verifying_key(),
            &FakeOps::default(),
        )
        .await;
        assert_eq!(res.status, "aborted_drift");
        assert!(res.detail.starts_with("expired"));
        assert!(target.exists());

        let mut drifted = signed.clone();
        drifted.precondition_digest = "a".repeat(64);
        let drifted = sign_bundle(&drifted, &key);
        let res = execute_execution_bundle_with_key(
            &root,
            &drifted,
            1_797_591_600,
            "node-01",
            &key.verifying_key(),
            &FakeOps::default(),
        )
        .await;
        assert_eq!(res.status, "aborted_drift");
        assert!(res.detail.contains("precondition_digest drift"));
        assert!(target.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn quarantine_moves_to_vault_with_metadata_and_restore_recovers() {
        let root = temp_root("quarantine");
        setup_domain(
            &root,
            "tenant-a.example.com",
            "var/www/tenant-a/public_html",
        );
        let target = root.join("var/www/tenant-a/public_html/shell.php");
        fs::write(&target, "<?php evil();").expect("write");
        let file_sha = sha256_hex(&fs::read(&target).expect("read"));
        let params = ExecutionActionParams {
            target_path: Some(String::from("/var/www/tenant-a/public_html/shell.php")),
            package_names: None,
            service_name: None,
            vault_job_id: None,
        };
        let mut bundle = unsigned_bundle("quarantine_file", params);
        bundle.precondition_digest = quarantine_state_digest(&bundle, &file_sha);
        let key = test_key();
        let signed = sign_bundle(&bundle, &key);

        let result = execute_execution_bundle_with_key(
            &root,
            &signed,
            1_797_591_600,
            "node-01",
            &key.verifying_key(),
            &FakeOps::default(),
        )
        .await;
        assert_eq!(result.status, "verified", "detail={}", result.detail);
        assert!(!target.exists());
        let vault_dir = root.join("var/lib/agent-vault").join(&signed.job_id);
        assert!(vault_dir.join("payload.bin").is_file());
        let metadata_raw = fs::read(vault_dir.join("metadata.json")).expect("metadata");
        let metadata: serde_json::Value = serde_json::from_slice(&metadata_raw).expect("json");
        assert_eq!(
            metadata["original_path"],
            "/var/www/tenant-a/public_html/shell.php"
        );
        assert_eq!(metadata["sha256"], file_sha);

        let restore_params = ExecutionActionParams {
            target_path: None,
            package_names: None,
            service_name: None,
            vault_job_id: Some(signed.job_id.clone()),
        };
        let mut restore_bundle = unsigned_bundle("restore_vault", restore_params);
        restore_bundle.precondition_digest = restore_state_digest(&restore_bundle);
        let signed_restore = sign_bundle(&restore_bundle, &key);
        let restored = execute_execution_bundle_with_key(
            &root,
            &signed_restore,
            1_797_591_600,
            "node-01",
            &key.verifying_key(),
            &FakeOps::default(),
        )
        .await;
        assert_eq!(restored.status, "verified", "detail={}", restored.detail);
        assert!(target.is_file());
        assert_eq!(
            fs::read_to_string(&target).expect("content"),
            "<?php evil();"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn reload_svc_checks_service_active() {
        let root = temp_root("reload");
        let nginx_conf = root.join("etc/nginx/nginx.conf");
        fs::create_dir_all(nginx_conf.parent().expect("dir")).expect("dirs");
        fs::write(&nginx_conf, "worker_processes 1;\n").expect("write");
        let key = test_key();
        let params = ExecutionActionParams {
            target_path: None,
            package_names: None,
            service_name: Some(String::from("nginx")),
            vault_job_id: None,
        };
        let mut bundle = unsigned_bundle("reload_svc", params);
        bundle.domain = None;
        let digest = service_config_digest(&root, "nginx").expect("digest");
        bundle.precondition_digest = reload_state_digest(&bundle, &digest);
        let signed = sign_bundle(&bundle, &key);

        let ok_ops = FakeOps {
            active: true,
            ..FakeOps::default()
        };
        let result = execute_execution_bundle_with_key(
            &root,
            &signed,
            1_797_591_600,
            "node-01",
            &key.verifying_key(),
            &ok_ops,
        )
        .await;
        assert_eq!(result.status, "verified", "detail={}", result.detail);
        assert_eq!(
            result.post_check.as_ref().and_then(|p| p.service_active),
            Some(true)
        );

        let down_ops = FakeOps {
            active: false,
            ..FakeOps::default()
        };
        let result = execute_execution_bundle_with_key(
            &root,
            &signed,
            1_797_591_600,
            "node-01",
            &key.verifying_key(),
            &down_ops,
        )
        .await;
        assert_eq!(result.status, "failed");
        assert_eq!(
            result.post_check.as_ref().and_then(|p| p.service_active),
            Some(false)
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn package_name_and_version_validation() {
        assert!(is_valid_package_name("nginx"));
        assert!(is_valid_package_name("libssl3t64"));
        assert!(!is_valid_package_name("--force-yes"));
        assert!(!is_valid_package_name("foo bar"));
        assert!(is_valid_package_version("1.24.0-2ubuntu7"));
        assert!(!is_valid_package_version("1.0; rm -rf /"));
    }
}
