//! Computes the same deterministic precondition digest as Hub `engine/precondition.ts`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::collector::packages::{
    collect_os_packages, default_package_readers, ApkInstalledReader, DpkgStatusReader,
    PackageDatabaseReader,
};
use crate::collector::service_configs::{service_config_digest, ALLOWED_SERVICES};
use crate::contracts::ExecutionBundle;
use crate::crypto::{canonical_json, sha256_hex};
use crate::diagnostics::path_guard;
use crate::execution::VAULT_ROOT_REL;

pub fn observe_precondition_digest(
    fs_root: &Path,
    bundle: &ExecutionBundle,
) -> Result<String, String> {
    let state = match bundle.action_type.as_str() {
        "quarantine_file" => {
            let path = quarantine_target(fs_root, bundle)?;
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("target unavailable for digest: {e}"))?;
            if !meta.file_type().is_file() {
                return Err(String::from("target is not a regular file"));
            }
            let mut file =
                fs::File::open(&path).map_err(|e| format!("failed to open target: {e}"))?;
            let (file_sha, _) =
                path_guard::streaming_sha256(&mut file, path_guard::MAX_EXECUTION_FILE_BYTES)?;
            serde_json::json!({ "file_sha256": file_sha })
        }
        "restore_vault" => {
            let vault_job_id = bundle
                .action_params
                .vault_job_id
                .as_deref()
                .ok_or_else(|| String::from("missing vault_job_id"))?;
            if !is_valid_uuid(vault_job_id) {
                return Err(String::from("vault_job_id must be a UUID"));
            }
            let vault_dir = fs_root.join(VAULT_ROOT_REL).join(vault_job_id);
            if !vault_dir.join("metadata.json").is_file() {
                return Err(String::from("vault entry not found"));
            }
            serde_json::json!({ "vault_job_id": vault_job_id })
        }
        "patch_pkg" => {
            let names = bundle
                .action_params
                .package_names
                .as_deref()
                .ok_or_else(|| String::from("missing package_names"))?;
            let packages = package_state(fs_root, names)?;
            serde_json::json!({ "packages": packages })
        }
        "reload_svc" => {
            let service = bundle
                .action_params
                .service_name
                .as_deref()
                .ok_or_else(|| String::from("missing service_name"))?;
            if !ALLOWED_SERVICES.contains(&service) {
                return Err(String::from("service not in allowlist"));
            }
            let digest = service_config_digest(fs_root, service)?;
            serde_json::json!({ "service_digest": digest })
        }
        other => return Err(format!("action_type '{other}' is not allowlisted")),
    };

    compute_digest(bundle, state)
}

pub fn quarantine_state_digest(bundle: &ExecutionBundle, file_sha256: &str) -> String {
    let state = serde_json::json!({ "file_sha256": file_sha256 });
    compute_digest(bundle, state).unwrap_or_default()
}

pub fn restore_state_digest(bundle: &ExecutionBundle) -> String {
    let Some(vault_job_id) = bundle.action_params.vault_job_id.as_deref() else {
        return String::new();
    };
    let state = serde_json::json!({ "vault_job_id": vault_job_id });
    compute_digest(bundle, state).unwrap_or_default()
}

pub fn reload_state_digest(bundle: &ExecutionBundle, service_digest: &str) -> String {
    let state = serde_json::json!({ "service_digest": service_digest });
    compute_digest(bundle, state).unwrap_or_default()
}

fn compute_digest(bundle: &ExecutionBundle, state: serde_json::Value) -> Result<String, String> {
    let params = params_json(bundle)?;
    let payload = serde_json::json!({
        "action_type": bundle.action_type,
        "domain": bundle.domain,
        "params": params,
        "state": state,
    });
    let canonical =
        canonical_json(&payload).map_err(|e| format!("canonical digest payload failed: {e}"))?;
    Ok(sha256_hex(&canonical))
}

fn params_json(bundle: &ExecutionBundle) -> Result<serde_json::Value, String> {
    match bundle.action_type.as_str() {
        "quarantine_file" => Ok(serde_json::json!({
            "target_path": bundle
                .action_params
                .target_path
                .as_deref()
                .ok_or_else(|| String::from("missing target_path"))?,
        })),
        "patch_pkg" => Ok(serde_json::json!({
            "package_names": bundle
                .action_params
                .package_names
                .as_deref()
                .ok_or_else(|| String::from("missing package_names"))?,
        })),
        "reload_svc" => Ok(serde_json::json!({
            "service_name": bundle
                .action_params
                .service_name
                .as_deref()
                .ok_or_else(|| String::from("missing service_name"))?,
        })),
        "restore_vault" => Ok(serde_json::json!({
            "vault_job_id": bundle
                .action_params
                .vault_job_id
                .as_deref()
                .ok_or_else(|| String::from("missing vault_job_id"))?,
        })),
        other => Err(format!("action_type '{other}' is not allowlisted")),
    }
}

pub fn package_state(
    fs_root: &Path,
    package_names: &[String],
) -> Result<Vec<serde_json::Value>, String> {
    let installed = installed_package_versions(fs_root)?;
    let mut names = package_names.to_vec();
    names.sort();
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let version = installed
            .get(&name)
            .ok_or_else(|| format!("package '{name}' is not installed"))?;
        out.push(serde_json::json!({
            "name": name,
            "installed_version": version,
        }));
    }
    Ok(out)
}

pub fn installed_package_versions(fs_root: &Path) -> Result<BTreeMap<String, String>, String> {
    let readers: Vec<Box<dyn PackageDatabaseReader>> = default_package_readers();
    let mut warnings = Vec::new();
    let packages = collect_os_packages(fs_root, &mut warnings);
    if packages.is_empty() {
        // Fall back to direct reads so callers can distinguish empty vs unreadable.
        for reader in &readers {
            let db_path = fs_root.join(reader.relative_db_path());
            if let Ok(content) = fs::read_to_string(&db_path) {
                let parsed = reader.parse_content(&content)?;
                if !parsed.is_empty() {
                    let mut map = BTreeMap::new();
                    for pkg in parsed {
                        map.insert(pkg.name, pkg.installed_version);
                    }
                    return Ok(map);
                }
            }
        }
        return Err(String::from("no readable installed package database"));
    }
    let mut map = BTreeMap::new();
    for pkg in packages {
        map.insert(pkg.name, pkg.installed_version);
    }
    Ok(map)
}

pub fn package_manager(fs_root: &Path) -> Result<&'static str, String> {
    if fs_root.join(DpkgStatusReader.relative_db_path()).is_file() {
        return Ok("dpkg");
    }
    if fs_root
        .join(ApkInstalledReader.relative_db_path())
        .is_file()
    {
        return Ok("apk");
    }
    Err(String::from("no supported installed package database"))
}

pub fn quarantine_target(
    fs_root: &Path,
    bundle: &ExecutionBundle,
) -> Result<std::path::PathBuf, String> {
    let target = bundle
        .action_params
        .target_path
        .as_deref()
        .ok_or_else(|| String::from("missing target_path"))?;
    let domain = bundle
        .domain
        .as_deref()
        .ok_or_else(|| String::from("missing domain scope"))?;
    let clean_target = path_guard::validate_strict_posix_path(target)?;

    let mut warnings = Vec::new();
    let domains = crate::collector::vhost::discover_domains(fs_root, &mut warnings);
    let scope = domains
        .iter()
        .find(|d| d.domain.eq_ignore_ascii_case(domain))
        .ok_or_else(|| format!("domain '{domain}' not present in local vhost inventory"))?;

    // The collector reports disk-mapped vhost paths when HONJO_FS_ROOT != "/"; strip the
    // root prefix so path_guard resolves the logical POSIX path against fs_root.
    let logical_vhost = strip_fs_root(fs_root, &scope.vhost_config_path);
    path_guard::resolve_scoped_file(fs_root, &scope.docroot, &logical_vhost, &clean_target)
}

fn strip_fs_root(fs_root: &Path, path: &str) -> String {
    let root_str = fs_root.to_string_lossy();
    let trimmed_root = root_str.trim_end_matches('/');
    if !trimmed_root.is_empty() && path.starts_with(trimmed_root) {
        let rest = &path[trimmed_root.len()..];
        if rest.starts_with('/') {
            return String::from(rest);
        }
    }
    String::from(path)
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

/// Restored files must land inside the docroot of `expected_domain` (never another tenant).
pub fn validate_restore_target_for_domain(
    fs_root: &Path,
    expected_domain: &str,
    original_path: &str,
) -> Result<String, String> {
    let clean = path_guard::validate_strict_posix_path(original_path)?;
    let mut warnings = Vec::new();
    let domains = crate::collector::vhost::discover_domains(fs_root, &mut warnings);
    let scope = domains
        .iter()
        .find(|d| d.domain.eq_ignore_ascii_case(expected_domain))
        .ok_or_else(|| {
            format!("domain '{expected_domain}' not present in local vhost inventory")
        })?;
    let clean_docroot = path_guard::validate_strict_posix_path(&scope.docroot)?;
    if clean == clean_docroot || !clean.starts_with(&format!("{clean_docroot}/")) {
        return Err(format!(
            "original_path '{clean}' is outside docroot '{clean_docroot}' for domain '{expected_domain}'"
        ));
    }
    let docroot_disk = path_guard::map_onto_fs_root(fs_root, &clean_docroot);
    let canonical_docroot = fs::canonicalize(&docroot_disk)
        .map_err(|e| format!("failed to canonicalize docroot for '{expected_domain}': {e}"))?;
    let mut ancestor = path_guard::map_onto_fs_root(fs_root, &clean);
    while !ancestor.exists() {
        if !ancestor.pop() || ancestor == fs_root || ancestor == fs_root.parent().unwrap_or(fs_root)
        {
            break;
        }
    }
    let canonical_ancestor = fs::canonicalize(&ancestor)
        .map_err(|e| format!("failed to resolve restore target ancestor: {e}"))?;
    if !canonical_ancestor.starts_with(&canonical_docroot) {
        return Err(format!(
            "original_path '{clean}' escapes docroot for domain '{expected_domain}'"
        ));
    }
    Ok(clean_docroot)
}

/// Restored files must land inside a currently discovered domain docroot, not arbitrary paths.
pub fn validate_restore_target(fs_root: &Path, original_path: &str) -> Result<(), String> {
    let clean = path_guard::validate_strict_posix_path(original_path)?;
    let mut warnings = Vec::new();
    let domains = crate::collector::vhost::discover_domains(fs_root, &mut warnings);
    for scope in domains {
        let Ok(clean_docroot) = path_guard::validate_strict_posix_path(&scope.docroot) else {
            continue;
        };
        if clean == clean_docroot || !clean.starts_with(&format!("{clean_docroot}/")) {
            continue;
        }
        let docroot_disk = path_guard::map_onto_fs_root(fs_root, &clean_docroot);
        let Ok(canonical_docroot) = fs::canonicalize(&docroot_disk) else {
            continue;
        };
        let mut ancestor = path_guard::map_onto_fs_root(fs_root, &clean);
        while !ancestor.exists() {
            if !ancestor.pop()
                || ancestor == fs_root
                || ancestor == fs_root.parent().unwrap_or(fs_root)
            {
                break;
            }
        }
        if let Ok(canonical_ancestor) = fs::canonicalize(&ancestor) {
            if canonical_ancestor.starts_with(&canonical_docroot) {
                return Ok(());
            }
        }
    }
    Err(String::from(
        "original_path is outside all discovered domain docroots",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::ExecutionActionParams;

    fn bundle_for(
        action: &str,
        params: ExecutionActionParams,
        domain: Option<&str>,
    ) -> ExecutionBundle {
        ExecutionBundle {
            schema_version: String::from("1.0.0"),
            job_id: String::from("550e8400-e29b-41d4-a716-446655440000"),
            node_id: String::from("node-01"),
            status: String::from("approved"),
            action_type: String::from(action),
            action_params: params,
            domain: domain.map(String::from),
            precondition_digest: "a".repeat(64),
            issued_at: String::from("2026-12-18T11:00:00Z"),
            expires_at: String::from("2026-12-18T11:15:00Z"),
            approved_by: String::from("ops-admin"),
            signature: String::new(),
        }
    }

    #[test]
    fn restore_target_must_be_inside_discovered_docroot() {
        let root = std::env::temp_dir().join(format!(
            "honjo-restore-scope-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let vhost_dir = root.join("etc/nginx/sites-enabled");
        fs::create_dir_all(&vhost_dir).expect("vhost dir");
        fs::create_dir_all(root.join("var/www/tenant-a/public_html")).expect("docroot");
        fs::write(
            vhost_dir.join("tenant.conf"),
            "server {\n  server_name tenant-a.example.com;\n  root /var/www/tenant-a/public_html;\n}\n",
        )
        .expect("vhost");

        assert!(
            validate_restore_target(&root, "/var/www/tenant-a/public_html/uploads/x.php").is_ok()
        );
        assert!(validate_restore_target(&root, "/var/www/other/index.php").is_err());
        assert!(validate_restore_target(&root, "/etc/nginx/sites-enabled/tenant.conf").is_err());

        // Cross-domain restore on the same node must be rejected.
        fs::create_dir_all(root.join("var/www/tenant-b/public_html")).expect("docroot b");
        fs::write(
            vhost_dir.join("tenant-b.conf"),
            "server {\n  server_name tenant-b.example.com;\n  root /var/www/tenant-b/public_html;\n}\n",
        )
        .expect("vhost b");
        assert!(validate_restore_target_for_domain(
            &root,
            "tenant-a.example.com",
            "/var/www/tenant-b/public_html/index.php",
        )
        .is_err());
        assert!(validate_restore_target_for_domain(
            &root,
            "tenant-a.example.com",
            "/var/www/tenant-a/public_html/index.php",
        )
        .is_ok());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn digest_vectors_match_hub_precondition_ts() {
        let quarantine = bundle_for(
            "quarantine_file",
            ExecutionActionParams {
                target_path: Some(String::from("/var/www/tenant-a/public_html/shell.php")),
                package_names: None,
                service_name: None,
                vault_job_id: None,
            },
            Some("tenant-a.example.com"),
        );
        assert_eq!(
            quarantine_state_digest(&quarantine, &"b".repeat(64)),
            "3891516c4138c7e2c7a04b7d74d90a85f3e88b30453ca80580a60baf7f3f2587"
        );

        let patch = bundle_for(
            "patch_pkg",
            ExecutionActionParams {
                target_path: None,
                package_names: Some(vec![String::from("nginx"), String::from("openssl")]),
                service_name: None,
                vault_job_id: None,
            },
            None,
        );
        let state = serde_json::json!({
            "packages": [
                {"name": "nginx", "installed_version": "1.24.0-1"},
                {"name": "openssl", "installed_version": "3.0.2"},
            ]
        });
        assert_eq!(
            compute_digest(&patch, state).expect("digest"),
            "cfac5aa8a11d5b9be475d666f6409c0cf0e5650148d84ac008ffd691c8184461"
        );

        let reload = bundle_for(
            "reload_svc",
            ExecutionActionParams {
                target_path: None,
                package_names: None,
                service_name: Some(String::from("nginx")),
                vault_job_id: None,
            },
            None,
        );
        assert_eq!(
            reload_state_digest(&reload, &"c".repeat(64)),
            "bb29102437ff443a4a79427c66b5e260f96bee52be6eb32186c6f52dde2297dd"
        );

        let restore = bundle_for(
            "restore_vault",
            ExecutionActionParams {
                target_path: None,
                package_names: None,
                service_name: None,
                vault_job_id: Some(String::from("550e8400-e29b-41d4-a716-446655440000")),
            },
            None,
        );
        assert_eq!(
            restore_state_digest(&restore),
            "357db942a9fc06e102ba75aa804876555c2e24e617fb5236ba3ef9dcdc80ba7b"
        );
    }
}
