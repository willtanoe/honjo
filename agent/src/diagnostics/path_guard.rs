//! Canonicalizes target paths against fs_root and rejects traversal or symlink escapes outside docroot.

use std::fs;
use std::path::{Path, PathBuf};

pub const FORBIDDEN_PREFIXES: &[&str] = &[
    "/etc/shadow",
    "/etc/passwd",
    "/etc/sudoers",
    "/etc/honjo",
    "/etc/hosting-agent",
    "/var/lib/agent-vault",
    "/var/lib/honjo-agent",
    "/root",
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/boot",
    "/usr/bin",
];

fn check_forbidden_prefix(path_str: &str) -> Result<(), String> {
    for forbidden in FORBIDDEN_PREFIXES {
        if path_str == *forbidden || path_str.starts_with(&format!("{forbidden}/")) {
            return Err(format!("path touches forbidden prefix '{forbidden}'"));
        }
    }
    Ok(())
}

pub fn validate_strict_posix_path(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.len() > 4096 {
        return Err(String::from("path length must be 1..=4096 bytes"));
    }
    if raw.contains('\0') || raw.contains('\\') || !raw.starts_with('/') {
        return Err(String::from(
            "path must be absolute POSIX without null bytes or backslashes",
        ));
    }

    for seg in raw.split('/') {
        if seg == "." || seg == ".." {
            return Err(String::from(
                "dot and parent traversal segments are forbidden",
            ));
        }
    }

    let trimmed = if raw.len() > 1 {
        raw.trim_end_matches('/')
    } else {
        raw
    };
    if trimmed.is_empty() || trimmed == "/" {
        return Err(String::from(
            "root directory '/' is never a valid scoped target",
        ));
    }

    check_forbidden_prefix(trimmed)?;

    Ok(String::from(trimmed))
}

pub fn map_onto_fs_root(fs_root: &Path, logical_posix: &str) -> PathBuf {
    fs_root.join(logical_posix.trim_start_matches('/'))
}

pub fn resolve_scoped_file(
    fs_root: &Path,
    scoped_docroot: &str,
    vhost_config_path: &str,
    requested_path: &str,
) -> Result<PathBuf, String> {
    let clean_docroot = validate_strict_posix_path(scoped_docroot)?;
    let clean_vhost = validate_strict_posix_path(vhost_config_path)?;
    let clean_target = validate_strict_posix_path(requested_path)?;

    let canonical_docroot = fs::canonicalize(map_onto_fs_root(fs_root, &clean_docroot))
        .map_err(|e| format!("failed to canonicalize scoped docroot: {e}"))?;

    let canonical_target = fs::canonicalize(map_onto_fs_root(fs_root, &clean_target))
        .map_err(|e| format!("failed to canonicalize target file: {e}"))?;
    let canon_root = fs::canonicalize(fs_root).unwrap_or_else(|_| fs_root.to_path_buf());
    if let Ok(rel) = canonical_target.strip_prefix(&canon_root) {
        let logical = format!("/{}", rel.to_string_lossy().replace('\\', "/"));
        check_forbidden_prefix(&logical)?;
    }

    if canonical_target.starts_with(&canonical_docroot) {
        return Ok(canonical_target);
    }

    if let Ok(canonical_vhost) = fs::canonicalize(map_onto_fs_root(fs_root, &clean_vhost)) {
        if canonical_target == canonical_vhost {
            return Ok(canonical_target);
        }
    }

    Err(format!(
        "target '{}' resolves outside scoped docroot '{}'",
        clean_target, clean_docroot
    ))
}

pub fn resolve_scoped_directory(
    fs_root: &Path,
    scoped_docroot: &str,
    requested_dir: &str,
) -> Result<PathBuf, String> {
    let clean_docroot = validate_strict_posix_path(scoped_docroot)?;
    let clean_dir = validate_strict_posix_path(requested_dir)?;

    let canonical_docroot = fs::canonicalize(map_onto_fs_root(fs_root, &clean_docroot))
        .map_err(|e| format!("failed to canonicalize scoped docroot: {e}"))?;
    let canonical_dir = fs::canonicalize(map_onto_fs_root(fs_root, &clean_dir))
        .map_err(|e| format!("failed to canonicalize target directory: {e}"))?;
    let canon_root = fs::canonicalize(fs_root).unwrap_or_else(|_| fs_root.to_path_buf());
    if let Ok(rel) = canonical_dir.strip_prefix(&canon_root) {
        let logical = format!("/{}", rel.to_string_lossy().replace('\\', "/"));
        check_forbidden_prefix(&logical)?;
    }

    if !canonical_dir.starts_with(&canonical_docroot) {
        return Err(format!(
            "directory '{}' resolves outside scoped docroot '{}'",
            clean_dir, clean_docroot
        ));
    }

    Ok(canonical_dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_root(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "honjo-pathguard-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp root");
        dir
    }

    #[test]
    fn blocks_dot_dot_and_forbidden_prefixes() {
        assert!(validate_strict_posix_path("../etc/passwd").is_err());
        assert!(validate_strict_posix_path("/var/www/a/../../etc/passwd").is_err());
        assert!(validate_strict_posix_path("/etc/shadow").is_err());
        assert!(validate_strict_posix_path("/etc/passwd").is_err());
        assert!(validate_strict_posix_path("/etc/sudoers").is_err());
        assert!(validate_strict_posix_path("/etc/honjo/node-01.key").is_err());
        assert!(validate_strict_posix_path("/var/lib/honjo-agent/webroot-baseline.json").is_err());
        assert!(validate_strict_posix_path("/root/.ssh/id_rsa").is_err());
        assert!(validate_strict_posix_path("/proc/self/environ").is_err());
        assert!(validate_strict_posix_path("/sys/class/dmi/id").is_err());
        assert!(validate_strict_posix_path("/dev/sda").is_err());
        assert!(validate_strict_posix_path("/run/secrets/token").is_err());
        assert!(validate_strict_posix_path("/var/lib/agent-vault/job1/file").is_err());
        assert!(validate_strict_posix_path("/etc/hosting-agent/cert.key").is_err());
        assert!(validate_strict_posix_path("/var/www/tenant/index.php").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn blocks_symlink_escaping_docroot() {
        use std::os::unix::fs::symlink;

        let root = make_temp_root("symlink");
        let docroot = root.join("var/www/tenant-a/public_html");
        let outside = root.join("etc");
        let vhost_dir = root.join("etc/nginx/sites-enabled");
        fs::create_dir_all(&docroot).expect("docroot");
        fs::create_dir_all(&vhost_dir).expect("vhost dir");

        fs::write(docroot.join("index.php"), "<?php echo 'ok';").expect("write index");
        fs::write(outside.join("passwd"), "root:x:0:0").expect("write passwd");
        fs::write(vhost_dir.join("tenant-a.conf"), "server {}").expect("write vhost");
        symlink(outside.join("passwd"), docroot.join("escape.txt")).expect("create symlink");

        let ok_res = resolve_scoped_file(
            &root,
            "/var/www/tenant-a/public_html",
            "/etc/nginx/sites-enabled/tenant-a.conf",
            "/var/www/tenant-a/public_html/index.php",
        );
        assert!(ok_res.is_ok());

        let escape_res = resolve_scoped_file(
            &root,
            "/var/www/tenant-a/public_html",
            "/etc/nginx/sites-enabled/tenant-a.conf",
            "/var/www/tenant-a/public_html/escape.txt",
        );
        let _ = fs::remove_dir_all(&root);
        assert!(escape_res.is_err());
    }
}
