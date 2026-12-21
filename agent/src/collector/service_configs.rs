//! Deterministic service configuration digests reported to the Hub for reload_svc preconditions.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::contracts::ServiceConfigDigest;
use crate::crypto::sha256_hex;

pub const ALLOWED_SERVICES: &[&str] = &["nginx", "lsws", "apache2", "php-fpm"];

const MAX_CONFIG_FILES: usize = 4_000;
const MAX_CONFIG_FILE_BYTES: u64 = 2 * 1024 * 1024;

pub fn collect_service_config_digests(root: &Path) -> Vec<ServiceConfigDigest> {
    let mut out = Vec::new();
    for service in ALLOWED_SERVICES {
        if let Ok(digest) = service_config_digest(root, service) {
            out.push(ServiceConfigDigest {
                service_name: String::from(*service),
                digest,
            });
        }
    }
    out
}

/// SHA-256 over sorted `relative_path\0content\0` entries for a service's configuration files.
pub fn service_config_digest(root: &Path, service: &str) -> Result<String, String> {
    if !ALLOWED_SERVICES.contains(&service) {
        return Err(format!("service '{service}' is not allowlisted"));
    }
    let paths = service_config_paths(root, service);
    if paths.is_empty() {
        return Err(format!(
            "no configuration files found for service '{service}'"
        ));
    }

    let root_canon =
        fs::canonicalize(root).map_err(|e| format!("failed to canonicalize root: {e}"))?;
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    for path in paths {
        if entries.len() >= MAX_CONFIG_FILES {
            break;
        }
        let Ok(canon) = fs::canonicalize(&path) else {
            continue;
        };
        if !canon.starts_with(&root_canon) {
            continue;
        }
        let meta = match fs::metadata(&canon) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if !meta.is_file() || meta.len() > MAX_CONFIG_FILE_BYTES {
            continue;
        }
        let Ok(file) = File::open(&canon) else {
            continue;
        };
        let mut content = Vec::new();
        if file
            .take(MAX_CONFIG_FILE_BYTES + 1)
            .read_to_end(&mut content)
            .is_err()
        {
            continue;
        }
        if content.len() as u64 > MAX_CONFIG_FILE_BYTES {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        entries.push((rel, content));
    }

    entries.sort_by(|a, b| a.0.cmp(&b.0));
    if entries.is_empty() {
        return Err(format!(
            "no readable configuration files for service '{service}'"
        ));
    }

    let mut bytes: Vec<u8> = Vec::new();
    for (rel, content) in entries {
        bytes.extend_from_slice(rel.as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(&content);
        bytes.push(0);
    }
    Ok(sha256_hex(&bytes))
}

fn service_config_paths(root: &Path, service: &str) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = Vec::new();
    match service {
        "nginx" => {
            push_file(root, "etc/nginx/nginx.conf", &mut files);
            push_dir_files(root, "etc/nginx/conf.d", &mut files);
            push_dir_files(root, "etc/nginx/sites-enabled", &mut files);
        }
        "apache2" => {
            push_file(root, "etc/apache2/apache2.conf", &mut files);
            push_file(root, "etc/apache2/ports.conf", &mut files);
            push_dir_files(root, "etc/apache2/sites-enabled", &mut files);
            push_dir_files(root, "etc/apache2/conf-enabled", &mut files);
            push_dir_files(root, "etc/apache2/mods-enabled", &mut files);
        }
        "lsws" => {
            push_file(root, "usr/local/lsws/conf/httpd_config.conf", &mut files);
            let vhosts = root.join("usr/local/lsws/conf/vhosts");
            if let Ok(entries) = fs::read_dir(&vhosts) {
                for entry in entries.take(1000).flatten() {
                    push_file_path(&entry.path().join("vhconf.conf"), &mut files);
                }
            }
        }
        "php-fpm" => {
            collect_php_fpm_paths(root, &mut files);
        }
        _ => {}
    }
    files
}

fn collect_php_fpm_paths(root: &Path, files: &mut Vec<PathBuf>) {
    let php_root = root.join("etc/php");
    let Ok(versions) = fs::read_dir(&php_root) else {
        return;
    };
    for version in versions.take(16).flatten() {
        let fpm = version.path().join("fpm");
        push_file_path(&fpm.join("php-fpm.conf"), files);
        push_dir_files_abs(&fpm.join("pool.d"), files);
    }
}

fn push_file(root: &Path, rel: &str, files: &mut Vec<PathBuf>) {
    push_file_path(&root.join(rel), files);
}

fn push_file_path(path: &Path, files: &mut Vec<PathBuf>) {
    if path.is_file() {
        files.push(path.to_path_buf());
    }
}

fn push_dir_files(root: &Path, rel: &str, files: &mut Vec<PathBuf>) {
    push_dir_files_abs(&root.join(rel), files);
}

fn push_dir_files_abs(dir: &Path, files: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries
        .take(MAX_CONFIG_FILES)
        .flatten()
        .map(|e| e.path())
        .collect();
    paths.sort();
    for path in paths {
        push_file_path(&path, files);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_root(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("honjo-svc-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("temp root");
        dir
    }

    #[test]
    fn service_digest_changes_with_config_content() {
        let root = temp_root("digest");
        let nginx = root.join("etc/nginx");
        fs::create_dir_all(nginx.join("sites-enabled")).expect("dirs");
        fs::write(nginx.join("nginx.conf"), "worker_processes 1;\n").expect("write");
        fs::write(
            nginx.join("sites-enabled/tenant.conf"),
            "server { server_name a.example.com; }\n",
        )
        .expect("write");

        let first = service_config_digest(&root, "nginx").expect("digest");
        let second = service_config_digest(&root, "nginx").expect("digest");
        assert_eq!(first, second);

        fs::write(nginx.join("nginx.conf"), "worker_processes 2;\n").expect("write");
        let third = service_config_digest(&root, "nginx").expect("digest");
        assert_ne!(first, third);

        let collected = collect_service_config_digests(&root);
        assert!(collected.iter().any(|d| d.service_name == "nginx"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_unknown_service() {
        let root = temp_root("unknown");
        assert!(service_config_digest(&root, "sshd").is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn includes_intra_root_symlinks_and_ignores_escaping_symlinks() {
        use std::os::unix::fs::symlink;

        let root = temp_root("symlink");
        let outside = temp_root("symlink-outside");
        let outside_file = outside.join("secret.conf");
        fs::write(
            &outside_file,
            "server { server_name secret.example.com; }\n",
        )
        .expect("outside write");

        let nginx = root.join("etc/nginx");
        fs::create_dir_all(nginx.join("sites-available")).expect("sites-available");
        fs::create_dir_all(nginx.join("sites-enabled")).expect("sites-enabled");
        let target = nginx.join("sites-available/tenant.conf");
        fs::write(&target, "server { server_name tenant.example.com; }\n").expect("target write");
        symlink(
            "../sites-available/tenant.conf",
            nginx.join("sites-enabled/tenant.conf"),
        )
        .expect("intra-root symlink");

        let digest_v1 = service_config_digest(&root, "nginx").expect("digest v1");

        // Modifying the symlink target inside root must change the digest.
        fs::write(
            &target,
            "server { server_name tenant.example.com; return 403; }\n",
        )
        .expect("target update");
        let digest_v2 = service_config_digest(&root, "nginx").expect("digest v2");
        assert_ne!(digest_v1, digest_v2);

        // Adding a symlink that escapes root must be ignored.
        symlink(&outside_file, nginx.join("sites-enabled/escape.conf")).expect("escaping symlink");
        let digest_with_escape = service_config_digest(&root, "nginx").expect("digest with escape");
        assert_eq!(digest_v2, digest_with_escape);

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }
}
