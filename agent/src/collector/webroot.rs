//! Bounded webroot delta collector. Tracks per-file SHA-256 baselines between telemetry cycles so
//! Hub triage can derive deterministic `quarantine_file` precondition digests from observed state.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use sha2::{Digest, Sha256};

use crate::contracts::{
    CollectorSource, CollectorWarning, DeltaChangeKind, DomainInventoryItem, WebrootDeltaItem,
};
use crate::diagnostics::path_guard;

const MAX_FILES_PER_SCAN: usize = 50_000;
const MAX_DEPTH: usize = 32;
const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const MAX_DELTAS: usize = 5_000;
const BASELINE_REL_PATH: &str = "var/lib/honjo-agent/webroot-baseline.json";

pub fn collect_webroot_deltas(
    root: &Path,
    domains: &[DomainInventoryItem],
    warnings: &mut Vec<CollectorWarning>,
) -> Vec<WebrootDeltaItem> {
    let baseline_path = root.join(BASELINE_REL_PATH);
    let previous = match load_baseline(&baseline_path, warnings) {
        Some(map) => map,
        None => {
            // First scan (or corrupt baseline): establish the baseline without emitting deltas.
            let current = scan_tree(root, domains, &BTreeMap::new(), &mut Vec::new(), true);
            if let Err(err) = save_baseline(&baseline_path, &current) {
                warnings.push(CollectorWarning {
                    collector: CollectorSource::WebrootDeltas,
                    path: baseline_path.display().to_string(),
                    reason: err,
                });
            }
            return Vec::new();
        }
    };

    let mut deltas: Vec<WebrootDeltaItem> = Vec::new();
    let current = scan_tree(root, domains, &previous, &mut deltas, false);
    if let Err(err) = save_baseline(&baseline_path, &current) {
        warnings.push(CollectorWarning {
            collector: CollectorSource::WebrootDeltas,
            path: baseline_path.display().to_string(),
            reason: err,
        });
    }
    deltas
}

fn open_no_follow_dir(path: &Path) -> std::io::Result<File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY);
    }
    opts.open(path)
}

fn open_no_follow_file(path: &Path) -> std::io::Result<File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
}

fn stream_sha256_bounded(file: File, max_bytes: u64) -> Result<(String, u64), ()> {
    let mut reader = file.take(max_bytes.saturating_add(1));
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    let mut total: u64 = 0;
    loop {
        let n = reader.read(&mut buf).map_err(|_| ())?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(());
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok((hex, total))
}

fn scan_tree(
    root: &Path,
    domains: &[DomainInventoryItem],
    previous: &BTreeMap<String, String>,
    deltas: &mut Vec<WebrootDeltaItem>,
    baseline_only: bool,
) -> BTreeMap<String, String> {
    let mut current: BTreeMap<String, String> = BTreeMap::new();
    let mut visited_total = 0_usize;
    let mut seen_domains = BTreeSet::new();

    for domain in domains {
        if deltas.len() >= MAX_DELTAS || visited_total >= MAX_FILES_PER_SCAN {
            break;
        }
        let dedupe_key = format!("{}|{}", domain.domain.to_ascii_lowercase(), domain.docroot);
        if !seen_domains.insert(dedupe_key) {
            continue;
        }
        let Ok(clean_docroot) = path_guard::validate_strict_posix_path(&domain.docroot) else {
            continue;
        };
        let docroot_disk = path_guard::map_onto_fs_root(root, &clean_docroot);
        let Ok(canonical_docroot) = fs::canonicalize(&docroot_disk) else {
            continue;
        };
        if !canonical_docroot
            .starts_with(fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf()))
        {
            continue;
        }

        let mut queue: Vec<(PathBuf, usize)> = vec![(canonical_docroot.clone(), 0)];
        while let Some((dir, depth)) = queue.pop() {
            if depth > MAX_DEPTH
                || visited_total >= MAX_FILES_PER_SCAN
                || deltas.len() >= MAX_DELTAS
            {
                break;
            }
            let Ok(dir_file) = open_no_follow_dir(&dir) else {
                continue;
            };
            let Ok(dir_meta) = dir_file.metadata() else {
                continue;
            };
            if !dir_meta.is_dir() {
                continue;
            }
            drop(dir_file);
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            let mut paths: Vec<PathBuf> = entries
                .take(MAX_FILES_PER_SCAN.saturating_sub(visited_total))
                .flatten()
                .map(|e| e.path())
                .collect();
            paths.sort();

            for entry_path in paths {
                if visited_total >= MAX_FILES_PER_SCAN || deltas.len() >= MAX_DELTAS {
                    break;
                }
                visited_total += 1;
                let Ok(meta) = fs::symlink_metadata(&entry_path) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if meta.is_dir() {
                    queue.push((entry_path, depth + 1));
                    continue;
                }
                if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
                    continue;
                }
                let Ok(file) = open_no_follow_file(&entry_path) else {
                    continue;
                };
                let Ok(fmeta) = file.metadata() else {
                    continue;
                };
                if !fmeta.is_file() || fmeta.len() > MAX_FILE_BYTES {
                    continue;
                }
                let Ok((sha, size_bytes)) = stream_sha256_bounded(file, MAX_FILE_BYTES) else {
                    continue;
                };
                let rel = entry_path
                    .strip_prefix(&canonical_docroot)
                    .unwrap_or(&entry_path)
                    .to_string_lossy()
                    .replace('\\', "/");
                let logical = if clean_docroot == "/" {
                    format!("/{rel}")
                } else {
                    format!("{}/{}", clean_docroot.trim_end_matches('/'), rel)
                };
                let key = baseline_key(&domain.domain, &logical);
                current.insert(key.clone(), sha.clone());

                if baseline_only {
                    continue;
                }
                let change = match previous.get(&key) {
                    None => Some(DeltaChangeKind::Created),
                    Some(old) if old != &sha => Some(DeltaChangeKind::Modified),
                    Some(_) => None,
                };
                if let Some(change_type) = change {
                    let modified_at =
                        os_info_format(fmeta.modified().unwrap_or(SystemTime::UNIX_EPOCH));
                    deltas.push(WebrootDeltaItem {
                        domain: domain.domain.clone(),
                        path: logical,
                        change_type,
                        sha256: sha,
                        size_bytes,
                        modified_at,
                    });
                }
            }
        }
    }

    current
}

fn os_info_format(time: SystemTime) -> String {
    crate::collector::os_info::format_utc_rfc3339(time)
}

fn baseline_key(domain: &str, logical_path: &str) -> String {
    format!("{}|{}", domain.to_ascii_lowercase(), logical_path)
}

fn load_baseline(
    path: &Path,
    warnings: &mut Vec<CollectorWarning>,
) -> Option<BTreeMap<String, String>> {
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(_) => return None,
    };
    match serde_json::from_str::<BTreeMap<String, String>>(&raw) {
        Ok(map) => Some(map),
        Err(err) => {
            warnings.push(CollectorWarning {
                collector: CollectorSource::WebrootDeltas,
                path: path.display().to_string(),
                reason: format!("webroot baseline is corrupt; reinitializing: {err}"),
            });
            None
        }
    }
}

fn save_baseline(path: &Path, map: &BTreeMap<String, String>) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create webroot baseline directory: {e}"))?;
    }
    let bytes = serde_json::to_vec(map)
        .map_err(|e| format!("failed to serialize webroot baseline: {e}"))?;
    let tmp = path.with_file_name(format!(
        ".{}.tmp-{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("baseline"),
        std::process::id()
    ));
    let _ = fs::remove_file(&tmp);
    {
        use std::io::Write;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("failed to create webroot baseline temp file: {e}"))?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|e| format!("failed to write webroot baseline: {e}"))?;
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed to publish webroot baseline: {e}")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::{DomainInventoryItem, WebServerKind};
    use crate::crypto::sha256_hex;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_root(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "honjo-webroot-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("temp root");
        dir
    }

    fn domain(name: &str, docroot: &str) -> DomainInventoryItem {
        DomainInventoryItem {
            domain: String::from(name),
            docroot: String::from(docroot),
            web_server: WebServerKind::Nginx,
            runtime_version: None,
            vhost_config_path: String::from("/etc/nginx/sites-enabled/tenant.conf"),
            is_live: None,
            live_reason: None,
            php_runtime: None,
            php_source: None,
            ssl_enabled: None,
            cert_file: None,
            app_stack: None,
        }
    }

    #[test]
    fn reports_created_and_modified_deltas_after_baseline() {
        let root = temp_root("deltas");
        let docroot_rel = "var/www/tenant-a/public_html";
        let docroot = root.join(docroot_rel);
        fs::create_dir_all(docroot.join("uploads")).expect("docroot");
        fs::write(
            docroot.join("uploads/shell.php"),
            "<?php eval($_POST['x']); ?>",
        )
        .expect("seed");

        let domains = vec![domain(
            "tenant-a.example.com",
            "/var/www/tenant-a/public_html",
        )];
        let mut warnings = Vec::new();
        let first = collect_webroot_deltas(&root, &domains, &mut warnings);
        assert!(warnings.is_empty(), "warnings={warnings:?}");
        assert!(first.is_empty(), "baseline scan must not emit deltas");

        fs::write(
            docroot.join("uploads/shell.php"),
            "<?php system($_GET['c']); ?>",
        )
        .expect("modify");
        fs::write(docroot.join("uploads/new.php"), "<?php phpinfo(); ?>").expect("create");

        let second = collect_webroot_deltas(&root, &domains, &mut warnings);
        assert_eq!(second.len(), 2);
        let by_path: BTreeMap<_, _> = second
            .iter()
            .map(|d| (d.path.as_str(), (d.change_type, d.sha256.as_str())))
            .collect();
        let modified_path = "/var/www/tenant-a/public_html/uploads/shell.php";
        let created_path = "/var/www/tenant-a/public_html/uploads/new.php";
        assert_eq!(
            by_path.get(modified_path).map(|v| v.0),
            Some(DeltaChangeKind::Modified)
        );
        assert_eq!(
            by_path.get(created_path).map(|v| v.0),
            Some(DeltaChangeKind::Created)
        );
        assert_eq!(
            by_path.get(created_path).map(|v| v.1),
            Some(sha256_hex(b"<?php phpinfo(); ?>").as_str())
        );

        let third = collect_webroot_deltas(&root, &domains, &mut warnings);
        assert!(third.is_empty(), "unchanged tree must emit no deltas");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn skips_symlinks_and_reports_corrupt_baseline() {
        let root = temp_root("symlink");
        let docroot = root.join("var/www/tenant-a/public_html");
        fs::create_dir_all(&docroot).expect("docroot");
        fs::write(docroot.join("ok.txt"), "ok").expect("write");
        let baseline_dir = root.join("var/lib/honjo-agent");
        fs::create_dir_all(&baseline_dir).expect("baseline dir");
        fs::write(baseline_dir.join("webroot-baseline.json"), "not-json").expect("corrupt");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink("/etc/passwd", docroot.join("escape.php")).expect("symlink");
        }

        let domains = vec![domain(
            "tenant-a.example.com",
            "/var/www/tenant-a/public_html",
        )];
        let mut warnings = Vec::new();
        let deltas = collect_webroot_deltas(&root, &domains, &mut warnings);
        assert!(deltas.is_empty(), "baseline scan emits none");
        assert!(
            warnings
                .iter()
                .any(|w| w.reason.contains("corrupt")
                    && w.collector == CollectorSource::WebrootDeltas)
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn skips_files_exceeding_max_file_bytes_during_streaming_hash() {
        let root = temp_root("oversized");
        let docroot = root.join("var/www/tenant-a/public_html");
        fs::create_dir_all(&docroot).expect("docroot");
        let small_file = docroot.join("small.txt");
        let big_file = docroot.join("big.bin");
        fs::write(&small_file, b"ok").expect("small");
        fs::write(&big_file, vec![b'a'; (MAX_FILE_BYTES + 1) as usize]).expect("big");

        let domains = vec![domain(
            "tenant-a.example.com",
            "/var/www/tenant-a/public_html",
        )];
        let mut warnings = Vec::new();
        let _ = collect_webroot_deltas(&root, &domains, &mut warnings);

        fs::write(&small_file, b"changed").expect("modify small");
        let deltas = collect_webroot_deltas(&root, &domains, &mut warnings);
        assert_eq!(deltas.len(), 1);
        assert!(deltas[0].path.ends_with("small.txt"));

        let f = open_no_follow_file(&big_file).expect("open big");
        assert!(stream_sha256_bounded(f, MAX_FILE_BYTES).is_err());

        let _ = fs::remove_dir_all(&root);
    }
}
