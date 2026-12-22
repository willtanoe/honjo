//! Read-only Nginx, Apache, and LiteSpeed vhost discovery bounded to 256 KiB per file.
//! Unreadable or malformed configs are recorded in collector_warnings so remaining vhosts still scan.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::contracts::{
    CollectorSource, CollectorWarning, DomainAppStack, DomainInventoryItem, WebServerKind,
};

const MAX_VHOST_FILE_BYTES: u64 = 256 * 1024;
const MAX_VHOST_FILES_PER_DIR: usize = 2_000;

struct VhostDirTarget {
    rel_dir: &'static str,
    server_kind: WebServerKind,
}

const VHOST_SCAN_TARGETS: &[VhostDirTarget] = &[
    VhostDirTarget {
        rel_dir: "etc/nginx/sites-enabled",
        server_kind: WebServerKind::Nginx,
    },
    VhostDirTarget {
        rel_dir: "etc/nginx/conf.d",
        server_kind: WebServerKind::Nginx,
    },
    VhostDirTarget {
        rel_dir: "etc/apache2/sites-enabled",
        server_kind: WebServerKind::Apache2,
    },
    VhostDirTarget {
        rel_dir: "etc/httpd/conf.d",
        server_kind: WebServerKind::Apache2,
    },
    VhostDirTarget {
        rel_dir: "usr/local/lsws/conf/vhosts",
        server_kind: WebServerKind::Lsws,
    },
];

pub fn discover_domains(
    root: &Path,
    warnings: &mut Vec<CollectorWarning>,
) -> Vec<DomainInventoryItem> {
    let mut discovered = Vec::new();
    let mut seen_domains = BTreeSet::new();
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());

    // 1. Parse LiteSpeed / OpenLiteSpeed / CyberPanel httpd_config.conf first so $VH_ROOT
    //    and listener domain mappings are resolved accurately.
    for mut item in discover_lsws_from_httpd_config(root, &canon_root, warnings) {
        let dedupe_key = item.domain.to_ascii_lowercase();
        if seen_domains.insert(dedupe_key) {
            let (live, reason) = evaluate_site_live_status(root, &item.docroot, &item.domain, None);
            if item.is_live.is_none() {
                item.is_live = Some(live);
                item.live_reason = Some(reason);
            }
            discovered.push(item);
        }
    }

    for target in VHOST_SCAN_TARGETS {
        let dir_path = root.join(target.rel_dir);
        if !dir_path.exists() {
            continue;
        }

        let files = collect_candidate_files(&dir_path, warnings);
        for file_path in files {
            match parse_vhost_file(&canon_root, &file_path, target.server_kind) {
                Ok(items) => {
                    for mut item in items {
                        let dedupe_key = item.domain.to_ascii_lowercase();
                        if seen_domains.insert(dedupe_key) {
                            let (live, reason) =
                                evaluate_site_live_status(root, &item.docroot, &item.domain, None);
                            item.is_live = Some(live);
                            item.live_reason = Some(reason);
                            if item.php_runtime.is_none() {
                                item.php_runtime = item.runtime_version.clone();
                            }
                            discovered.push(item);
                        }
                    }
                }
                Err(reason) => {
                    warnings.push(CollectorWarning {
                        collector: CollectorSource::VhostDiscovery,
                        path: file_path.display().to_string(),
                        reason,
                    });
                }
            }
        }
    }

    discovered
}

#[derive(Default)]
struct LswsHttpdVhost {
    vh_root: Option<String>,
    config_file: Option<String>,
}

fn read_bounded_utf8_in_root(canon_root: &Path, file_path: &Path) -> Result<String, String> {
    let canon_file = fs::canonicalize(file_path)
        .map_err(|e| format!("failed to canonicalize config file: {e}"))?;
    if !canon_file.starts_with(canon_root) {
        return Err(String::from("config symlink escapes filesystem root"));
    }
    let file = File::open(&canon_file).map_err(|e| format!("failed to open config file: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat config file: {e}"))?;
    if !meta.is_file() {
        return Err(String::from("config path is not a regular file"));
    }
    if meta.len() > MAX_VHOST_FILE_BYTES {
        return Err(format!(
            "config file size {} exceeds {} bytes limit",
            meta.len(),
            MAX_VHOST_FILE_BYTES
        ));
    }
    let mut raw = Vec::new();
    file.take(MAX_VHOST_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| format!("failed to read config file: {e}"))?;
    if raw.len() as u64 > MAX_VHOST_FILE_BYTES {
        return Err(format!(
            "config file exceeds {} bytes limit during read",
            MAX_VHOST_FILE_BYTES
        ));
    }
    String::from_utf8(raw).map_err(|e| format!("config file is not valid UTF-8: {e}"))
}

fn discover_lsws_from_httpd_config(
    root: &Path,
    canon_root: &Path,
    warnings: &mut Vec<CollectorWarning>,
) -> Vec<DomainInventoryItem> {
    let httpd_conf = root.join("usr/local/lsws/conf/httpd_config.conf");
    if !httpd_conf.exists() {
        return Vec::new();
    }
    let content = match read_bounded_utf8_in_root(canon_root, &httpd_conf) {
        Ok(c) => c,
        Err(reason) => {
            warnings.push(CollectorWarning {
                collector: CollectorSource::VhostDiscovery,
                path: httpd_conf.display().to_string(),
                reason,
            });
            return Vec::new();
        }
    };

    let mut vhosts: BTreeMap<String, LswsHttpdVhost> = BTreeMap::new();
    let mut listener_maps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut ssl_listener_domains: BTreeSet<String> = BTreeSet::new();
    let mut active_vh: Option<String> = None;
    let mut in_listener = false;
    let mut listener_is_ssl = false;
    let mut listener_current_maps: Vec<String> = Vec::new();
    let mut depth: usize = 0;
    let global_php_runtime = extract_lsws_php_runtime(&content);

    for raw_line in content.lines() {
        let line = strip_hash_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.ends_with('{') {
            depth += 1;
            let header = line.trim_end_matches('{').trim();
            let mut parts = header.split_whitespace();
            let kind = parts.next().unwrap_or("").to_ascii_lowercase();
            if depth == 1 && kind == "virtualhost" {
                if let Some(name) = parts.next() {
                    let key = name.to_string();
                    vhosts.entry(key.clone()).or_default();
                    active_vh = Some(key);
                }
            } else if depth == 1 && kind == "listener" {
                in_listener = true;
                let lname = parts.next().unwrap_or("").to_ascii_lowercase();
                listener_is_ssl = lname.contains("ssl") || lname.contains("443");
                listener_current_maps.clear();
            }
            continue;
        }
        if line == "}" {
            if depth == 1 {
                if in_listener && listener_is_ssl {
                    for d in listener_current_maps.drain(..) {
                        ssl_listener_domains.insert(d.to_ascii_lowercase());
                    }
                } else {
                    listener_current_maps.clear();
                }
                active_vh = None;
                in_listener = false;
                listener_is_ssl = false;
            }
            depth = depth.saturating_sub(1);
            continue;
        }

        let mut parts = line.split_whitespace();
        let Some(directive) = parts.next() else {
            continue;
        };
        if let Some(vh_name) = active_vh.as_ref() {
            if depth == 1 {
                if directive.eq_ignore_ascii_case("vhRoot") {
                    if let Some(val) = parts.next() {
                        let expanded =
                            expand_lsws_vars(&unquote(val), &format!("/home/{vh_name}"), vh_name);
                        vhosts.entry(vh_name.clone()).or_default().vh_root = Some(expanded);
                    }
                } else if directive.eq_ignore_ascii_case("configFile") {
                    if let Some(val) = parts.next() {
                        let vh_root_cur = vhosts
                            .get(vh_name)
                            .and_then(|v| v.vh_root.clone())
                            .unwrap_or_else(|| format!("/home/{vh_name}"));
                        let expanded = expand_lsws_vars(&unquote(val), &vh_root_cur, vh_name);
                        vhosts.entry(vh_name.clone()).or_default().config_file = Some(expanded);
                    }
                }
            }
        } else if in_listener && depth == 1 {
            if directive.eq_ignore_ascii_case("secure") {
                if parts.next() == Some("1") {
                    listener_is_ssl = true;
                }
            } else if directive.eq_ignore_ascii_case("address") {
                if let Some(addr) = parts.next() {
                    if addr.ends_with(":443") {
                        listener_is_ssl = true;
                    }
                }
            } else if directive.eq_ignore_ascii_case("map") {
                if let Some(vh_name) = parts.next() {
                    let entry = listener_maps.entry(vh_name.to_string()).or_default();
                    for raw_tok in parts {
                        for sub in raw_tok.split(',') {
                            let clean = unquote(sub.trim());
                            if is_valid_domain_token(&clean) {
                                if !entry.contains(&clean) {
                                    entry.push(clean.clone());
                                }
                                listener_current_maps.push(clean);
                            }
                        }
                    }
                }
            }
        }
    }

    let mut out = Vec::new();
    for (vh_name, vh) in vhosts {
        let mut domains = listener_maps.remove(&vh_name).unwrap_or_default();
        if domains.is_empty() && is_valid_domain_token(&vh_name) {
            domains.push(vh_name.clone());
        }
        if domains.is_empty() {
            continue;
        }
        let vh_root = vh
            .vh_root
            .unwrap_or_else(|| format!("/home/{}", domains[0]));
        let config_rel = vh
            .config_file
            .unwrap_or_else(|| format!("/usr/local/lsws/conf/vhosts/{vh_name}/vhconf.conf"));
        let config_disk = root.join(config_rel.trim_start_matches('/'));
        let (vhconf_text, vhconf_perm_denied) =
            match read_bounded_utf8_in_root(canon_root, &config_disk) {
                Ok(text) => (text, false),
                Err(err) => {
                    let lower = err.to_ascii_lowercase();
                    let denied = lower.contains("permission denied") || lower.contains("eacces");
                    (String::new(), denied)
                }
            };

        let mut docroot: Option<String> = None;
        let mut cert_file: Option<String> = None;
        let mut in_context = false;
        let mut inner_depth: usize = 0;

        for raw_line in vhconf_text.lines() {
            let line = strip_hash_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if line.ends_with('{') {
                inner_depth += 1;
                if line.to_ascii_lowercase().starts_with("context ") {
                    in_context = true;
                }
                continue;
            }
            if line == "}" {
                if inner_depth == 1 {
                    in_context = false;
                }
                inner_depth = inner_depth.saturating_sub(1);
                continue;
            }
            let mut parts = line.split_whitespace();
            let Some(directive) = parts.next() else {
                continue;
            };
            if !in_context && directive.eq_ignore_ascii_case("docRoot") {
                if let Some(val) = parts.next() {
                    let expanded = expand_lsws_vars(&unquote(val), &vh_root, &vh_name);
                    docroot = Some(expanded);
                }
            } else if directive.eq_ignore_ascii_case("certFile") {
                if let Some(val) = parts.next() {
                    cert_file = Some(expand_lsws_vars(&unquote(val), &vh_root, &vh_name));
                }
            }
        }
        let resolved_docroot = docroot
            .map(|d| expand_lsws_vars(&d, &vh_root, &vh_name))
            .unwrap_or_else(|| format!("{vh_root}/public_html"));
        let php_info = resolve_site_php_priority(
            root,
            &resolved_docroot,
            &vhconf_text,
            global_php_runtime.as_deref(),
        );
        let php_runtime = php_info.as_ref().map(|(ver, _)| ver.clone());
        let php_source = if vhconf_perm_denied
            && php_info
                .as_ref()
                .is_some_and(|(_, src)| *src == "server_default")
        {
            Some(String::from("server_default_permission_denied"))
        } else {
            php_info.as_ref().map(|(_, src)| String::from(*src))
        };
        for domain in domains {
            let (is_live, live_reason) =
                evaluate_site_live_status(root, &resolved_docroot, &domain, cert_file.as_deref());
            let has_ssl_listener = ssl_listener_domains.contains(&domain.to_ascii_lowercase());
            let ssl_enabled = cert_file.is_some()
                || has_ssl_listener
                || live_reason.to_ascii_lowercase().contains("ssl");
            let final_live_reason = if is_live && ssl_enabled && !live_reason.contains("ssl") {
                String::from("docroot + ssl")
            } else {
                live_reason
            };
            let app_stack = detect_docroot_app_stack(
                root,
                &resolved_docroot,
                WebServerKind::Lsws,
                php_runtime.as_deref(),
            );
            out.push(DomainInventoryItem {
                domain,
                docroot: resolved_docroot.clone(),
                web_server: WebServerKind::Lsws,
                runtime_version: php_runtime.clone(),
                vhost_config_path: config_rel.clone(),
                is_live: Some(is_live),
                live_reason: Some(final_live_reason),
                php_runtime: php_runtime.clone(),
                php_source: php_source.clone(),
                ssl_enabled: Some(ssl_enabled),
                cert_file: cert_file.clone(),
                app_stack: Some(app_stack),
            });
        }
    }
    out
}

fn expand_lsws_vars(raw: &str, vh_root: &str, vh_name: &str) -> String {
    raw.replace("$VH_ROOT", vh_root)
        .replace("$VH_NAME", vh_name)
        .replace("$SERVER_ROOT", "/usr/local/lsws")
}

fn extract_lsphp_tag(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    for (idx, _) in lower.match_indices("lsphp") {
        let rest = &lower[idx + "lsphp".len()..];
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.len() == 2 {
            let mut chars = digits.chars();
            let major = chars.next()?;
            if matches!(major, '7' | '8' | '5') {
                return Some(format!("lsphp{digits}"));
            }
        }
    }
    None
}

/// Extracts `lsphpXX` override from `<docroot>/.htaccess` (`AddHandler` / `SetHandler`).
pub fn extract_htaccess_php_runtime(htaccess_text: &str) -> Option<String> {
    for raw_line in htaccess_text.lines() {
        let line = strip_hash_comment(raw_line).trim();
        let lower = line.to_ascii_lowercase();
        if (lower.starts_with("addhandler") || lower.starts_with("sethandler"))
            && lower.contains("x-httpd-lsphp")
        {
            if let Some(tag) = extract_lsphp_tag(&lower) {
                return Some(tag);
            }
        }
    }
    None
}

const MAX_HTACCESS_BYTES: u64 = 256 * 1024;

fn read_bounded_htaccess(root: &Path, docroot: &str) -> Option<String> {
    let clean_docroot = docroot.trim_end_matches('/');
    let rel = format!("{clean_docroot}/.htaccess");
    let htaccess_path = root.join(rel.trim_start_matches('/'));
    let file = open_regular_nofollow(&htaccess_path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_HTACCESS_BYTES {
        return None;
    }
    let mut limited = std::io::Read::take(file, MAX_HTACCESS_BYTES + 1);
    let mut buf = Vec::new();
    if std::io::Read::read_to_end(&mut limited, &mut buf).is_err() {
        return None;
    }
    if buf.len() as u64 > MAX_HTACCESS_BYTES {
        return None;
    }
    String::from_utf8(buf).ok()
}

#[cfg(unix)]
fn open_regular_nofollow(path: &Path) -> std::io::Result<fs::File> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::FromRawFd;

    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "null byte in path"))?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { fs::File::from_raw_fd(fd) })
}

#[cfg(not(unix))]
fn open_regular_nofollow(path: &Path) -> std::io::Result<fs::File> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    fs::File::open(path)
}

/// Resolves active PHP runtime following LiteSpeed/CyberPanel priority:
/// 1. `<docroot>/.htaccess` override (`"htaccess"`)
/// 2. `vhconf.conf` scripthandler/extprocessor (`"vhost"`)
/// 3. Global `httpd_config.conf` scripthandler fallback (`"server_default"`)
pub fn resolve_site_php_priority(
    root: &Path,
    docroot: &str,
    vhconf_text: &str,
    httpd_global_php: Option<&str>,
) -> Option<(String, &'static str)> {
    if let Some(ht_text) = read_bounded_htaccess(root, docroot) {
        if let Some(tag) = extract_htaccess_php_runtime(&ht_text) {
            return Some((tag, "htaccess"));
        }
    }
    if let Some(tag) = extract_lsws_php_runtime(vhconf_text) {
        return Some((tag, "vhost"));
    }
    httpd_global_php.map(|tag| (tag.to_string(), "server_default"))
}

pub fn extract_lsws_php_runtime(vhconf_text: &str) -> Option<String> {
    let mut handler_name: Option<String> = None;
    let mut ext_paths: BTreeMap<String, String> = BTreeMap::new();
    let mut current_block: Option<String> = None;
    let mut current_ext: Option<String> = None;
    let mut depth: usize = 0;

    for raw_line in vhconf_text.lines() {
        let line = strip_hash_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.ends_with('{') {
            depth += 1;
            let header = line.trim_end_matches('{').trim();
            let mut parts = header.split_whitespace();
            let kind = parts.next().unwrap_or("").to_ascii_lowercase();
            if depth == 1 {
                current_block = Some(kind.clone());
                if kind == "extprocessor" {
                    current_ext = parts.next().map(|n| n.to_string());
                }
            }
            continue;
        }
        if line == "}" {
            if depth == 1 {
                current_block = None;
                current_ext = None;
            }
            depth = depth.saturating_sub(1);
            continue;
        }

        let mut parts = line.split_whitespace();
        let Some(directive) = parts.next() else {
            continue;
        };
        if current_block.as_deref() == Some("scripthandler")
            && directive.eq_ignore_ascii_case("add")
        {
            let target = parts.next().unwrap_or("");
            let ext = parts.next().unwrap_or("");
            if ext.eq_ignore_ascii_case("php") {
                if let Some(name) = target.strip_prefix("lsapi:") {
                    if !name.is_empty() {
                        handler_name = Some(name.to_string());
                    }
                }
            }
        } else if current_block.as_deref() == Some("extprocessor")
            && directive.eq_ignore_ascii_case("path")
        {
            if let (Some(ext_name), Some(bin_path)) = (current_ext.as_ref(), parts.next()) {
                if let Some(tag) = extract_lsphp_tag(bin_path) {
                    ext_paths.insert(ext_name.clone(), tag);
                }
            }
        }
    }

    if let Some(handler) = handler_name.as_deref() {
        if let Some(tag) = ext_paths.get(handler) {
            return Some(tag.clone());
        }
        if let Some(tag) = extract_lsphp_tag(handler) {
            return Some(tag);
        }
    }

    if let Some(tag) = ext_paths.values().next() {
        return Some(tag.clone());
    }

    extract_lsphp_tag(vhconf_text).or_else(|| detect_php_version(vhconf_text))
}

fn evaluate_site_live_status(
    root: &Path,
    docroot: &str,
    domain: &str,
    cert_file: Option<&str>,
) -> (bool, String) {
    let docroot_disk = root.join(docroot.trim_start_matches('/'));
    match fs::metadata(&docroot_disk) {
        Ok(meta) => {
            if !meta.is_dir() {
                return (false, String::from("docroot not a directory"));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            // Directory exists behind a restricted /home/<user> (0750) parent.
            return (true, String::from("docroot exists (restricted dir mode)"));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return (false, String::from("docroot not found"));
        }
        Err(_) => {
            return (false, String::from("missing docroot"));
        }
    }
    let has_content = match fs::read_dir(&docroot_disk) {
        Ok(entries) => entries.flatten().any(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| !n.is_empty() && !n.starts_with('.'))
        }),
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => true,
        Err(_) => false,
    };
    if !has_content {
        return (false, String::from("empty docroot"));
    }
    let has_ssl = cert_file
        .map(|p| root.join(p.trim_start_matches('/')).is_file())
        .unwrap_or(false)
        || root
            .join(format!("etc/letsencrypt/live/{domain}/fullchain.pem"))
            .is_file();
    if has_ssl {
        (true, String::from("docroot + ssl"))
    } else {
        (true, String::from("docroot active"))
    }
}

fn collect_candidate_files(dir_path: &Path, warnings: &mut Vec<CollectorWarning>) -> Vec<PathBuf> {
    let entries = match fs::read_dir(dir_path) {
        Ok(rd) => rd,
        Err(err) => {
            warnings.push(CollectorWarning {
                collector: CollectorSource::VhostDiscovery,
                path: dir_path.display().to_string(),
                reason: format!("failed to read vhost directory: {err}"),
            });
            return Vec::new();
        }
    };

    let mut files = Vec::new();
    for entry_res in entries.take(MAX_VHOST_FILES_PER_DIR) {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                warnings.push(CollectorWarning {
                    collector: CollectorSource::VhostDiscovery,
                    path: dir_path.display().to_string(),
                    reason: format!("failed to read directory entry: {err}"),
                });
                continue;
            }
        };

        let path = entry.path();
        if is_hidden_name(&path) {
            continue;
        }

        match fs::metadata(&path) {
            Ok(meta) if meta.is_file() => files.push(path),
            Ok(meta) if meta.is_dir() => {
                // LiteSpeed stores per-vhost configs as vhosts/<name>/vhconf.conf
                let nested = path.join("vhconf.conf");
                if nested.exists() {
                    files.push(nested);
                }
            }
            Ok(_) => {}
            Err(err) => {
                warnings.push(CollectorWarning {
                    collector: CollectorSource::VhostDiscovery,
                    path: path.display().to_string(),
                    reason: format!("failed to stat vhost entry: {err}"),
                });
            }
        }
    }

    files.sort();
    files
}

fn is_hidden_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|s| s.starts_with('.'))
}

fn parse_vhost_file(
    canon_root: &Path,
    file_path: &Path,
    server_kind: WebServerKind,
) -> Result<Vec<DomainInventoryItem>, String> {
    let canon_file = fs::canonicalize(file_path)
        .map_err(|e| format!("failed to canonicalize config file: {e}"))?;
    if !canon_file.starts_with(canon_root) {
        return Err(String::from("config symlink escapes filesystem root"));
    }
    let file = File::open(&canon_file).map_err(|e| format!("failed to open config file: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat config file: {e}"))?;
    if !meta.is_file() {
        return Err(String::from("config path is not a regular file"));
    }
    if meta.len() > MAX_VHOST_FILE_BYTES {
        return Err(format!(
            "config file size {} exceeds {} bytes limit",
            meta.len(),
            MAX_VHOST_FILE_BYTES
        ));
    }

    let mut raw = Vec::new();
    file.take(MAX_VHOST_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| format!("failed to read config file: {e}"))?;
    if raw.len() as u64 > MAX_VHOST_FILE_BYTES {
        return Err(format!(
            "config file exceeds {} bytes limit during read",
            MAX_VHOST_FILE_BYTES
        ));
    }
    let content =
        String::from_utf8(raw).map_err(|e| format!("config file is not valid UTF-8: {e}"))?;

    let config_path_str = file_path.display().to_string();
    match server_kind {
        WebServerKind::Nginx => parse_nginx_content(&content, &config_path_str),
        WebServerKind::Apache2 => parse_apache_content(&content, &config_path_str),
        WebServerKind::Lsws => parse_lsws_content(&content, &config_path_str),
        WebServerKind::Unknown => Ok(Vec::new()),
    }
}

#[derive(Default)]
struct VhostBlock {
    domains: Vec<String>,
    docroot: Option<String>,
    runtime: Option<String>,
}

fn parse_nginx_content(
    content: &str,
    config_path: &str,
) -> Result<Vec<DomainInventoryItem>, String> {
    let mut items = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut active_server: Option<VhostBlock> = None;
    let mut server_depth: Option<usize> = None;

    for raw_line in content.lines() {
        let line = strip_hash_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        // Handle block openings / directives / closings sequentially.
        let mut cursor = line;
        while !cursor.is_empty() {
            cursor = cursor.trim_start();
            if cursor.is_empty() {
                break;
            }
            if let Some(rest) = cursor.strip_prefix('}') {
                if stack.pop().is_none() {
                    return Err(String::from("unbalanced closing brace in nginx config"));
                }
                if server_depth == Some(stack.len() + 1) {
                    if let Some(block) = active_server.take() {
                        if !block.domains.is_empty() {
                            items.extend(build_items(
                                block.domains,
                                block.docroot,
                                WebServerKind::Nginx,
                                block.runtime,
                                config_path,
                            )?);
                        }
                    }
                    server_depth = None;
                }
                cursor = rest;
                continue;
            }

            let next_open = cursor.find('{');
            let next_close = cursor.find('}');
            let next_semi = cursor.find(';');

            let earliest = [
                next_open.map(|i| (i, '{')),
                next_close.map(|i| (i, '}')),
                next_semi.map(|i| (i, ';')),
            ]
            .into_iter()
            .flatten()
            .min_by_key(|(i, _)| *i);

            match earliest {
                Some((idx, '{')) => {
                    let header = cursor[..idx].trim();
                    let block_name = header.split_whitespace().next().unwrap_or("");
                    stack.push(block_name.to_ascii_lowercase());
                    if block_name == "server" && server_depth.is_none() {
                        server_depth = Some(stack.len());
                        active_server = Some(VhostBlock::default());
                    }
                    cursor = &cursor[idx + 1..];
                }
                Some((idx, ';')) => {
                    let stmt = cursor[..idx].trim();
                    if let (Some(block), Some(depth)) = (active_server.as_mut(), server_depth) {
                        let mut parts = stmt.split_whitespace();
                        if let Some(directive) = parts.next() {
                            if stack.len() == depth {
                                match directive {
                                    "server_name" => {
                                        for token in parts {
                                            if is_valid_domain_token(token) {
                                                block.domains.push(String::from(token));
                                            }
                                        }
                                    }
                                    "root" => {
                                        if let Some(path_tok) = parts.next() {
                                            block.docroot = Some(unquote(path_tok));
                                        }
                                    }
                                    "fastcgi_pass" => {
                                        let rest: Vec<&str> = parts.collect();
                                        if let Some(ver) = detect_php_version(&rest.join(" ")) {
                                            block.runtime = Some(ver);
                                        }
                                    }
                                    _ => {}
                                }
                            } else if directive == "fastcgi_pass" {
                                let rest: Vec<&str> = parts.collect();
                                if let Some(ver) = detect_php_version(&rest.join(" ")) {
                                    block.runtime = Some(ver);
                                }
                            }
                        }
                    }
                    cursor = &cursor[idx + 1..];
                }
                Some((idx, '}')) => {
                    cursor = &cursor[idx..];
                }
                _ => {
                    break;
                }
            }
        }
    }

    if !stack.is_empty() {
        return Err(String::from("unclosed block brace in nginx config"));
    }

    Ok(items)
}

fn parse_apache_content(
    content: &str,
    config_path: &str,
) -> Result<Vec<DomainInventoryItem>, String> {
    let mut items = Vec::new();
    let mut active_vhost: Option<VhostBlock> = None;
    let mut nested_depth: usize = 0;

    for raw_line in content.lines() {
        let line = strip_hash_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        let lower = line.to_ascii_lowercase();
        if lower.starts_with("<virtualhost") {
            active_vhost = Some(VhostBlock::default());
            nested_depth = 0;
            continue;
        }
        if lower.starts_with("</virtualhost>") {
            if let Some(block) = active_vhost.take() {
                if !block.domains.is_empty() {
                    items.extend(build_items(
                        block.domains,
                        block.docroot,
                        WebServerKind::Apache2,
                        block.runtime,
                        config_path,
                    )?);
                }
            }
            nested_depth = 0;
            continue;
        }
        if active_vhost.is_some() {
            if lower.starts_with("</") {
                nested_depth = nested_depth.saturating_sub(1);
                continue;
            }
            if lower.starts_with('<') {
                nested_depth += 1;
                continue;
            }
        }

        let Some(block) = active_vhost.as_mut() else {
            continue;
        };

        let mut parts = line.split_whitespace();
        let Some(directive) = parts.next() else {
            continue;
        };

        if nested_depth == 0
            && (directive.eq_ignore_ascii_case("ServerName")
                || directive.eq_ignore_ascii_case("ServerAlias"))
        {
            for token in parts {
                let clean = unquote(token);
                if is_valid_domain_token(&clean) {
                    block.domains.push(clean);
                }
            }
        } else if nested_depth == 0 && directive.eq_ignore_ascii_case("DocumentRoot") {
            block.docroot = parts.next().map(unquote).or(block.docroot.take());
        } else if directive.eq_ignore_ascii_case("SetHandler")
            || directive.eq_ignore_ascii_case("ProxyPassMatch")
        {
            let rest: Vec<&str> = parts.collect();
            if let Some(ver) = detect_php_version(&rest.join(" ")) {
                block.runtime = Some(ver);
            }
        }
    }

    Ok(items)
}

fn parse_lsws_content(
    content: &str,
    config_path: &str,
) -> Result<Vec<DomainInventoryItem>, String> {
    let mut items = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut vhost_depth: Option<usize> = None;
    let mut active_vhost: Option<VhostBlock> = None;
    let mut top_level = VhostBlock::default();

    for raw_line in content.lines() {
        let line = strip_hash_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.ends_with('{') {
            let header = line.trim_end_matches('{').trim();
            let block_name = header
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            stack.push(block_name.clone());
            if block_name == "virtualhost" && vhost_depth.is_none() {
                vhost_depth = Some(stack.len());
                active_vhost = Some(VhostBlock::default());
            }
            continue;
        }
        if line == "}" {
            stack.pop();
            if vhost_depth == Some(stack.len() + 1) {
                if let Some(block) = active_vhost.take() {
                    if !block.domains.is_empty() {
                        items.extend(build_items(
                            block.domains,
                            block.docroot,
                            WebServerKind::Lsws,
                            block.runtime,
                            config_path,
                        )?);
                    }
                }
                vhost_depth = None;
            }
            continue;
        }

        let in_context = stack.iter().any(|b| b == "context");
        let target_block = if let Some(block) = active_vhost.as_mut() {
            if stack.len() == vhost_depth.unwrap_or(0) && !in_context {
                Some(block)
            } else {
                None
            }
        } else if stack.is_empty() {
            Some(&mut top_level)
        } else {
            None
        };

        let mut parts = line.split_whitespace();
        let Some(directive) = parts.next() else {
            continue;
        };

        if let Some(block) = target_block {
            match directive {
                "vhDomain" | "vhAliases" => {
                    for raw_tok in parts {
                        for sub in raw_tok.split(',') {
                            let clean = unquote(sub.trim());
                            if is_valid_domain_token(&clean) {
                                block.domains.push(clean);
                            }
                        }
                    }
                }
                "docRoot" => {
                    if let Some(path_tok) = parts.next() {
                        block.docroot = Some(unquote(path_tok));
                    }
                }
                _ => {
                    if let Some(ver) = detect_php_version(line) {
                        block.runtime = Some(ver);
                    }
                }
            }
        } else if let Some(block) = active_vhost.as_mut() {
            if let Some(ver) = detect_php_version(line) {
                block.runtime = Some(ver);
            }
        }
    }

    if !top_level.domains.is_empty() {
        items.extend(build_items(
            top_level.domains,
            top_level.docroot,
            WebServerKind::Lsws,
            top_level.runtime,
            config_path,
        )?);
    }

    Ok(items)
}

fn build_items(
    domains: Vec<String>,
    docroot: Option<String>,
    web_server: WebServerKind,
    runtime_version: Option<String>,
    config_path: &str,
) -> Result<Vec<DomainInventoryItem>, String> {
    if domains.is_empty() {
        return Ok(Vec::new());
    }
    let Some(root_path) = docroot.filter(|p| !p.is_empty()) else {
        return Err(String::from(
            "vhost declares domain(s) without a valid docroot directive",
        ));
    };

    let mut out = Vec::with_capacity(domains.len());
    for domain in domains {
        out.push(DomainInventoryItem {
            domain,
            docroot: root_path.clone(),
            web_server,
            runtime_version: runtime_version.clone(),
            vhost_config_path: String::from(config_path),
            is_live: None,
            live_reason: None,
            php_runtime: runtime_version.clone(),
            php_source: None,
            ssl_enabled: None,
            cert_file: None,
            app_stack: Some(DomainAppStack {
                framework: String::from("unknown"),
                framework_version: None,
                webserver: String::from(webserver_label(web_server)),
                php_version: normalize_php_version_label(runtime_version.as_deref()),
            }),
        });
    }
    Ok(out)
}

fn strip_hash_comment(line: &str) -> &str {
    match line.find('#') {
        Some(idx) => &line[..idx],
        None => line,
    }
}

fn unquote(val: &str) -> String {
    String::from(val.trim().trim_matches('"').trim_matches('\''))
}

fn is_valid_domain_token(token: &str) -> bool {
    if token.is_empty()
        || token == "_"
        || token == "localhost"
        || token.starts_with('*')
        || token.starts_with('~')
        || token.len() > 253
    {
        return false;
    }
    token.contains('.')
        && token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

fn detect_php_version(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    for marker in ["lsphp", "php-fpm", "php"] {
        for (idx, _) in lower.match_indices(marker) {
            let after = &lower[idx + marker.len()..];
            let trimmed = after.trim_start_matches(['-', '_', '/']);
            let digits_and_dots: String = trimmed
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            if let Some(norm) = normalize_php_digits(&digits_and_dots) {
                return Some(format!("php-{norm}"));
            }
        }
    }
    None
}

fn normalize_php_digits(raw: &str) -> Option<String> {
    let clean = raw.trim_matches('.');
    if clean.is_empty() {
        return None;
    }
    if clean.contains('.') {
        return Some(String::from(clean));
    }
    if clean.len() == 2 {
        let mut chars = clean.chars();
        let major = chars.next()?;
        let minor = chars.next()?;
        return Some(format!("{major}.{minor}"));
    }
    None
}

const MAX_STACK_MARKER_BYTES: u64 = 128 * 1024;

fn webserver_label(kind: WebServerKind) -> &'static str {
    match kind {
        WebServerKind::Lsws => "openlitespeed",
        WebServerKind::Nginx => "nginx",
        WebServerKind::Apache2 => "apache",
        WebServerKind::Unknown => "unknown",
    }
}

fn normalize_php_version_label(runtime: Option<&str>) -> Option<String> {
    let raw = runtime?.trim().to_ascii_lowercase();
    if let Some(rest) = raw.strip_prefix("lsphp") {
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.len() == 2 {
            let mut chars = digits.chars();
            let major = chars.next()?;
            let minor = chars.next()?;
            return Some(format!("{major}.{minor}"));
        }
    }
    if let Some(pos) = raw.find(|c: char| c.is_ascii_digit()) {
        let tail = &raw[pos..];
        let mut parts = tail.split('.');
        if let (Some(maj), Some(min)) = (parts.next(), parts.next()) {
            let maj_d: String = maj.chars().take_while(|c| c.is_ascii_digit()).collect();
            let min_d: String = min.chars().take_while(|c| c.is_ascii_digit()).collect();
            if !maj_d.is_empty() && !min_d.is_empty() {
                return Some(format!("{maj_d}.{min_d}"));
            }
        }
    }
    None
}

fn read_bounded_marker(canon_docroot: &Path, rel: &str) -> Option<String> {
    let candidate = canon_docroot.join(rel);
    let canon = fs::canonicalize(&candidate).ok()?;
    if !canon.starts_with(canon_docroot) {
        return None;
    }
    let meta = fs::metadata(&canon).ok()?;
    if !meta.is_file() || meta.len() > MAX_STACK_MARKER_BYTES {
        return None;
    }
    let file = File::open(&canon).ok()?;
    let mut buf = Vec::new();
    file.take(MAX_STACK_MARKER_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_STACK_MARKER_BYTES {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn marker_exists_in_docroot(canon_docroot: &Path, rel: &str) -> bool {
    let candidate = canon_docroot.join(rel);
    fs::canonicalize(&candidate)
        .map(|canon| canon.starts_with(canon_docroot))
        .unwrap_or(false)
}

fn extract_php_single_var_version(content: &str, var_name: &str) -> Option<String> {
    for line in content.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with(var_name) {
            continue;
        }
        let Some((_, rhs)) = trimmed.split_once('=') else {
            continue;
        };
        let cleaned = rhs
            .trim()
            .trim_end_matches(';')
            .trim()
            .trim_matches(|c| c == '\'' || c == '"');
        if !cleaned.is_empty() && cleaned.len() <= 32 {
            return Some(cleaned.to_string());
        }
    }
    None
}

fn extract_json_dep_version(content: &str, pkg_name: &str) -> Option<String> {
    let parsed: serde_json::Value = serde_json::from_str(content).ok()?;
    for section in ["require", "dependencies", "devDependencies", "require-dev"] {
        if let Some(ver) = parsed
            .get(section)
            .and_then(|obj| obj.get(pkg_name))
            .and_then(|v| v.as_str())
        {
            let trimmed = ver
                .trim()
                .trim_start_matches(['^', '~', 'v', 'V', '>', '<', '='])
                .trim();
            if !trimmed.is_empty() && trimmed.len() <= 32 {
                return Some(trimmed.to_string());
            }
        }
    }
    // composer.lock packages array
    if let Some(pkgs) = parsed.get("packages").and_then(|v| v.as_array()) {
        for pkg in pkgs {
            if pkg.get("name").and_then(|v| v.as_str()) == Some(pkg_name) {
                if let Some(ver) = pkg.get("version").and_then(|v| v.as_str()) {
                    let trimmed = ver.trim().trim_start_matches(['v', 'V']).trim();
                    if !trimmed.is_empty() && trimmed.len() <= 32 {
                        return Some(trimmed.to_string());
                    }
                }
            }
        }
    }
    None
}

/// Pure filesystem fingerprinting for a website docroot (zero subprocesses, bounded reads).
pub fn detect_docroot_app_stack(
    root: &Path,
    docroot: &str,
    web_server: WebServerKind,
    php_runtime: Option<&str>,
) -> DomainAppStack {
    let webserver = String::from(webserver_label(web_server));
    let php_version = normalize_php_version_label(php_runtime);
    let fallback = |fw: &str| DomainAppStack {
        framework: String::from(fw),
        framework_version: None,
        webserver: webserver.clone(),
        php_version: php_version.clone(),
    };

    let rel_docroot = docroot.trim_start_matches('/');
    let docroot_path = root.join(rel_docroot);
    let Ok(canon_docroot) = fs::canonicalize(&docroot_path) else {
        return fallback("unknown");
    };
    if !canon_docroot.is_dir() {
        return fallback("unknown");
    }

    // Check docroot itself and Laravel's parent (when docroot is .../public).
    let parent_canon = if canon_docroot
        .file_name()
        .is_some_and(|n| n.eq_ignore_ascii_case("public"))
    {
        canon_docroot.parent().map(Path::to_path_buf)
    } else {
        None
    };

    // 1. WordPress
    if let Some(wp_ver_text) = read_bounded_marker(&canon_docroot, "wp-includes/version.php") {
        let ver = extract_php_single_var_version(&wp_ver_text, "$wp_version");
        return DomainAppStack {
            framework: String::from("wordpress"),
            framework_version: ver,
            webserver,
            php_version,
        };
    }
    if marker_exists_in_docroot(&canon_docroot, "wp-config.php")
        || marker_exists_in_docroot(&canon_docroot, "wp-login.php")
    {
        return fallback("wordpress");
    }

    // 2. Laravel (docroot or parent when docroot ends in /public)
    for base in [Some(canon_docroot.as_path()), parent_canon.as_deref()]
        .into_iter()
        .flatten()
    {
        let has_artisan = marker_exists_in_docroot(base, "artisan");
        let composer_json = read_bounded_marker(base, "composer.json");
        let is_laravel = has_artisan
            || composer_json
                .as_deref()
                .is_some_and(|c| c.contains("laravel/framework"));
        if is_laravel {
            let ver = read_bounded_marker(base, "composer.lock")
                .and_then(|lock| extract_json_dep_version(&lock, "laravel/framework"))
                .or_else(|| {
                    composer_json
                        .as_deref()
                        .and_then(|cj| extract_json_dep_version(cj, "laravel/framework"))
                });
            return DomainAppStack {
                framework: String::from("laravel"),
                framework_version: ver,
                webserver,
                php_version,
            };
        }
    }

    // 3. Moodle
    if let Some(moodle_ver) = read_bounded_marker(&canon_docroot, "version.php") {
        if moodle_ver.contains("MOODLE_INTERNAL")
            || marker_exists_in_docroot(&canon_docroot, "lib/moodlelib.php")
        {
            let ver = extract_php_single_var_version(&moodle_ver, "$release")
                .map(|s| s.split_whitespace().next().unwrap_or(&s).to_string());
            return DomainAppStack {
                framework: String::from("moodle"),
                framework_version: ver,
                webserver,
                php_version,
            };
        }
    }

    // 4. CodeIgniter (CI4 or CI3)
    if (marker_exists_in_docroot(&canon_docroot, "spark")
        && marker_exists_in_docroot(&canon_docroot, "app/Config/App.php"))
        || marker_exists_in_docroot(&canon_docroot, "system/core/CodeIgniter.php")
    {
        let ver =
            read_bounded_marker(&canon_docroot, "system/core/CodeIgniter.php").and_then(|ci| {
                ci.lines()
                    .find(|l| l.contains("CI_VERSION"))
                    .and_then(|l| l.split(',').nth(1))
                    .map(|v| {
                        v.trim()
                            .trim_end_matches(");")
                            .trim_matches(|c| c == '\'' || c == '"' || c == ' ')
                            .to_string()
                    })
                    .filter(|v| !v.is_empty() && v.len() <= 32)
            });
        return DomainAppStack {
            framework: String::from("codeigniter"),
            framework_version: ver,
            webserver,
            php_version,
        };
    }

    // 5. Joomla
    if marker_exists_in_docroot(&canon_docroot, "administrator/components/com_content")
        || (marker_exists_in_docroot(&canon_docroot, "configuration.php")
            && marker_exists_in_docroot(&canon_docroot, "libraries/src/Version.php"))
    {
        return fallback("joomla");
    }

    // 6. Drupal
    if marker_exists_in_docroot(&canon_docroot, "core/lib/Drupal.php")
        || (marker_exists_in_docroot(&canon_docroot, "sites/default/settings.php")
            && marker_exists_in_docroot(&canon_docroot, "misc/drupal.js"))
    {
        return fallback("drupal");
    }

    // 7. Next.js / Node.js
    let pkg_json = read_bounded_marker(&canon_docroot, "package.json");
    if marker_exists_in_docroot(&canon_docroot, "next.config.js")
        || marker_exists_in_docroot(&canon_docroot, "next.config.mjs")
        || marker_exists_in_docroot(&canon_docroot, "next.config.ts")
        || pkg_json.as_deref().is_some_and(|p| p.contains("\"next\""))
    {
        let ver = pkg_json
            .as_deref()
            .and_then(|p| extract_json_dep_version(p, "next"));
        return DomainAppStack {
            framework: String::from("nextjs"),
            framework_version: ver,
            webserver,
            php_version,
        };
    }
    if pkg_json.is_some() {
        return fallback("nodejs");
    }

    // 8. Custom PHP
    if marker_exists_in_docroot(&canon_docroot, "index.php") {
        return fallback("php");
    }
    if let Ok(entries) = fs::read_dir(&canon_docroot) {
        let has_php = entries.take(64).flatten().any(|e| {
            e.path()
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("php"))
        });
        if has_php {
            return fallback("php");
        }
    }

    // 9. Static HTML
    if marker_exists_in_docroot(&canon_docroot, "index.html")
        || marker_exists_in_docroot(&canon_docroot, "index.htm")
    {
        return fallback("static");
    }

    fallback("unknown")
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
            "honjo-vhost-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp root");
        dir
    }

    #[test]
    fn discovers_nginx_and_apache_and_fails_soft_on_broken_vhost() {
        let root = make_temp_root("failsoft");
        let nginx_dir = root.join("etc/nginx/sites-enabled");
        let apache_dir = root.join("etc/apache2/sites-enabled");
        fs::create_dir_all(&nginx_dir).expect("create nginx dir");
        fs::create_dir_all(&apache_dir).expect("create apache dir");

        fs::write(
            nginx_dir.join("01-tenant.conf"),
            r#"
            server {
                listen 443 ssl;
                server_name tenant1.example.com;
                root /var/www/tenant1/public_html;
                location ~ \.php$ {
                    fastcgi_pass unix:/run/php/php8.3-fpm.sock;
                }
            }
            "#,
        )
        .expect("write valid nginx");

        fs::write(
            nginx_dir.join("02-broken.conf"),
            "server {\n server_name broken.example.com;\n root /var/www/broken;\n",
        )
        .expect("write broken nginx");

        fs::write(
            apache_dir.join("03-blog.conf"),
            r#"
            <VirtualHost *:80>
                ServerName blog.example.org
                DocumentRoot "/var/www/blog/htdocs"
                SetHandler "proxy:unix:/run/php/php8.2-fpm.sock|fcgi://localhost"
            </VirtualHost>
            "#,
        )
        .expect("write valid apache");

        let mut warnings = Vec::new();
        let domains = discover_domains(&root, &mut warnings);

        let _ = fs::remove_dir_all(&root);

        assert_eq!(domains.len(), 2);
        assert_eq!(domains[0].domain, "tenant1.example.com");
        assert_eq!(domains[0].web_server, WebServerKind::Nginx);
        assert_eq!(domains[0].runtime_version.as_deref(), Some("php-8.3"));

        assert_eq!(domains[1].domain, "blog.example.org");
        assert_eq!(domains[1].web_server, WebServerKind::Apache2);
        assert_eq!(domains[1].runtime_version.as_deref(), Some("php-8.2"));

        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].collector, CollectorSource::VhostDiscovery);
        assert!(warnings[0].path.ends_with("02-broken.conf"));
    }

    #[test]
    fn nginx_ignores_nested_location_root_and_separates_server_blocks() {
        let conf = r#"
            server {
                server_name first.example.com;
                root /var/www/first;
                location /static {
                    root /usr/share/nginx/html;
                }
                if ($request_uri ~* "/legacy") {
                    root /var/www/legacy;
                }
            }
            server {
                server_name second.example.com;
                root /var/www/second;
            }
        "#;
        let items =
            parse_nginx_content(conf, "/etc/nginx/sites-enabled/multi.conf").expect("parse");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].domain, "first.example.com");
        assert_eq!(items[0].docroot, "/var/www/first");
        assert_eq!(items[1].domain, "second.example.com");
        assert_eq!(items[1].docroot, "/var/www/second");
    }

    #[test]
    fn lsws_ignores_context_docroot_override() {
        let conf = r#"
            virtualhost site1 {
                vhDomain site1.example.com
                docRoot /home/site1/public_html
                context /assets {
                    docRoot /var/shared/assets
                }
            }
        "#;
        let items = parse_lsws_content(conf, "/usr/local/lsws/conf/vhosts/site1/vhconf.conf")
            .expect("parse");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].domain, "site1.example.com");
        assert_eq!(items[0].docroot, "/home/site1/public_html");
    }

    #[test]
    fn discovers_cyberpanel_lsws_httpd_config_with_vh_root_and_live_status() {
        let root = make_temp_root("cyberpanel");
        let lsws_conf = root.join("usr/local/lsws/conf");
        let live_vh = lsws_conf.join("vhosts/live.example.com");
        let empty_vh = lsws_conf.join("vhosts/empty.example.com");
        fs::create_dir_all(&live_vh).expect("live vh");
        fs::create_dir_all(&empty_vh).expect("empty vh");
        fs::write(
            lsws_conf.join("httpd_config.conf"),
            r#"
virtualhost live.example.com {
    vhRoot /home/live.example.com
    configFile $SERVER_ROOT/conf/vhosts/live.example.com/vhconf.conf
}
virtualhost empty.example.com {
    vhRoot /home/empty.example.com
    configFile $SERVER_ROOT/conf/vhosts/empty.example.com/vhconf.conf
}
listener SSL {
    map live.example.com live.example.com, www.live.example.com
    map empty.example.com empty.example.com
}
"#,
        )
        .expect("httpd_config");
        fs::write(
            live_vh.join("vhconf.conf"),
            "docRoot $VH_ROOT/public_html\nscripthandler {\n  add lsapi:lsphp83 php\n}\n",
        )
        .expect("live vhconf");
        fs::write(
            empty_vh.join("vhconf.conf"),
            "docRoot $VH_ROOT/public_html\n",
        )
        .expect("empty vhconf");

        let live_docroot = root.join("home/live.example.com/public_html");
        fs::create_dir_all(&live_docroot).expect("live docroot");
        fs::write(live_docroot.join("index.php"), "<?php echo 1;").expect("index.php");
        let empty_docroot = root.join("home/empty.example.com/public_html");
        fs::create_dir_all(&empty_docroot).expect("empty docroot");
        let ssl_dir = root.join("etc/letsencrypt/live/live.example.com");
        fs::create_dir_all(&ssl_dir).expect("ssl dir");
        fs::write(ssl_dir.join("fullchain.pem"), "cert").expect("cert");

        let mut warnings = Vec::new();
        let domains = discover_domains(&root, &mut warnings);
        let _ = fs::remove_dir_all(&root);

        assert_eq!(domains.len(), 3);
        let live = domains
            .iter()
            .find(|d| d.domain == "live.example.com")
            .expect("live");
        assert_eq!(live.docroot, "/home/live.example.com/public_html");
        assert_eq!(live.is_live, Some(true));
        assert_eq!(live.live_reason.as_deref(), Some("docroot + ssl"));
        assert_eq!(live.php_runtime.as_deref(), Some("lsphp83"));

        let empty = domains
            .iter()
            .find(|d| d.domain == "empty.example.com")
            .expect("empty");
        assert_eq!(empty.is_live, Some(false));
        assert_eq!(empty.live_reason.as_deref(), Some("empty docroot"));
    }

    #[test]
    fn expands_vh_name_and_extracts_lsphp_from_extprocessor() {
        let root = std::env::temp_dir().join(format!(
            "honjo-vhname-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let lsws_conf = root.join("usr/local/lsws/conf");
        let vh_dir = lsws_conf.join("vhosts/site-a.example.test");
        fs::create_dir_all(&vh_dir).expect("vh dir");
        fs::write(
            lsws_conf.join("httpd_config.conf"),
            r#"
virtualhost site-a.example.test {
    vhRoot /home/site-a.example.test
    configFile $SERVER_ROOT/conf/vhosts/site-a.example.test/vhconf.conf
}
listener SSL {
    map site-a.example.test site-a.example.test
}
"#,
        )
        .expect("httpd_config");
        fs::write(
            vh_dir.join("vhconf.conf"),
            r#"
docRoot /home/$VH_NAME/public_html
extprocessor app_php {
    type lsapi
    path /usr/local/lsws/lsphp82/bin/lsphp
}
scripthandler {
    add lsapi:app_php php
}
"#,
        )
        .expect("vhconf");
        let docroot = root.join("home/site-a.example.test/public_html");
        fs::create_dir_all(&docroot).expect("docroot");
        fs::write(docroot.join("index.php"), "<?php phpinfo();").expect("index");

        let mut warnings = Vec::new();
        let domains = discover_domains(&root, &mut warnings);
        let _ = fs::remove_dir_all(&root);

        assert_eq!(domains.len(), 1);
        assert_eq!(domains[0].docroot, "/home/site-a.example.test/public_html");
        assert_eq!(domains[0].php_runtime.as_deref(), Some("lsphp82"));
        assert_eq!(domains[0].is_live, Some(true));
    }

    #[test]
    fn resolves_php_priority_htaccess_then_vhost_then_global() {
        let root = std::env::temp_dir().join(format!(
            "honjo-php-prio-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let docroot = root.join("home/site-b.example.test/public_html");
        fs::create_dir_all(&docroot).expect("docroot");

        // 3) Global fallback when neither .htaccess nor vhconf specifies PHP.
        let global_res = resolve_site_php_priority(
            &root,
            "/home/site-b.example.test/public_html",
            "",
            Some("lsphp81"),
        );
        assert_eq!(
            global_res,
            Some((String::from("lsphp81"), "server_default"))
        );

        // 2) vhost scripthandler/extprocessor overrides global.
        let vhconf = "extprocessor php82 {\n path /usr/local/lsws/lsphp82/bin/lsphp\n}\nscripthandler {\n add lsapi:php82 php\n}\n";
        let vh_res = resolve_site_php_priority(
            &root,
            "/home/site-b.example.test/public_html",
            vhconf,
            Some("lsphp81"),
        );
        assert_eq!(vh_res, Some((String::from("lsphp82"), "vhost")));

        // 1) .htaccess AddHandler overrides both vhost and global.
        fs::write(
            docroot.join(".htaccess"),
            "AddHandler application/x-httpd-lsphp84 .php\n",
        )
        .expect("htaccess");
        let ht_res = resolve_site_php_priority(
            &root,
            "/home/site-b.example.test/public_html",
            vhconf,
            Some("lsphp81"),
        );
        let _ = fs::remove_dir_all(&root);
        assert_eq!(ht_res, Some((String::from("lsphp84"), "htaccess")));
    }

    #[test]
    fn expands_server_root_and_vh_name_in_httpd_config_and_reports_ssl_and_php_source() {
        let root = std::env::temp_dir().join(format!(
            "honjo-cyberpanel-full-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let lsws_conf = root.join("usr/local/lsws/conf");
        let vh_dir = lsws_conf.join("vhosts/site-c.example.test");
        fs::create_dir_all(&vh_dir).expect("vh dir");
        fs::write(
            lsws_conf.join("httpd_config.conf"),
            r#"
virtualhost site-c.example.test {
    vhRoot /home/$VH_NAME
    configFile $SERVER_ROOT/conf/vhosts/$VH_NAME/vhconf.conf
}
listener SSL {
    address *:443
    secure 1
    map site-c.example.test site-c.example.test
}
"#,
        )
        .expect("httpd_config");
        fs::write(
            vh_dir.join("vhconf.conf"),
            r#"
docRoot $VH_ROOT/public_html
extprocessor app_php {
    type lsapi
    path /usr/local/lsws/lsphp82/bin/lsphp
}
scripthandler {
    add lsapi:app_php php
}
vhssl {
    keyFile /etc/letsencrypt/live/$VH_NAME/privkey.pem
    certFile /etc/letsencrypt/live/$VH_NAME/fullchain.pem
}
"#,
        )
        .expect("vhconf");
        let docroot = root.join("home/site-c.example.test/public_html");
        fs::create_dir_all(&docroot).expect("docroot");
        fs::write(docroot.join("index.php"), "<?php echo 'ok';").expect("index");

        let mut warnings = Vec::new();
        let domains = discover_domains(&root, &mut warnings);
        let _ = fs::remove_dir_all(&root);

        assert_eq!(domains.len(), 1);
        let d = &domains[0];
        assert_eq!(d.docroot, "/home/site-c.example.test/public_html");
        assert_eq!(
            d.vhost_config_path,
            "/usr/local/lsws/conf/vhosts/site-c.example.test/vhconf.conf"
        );
        assert_eq!(d.is_live, Some(true));
        assert_eq!(d.php_runtime.as_deref(), Some("lsphp82"));
        assert_eq!(d.php_source.as_deref(), Some("vhost"));
        assert_eq!(d.ssl_enabled, Some(true));
        assert_eq!(
            d.cert_file.as_deref(),
            Some("/etc/letsencrypt/live/site-c.example.test/fullchain.pem")
        );
    }

    #[test]
    fn fingerprints_wordpress_laravel_static_and_empty_docroots() {
        let root = make_temp_root("app-stack");

        // WordPress 6.7.1
        let wp_dir = root.join("home/wp.example.test/public_html/wp-includes");
        fs::create_dir_all(&wp_dir).expect("wp dir");
        fs::write(
            wp_dir.join("version.php"),
            "<?php\n$wp_version = '6.7.1';\n",
        )
        .expect("wp version");
        let wp = detect_docroot_app_stack(
            &root,
            "/home/wp.example.test/public_html",
            WebServerKind::Lsws,
            Some("lsphp83"),
        );
        assert_eq!(wp.framework, "wordpress");
        assert_eq!(wp.framework_version.as_deref(), Some("6.7.1"));
        assert_eq!(wp.webserver, "openlitespeed");
        assert_eq!(wp.php_version.as_deref(), Some("8.3"));

        // Laravel 11.x (docroot at /public)
        let lv_root = root.join("home/laravel.example.test");
        fs::create_dir_all(lv_root.join("public")).expect("lv public");
        fs::write(lv_root.join("artisan"), "#!/usr/bin/env php\n").expect("artisan");
        fs::write(
            lv_root.join("composer.json"),
            r#"{"require":{"laravel/framework":"^11.9"}}"#,
        )
        .expect("composer");
        let lv = detect_docroot_app_stack(
            &root,
            "/home/laravel.example.test/public",
            WebServerKind::Nginx,
            Some("php8.2"),
        );
        assert_eq!(lv.framework, "laravel");
        assert_eq!(lv.framework_version.as_deref(), Some("11.9"));
        assert_eq!(lv.webserver, "nginx");
        assert_eq!(lv.php_version.as_deref(), Some("8.2"));

        // Static HTML
        let st_dir = root.join("home/static.example.test/public_html");
        fs::create_dir_all(&st_dir).expect("static dir");
        fs::write(st_dir.join("index.html"), "<!doctype html><h1>ok</h1>").expect("index.html");
        let st = detect_docroot_app_stack(
            &root,
            "/home/static.example.test/public_html",
            WebServerKind::Apache2,
            None,
        );
        assert_eq!(st.framework, "static");
        assert_eq!(st.framework_version, None);
        assert_eq!(st.webserver, "apache");
        assert_eq!(st.php_version, None);

        // Empty directory -> unknown
        let em_dir = root.join("home/empty.example.test/public_html");
        fs::create_dir_all(&em_dir).expect("empty dir");
        let em = detect_docroot_app_stack(
            &root,
            "/home/empty.example.test/public_html",
            WebServerKind::Unknown,
            None,
        );
        assert_eq!(em.framework, "unknown");
        assert_eq!(em.framework_version, None);

        let _ = fs::remove_dir_all(&root);
    }
}
