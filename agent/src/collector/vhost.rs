//! Read-only Nginx, Apache, and LiteSpeed vhost discovery bounded to 256 KiB per file.
//! Unreadable or malformed configs are recorded in collector_warnings so remaining vhosts still scan.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::contracts::{CollectorSource, CollectorWarning, DomainInventoryItem, WebServerKind};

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

    for target in VHOST_SCAN_TARGETS {
        let dir_path = root.join(target.rel_dir);
        if !dir_path.exists() {
            continue;
        }

        let files = collect_candidate_files(&dir_path, warnings);
        for file_path in files {
            match parse_vhost_file(&canon_root, &file_path, target.server_kind) {
                Ok(items) => {
                    for item in items {
                        let dedupe_key = item.domain.to_ascii_lowercase();
                        if seen_domains.insert(dedupe_key) {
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

fn parse_nginx_content(
    content: &str,
    config_path: &str,
) -> Result<Vec<DomainInventoryItem>, String> {
    let mut domains = Vec::new();
    let mut docroot: Option<String> = None;
    let mut runtime: Option<String> = None;
    let mut brace_balance: i32 = 0;

    for raw_line in content.lines() {
        let line = strip_hash_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        for ch in line.chars() {
            if ch == '{' {
                brace_balance += 1;
            } else if ch == '}' {
                brace_balance -= 1;
            }
        }
        if brace_balance < 0 {
            return Err(String::from("unbalanced closing brace in nginx config"));
        }

        let clean = line.trim_end_matches(';').trim();
        let mut parts = clean.split_whitespace();
        let Some(directive) = parts.next() else {
            continue;
        };

        match directive {
            "server_name" => {
                for token in parts {
                    if is_valid_domain_token(token) {
                        domains.push(String::from(token));
                    }
                }
            }
            "root" => {
                if let Some(path_tok) = parts.next() {
                    docroot = Some(unquote(path_tok));
                }
            }
            "fastcgi_pass" => {
                let rest: Vec<&str> = parts.collect();
                let joined = rest.join(" ");
                if let Some(ver) = detect_php_version(&joined) {
                    runtime = Some(ver);
                }
            }
            _ => {}
        }
    }

    if brace_balance != 0 {
        return Err(String::from("unclosed block brace in nginx config"));
    }

    build_items(domains, docroot, WebServerKind::Nginx, runtime, config_path)
}

fn parse_apache_content(
    content: &str,
    config_path: &str,
) -> Result<Vec<DomainInventoryItem>, String> {
    let mut domains = Vec::new();
    let mut docroot: Option<String> = None;
    let mut runtime: Option<String> = None;

    for raw_line in content.lines() {
        let line = strip_hash_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        let mut parts = line.split_whitespace();
        let Some(directive) = parts.next() else {
            continue;
        };

        if directive.eq_ignore_ascii_case("ServerName")
            || directive.eq_ignore_ascii_case("ServerAlias")
        {
            for token in parts {
                let clean = unquote(token);
                if is_valid_domain_token(&clean) {
                    domains.push(clean);
                }
            }
        } else if directive.eq_ignore_ascii_case("DocumentRoot") {
            docroot = parts.next().map(unquote).or(docroot);
        } else if directive.eq_ignore_ascii_case("SetHandler")
            || directive.eq_ignore_ascii_case("ProxyPassMatch")
        {
            let rest: Vec<&str> = parts.collect();
            let joined = rest.join(" ");
            if let Some(ver) = detect_php_version(&joined) {
                runtime = Some(ver);
            }
        }
    }

    build_items(
        domains,
        docroot,
        WebServerKind::Apache2,
        runtime,
        config_path,
    )
}

fn parse_lsws_content(
    content: &str,
    config_path: &str,
) -> Result<Vec<DomainInventoryItem>, String> {
    let mut domains = Vec::new();
    let mut docroot: Option<String> = None;
    let mut runtime: Option<String> = None;

    for raw_line in content.lines() {
        let line = strip_hash_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        let mut parts = line.split_whitespace();
        let Some(directive) = parts.next() else {
            continue;
        };

        match directive {
            "vhDomain" | "vhAliases" => {
                for raw_tok in parts {
                    for sub in raw_tok.split(',') {
                        let clean = unquote(sub.trim());
                        if is_valid_domain_token(&clean) {
                            domains.push(clean);
                        }
                    }
                }
            }
            "docRoot" => {
                if let Some(path_tok) = parts.next() {
                    docroot = Some(unquote(path_tok));
                }
            }
            _ => {
                if let Some(ver) = detect_php_version(line) {
                    runtime = Some(ver);
                }
            }
        }
    }

    build_items(domains, docroot, WebServerKind::Lsws, runtime, config_path)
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
}
