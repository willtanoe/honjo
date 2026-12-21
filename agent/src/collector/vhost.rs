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
}
