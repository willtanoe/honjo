//! Executes allowlisted ReadOnlyTool requests without shell or subprocess execution.

pub mod path_guard;

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use reqwest::redirect::Policy as RedirectPolicy;
use reqwest::Client;

use crate::collector::os_info::format_utc_rfc3339;
use crate::contracts::{
    DiagnosticResult, DiagnosticStatus, DiagnosticTask, ReadOnlyTool, SCHEMA_VERSION,
};

const MAX_SNIPPET_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_SNIPPET_LINES: usize = 200;
const MAX_DIAGNOSTIC_OUTPUT_BYTES: usize = 32 * 1024;
const MAX_TAIL_ERROR_LINES: usize = 100;
const MAX_WALK_VISITED_ENTRIES: usize = 2_000;
const MAX_WALK_MATCHES: usize = 200;
const MAX_WALK_DEPTH: usize = 8;

pub async fn execute_diagnostic_task(fs_root: &Path, task: &DiagnosticTask) -> DiagnosticResult {
    let outcome = match task.tool {
        ReadOnlyTool::HttpProbe => run_http_probe(task).await,
        ReadOnlyTool::ReadFileSnippet => run_read_file_snippet(fs_root, task),
        ReadOnlyTool::ListRecentModified => run_list_recent_modified(fs_root, task),
        ReadOnlyTool::CheckPersistence => run_check_persistence(fs_root, task),
        ReadOnlyTool::TailErrorLog => run_tail_error_log(fs_root, task),
        ReadOnlyTool::InspectSiteConfig => run_inspect_site_config(fs_root, task),
        ReadOnlyTool::TailSiteLogs => run_tail_site_logs(fs_root, task),
        ReadOnlyTool::CheckNodeServices => run_check_node_services(fs_root),
        ReadOnlyTool::ListSiteFiles => run_list_site_files(fs_root, task),
        ReadOnlyTool::ReadSiteFile => run_read_site_file(fs_root, task),
        ReadOnlyTool::SearchSiteFiles => run_search_site_files(fs_root, task),
    };

    let completed_at = format_utc_rfc3339(SystemTime::now());
    match outcome {
        Ok((raw_out, already_truncated)) => {
            let (output, byte_truncated) = cap_output(raw_out);
            DiagnosticResult {
                schema_version: String::from(SCHEMA_VERSION),
                completed_at,
                status: DiagnosticStatus::Ok,
                tool: task.tool,
                output,
                truncated: already_truncated || byte_truncated,
            }
        }
        Err((status, msg)) => {
            let (output, _) = cap_output(msg);
            DiagnosticResult {
                schema_version: String::from(SCHEMA_VERSION),
                completed_at,
                status,
                tool: task.tool,
                output,
                truncated: false,
            }
        }
    }
}

fn cap_output(text: String) -> (String, bool) {
    if text.len() <= MAX_DIAGNOSTIC_OUTPUT_BYTES {
        return (text, false);
    }
    let mut end = MAX_DIAGNOSTIC_OUTPUT_BYTES;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (String::from(&text[..end]), true)
}

async fn run_http_probe(
    task: &DiagnosticTask,
) -> Result<(String, bool), (DiagnosticStatus, String)> {
    let raw_url = task.args.url.as_deref().ok_or_else(|| {
        (
            DiagnosticStatus::Error,
            String::from("missing url argument"),
        )
    })?;

    let parsed = reqwest::Url::parse(raw_url).map_err(|e| {
        (
            DiagnosticStatus::DeniedPolicy,
            format!("invalid probe url: {e}"),
        )
    })?;

    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err((
            DiagnosticStatus::DeniedPolicy,
            String::from("http_probe supports only http or https schemes"),
        ));
    }

    let host = parsed.host_str().unwrap_or("");
    if !host.eq_ignore_ascii_case(&task.domain) {
        return Err((
            DiagnosticStatus::DeniedPolicy,
            format!(
                "http_probe host '{}' does not match scoped domain '{}'",
                host, task.domain
            ),
        ));
    }

    let ua = task
        .args
        .user_agent
        .as_deref()
        .unwrap_or("Honjo-Diagnostics/0.2");

    let client = Client::builder()
        .redirect(RedirectPolicy::none())
        .user_agent(ua)
        .connect_timeout(Duration::from_secs(4))
        .timeout(Duration::from_secs(6))
        .build()
        .map_err(|e| (DiagnosticStatus::Error, format!("probe client error: {e}")))?;

    let mut resp = client
        .get(parsed)
        .send()
        .await
        .map_err(|e| (DiagnosticStatus::Error, format!("http_probe failed: {e}")))?;

    let status_code = resp.status().as_u16();
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("unknown")
        .to_string();
    let server_hdr = resp
        .headers()
        .get("server")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("unknown")
        .to_string();

    const MAX_HTTP_PROBE_BODY_BYTES: usize = 64 * 1024;
    if let Some(len) = resp.content_length() {
        if len > (MAX_HTTP_PROBE_BODY_BYTES as u64) * 16 {
            return Err((
                DiagnosticStatus::Error,
                format!("http_probe response body exceeds safe bound ({len} bytes)"),
            ));
        }
    }
    let mut body_bytes: Vec<u8> = Vec::new();
    let mut stream_truncated = false;
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        (
            DiagnosticStatus::Error,
            format!("probe body read error: {e}"),
        )
    })? {
        let remaining = MAX_HTTP_PROBE_BODY_BYTES.saturating_sub(body_bytes.len());
        if remaining == 0 {
            stream_truncated = true;
            break;
        }
        if chunk.len() > remaining {
            body_bytes.extend_from_slice(&chunk[..remaining]);
            stream_truncated = true;
            break;
        }
        body_bytes.extend_from_slice(&chunk);
    }
    let preview_limit = 2048;
    let truncated = stream_truncated || body_bytes.len() > preview_limit;
    let preview = String::from_utf8_lossy(&body_bytes[..body_bytes.len().min(preview_limit)]);

    Ok((
        format!(
            "HTTP {status_code}\nserver: {server_hdr}\ncontent-type: {content_type}\n\n{preview}"
        ),
        truncated,
    ))
}

fn run_read_file_snippet(
    fs_root: &Path,
    task: &DiagnosticTask,
) -> Result<(String, bool), (DiagnosticStatus, String)> {
    let raw_path = task.args.path.as_deref().ok_or_else(|| {
        (
            DiagnosticStatus::Error,
            String::from("missing path argument"),
        )
    })?;

    let canonical_file = path_guard::resolve_scoped_file(
        fs_root,
        &task.scoped_docroot,
        &task.vhost_config_path,
        raw_path,
    )
    .map_err(|reason| (DiagnosticStatus::DeniedPolicy, reason))?;

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(&canonical_file)
        .map_err(|e| (DiagnosticStatus::DeniedPolicy, format!("open failed: {e}")))?;

    let meta = file
        .metadata()
        .map_err(|e| (DiagnosticStatus::Error, format!("stat failed: {e}")))?;
    if !meta.is_file() {
        return Err((
            DiagnosticStatus::DeniedPolicy,
            String::from("target path is not a regular file"),
        ));
    }
    if meta.len() > MAX_SNIPPET_FILE_BYTES {
        return Err((
            DiagnosticStatus::DeniedPolicy,
            String::from("file exceeds 2 MiB snippet read limit"),
        ));
    }

    let start_line = task.args.start_line.unwrap_or(1).max(1);
    let requested_end = task.args.end_line.unwrap_or(start_line + 99);
    if requested_end < start_line {
        return Err((
            DiagnosticStatus::Error,
            String::from("end_line must be >= start_line"),
        ));
    }
    let max_end = start_line.saturating_add(MAX_SNIPPET_LINES - 1);
    let clamped_end = requested_end.min(max_end);
    let was_clamped = requested_end > max_end;

    use std::io::Read;
    let mut raw_bytes = Vec::new();
    file.take(MAX_SNIPPET_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut raw_bytes)
        .map_err(|e| (DiagnosticStatus::Error, format!("read failed: {e}")))?;
    if raw_bytes.len() as u64 > MAX_SNIPPET_FILE_BYTES {
        return Err((
            DiagnosticStatus::DeniedPolicy,
            String::from("file exceeds 2 MiB snippet read limit"),
        ));
    }
    let content = String::from_utf8(raw_bytes)
        .map_err(|e| (DiagnosticStatus::Error, format!("utf8 decode failed: {e}")))?;

    let mut out = String::new();
    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        if line_no < start_line {
            continue;
        }
        if line_no > clamped_end {
            break;
        }
        out.push_str(&format!("{line_no}: {line}\n"));
    }

    Ok((out, was_clamped))
}

fn run_list_recent_modified(
    fs_root: &Path,
    task: &DiagnosticTask,
) -> Result<(String, bool), (DiagnosticStatus, String)> {
    let target_dir = task.args.docroot.as_deref().unwrap_or(&task.scoped_docroot);

    let canonical_dir =
        path_guard::resolve_scoped_directory(fs_root, &task.scoped_docroot, target_dir)
            .map_err(|reason| (DiagnosticStatus::DeniedPolicy, reason))?;

    let hours = task.args.hours.unwrap_or(24).clamp(1, 720);
    let cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs(hours.saturating_mul(3600)))
        .unwrap_or(SystemTime::UNIX_EPOCH);

    let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::new();
    queue.push_back((canonical_dir.clone(), 0));

    let mut visited = 0_usize;
    let mut matches: Vec<String> = Vec::new();
    let mut truncated = false;

    while let Some((dir, depth)) = queue.pop_front() {
        if depth > MAX_WALK_DEPTH {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };

        for entry in entries.flatten() {
            visited += 1;
            if visited > MAX_WALK_VISITED_ENTRIES {
                truncated = true;
                break;
            }

            let entry_path = entry.path();
            // Do not follow symlinks while walking tenant webroots.
            let Ok(sym_meta) = fs::symlink_metadata(&entry_path) else {
                continue;
            };
            if sym_meta.file_type().is_symlink() {
                continue;
            }
            if sym_meta.is_dir() {
                queue.push_back((entry_path, depth + 1));
            } else if sym_meta.is_file() {
                let modified = sym_meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                if modified >= cutoff {
                    let rel = entry_path
                        .strip_prefix(&canonical_dir)
                        .unwrap_or(&entry_path)
                        .display();
                    let ts = format_utc_rfc3339(modified);
                    matches.push(format!("{ts} {}B {rel}", sym_meta.len()));
                    if matches.len() >= MAX_WALK_MATCHES {
                        truncated = true;
                        break;
                    }
                }
            }
        }

        if truncated {
            break;
        }
    }

    matches.sort();
    Ok((matches.join("\n"), truncated))
}

fn run_check_persistence(
    fs_root: &Path,
    task: &DiagnosticTask,
) -> Result<(String, bool), (DiagnosticStatus, String)> {
    let user = task.args.user.as_deref().ok_or_else(|| {
        (
            DiagnosticStatus::Error,
            String::from("missing user argument"),
        )
    })?;

    if !is_valid_posix_username(user) {
        return Err((
            DiagnosticStatus::DeniedPolicy,
            String::from("invalid POSIX username"),
        ));
    }

    let mut sections = Vec::new();
    let uid_opt = lookup_uid_in_passwd(fs_root, user);

    for rel_cron in [
        format!("var/spool/cron/crontabs/{user}"),
        format!("var/spool/cron/{user}"),
    ] {
        let cron_path = fs_root.join(rel_cron);
        if let Ok(raw) = fs::read_to_string(&cron_path) {
            for line in raw.lines() {
                let t = line.trim();
                if !t.is_empty() && !t.starts_with('#') {
                    sections.push(format!("crontab: {t}"));
                }
            }
        }
    }

    if let Some(target_uid) = uid_opt {
        let proc_dir = fs_root.join("proc");
        if let Ok(entries) = fs::read_dir(&proc_dir) {
            for entry in entries.take(2_000).flatten() {
                let os_name = entry.file_name();
                let Some(pid_str) = os_name
                    .to_str()
                    .filter(|s| s.chars().all(|c| c.is_ascii_digit()))
                else {
                    continue;
                };
                let status_path = entry.path().join("status");
                if let Ok(status_raw) = fs::read_to_string(&status_path) {
                    if status_matches_uid(&status_raw, target_uid) {
                        let comm = fs::read_to_string(entry.path().join("comm"))
                            .unwrap_or_else(|_| String::from("unknown"));
                        sections.push(format!("process pid={pid_str} comm={}", comm.trim()));
                    }
                }
            }
        }
    }

    let systemd_dir = fs_root.join("etc/systemd/system");
    if let Ok(entries) = fs::read_dir(&systemd_dir) {
        for entry in entries.take(300).flatten() {
            if let Ok(content) = fs::read_to_string(entry.path()) {
                if content.lines().any(|l| {
                    l.trim()
                        .strip_prefix("User=")
                        .is_some_and(|u| u.trim() == user)
                }) {
                    sections.push(format!(
                        "systemd_unit: {}",
                        entry.file_name().to_string_lossy()
                    ));
                }
            }
        }
    }

    Ok((sections.join("\n"), false))
}

fn run_tail_error_log(
    fs_root: &Path,
    task: &DiagnosticTask,
) -> Result<(String, bool), (DiagnosticStatus, String)> {
    let vhost = task.args.vhost.as_deref().unwrap_or(&task.domain);
    if !vhost.eq_ignore_ascii_case(&task.domain) {
        return Err((
            DiagnosticStatus::DeniedPolicy,
            String::from("tail_error_log vhost must match scoped domain"),
        ));
    }

    let max_lines = task.args.lines.unwrap_or(50).clamp(1, MAX_TAIL_ERROR_LINES);

    let canonical_log = locate_scoped_error_log(fs_root, &task.domain, &task.vhost_config_path)
        .map_err(|reason| (DiagnosticStatus::DeniedPolicy, reason))?;

    const MAX_TAIL_ERROR_BYTES: u64 = 256 * 1024;
    let mut file = fs::File::open(&canonical_log).map_err(|e| {
        (
            DiagnosticStatus::Error,
            format!("failed to open error log: {e}"),
        )
    })?;
    let file_len = file
        .metadata()
        .map_err(|e| {
            (
                DiagnosticStatus::Error,
                format!("failed to stat error log: {e}"),
            )
        })?
        .len();
    let start_offset = file_len.saturating_sub(MAX_TAIL_ERROR_BYTES);
    let mut tail_buf = Vec::new();
    {
        use std::io::{Read, Seek, SeekFrom};
        file.seek(SeekFrom::Start(start_offset)).map_err(|e| {
            (
                DiagnosticStatus::Error,
                format!("failed to seek error log: {e}"),
            )
        })?;
        let mut limited = file.take(MAX_TAIL_ERROR_BYTES);
        limited.read_to_end(&mut tail_buf).map_err(|e| {
            (
                DiagnosticStatus::Error,
                format!("failed to read error log tail: {e}"),
            )
        })?;
    }
    let content = String::from_utf8_lossy(&tail_buf);
    let all_lines: Vec<&str> = content.lines().collect();
    let start_idx = all_lines.len().saturating_sub(max_lines);
    let tail_slice = &all_lines[start_idx..];
    Ok((
        tail_slice.join("\n"),
        start_offset > 0 || all_lines.len() > max_lines,
    ))
}

fn locate_scoped_error_log(
    fs_root: &Path,
    domain: &str,
    vhost_config_path: &str,
) -> Result<PathBuf, String> {
    let var_log_root = fs::canonicalize(path_guard::map_onto_fs_root(fs_root, "/var/log"))
        .map_err(|e| format!("failed to resolve /var/log root: {e}"))?;

    let mut candidates: Vec<String> = Vec::new();
    if let Ok(clean_vhost) = path_guard::validate_strict_posix_path(vhost_config_path) {
        let vhost_disk = path_guard::map_onto_fs_root(fs_root, &clean_vhost);
        if let Ok(vhost_raw) = fs::read_to_string(&vhost_disk) {
            if let Some(directive_path) = extract_error_log_directive(&vhost_raw) {
                candidates.push(directive_path);
            }
        }
    }

    candidates.push(format!("/var/log/nginx/{domain}.error.log"));
    candidates.push(format!("/var/log/nginx/{domain}-error.log"));
    candidates.push(format!("/var/log/apache2/{domain}-error.log"));
    candidates.push(format!("/var/log/httpd/{domain}-error_log"));

    for logical in candidates {
        let Ok(clean) = path_guard::validate_strict_posix_path(&logical) else {
            continue;
        };
        let disk_path = path_guard::map_onto_fs_root(fs_root, &clean);
        if let Ok(canon) = fs::canonicalize(&disk_path) {
            if canon.starts_with(&var_log_root) && canon.is_file() {
                return Ok(canon);
            }
        }
    }

    Err(format!(
        "no canonical error log under /var/log found for domain '{domain}'"
    ))
}

fn extract_error_log_directive(vhost_content: &str) -> Option<String> {
    for raw in vhost_content.lines() {
        let line = raw.split('#').next().unwrap_or("");
        for statement in line.split(';') {
            let tokens: Vec<&str> = statement.split_whitespace().collect();
            for (idx, token) in tokens.iter().enumerate() {
                let directive = token.trim_matches(|c: char| c == '{' || c == '}');
                if directive.eq_ignore_ascii_case("error_log")
                    || directive.eq_ignore_ascii_case("ErrorLog")
                {
                    if let Some(next) = tokens.get(idx + 1) {
                        let unquoted = next
                            .trim_matches(|c: char| c == '{' || c == '}' || c == '"' || c == '\'');
                        if unquoted.starts_with('/') {
                            return Some(String::from(unquoted));
                        }
                    }
                }
            }
        }
    }
    None
}

fn is_valid_domain_name(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && !domain.contains("..")
        && !domain.contains('/')
        && !domain.contains('\\')
        && domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

fn read_bounded_text_under_root(
    fs_root: &Path,
    candidate_rel: &Path,
    max_bytes: u64,
) -> Result<String, String> {
    let canon_root = fs::canonicalize(fs_root).unwrap_or_else(|_| fs_root.to_path_buf());
    let joined = fs_root.join(candidate_rel);
    let canon_file = fs::canonicalize(&joined).map_err(|e| format!("not found: {e}"))?;
    if !canon_file.starts_with(&canon_root) {
        return Err(String::from("path escapes filesystem root"));
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(&canon_file)
        .map_err(|e| format!("open failed: {e}"))?;
    let meta = file.metadata().map_err(|e| format!("stat failed: {e}"))?;
    if !meta.is_file() {
        return Err(String::from("target is not a regular file"));
    }
    use std::io::Read;
    let mut raw = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| format!("read failed: {e}"))?;
    if raw.len() as u64 > max_bytes {
        raw.truncate(max_bytes as usize);
    }
    Ok(String::from_utf8_lossy(&raw).into_owned())
}

fn redact_sensitive_line(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    for key in [
        "db_password",
        "auth_key",
        "secure_auth_key",
        "logged_in_key",
        "nonce_key",
        "auth_salt",
        "secure_auth_salt",
        "logged_in_salt",
        "nonce_salt",
        "salt",
        "api_key",
        "apikey",
        "access_token",
        "secret",
        "token",
        "password",
    ] {
        // Redact PHP define('DB_PASSWORD', '...'); patterns.
        if lower.contains("define(") && lower.contains(key) {
            if let Some(comma_idx) = line.find(',') {
                let prefix = &line[..comma_idx + 1];
                return format!("{prefix} '[REDACTED]' );");
            }
        }
        let eq_marker = format!("{key}=");
        if let Some(pos) = lower.find(&eq_marker) {
            let prefix = &line[..pos + eq_marker.len()];
            return format!("{prefix}[REDACTED]");
        }
    }
    if let Some(pos) = lower.find("authorization: bearer") {
        let prefix = &line[..pos + "authorization: bearer".len()];
        return format!("{prefix} [REDACTED]");
    }
    line.to_string()
}

fn is_safe_relative_subpath(rel: &str) -> bool {
    if rel.is_empty() {
        return true;
    }
    if rel.len() > 1024 || rel.starts_with('/') || rel.contains('\0') || rel.contains('\\') {
        return false;
    }
    rel.split('/').all(|seg| seg != ".." && seg != ".")
}

fn resolve_site_jail_root(fs_root: &Path, docroot: &str) -> Result<PathBuf, String> {
    let canon_fs = fs::canonicalize(fs_root).unwrap_or_else(|_| fs_root.to_path_buf());
    let doc_rel = docroot.trim_start_matches('/');
    if doc_rel.is_empty() || doc_rel.contains("..") {
        return Err(String::from("invalid site docroot"));
    }
    let canon_doc = fs::canonicalize(fs_root.join(doc_rel))
        .map_err(|e| format!("site docroot unavailable: {e}"))?;
    if !canon_doc.starts_with(&canon_fs) {
        return Err(String::from("site docroot escapes filesystem root"));
    }
    // For /home/<user>/public_html, keep jail strictly within /home/<user> (never /home itself).
    let parts: Vec<&str> = doc_rel.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() >= 3 && parts[0] == "home" {
        let home_dir = fs_root.join("home").join(parts[1]);
        if let Ok(canon_home) = fs::canonicalize(home_dir) {
            if canon_home.starts_with(&canon_fs) && canon_doc.starts_with(&canon_home) {
                return Ok(canon_home);
            }
        }
    }
    Ok(canon_doc)
}

fn resolve_jailed_target(jail_root: &Path, rel: &str) -> Result<PathBuf, String> {
    if !is_safe_relative_subpath(rel) {
        return Err(String::from("path traversal or absolute path denied"));
    }
    let candidate = if rel.is_empty() {
        jail_root.to_path_buf()
    } else {
        jail_root.join(rel)
    };
    let canon = fs::canonicalize(&candidate).map_err(|e| format!("path not found: {e}"))?;
    if !canon.starts_with(jail_root) {
        return Err(String::from("path escapes website home jail"));
    }
    Ok(canon)
}

fn run_list_site_files(
    fs_root: &Path,
    task: &DiagnosticTask,
) -> Result<(String, bool), (DiagnosticStatus, String)> {
    let jail = resolve_site_jail_root(fs_root, &task.scoped_docroot)
        .map_err(|e| (DiagnosticStatus::DeniedPolicy, e))?;
    let subpath = task.args.subpath.as_deref().unwrap_or("");
    let start_dir =
        resolve_jailed_target(&jail, subpath).map_err(|e| (DiagnosticStatus::DeniedPolicy, e))?;
    let max_depth = task.args.max_depth.unwrap_or(2).clamp(1, 3);
    let max_entries: usize = 200;

    let mut out = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(start_dir, 0)];
    let mut truncated = false;

    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut sorted: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        sorted.sort();
        for path in sorted {
            if out.len() >= max_entries {
                truncated = true;
                break;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let rel = path
                .strip_prefix(&jail)
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            let kind = if meta.is_dir() { "dir" } else { "file" };
            out.push(format!("{kind}\t{}\t{}", meta.len(), rel));
            if meta.is_dir() && depth + 1 < max_depth {
                stack.push((path, depth + 1));
            }
        }
        if truncated {
            break;
        }
    }

    Ok((out.join("\n"), truncated))
}

fn run_read_site_file(
    fs_root: &Path,
    task: &DiagnosticTask,
) -> Result<(String, bool), (DiagnosticStatus, String)> {
    let rel = task.args.relative_path.as_deref().unwrap_or("").trim();
    if rel.is_empty() {
        return Err((
            DiagnosticStatus::Error,
            String::from("missing relative_path argument"),
        ));
    }
    let jail = resolve_site_jail_root(fs_root, &task.scoped_docroot)
        .map_err(|e| (DiagnosticStatus::DeniedPolicy, e))?;
    let target =
        resolve_jailed_target(&jail, rel).map_err(|e| (DiagnosticStatus::DeniedPolicy, e))?;

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(&target)
        .map_err(|e| (DiagnosticStatus::DeniedPolicy, format!("open failed: {e}")))?;
    let meta = file
        .metadata()
        .map_err(|e| (DiagnosticStatus::Error, format!("stat failed: {e}")))?;
    if !meta.is_file() {
        return Err((
            DiagnosticStatus::DeniedPolicy,
            String::from("target is not a regular file"),
        ));
    }
    use std::io::Read;
    let max_bytes: u64 = 256 * 1024;
    let mut raw = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| (DiagnosticStatus::Error, format!("read failed: {e}")))?;
    let byte_truncated = raw.len() as u64 > max_bytes;
    if byte_truncated {
        raw.truncate(max_bytes as usize);
    }
    if raw.contains(&0) {
        return Err((
            DiagnosticStatus::DeniedPolicy,
            String::from("binary file rejected"),
        ));
    }
    let text = String::from_utf8(raw).map_err(|_| {
        (
            DiagnosticStatus::DeniedPolicy,
            String::from("non-UTF-8 file rejected"),
        )
    })?;

    let start_line = task.args.start_line.unwrap_or(1).max(1);
    let max_lines = task.args.max_lines.unwrap_or(120).clamp(1, 200);
    let mut out = Vec::new();
    let mut line_truncated = false;
    for (idx, line) in text.lines().enumerate() {
        let ln = idx + 1;
        if ln < start_line {
            continue;
        }
        if out.len() >= max_lines {
            line_truncated = true;
            break;
        }
        out.push(format!("{ln}: {}", redact_sensitive_line(line)));
    }
    Ok((out.join("\n"), byte_truncated || line_truncated))
}

fn run_search_site_files(
    fs_root: &Path,
    task: &DiagnosticTask,
) -> Result<(String, bool), (DiagnosticStatus, String)> {
    let query = task.args.query.as_deref().unwrap_or("");
    if query.trim().is_empty() {
        return Err((
            DiagnosticStatus::Error,
            String::from("missing query argument"),
        ));
    }
    let needle = query.to_ascii_lowercase();
    let jail = resolve_site_jail_root(fs_root, &task.scoped_docroot)
        .map_err(|e| (DiagnosticStatus::DeniedPolicy, e))?;
    let subpath = task.args.subpath.as_deref().unwrap_or("");
    let start_dir =
        resolve_jailed_target(&jail, subpath).map_err(|e| (DiagnosticStatus::DeniedPolicy, e))?;

    let max_matches: usize = 50;
    let max_file_bytes: u64 = 128 * 1024;
    let mut matches = Vec::new();
    let mut stack = vec![start_dir];
    let mut visited: usize = 0;

    while let Some(dir) = stack.pop() {
        if matches.len() >= max_matches || visited >= 1_000 {
            break;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if matches.len() >= max_matches || visited >= 1_000 {
                break;
            }
            visited += 1;
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
                continue;
            }
            if !meta.is_file() || meta.len() > max_file_bytes {
                continue;
            }
            let Ok(raw) = fs::read(&path) else {
                continue;
            };
            if raw.contains(&0) {
                continue;
            }
            let Ok(text) = String::from_utf8(raw) else {
                continue;
            };
            let rel = path
                .strip_prefix(&jail)
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            for (idx, line) in text.lines().enumerate() {
                if line.to_ascii_lowercase().contains(&needle) {
                    matches.push(format!(
                        "{rel}:{}: {}",
                        idx + 1,
                        redact_sensitive_line(line)
                    ));
                    if matches.len() >= max_matches {
                        break;
                    }
                }
            }
        }
    }

    let truncated = matches.len() >= max_matches;
    Ok((matches.join("\n"), truncated))
}

fn run_inspect_site_config(
    fs_root: &Path,
    task: &DiagnosticTask,
) -> Result<(String, bool), (DiagnosticStatus, String)> {
    let domain = task.args.vhost.as_deref().unwrap_or(&task.domain);
    if !is_valid_domain_name(domain) || !domain.eq_ignore_ascii_case(&task.domain) {
        return Err((
            DiagnosticStatus::DeniedPolicy,
            format!("invalid or mismatched domain '{domain}'"),
        ));
    }

    let mut sections: Vec<String> = Vec::new();
    sections.push(format!("domain: {domain}"));
    sections.push(format!("scoped_docroot: {}", task.scoped_docroot));

    let vhconf_rel = format!("usr/local/lsws/conf/vhosts/{domain}/vhconf.conf");
    let alt_rel = task.vhost_config_path.trim_start_matches('/').to_string();
    let vhconf_text = read_bounded_text_under_root(fs_root, Path::new(&vhconf_rel), 128 * 1024)
        .or_else(|_| read_bounded_text_under_root(fs_root, Path::new(&alt_rel), 128 * 1024));

    match vhconf_text {
        Ok(content) => {
            let httpd_global = read_bounded_text_under_root(
                fs_root,
                Path::new("usr/local/lsws/conf/httpd_config.conf"),
                256 * 1024,
            )
            .ok()
            .and_then(|raw| crate::collector::vhost::extract_lsws_php_runtime(&raw));
            let (php_rt, php_src) = crate::collector::vhost::resolve_site_php_priority(
                fs_root,
                &task.scoped_docroot,
                &content,
                httpd_global.as_deref(),
            )
            .unwrap_or_else(|| (String::from("unspecified"), "none"));
            sections.push(format!("php_runtime: {php_rt}"));
            sections.push(format!("php_source: {php_src}"));
            let mut important = Vec::new();
            for line in content.lines() {
                let t = line.trim();
                let lower = t.to_ascii_lowercase();
                if lower.starts_with("docroot")
                    || lower.starts_with("phpinioverride")
                    || lower.starts_with("certfile")
                    || lower.starts_with("keyfile")
                    || lower.contains("lsphp")
                    || lower.starts_with("add lsapi:")
                {
                    important.push(redact_sensitive_line(t));
                }
            }
            if !important.is_empty() {
                sections.push(format!("vhconf_highlights:\n{}", important.join("\n")));
            }
        }
        Err(reason) => {
            sections.push(format!("vhconf: unavailable ({reason})"));
        }
    }

    let htaccess_rel = format!("{}/.htaccess", task.scoped_docroot.trim_start_matches('/'));
    if let Ok(ht) = read_bounded_text_under_root(fs_root, Path::new(&htaccess_rel), 64 * 1024) {
        let preview: Vec<String> = ht.lines().take(100).map(redact_sensitive_line).collect();
        sections.push(format!(
            "htaccess (first {} lines):\n{}",
            preview.len(),
            preview.join("\n")
        ));
    } else {
        sections.push(String::from("htaccess: not found"));
    }

    Ok((sections.join("\n\n"), false))
}

fn run_tail_site_logs(
    fs_root: &Path,
    task: &DiagnosticTask,
) -> Result<(String, bool), (DiagnosticStatus, String)> {
    let domain = task.args.vhost.as_deref().unwrap_or(&task.domain);
    if !is_valid_domain_name(domain) || !domain.eq_ignore_ascii_case(&task.domain) {
        return Err((
            DiagnosticStatus::DeniedPolicy,
            format!("invalid or mismatched domain '{domain}'"),
        ));
    }
    let max_lines = task.args.lines.unwrap_or(50).clamp(1, MAX_TAIL_ERROR_LINES);
    let candidates = [
        format!("home/{domain}/logs/{domain}.error_log"),
        format!("home/{domain}/logs/error.log"),
        format!("home/{domain}/logs/stderr.log"),
        format!("usr/local/lsws/logs/{domain}.error.log"),
        String::from("usr/local/lsws/logs/error.log"),
        String::from("usr/local/lsws/logs/stderr.log"),
    ];
    for rel in candidates {
        if let Ok(content) = read_bounded_text_under_root(fs_root, Path::new(&rel), 512 * 1024) {
            let mut ring: VecDeque<String> = VecDeque::with_capacity(max_lines);
            for line in content.lines() {
                if ring.len() == max_lines {
                    ring.pop_front();
                }
                ring.push_back(redact_sensitive_line(line));
            }
            let out = format!(
                "source: /{rel}\nlines: {}\n\n{}",
                ring.len(),
                ring.into_iter().collect::<Vec<_>>().join("\n")
            );
            return Ok((out, false));
        }
    }
    Ok((
        format!("No readable error log found for domain '{domain}'."),
        false,
    ))
}

fn run_check_node_services(fs_root: &Path) -> Result<(String, bool), (DiagnosticStatus, String)> {
    let core_units = [
        "lsws", "nginx", "apache2", "httpd", "mariadb", "mysql", "mysqld", "crond", "cron", "pdns",
        "sshd", "snmpd",
    ];
    let mut lines = Vec::new();
    let is_live = fs_root == Path::new("/");
    let mut svc_lines = Vec::new();
    for unit in core_units {
        if is_live {
            if let Ok(out) = std::process::Command::new("systemctl")
                .args(["is-active", unit])
                .output()
            {
                let state = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !state.is_empty() && state != "unknown" {
                    svc_lines.push(format!("- {unit}: {state}"));
                }
            }
        } else if fs_root
            .join(format!("etc/systemd/system/{unit}.service"))
            .exists()
        {
            svc_lines.push(format!("- {unit}: configured"));
        }
    }
    if svc_lines.is_empty() {
        lines.push(String::from("services: none detected"));
    } else {
        lines.push(format!("services:\n{}", svc_lines.join("\n")));
    }

    // Count active lsphp worker processes from /proc (no shell).
    let mut lsphp_count: usize = 0;
    if let Ok(entries) = fs::read_dir(fs_root.join("proc")) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if !name.to_string_lossy().chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            if let Ok(comm) = fs::read_to_string(entry.path().join("comm")) {
                if comm.trim().to_ascii_lowercase().starts_with("lsphp") {
                    lsphp_count += 1;
                }
            }
        }
    }
    lines.push(format!("active_lsphp_workers: {lsphp_count}"));
    Ok((lines.join("\n\n"), false))
}

fn is_valid_posix_username(user: &str) -> bool {
    let mut chars = user.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first == '_') || user.len() > 32 {
        return false;
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

fn lookup_uid_in_passwd(fs_root: &Path, username: &str) -> Option<u32> {
    let raw = fs::read_to_string(fs_root.join("etc/passwd")).ok()?;
    for line in raw.lines() {
        let mut fields = line.split(':');
        let name = fields.next()?;
        let _pw = fields.next()?;
        let uid_str = fields.next()?;
        if name == username {
            return uid_str.parse::<u32>().ok();
        }
    }
    None
}

fn status_matches_uid(status_content: &str, target_uid: u32) -> bool {
    for line in status_content.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            if let Some(real_uid) = rest.split_whitespace().next() {
                return real_uid.parse::<u32>().ok() == Some(target_uid);
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::DiagnosticToolArgs;
    use std::time::UNIX_EPOCH;

    fn make_temp_root(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("honjo-diag-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("temp root");
        dir
    }

    fn base_task(tool: ReadOnlyTool, args: DiagnosticToolArgs) -> DiagnosticTask {
        DiagnosticTask {
            schema_version: String::from("1.0.0"),
            job_id: String::from("550e8400-e29b-41d4-a716-446655440000"),
            job_kind: String::from("diagnostic"),
            domain: String::from("tenant-a.example.com"),
            scoped_docroot: String::from("/var/www/tenant-a/public_html"),
            vhost_config_path: String::from("/etc/nginx/sites-enabled/tenant-a.conf"),
            tool,
            args,
            issued_at: String::from("2026-12-18T11:00:00Z"),
            expires_at: String::from("2026-12-18T11:15:00Z"),
        }
    }

    #[tokio::test]
    async fn enforces_docroot_boundary_and_reads_snippets() {
        let root = make_temp_root("snippet");
        let docroot = root.join("var/www/tenant-a/public_html");
        let vhost_dir = root.join("etc/nginx/sites-enabled");
        let other_dir = root.join("var/www/tenant-b/public_html");
        fs::create_dir_all(&docroot).expect("docroot");
        fs::create_dir_all(&vhost_dir).expect("vhost");
        fs::create_dir_all(&other_dir).expect("other");

        fs::write(docroot.join("app.php"), "<?php\n$a = 1;\n$b = 2;\n").expect("write app");
        fs::write(vhost_dir.join("tenant-a.conf"), "server {}").expect("write vhost");
        fs::write(other_dir.join("secret.php"), "<?php // secret").expect("write secret");

        let ok_task = base_task(
            ReadOnlyTool::ReadFileSnippet,
            DiagnosticToolArgs {
                path: Some(String::from("/var/www/tenant-a/public_html/app.php")),
                start_line: Some(2),
                end_line: Some(3),
                ..Default::default()
            },
        );
        let ok_res = execute_diagnostic_task(&root, &ok_task).await;
        assert_eq!(ok_res.status, DiagnosticStatus::Ok);
        assert!(ok_res.output.contains("2: $a = 1;"));

        let denied_task = base_task(
            ReadOnlyTool::ReadFileSnippet,
            DiagnosticToolArgs {
                path: Some(String::from("/var/www/tenant-b/public_html/secret.php")),
                start_line: Some(1),
                end_line: Some(5),
                ..Default::default()
            },
        );
        let denied_res = execute_diagnostic_task(&root, &denied_task).await;
        let _ = fs::remove_dir_all(&root);
        assert_eq!(denied_res.status, DiagnosticStatus::DeniedPolicy);
    }

    #[tokio::test]
    async fn caps_tail_error_log_at_100_lines_and_blocks_ssrf_host_mismatch() {
        let root = make_temp_root("taillog");
        let docroot = root.join("var/www/tenant-a/public_html");
        let vhost_dir = root.join("etc/nginx/sites-enabled");
        let log_dir = root.join("var/log/nginx");
        fs::create_dir_all(&docroot).expect("docroot");
        fs::create_dir_all(&vhost_dir).expect("vhost");
        fs::create_dir_all(&log_dir).expect("log dir");

        fs::write(
            vhost_dir.join("tenant-a.conf"),
            "server { error_log /var/log/nginx/tenant-a.error.log; }",
        )
        .expect("vhost write");

        let mut big_log = String::new();
        for i in 1..=150 {
            big_log.push_str(&format!("error line {i}\n"));
        }
        fs::write(log_dir.join("tenant-a.error.log"), big_log).expect("log write");

        let tail_task = base_task(
            ReadOnlyTool::TailErrorLog,
            DiagnosticToolArgs {
                vhost: Some(String::from("tenant-a.example.com")),
                lines: Some(250),
                ..Default::default()
            },
        );
        let tail_res = execute_diagnostic_task(&root, &tail_task).await;
        assert_eq!(tail_res.status, DiagnosticStatus::Ok);
        assert_eq!(tail_res.output.lines().count(), 100);
        assert!(tail_res.output.contains("error line 150"));
        assert!(!tail_res.output.contains("error line 50\n"));

        let ssrf_task = base_task(
            ReadOnlyTool::HttpProbe,
            DiagnosticToolArgs {
                url: Some(String::from("http://169.254.169.254/latest/meta-data/")),
                ..Default::default()
            },
        );
        let ssrf_res = execute_diagnostic_task(&root, &ssrf_task).await;
        let _ = fs::remove_dir_all(&root);
        assert_eq!(ssrf_res.status, DiagnosticStatus::DeniedPolicy);
    }

    #[tokio::test]
    async fn inspects_site_config_tails_site_logs_and_blocks_traversal_domain() {
        let root = make_temp_root("site_diag");
        let vh_dir = root.join("usr/local/lsws/conf/vhosts/site-a.example.test");
        let docroot = root.join("home/site-a.example.test/public_html");
        let logs_dir = root.join("home/site-a.example.test/logs");
        fs::create_dir_all(&vh_dir).expect("vh dir");
        fs::create_dir_all(&docroot).expect("docroot");
        fs::create_dir_all(&logs_dir).expect("logs");
        fs::write(
            vh_dir.join("vhconf.conf"),
            "docRoot /home/$VH_NAME/public_html\nextprocessor php82 {\n  path /usr/local/lsws/lsphp82/bin/lsphp\n}\nscripthandler {\n  add lsapi:php82 php\n}\n",
        )
        .expect("vhconf");
        fs::write(docroot.join(".htaccess"), "RewriteEngine On\n").expect("htaccess");
        fs::write(
            logs_dir.join("site-a.example.test.error_log"),
            "line 1 ok\nAPI_KEY=supersecretvalue123\n[ERROR] 503 backend timeout\n",
        )
        .expect("error log");

        let cfg_task = DiagnosticTask {
            domain: String::from("site-a.example.test"),
            scoped_docroot: String::from("/home/site-a.example.test/public_html"),
            vhost_config_path: String::from(
                "/usr/local/lsws/conf/vhosts/site-a.example.test/vhconf.conf",
            ),
            ..base_task(
                ReadOnlyTool::InspectSiteConfig,
                DiagnosticToolArgs {
                    vhost: Some(String::from("site-a.example.test")),
                    ..Default::default()
                },
            )
        };
        let cfg_res = execute_diagnostic_task(&root, &cfg_task).await;
        assert_eq!(cfg_res.status, DiagnosticStatus::Ok);
        assert!(cfg_res.output.contains("php_runtime: lsphp82"));
        assert!(cfg_res.output.contains("RewriteEngine On"));

        let log_task = DiagnosticTask {
            domain: String::from("site-a.example.test"),
            scoped_docroot: String::from("/home/site-a.example.test/public_html"),
            vhost_config_path: String::from(
                "/usr/local/lsws/conf/vhosts/site-a.example.test/vhconf.conf",
            ),
            ..base_task(
                ReadOnlyTool::TailSiteLogs,
                DiagnosticToolArgs {
                    vhost: Some(String::from("site-a.example.test")),
                    lines: Some(10),
                    ..Default::default()
                },
            )
        };
        let log_res = execute_diagnostic_task(&root, &log_task).await;
        assert_eq!(log_res.status, DiagnosticStatus::Ok);
        assert!(log_res.output.contains("503 backend timeout"));
        assert!(!log_res.output.contains("supersecretvalue123"));
        assert!(log_res.output.contains("[REDACTED]"));

        let bad_domain = DiagnosticTask {
            domain: String::from("../etc/passwd"),
            ..base_task(
                ReadOnlyTool::InspectSiteConfig,
                DiagnosticToolArgs::default(),
            )
        };
        let bad_res = execute_diagnostic_task(&root, &bad_domain).await;
        assert_eq!(bad_res.status, DiagnosticStatus::DeniedPolicy);

        let svc_task = base_task(
            ReadOnlyTool::CheckNodeServices,
            DiagnosticToolArgs::default(),
        );
        let svc_res = execute_diagnostic_task(&root, &svc_task).await;
        assert_eq!(svc_res.status, DiagnosticStatus::Ok);
        assert!(svc_res.output.contains("services:"));

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn jailed_site_file_tools_block_escape_binary_and_redact_wp_config() {
        let root = make_temp_root("site_jail");
        let docroot = root.join("home/site-a.example.test/public_html");
        let other = root.join("home/other.example.test/public_html");
        fs::create_dir_all(&docroot).expect("docroot");
        fs::create_dir_all(&other).expect("other");
        fs::write(
            docroot.join("wp-config.php"),
            "<?php\ndefine( 'DB_PASSWORD', 'ultra-secret-db-pass' );\ndefine( 'DB_NAME', 'wp_site_a' );\n",
        )
        .expect("wp-config");
        fs::write(docroot.join("logo.bin"), b"\x89PNG\x00\x01\x02").expect("bin");
        fs::write(other.join("secret.txt"), "OTHER_TENANT_SECRET").expect("other file");

        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(
                other.join("secret.txt"),
                docroot.join("escape_link.txt"),
            );
        }

        let make_task = |tool: ReadOnlyTool, args: DiagnosticToolArgs| DiagnosticTask {
            domain: String::from("site-a.example.test"),
            scoped_docroot: String::from("/home/site-a.example.test/public_html"),
            vhost_config_path: String::from(
                "/usr/local/lsws/conf/vhosts/site-a.example.test/vhconf.conf",
            ),
            ..base_task(tool, args)
        };

        // 1) list_site_files works inside site home
        let list_res = execute_diagnostic_task(
            &root,
            &make_task(ReadOnlyTool::ListSiteFiles, DiagnosticToolArgs::default()),
        )
        .await;
        assert_eq!(list_res.status, DiagnosticStatus::Ok);
        assert!(list_res.output.contains("wp-config.php"));
        assert!(!list_res.output.contains("escape_link.txt"));

        // 2) read_site_file redacts DB_PASSWORD
        let read_res = execute_diagnostic_task(
            &root,
            &make_task(
                ReadOnlyTool::ReadSiteFile,
                DiagnosticToolArgs {
                    relative_path: Some(String::from("public_html/wp-config.php")),
                    ..Default::default()
                },
            ),
        )
        .await;
        assert_eq!(read_res.status, DiagnosticStatus::Ok);
        assert!(read_res.output.contains("DB_NAME"));
        assert!(!read_res.output.contains("ultra-secret-db-pass"));
        assert!(read_res.output.contains("[REDACTED]"));

        // 3) rejects ../ traversal
        let trav_res = execute_diagnostic_task(
            &root,
            &make_task(
                ReadOnlyTool::ReadSiteFile,
                DiagnosticToolArgs {
                    relative_path: Some(String::from(
                        "../other.example.test/public_html/secret.txt",
                    )),
                    ..Default::default()
                },
            ),
        )
        .await;
        assert_eq!(trav_res.status, DiagnosticStatus::DeniedPolicy);

        // 4) rejects symlink escape
        #[cfg(unix)]
        {
            let link_res = execute_diagnostic_task(
                &root,
                &make_task(
                    ReadOnlyTool::ReadSiteFile,
                    DiagnosticToolArgs {
                        relative_path: Some(String::from("public_html/escape_link.txt")),
                        ..Default::default()
                    },
                ),
            )
            .await;
            assert_eq!(link_res.status, DiagnosticStatus::DeniedPolicy);
        }

        // 5) rejects binary files
        let bin_res = execute_diagnostic_task(
            &root,
            &make_task(
                ReadOnlyTool::ReadSiteFile,
                DiagnosticToolArgs {
                    relative_path: Some(String::from("public_html/logo.bin")),
                    ..Default::default()
                },
            ),
        )
        .await;
        assert_eq!(bin_res.status, DiagnosticStatus::DeniedPolicy);

        // 6) search_site_files finds text and redacts secrets
        let search_res = execute_diagnostic_task(
            &root,
            &make_task(
                ReadOnlyTool::SearchSiteFiles,
                DiagnosticToolArgs {
                    query: Some(String::from("DB_PASSWORD")),
                    ..Default::default()
                },
            ),
        )
        .await;
        assert_eq!(search_res.status, DiagnosticStatus::Ok);
        assert!(search_res.output.contains("wp-config.php"));
        assert!(!search_res.output.contains("ultra-secret-db-pass"));

        let _ = fs::remove_dir_all(&root);
    }
}
