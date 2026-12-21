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

    let resp = client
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

    let body_bytes = resp.bytes().await.map_err(|e| {
        (
            DiagnosticStatus::Error,
            format!("probe body read error: {e}"),
        )
    })?;
    let preview_limit = 2048;
    let truncated = body_bytes.len() > preview_limit;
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

    let content = fs::read_to_string(&canonical_log).map_err(|e| {
        (
            DiagnosticStatus::Error,
            format!("failed to read error log: {e}"),
        )
    })?;

    let all_lines: Vec<&str> = content.lines().collect();
    let start_idx = all_lines.len().saturating_sub(max_lines);
    let tail_slice = &all_lines[start_idx..];
    Ok((tail_slice.join("\n"), all_lines.len() > max_lines))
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
}
