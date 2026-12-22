//! Read-only Tier-1 health collector and local alert watcher.
//! Reads /proc, statvfs, and systemd unit directories without shell/subprocesses.
//! Every metric is fail-soft: unavailable data becomes null/unknown and never panics.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::collector::hardware;
use crate::contracts::{
    HealthHeartbeatPayload, HealthLoadAvg, HealthServiceState, HealthServiceStateKind,
    SCHEMA_VERSION,
};

pub const DEFAULT_COOLDOWN_SECS: u64 = 300;
pub const DISK_WARN_PCT: f64 = 85.0;
pub const DISK_CRIT_PCT: f64 = 95.0;
pub const HYSTERESIS_RECOVER_PCT: f64 = 80.0;

#[derive(Debug, Clone, Copy, PartialEq)]
struct CpuSample {
    idle: u64,
    total: u64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct MemInfo {
    ram_total_mb: Option<f64>,
    ram_available_mb: Option<f64>,
    ram_used_pct: Option<f64>,
    swap_total_mb: Option<f64>,
    swap_used_mb: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Default)]
struct DiskInfo {
    disk_total_gb: Option<f64>,
    disk_used_gb: Option<f64>,
    disk_used_pct: Option<f64>,
    inode_total: Option<u64>,
    inode_used: Option<u64>,
    inode_used_pct: Option<f64>,
}

pub struct HealthCollector {
    prev_cpu: Option<CpuSample>,
    prev_uptime: Option<u64>,
    prev_services: BTreeMap<String, HealthServiceStateKind>,
    disk_alert_active: bool,
    inode_alert_active: bool,
    cooldowns: BTreeMap<String, u64>,
    cooldown_secs: u64,
    monitored_services: Vec<String>,
}

impl HealthCollector {
    pub fn new(monitored_services: Vec<String>, cooldown_secs: u64) -> Self {
        Self {
            prev_cpu: None,
            prev_uptime: None,
            prev_services: BTreeMap::new(),
            disk_alert_active: false,
            inode_alert_active: false,
            cooldowns: BTreeMap::new(),
            cooldown_secs,
            monitored_services,
        }
    }

    /// Collect one heartbeat snapshot and evaluate edge/alert triggers against the previous sample.
    pub fn collect(
        &mut self,
        root: &Path,
        node_id: &str,
        agent_version: &str,
        now_unix: u64,
    ) -> HealthHeartbeatPayload {
        let timestamp = crate::collector::os_info::format_unix_seconds_rfc3339(now_unix);
        let load_avg = read_load_avg(root);
        let uptime_secs = read_uptime_secs(root);
        let cpu_usage_pct = self.sample_cpu(root);
        let mem = read_meminfo(root);
        let disk = read_disk_info(root);
        let service_states = self.collect_service_states(root);
        let mut triggers = self.evaluate_triggers(
            uptime_secs,
            disk.disk_used_pct,
            disk.inode_used_pct,
            &service_states,
            now_unix,
        );
        triggers.sort();
        triggers.dedup();

        HealthHeartbeatPayload {
            schema_version: String::from(SCHEMA_VERSION),
            node_id: String::from(node_id),
            agent_version: String::from(agent_version),
            timestamp,
            uptime_secs,
            load_avg,
            cpu_usage_pct,
            ram_total_mb: mem.ram_total_mb,
            ram_available_mb: mem.ram_available_mb,
            ram_used_pct: mem.ram_used_pct,
            swap_total_mb: mem.swap_total_mb,
            swap_used_mb: mem.swap_used_mb,
            disk_total_gb: disk.disk_total_gb,
            disk_used_gb: disk.disk_used_gb,
            disk_used_pct: disk.disk_used_pct,
            inode_total: disk.inode_total,
            inode_used: disk.inode_used,
            inode_used_pct: disk.inode_used_pct,
            service_states,
            triggers,
        }
    }

    fn sample_cpu(&mut self, root: &Path) -> Option<f64> {
        let path = root.join("proc/stat");
        let raw = fs::read_to_string(path).ok()?;
        let current = parse_proc_stat_cpu(&raw)?;
        let pct = self
            .prev_cpu
            .and_then(|prev| compute_cpu_usage_pct(prev, current));
        self.prev_cpu = Some(current);
        pct
    }

    fn collect_service_states(&self, root: &Path) -> Vec<HealthServiceState> {
        let active = detect_active_services(root);
        let active_php = detect_active_php_runtimes(root);

        let mut excludes: BTreeSet<String> = BTreeSet::new();
        let mut explicit_includes: Vec<String> = Vec::new();
        for item in &self.monitored_services {
            let trimmed = item.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
                continue;
            }
            if let Some(excluded) = trimmed.strip_prefix('-') {
                let name = excluded.trim().to_ascii_lowercase();
                if !name.is_empty() {
                    excludes.insert(name);
                }
            } else {
                explicit_includes.push(trimmed.to_ascii_lowercase());
            }
        }

        let auto_mode = self.monitored_services.is_empty()
            || self.monitored_services.iter().any(|s| s == "auto");
        let litespeed_unit = detect_litespeed_unit_name(root);
        let normalize_ls = |raw: String| -> String {
            if raw == "lsws" || raw == "lshttpd" {
                if let Some(actual) = litespeed_unit {
                    return String::from(actual);
                }
            }
            raw
        };
        let mut names: BTreeSet<String> = BTreeSet::new();
        if auto_mode {
            let enabled = detect_enabled_services(root);
            for svc in enabled {
                names.insert(normalize_ls(svc));
            }
            for svc in &active {
                names.insert(normalize_ls(svc.clone()));
            }
        }
        for extra in explicit_includes {
            names.insert(normalize_ls(extra));
        }
        for excluded in &excludes {
            names.remove(excluded);
            if excluded == "lsws" || excluded == "lshttpd" {
                names.remove("lsws");
                names.remove("lshttpd");
            }
        }

        let litespeed_active = active.contains("lsws") || active.contains("lshttpd");
        names
            .into_iter()
            .map(|name| {
                let is_php = name.starts_with("lsphp")
                    || name.starts_with("php-fpm")
                    || name.starts_with("php ");
                let is_litespeed = name == "lsws" || name == "lshttpd";
                let active_now = if is_php {
                    active_php.contains(&name)
                        || active_php.iter().any(|a| {
                            name.starts_with("php-fpm")
                                && (a.starts_with("php-fpm") || a == "php-fpm")
                        })
                } else if is_litespeed {
                    litespeed_active
                } else {
                    active.contains(&name)
                };
                let state = if active_now {
                    HealthServiceStateKind::Active
                } else {
                    HealthServiceStateKind::Inactive
                };
                let detail = if active_now {
                    None
                } else if is_php {
                    Some(String::from(
                        "Runtime present; no running PHP process observed in /proc",
                    ))
                } else {
                    Some(String::from(
                        "Installed or monitored; no running process observed (systemd state unavailable read-only)",
                    ))
                };
                HealthServiceState {
                    name,
                    state,
                    detail,
                }
            })
            .collect()
    }

    fn evaluate_triggers(
        &mut self,
        uptime_secs: Option<u64>,
        disk_pct: Option<f64>,
        inode_pct: Option<f64>,
        service_states: &[HealthServiceState],
        now_unix: u64,
    ) -> Vec<String> {
        let mut triggers = Vec::new();

        for svc in service_states {
            let prev = self.prev_services.get(&svc.name).copied();
            if let Some(prev_state) = prev {
                if prev_state == HealthServiceStateKind::Active
                    && matches!(
                        svc.state,
                        HealthServiceStateKind::Inactive | HealthServiceStateKind::Failed
                    )
                    && self.should_emit(&format!("service_down:{}", svc.name), now_unix)
                {
                    triggers.push(String::from("service_down"));
                }
                if matches!(
                    prev_state,
                    HealthServiceStateKind::Inactive | HealthServiceStateKind::Failed
                ) && svc.state == HealthServiceStateKind::Active
                    && self.should_emit(&format!("service_recovered:{}", svc.name), now_unix)
                {
                    triggers.push(String::from("service_recovered"));
                }
            }
            self.prev_services.insert(svc.name.clone(), svc.state);
        }

        if let Some(pct) = disk_pct {
            if !self.disk_alert_active && pct >= DISK_WARN_PCT {
                if self.should_emit("disk_high", now_unix) {
                    triggers.push(String::from("disk_high"));
                }
                self.disk_alert_active = true;
            } else if self.disk_alert_active && pct < HYSTERESIS_RECOVER_PCT {
                self.disk_alert_active = false;
            }
        }
        if let Some(pct) = inode_pct {
            if !self.inode_alert_active && pct >= DISK_WARN_PCT {
                if self.should_emit("inode_high", now_unix) {
                    triggers.push(String::from("inode_high"));
                }
                self.inode_alert_active = true;
            } else if self.inode_alert_active && pct < HYSTERESIS_RECOVER_PCT {
                self.inode_alert_active = false;
            }
        }

        if let (Some(prev), Some(cur)) = (self.prev_uptime, uptime_secs) {
            if cur + 5 < prev && self.should_emit("reboot_detected", now_unix) {
                triggers.push(String::from("reboot_detected"));
            }
        }
        if uptime_secs.is_some() {
            self.prev_uptime = uptime_secs;
        }

        triggers
    }

    fn should_emit(&mut self, key: &str, now_unix: u64) -> bool {
        let last = self.cooldowns.get(key).copied();
        if let Some(last_ts) = last {
            if now_unix.saturating_sub(last_ts) < self.cooldown_secs {
                return false;
            }
        }
        self.cooldowns.insert(String::from(key), now_unix);
        true
    }
}

fn read_load_avg(root: &Path) -> HealthLoadAvg {
    let raw = fs::read_to_string(root.join("proc/loadavg")).unwrap_or_default();
    let mut parts = raw.split_whitespace();
    let parse = |value: Option<&str>| {
        value
            .and_then(|v| v.parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.0)
    };
    HealthLoadAvg {
        m1: parse(parts.next()),
        m5: parse(parts.next()),
        m15: parse(parts.next()),
    }
}

fn read_uptime_secs(root: &Path) -> Option<u64> {
    let raw = fs::read_to_string(root.join("proc/uptime")).ok()?;
    let first = raw.split_whitespace().next()?;
    first.split('.').next().and_then(|v| v.parse::<u64>().ok())
}

fn parse_proc_stat_cpu(raw: &str) -> Option<CpuSample> {
    let line = raw.lines().find(|line| line.starts_with("cpu "))?;
    let values: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .take(8)
        .filter_map(|part| part.parse::<u64>().ok())
        .collect();
    if values.len() < 4 {
        return None;
    }
    let idle = values.get(3).copied().unwrap_or(0) + values.get(4).copied().unwrap_or(0);
    let total: u64 = values.iter().sum();
    if total == 0 {
        return None;
    }
    Some(CpuSample { idle, total })
}

fn compute_cpu_usage_pct(prev: CpuSample, curr: CpuSample) -> Option<f64> {
    if curr.total <= prev.total || curr.idle < prev.idle {
        return None;
    }
    let total_delta = curr.total - prev.total;
    let idle_delta = curr.idle - prev.idle;
    if total_delta == 0 {
        return None;
    }
    let busy = total_delta.saturating_sub(idle_delta);
    Some(((busy as f64 / total_delta as f64) * 100.0).clamp(0.0, 100.0))
}

fn parse_meminfo(raw: &str) -> MemInfo {
    let mut map: BTreeMap<&str, u64> = BTreeMap::new();
    for line in raw.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let Some(value) = rest.split_whitespace().next() else {
            continue;
        };
        if let Ok(kb) = value.parse::<u64>() {
            map.insert(key.trim(), kb);
        }
    }
    let mem_total_kb = map.get("MemTotal").copied();
    let mem_available_kb = map.get("MemAvailable").copied().or_else(|| {
        let free = map.get("MemFree").copied()?;
        let buffers = map.get("Buffers").copied().unwrap_or(0);
        let cached = map.get("Cached").copied().unwrap_or(0);
        Some(free + buffers + cached)
    });
    let swap_total_kb = map.get("SwapTotal").copied();
    let swap_free_kb = map.get("SwapFree").copied();

    let kb_to_mb = |kb: u64| (kb as f64 / 1024.0 * 10.0).round() / 10.0;
    let ram_total_mb = mem_total_kb.map(kb_to_mb);
    let ram_available_mb = mem_available_kb.map(kb_to_mb);
    let ram_used_pct = match (mem_total_kb, mem_available_kb) {
        (Some(total), Some(avail)) if total > 0 => {
            let used = total.saturating_sub(avail) as f64;
            Some(((used / total as f64) * 100.0).clamp(0.0, 100.0))
        }
        _ => None,
    };
    let swap_total_mb = swap_total_kb.map(kb_to_mb);
    let swap_used_mb = match (swap_total_kb, swap_free_kb) {
        (Some(total), Some(free)) => Some(kb_to_mb(total.saturating_sub(free))),
        _ => None,
    };
    MemInfo {
        ram_total_mb,
        ram_available_mb,
        ram_used_pct,
        swap_total_mb,
        swap_used_mb,
    }
}

fn read_meminfo(root: &Path) -> MemInfo {
    match fs::read_to_string(root.join("proc/meminfo")) {
        Ok(raw) => parse_meminfo(&raw),
        Err(_) => MemInfo {
            ram_total_mb: None,
            ram_available_mb: None,
            ram_used_pct: None,
            swap_total_mb: None,
            swap_used_mb: None,
        },
    }
}

fn read_disk_info(root: &Path) -> DiskInfo {
    let path = if root.as_os_str().is_empty() {
        Path::new("/")
    } else {
        root
    };
    let stat = match statvfs(path) {
        Some(stat) => stat,
        None => return DiskInfo::default(),
    };
    compute_disk_info(
        stat.f_blocks,
        stat.f_bfree,
        stat.f_bsize,
        stat.f_files,
        stat.f_ffree,
    )
}

struct StatvfsRaw {
    f_blocks: u64,
    f_bfree: u64,
    f_bsize: u64,
    f_files: u64,
    f_ffree: u64,
}

fn statvfs(path: &Path) -> Option<StatvfsRaw> {
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut buf: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut buf) };
    if rc != 0 {
        return None;
    }
    Some(StatvfsRaw {
        f_blocks: buf.f_blocks as u64,
        f_bfree: buf.f_bfree as u64,
        f_bsize: buf.f_frsize as u64,
        f_files: buf.f_files as u64,
        f_ffree: buf.f_ffree as u64,
    })
}

fn compute_disk_info(
    f_blocks: u64,
    f_bfree: u64,
    f_frsize: u64,
    f_files: u64,
    f_ffree: u64,
) -> DiskInfo {
    let total_bytes = (f_blocks as f64) * (f_frsize as f64);
    let used_bytes = (f_blocks.saturating_sub(f_bfree) as f64) * (f_frsize as f64);
    let gib = 1024.0 * 1024.0 * 1024.0;
    let disk_total_gb = (total_bytes > 0.0).then_some((total_bytes / gib * 10.0).round() / 10.0);
    let disk_used_gb = (total_bytes > 0.0).then_some((used_bytes / gib * 10.0).round() / 10.0);
    let disk_used_pct =
        (total_bytes > 0.0).then_some(((used_bytes / total_bytes) * 100.0).clamp(0.0, 100.0));

    let (inode_total, inode_used, inode_used_pct) = if f_files == 0 {
        (None, None, None)
    } else {
        let used = f_files.saturating_sub(f_ffree);
        let pct = ((used as f64 / f_files as f64) * 100.0).clamp(0.0, 100.0);
        (Some(f_files), Some(used), Some(pct))
    };

    DiskInfo {
        disk_total_gb,
        disk_used_gb,
        disk_used_pct,
        inode_total,
        inode_used,
        inode_used_pct,
    }
}

pub fn is_webhost_stack_service(raw: &str) -> Option<String> {
    let base = raw.rsplit('/').next().unwrap_or(raw).trim();
    let lower = base.to_ascii_lowercase();
    let stem = lower.strip_suffix(".service").unwrap_or(&lower);
    if stem.is_empty() {
        return None;
    }
    // LiteSpeed lsphp* workers are spawned on-demand by lsws; exclude them from daemon auto-discovery.
    if stem.starts_with("lsphp") {
        return None;
    }
    if let Some(ver) = stem
        .strip_prefix("php")
        .and_then(|s| s.strip_suffix("-fpm"))
    {
        if !ver.is_empty() && ver.chars().all(|c| c.is_ascii_digit() || c == '.') {
            return Some(String::from(stem));
        }
    }
    if let Some(canonical) = hardware::canonical_service_name(stem) {
        if matches!(
            canonical,
            "lsws"
                | "nginx"
                | "apache2"
                | "httpd"
                | "caddy"
                | "php-fpm"
                | "mariadb"
                | "mysql"
                | "mysqld"
                | "postgresql"
                | "cron"
                | "crond"
                | "sshd"
                | "ssh"
                | "snmpd"
        ) {
            return Some(String::from(canonical));
        }
        return None;
    }
    const STACK_EXACT: &[&str] = &[
        "lsws",
        "nginx",
        "apache2",
        "httpd",
        "caddy",
        "php-fpm",
        "mariadb",
        "mysql",
        "mysqld",
        "postgresql",
        "cron",
        "crond",
        "sshd",
        "ssh",
        "snmpd",
    ];
    if STACK_EXACT.contains(&stem) {
        return Some(String::from(stem));
    }
    None
}

fn is_masked_unit(path: &Path) -> bool {
    match fs::read_link(path) {
        Ok(target) => target.as_os_str() == "/dev/null",
        Err(_) => false,
    }
}

fn detect_active_services(root: &Path) -> BTreeSet<String> {
    let mut active = BTreeSet::new();
    let proc_dir = root.join("proc");
    let Ok(entries) = fs::read_dir(&proc_dir) else {
        return active;
    };
    for entry in entries.flatten() {
        let proc_path = entry.path();
        if let Ok(comm) = fs::read_to_string(proc_path.join("comm")) {
            if let Some(name) = is_webhost_stack_service(&comm) {
                active.insert(name);
            }
        }
        if let Ok(raw) = fs::read(proc_path.join("cmdline")) {
            let cmdline = String::from_utf8_lossy(&raw).replace('\0', " ");
            for token in cmdline.split_whitespace() {
                if let Some(name) = is_webhost_stack_service(token) {
                    active.insert(name);
                }
            }
        }
    }
    active
}

/// Parses `systemctl list-unit-files --type=service --no-legend`-style output and keeps only
/// core webhost daemons whose state is `enabled` or `enabled-runtime`.
pub fn parse_enabled_unit_files(raw: &str) -> BTreeSet<String> {
    let mut enabled = BTreeSet::new();
    for line in raw.lines() {
        let mut cols = line.split_whitespace();
        let Some(unit) = cols.next() else {
            continue;
        };
        let Some(state) = cols.next() else {
            continue;
        };
        if !matches!(state, "enabled" | "enabled-runtime") {
            continue;
        }
        let Some(stem) = unit.strip_suffix(".service") else {
            continue;
        };
        if let Some(svc) = is_webhost_stack_service(stem) {
            enabled.insert(svc);
        }
    }
    enabled
}

fn unit_file_exists(root: &Path, unit_filename: &str) -> bool {
    [
        "etc/systemd/system",
        "run/systemd/system",
        "usr/lib/systemd/system",
        "lib/systemd/system",
    ]
    .iter()
    .any(|dir| {
        let candidate = root.join(dir).join(unit_filename);
        !is_masked_unit(&candidate) && candidate.is_file()
    })
}

fn detect_litespeed_unit_name(root: &Path) -> Option<&'static str> {
    let has_lshttpd = unit_file_exists(root, "lshttpd.service");
    let has_lsws = unit_file_exists(root, "lsws.service");
    if has_lshttpd && !has_lsws {
        Some("lshttpd")
    } else if has_lsws {
        Some("lsws")
    } else {
        None
    }
}

fn detect_enabled_services(root: &Path) -> BTreeSet<String> {
    let mut enabled = BTreeSet::new();
    // Read-only discovery: inspect systemd *.wants/ symlinks instead of invoking systemctl.
    for base_rel in ["etc/systemd/system", "run/systemd/system"] {
        let base_dir = root.join(base_rel);
        let Ok(top_entries) = fs::read_dir(&base_dir) else {
            continue;
        };
        for top in top_entries.take(512).flatten() {
            let wants_name = top.file_name();
            let Some(wants_str) = wants_name.to_str() else {
                continue;
            };
            if !wants_str.ends_with(".wants") {
                continue;
            }
            let Ok(wants_entries) = fs::read_dir(top.path()) else {
                continue;
            };
            for entry in wants_entries.take(4096).flatten() {
                let entry_path = entry.path();
                let name = entry.file_name();
                let Some(name_str) = name.to_str() else {
                    continue;
                };
                let Some(stem) = name_str.strip_suffix(".service") else {
                    continue;
                };
                if is_masked_unit(&entry_path) || is_masked_unit(&base_dir.join(name_str)) {
                    continue;
                }
                // Ignore dangling .wants symlinks whose target unit file does not exist on disk.
                if !unit_file_exists(root, name_str) {
                    continue;
                }
                if let Some(svc) = is_webhost_stack_service(stem) {
                    enabled.insert(svc);
                }
            }
        }
    }
    enabled
}

fn detect_active_php_runtimes(root: &Path) -> BTreeSet<String> {
    let mut active = BTreeSet::new();
    let proc_dir = root.join("proc");
    let Ok(entries) = fs::read_dir(&proc_dir) else {
        return active;
    };
    for entry in entries.take(4096).flatten() {
        let proc_path = entry.path();
        if let Ok(comm) = fs::read_to_string(proc_path.join("comm")) {
            if let Some(runtime) = hardware::php_runtime_from_process_token(comm.trim()) {
                active.insert(runtime);
            }
        }
        if let Ok(raw) = fs::read(proc_path.join("cmdline")) {
            let cmdline = String::from_utf8_lossy(&raw).replace('\0', " ");
            for token in cmdline.split_whitespace() {
                if let Some(runtime) = hardware::php_runtime_from_process_token(token) {
                    active.insert(runtime);
                }
            }
        }
    }
    active
}

pub fn parse_monitored_services_env(raw: Option<&str>) -> Vec<String> {
    let parsed: Vec<String> = raw
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if parsed.is_empty() {
        vec![String::from("auto")]
    } else {
        parsed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collector::hardware;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_root(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("honjo-health-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("temp root");
        dir
    }

    #[test]
    fn parses_proc_metrics_and_delta_cpu() {
        let first = parse_proc_stat_cpu("cpu  100 0 100 800 0 0 0 0 0 0\n").expect("sample");
        let second = parse_proc_stat_cpu("cpu  150 0 150 900 100 0 0 0 0 0\n").expect("sample");
        assert_eq!(first.total, 1000);
        assert_eq!(first.idle, 800);
        assert_eq!(second.total, 1300);
        assert_eq!(second.idle, 1000);
        let pct = compute_cpu_usage_pct(first, second).expect("delta");
        assert!((pct - 33.3333).abs() < 0.01, "pct={pct}");
        assert!(compute_cpu_usage_pct(second, first).is_none());

        let mem = parse_meminfo(
            "MemTotal:       16384000 kB\nMemFree:         1000000 kB\nBuffers:          500000 kB\nCached:          2500000 kB\nSwapTotal:       2097152 kB\nSwapFree:        1048576 kB\n",
        );
        assert_eq!(mem.ram_total_mb, Some(16000.0));
        assert_eq!(mem.ram_available_mb, Some(3906.3));
        assert_eq!(mem.swap_total_mb, Some(2048.0));
        assert_eq!(mem.swap_used_mb, Some(1024.0));
        assert!(mem.ram_used_pct.unwrap() > 75.0);
    }

    #[test]
    fn disk_metrics_and_zero_inode_are_fail_soft() {
        let one_gib = 1024 * 1024 * 1024_u64;
        let blocks = 4 * 1024 * 1024_u64; // 16 GiB at 4 KiB blocks
        let info = compute_disk_info(blocks, blocks * 43 / 100, 4096, 1000, 120);
        assert_eq!(info.inode_total, Some(1000));
        assert_eq!(info.inode_used, Some(880));
        assert!((info.inode_used_pct.unwrap() - 88.0).abs() < 0.01);
        assert!(info.disk_total_gb.unwrap() > 0.0);

        let zero_files = compute_disk_info(10, 5, 4096, 0, 0);
        assert_eq!(zero_files.inode_total, None);
        assert_eq!(zero_files.inode_used, None);
        assert_eq!(zero_files.inode_used_pct, None);
        assert!(zero_files.disk_used_pct.is_some());

        let _ = one_gib;
    }

    #[test]
    fn collects_health_fail_soft_on_missing_proc_and_services() {
        let root = temp_root("missing");
        let mut collector = HealthCollector::new(vec![String::from("nginx")], 300);
        let hb = collector.collect(&root, "node-01", "0.3.0", 1_797_591_600);
        assert_eq!(hb.node_id, "node-01");
        assert_eq!(hb.uptime_secs, None);
        assert_eq!(hb.load_avg.m1, None);
        assert_eq!(hb.cpu_usage_pct, None);
        assert_eq!(hb.ram_total_mb, None);
        assert_eq!(hb.service_states.len(), 1);
        assert_eq!(hb.service_states[0].name, "nginx");
        assert_eq!(hb.service_states[0].state, HealthServiceStateKind::Inactive);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn detects_installed_and_active_services_and_php_runtimes() {
        let root = temp_root("services");
        let proc_dir = root.join("proc");
        fs::create_dir_all(proc_dir.join("101")).expect("proc");
        fs::write(proc_dir.join("101/comm"), "nginx\n").expect("comm");
        fs::create_dir_all(proc_dir.join("202")).expect("proc");
        fs::write(proc_dir.join("202/comm"), "lsphp83\n").expect("comm");
        fs::write(proc_dir.join("202/cmdline"), "lsphp83\0").expect("cmdline");
        let units = root.join("etc/systemd/system");
        let wants = units.join("multi-user.target.wants");
        fs::create_dir_all(&wants).expect("wants");
        fs::write(units.join("nginx.service"), "").expect("nginx unit");
        fs::write(units.join("mariadb.service"), "").expect("mariadb unit");
        fs::write(wants.join("nginx.service"), "").expect("nginx");
        fs::write(wants.join("mariadb.service"), "").expect("mariadb");
        fs::create_dir_all(root.join("usr/local/lsws/lsphp83")).expect("lsphp dir");

        let mut collector = HealthCollector::new(vec![], 300);
        let hb = collector.collect(&root, "node-01", "0.3.0", 1_797_591_600);
        let states: BTreeMap<String, HealthServiceStateKind> = hb
            .service_states
            .iter()
            .map(|s| (s.name.clone(), s.state))
            .collect();
        assert_eq!(states.get("nginx"), Some(&HealthServiceStateKind::Active));
        assert_eq!(
            states.get("mariadb"),
            Some(&HealthServiceStateKind::Inactive)
        );
        // On-demand lsphp* workers and unenabled lsws are excluded from auto-discovery.
        assert!(!states.contains_key("lsws"));
        assert!(!states.contains_key("lsphp83"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn auto_discovery_filters_stack_ignores_masked_and_supports_overrides() {
        assert_eq!(
            parse_monitored_services_env(None),
            vec![String::from("auto")]
        );
        assert_eq!(
            parse_monitored_services_env(Some("  ")),
            vec![String::from("auto")]
        );
        assert_eq!(
            parse_monitored_services_env(Some("auto, Custom-Worker ")),
            vec![String::from("auto"), String::from("custom-worker")]
        );

        let root = temp_root("autodiscover");
        let units = root.join("etc/systemd/system");
        let lib_units = root.join("usr/lib/systemd/system");
        let wants = units.join("multi-user.target.wants");
        fs::create_dir_all(&wants).expect("wants");
        fs::create_dir_all(&lib_units).expect("lib units");
        fs::write(lib_units.join("php8.3-fpm.service"), "").expect("php83 unit");
        fs::write(lib_units.join("mariadb.service"), "").expect("mariadb unit");
        fs::write(lib_units.join("postfix.service"), "").expect("postfix unit");
        fs::write(lib_units.join("redis.service"), "").expect("redis unit");
        fs::write(wants.join("php8.3-fpm.service"), "").expect("php83");
        fs::write(wants.join("mariadb.service"), "").expect("mariadb");
        // Optional daemons enabled in .wants must NOT be auto-monitored.
        fs::write(wants.join("postfix.service"), "").expect("postfix");
        fs::write(wants.join("redis.service"), "").expect("redis");
        fs::write(wants.join("bluetooth.service"), "").expect("bluetooth");
        fs::write(wants.join("lsphp74.service"), "").expect("lsphp74");
        fs::write(wants.join("lsphp83.service"), "").expect("lsphp83");
        // Dangling symlink in .wants with no target unit file on disk must be ignored.
        #[cfg(unix)]
        std::os::unix::fs::symlink("/nonexistent/nginx.service", wants.join("nginx.service"))
            .expect("dangling nginx");
        // Present in /etc/systemd/system (not in *.wants) => disabled, must be ignored.
        fs::write(units.join("mysql.service"), "").expect("mysql disabled");

        // auto + explicit postfix/redis - exclude mariadb
        let mut auto_collector = HealthCollector::new(
            parse_monitored_services_env(Some("auto,postfix,redis,-mariadb")),
            300,
        );
        let auto_hb = auto_collector.collect(&root, "node-01", "0.2.0", 1_797_591_600);
        let auto_names: BTreeSet<String> = auto_hb
            .service_states
            .iter()
            .map(|s| s.name.clone())
            .collect();
        assert!(auto_names.contains("php8.3-fpm"));
        assert!(auto_names.contains("postfix"));
        assert!(auto_names.contains("redis"));
        assert!(!auto_names.contains("mariadb"));
        assert!(!auto_names.contains("nginx"));
        assert!(!auto_names.contains("auto"));
        assert!(!auto_names.contains("bluetooth"));
        assert!(!auto_names.contains("mysql"));
        assert!(!auto_names.contains("lsphp74"));
        assert!(!auto_names.contains("lsphp83"));
        assert!(!auto_names.contains("lsws"));

        // Pure auto mode excludes postfix and redis even when enabled.
        let mut pure_auto = HealthCollector::new(parse_monitored_services_env(Some("auto")), 300);
        let pure_names: BTreeSet<String> = pure_auto
            .collect(&root, "node-01", "0.2.0", 1_797_591_600)
            .service_states
            .into_iter()
            .map(|s| s.name)
            .collect();
        assert!(pure_names.contains("php8.3-fpm"));
        assert!(pure_names.contains("mariadb"));
        assert!(!pure_names.contains("postfix"));
        assert!(!pure_names.contains("redis"));
        assert!(!pure_names.contains("nginx"));

        // Verify systemctl list-unit-files style parser keeps only enabled core daemons.
        let sample_unit_files = "\
lsws.service enabled enabled
lsphp74.service enabled enabled
lsphp83.service enabled enabled
nginx.service enabled-runtime enabled
mysql.service disabled disabled
postfix.service enabled enabled
redis.service enabled enabled
exim4.service enabled enabled
dovecot.service enabled enabled
fail2ban.service static -
bluetooth.service enabled enabled
";
        let parsed = parse_enabled_unit_files(sample_unit_files);
        assert!(parsed.contains("lsws"));
        assert!(parsed.contains("nginx"));
        assert!(!parsed.contains("lsphp74"));
        assert!(!parsed.contains("lsphp83"));
        assert!(!parsed.contains("mysql"));
        assert!(!parsed.contains("postfix"));
        assert!(!parsed.contains("redis"));
        assert!(!parsed.contains("exim4"));
        assert!(!parsed.contains("dovecot"));
        assert!(!parsed.contains("fail2ban"));
        assert!(!parsed.contains("bluetooth"));

        // Explicit list only (no auto-discovery)
        let mut explicit_collector =
            HealthCollector::new(parse_monitored_services_env(Some("nginx,mariadb")), 300);
        let explicit_hb = explicit_collector.collect(&root, "node-01", "0.2.0", 1_797_591_600);
        let explicit_names: BTreeSet<String> = explicit_hb
            .service_states
            .iter()
            .map(|s| s.name.clone())
            .collect();
        assert_eq!(explicit_names.len(), 2);
        assert!(explicit_names.contains("nginx"));
        assert!(explicit_names.contains("mariadb"));
        assert!(!explicit_names.contains("fail2ban"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn watcher_applies_hysteresis_cooldown_and_service_transitions() {
        let root = temp_root("watch");
        let mut collector = HealthCollector::new(vec![String::from("nginx")], 300);
        // Prime service as active via procfs.
        let proc_dir = root.join("proc");
        fs::create_dir_all(proc_dir.join("101")).expect("proc");
        fs::write(proc_dir.join("101/comm"), "nginx\n").expect("comm");
        fs::create_dir_all(proc_dir.join("proc123").parent().unwrap()).ok();
        let _first = collector.collect(&root, "node-01", "0.3.0", 1_000);
        // Remove nginx process -> service_down once.
        fs::remove_dir_all(proc_dir.join("101")).expect("remove proc");
        let second = collector.collect(&root, "node-01", "0.3.0", 1_010);
        assert!(second.triggers.contains(&String::from("service_down")));
        let third = collector.collect(&root, "node-01", "0.3.0", 1_020);
        assert!(!third.triggers.contains(&String::from("service_down")));
        // Recover -> service_recovered (cooldown for down key does not block recovery key).
        fs::create_dir_all(proc_dir.join("303")).expect("proc");
        fs::write(proc_dir.join("303/comm"), "nginx\n").expect("comm");
        let recovered = collector.collect(&root, "node-01", "0.3.0", 1_030);
        assert!(recovered
            .triggers
            .contains(&String::from("service_recovered")));

        // Disk/inode hysteresis via direct evaluator: simulate pct inputs.
        let mut watcher = HealthCollector::new(vec![], 300);
        let mut svc = Vec::new();
        assert!(watcher
            .evaluate_triggers(Some(100), Some(86.0), Some(90.0), &svc, 1_000)
            .contains(&String::from("disk_high")));
        assert!(watcher
            .evaluate_triggers(Some(110), Some(92.0), Some(91.0), &svc, 1_010)
            .is_empty());
        assert!(watcher
            .evaluate_triggers(Some(120), Some(79.0), Some(79.0), &svc, 1_020)
            .is_empty());
        let retrigger = watcher.evaluate_triggers(Some(130), Some(96.0), Some(96.0), &svc, 1_500);
        assert!(retrigger.contains(&String::from("disk_high")));
        assert!(retrigger.contains(&String::from("inode_high")));
        // reboot detection
        let reboot = watcher.evaluate_triggers(Some(20), None, None, &svc, 1_600);
        assert!(reboot.contains(&String::from("reboot_detected")));
        svc.clear();
        let _ = hardware::collect_php_runtimes(&root);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resolves_lsws_monitor_to_lshttpd_unit_and_detects_active_process() {
        let root = temp_root("lshttpd-alias");
        let unit_dir = root.join("usr/lib/systemd/system");
        fs::create_dir_all(&unit_dir).expect("unit dir");
        fs::write(unit_dir.join("lshttpd.service"), "[Unit]\n").expect("lshttpd unit");

        let proc_dir = root.join("proc/404");
        fs::create_dir_all(&proc_dir).expect("proc dir");
        fs::write(proc_dir.join("comm"), "lshttpd\n").expect("comm");

        let mut collector = HealthCollector::new(vec![String::from("lsws")], 300);
        let payload = collector.collect(&root, "webhost-student", "0.2.10", 2_000);
        let states: BTreeMap<_, _> = payload
            .service_states
            .iter()
            .map(|s| (s.name.as_str(), s.state))
            .collect();

        assert_eq!(states.get("lshttpd"), Some(&HealthServiceStateKind::Active));
        assert!(!states.contains_key("lsws"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn detects_snmpd_states_without_false_positive_when_absent() {
        let root = temp_root("snmpd");
        let unit_dir = root.join("usr/lib/systemd/system");
        let wants_dir = root.join("etc/systemd/system/multi-user.target.wants");
        fs::create_dir_all(&unit_dir).expect("unit dir");
        fs::create_dir_all(&wants_dir).expect("wants dir");

        // 1) Not installed and not running -> absent (no false-positive alert).
        let mut collector = HealthCollector::new(vec![String::from("auto")], 300);
        let absent = collector.collect(&root, "node-snmp", "0.2.13", 3_000);
        assert!(!absent.service_states.iter().any(|s| s.name == "snmpd"));

        // 2) Installed and enabled, not running -> inactive.
        let unit_file = unit_dir.join("snmpd.service");
        fs::write(&unit_file, "[Unit]\n").expect("snmpd unit");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&unit_file, wants_dir.join("snmpd.service")).expect("symlink");
        let inactive = collector.collect(&root, "node-snmp", "0.2.13", 3_010);
        let inactive_state = inactive
            .service_states
            .iter()
            .find(|s| s.name == "snmpd")
            .map(|s| s.state);
        assert_eq!(inactive_state, Some(HealthServiceStateKind::Inactive));

        // 3) Process running in /proc -> active.
        let proc_dir = root.join("proc/505");
        fs::create_dir_all(&proc_dir).expect("proc dir");
        fs::write(proc_dir.join("comm"), "snmpd\n").expect("comm");
        let active = collector.collect(&root, "node-snmp", "0.2.13", 3_020);
        let active_state = active
            .service_states
            .iter()
            .find(|s| s.name == "snmpd")
            .map(|s| s.state);
        assert_eq!(active_state, Some(HealthServiceStateKind::Active));

        let _ = fs::remove_dir_all(&root);
    }
}
