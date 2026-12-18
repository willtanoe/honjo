//! Reads host OS metadata and health metrics directly from /etc and /proc without subprocesses.

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::contracts::{CollectorSource, CollectorWarning, OsInfo};

const MAX_SMALL_SYS_FILE_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub struct HostHealthMetrics {
    pub hostname: String,
    pub uptime_seconds: u64,
    pub load_avg_1m: f64,
    pub mem_total_bytes: u64,
    pub mem_available_bytes: u64,
}

pub fn collect_os_info(root: &Path, warnings: &mut Vec<CollectorWarning>) -> OsInfo {
    let os_release_path = root.join("etc/os-release");
    let (distro, version) = match read_bounded_string(&os_release_path) {
        Ok(content) => parse_os_release(&content),
        Err(reason) => {
            if os_release_path.exists() {
                warnings.push(CollectorWarning {
                    collector: CollectorSource::OsInfo,
                    path: os_release_path.display().to_string(),
                    reason,
                });
            }
            (String::from(std::env::consts::OS), String::from("unknown"))
        }
    };

    let kernel = read_trimmed_or_default(&root.join("proc/sys/kernel/osrelease"), "unknown");
    let hostname = read_hostname(root);
    let uptime_seconds = read_uptime_seconds(root);

    OsInfo {
        distro,
        version,
        kernel,
        arch: String::from(std::env::consts::ARCH),
        hostname,
        uptime_seconds,
    }
}

pub fn collect_health_metrics(root: &Path) -> HostHealthMetrics {
    let hostname = read_hostname(root);
    let uptime_seconds = read_uptime_seconds(root);
    let load_avg_1m = read_load_avg_1m(root);
    let (mem_total_bytes, mem_available_bytes) = read_meminfo_bytes(root);

    HostHealthMetrics {
        hostname,
        uptime_seconds,
        load_avg_1m,
        mem_total_bytes,
        mem_available_bytes,
    }
}

pub fn format_utc_rfc3339(time: SystemTime) -> String {
    let secs = time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    format_unix_seconds_rfc3339(secs)
}

pub fn format_unix_seconds_rfc3339(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant civil-from-days algorithm (proleptic Gregorian calendar)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn read_hostname(root: &Path) -> String {
    let etc_hostname = root.join("etc/hostname");
    if let Ok(val) = read_bounded_string(&etc_hostname) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return String::from(trimmed);
        }
    }
    let proc_hostname = root.join("proc/sys/kernel/hostname");
    if let Ok(val) = read_bounded_string(&proc_hostname) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return String::from(trimmed);
        }
    }
    String::from("localhost")
}

fn read_uptime_seconds(root: &Path) -> u64 {
    let path = root.join("proc/uptime");
    let Ok(raw) = read_bounded_string(&path) else {
        return 0;
    };
    let Some(first) = raw.split_whitespace().next() else {
        return 0;
    };
    first
        .split('.')
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

fn read_load_avg_1m(root: &Path) -> f64 {
    let path = root.join("proc/loadavg");
    let Ok(raw) = read_bounded_string(&path) else {
        return 0.0;
    };
    raw.split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(0.0)
}

fn read_meminfo_bytes(root: &Path) -> (u64, u64) {
    let path = root.join("proc/meminfo");
    let Ok(raw) = read_bounded_string(&path) else {
        return (0, 0);
    };
    let mut total_kib = 0_u64;
    let mut avail_kib = 0_u64;

    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kib = parse_kib_field(rest);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kib = parse_kib_field(rest);
        }
    }

    (
        total_kib.saturating_mul(1024),
        avail_kib.saturating_mul(1024),
    )
}

fn parse_kib_field(rest: &str) -> u64 {
    rest.split_whitespace()
        .next()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
}

fn parse_os_release(content: &str) -> (String, String) {
    let mut distro = None;
    let mut version = None;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((key, val)) = trimmed.split_once('=') {
            let clean = val.trim().trim_matches('"').trim_matches('\'');
            if key == "ID" && !clean.is_empty() {
                distro = Some(String::from(clean));
            } else if key == "VERSION_ID" && !clean.is_empty() {
                version = Some(String::from(clean));
            }
        }
    }

    (
        distro.unwrap_or_else(|| String::from("linux")),
        version.unwrap_or_else(|| String::from("unknown")),
    )
}

fn read_trimmed_or_default(path: &Path, fallback: &str) -> String {
    match read_bounded_string(path) {
        Ok(val) => {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                String::from(fallback)
            } else {
                String::from(trimmed)
            }
        }
        Err(_) => String::from(fallback),
    }
}

fn read_bounded_string(path: &Path) -> Result<String, String> {
    let meta = fs::metadata(path).map_err(|e| e.to_string())?;
    if meta.len() > MAX_SMALL_SYS_FILE_BYTES {
        return Err(format!(
            "file exceeds {} bytes limit",
            MAX_SMALL_SYS_FILE_BYTES
        ));
    }
    fs::read_to_string(path).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_unix_epoch_to_rfc3339() {
        assert_eq!(format_unix_seconds_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_unix_seconds_rfc3339(1_797_588_000),
            "2026-12-18T10:00:00Z"
        );
    }

    #[test]
    fn parses_os_release_fields() {
        let sample = "NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"24.04\"\n";
        let (distro, version) = parse_os_release(sample);
        assert_eq!(distro, "ubuntu");
        assert_eq!(version, "24.04");
    }
}
