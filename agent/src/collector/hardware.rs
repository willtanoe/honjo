//! Read-only hardware inventory and active service discovery.
//! Reads DMI, /proc/meminfo, /proc/cpuinfo, /proc/net/fib_trie, /proc/net/if_inet6,
//! and process comm/systemd runtime entries without any shell or subprocess.

use std::collections::BTreeSet;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use crate::contracts::{CollectorSource, CollectorWarning, HardwareInfo};

pub fn collect_hardware_info(root: &Path, warnings: &mut Vec<CollectorWarning>) -> HardwareInfo {
    let dmi_dir = root.join("sys/class/dmi/id");
    let brand = read_dmi_field(&dmi_dir.join("sys_vendor"), warnings);
    let model = read_dmi_field(&dmi_dir.join("product_name"), warnings);
    let serial_number = read_dmi_field(&dmi_dir.join("product_serial"), warnings);
    let cpu_cores = read_cpu_cores(root, warnings);
    let ram_total_mb = read_ram_total_mb(root, warnings);
    let ip_addresses = collect_ip_addresses(root, warnings);
    let php_runtimes = collect_php_runtimes(root);
    let (disk_total_gb, disk_used_gb) = collect_disk_capacity_gb(root);

    HardwareInfo {
        brand,
        model,
        serial_number,
        cpu_cores,
        ram_total_mb,
        ip_addresses,
        php_runtimes: Some(php_runtimes),
        disk_total_gb,
        disk_used_gb,
    }
}

fn is_physical_disk_name(name: &str) -> bool {
    for skip in ["loop", "ram", "dm-", "sr", "fd", "zram"] {
        if name.starts_with(skip) {
            return false;
        }
    }
    if let Some(rest) = name.strip_prefix("nvme") {
        // Match nvme0n1, nvme1n2, etc. (exclude partitions like nvme0n1p1)
        if let Some((ctrl, ns)) = rest.split_once('n') {
            return !ctrl.is_empty()
                && ctrl.chars().all(|c| c.is_ascii_digit())
                && !ns.is_empty()
                && ns.chars().all(|c| c.is_ascii_digit());
        }
        return false;
    }
    for prefix in ["xvd", "sd", "vd"] {
        if let Some(rest) = name.strip_prefix(prefix) {
            return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_lowercase());
        }
    }
    false
}

pub fn collect_disk_total_gb(root: &Path) -> Option<f64> {
    let mut total_sectors: u64 = 0;
    let block_dir = root.join("sys/block");
    if let Ok(entries) = fs::read_dir(&block_dir) {
        for entry in entries.take(512).flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if !is_physical_disk_name(name_str) {
                continue;
            }
            let dev_path = entry.path();
            // Do not require device/type (VMware NVMe omits it).
            if let Ok(removable) = fs::read_to_string(dev_path.join("removable")) {
                if removable.trim() == "1" {
                    continue;
                }
            }
            if let Ok(size_raw) = fs::read_to_string(dev_path.join("size")) {
                if let Ok(sectors) = size_raw.trim().parse::<u64>() {
                    total_sectors = total_sectors.saturating_add(sectors);
                }
            }
        }
    }
    if total_sectors > 0 {
        let total_bytes = (total_sectors as f64) * 512.0;
        let gib = 1024.0 * 1024.0 * 1024.0;
        return Some((total_bytes / gib * 10.0).round() / 10.0);
    }
    read_statvfs_capacity_gb(root).0
}

fn collect_disk_capacity_gb(root: &Path) -> (Option<f64>, Option<f64>) {
    let (fs_total_gb, fs_used_gb) = read_statvfs_capacity_gb(root);
    let total_gb = collect_disk_total_gb(root).or(fs_total_gb);
    (total_gb, fs_used_gb)
}

fn read_statvfs_capacity_gb(root: &Path) -> (Option<f64>, Option<f64>) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let path = if root.as_os_str().is_empty() {
        Path::new("/")
    } else {
        root
    };
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return (None, None);
    };
    let mut buf: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut buf) };
    if rc != 0 {
        return (None, None);
    }
    let frsize = buf.f_frsize as f64;
    let total_bytes = (buf.f_blocks as f64) * frsize;
    let used_bytes = (buf.f_blocks.saturating_sub(buf.f_bfree) as f64) * frsize;
    let gib = 1024.0 * 1024.0 * 1024.0;
    let total_gb = (total_bytes > 0.0).then_some((total_bytes / gib * 10.0).round() / 10.0);
    let used_gb = (total_bytes > 0.0).then_some((used_bytes / gib * 10.0).round() / 10.0);
    (total_gb, used_gb)
}

fn read_dmi_field(path: &Path, warnings: &mut Vec<CollectorWarning>) -> Option<String> {
    match fs::read_to_string(path) {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.chars().take(128).collect())
            }
        }
        Err(err) => {
            warnings.push(CollectorWarning {
                collector: CollectorSource::Hardware,
                path: path.display().to_string(),
                reason: format!("DMI field unavailable: {err}"),
            });
            None
        }
    }
}

fn read_cpu_cores(root: &Path, warnings: &mut Vec<CollectorWarning>) -> Option<u32> {
    let path = root.join("proc/cpuinfo");
    let raw = match fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(err) => {
            warnings.push(CollectorWarning {
                collector: CollectorSource::Hardware,
                path: path.display().to_string(),
                reason: format!("failed to read /proc/cpuinfo: {err}"),
            });
            return None;
        }
    };
    let count = raw
        .lines()
        .filter(|line| {
            line.split_once(':')
                .map(|(key, _)| key.trim() == "processor")
                .unwrap_or(false)
        })
        .count();
    if count == 0 {
        return None;
    }
    Some(count.min(4096) as u32)
}

fn read_ram_total_mb(root: &Path, warnings: &mut Vec<CollectorWarning>) -> Option<u64> {
    let path = root.join("proc/meminfo");
    let raw = match fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(err) => {
            warnings.push(CollectorWarning {
                collector: CollectorSource::Hardware,
                path: path.display().to_string(),
                reason: format!("failed to read /proc/meminfo: {err}"),
            });
            return None;
        }
    };
    for line in raw.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        if key.trim() != "MemTotal" {
            continue;
        }
        let Some(value) = rest.split_whitespace().next() else {
            break;
        };
        match value.parse::<u64>() {
            Ok(kb) => return Some(kb / 1024),
            Err(_) => break,
        }
    }
    warnings.push(CollectorWarning {
        collector: CollectorSource::Hardware,
        path: path.display().to_string(),
        reason: String::from("MemTotal missing or unparsable in /proc/meminfo"),
    });
    None
}

fn collect_ip_addresses(root: &Path, warnings: &mut Vec<CollectorWarning>) -> Vec<String> {
    let mut set: BTreeSet<String> = BTreeSet::new();

    let fib_path = root.join("proc/net/fib_trie");
    match fs::read_to_string(&fib_path) {
        Ok(raw) => {
            let mut last_ip: Option<Ipv4Addr> = None;
            for line in raw.lines() {
                let trimmed = line.trim();
                if let Some(ip) = parse_standalone_ipv4(trimmed) {
                    last_ip = Some(ip);
                    continue;
                }
                if trimmed.contains("/32 host LOCAL") {
                    if let Some(ip) = last_ip.take() {
                        if !ip.is_loopback() && !ip.is_unspecified() {
                            set.insert(ip.to_string());
                        }
                    }
                }
            }
        }
        Err(err) => warnings.push(CollectorWarning {
            collector: CollectorSource::Hardware,
            path: fib_path.display().to_string(),
            reason: format!("failed to read /proc/net/fib_trie: {err}"),
        }),
    }

    let inet6_path = root.join("proc/net/if_inet6");
    if let Ok(raw) = fs::read_to_string(&inet6_path) {
        for line in raw.lines() {
            let Some(hex) = line.split_whitespace().next() else {
                continue;
            };
            if let Some(ip) = parse_proc_inet6(hex) {
                if !ip.is_loopback() && !ip.is_unspecified() && !is_link_local_v6(ip) {
                    set.insert(ip.to_string());
                }
            }
        }
    }

    set.into_iter().collect()
}

fn parse_standalone_ipv4(trimmed: &str) -> Option<Ipv4Addr> {
    let rest = trimmed
        .strip_prefix("|-- ")
        .or_else(|| trimmed.strip_prefix("+-- "))
        .or_else(|| trimmed.strip_prefix("\\-- "))?;
    rest.trim().parse::<Ipv4Addr>().ok()
}

fn parse_proc_inet6(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut segments = [0u16; 8];
    for (idx, segment) in segments.iter_mut().enumerate() {
        let start = idx * 4;
        *segment = u16::from_str_radix(&hex[start..start + 4], 16).ok()?;
    }
    Some(Ipv6Addr::new(
        segments[0],
        segments[1],
        segments[2],
        segments[3],
        segments[4],
        segments[5],
        segments[6],
        segments[7],
    ))
}

fn is_link_local_v6(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

pub(crate) fn normalize_php_version(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let digits: String = trimmed
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if digits.is_empty() || digits.chars().all(|c| c == '.') {
        return None;
    }
    let normalized = if digits.contains('.') {
        digits
    } else {
        match digits.len() {
            2 => format!("{}.{}", &digits[0..1], &digits[1..2]),
            _ => return None,
        }
    };
    let mut parts = normalized.split('.');
    let major = parts.next()?.parse::<u8>().ok()?;
    let minor = parts.next()?.parse::<u8>().ok()?;
    // Reject non-PHP version junk (e.g. php 0, php 1.6, php 2.53, php 6, php 9).
    if !matches!(major, 5 | 7 | 8) || minor > 9 {
        return None;
    }
    Some(format!("{major}.{minor}"))
}

fn first_version_in(text: &str) -> Option<String> {
    let mut run = String::new();
    for ch in text.chars() {
        if ch.is_ascii_digit() || (ch == '.' && !run.is_empty()) {
            run.push(ch);
        } else if !run.is_empty() {
            let candidate = run.trim_matches('.');
            if let Some(version) = normalize_php_version(candidate) {
                return Some(version);
            }
            run.clear();
        }
    }
    let candidate = run.trim_matches('.');
    normalize_php_version(candidate)
}

fn normalize_php_runtime_name(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    let cleaned = lower
        .strip_suffix(".service")
        .or_else(|| lower.strip_suffix(".sock"))
        .unwrap_or(&lower);

    if let Some(suffix) = cleaned.strip_prefix("lsphp") {
        let digits: String = suffix
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        return Some(if digits.is_empty() {
            String::from("lsphp")
        } else {
            format!("lsphp{digits}")
        });
    }

    let is_fpm = cleaned.contains("php-fpm")
        || cleaned.contains("phpfpm")
        || (cleaned.contains("php") && cleaned.contains("fpm"));
    if is_fpm {
        return Some(match first_version_in(cleaned) {
            Some(version) => format!("php-fpm {version}"),
            None => String::from("php-fpm"),
        });
    }

    if let Some(rest) = cleaned.strip_prefix("php") {
        let version = normalize_php_version(rest);
        return Some(match version {
            Some(version) => format!("php {version}"),
            None => String::from("php"),
        });
    }

    normalize_php_version(cleaned).map(|version| format!("php {version}"))
}

pub(crate) fn php_runtime_from_process_token(token: &str) -> Option<String> {
    let lower = token.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    if let Some(runtime) = normalize_php_runtime_name(base) {
        return Some(runtime);
    }
    if lower.contains("lsphp") {
        for segment in lower.split('/') {
            if segment.starts_with("lsphp") {
                if let Some(runtime) = normalize_php_runtime_name(segment) {
                    return Some(runtime);
                }
            }
        }
    }
    if lower.contains("php-fpm") || lower.contains("phpfpm") {
        return Some(match first_version_in(&lower) {
            Some(version) => format!("php-fpm {version}"),
            None => String::from("php-fpm"),
        });
    }
    None
}

fn scan_directory_names(path: &Path, limit: usize) -> Vec<String> {
    let Ok(entries) = fs::read_dir(path) else {
        return Vec::new();
    };
    entries
        .take(limit)
        .flatten()
        .filter_map(|entry| entry.file_name().to_str().map(String::from))
        .collect()
}

/// Detect host-global PHP runtimes from well-known directories and live procfs entries.
/// Read-only and fail-soft: missing directories, permission errors, or malformed names are ignored.
pub fn collect_php_runtimes(root: &Path) -> Vec<String> {
    let mut runtimes: BTreeSet<String> = BTreeSet::new();

    let lsws_dir = root.join("usr/local/lsws");
    let mut versioned_lsphp: Vec<String> = Vec::new();
    let mut has_generic_lsphp = false;
    for name in scan_directory_names(&lsws_dir, 1024) {
        let lower = name.to_ascii_lowercase();
        if !lower.starts_with("lsphp") {
            continue;
        }
        let dir = lsws_dir.join(&name);
        let has_bin = dir.join("bin/lsphp").is_file() || dir.join("bin/php").is_file();
        if !has_bin {
            continue;
        }
        if lower == "lsphp" {
            has_generic_lsphp = true;
        } else if let Some(runtime) = normalize_php_runtime_name(&lower) {
            versioned_lsphp.push(runtime);
        }
    }
    if versioned_lsphp.is_empty() && has_generic_lsphp {
        runtimes.insert(String::from("lsphp"));
    } else {
        for r in versioned_lsphp {
            runtimes.insert(r);
        }
    }

    for name in scan_directory_names(&root.join("usr/bin"), 4096) {
        let lower = name.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("php") {
            if let Some(ver) = normalize_php_version(rest) {
                runtimes.insert(format!("php {ver}"));
            }
        }
    }

    for name in scan_directory_names(&root.join("usr/sbin"), 4096) {
        let lower = name.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("php-fpm") {
            if let Some(ver) = normalize_php_version(rest) {
                runtimes.insert(format!("php-fpm {ver}"));
            }
        }
    }

    let opt_alt = root.join("opt/alt");
    for name in scan_directory_names(&opt_alt, 256) {
        let lower = name.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("php") {
            if opt_alt.join(&name).join("usr/bin/php").is_file() {
                if let Some(ver) = normalize_php_version(rest) {
                    runtimes.insert(format!("php {ver}"));
                }
            }
        }
    }

    let etc_php = root.join("etc/php");
    for name in scan_directory_names(&etc_php, 256) {
        if let Some(version) = normalize_php_version(&name) {
            let has_fpm = etc_php.join(&name).join("fpm").is_dir();
            runtimes.insert(if has_fpm {
                format!("php-fpm {version}")
            } else {
                format!("php {version}")
            });
        }
    }

    for name in scan_directory_names(&root.join("opt/remi"), 256) {
        let lower = name.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("php") {
            if let Some(version) = normalize_php_version(rest) {
                runtimes.insert(format!("php {version}"));
            }
        }
    }

    for name in scan_directory_names(&root.join("run/php"), 256) {
        if let Some(runtime) = php_runtime_from_process_token(&name) {
            runtimes.insert(runtime);
        }
    }

    let proc_dir = root.join("proc");
    if let Ok(entries) = fs::read_dir(&proc_dir) {
        for entry in entries.take(4096).flatten() {
            if let Ok(comm) = fs::read_to_string(entry.path().join("comm")) {
                if let Some(runtime) = php_runtime_from_process_token(comm.trim()) {
                    runtimes.insert(runtime);
                }
            }
            if let Ok(raw_cmdline) = fs::read(entry.path().join("cmdline")) {
                let cmdline = String::from_utf8_lossy(&raw_cmdline).replace('\0', " ");
                let lower_cmdline = cmdline.to_ascii_lowercase();
                if !lower_cmdline.contains("lsphp")
                    && !lower_cmdline.contains("php-fpm")
                    && !lower_cmdline.contains("phpfpm")
                {
                    continue;
                }
                let mut found_versioned = false;
                for token in cmdline.split_whitespace() {
                    let lower = token.to_ascii_lowercase();
                    if !lower.contains("lsphp")
                        && !lower.contains("php-fpm")
                        && !lower.contains("phpfpm")
                    {
                        continue;
                    }
                    if let Some(runtime) = php_runtime_from_process_token(token) {
                        if runtime == "php-fpm" || runtime == "php" {
                            continue;
                        }
                        runtimes.insert(runtime);
                        found_versioned = true;
                    }
                }
                if !found_versioned
                    && (lower_cmdline.contains("php-fpm") || lower_cmdline.contains("phpfpm"))
                {
                    runtimes.insert(match first_version_in(&lower_cmdline) {
                        Some(version) => format!("php-fpm {version}"),
                        None => String::from("php-fpm"),
                    });
                }
            }
        }
    }

    runtimes.into_iter().collect()
}

pub fn collect_active_services(root: &Path, warnings: &mut Vec<CollectorWarning>) -> Vec<String> {
    let mut services: BTreeSet<String> = BTreeSet::new();

    let proc_dir = root.join("proc");
    if proc_dir.exists() {
        match fs::read_dir(&proc_dir) {
            Ok(entries) => {
                for entry in entries.take(4096).flatten() {
                    let comm_path = entry.path().join("comm");
                    let Ok(comm) = fs::read_to_string(&comm_path) else {
                        continue;
                    };
                    if let Some(service) = canonical_service_name(&comm) {
                        services.insert(String::from(service));
                    }
                }
            }
            Err(err) => warnings.push(CollectorWarning {
                collector: CollectorSource::Hardware,
                path: proc_dir.display().to_string(),
                reason: format!("failed to scan /proc for active services: {err}"),
            }),
        }
    }

    let systemd_dir = root.join("run/systemd/system");
    if systemd_dir.exists() {
        if let Ok(entries) = fs::read_dir(&systemd_dir) {
            for entry in entries.take(1024).flatten() {
                let name = entry.file_name();
                let Some(name) = name.to_str() else {
                    continue;
                };
                let Some(stem) = name.strip_suffix(".service") else {
                    continue;
                };
                if let Some(service) = canonical_service_name(stem) {
                    services.insert(String::from(service));
                }
            }
        }
    }

    services.into_iter().collect()
}

pub(crate) fn canonical_service_name(raw: &str) -> Option<&'static str> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    if lower == "nginx" || lower.starts_with("nginx:") {
        return Some("nginx");
    }
    if lower == "lsws" || lower == "lshttpd" || lower.contains("litespeed") {
        return Some("lsws");
    }
    if lower == "apache2" || lower == "httpd" {
        return Some("apache2");
    }
    if lower.starts_with("php-fpm") || (lower.contains("php") && lower.contains("fpm")) {
        return Some("php-fpm");
    }
    if lower == "mariadbd" || lower == "mariadb" {
        return Some("mariadb");
    }
    if lower == "mysqld" || lower == "mysqld_safe" || lower == "mysql" {
        return Some("mysql");
    }
    if lower == "postgres" || lower == "postgresql" {
        return Some("postgresql");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_root(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "honjo-hardware-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("temp root");
        dir
    }

    #[test]
    fn missing_dmi_and_proc_is_fail_soft() {
        let root = temp_root("missing");
        let mut warnings = Vec::new();
        let hw = collect_hardware_info(&root, &mut warnings);
        assert_eq!(hw.brand, None);
        assert_eq!(hw.model, None);
        assert_eq!(hw.serial_number, None);
        assert_eq!(hw.cpu_cores, None);
        assert_eq!(hw.ram_total_mb, None);
        assert!(hw.ip_addresses.is_empty());
        assert_eq!(hw.php_runtimes, Some(Vec::new()));
        assert!(warnings
            .iter()
            .any(|w| w.collector == CollectorSource::Hardware));

        let services = collect_active_services(&root, &mut warnings);
        assert!(services.is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn unreadable_dmi_path_is_fail_soft() {
        let root = temp_root("unreadable");
        let dmi_dir = root.join("sys/class/dmi/id");
        fs::create_dir_all(&dmi_dir).expect("dmi dir");
        // A directory path cannot be read as a string even by privileged users.
        fs::create_dir_all(dmi_dir.join("sys_vendor")).expect("dir as file");

        let mut warnings = Vec::new();
        let hw = collect_hardware_info(&root, &mut warnings);
        assert_eq!(hw.brand, None);
        assert!(warnings.iter().any(|w| {
            w.collector == CollectorSource::Hardware
                && w.path.ends_with("sys_vendor")
                && w.reason.contains("DMI field unavailable")
        }));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parses_dmi_meminfo_cpuinfo_interfaces_and_services() {
        let root = temp_root("parsed");
        let dmi_dir = root.join("sys/class/dmi/id");
        fs::create_dir_all(&dmi_dir).expect("dmi dir");
        fs::write(dmi_dir.join("sys_vendor"), "Dell Inc.\n").expect("vendor");
        fs::write(dmi_dir.join("product_name"), "PowerEdge R640\n").expect("model");
        fs::write(dmi_dir.join("product_serial"), "ABC1234\n").expect("serial");

        let proc_dir = root.join("proc");
        fs::create_dir_all(proc_dir.join("net")).expect("proc net");
        fs::write(
            proc_dir.join("meminfo"),
            "MemTotal:        4194304 kB\nMemFree:         1024 kB\n",
        )
        .expect("meminfo");
        fs::write(
            proc_dir.join("cpuinfo"),
            "processor\t: 0\nmodel name\t: Test CPU\n\nprocessor\t: 1\n\nprocessor\t: 2\n\nprocessor\t: 3\n",
        )
        .expect("cpuinfo");
        fs::write(
            proc_dir.join("net/fib_trie"),
            "Main:\n  +-- 10.0.2.0/24 3 0 5\n     |-- 10.0.2.15\n        /32 host LOCAL\n     |-- 127.0.0.1\n        /32 host LOCAL\n",
        )
        .expect("fib_trie");
        fs::write(
            proc_dir.join("net/if_inet6"),
            "20010db8000000000000000000000001 02 40 00 80 eth0\n00000000000000000000000000000001 01 80 10 80 lo\n",
        )
        .expect("if_inet6");

        for (pid, comm) in [("101", "nginx"), ("202", "php-fpm8.2"), ("303", "sshd")] {
            let dir = proc_dir.join(pid);
            fs::create_dir_all(&dir).expect("pid dir");
            fs::write(dir.join("comm"), format!("{comm}\n")).expect("comm");
        }
        let systemd_dir = root.join("run/systemd/system");
        fs::create_dir_all(&systemd_dir).expect("systemd dir");
        fs::write(systemd_dir.join("mariadb.service"), "").expect("unit");

        let mut warnings = Vec::new();
        let hw = collect_hardware_info(&root, &mut warnings);
        assert_eq!(hw.brand.as_deref(), Some("Dell Inc."));
        assert_eq!(hw.model.as_deref(), Some("PowerEdge R640"));
        assert_eq!(hw.serial_number.as_deref(), Some("ABC1234"));
        assert_eq!(hw.cpu_cores, Some(4));
        assert_eq!(hw.ram_total_mb, Some(4096));
        assert_eq!(
            hw.ip_addresses,
            vec![String::from("10.0.2.15"), String::from("2001:db8::1")]
        );
        assert_eq!(hw.php_runtimes, Some(vec![String::from("php-fpm 8.2")]));
        assert!(warnings.is_empty(), "warnings={warnings:?}");

        let services = collect_active_services(&root, &mut warnings);
        assert_eq!(
            services,
            vec![
                String::from("mariadb"),
                String::from("nginx"),
                String::from("php-fpm")
            ]
        );
        assert!(warnings.is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn detects_host_global_php_runtimes_from_dirs_and_procfs() {
        let root = temp_root("php-runtimes");
        fs::create_dir_all(root.join("usr/local/lsws/lsphp83")).expect("lsphp83");
        fs::create_dir_all(root.join("usr/local/lsws/lsphp74")).expect("lsphp74");
        fs::create_dir_all(root.join("usr/local/lsws/admin")).expect("unrelated lsws dir");
        let lsphp74 = root.join("usr/local/lsws/lsphp74/bin");
        let lsphp83 = root.join("usr/local/lsws/lsphp83/bin");
        let lsphp_empty = root.join("usr/local/lsws/lsphp99");
        fs::create_dir_all(&lsphp74).expect("lsphp74 bin");
        fs::create_dir_all(&lsphp83).expect("lsphp83 bin");
        fs::create_dir_all(&lsphp_empty).expect("lsphp99 empty");
        fs::write(lsphp74.join("lsphp"), "").expect("lsphp74 exe");
        fs::write(lsphp83.join("lsphp"), "").expect("lsphp83 exe");
        fs::create_dir_all(root.join("etc/php/8.2/fpm")).expect("php fpm dir");
        fs::create_dir_all(root.join("etc/php/8.1/cli")).expect("php cli dir");
        fs::create_dir_all(root.join("opt/remi/php82")).expect("remi php82");
        let run_php = root.join("run/php");
        fs::create_dir_all(&run_php).expect("run php");
        fs::write(run_php.join("php-fpm8.4.sock"), "").expect("run sock");
        // Bogus package/version files must never appear.
        assert_eq!(normalize_php_version("0"), None);
        assert_eq!(normalize_php_version("1.6"), None);
        assert_eq!(normalize_php_version("2.53"), None);
        assert_eq!(normalize_php_version("9"), None);
        assert_eq!(normalize_php_version("1.10"), None);

        let proc_dir = root.join("proc");
        fs::create_dir_all(proc_dir.join("101")).expect("proc 101");
        fs::write(proc_dir.join("101/comm"), "lsphp83\n").expect("comm lsphp");
        fs::create_dir_all(proc_dir.join("202")).expect("proc 202");
        fs::write(proc_dir.join("202/comm"), "php-fpm8.3\n").expect("comm fpm");
        fs::create_dir_all(proc_dir.join("303")).expect("proc 303");
        fs::write(
            proc_dir.join("303/cmdline"),
            "/usr/bin/php-fpm: master process (/etc/php/8.4/fpm/php-fpm.conf)\0",
        )
        .expect("cmdline");
        fs::create_dir_all(proc_dir.join("404")).expect("proc 404");
        fs::write(proc_dir.join("404/comm"), "sshd\n").expect("comm sshd");

        let runtimes = collect_php_runtimes(&root);
        assert_eq!(
            runtimes,
            vec![
                String::from("lsphp74"),
                String::from("lsphp83"),
                String::from("php 8.1"),
                String::from("php 8.2"),
                String::from("php-fpm 8.2"),
                String::from("php-fpm 8.3"),
                String::from("php-fpm 8.4"),
            ]
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn php_runtime_scan_is_fail_soft_on_missing_or_invalid_paths() {
        let root = temp_root("php-runtimes-fail-soft");
        fs::write(root.join("proc"), "not a directory").expect("proc file");
        fs::write(root.join("run"), "not a directory").expect("run file");
        assert!(collect_php_runtimes(&root).is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn maps_known_service_process_names() {
        assert_eq!(canonical_service_name("lshttpd"), Some("lsws"));
        assert_eq!(canonical_service_name("apache2"), Some("apache2"));
        assert_eq!(canonical_service_name("mysqld"), Some("mysql"));
        assert_eq!(canonical_service_name("postgres"), Some("postgresql"));
        assert_eq!(canonical_service_name("cron"), None);
    }

    #[test]
    fn collects_nvme_and_vm_block_devices_without_device_type() {
        let root = temp_root("sys-block");
        let block = root.join("sys/block");
        // 100 GiB = 209715200 512-byte sectors (nvme0n1 without device/type)
        fs::create_dir_all(block.join("nvme0n1")).expect("nvme0n1");
        fs::write(block.join("nvme0n1/size"), "209715200\n").expect("nvme size");
        fs::write(block.join("nvme0n1/removable"), "0\n").expect("nvme removable");
        // 50 GiB = 104857600 sectors (sda)
        fs::create_dir_all(block.join("sda")).expect("sda");
        fs::write(block.join("sda/size"), "104857600\n").expect("sda size");
        fs::write(block.join("sda/removable"), "0\n").expect("sda removable");
        // Ignored devices: loop0, sr0, removable sdb, partition nvme0n1p1
        fs::create_dir_all(block.join("loop0")).expect("loop0");
        fs::write(block.join("loop0/size"), "104857600\n").expect("loop size");
        fs::create_dir_all(block.join("sr0")).expect("sr0");
        fs::write(block.join("sr0/size"), "2097152\n").expect("sr size");
        fs::create_dir_all(block.join("sdb")).expect("sdb");
        fs::write(block.join("sdb/size"), "104857600\n").expect("sdb size");
        fs::write(block.join("sdb/removable"), "1\n").expect("sdb removable");
        fs::create_dir_all(block.join("nvme0n1p1")).expect("nvme0n1p1");
        fs::write(block.join("nvme0n1p1/size"), "104857600\n").expect("part size");

        let total_gb = collect_disk_total_gb(&root).expect("disk total");
        assert!(
            (total_gb - 150.0).abs() < 0.1,
            "expected ~150.0 GB, got {total_gb}"
        );
        let _ = fs::remove_dir_all(&root);
    }
}
