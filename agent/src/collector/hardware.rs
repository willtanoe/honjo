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

    HardwareInfo {
        brand,
        model,
        serial_number,
        cpu_cores,
        ram_total_mb,
        ip_addresses,
    }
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

fn canonical_service_name(raw: &str) -> Option<&'static str> {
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
    fn maps_known_service_process_names() {
        assert_eq!(canonical_service_name("lshttpd"), Some("lsws"));
        assert_eq!(canonical_service_name("apache2"), Some("apache2"));
        assert_eq!(canonical_service_name("mysqld"), Some("mysql"));
        assert_eq!(canonical_service_name("postgres"), Some("postgresql"));
        assert_eq!(canonical_service_name("cron"), None);
    }
}
