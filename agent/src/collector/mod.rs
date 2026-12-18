pub mod hardware;
pub mod health;
pub mod os_info;
pub mod packages;
pub mod service_configs;
pub mod vhost;
pub mod webroot;

use std::fs;
use std::path::Path;
use std::time::SystemTime;

use crate::contracts::{
    CollectorSource, CollectorWarning, HeartbeatPayload, PersistenceSnapshot, TelemetryPayload,
    SCHEMA_VERSION,
};

const MAX_PERSISTENCE_FILE_BYTES: u64 = 64 * 1024;

pub fn build_heartbeat_payload(root: &Path, agent_version: &str) -> HeartbeatPayload {
    let health = os_info::collect_health_metrics(root);
    HeartbeatPayload {
        schema_version: String::from(SCHEMA_VERSION),
        sent_at: os_info::format_utc_rfc3339(SystemTime::now()),
        agent_version: String::from(agent_version),
        hostname: health.hostname,
        uptime_seconds: health.uptime_seconds,
        load_avg_1m: health.load_avg_1m,
        mem_total_bytes: health.mem_total_bytes,
        mem_available_bytes: health.mem_available_bytes,
    }
}

/// SHA-256 of inventory fields with volatile timestamps and per-cycle deltas removed.
pub fn inventory_fingerprint(snapshot: &TelemetryPayload) -> String {
    let Ok(mut value) = serde_json::to_value(snapshot) else {
        return String::new();
    };
    if let Some(obj) = value.as_object_mut() {
        obj.remove("collected_at");
        obj.remove("webroot_deltas");
        obj.remove("collector_warnings");
        if let Some(os) = obj.get_mut("os_info").and_then(|v| v.as_object_mut()) {
            os.remove("uptime_seconds");
        }
    }
    crate::crypto::sha256_hex(&serde_json::to_vec(&value).unwrap_or_default())
}

pub fn collect_telemetry_snapshot(root: &Path, agent_version: &str) -> TelemetryPayload {
    let mut warnings: Vec<CollectorWarning> = Vec::new();
    let collected_at = os_info::format_utc_rfc3339(SystemTime::now());
    let host_os_info = os_info::collect_os_info(root, &mut warnings);
    let domains = vhost::discover_domains(root, &mut warnings);
    let os_packages = packages::collect_os_packages(root, &mut warnings);
    let persistence = collect_persistence_snapshot(root, &mut warnings);
    let service_config_digests = service_configs::collect_service_config_digests(root);
    let webroot_deltas = webroot::collect_webroot_deltas(root, &domains, &mut warnings);
    let hardware_info = hardware::collect_hardware_info(root, &mut warnings);
    let active_services = hardware::collect_active_services(root, &mut warnings);

    TelemetryPayload {
        schema_version: String::from(SCHEMA_VERSION),
        collected_at,
        agent_version: String::from(agent_version),
        os_info: host_os_info,
        domains,
        os_packages,
        webroot_deltas,
        persistence,
        collector_warnings: warnings,
        service_config_digests,
        hardware_info: Some(hardware_info),
        active_services,
    }
}

fn collect_persistence_snapshot(
    root: &Path,
    warnings: &mut Vec<CollectorWarning>,
) -> PersistenceSnapshot {
    let mut cron_entries = Vec::new();
    let crontab_path = root.join("etc/crontab");
    if crontab_path.exists() {
        collect_cron_lines(&crontab_path, &mut cron_entries, warnings);
    }

    let cron_d_dir = root.join("etc/cron.d");
    if cron_d_dir.exists() {
        match fs::read_dir(&cron_d_dir) {
            Ok(entries) => {
                for entry in entries.take(200).flatten() {
                    let p = entry.path();
                    if p.is_file() {
                        collect_cron_lines(&p, &mut cron_entries, warnings);
                    }
                }
            }
            Err(err) => warnings.push(CollectorWarning {
                collector: CollectorSource::Persistence,
                path: cron_d_dir.display().to_string(),
                reason: format!("failed to read cron.d directory: {err}"),
            }),
        }
    }

    let mut systemd_units = Vec::new();
    let systemd_dir = root.join("etc/systemd/system");
    if systemd_dir.exists() {
        match fs::read_dir(&systemd_dir) {
            Ok(entries) => {
                for entry in entries.take(500).flatten() {
                    let os_name = entry.file_name();
                    if let Some(name) = os_name
                        .to_str()
                        .filter(|n| n.ends_with(".service") || n.ends_with(".timer"))
                    {
                        systemd_units.push(String::from(name));
                    }
                }
            }
            Err(err) => warnings.push(CollectorWarning {
                collector: CollectorSource::Persistence,
                path: systemd_dir.display().to_string(),
                reason: format!("failed to read systemd unit directory: {err}"),
            }),
        }
    }
    systemd_units.sort();

    PersistenceSnapshot {
        cron_entries,
        systemd_units,
    }
}

fn collect_cron_lines(path: &Path, out: &mut Vec<String>, warnings: &mut Vec<CollectorWarning>) {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(err) => {
            warnings.push(CollectorWarning {
                collector: CollectorSource::Persistence,
                path: path.display().to_string(),
                reason: format!("failed to stat cron file: {err}"),
            });
            return;
        }
    };
    if meta.len() > MAX_PERSISTENCE_FILE_BYTES {
        warnings.push(CollectorWarning {
            collector: CollectorSource::Persistence,
            path: path.display().to_string(),
            reason: String::from("cron file exceeds 64 KiB bound"),
        });
        return;
    }

    match fs::read_to_string(path) {
        Ok(content) => {
            for line in content.lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty() && !trimmed.starts_with('#') && out.len() < 2_000 {
                    out.push(String::from(trimmed));
                }
            }
        }
        Err(err) => warnings.push(CollectorWarning {
            collector: CollectorSource::Persistence,
            path: path.display().to_string(),
            reason: format!("failed to read cron file: {err}"),
        }),
    }
}
