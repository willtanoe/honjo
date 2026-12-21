use std::env;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct AgentConfig {
    pub hub_base_url: String,
    pub ca_cert_path: PathBuf,
    pub client_cert_path: PathBuf,
    pub client_key_path: PathBuf,
    pub fs_root: PathBuf,
    pub heartbeat_interval: Duration,
    pub health_watch_interval: Duration,
    pub telemetry_interval: Duration,
    pub poll_interval: Duration,
    pub run_once: bool,
    pub node_id: String,
    pub install_dir: PathBuf,
    pub monitored_services: Vec<String>,
    pub alert_cooldown_secs: u64,
}

impl AgentConfig {
    pub fn from_env() -> Result<Self, String> {
        let hub_base_url =
            env::var("HONJO_HUB_URL").unwrap_or_else(|_| String::from("https://localhost:8443"));
        if !hub_base_url.starts_with("https://") {
            return Err(String::from(
                "HONJO_HUB_URL must start with https:// (mTLS is mandatory)",
            ));
        }

        let ca_cert_path = PathBuf::from(
            env::var("HONJO_CA_CERT").unwrap_or_else(|_| String::from(".dev-certs/ca.crt")),
        );
        let client_cert_path = PathBuf::from(
            env::var("HONJO_CLIENT_CERT")
                .unwrap_or_else(|_| String::from(".dev-certs/node-01.crt")),
        );
        let client_key_path = PathBuf::from(
            env::var("HONJO_CLIENT_KEY").unwrap_or_else(|_| String::from(".dev-certs/node-01.key")),
        );
        let fs_root =
            PathBuf::from(env::var("HONJO_FS_ROOT").unwrap_or_else(|_| String::from("/")));

        let heartbeat_secs = parse_u64_env("HONJO_HEARTBEAT_INTERVAL_SECS", 30)?;
        let health_watch_secs = parse_u64_env("HONJO_HEALTH_WATCH_INTERVAL_SECS", 15)?;
        let telemetry_secs = match env::var("HONJO_INVENTORY_INTERVAL_SECS") {
            Ok(raw) => parse_u64_value("HONJO_INVENTORY_INTERVAL_SECS", &raw)?,
            Err(_) => match env::var("HONJO_TELEMETRY_INTERVAL_SECS") {
                Ok(raw) => parse_u64_value("HONJO_TELEMETRY_INTERVAL_SECS", &raw)?,
                Err(_) => 1800,
            },
        };
        let poll_secs = parse_u64_env("HONJO_POLL_INTERVAL_SECS", 5)?;
        let alert_cooldown_secs = parse_u64_env("HONJO_HEALTH_ALERT_COOLDOWN_SECS", 300)?;
        let monitored_services_raw = env::var("HONJO_MONITORED_SERVICES").ok();
        let monitored_services = crate::collector::health::parse_monitored_services_env(
            monitored_services_raw.as_deref(),
        );
        let run_once = env::var("HONJO_RUN_ONCE")
            .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            || env::args().any(|arg| arg == "--once");
        let node_id = parse_node_id(env::var("HONJO_NODE_ID").ok().as_deref())?;
        let install_dir = env::var("HONJO_INSTALL_DIR")
            .map(PathBuf::from)
            .or_else(|_| {
                std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(Path::to_path_buf))
                    .ok_or(())
            })
            .unwrap_or_else(|_| PathBuf::from("."));

        Ok(Self {
            hub_base_url,
            ca_cert_path,
            client_cert_path,
            client_key_path,
            fs_root,
            heartbeat_interval: Duration::from_secs(heartbeat_secs),
            health_watch_interval: Duration::from_secs(health_watch_secs),
            telemetry_interval: Duration::from_secs(telemetry_secs),
            poll_interval: Duration::from_secs(poll_secs),
            run_once,
            node_id,
            install_dir,
            monitored_services,
            alert_cooldown_secs,
        })
    }
}

fn parse_node_id(raw: Option<&str>) -> Result<String, String> {
    let value = raw
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| String::from("HONJO_NODE_ID is required (fail-closed)"))?;
    if !is_valid_node_id(value) {
        return Err(String::from(
            "HONJO_NODE_ID must match ^[a-zA-Z0-9._-]{1,64}$",
        ));
    }
    Ok(value.to_string())
}

pub fn is_valid_node_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn parse_u64_env(key: &str, default_val: u64) -> Result<u64, String> {
    match env::var(key) {
        Ok(raw) => parse_u64_value(key, &raw),
        Err(_) => Ok(default_val),
    }
}

fn parse_u64_value(key: &str, raw: &str) -> Result<u64, String> {
    let parsed = raw
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("{key} must be a positive integer"))?;
    if parsed == 0 {
        return Err(format!("{key} must be greater than 0"));
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_https_hub_url() {
        let cfg = AgentConfig {
            hub_base_url: String::from("http://localhost:8080"),
            ca_cert_path: PathBuf::from("ca.crt"),
            client_cert_path: PathBuf::from("node.crt"),
            client_key_path: PathBuf::from("node.key"),
            fs_root: PathBuf::from("/"),
            heartbeat_interval: Duration::from_secs(30),
            health_watch_interval: Duration::from_secs(15),
            telemetry_interval: Duration::from_secs(1800),
            poll_interval: Duration::from_secs(5),
            run_once: true,
            node_id: String::from("node-01"),
            install_dir: PathBuf::from("."),
            monitored_services: Vec::new(),
            alert_cooldown_secs: 300,
        };
        assert!(!cfg.hub_base_url.starts_with("https://"));
    }

    #[test]
    fn validates_required_node_id() {
        assert_eq!(
            parse_node_id(Some(" webhost-01.prod ")).unwrap(),
            "webhost-01.prod"
        );
        assert!(parse_node_id(None).is_err());
        assert!(parse_node_id(Some("")).is_err());
        assert!(parse_node_id(Some("   ")).is_err());
        assert!(parse_node_id(Some("node/01")).is_err());
        assert!(parse_node_id(Some("node 01")).is_err());
        let long = "a".repeat(65);
        assert!(parse_node_id(Some(&long)).is_err());
    }
}
