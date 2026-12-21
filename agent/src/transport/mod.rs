//! Outbound mTLS client pinned strictly to the Hub root CA via rustls.
//! Plaintext HTTP URLs and built-in public root CAs are disabled on the Hub channel.

use std::fs;
use std::path::Path;
use std::time::Duration;

use reqwest::{Certificate, Client, Identity};

use crate::config::AgentConfig;
use crate::contracts::{
    DiagnosticResult, ExecutionResult, HealthHeartbeatPayload, HeartbeatPayload,
    NextJobPollResponse, PolledJob, SelfUpdateManifest, TelemetryPayload,
};

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct HeartbeatResponse {
    #[serde(default)]
    pub self_update: Option<SelfUpdateManifest>,
    #[serde(default)]
    pub has_pending_jobs: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentEndpoint {
    Heartbeat,
    Telemetry,
    NextJob,
}

impl AgentEndpoint {
    pub const fn path(self) -> &'static str {
        match self {
            Self::Heartbeat => "/api/agent/heartbeat",
            Self::Telemetry => "/api/agent/telemetry",
            Self::NextJob => "/api/agent/jobs/next",
        }
    }
}

pub struct MtlsHubClient {
    http: Client,
    hub_base_url: String,
}

impl MtlsHubClient {
    pub fn from_config(config: &AgentConfig) -> Result<Self, String> {
        if !config.hub_base_url.starts_with("https://") {
            return Err(String::from("Hub URL must use https://"));
        }

        let ca_pem = fs::read(&config.ca_cert_path).map_err(|e| {
            format!(
                "failed to read CA certificate {}: {e}",
                config.ca_cert_path.display()
            )
        })?;
        let ca_cert = Certificate::from_pem(&ca_pem)
            .map_err(|e| format!("invalid CA certificate PEM: {e}"))?;

        let identity_pem =
            build_combined_identity_pem(&config.client_cert_path, &config.client_key_path)?;
        let identity = Identity::from_pem(&identity_pem)
            .map_err(|e| format!("invalid mTLS client identity PEM: {e}"))?;

        let http = Client::builder()
            .use_rustls_tls()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .tls_built_in_root_certs(false)
            .add_root_certificate(ca_cert)
            .identity(identity)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| format!("failed to build mTLS client: {e}"))?;

        Ok(Self {
            http,
            hub_base_url: config.hub_base_url.trim_end_matches('/').to_string(),
        })
    }

    pub fn endpoint_url(&self, endpoint: AgentEndpoint) -> String {
        format!("{}{}", self.hub_base_url, endpoint.path())
    }

    pub fn job_result_url(&self, job_id: &str) -> Result<String, String> {
        if !is_valid_uuid(job_id) {
            return Err(String::from("job_id must be a canonical UUID"));
        }
        Ok(format!(
            "{}/api/agent/jobs/{job_id}/result",
            self.hub_base_url
        ))
    }

    pub async fn send_health_heartbeat(
        &self,
        payload: &HealthHeartbeatPayload,
    ) -> Result<HeartbeatResponse, String> {
        let url = self.endpoint_url(AgentEndpoint::Heartbeat);
        let resp = self
            .http
            .post(&url)
            .json(payload)
            .send()
            .await
            .map_err(|e| format!("health heartbeat mTLS request failed: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!(
                "health heartbeat rejected by Hub with HTTP {}",
                resp.status()
            ));
        }
        let parsed: HeartbeatResponse = resp
            .json()
            .await
            .map_err(|e| format!("invalid health heartbeat response JSON: {e}"))?;
        Ok(parsed)
    }

    pub async fn send_heartbeat(
        &self,
        payload: &HeartbeatPayload,
    ) -> Result<Option<SelfUpdateManifest>, String> {
        let url = self.endpoint_url(AgentEndpoint::Heartbeat);
        let resp = self
            .http
            .post(&url)
            .json(payload)
            .send()
            .await
            .map_err(|e| format!("heartbeat mTLS request failed: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!(
                "heartbeat rejected by Hub with HTTP {}",
                resp.status()
            ));
        }
        let parsed: HeartbeatResponse = resp
            .json()
            .await
            .map_err(|e| format!("invalid heartbeat response JSON: {e}"))?;
        Ok(parsed.self_update)
    }

    pub async fn send_telemetry(&self, payload: &TelemetryPayload) -> Result<(), String> {
        let url = self.endpoint_url(AgentEndpoint::Telemetry);
        let resp = self
            .http
            .post(&url)
            .json(payload)
            .send()
            .await
            .map_err(|e| format!("telemetry mTLS request failed: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!(
                "telemetry rejected by Hub with HTTP {}",
                resp.status()
            ));
        }
        Ok(())
    }

    pub async fn poll_next_job(&self) -> Result<Option<PolledJob>, String> {
        let url = self.endpoint_url(AgentEndpoint::NextJob);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("job poll mTLS request failed: {e}"))?;

        if resp.status().as_u16() == 204 {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(format!(
                "job poll rejected by Hub with HTTP {}",
                resp.status()
            ));
        }

        let parsed: NextJobPollResponse = resp
            .json()
            .await
            .map_err(|e| format!("invalid NextJobPollResponse JSON: {e}"))?;
        parsed.parse_job()
    }

    pub async fn submit_diagnostic_result(
        &self,
        job_id: &str,
        result: &DiagnosticResult,
    ) -> Result<(), String> {
        let url = self.job_result_url(job_id)?;
        let resp = self
            .http
            .post(&url)
            .json(result)
            .send()
            .await
            .map_err(|e| format!("diagnostic result mTLS submit failed: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!(
                "diagnostic result rejected by Hub with HTTP {}",
                resp.status()
            ));
        }
        Ok(())
    }

    pub async fn submit_execution_result(
        &self,
        job_id: &str,
        result: &ExecutionResult,
    ) -> Result<(), String> {
        let url = self.job_result_url(job_id)?;
        let resp = self
            .http
            .post(&url)
            .json(result)
            .send()
            .await
            .map_err(|e| format!("execution result mTLS submit failed: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!(
                "execution result rejected by Hub with HTTP {}",
                resp.status()
            ));
        }
        Ok(())
    }

    pub async fn download_update(&self, manifest: &SelfUpdateManifest) -> Result<Vec<u8>, String> {
        if manifest.download_path != format!("/api/agent/updates/{}/download", manifest.version)
            || !manifest
                .download_path
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '-'))
        {
            return Err(String::from("invalid self-update download_path"));
        }
        let url = format!("{}{}", self.hub_base_url, manifest.download_path);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("update download mTLS request failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!(
                "update download rejected by Hub with HTTP {}",
                resp.status()
            ));
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("failed to read update artifact: {e}"))?;
        if bytes.len() > 64 * 1024 * 1024 {
            return Err(String::from("update artifact exceeds 64 MiB bound"));
        }
        Ok(bytes.to_vec())
    }
}

fn is_valid_uuid(val: &str) -> bool {
    if val.len() != 36 {
        return false;
    }
    for (idx, ch) in val.chars().enumerate() {
        let is_hyphen_pos = matches!(idx, 8 | 13 | 18 | 23);
        if is_hyphen_pos {
            if ch != '-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn build_combined_identity_pem(cert_path: &Path, key_path: &Path) -> Result<Vec<u8>, String> {
    let cert_bytes = fs::read(cert_path).map_err(|e| {
        format!(
            "failed to read client certificate {}: {e}",
            cert_path.display()
        )
    })?;
    let key_bytes = fs::read(key_path)
        .map_err(|e| format!("failed to read client key {}: {e}", key_path.display()))?;

    let mut combined = Vec::with_capacity(cert_bytes.len() + key_bytes.len() + 2);
    combined.extend_from_slice(&cert_bytes);
    if !combined.ends_with(b"\n") {
        combined.push(b'\n');
    }
    combined.extend_from_slice(&key_bytes);
    Ok(combined)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn maps_agent_endpoints_to_strict_paths() {
        assert_eq!(AgentEndpoint::Heartbeat.path(), "/api/agent/heartbeat");
        assert_eq!(AgentEndpoint::Telemetry.path(), "/api/agent/telemetry");
        assert_eq!(AgentEndpoint::NextJob.path(), "/api/agent/jobs/next");
        assert!(is_valid_uuid("550e8400-e29b-41d4-a716-446655440000"));
        assert!(!is_valid_uuid("../admin"));
    }

    #[test]
    fn builds_rustls_mtls_client_from_generated_dev_certs() {
        let cert_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.dev-certs");
        if !cert_dir.join("ca.crt").exists() {
            return;
        }
        let cfg = AgentConfig {
            hub_base_url: String::from("https://localhost:8443"),
            ca_cert_path: cert_dir.join("ca.crt"),
            client_cert_path: cert_dir.join("node-01.crt"),
            client_key_path: cert_dir.join("node-01.key"),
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

        let client = MtlsHubClient::from_config(&cfg).expect("valid rustls mTLS client");
        assert_eq!(
            client.endpoint_url(AgentEndpoint::NextJob),
            "https://localhost:8443/api/agent/jobs/next"
        );
        assert_eq!(
            client
                .job_result_url("550e8400-e29b-41d4-a716-446655440000")
                .expect("valid result url"),
            "https://localhost:8443/api/agent/jobs/550e8400-e29b-41d4-a716-446655440000/result"
        );
    }
}
