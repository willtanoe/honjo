//! Payload types matching /contracts/json-schema/{telemetry,job-bundle}.schema.json.
//! Outbound agent payloads omit node_id because Hub derives it from the mTLS client certificate.

use serde::{Deserialize, Serialize};

pub const SCHEMA_VERSION: &str = "1.0.0";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeartbeatPayload {
    pub schema_version: String,
    pub sent_at: String,
    pub agent_version: String,
    pub hostname: String,
    pub uptime_seconds: u64,
    pub load_avg_1m: f64,
    pub mem_total_bytes: u64,
    pub mem_available_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthLoadAvg {
    pub m1: Option<f64>,
    pub m5: Option<f64>,
    pub m15: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HealthServiceStateKind {
    Active,
    Inactive,
    Failed,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthServiceState {
    pub name: String,
    pub state: HealthServiceStateKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthHeartbeatPayload {
    pub schema_version: String,
    pub node_id: String,
    pub agent_version: String,
    pub timestamp: String,
    pub uptime_secs: Option<u64>,
    pub load_avg: HealthLoadAvg,
    pub cpu_usage_pct: Option<f64>,
    pub ram_total_mb: Option<f64>,
    pub ram_available_mb: Option<f64>,
    pub ram_used_pct: Option<f64>,
    pub swap_total_mb: Option<f64>,
    pub swap_used_mb: Option<f64>,
    pub disk_total_gb: Option<f64>,
    pub disk_used_gb: Option<f64>,
    pub disk_used_pct: Option<f64>,
    pub inode_total: Option<u64>,
    pub inode_used: Option<u64>,
    pub inode_used_pct: Option<f64>,
    pub service_states: Vec<HealthServiceState>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub triggers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsInfo {
    pub distro: String,
    pub version: String,
    pub kernel: String,
    pub arch: String,
    pub hostname: String,
    pub uptime_seconds: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WebServerKind {
    Nginx,
    Apache2,
    Lsws,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainAppStack {
    pub framework: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framework_version: Option<String>,
    pub webserver: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub php_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainInventoryItem {
    pub domain: String,
    pub docroot: String,
    pub web_server: WebServerKind,
    pub runtime_version: Option<String>,
    pub vhost_config_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_live: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub php_runtime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub php_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssl_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_stack: Option<DomainAppStack>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PackageManagerKind {
    Dpkg,
    Apk,
    Rpm,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsPackageItem {
    pub name: String,
    pub installed_version: String,
    pub candidate_version: Option<String>,
    pub manager: PackageManagerKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeltaChangeKind {
    Created,
    Modified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebrootDeltaItem {
    pub domain: String,
    pub path: String,
    pub change_type: DeltaChangeKind,
    pub sha256: String,
    pub size_bytes: u64,
    pub modified_at: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceSnapshot {
    pub cron_entries: Vec<String>,
    pub systemd_units: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectorSource {
    OsInfo,
    VhostDiscovery,
    OsPackages,
    Persistence,
    WebrootDeltas,
    Hardware,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectorWarning {
    pub collector: CollectorSource,
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceConfigDigest {
    pub service_name: String,
    pub digest: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HardwareInfo {
    pub brand: Option<String>,
    pub model: Option<String>,
    pub serial_number: Option<String>,
    pub cpu_cores: Option<u32>,
    pub ram_total_mb: Option<u64>,
    pub ip_addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub php_runtimes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_total_gb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_used_gb: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryPayload {
    pub schema_version: String,
    pub collected_at: String,
    pub agent_version: String,
    pub os_info: OsInfo,
    pub domains: Vec<DomainInventoryItem>,
    pub os_packages: Vec<OsPackageItem>,
    pub webroot_deltas: Vec<WebrootDeltaItem>,
    pub persistence: PersistenceSnapshot,
    pub collector_warnings: Vec<CollectorWarning>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub service_config_digests: Vec<ServiceConfigDigest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_info: Option<HardwareInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_services: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadOnlyTool {
    HttpProbe,
    ReadFileSnippet,
    ListRecentModified,
    CheckPersistence,
    TailErrorLog,
    InspectSiteConfig,
    TailSiteLogs,
    CheckNodeServices,
    ListSiteFiles,
    ReadSiteFile,
    SearchSiteFiles,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticToolArgs {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub docroot: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hours: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vhost: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lines: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subpath: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relative_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_depth: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_lines: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticTask {
    pub schema_version: String,
    pub job_id: String,
    pub job_kind: String,
    pub domain: String,
    pub scoped_docroot: String,
    pub vhost_config_path: String,
    pub tool: ReadOnlyTool,
    pub args: DiagnosticToolArgs,
    pub issued_at: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(untagged)]
pub enum PolledJob {
    Diagnostic(DiagnosticTask),
    Execution(ExecutionBundle),
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct NextJobPollResponse {
    pub job: Option<serde_json::Value>,
}

impl NextJobPollResponse {
    pub fn parse_job(&self) -> Result<Option<PolledJob>, String> {
        let Some(value) = self.job.as_ref() else {
            return Ok(None);
        };
        if let Ok(diag) = serde_json::from_value::<DiagnosticTask>(value.clone()) {
            if diag.job_kind == "diagnostic" {
                return Ok(Some(PolledJob::Diagnostic(diag)));
            }
        }
        let bundle: ExecutionBundle = serde_json::from_value(value.clone())
            .map_err(|e| format!("unrecognized polled job payload: {e}"))?;
        Ok(Some(PolledJob::Execution(bundle)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionActionParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_names: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_job_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionBundle {
    pub schema_version: String,
    pub job_id: String,
    pub node_id: String,
    pub status: String,
    pub action_type: String,
    pub action_params: ExecutionActionParams,
    pub domain: Option<String>,
    pub precondition_digest: String,
    pub issued_at: String,
    pub expires_at: String,
    pub approved_by: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionPostCheck {
    pub http_status: Option<u16>,
    pub service_active: Option<bool>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionResult {
    pub schema_version: String,
    pub job_id: String,
    pub status: String,
    pub action_type: String,
    pub completed_at: String,
    pub detail: String,
    pub precondition_digest_observed: String,
    pub rollback_performed: bool,
    pub post_check: Option<ExecutionPostCheck>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfUpdateManifest {
    pub schema_version: String,
    pub node_id: String,
    pub version: String,
    pub sha256: String,
    pub download_path: String,
    pub issued_at: String,
    pub expires_at: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct NextUpdatePollResponse {
    pub manifest: Option<SelfUpdateManifest>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticStatus {
    Ok,
    DeniedPolicy,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticResult {
    pub schema_version: String,
    pub completed_at: String,
    pub status: DiagnosticStatus,
    pub tool: ReadOnlyTool,
    pub output: String,
    pub truncated: bool,
}
