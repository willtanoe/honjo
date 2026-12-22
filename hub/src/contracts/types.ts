// Mirrors /contracts/json-schema/{telemetry,job-bundle,llm-triage}.schema.json; validator.ts enforces the canonical schemas at runtime.

export interface HeartbeatPayload {
  readonly schema_version: "1.0.0";
  readonly sent_at: string;
  readonly agent_version: string;
  readonly hostname: string;
  readonly uptime_seconds: number;
  readonly load_avg_1m: number;
  readonly mem_total_bytes: number;
  readonly mem_available_bytes: number;
}

export type HealthServiceStateKind = "active" | "inactive" | "failed" | "unknown";
export type HealthTrigger =
  | "service_down"
  | "service_recovered"
  | "disk_high"
  | "inode_high"
  | "reboot_detected";

export interface HealthServiceStateItem {
  readonly name: string;
  readonly state: HealthServiceStateKind;
  readonly detail?: string;
}

export interface HealthLoadAvg {
  readonly m1: number | null;
  readonly m5: number | null;
  readonly m15: number | null;
}

export interface HealthHeartbeatPayload {
  readonly schema_version?: "1.0.0";
  readonly node_id: string;
  readonly agent_version: string;
  readonly timestamp: string;
  readonly uptime_secs: number | null;
  readonly load_avg: HealthLoadAvg;
  readonly cpu_usage_pct: number | null;
  readonly ram_total_mb: number | null;
  readonly ram_available_mb: number | null;
  readonly ram_used_pct: number | null;
  readonly swap_total_mb: number | null;
  readonly swap_used_mb: number | null;
  readonly disk_total_gb: number | null;
  readonly disk_used_gb: number | null;
  readonly disk_used_pct: number | null;
  readonly inode_total: number | null;
  readonly inode_used: number | null;
  readonly inode_used_pct: number | null;
  readonly service_states: readonly HealthServiceStateItem[];
  readonly triggers?: readonly HealthTrigger[];
}

export interface OsInfo {
  readonly distro: string;
  readonly version: string;
  readonly kernel: string;
  readonly arch: string;
  readonly hostname: string;
  readonly uptime_seconds: number;
}

export type WebServerKind = "nginx" | "apache2" | "lsws" | "unknown";

export type AppFrameworkKind =
  | "wordpress"
  | "laravel"
  | "codeigniter"
  | "moodle"
  | "joomla"
  | "drupal"
  | "nextjs"
  | "nodejs"
  | "php"
  | "static"
  | "unknown";

export type AppWebserverKind =
  | "openlitespeed"
  | "litespeed"
  | "nginx"
  | "apache"
  | "unknown";

export interface DomainAppStack {
  readonly framework: AppFrameworkKind;
  readonly framework_version?: string | null;
  readonly webserver: AppWebserverKind;
  readonly php_version?: string | null;
}

export interface DomainInventoryItem {
  readonly domain: string;
  readonly docroot: string;
  readonly web_server: WebServerKind;
  readonly runtime_version: string | null;
  readonly vhost_config_path: string;
  readonly is_live?: boolean | null;
  readonly live_reason?: string | null;
  readonly php_runtime?: string | null;
  readonly php_source?: string | null;
  readonly ssl_enabled?: boolean | null;
  readonly cert_file?: string | null;
  readonly app_stack?: DomainAppStack | null;
}

export type PackageManagerKind = "dpkg" | "apk" | "rpm";

export interface OsPackageItem {
  readonly name: string;
  readonly installed_version: string;
  readonly candidate_version: string | null;
  readonly manager: PackageManagerKind;
}

export interface WebrootDeltaItem {
  readonly domain: string;
  readonly path: string;
  readonly change_type: "created" | "modified";
  readonly sha256: string;
  readonly size_bytes: number;
  readonly modified_at: string;
}

export interface PersistenceSnapshot {
  readonly cron_entries: readonly string[];
  readonly systemd_units: readonly string[];
}

export type CollectorSource =
  | "os_info"
  | "vhost_discovery"
  | "os_packages"
  | "persistence"
  | "webroot_deltas"
  | "hardware";

export interface CollectorWarning {
  readonly collector: CollectorSource;
  readonly path: string;
  readonly reason: string;
}

export interface ServiceConfigDigest {
  readonly service_name: AllowlistedServiceName;
  readonly digest: string;
}

export interface HardwareInfo {
  readonly brand: string | null;
  readonly model: string | null;
  readonly serial_number: string | null;
  readonly cpu_cores: number | null;
  readonly ram_total_mb: number | null;
  readonly ip_addresses: readonly string[];
  readonly php_runtimes?: readonly string[] | null;
  readonly disk_total_gb?: number | null;
  readonly disk_used_gb?: number | null;
}

export interface TelemetryPayload {
  readonly schema_version: "1.0.0";
  readonly collected_at: string;
  readonly agent_version: string;
  readonly os_info: OsInfo;
  readonly domains: readonly DomainInventoryItem[];
  readonly os_packages: readonly OsPackageItem[];
  readonly webroot_deltas: readonly WebrootDeltaItem[];
  readonly persistence: PersistenceSnapshot;
  readonly collector_warnings: readonly CollectorWarning[];
  readonly service_config_digests?: readonly ServiceConfigDigest[];
  readonly hardware_info?: HardwareInfo;
  readonly active_services?: readonly string[];
}

export type JobStatus =
  | "discovered"
  | "simulated"
  | "pending_acc"
  | "approved"
  | "running"
  | "verified"
  | "rolled_back"
  | "aborted_drift"
  | "failed";

export type ExecutionAction =
  | "quarantine_file"
  | "patch_pkg"
  | "reload_svc"
  | "restore_vault";

export type AllowlistedServiceName = "nginx" | "lsws" | "apache2" | "php-fpm";

export interface ExecutionActionParams {
  readonly target_path?: string;
  readonly package_names?: readonly string[];
  readonly service_name?: AllowlistedServiceName;
  readonly vault_job_id?: string;
}

export interface ExecutionBundle {
  readonly schema_version: "1.0.0";
  readonly job_id: string;
  readonly node_id: string;
  readonly status: JobStatus;
  readonly action_type: ExecutionAction;
  readonly action_params: ExecutionActionParams;
  readonly domain: string | null;
  readonly precondition_digest: string;
  readonly issued_at: string;
  readonly expires_at: string;
  readonly approved_by: string;
  readonly signature: string;
}

export type ExecutionResultStatus =
  | "verified"
  | "rolled_back"
  | "aborted_drift"
  | "failed";

export interface ExecutionPostCheck {
  readonly http_status: number | null;
  readonly service_active: boolean | null;
  readonly detail: string;
}

export interface ExecutionResult {
  readonly schema_version: "1.0.0";
  readonly job_id: string;
  readonly status: ExecutionResultStatus;
  readonly action_type: ExecutionAction;
  readonly completed_at: string;
  readonly detail: string;
  readonly precondition_digest_observed: string;
  readonly rollback_performed: boolean;
  readonly post_check: ExecutionPostCheck | null;
}

export interface SelfUpdateManifest {
  readonly schema_version: "1.0.0";
  readonly node_id: string;
  readonly version: string;
  readonly sha256: string;
  readonly download_path: string;
  readonly issued_at: string;
  readonly expires_at: string;
  readonly signature: string;
}

export type ReadOnlyToolName =
  | "http_probe"
  | "read_file_snippet"
  | "list_recent_modified"
  | "check_persistence"
  | "tail_error_log"
  | "inspect_site_config"
  | "tail_site_logs"
  | "check_node_services"
  | "list_site_files"
  | "read_site_file"
  | "search_site_files";

export interface DiagnosticToolArgs {
  readonly url?: string;
  readonly user_agent?: string;
  readonly path?: string;
  readonly start_line?: number;
  readonly end_line?: number;
  readonly docroot?: string;
  readonly hours?: number;
  readonly user?: string;
  readonly vhost?: string;
  readonly lines?: number;
  readonly subpath?: string;
  readonly relative_path?: string;
  readonly max_depth?: number;
  readonly max_lines?: number;
  readonly query?: string;
}

export interface DiagnosticTask {
  readonly schema_version: "1.0.0";
  readonly job_id: string;
  readonly job_kind: "diagnostic";
  readonly domain: string;
  readonly scoped_docroot: string;
  readonly vhost_config_path: string;
  readonly tool: ReadOnlyToolName;
  readonly args: DiagnosticToolArgs;
  readonly issued_at: string;
  readonly expires_at: string;
}

export interface DiagnosticResult {
  readonly schema_version: "1.0.0";
  readonly completed_at: string;
  readonly status: "ok" | "denied_policy" | "error";
  readonly tool: ReadOnlyToolName;
  readonly output: string;
  readonly truncated: boolean;
}

export type TriageSeverity = "info" | "low" | "medium" | "high" | "critical";

export type CompatibilityVerdict = "PASSED" | "CONFLICT" | "RESTART_REQUIRED";

export interface EvidenceItem {
  readonly source: string;
  readonly path: string;
  readonly snippet: string;
}

export interface DraftActionParams {
  readonly target_path: string | null;
  readonly package_names: readonly string[] | null;
  readonly service_name: AllowlistedServiceName | null;
  readonly vault_job_id: string | null;
}

export interface DraftProposedPlan {
  readonly action_type: ExecutionAction;
  readonly domain: string | null;
  readonly action_params: DraftActionParams;
  readonly precondition_digest: string;
  readonly rationale: string;
}

export interface LaptriNarrative {
  readonly executive_summary: string;
  readonly key_highlights: readonly string[];
  readonly anomaly_flags: readonly string[];
  readonly recommendations: readonly string[];
}

export interface LlmTriageOutput {
  readonly schema_version: "1.0.0";
  readonly summary: string;
  readonly severity: TriageSeverity;
  readonly confidence: number;
  readonly requires_acc: boolean;
  readonly compatibility_verdict: CompatibilityVerdict;
  readonly compatibility_notes: string;
  readonly evidence: readonly EvidenceItem[];
  readonly proposed_plan: DraftProposedPlan | null;
}
