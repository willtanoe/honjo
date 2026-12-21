# ARCHITECTURE_SPEC.md

This document is the implementation reference for Honjo (Phases 1–8). Any endpoint, schema, allowlist, or state transition below is normative.

## 0. Shared-Hosting Architecture Model (Normative)
- **Node = Webhost:** Each node is one shared-hosting server that hosts many websites/domains. Persistence is 1:N (`Node` -> `DomainInventory`); exports keep `servers` one row per webhost and `domains` as a separate 1:N table.
- **PHP is Host-Global:** PHP runtimes (`lsphp83`, `lsphp74`, `php-fpm 8.2`, etc.) belong to the webhost and are collected into `hardware_info.php_runtimes`. They are not per-domain settings.
- **Blast-Radius Rule:** Global changes (`php.ini`, `lsphp`/`php-fpm`, `lsws`/`nginx`/`apache2` reload/restart, host-level rules) affect every site on the webhost. Every plan, analysis, and LLM response MUST call out the affected site count from inventory.
- **Webhost-First vs Site-Focus:** Chat sessions lock on the webhost (`node_id`) and optionally focus one domain. `webhost-wide` mode uses host-level read-only diagnostics; domain focus remains strictly contained to that site's docroot/vhost.
- **No Fabrication:** LLM prompts forbid inventing PHP versions, site counts, serial numbers, IPs, or paths outside telemetry/inventory.

## 1. Components
- **Agent (`/agent`):** Pure Rust static `musl` target. Outbound-only mTLS client; opens zero listening sockets. Collects telemetry, runs allowlisted read-only diagnostics, executes Ed25519-signed bundles, and performs signed self-update with rollback.
- **Hub (`/hub`):** TypeScript (Node + Prisma/PostgreSQL). Serves mTLS `/api/agent/*` on one server and cookie-session/Bearer-auth `/api/admin/*` + Operational Console on a separate plain-HTTP server. Uses Direct LLM API with strict JSON Schema Structured Outputs.
- **Contracts (`/contracts/json-schema`):** JSON Schemas are the source of truth: `telemetry.schema.json`, `heartbeat.schema.json`, `job-bundle.schema.json`, `llm-triage.schema.json`, `self-update.schema.json`, `laptri-narrative.schema.json`.

## 1A. Phase 8 — 3-Tier Health Cadence & Live Alerting
Honjo separates fast health liveness from slow inventory snapshots:

1. **Tier 1 — Fast Heartbeat (default 30s):** `POST /api/agent/heartbeat` carries a strict `heartbeat.schema.json` payload (`node_id`, `agent_version`, `timestamp`, uptime, load, CPU, RAM/swap, root disk/inode, `service_states[]`, optional `triggers[]`). Hub upserts one `NodeHealthState` row per webhost; it NEVER inserts a `TelemetrySnapshot` every 30 seconds. The verified mTLS certificate identity MUST equal `payload.node_id` (mismatch -> `403 node_id_mismatch`). The response is minimal (`{ ok, status, server_time }`, plus optional signed self-update manifest) and MUST NEVER carry shell commands or execution instructions.
2. **Tier 2 — Event-Driven Alerts (agent watch default 15s):** The Agent evaluates local transitions (`service_down`, `service_recovered`, `disk_high`, `inode_high`, `reboot_detected`) with hysteresis (warn `>= 85%`, crit `>= 95%`, recover `< 80%`) and a per-key cooldown (default `300s`), and immediately sends a heartbeat when a trigger fires.
3. **Tier 3 — Inventory/CMDB Snapshot (default 1800s or on inventory hash change):** Existing `POST /api/agent/telemetry` remains strictly for slow-changing inventory (`Assets`, iTop diff, Laptri). Agent tracks a SHA-256 inventory fingerprint excluding volatile timestamps/deltas and sends when due or changed.

Hub persistence:
- `NodeHealthState` (1:1 `Node`, upserted): status (`online` | `degraded` | `offline`), last heartbeat, uptime, load, CPU/RAM/swap, root disk/inode, `service_states_json`, `last_triggers_json`, `updated_at`.
- `HealthAlert` (separate from `Finding`/`Job`, NEVER enters `ACC & Sign`): `alertKey`, kind (`service_down` | `disk_high` | `inode_high` | `node_offline` | `reboot_detected`), severity, status (`open` | `resolved`), summary/detail, first/last seen, resolved time. Dedupe: at most one `open` row per `(nodeId, alertKey)`.
- Offline detection: `HONJO_OFFLINE_THRESHOLD_SECS` (default `180`). Nodes past threshold or without heartbeat are `offline` + `node_offline` critical alert; online nodes with open warning/critical alerts are `degraded`; otherwise `online`.

Agent collector (`agent/src/collector/health.rs`) reads `/proc/loadavg`, `/proc/uptime`, `/proc/stat` (two-sample delta; first sample null), `/proc/meminfo`, `statvfs("/")` for disk and inode (`f_files == 0` -> null), and procfs/systemd directories for service states. No shell/subprocess; all failures are fail-soft (`null`/`unknown`).

Admin endpoints (behind `admin-auth`):
- `GET /api/admin/health` — fleet summary (`online`, `degraded`, `offline`, `open_alerts`), thresholds, per-webhost health + global PHP/site count, open alerts.
- `GET /api/admin/health/alerts?status=open|resolved|all` — health alert list.

## 2. Job State Machine
Every remediation job MUST follow this exact transition:
`discovered` -> `simulated` -> `pending_acc` -> `approved` -> `running` -> (`verified` | `rolled_back` | `aborted_drift` | `failed`)

Additional transitions:
- `pending_acc` -> `rejected` (human rejection; never signed/dispatched).
- `approved` job whose TTL (`expires_at`) passes before dispatch is marked `aborted_drift`.
- `running` job returns `verified`, `rolled_back`, `aborted_drift`, or `failed` from Agent execution result.

## 3. Agent-Facing API (`/api/agent/*`, mTLS Required)
All routes require a verified client certificate (TLS 1.3); `node_id` is extracted only from the certificate `CN`/`SAN`. Request bodies are bounded (`2 MB` default, hard ceiling enforced), stream-safe, and reject spoofed `node_id` fields.

1. `POST /api/agent/heartbeat`
   - Accepts strict `heartbeat.schema.json` health heartbeats (Phase 8) or legacy liveness payloads. For health heartbeats, verifies `node_id == verified cert identity` (`403` on mismatch), upserts `NodeHealthState`, evaluates `HealthAlert`s, updates `last_seen_at`/`agent_version`, and returns minimal `{ ok: true, status, server_time }` (plus signed `SelfUpdateManifest` when canary-eligible). Never returns commands/instructions.
2. `POST /api/agent/telemetry`
   - Strict `telemetry.schema.json` payload. Persists telemetry snapshot and domain inventory; updates hardware/software/active-service facts, webroot deltas, persistence snapshots, service config digests, and hardware info.
3. `GET /api/agent/jobs/next`
   - Atomically claims either the next queued read-only `DiagnosticTask` (domain-scoped) or an approved `ExecutionBundle` for this node (signs and dispatches on claim; expired approved jobs become `aborted_drift`).
4. `POST /api/agent/jobs/:id/result`
   - Submits `DiagnosticResult` for diagnostic jobs, or `ExecutionResult` (with post-check and rollback flag) for execution jobs. Results are validated against `job-bundle.schema.json` `$defs`.
5. `GET /api/agent/updates/next`
   - Returns a signed `SelfUpdateManifest` for canary-eligible nodes with a newer agent version, or `null`.
6. `GET /api/agent/updates/:version/download`
   - Downloads the signed release artifact only for an eligible canary node.

## 4. Admin API (`/api/admin/*`, Isolated Server)
Admin routes are served by `admin-server.ts` behind `admin-auth.ts`: standalone session-cookie login (`HttpOnly; SameSite=Strict; Path=/`, Secure on HTTPS, 12h TTL, revocable logout), CSRF Origin/Referer check for cookie-authenticated state-changing requests, login rate limit (10 failed attempts/min/IP → `429`), and backward-compatible `Authorization: Bearer <HONJO_ADMIN_TOKEN>` (constant-time compare, minimum 16 chars). The Admin server returns `404` for `/api/agent/*`; the Agent mTLS server returns `404` for `/api/admin/*`.

- `POST /api/admin/auth/login` — `{ username, password }`; sets session cookie.
- `POST /api/admin/auth/logout` — revokes session and clears cookie.
- `GET /api/admin/auth/me` — session status (`200` authenticated or `401`).

- `GET /api/admin/acc/jobs?status=&severity=`
- `POST /api/admin/acc/jobs/:id/approve` — requires `{ confirm: true, ttl_seconds? }`; signs `ExecutionBundle` with Ed25519 and persists signature/TTL.
- `POST /api/admin/acc/jobs/:id/reject`
- `POST /api/admin/triage` — run deterministic filter + LLM triage + PolicyEngine for a node; returns `pending_acc` job or rejection.
- `POST /api/admin/updates/releases` — publish signed-canary release metadata/artifact (`version`, artifact bytes, `canary_node_ids`).
- `GET /api/admin/updates/releases`
- `POST /api/admin/chat/sessions` — webhost-first: `{ node_id, domain? }` locks on the webhost with optional focus domain (`domain` omitted/null means `webhost-wide`); legacy `{ domain }` automatically resolves to the parent `node_id` with that domain as focus; `{}` creates a general chat session (no node scope; Q&A + Laptri only).
- `GET /api/admin/chat/sessions/:id`
- `POST /api/admin/chat/sessions/:id/messages` — orchestrates LLM chat turn (max 8 read-only diagnostic calls per turn; webhost-wide sessions permit only host-level `check_persistence`, domain-focus sessions keep strict docroot/vhost containment; general sessions reject diagnostics/plans; Laptri requests execute the Hub-side read-only report tool).
- `GET /api/admin/itop/assets` — webhost asset list including `domain_count`, host-global `php_runtimes`, hardware/services/profile, and full hosted-site list per webhost.
- `PATCH /api/admin/itop/assets/:nodeId` — static `AssetProfile` metadata (`asset_name`, `codename`, `organization`, `location`, `environment`, `serial_override`, `notes`).
- `POST /api/admin/itop/baseline?type=servers|services|domains` — upload old iTop CSV (`text/csv` or JSON `{filename,csv}`, max 5 MB); strict RFC 4180 parser.
- `GET /api/admin/itop/diff?type=servers|services|domains` — reconciliation summary (`synced`, `drift`, `new`, `orphan`) + per-row diffs.
- `POST /api/admin/itop/baseline/autofill` — copy metadata into empty `AssetProfile` fields from matching baseline rows without overwriting manual values.
- `GET /api/admin/itop/export?type=servers|services|domains&mode=full|delta` — smart merged CSV when baseline exists (preserve extra baseline columns, update technical columns, delta=NEW+DRIFT), falling back to standard Phase 5 export when no baseline exists.
- `GET /api/admin/reports` — list persisted report artifacts (`id`, `title`, period, filename, byte size, sheets, download URL).
- `GET /api/admin/reports/:id/download` — download generated `.xlsx` with `application/vnd.openxmlformats-officedocument.spreadsheetml.sheet`, `Content-Disposition: attachment`, audit log.
- `GET /api/admin/health` — fleet health summary + per-webhost `NodeHealthState` (global PHP, site count) + open `HealthAlert`s.
- `GET /api/admin/health/alerts?status=open|resolved|all` — list health alerts.
- `POST /api/admin/enrollments` — creates a single-use enrollment token (`{ node_id, ttl_minutes?, monitored_services? }`), stores only its SHA-256 hash in `EnrollmentToken`, writes an audit log, and returns the one-line `curl -fsSL <HONJO_PUBLIC_URL>/enroll/<TOKEN>/install.sh | sudo bash` command.
- `GET /api/admin/enrollments` — lists recent enrollment token metadata (status `active` | `used` | `expired`, never raw tokens).

Public token-scoped enrollment and release mirror endpoints on the Admin server (rate-limited per IP):
- `GET /enroll/releases/:filename` — serves strictly allowlisted release artifacts (`honjo-agent-linux-x86_64-musl`, `.tar.gz`, `SHA256SUMS`, `manifest.json`, `manifest.sig`, `honjo-agent.service`) from `HONJO_RELEASES_DIR` (with `deploy/honjo-agent.service` fallback), rejecting path traversal.
- `GET /enroll/:token/install.sh` — validates active (unused, unexpired) token without consuming it and renders the POSIX/Bash installer script.
- `POST /enroll/:token/exchange` — atomically consumes the token (`usedAt`), validates the PEM CSR, signs it with the Hub CA while forcefully overriding Subject `CN=<token.nodeId>` and `SAN=DNS:<token.nodeId>`, and returns `{ node_id, agent_cert_pem, ca_cert_pem }`.

## 5. Strict Allowlists

### A. Read-Only Diagnostic Tools (Scheduled Scan & Scoped Chat; max 8 calls/turn)
- `http_probe(url, user_agent)` — allowlisted HTTP/HTTPS probe (domain-focus only).
- `read_file_snippet(path, start_line, end_line)` — MUST be within scoped domain docroot/vhost config (domain-focus only).
- `list_recent_modified(docroot, hours)` — domain-focus only.
- `check_persistence(user)` — crontab, active user processes, systemd units; the only host-wide tool permitted in `webhost-wide` chat mode.
- `tail_error_log(vhost, lines)` — max 100 lines, domain-focus only.

### B. Execution Actions (Allowed ONLY via Signed ACC Bundle)
- `quarantine_file(target_path)` — moves file to `/var/lib/agent-vault/<job_id>/` + `metadata.json` (original path, uid/gid, mode).
- `patch_pkg(package_names[])` — runs only packages pre-validated in OS package dry-run.
- `reload_svc(service_name)` — allowlisted services only: `nginx`, `lsws`, `apache2`, `php-fpm`.
- `restore_vault(job_id)` — restores quarantined file and metadata after docroot scope revalidation.

### C. Hub-Side Read-Only Report Tool
- `generate_laptri_xlsx(period_start, period_end, title?)` — runs Hub aggregator → narrative drafter (strict `laptri-narrative.schema.json`) → 3-sheet `.xlsx` builder → `ReportArtifact`. It NEVER enqueues Agent diagnostics/execution jobs. Chat general mode allows only this tool; scoped sessions allow it as well.

## 6. PolicyEngine Rules (Hub Side)
Reject LLM-generated plans automatically if:
- `action_type` is not in Execution Actions allowlist.
- `target_path` touches forbidden prefixes (`/etc/shadow`, `/boot`, `/usr/bin`, `/var/lib/agent-vault`, `/etc/hosting-agent`).
- `target_path` is outside the docroot of the investigated domain.
- A `patch_pkg` package is not in validated dry-run package set.
- A diagnostic call targets outside the locked domain scope or uses a non-allowlisted tool.

## 7. Precondition Digest, TTL & Execution
- Precondition digests are deterministic SHA-256 values computed from telemetry/current state per action (`quarantine_file` file hash, `reload_svc` service config digest, `patch_pkg` package state, `restore_vault` vault metadata).
- Human ACC approval signs an `ExecutionBundle` containing `expires_at` and `precondition_digest` with Ed25519 (canonical JSON).
- Agent re-verifies signature, bundle `node_id`, TTL, and `precondition_digest` immediately before execution; any mismatch returns `aborted_drift`.
- Agent performs post-check for `reload_svc`/`patch_pkg` (HTTP probe failure counts as failed, not success) and rolls back on failure.

## 8. Telemetry & Collectors
`telemetry.schema.json` payloads include:
- `os_info`, `domains` (domain/docroot/web_server/runtime_version/vhost_config_path), `os_packages` dry-run state, `persistence`, `webroot_deltas` (bounded SHA-256 baseline diffs), `collector_warnings`, `service_config_digests`.
- Optional `hardware_info` (`brand`/`sys_vendor`, `model`/`product_name`, `serial_number`/`product_serial`, `cpu_cores`, `ram_total_mb`, `ip_addresses[]`, optional host-global `php_runtimes[]`) and `active_services[]` (`nginx`, `lsws`, `apache2`, `php-fpm`, `mariadb`, `mysql`, `postgresql`).
- Hardware collector reads `/sys/class/dmi/id/*`, `/proc/meminfo`, `/proc/cpuinfo`, `/proc/net/fib_trie`, `/proc/net/if_inet6`, well-known global PHP directories (`/usr/local/lsws/lsphp*`, `/etc/php/*`, `/opt/remi/php*`, `/run/php/*`), and process comm/cmdline without shell/subprocess. PHP runtimes are normalized, deduplicated, sorted, and fail-soft (`[]` when unavailable). Missing DMI/permission errors are fail-soft: null fields + collector warnings.

## 9. Persistence (PostgreSQL via Prisma)
Models: `Node`, `DomainInventory`, `TelemetrySnapshot`, `Finding`, `Job`, `DiagnosticJob`, `ChatSession` (domain/node/docroot/vhost nullable for general sessions), `ChatMessage`, `UpdateRelease`, `NodeHealthState` (1:1 `Node`, upserted per heartbeat: status, lastHeartbeatAt, uptime, load, CPU, RAM/swap, root disk/inode, `service_states_json`, `last_triggers_json`, `updated_at`), `HealthAlert` (`alert_key`, `kind`, `severity`, `status`, `summary`, `detail`, `first_seen_at`, `last_seen_at`, `resolved_at`; one open row per `(nodeId, alertKey)`, isolated from ACC), `AssetProfile` (1:1 Node), `ItopBaselineImport` (`asset_type`, `filename`, `headers_json`, `row_count`, `uploaded_by`, `created_at`), `ItopBaselineRow` (`row_index`, `reconciliation_key`, `serial_number`, `hostname`, `management_ip`, `raw_row_json`), `ReportArtifact` (`chat_session_id`, `chat_message_id`, `report_type`, `title`, `period_start`, `period_end`, `filename`, `mime_type`, `byte_size`, `storage_path`, `summary_json`, `created_at`), `AuditLog`.

`PrismaAgentRepository` and `InMemoryAgentRepository` implement the same `HubRepository` contract. Servers default to Prisma when `DATABASE_URL` is set.

## 10. iTop Reconciliation Statuses
Reconcile live assets (telemetry + `AssetProfile`) against the latest baseline import, matching in order:
1. Serial number (`serial_override` || hardware serial; generic OEM placeholders ignored).
2. `asset_name` / hostname (case-insensitive).
3. Management IP / `ip_addresses`.

Each item is `SYNCED` (all managed fields equal), `DRIFT` (with `diffs: {field, baseline_value, live_value}`), `NEW` (live only), or `ORPHAN` (baseline only). CSV/XLSX exports always apply RFC 4180 quoting (CSV) and anti-formula-injection (`'` prefix for text starting `=`, `+`, `-`, `@`).

## 11. Laptri `.xlsx` Report Engine
- `aggregator.ts`: 100% deterministic period aggregation (`nodes`, `domains_inventory`, `asset_profiles`, iTop diff counts if baseline exists, findings/jobs/audit logs within `period_start..period_end`, incident rows). All figures come from repository facts.
- `drafter.ts`: sends only aggregate facts to Direct LLM API with `laptri-narrative.schema.json` Structured Output (`executive_summary`, `key_highlights[]`, `anomaly_flags[]`, `recommendations[]`), validates output; deterministic fallback drafter exists for offline/test injection.
- `xlsx-builder.ts`: dependency-free OOXML ZIP generator producing 3 sheets by exact name:
  1. `Ringkasan Eksekutif` — title/period, KPI table, narrative, highlights, anomaly flags, recommendations.
  2. `Inventaris Aset` — Node ID, Asset Name, Codename, Brand, Model, SN, CPU, RAM, IP, OS, Services, Global PHP, Sites, iTop Sync Status. `Global PHP` reflects host-global PHP runtimes and `Sites` is the website count per webhost.
  3. `Insiden & Patching` — findings, ACC/job statuses, execution status, rollback flag, digests, timestamps.
  Applies Excel formula-injection sanitization to text cells, bold header styles, frozen top row (`ySplit=1`), and computed column widths.
- `ReportArtifact` stored under configured `HONJO_REPORT_STORAGE_DIR` (default `storage/reports`), downloadable via Admin API. Chat attachment card shows filename monospace, period, sheet list, byte size, and `Download .xlsx`.

## 12. Operational Console UI
Refined dark + light token console (`hub/src/web/`, `[data-theme="light"]`, `color-scheme` synced): standalone full-screen login page, 5-tab shell (`Health` default landing, `Inbox`, `Chat`, `Laptri`, `Assets`), theme toggle in login/topbar, ACC Queue + Detail/Gate ACC (local expiry display, deduplicated status, TTL, digest, evidence, confirmation guard/Escape cancel), webhost-first Chat (select webhost + optional focus domain, disabled focus selector until webhost chosen, read-only diagnostics, global PHP/site-count pill), Laptri workspace (period prompts, chat attachment cards, persisted Generated Reports list with readable period ranges), Health tab (fleet summary pills, `Live · 30s` polling paused when hidden/signed out, open alerts strip with Investigate, webhost table with load/memory/disk/inode bars, compact service chips sorted `failed -> inactive -> unknown -> active` with `+N · Details` / `Details (N)` opening a right-side slide-over `Services` drawer with search, `All`/`Down`/`Active`/`Unknown` filters, full scrollable service list, `Global PHP` tags, and `Inspect in Chat` footer action, last-seen relative + tooltip, Inspect), and Assets with one-row-per-webhost table (`WEBHOST`, `BRAND / MODEL`, `SPECS`, `STACK & PHP`, `SITES`, `ACTIONS`), clickable site-count pill, 3-section slide-over drawer with sticky header/footer (System & Global PHP, Hosted Sites searchable list, Asset Metadata form), baseline upload/status/diff/autofill, and delta/full merged CSV export. All selects/native menus follow active `color-scheme`; drawer/modal/login stack above the sticky topbar (`z-index` 200/300 vs topbar 60).

## 13. Phased Roadmap (Implemented)
- **Phase 1 (Foundation):** Monorepo, JSON schemas, PostgreSQL schema, Hub mTLS agent endpoints + inventory auto-discovery, Rust Agent collectors/heartbeat/mTLS.
- **Phase 2 (Triage, Chat & Gate ACC):** Deterministic noise filter, Direct LLM triage Structured Output, PolicyEngine, Ad-Hoc Scoped Chat read-only tools, Web UI ACC Queue + Ed25519 signing.
- **Phase 3 (Execution, Verification & Self-Update):** Runner (quarantine vault, patch_pkg, reload_svc, restore_vault), post-check + auto-rollback, signed self-updater + canary rollout.
- **Phase 4 (Production Readiness & Persistence):** full Prisma repository, build-time public key injection + release compile gate, systemd hardening, musl build script, env template.
- **Phase 5 (iTop Inventory & CSV Export):** hardware/service collectors, `AssetProfile`, Admin iTop assets API, iTop CSV export with formula guard, Assets UI.
- **Phase 6 (iTop Baseline, Diff & Smart Merged Export):** strict CSV parser, baseline imports, reconciliation SN→hostname→IP, auto-fill, smart merged delta/full exporter, diff UI.
- **Phase 7 (Laptri via Chat & XLSX):** strict narrative schema, deterministic aggregator, LLM drafter, 3-sheet XLSX builder with sanitization, read-only `generate_laptri_xlsx` chat tool, report list/download endpoints + audit, chat attachment card.
- **Phase 8 (Operational Health & 3-Tier Heartbeat):** strict heartbeat schema, read-only health collector with fail-soft procfs/statvfs, event-driven local alert watcher with hysteresis/cooldown, 3-tier scheduler (heartbeat/watch/inventory), `NodeHealthState` upsert persistence, `HealthAlert` evaluator isolated from ACC, offline detection, admin health endpoints, and 5th `Health` console tab with preview seeds.
- **Phase 9 (Zero-Trust One-Line Node Enrollment & Hub Production Entrypoint):** `hub/src/main.ts` production entrypoint (`npm run build && npm start`), `deploy/honjo-hub.service`, `EnrollmentToken` Prisma model, self-hosted release mirror (`/enroll/releases/:filename`), Admin enrollment API, one-time CSR exchange (`/enroll/:token/install.sh` and `/enroll/:token/exchange` with forced `CN=node_id`), and `+ Add Webhost` enrollment drawer in `Health` and `Assets`.
