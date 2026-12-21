# Honjo: Security Invariants

These invariants are **non-negotiable** across all phases and components. Any change violating them MUST be rejected.

## 1. Zero Arbitrary Command Execution
- The Agent MUST NOT embed or invoke `/bin/sh`, `bash`, `sh -c`, `cmd`, or any arbitrary command runner.
- Every diagnostic read and remediation action MUST map to a strict hardcoded allowlist (`ReadOnlyTool` or `ExecutionAction` in `docs/ARCHITECTURE_SPEC.md`) with strict parameter validation and path canonicalization.
- Hardware/service collectors MUST read files/proc/sys read-only without subprocesses and remain fail-soft on missing DMI or permission errors.

## 2. One-Way Command Authority (`Hub -> Agent`)
- The Agent opens **zero** inbound listening sockets.
- All connections are outbound `Agent -> Hub` over verified mTLS (TLS 1.3).
- On `/api/agent/*`, `node_id` MUST be derived exclusively from the verified mTLS client certificate `CN`/`SAN`. Request body `node_id` fields MUST NEVER be trusted; body spoofing/unexpected properties are rejected (`additionalProperties: false`).
- `/api/agent/*` MUST enforce strict request body size limits (`413 Payload Too Large`, streaming/chunked safe) to prevent OOM from compromised nodes.
- `/api/agent/*` MUST NEVER access Admin operations (approving jobs, signing bundles, chat, reports, modifying policy, or reading other nodes' data).
- The Admin server (`/api/admin/*`, session cookie or Bearer auth) MUST reject `/api/agent/*` routes; the Agent mTLS server MUST reject `/api/admin/*` routes.

## 3. Untrusted Telemetry & Indirect Prompt Injection Defense
- All node telemetry (file paths, log lines, filenames, package descriptions, vhost configs, asset strings) is **UNTRUSTED** input.
- LLM triage and chat outputs MUST use strict JSON Schema Structured Outputs (`llm-triage.schema.json`, chat schema, `laptri-narrative.schema.json` with `additionalProperties: false`) and pass through deterministic Hub validation.
- LLM-generated remediation plans MUST pass the deterministic `PolicyEngine` before reaching `pending_acc`; rejected plans are audited and never become jobs.
- Neither the LLM nor Chat can trigger execution. Execution ONLY happens after human ACC approval with explicit confirmation (`{ confirm: true }`) triggers Ed25519 signing of the `ExecutionBundle`.
- `generate_laptri_xlsx` is Hub-side read-only: it MUST NEVER enqueue Agent diagnostic or execution jobs. General chat sessions (no node scope locked) MUST reject diagnostic tools and execution plans. Webhost-wide chat sessions (node locked, no focus domain) may only enqueue host-level `check_persistence`; file/log/HTTP tools require a focus domain and remain strictly contained to that site's docroot/vhost.
- Host-global PHP runtime facts and site counts are inventory data from telemetry; LLM responses and plans MUST NOT invent PHP versions, site counts, serial numbers, IPs, or paths outside provided inventory/telemetry. Global-config actions/suggestions MUST state the affected site count for the webhost.
- Laptri narrative drafting receives only deterministic aggregate facts from `aggregator.ts`; it MUST NOT invent numbers, serial numbers, or IP addresses outside those facts.

## 4. Job State Machine, Precondition Digest & TTL Lock
- Every remediation job MUST follow the state machine defined in `docs/ARCHITECTURE_SPEC.md`:
  `discovered` -> `simulated` -> `pending_acc` -> `approved` -> `running` -> (`verified` | `rolled_back` | `aborted_drift` | `failed`).
  Human rejection is terminal (`pending_acc` -> `rejected`). Expired `approved` jobs become `aborted_drift` instead of dispatching.
- Every approved `ExecutionBundle` MUST carry `expires_at` (TTL), `precondition_digest` (deterministic SHA-256 of target state), node_id, and an Ed25519 `signature` over canonical JSON.
- The Agent MUST verify bundle signature, `node_id`, TTL, and `precondition_digest` immediately before execution; any mismatch MUST abort with `aborted_drift`.
- Post-execution verification (`reload_svc`/`patch_pkg`) failure MUST trigger rollback and report `rolled_back`; an HTTP probe error MUST NOT be treated as success.

## 5. Reversible Quarantine Only
- Tenant files MUST NEVER be deleted (`rm -rf`).
- `quarantine_file` MUST move files into `/var/lib/agent-vault/<job_id>/` and persist `metadata.json` containing original path, `uid`, `gid`, and permissions.
- `restore_vault` MUST revalidate the scope docroot and archive metadata before writing; refuse overwrites/drift.

## 6. Signed Self-Update & Rollback
- Agent self-update MUST verify Ed25519 signature and SHA-256 checksum before atomic `rename()`, retaining `agent.prev` for automatic rollback if post-restart `--health-check` fails.
- Signing public keys are compiled into the binary via `option_env!("HONJO_JOB_PUBKEY")` and `option_env!("HONJO_RELEASE_PUBKEY")`; release builds without both keys MUST fail compilation (`compile_error!`), preventing dev keys from silently reaching production binaries.
- Release manifests are Ed25519-signed (`self-update.schema.json`) and rolled out only to explicitly listed canary node IDs.
- Self-update marker (`.update-pending.json`) is written before binary swap so a crash immediately after rename still reconciles/rolls back on restart.

## 7. Admin Auth, Exports & Data Handling
- All `/api/admin/*` routes require admin auth: standalone session cookie (`HttpOnly; SameSite=Strict; Path=/`, Secure on HTTPS, random 32-byte token, 12h TTL, revoked on logout) with CSRF Origin/Referer validation for state-changing cookie requests and login rate limiting (10 failed attempts/min/IP → `429`), OR backward-compatible `Authorization: Bearer <HONJO_ADMIN_TOKEN>` (constant-time compare, minimum 16 chars). General/webhost chat, iTop, reports, ACC, triage, updates, and health all sit behind it.
- Client code must never store tokens or passwords in `localStorage`/`sessionStorage`; only the UI theme preference (`honjo-theme`) may be stored in `localStorage`.
- Health alerts (`HealthAlert`) are operational notifications only and MUST remain separate from `Finding`/`Job`; they never enter ACC & Sign or produce signed ExecutionBundles.
- Report artifacts are stored under configured `HONJO_REPORT_STORAGE_DIR` with path containment checks before read; downloads set `Content-Type: application/vnd.openxmlformats-officedocument.spreadsheetml.sheet` + attachment disposition and are audit-logged.
- CSV/XLSX exports MUST apply RFC 4180 quoting/escaping and anti-formula-injection (`'` prefix for text cells starting `=`, `+`, `-`, `@`), and MUST NOT emit Excel formula tags.
- iTop baseline uploads are bounded at 5 MB and parsed with a strict RFC 4180 parser (BOM, quoted commas/newlines, malformed/oversized rejection).
- Smart merged exports MUST preserve all extra/non-technical baseline columns; auto-fill MUST only populate empty `AssetProfile` metadata fields and never overwrite manual operator values.

## 8. No Silent Bypasses
- mTLS verification, Ed25519 signature checks, and `PolicyEngine` validation MUST NEVER be disabled or bypassed in production code paths.
- Dev-only fixtures (dev keys, stub LLMs, `.dev-certs`) MUST be explicitly gated behind test harnesses/local development; production release builds enforce injected public keys.
- Audit logs must record baseline uploads, auto-fill, ACC approval/rejection, triage findings, report generation, and report downloads.

## 9. Phase 8 Health & Heartbeat Invariants
- `POST /api/agent/heartbeat` runs only behind the same mTLS verification as `/api/agent/telemetry`; `payload.node_id` MUST equal the verified client certificate CN/SAN, otherwise reject `403 node_id_mismatch`.
- Heartbeat responses are minimal (`{ ok, status, server_time }`, optional signed self-update manifest) and MUST NEVER contain shell commands, execution actions, or mutation directives.
- `NodeHealthState` is upserted/overwritten per webhost; Tier-1 heartbeats MUST NOT append `TelemetrySnapshot` rows. Only the slow Tier-3 inventory path may write telemetry snapshots.
- `HealthAlert` is operationally separate from `Finding`/`Job` and NEVER enters the `ACC & Sign` pipeline; it cannot be signed or dispatched to an Agent as an ExecutionBundle.
- Agent health collection is read-only and fail-soft (no shell/subprocess, no `df`/`free`/`ps`/`systemctl`/`php -v`); missing/permission-denied procfs or `statvfs` data becomes `null`/`unknown`.
- Alert hysteresis/cooldown prevents alert spam: disk/inode warn `>=85%`, crit `>=95%`, resolve `<80%`, per-key cooldown default `300s`.

## 10. Phase 9 Zero-Trust Enrollment Invariants
- Node private keys (`<node_id>.key`, mode `0600`) MUST be generated locally on the target webhost. The Hub MUST NEVER generate, receive, or store a node's private key.
- Enrollment tokens are 32-byte cryptographically random values (`base64url`); only the SHA-256 `tokenHash` is persisted in PostgreSQL (`EnrollmentToken`). Raw tokens are returned once on creation and never listed again.
- Token consumption on `POST /enroll/:token/exchange` MUST be atomic and single-use (`usedAt` guarded by `usedAt: null` and `expiresAt > now`). Replay attempts MUST fail with `410 Gone` / `401`.
- `node_id` MUST match `^[a-zA-Z0-9._-]{1,64}$` in both backend validation and the generated `install.sh` script to prevent command injection.
- When signing a node CSR via the Hub CA, the Hub MUST forcefully override Subject `CN` and `SAN=DNS:` to the enrollment token's bound `node_id`, ignoring whatever CN the client placed in the CSR.
- Public `/enroll/*` endpoints MUST enforce per-IP rate limiting, and `/enroll/releases/:filename` MUST enforce a strict filename allowlist and reject path traversal.
