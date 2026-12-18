# Honjo — Zero-Trust Hub-and-Spoke Hosting Monitor & Gated Remediation

Honjo is a monitoring, investigation, and human-gated remediation platform for **shared-hosting fleets**. Each node is one webhost that may host dozens of websites. Every webhost runs an outbound-only Rust Agent; the Hub is the sole command authority and never opens inbound ports on Agents.

The platform is intentionally **read-only by default**: Agents collect telemetry and run allowlisted read-only diagnostics, while any change to a webhost requires a human **ACC & Sign** action that produces an Ed25519-signed, TTL-bound, digest-locked `ExecutionBundle`.

---

## 1. Core Architecture

### Zero-Trust Hub-and-Spoke
- **Outbound mTLS only:** Agents initiate TLS 1.3 connections to `/api/agent/*`; Agents listen on zero ports.
- **Certificate identity binding:** Hub derives `node_id` exclusively from the verified client certificate `CN`/`SAN`. Request bodies cannot spoof `node_id`.
- **Strict server isolation:** `/api/agent/*` (mTLS) and `/api/admin/*` + Operational Console (plain HTTP behind session/Bearer auth) run on separate servers. Each rejects the other's routes.

### Shared-Hosting Model (Normative)
- **Node = Webhost:** One node is one shared-hosting server hosting many websites/domains. Persistence and exports are 1:N (`webhost -> domains`).
- **PHP is Host-Global:** PHP runtimes (`lsphp83`, `lsphp74`, `php-fpm 8.2`, CLI PHP, etc.) belong to the webhost, not a single domain. Host-global `hardware_info.php_runtimes` is authoritative.
- **Blast-Radius Rule:** Any action or recommendation touching global configuration (`php.ini`, `lsphp`/`php-fpm`, `lsws`/`nginx`/`apache2` reload/restart, host-level rules) affects **every website on that webhost**. Plans, analyses, and LLM responses must state the affected site count from inventory.
- **Webhost-First vs Site-Focus:** Chat locks on the webhost (`node_id`) and optionally focuses one domain. Webhost-wide mode permits only host-level `check_persistence`; site focus keeps strict docroot/vhost containment.
- **No Fabrication:** LLM output must not invent PHP versions, site counts, serial numbers, IPs, or paths outside telemetry/inventory.

### Three-Layer Guardrail
1. **Deterministic collectors & filters:** noise filtering, webroot SHA-256 deltas, hardware/global PHP/service inventory, vhost discovery, persistence snapshots, OS package dry-run state.
2. **LLM triage & chat (strict Structured Outputs):** Direct LLM API with strict JSON Schema outputs, bounded read-only diagnostic tools (max 8 calls per chat turn), and Hub-side read-only Laptri report generation.
3. **PolicyEngine + human ACC gate:** every proposed plan passes deterministic allowlist/path policy validation, then requires an explicit human confirmation click to sign an Ed25519 `ExecutionBundle` with `expires_at` TTL and `precondition_digest`.

### Agent Guarantees
- No shell, `bash`, `sh -c`, or arbitrary command execution endpoint.
- Hardcoded allowlists for read-only diagnostics and execution actions.
- Reversible quarantine vault at `/var/lib/agent-vault/<job_id>/` with `metadata.json` (never deletes tenant files).
- Signed self-update with `agent.prev` rollback and post-restart `--health-check` reconciliation.
- Read-only health collector (no `df`, `free`, `ps`, `systemctl`, `php -v`; fail-soft on missing procfs/permissions).

### Admin Auth & Security
- `/api/admin/*` is served only by `admin-server.ts`, never by the mTLS Agent server.
- Console login uses `POST /api/admin/auth/login` with an `HttpOnly; SameSite=Strict; Path=/` session cookie (Secure on HTTPS), random 32-byte session token, 12-hour TTL, real logout revocation, CSRF Origin/Referer validation for cookie-authenticated state-changing requests, and a login rate limit (10 failed attempts/min/IP).
- `Authorization: Bearer <HONJO_ADMIN_TOKEN>` remains supported for API/CLI compatibility.
- LLM/chat can never execute changes; execution only follows human ACC and Ed25519 signing.

---

## 2. Monorepo Layout

```
.
├── AGENTS.md                      # Engineering & security constitution
├── DESIGN.md                      # Operational Console design system (dark + light)
├── README.md                      # This guide
├── agent/                         # Pure Rust outbound-only Agent (static musl target)
│   ├── build.rs                   # Release public-key compile gate
│   ├── Cargo.toml
│   └── src/
│       ├── collector/             # os_info, vhost, packages, service_configs,
│       │                          # webroot deltas, hardware/services/global PHP, health
│       ├── diagnostics/           # Read-only tool allowlist + path guard
│       ├── execution/             # Ed25519/TTL/digest verify, quarantine vault,
│       │                          # patch_pkg, reload_svc, restore_vault, post-checks
│       ├── self_update.rs         # Signed self-update + atomic swap + rollback
│       ├── transport/             # mTLS client
│       ├── config.rs              # Env configuration (3-tier intervals, monitored services)
│       ├── contracts.rs           # Wire payload types
│       ├── crypto.rs              # Build-time injected job/release public keys
│       └── main.rs                # 3-tier scheduler: heartbeat / watch / inventory / jobs
├── contracts/json-schema/         # Single source of truth JSON Schemas
│   ├── telemetry.schema.json      # Inventory telemetry (Phase 5/8 backward-compatible)
│   ├── heartbeat.schema.json      # Phase 8 strict health heartbeat
│   ├── job-bundle.schema.json     # DiagnosticTask / ExecutionBundle / results
│   ├── llm-triage.schema.json     # LLM triage structured output
│   ├── self-update.schema.json    # Signed self-update manifest
│   └── laptri-narrative.schema.json
├── deploy/
│   ├── honjo-agent.service        # Hardened systemd unit
│   └── .env.example               # Hub + agent environment template
├── docs/
│   ├── ARCHITECTURE_SPEC.md       # Normative endpoints, schemas, allowlists, state machine
│   └── SECURITY_INVARIANTS.md     # Non-negotiable security rules
├── hub/                           # TypeScript Hub & Operational Console
│   ├── prisma/schema.prisma       # PostgreSQL schema
│   ├── src/
│   │   ├── server.ts              # mTLS Agent server
│   │   ├── admin-server.ts        # Admin API + Console UI server
│   │   ├── preview.ts             # Local UI preview (InMemory repo, seeded data, no PG/certs)
│   │   ├── api/agent/             # /api/agent/* handlers (heartbeat, telemetry, jobs, updates)
│   │   ├── api/admin/             # /api/admin/* handlers (auth, ACC, triage, chat,
│   │   │                          # iTop, reports, updates, health)
│   │   ├── contracts/             # Types + schema-backed validators
│   │   ├── db/repository.ts       # HubRepository + Prisma/InMemory repositories
│   │   ├── engine/
│   │   │   ├── deterministic/     # Noise filter
│   │   │   ├── policy/            # PolicyEngine
│   │   │   ├── signer/            # Ed25519 canonical signing
│   │   │   ├── precondition.ts    # Deterministic SHA-256 precondition digests
│   │   │   ├── llm/               # Direct LLM client + webhost-first chat orchestrator
│   │   │   ├── health/            # Phase 8 health evaluator, alerts, hysteresis/offline
│   │   │   ├── itop/              # CSV parser, reconciliation diff, smart merged exporter
│   │   │   └── reports/           # Laptri aggregator, drafter, XLSX builder, artifact store
│   │   ├── security/              # mTLS identity extraction + admin session/Bearer auth
│   │   └── web/                   # Operational Console HTML/CSS/JS
│   └── test/                      # phase1..phase10 test suites
└── scripts/
    ├── gen-dev-certs.sh           # Local dev CA/Hub/Node mTLS certs
    └── build-agent-musl.sh        # Static x86_64 musl build + signed manifest
```

---

## 3. Quickstart — Local Preview (No PostgreSQL, No Certs)

Fastest way to try the full Web UI with seeded shared-hosting data, demo findings/jobs, iTop baseline diff, and generated Laptri report:

```bash
cd hub
npm install
npm run preview
```

Open `http://127.0.0.1:3000` and sign in:

- **Username:** `admin`
- **Password:** `dev-preview` (or `HONJO_ADMIN_PASSWORD` / `HONJO_ADMIN_TOKEN` if overridden)
- **Bearer token (API/CLI):** `dev-preview`

Preview behavior:
- Uses `InMemoryAgentRepository` explicitly; `server.ts` and `admin-server.ts` production behavior is unchanged and still requires `DATABASE_URL` unless a repository is passed.
- Generates ephemeral Ed25519 keys in memory so ACC signing works.
- If `HONJO_LLM_API_KEY` is empty, uses a deterministic fallback chat/report drafter; Laptri `.xlsx` generation and download still work.
- Seeds 3 webhosts (`webhost-01` 14 sites, `webhost-02` 8 sites, `webhost-03` 5 sites), pending/verified ACC jobs, iTop baseline rows, generated Laptri report, and Phase 8 health states (`ONLINE`, `DEGRADED`, `OFFLINE`).
- Optional env: `HONJO_PREVIEW_PORT` (default `3000`), `HONJO_ADMIN_TOKEN`, `HONJO_ADMIN_USER`, `HONJO_ADMIN_PASSWORD`, `HONJO_LLM_API_KEY`.

---

## 4. Quickstart — Full Local Stack (PostgreSQL + mTLS)

### Prerequisites
- Node.js 22+ (built-in `node --test` runner)
- Rust stable toolchain (`cargo`, `rustup`)
- PostgreSQL 14+
- `openssl`

### 1. Install Hub dependencies and initialize Prisma

```bash
cd hub
npm install
export DATABASE_URL="postgresql://honjo:honjo@localhost:5432/honjo?schema=public"
npx prisma validate
npx prisma generate
npx prisma db push
```

### 2. Configure Hub environment

Copy `deploy/.env.example` to `.env` or `/etc/honjo/hub.env` (mode `0600`) and fill required values:

```bash
DATABASE_URL=postgresql://honjo:STRONG_PASSWORD@localhost:5432/honjo?schema=public

# Admin console/API
HONJO_ADMIN_TOKEN=replace-with-at-least-16-chars
HONJO_ADMIN_USER=admin
HONJO_ADMIN_PASSWORD=replace-with-strong-password   # optional; falls back to HONJO_ADMIN_TOKEN

# Direct LLM API
HONJO_LLM_API_KEY=...
HONJO_LLM_BASE_URL=https://api.openai.com/v1
HONJO_LLM_MODEL=gpt-4.1-mini

# Reports
HONJO_REPORT_STORAGE_DIR=./storage/reports

# Health offline threshold (seconds)
HONJO_OFFLINE_THRESHOLD_SECS=180
```

When `DATABASE_URL` is set, servers constructed without an explicit `repository` use `PrismaAgentRepository` through `createDefaultHubRepository()`.

### 3. Generate development mTLS certificates

```bash
./scripts/gen-dev-certs.sh
# Outputs .dev-certs/{ca.crt,hub.crt,hub.key,node-01.crt,node-01.key,node-01.bundle.pem}
```

To add another webhost node:

```bash
./scripts/gen-dev-certs.sh .dev-certs webhost-02
```

### 4. Start the Hub servers

`server.ts` exposes `createAgentMtlsServer(...)`; `admin-server.ts` exposes `createAdminServer(...)`. There is no standalone `main` entrypoint in `hub/src`; wire them in your deployment runner:

```ts
import { readFileSync } from "node:fs";
import {
  createAdminServer,
  createAgentMtlsServer,
  DirectHttpLlmClient,
  Ed25519BundleSigner,
  generateEd25519KeyPairPem,
} from "./hub/src/index.ts";

const agentServer = createAgentMtlsServer({
  caCertPem: readFileSync(".dev-certs/ca.crt", "utf8"),
  serverCertPem: readFileSync(".dev-certs/hub.crt", "utf8"),
  serverKeyPem: readFileSync(".dev-certs/hub.key", "utf8"),
});
agentServer.listen(8443);

const { publicKeyPem, privateKeyPem } = generateEd25519KeyPairPem();
const adminServer = createAdminServer({
  adminToken: process.env.HONJO_ADMIN_TOKEN!,
  signer: new Ed25519BundleSigner(privateKeyPem, publicKeyPem),
  llmClient: DirectHttpLlmClient.fromEnv(),
});
adminServer.listen(8444, "127.0.0.1");
```

In production, use persistent Ed25519 signing keys from secret storage instead of `generateEd25519KeyPairPem()`. `deploy/.env.example` documents the intended key env names (`HONJO_JOB_SIGNING_*`, `HONJO_RELEASE_SIGNING_*`).

### 5. Run the Agent

```bash
cd agent
HONJO_HUB_URL=https://localhost:8443 \
HONJO_CA_CERT=../.dev-certs/ca.crt \
HONJO_CLIENT_CERT=../.dev-certs/node-01.crt \
HONJO_CLIENT_KEY=../.dev-certs/node-01.key \
HONJO_NODE_ID=node-01 \
HONJO_FS_ROOT=/ \
cargo run -- --once
```

Remove `--once` to run the continuous 3-tier loop.

#### Agent environment variables

| Variable | Default | Purpose |
|---|---|---|
| `HONJO_HUB_URL` | `https://localhost:8443` | Hub mTLS base URL (must be `https://`) |
| `HONJO_CA_CERT` | `.dev-certs/ca.crt` | Hub CA certificate PEM |
| `HONJO_CLIENT_CERT` | `.dev-certs/node-01.crt` | Agent client cert PEM |
| `HONJO_CLIENT_KEY` | `.dev-certs/node-01.key` | Agent client key PEM |
| `HONJO_NODE_ID` | `node-01` | Webhost id used in health heartbeat payloads |
| `HONJO_FS_ROOT` | `/` | Filesystem root for read-only collectors/tests |
| `HONJO_HEARTBEAT_INTERVAL_SECS` | `30` | Tier 1 fast heartbeat cadence |
| `HONJO_HEALTH_WATCH_INTERVAL_SECS` | `15` | Tier 2 local alert watch cadence |
| `HONJO_INVENTORY_INTERVAL_SECS` | `1800` | Tier 3 inventory snapshot cadence (falls back to `HONJO_TELEMETRY_INTERVAL_SECS` if unset) |
| `HONJO_TELEMETRY_INTERVAL_SECS` | `1800` | Legacy inventory interval alias |
| `HONJO_POLL_INTERVAL_SECS` | `5` | Job polling cadence |
| `HONJO_MONITORED_SERVICES` | empty | Comma-separated extra services to monitor (e.g. `lsws,nginx,mariadb`) |
| `HONJO_HEALTH_ALERT_COOLDOWN_SECS` | `300` | Per-alert-key cooldown on Agent |
| `HONJO_INSTALL_DIR` | binary directory | Install directory for self-update/rollback |
| `HONJO_RUN_ONCE` | unset | `1`/`true` or `--once` runs one cycle and exits |

---

## 5. Production Build & Deployment

### Agent public-key injection (mandatory for release)

Release builds refuse to compile without both raw 32-byte Ed25519 public keys (base64):

```bash
export HONJO_JOB_PUBKEY="<raw-32-byte-base64>"
export HONJO_RELEASE_PUBKEY="<raw-32-byte-base64>"
```

Debug/test builds fall back to the dev key. `cargo build --release` fails with `compile_error!` if either key is missing, so dev keys cannot silently reach production binaries.

### Static musl binary + signed manifest

```bash
rustup target add x86_64-unknown-linux-musl
HONJO_JOB_PUBKEY="..." \
HONJO_RELEASE_PUBKEY="..." \
HONJO_RELEASE_PRIVATE_KEY_FILE=/path/to/release-ed25519-pkcs8.pem \
HONJO_VERSION=0.2.0 \
HONJO_NODE_ID=node-01 \
./scripts/build-agent-musl.sh
```

Outputs:
- `dist/honjo-agent-<version>` — verified statically linked `x86_64-unknown-linux-musl` binary
- `dist/manifest-<version>-<node>.json` — SHA-256 + Ed25519 signature in Hub canonical form

Publish releases through `POST /api/admin/updates/releases` with explicit canary node IDs.

### systemd deployment

```bash
sudo install -m 0755 dist/honjo-agent-<version> /usr/local/bin/honjo-agent
sudo cp deploy/honjo-agent.service /etc/systemd/system/honjo-agent.service
sudo install -d -m 0700 /etc/honjo
# Provide /etc/honjo/agent.env with HONJO_HUB_URL, cert paths, NODE_ID, intervals, etc.
sudo systemctl daemon-reload
sudo systemctl enable --now honjo-agent
```

The unit applies `NoNewPrivileges=true`, `PrivateTmp=true`, `ProtectKernelTunables=true`, `ProtectControlGroups=true`, `ProtectKernelModules=true`, `ProtectClock=true`, `UMask=0077`, `Restart=always`, and `StartLimitIntervalSec=0` so signed self-update restarts and rollback reconciliation always run.

---

## 6. Operational Console Guide (5 Tabs)

The Web UI is served by `admin-server.ts` at `GET /` with `/styles.css` and `/app.js`. It supports dark (default) and light themes; only the `honjo-theme` preference is stored in `localStorage` (never credentials).

### Login
Standalone full-screen login page. Session is verified with `GET /api/admin/auth/me` before rendering the app shell. Any `401` clears state and returns to login with "Session expired. Please sign in again."

### Health (default landing)
- Fleet summary pills: `Online`, `Degraded`, `Offline`, `Open Alerts`.
- `Live · 30s` indicator + manual refresh; polling pauses when the browser tab is hidden or user signs out.
- **Open Alerts** strip (only when alerts exist): severity dot, webhost, summary, first-seen time, `Investigate` action.
- **Webhosts Health** table: status dot, node id, uptime, site count, load (`m1 / m5 / m15`), memory bar + `%` (+ swap), disk bar + `%` + used/total GB, inode bar + `%` (amber `>=85%`, red `>=95%`), compact service chips sorted `failed -> inactive -> unknown -> active` (max 3 visible) with a `+N · Details` / `Details (N)` pill, relative `Last seen`, `Inspect` action to Chat. The `Details` pill opens a slide-over drawer with webhost status/summary/last seen, service name search, `All`/`Down`/`Active`/`Unknown` filter pills, full scrollable service list (state dot, `Global PHP` tag, state badge, detail line), impact note for global PHP/web server, and `Close` / `Inspect in Chat` footer actions.
- Topbar shows `X/Y Online`, plus `Degraded` / `Offline` pills when present.

### Inbox (ACC)
- Master-detail split pane; default status filter `pending_acc`.
- Queue rows show domain, webhost, severity, TTL, summary, status (deduplicated display).
- Detail canvas shows compatibility check, execution plan (`action`, `target`, precondition SHA-256, local `Expires At`, signature), untrusted evidence code block, execution/post-check result, and `Reject` / `ACC & Sign`.
- `ACC & Sign` opens an explicit confirmation modal; Escape cancels.

### Chat (Webhost-First Diagnostics)
- Lock a **webhost** (`node_id`) from inventory, optionally focus one domain owned by it (`All sites (webhost-wide)` default).
- Locked view shows a scope pill with node, global PHP, and site count.
- Focused sessions allow up to 8 read-only diagnostics per turn (`http_probe`, `read_file_snippet`, `list_recent_modified`, `check_persistence`, `tail_error_log`) strictly contained to that site's docroot/vhost.
- Webhost-wide sessions allow only host-level `check_persistence`.
- Chat may propose a plan card, but it still requires human ACC. Global-config recommendations must state the affected site count.

### Laptri (Quarterly Reports)
- Dedicated workspace using a general chat session behind the scenes (Hub-side read-only; zero Agent jobs).
- Quick prompt chips (`Q4 2026`, `Q3 2026`, `Last 30 days`); prompt example `"buatkan laptri Q4 2026"`.
- Assistant messages with a report show an attachment card (filename monospace, period range, sheet list, byte size, `Download .xlsx`).
- **Generated Reports** panel lists persisted `ReportArtifact`s with period, local timestamp, size, and direct `Download .xlsx` so files remain downloadable after reload.

### Assets (iTop Export)
- Toolbar: primary `Upload Baseline`, secondary `Auto-Fill Metadata`, one `Export CSV` dropdown (`Servers`, `Services`, `Domains`, `Delta (New + Drift)`, `Full Merged`).
- Baseline strip: active file, local upload timestamp, row count, sync count pills, `Asset Type` selector.
- Main table is **one row per webhost** with six columns: `WEBHOST` (`node_id` + asset name/codename subtitle), `BRAND / MODEL` (+ muted serial), `SPECS` (`CPU · RAM` + `Disk`), `STACK & PHP` (web server + host-global PHP badges + DB services), `SITES` (clickable `N sites` pill), `ACTIONS` (`Edit`).
- Clicking `SITES` or `Edit` opens a right-side slide-over drawer with three sections:
  1. **System & Global PHP (read-only):** hardware, serial, disk, management IP, services, global PHP runtimes + note "PHP runtime applies globally to all N sites on this webhost".
  2. **Hosted Sites (N):** quick filter/search + scrollable list of all domains and docroots on the webhost.
  3. **Asset Metadata (editable):** `Asset Name`, `Codename`, `Organization`, `Location`, `Environment`, `Serial Override`, `Notes`.
- Sticky drawer header/footer keeps `Cancel` and `Save Changes` reachable without scrolling to the bottom.

---

## 7. Feature Flows

### Monitoring & Auto-Discovery
Agent collects OS info, vhosts/docroots, OS package dry-run state, webroot SHA-256 deltas (bounded, fail-soft), persistence snapshots, hardware inventory (`brand`, `model`, `serial_number`, `cpu_cores`, `ram_total_mb`, `ip_addresses`, optional `disk_total_gb`/`disk_used_gb`, optional host-global `php_runtimes`), and active services (`nginx`, `lsws`, `apache2`, `php-fpm`, `mariadb`, `mysql`, `postgresql`). No shell/subprocesses; missing DMI/procfs/permissions become `null`/warnings.

### Phase 8 — 3-Tier Health Cadence
1. **Tier 1 — Fast Heartbeat (30s):** `POST /api/agent/heartbeat` carries strict `heartbeat.schema.json` payload. Hub upserts one `NodeHealthState` per webhost; it never inserts a `TelemetrySnapshot` every 30s. `node_id` must equal the verified cert identity (`403 node_id_mismatch` otherwise). Response is minimal (`{ ok, status, server_time }`, optional signed self-update manifest) and never contains commands.
2. **Tier 2 — Event-Driven Alerts (15s watch):** Agent watches service state, disk/inode thresholds, and reboot; triggers `service_down`, `service_recovered`, `disk_high`, `inode_high`, `reboot_detected` with hysteresis (warn `>=85%`, crit `>=95%`, recover `<80%`) and per-key cooldown (`300s`).
3. **Tier 3 — Inventory/CMDB Snapshot (1800s or hash change):** `POST /api/agent/telemetry` remains only for slow-changing inventory (`Assets`, iTop diff, Laptri). Agent fingerprints inventory excluding volatile timestamps/deltas and sends when due or changed.

Hub `HealthAlert` rows are separate from `Finding`/`Job` and never enter ACC & Sign. Offline threshold: `HONJO_OFFLINE_THRESHOLD_SECS` (default `180`).

### Triage & Gate ACC
Deterministic noise filter strips routine cache/cron noise; Direct LLM triage produces strict Structured Output; `PolicyEngine` rejects disallowed actions, forbidden path prefixes, out-of-docroot targets, and non-allowlisted packages/tools; survivors become `pending_acc` jobs. A human clicks `ACC & Sign` with explicit confirmation; Hub signs the Ed25519 `ExecutionBundle` with TTL and telemetry-derived `precondition_digest`.

### Reversible Quarantine & Self-Update
Agent verifies bundle signature, `node_id`, TTL, and `precondition_digest` immediately before execution; any mismatch aborts with `aborted_drift`. `quarantine_file` moves files to `/var/lib/agent-vault/<job_id>/` with `metadata.json`; `restore_vault` revalidates docroot scope; `patch_pkg` and `reload_svc` run post-checks and roll back on failure. Self-update verifies Ed25519 + SHA-256, writes `.update-pending.json` before atomic rename, and rolls back to `agent.prev` if post-restart `--health-check` fails.

### iTop CMDB Inventory, Baseline, Diff & Smart Export
- `GET /api/admin/itop/assets` — webhost list with `domain_count`, global `php_runtimes`, hardware/services/profile, hosted domains.
- `PATCH /api/admin/itop/assets/:nodeId` — static `AssetProfile` metadata.
- `POST /api/admin/itop/baseline?type=servers|services|domains` — upload old iTop CSV (`text/csv` or JSON `{filename,csv}`, max 5 MB), strict RFC 4180 parser.
- `GET /api/admin/itop/diff?type=servers|services|domains` — reconciliation summary (`synced`, `drift`, `new`, `orphan`) + per-row diffs.
- `POST /api/admin/itop/baseline/autofill` — fills empty `AssetProfile` metadata from matching baseline rows without overwriting manual values.
- `GET /api/admin/itop/export?type=servers|services|domains&mode=full|delta` — smart merged CSV when baseline exists (preserves extra baseline columns, updates technical columns, `delta` = NEW + DRIFT), falling back to standard export when no baseline exists.
- Matching order: serial number (`serial_override` or detected serial; generic OEM placeholders ignored) → `asset_name`/hostname (case-insensitive) → management IP.
- CSV export applies RFC 4180 escaping and anti-formula-injection (`'` prefix for text starting `=`, `+`, `-`, `@`). `servers` CSV includes `php_runtimes` and `domain_count`; `domains` CSV stays a separate 1:N table.

### Laptri Excel `.xlsx` via Chat
Ask in Laptri/Chat (e.g. `"buatkan laptri Q4 2026"`). The LLM emits `generate_laptri_xlsx(period_start, period_end, title?)`; Hub runs:
1. Deterministic `aggregator.ts` (fleet, assets, iTop sync summary, findings, jobs, audit logs filtered by period).
2. Narrative drafter using strict `laptri-narrative.schema.json` Structured Output from aggregate facts only.
3. Dependency-free 3-sheet `.xlsx` builder (`Ringkasan Eksekutif`, `Inventaris Aset`, `Insiden & Patching`) with Excel formula-injection sanitization, bold frozen header, and computed widths.
4. Stores `ReportArtifact` and returns an attachment card in the chat bubble.

Download via `GET /api/admin/reports/:id/download` (audited). `GET /api/admin/reports` lists persisted reports. The tool is Hub-side read-only and never enqueues Agent jobs.

---

## 8. API Reference (Summary)

### Agent-Facing (`/api/agent/*`, mTLS TLS 1.3 required)
- `POST /api/agent/heartbeat` — strict health heartbeat or legacy liveness; upserts health state, evaluates alerts, optional signed self-update manifest; never returns commands.
- `POST /api/agent/telemetry` — strict `telemetry.schema.json`; persists inventory snapshot, domains, packages, deltas, persistence, service digests, hardware/services.
- `GET /api/agent/jobs/next` — atomically claims a read-only `DiagnosticTask` or an approved `ExecutionBundle`.
- `POST /api/agent/jobs/:id/result` — submits `DiagnosticResult` or `ExecutionResult`.
- `GET /api/agent/updates/next` — signed `SelfUpdateManifest` for eligible canary node, or `null`.
- `GET /api/agent/updates/:version/download` — signed artifact download for eligible canary node.

All Agent routes enforce bounded bodies (2 MB default, 5 MB hard ceiling) and reject body `node_id` spoofing/unexpected properties.

### Admin Auth (`/api/admin/auth/*`)
- `POST /api/admin/auth/login` — `{ username, password }`; sets `HttpOnly; SameSite=Strict` cookie; rate-limited (10 failures/min/IP → `429`).
- `POST /api/admin/auth/logout` — revokes session and clears cookie; CSRF checked for cookie sessions.
- `GET /api/admin/auth/me` — `200 { authenticated: true, username, expires_at }` or `401`.

### Admin API (`/api/admin/*`, cookie session or Bearer token)
- `GET /api/admin/health` — fleet summary, thresholds, per-webhost health + global PHP/site count, open alerts.
- `GET /api/admin/health/alerts?status=open|resolved|all` — health alert list.
- `GET /api/admin/acc/jobs?status=&severity=` — ACC queue + fleet counts + domains.
- `POST /api/admin/acc/jobs/:id/approve` — requires `{ confirm: true, ttl_seconds? }`; signs Ed25519 bundle.
- `POST /api/admin/acc/jobs/:id/reject` — rejects pending job.
- `POST /api/admin/triage` — run deterministic filter + LLM triage + PolicyEngine for a node.
- `POST /api/admin/updates/releases` / `GET /api/admin/updates/releases` — publish/list canary releases.
- `POST /api/admin/chat/sessions` — webhost-first `{ node_id, domain? }`; legacy `{ domain }` resolves parent node; `{}` creates general session.
- `GET /api/admin/chat/sessions/:id` — session with messages.
- `POST /api/admin/chat/sessions/:id/messages` — chat turn (max 8 diagnostics; general sessions reject diagnostics/plans; Laptri tool read-only).
- `GET /api/admin/itop/assets` / `PATCH /api/admin/itop/assets/:nodeId`
- `POST /api/admin/itop/baseline?type=...` / `GET /api/admin/itop/diff?type=...` / `POST /api/admin/itop/baseline/autofill`
- `GET /api/admin/itop/export?type=...&mode=full|delta`
- `GET /api/admin/reports` — list persisted report artifacts.
- `GET /api/admin/reports/:id/download` — `.xlsx` download with attachment header and audit log.

---

## 9. Verification

```bash
# Hub
cd hub
npm run typecheck                 # tsc --noEmit
DATABASE_URL="postgresql://honjo:honjo@localhost:5432/honjo" npx prisma validate
npm test                          # phase1..phase10 suites
node --check src/web/app.js

# Agent
cd ../agent
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Current expected baseline: Hub `npm test` 47 pass, Agent `cargo test` 46 pass.

---

## 10. Security Notes & Invariants
See `docs/SECURITY_INVARIANTS.md` and `AGENTS.md` for full rules. Highlights:
- Never bypass mTLS verification, Ed25519 signature checks, or PolicyEngine validation in production paths.
- Never delete tenant files; quarantine is reversible via vault + `metadata.json`.
- Never let LLM output execute changes; only human ACC signing dispatches execution.
- Never commit `.env`, private keys, certificates, `*.xlsx`, or build artifacts.
- Keep `contracts/json-schema` as the single source of truth; update validators/types alongside schema changes.
