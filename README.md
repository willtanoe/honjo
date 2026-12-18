# Honjo — Zero-Trust Hub-and-Spoke Hosting Monitor & Gated Remediation

Honjo is a hub-and-spoke monitoring, investigation, and human-gated remediation system for shared hosting servers. Every server runs an outbound-only Rust Agent; the Hub is the sole command authority and never accepts inbound Agent connections.

## Architecture Overview

- **Zero-Trust Hub-and-Spoke:** Agents open outbound mTLS (TLS 1.3) connections to `/api/agent/*`. `node_id` is derived exclusively from the verified client certificate `CN`/`SAN`; request bodies cannot spoof it.
- **Three-layer guardrail:**
  1. **Deterministic filter & collectors:** noise filtering, webroot deltas, hardware/service inventory, vhost discovery, persistence snapshots.
  2. **LLM triage & scoped chat:** Direct LLM API with strict JSON Schema Structured Outputs, webhost-first chat scope (`node_id` = one shared-hosting webhost with optional focus domain), host-global PHP runtime visibility with blast-radius rules, bounded read-only diagnostic tools (max 8 per chat turn; domain focus strictly contained to docroot/vhost, webhost-wide limited to host-level `check_persistence`), and Hub-side read-only Laptri report tool.
  3. **PolicyEngine + human ACC gate:** every proposed change is validated against hardcoded allowlists and forbidden path prefixes, then requires an explicit human ACC click that signs an Ed25519 `ExecutionBundle` with `expires_at` TTL and `precondition_digest`.
- **Agent guarantees:** no arbitrary shell/command execution; strict allowlists for read-only diagnostics and execution actions; reversible quarantine vault at `/var/lib/agent-vault/<job_id>/`; signed self-update with `agent.prev` rollback.
- **Admin isolation:** `/api/admin/*` is served on a separate plain HTTP server behind bearer-token auth (`admin-auth.ts`), completely isolated from `/api/agent/*`. The Admin server never mounts Agent routes.

## Monorepo Layout

```
.
├── AGENTS.md                      # Engineering & security constitution
├── DESIGN.md                      # Operational Console design system
├── README.md
├── agent/                         # Pure Rust outbound-only Agent
│   ├── build.rs                   # Release pubkey compile gate
│   └── src/
│       ├── collector/             # os_info, vhost, packages, service_configs, webroot deltas, hardware/services
│       ├── diagnostics/           # Read-only tool allowlist + path guard
│       ├── execution/             # Ed25519/TTL/digest verification, vault, patch_pkg, reload_svc, restore
│       ├── self_update.rs         # Signed self-update + atomic swap + rollback
│       ├── transport/             # mTLS client
│       └── crypto.rs              # Build-time injected job/release public keys
├── contracts/json-schema/         # Single source of truth JSON Schemas
│   ├── telemetry.schema.json
│   ├── job-bundle.schema.json
│   ├── llm-triage.schema.json
│   ├── self-update.schema.json
│   └── laptri-narrative.schema.json
├── deploy/
│   ├── honjo-agent.service        # Hardened systemd unit
│   └── .env.example               # Hub environment template
├── docs/
│   ├── ARCHITECTURE_SPEC.md
│   └── SECURITY_INVARIANTS.md
├── hub/                           # TypeScript Hub & Operational Console
│   ├── prisma/schema.prisma       # PostgreSQL schema
│   ├── src/
│   │   ├── server.ts              # mTLS Agent server
│   │   ├── admin-server.ts        # Admin API + Console UI server
│   │   ├── api/agent/             # /api/agent/* handlers
│   │   ├── api/admin/             # /api/admin/* handlers (ACC, triage, chat, iTop, reports, updates)
│   │   ├── contracts/             # Validator bound to contracts/json-schema
│   │   ├── db/repository.ts       # HubRepository + Prisma/InMemory repositories
│   │   ├── engine/
│   │   │   ├── deterministic/     # Noise filter
│   │   │   ├── policy/            # PolicyEngine
│   │   │   ├── signer/            # Ed25519 canonical signing
│   │   │   ├── precondition.ts    # Deterministic SHA-256 precondition digests
│   │   │   ├── llm/               # Direct LLM client + scoped/general chat orchestrator
│   │   │   ├── itop/              # CSV parser, reconciliation diff, smart merged exporter
│   │   │   └── reports/           # Laptri aggregator, drafter, XLSX builder, artifact store
│   │   ├── security/              # mTLS identity extraction + admin token auth
│   │   └── web/                   # Operational Console HTML/CSS/JS
│   └── test/                      # phase1..phase7 test suites
└── scripts/
    ├── gen-dev-certs.sh           # Local dev CA/Hub/Node mTLS certs
    └── build-agent-musl.sh        # Static x86_64 musl build + signed manifest
```

## Quickstart (Local)

### 1. Prerequisites

- Node.js 22+ (built-in `node --test` runner)
- Rust toolchain (stable) with `cargo`
- PostgreSQL 14+ (for Prisma persistence)
- `openssl` for dev certificates

### 2. Install dependencies and generate schema client

```bash
cd hub
npm install
DATABASE_URL="postgresql://honjo:honjo@localhost:5432/honjo" npx prisma validate
DATABASE_URL="postgresql://honjo:honjo@localhost:5432/honjo" npx prisma generate
DATABASE_URL="postgresql://honjo:honjo@localhost:5432/honjo" npx prisma db push
```

### 3. Configure environment

Copy `deploy/.env.example` to `.env` (or `/etc/honjo/hub.env`) and fill the blanks. The minimum local set:

```bash
DATABASE_URL=postgresql://honjo:honjo@localhost:5432/honjo?schema=public
HONJO_ADMIN_TOKEN=replace-with-at-least-16-chars
HONJO_LLM_API_KEY=...
HONJO_LLM_BASE_URL=https://api.openai.com/v1
HONJO_LLM_MODEL=gpt-4.1-mini
HONJO_REPORT_STORAGE_DIR=./storage/reports
```

Servers constructed without an explicit `repository` use `PrismaAgentRepository` via `createDefaultHubRepository()` when `DATABASE_URL` is set.

### 4. Generate dev mTLS certificates

```bash
./scripts/gen-dev-certs.sh
# Outputs .dev-certs/{ca.crt,hub.crt,hub.key,node-01.crt,node-01.key,node-01.bundle.pem}
```

### 5. Run the Hub

The Hub exposes factory functions used by the test harness and deployments:

- `createAgentMtlsServer({ caCertPem, serverCertPem, serverKeyPem, repository? })` — mTLS `/api/agent/*`
- `createAdminServer({ adminToken, repository?, signer, llmClient })` — Admin API + Console UI on `GET /`

```ts
import { readFileSync } from "node:fs";
import {
  createAdminServer,
  createAgentMtlsServer,
  DirectHttpLlmClient,
  Ed25519BundleSigner,
  generateEd25519KeyPairPem,
} from "./hub/src/index.ts";

const repo = undefined; // defaults to PrismaAgentRepository when DATABASE_URL is set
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

### 6. Run the Agent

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

Useful Agent environment variables: `HONJO_HEARTBEAT_INTERVAL_SECS` (default 30), `HONJO_TELEMETRY_INTERVAL_SECS` (300), `HONJO_POLL_INTERVAL_SECS` (5), `HONJO_INSTALL_DIR` (default: binary directory), `HONJO_RUN_ONCE=1` or `--once`.

## Production Build

### Agent public-key injection (mandatory for release)

Release builds refuse to compile without both raw 32-byte Ed25519 public keys (base64):

```bash
export HONJO_JOB_PUBKEY="<raw-32-byte-base64>"
export HONJO_RELEASE_PUBKEY="<raw-32-byte-base64>"
```

Debug/test builds fall back to the dev key; `cargo build --release` fails with `compile_error!` if either key is missing.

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

Outputs `dist/honjo-agent-<version>` (verified statically linked) and `dist/manifest-<version>-<node>.json` with SHA-256 and Ed25519 signature in Hub canonical form. Publish releases through `POST /api/admin/updates/releases` with canary node IDs.

### systemd deployment

Install `deploy/honjo-agent.service` to `/etc/systemd/system/`, place the binary at `/usr/local/bin/honjo-agent`, and provide `/etc/honjo/agent.env`:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now honjo-agent
```

The unit applies `NoNewPrivileges=true`, `PrivateTmp=true`, `ProtectKernelTunables=true`, `ProtectControlGroups=true`, `ProtectKernelModules=true`, `ProtectClock=true`, `Restart=always`, and `StartLimitIntervalSec=0` so signed self-update restarts and rollback reconciliation always run.

## Feature Flow Summary

- **Monitoring & Auto-Discovery:** Agent collects OS info, vhosts/docroots, OS package dry-run state, webroot SHA-256 deltas (bounded, fail-soft), persistence snapshots, hardware inventory (`brand`, `model`, `serial_number`, `cpu_cores`, `ram_total_mb`, `ip_addresses`, optional `php_runtimes` and `disk_total_gb`/`disk_used_gb` from DMI/proc and global PHP directories/processes without subprocesses), and active services (`nginx`, `lsws`, `apache2`, `php-fpm`, `mariadb`, `mysql`, `postgresql`).
- **Triage & Gate ACC:** Deterministic noise filter strips routine cache/cron noise; Direct LLM triage produces strict Structured Output; `PolicyEngine` rejects disallowed actions, forbidden prefixes, and out-of-docroot targets; survivors become `pending_acc` jobs. A human clicks **ACC & Sign** after an explicit confirmation guard; Hub signs the Ed25519 `ExecutionBundle` with TTL + telemetry-derived `precondition_digest`.
- **Ad-Hoc Webhost-First Chat:** Lock a webhost (`node_id`; one node hosts many websites and PHP runtimes are host-global), optionally focus one hosted domain. Focused sessions permit up to 8 read-only diagnostics per turn (`http_probe`, `read_file_snippet`, `list_recent_modified`, `check_persistence`, `tail_error_log`) strictly contained to that site's docroot/vhost. Webhost-wide sessions (no focus domain) allow only host-level `check_persistence`; global-config recommendations must state the affected site count. Chat can only propose a plan card that still requires ACC. A **General Chat** mode without a locked node supports Q&A and Laptri reports, but diagnostic tools and execution plans are rejected.
- **Reversible Quarantine & Self-Update:** Agent verifies bundle signature, TTL, and precondition digest immediately before execution; `quarantine_file` moves to `/var/lib/agent-vault/<job_id>/` with `metadata.json`; `restore_vault` revalidates docroot scope; `patch_pkg` and `reload_svc` run post-checks and roll back on failure. Self-update verifies Ed25519 + SHA-256, writes the pending marker before atomic rename, and rolls back to `agent.prev` if post-restart `--health-check` fails.
- **iTop CMDB Inventory, Baseline, Diff & CSV Export:** `GET /api/admin/itop/assets`, `PATCH /api/admin/itop/assets/:nodeId` expose one row per webhost with `domain_count`, host-global `php_runtimes`, hosted sites, and static `AssetProfile` metadata stored once per node. `servers` CSV includes `php_runtimes` and `domain_count`; `domains` CSV remains a separate 1:N table. The Assets UI shows a compact webhost table (`WEBHOST`, `BRAND / MODEL`, `SPECS`, `STACK & PHP`, `SITES`, `ACTIONS`) with a clickable site-count pill and a 3-section slide-over drawer (System & Global PHP, searchable Hosted Sites, Asset Metadata). Laptri sheet `Inventaris Aset` includes `Global PHP` and `Sites`. Upload old iTop CSVs via `POST /api/admin/itop/baseline?type=servers|services|domains` (strict RFC 4180 parser, 5 MB cap). `GET /api/admin/itop/diff` reconciles live data against the latest baseline by serial (ignoring generic OEM serials) → hostname/asset name → management IP and classifies `SYNCED` / `DRIFT` / `NEW` / `ORPHAN`. `POST /api/admin/itop/baseline/autofill` fills only empty metadata fields. `GET /api/admin/itop/export?type=...&mode=full|delta` produces CSV with RFC 4180 escaping and anti-formula-injection prefixes, preserving all extra baseline columns while updating only technical columns (falls back to standard Phase 5 export when no baseline exists).
- **Laptri Excel `.xlsx` via Chat:** Ask in chat (e.g. *"buatkan laptri Q4 2026"*). The LLM emits a `generate_laptri_xlsx(period_start, period_end, title?)` request; Hub runs the deterministic aggregator (fleet, assets, iTop sync summary, findings, jobs, audit logs filtered by period), drafts the narrative through the strict `laptri-narrative.schema.json` Structured Output using only aggregate facts, builds a 3-sheet `.xlsx` (`Ringkasan Eksekutif`, `Inventaris Aset`, `Insiden & Patching`) with Excel formula-injection sanitization, bold frozen headers, and auto-width columns, stores a `ReportArtifact`, and returns an attachment card in the chat bubble. Download via `GET /api/admin/reports/:id/download` (audited). The tool is Hub-side read-only: it never enqueues Agent jobs.

## Verification

```bash
# Hub
cd hub
npm run typecheck
DATABASE_URL="postgresql://honjo:honjo@localhost:5432/honjo" npx prisma validate
npm test
node --check src/web/app.js

# Agent
cd ../agent
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
