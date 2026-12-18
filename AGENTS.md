# AGENTS.md — Strict Engineering & Security Constitution

You are building **Honjo**, a Zero-Trust Hub-and-Spoke monitoring, investigation, and gated-remediation system for shared hosting servers.

Read `docs/ARCHITECTURE_SPEC.md` before writing any code. Every rule below is **NON-NEGOTIABLE**. If a requirement is ambiguous, STOP and ask—never invent shortcuts or weaken security boundaries.

## 1. Non-Negotiable Security Invariants (Hard Guardrails)
1. **No Arbitrary Command Execution (EVER):**
   - The Agent MUST NOT expose any shell, bash, `sh -c`, or arbitrary command execution endpoint.
   - All Agent operations MUST map to a strict, hardcoded enum allowlist (`ReadOnlyTool` or `ExecutionAction`).
2. **One-Way Command Authority (Hub -> Node):**
   - Network connection is outbound-only (`Agent -> Hub` over mTLS). Agent opens ZERO inbound listening ports.
   - Command authority is strictly `Hub -> Agent`. Agent endpoints on Hub (`/api/agent/*`) are isolated from Admin endpoints (`/api/admin/*`) and MUST NEVER mutate Hub config, approve jobs, or query other nodes.
   - Hub MUST extract `node_id` exclusively from the verified mTLS client certificate CN/SAN, NEVER trusting `node_id` from request bodies.
3. **Zero Trust on Telemetry & Indirect Prompt Injection Defense:**
   - All data from Nodes (file paths, log lines, code snippets) is UNTRUSTED input.
   - LLM output MUST use strict JSON Schema (Structured Outputs) AND pass through the deterministic `PolicyEngine` in Hub before reaching the UI or DB.
   - Chat/LLM NEVER executes changes directly. Execution ONLY happens after a human clicks ACC, which triggers Ed25519 signing of the `ExecutionBundle`.
4. **Precondition Digest & TTL Lock:**
   - Every approved `ExecutionBundle` MUST include `expires_at` (TTL) and `precondition_digest` (SHA-256 of target state).
   - Agent MUST re-verify signature, TTL, and `precondition_digest` immediately before execution. Any mismatch MUST abort with `aborted_drift`.
5. **Reversible Quarantine Only:**
   - Never `rm -rf` tenant files. `quarantine_file` MUST move files to `/var/lib/agent-vault/<job_id>/` and save original path, uid/gid, and permissions in `metadata.json`.
6. **Signed Self-Update Only:**
   - Agent self-update MUST verify Ed25519 signature (hardcoded public key) and SHA-256 checksum before atomic `rename()`. Must support automatic rollback to `agent.prev` if post-restart health check fails.

## 2. Shared-Hosting Architecture Reality (NON-NEGOTIABLE)
- **Node = Webhost:** One node is one shared-hosting server hosting many websites/domains at once. A node's inventory is 1:N (`webhost -> domains`); never model a node as a single site.
- **PHP is Host-Global:** PHP runtimes (for example `lsphp83`, `lsphp74`, `php-fpm`, default CLI PHP) are properties of the **webhost**, not of a single domain. Domain-level `runtime_version` is a routing hint only; host-global `hardware_info.php_runtimes` is authoritative.
- **Blast-Radius Rule:** Any analysis, remediation plan, or recommendation touching global configuration (`php.ini`, `lsphp`/`php-fpm`, `lswsctrl`/`nginx`/`apache2` reload/restart, server-level rules) MUST be treated as affecting **every website on that webhost** and MUST state the affected site count from inventory. Never present a global action as scoped to one tenant.
- **Webhost-First vs Site-Focus:** Clearly distinguish `webhost-wide` investigations (services, global PHP runtimes, host resources, persistence across `/home/*` or `/var/www/*`) from single-site focus (one docroot/vhost log). Chat locks on `node_id` (webhost) with an optional focus domain.
- **No Fabrication:** AI MUST NOT invent PHP versions, site counts, serial numbers, IP addresses, or filesystem paths outside telemetry/inventory data.

## 3. Stack & Boundary Rules
- **Agent (`/agent`):** Pure Rust. Target static Linux binary (`musl`). Minimize dependencies and RAM footprint.
- **Hub & UI (`/hub`):** TypeScript (Node.js runtime) + PostgreSQL (Prisma) + server-rendered static HTML/CSS/JS Operational Console (no Next.js build step).
- **Contracts (`/contracts`):** JSON Schemas are the single source of truth. Never duplicate ad-hoc types that drift from `/contracts`.
- **Direct LLM API:** Connect directly to LLM provider API via API key. Do NOT wrap external coding agents (like OpenCode) in the core pipeline.

## 4. Coding & Scope Discipline
- **Phased Execution Only:** Work strictly on the currently assigned Phase. Do NOT implement features from future phases prematurely.
- **No Silent Mock/Bypass:** Never bypass mTLS verification, Ed25519 signature checks, or `PolicyEngine` validation in production code paths. Dev-only bypasses must be gated behind explicit test fixtures.
- **Verify Before Claiming Done:** Every change MUST pass:
  - Rust: `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`
  - TypeScript: `tsc --noEmit`, linter, unit tests
- **Small, Atomic Diffs:** Do not refactor unrelated modules. Keep functions small, explicit, and auditable.

## 5. Git Commit Discipline
- **Commit per completed unit of work:** When one job/feature is finished and all required verification passes (`tsc --noEmit`, `npm test`, `prisma validate`, and `cargo fmt --check` / `cargo clippy -- -D warnings` / `cargo test` when `agent/` is touched), immediately create a local `git commit` using Conventional Commits (`feat`, `fix`, `refactor`, `docs`, `chore`, `test`).
- **One commit = one logical unit:** Never combine backend auth, UI redesign, documentation, and tooling scripts into one giant commit. Split by cohesive scope.
- **Pre-commit hygiene check:** Before committing, always run `git status` and `git diff --cached --stat` to ensure no `.env`, private keys, certificates (`*.key`, `*.crt`, `*.pem`), `*.xlsx`, or build artifacts (`agent/target/`, `hub/node_modules/`, `hub/dist/`) are staged.
- **Local commits only:** Do NOT run `git push` or modify remotes unless the user explicitly requests it.
