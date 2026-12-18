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

## 2. Stack & Boundary Rules
- **Agent (`/agent`):** Pure Rust. Target static Linux binary (`musl`). Minimize dependencies and RAM footprint.
- **Hub & UI (`/hub`):** TypeScript (Node/Bun + Next.js) + PostgreSQL.
- **Contracts (`/contracts`):** JSON Schemas are the single source of truth. Never duplicate ad-hoc types that drift from `/contracts`.
- **Direct LLM API:** Connect directly to LLM provider API via API key. Do NOT wrap external coding agents (like OpenCode) in the core pipeline.

## 3. Coding & Scope Discipline
- **Phased Execution Only:** Work strictly on the currently assigned Phase. Do NOT implement features from future phases prematurely.
- **No Silent Mock/Bypass:** Never bypass mTLS verification, Ed25519 signature checks, or `PolicyEngine` validation in production code paths. Dev-only bypasses must be gated behind explicit test fixtures.
- **Verify Before Claiming Done:** Every change MUST pass:
  - Rust: `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`
  - TypeScript: `tsc --noEmit`, linter, unit tests
- **Small, Atomic Diffs:** Do not refactor unrelated modules. Keep functions small, explicit, and auditable.

## 4. Git Commit Discipline
- **Commit per completed unit of work:** When one job/feature is finished and all required verification passes (`tsc --noEmit`, `npm test`, `prisma validate`, and `cargo fmt --check` / `cargo clippy -- -D warnings` / `cargo test` when `agent/` is touched), immediately create a local `git commit` using Conventional Commits (`feat`, `fix`, `refactor`, `docs`, `chore`, `test`).
- **One commit = one logical unit:** Never combine backend auth, UI redesign, documentation, and tooling scripts into one giant commit. Split by cohesive scope.
- **Pre-commit hygiene check:** Before committing, always run `git status` and `git diff --cached --stat` to ensure no `.env`, private keys, certificates (`*.key`, `*.crt`, `*.pem`), `*.xlsx`, or build artifacts (`agent/target/`, `hub/node_modules/`, `hub/dist/`) are staged.
- **Local commits only:** Do NOT run `git push` or modify remotes unless the user explicitly requests it.
