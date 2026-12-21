# Honjo — Zero-Trust Hub-and-Spoke Hosting Control Plane

Honjo adalah platform monitoring, investigasi, dan remediasi berpagar (*human-gated*) untuk **fleet shared hosting**. Satu node adalah satu **webhost** (`1 node = 1 webhost`) yang menaungi banyak website/domain dengan runtime PHP global (misalnya `lsphp83`, `lsphp74`, `php-fpm`).

- **Outbound-only mTLS:** Agent Rust membuka koneksi TLS 1.3 ke Hub dan tidak membuka listening port. Identitas `node_id` diambil eksklusif dari `CN`/`SAN` sertifikat klien.
- **3-Tier Health Cadence:** `30s` heartbeat ringan (`NodeHealthState`), `15s` event watcher lokal (`HealthAlert` terpisah dari `ACC & Sign`), dan `30m` inventory snapshot (`TelemetrySnapshot` untuk `Assets`/iTop/Laptri).
- **Human-Gated Remediation:** Collector dan LLM hanya bersifat read-only. Setiap perubahan melewati `PolicyEngine` dan persetujuan **ACC & Sign** manusia yang menandatangani `ExecutionBundle` (Ed25519 + TTL + `precondition_digest` SHA-256).
- **CMDB & Pelaporan:** Sinkronisasi baseline/diff/export CSV iTop (dengan proteksi formula injection) dan generator laporan triwulan Laptri `.xlsx` 3-sheet.

Tautan referensi utama:
- [docs/ARCHITECTURE_SPEC.md](docs/ARCHITECTURE_SPEC.md) — spesifikasi endpoint, allowlist, state machine, dan model data
- [docs/SECURITY_INVARIANTS.md](docs/SECURITY_INVARIANTS.md) — invariant keamanan non-negotiable
- [DESIGN.md](DESIGN.md) — token desain dan arsitektur UI 5-tab (dark + light)
- [AGENTS.md](AGENTS.md) — aturan rekayasa & keamanan repositori

---

## 1. Quick Try (Local Preview Tanpa PostgreSQL & Certs)

Jalankan seluruh Operational Console dengan data dummy realistis (`webhost-01`..`webhost-03`, status `ONLINE`/`DEGRADED`/`OFFLINE`, antrean ACC, iTop baseline diff, dan laporan Laptri):

```bash
cd hub
npm install
npm run preview
```

Buka `http://127.0.0.1:3000`:
- **Username:** `admin`
- **Password:** `dev-preview` (atau nilai `HONJO_ADMIN_PASSWORD` / `HONJO_ADMIN_TOKEN`)
- **Bearer token (API/CLI):** `dev-preview`

Env opsional preview: `HONJO_PREVIEW_PORT` (default `3000`), `HONJO_ADMIN_USER`, `HONJO_ADMIN_PASSWORD`, `HONJO_ADMIN_TOKEN`, `HONJO_LLM_API_KEY` (jika kosong memakai deterministic fallback).

---

## 2. Deploy Hub (Production — Linux x64)

Hub terdiri dari dua server terisolasi:
- **Agent mTLS server** (`createAgentMtlsServer`) — hanya `/api/agent/*` (TLS 1.3 + client cert).
- **Admin server** (`createAdminServer`) — `/api/admin/*` dan Operational Console UI (`GET /`, `/styles.css`, `/app.js`).

> Repositori ini menyediakan factory server (`hub/src/index.ts`), bukan binary/entrypoint tunggal. Deploy produksi mengikat kedua factory tersebut lewat runner script (contoh di bawah).

### Prerequisites
- Node.js 22+
- PostgreSQL 14+
- `openssl`

### 1. Clone & install dependency

```bash
git clone https://github.com/willtanoe/honjo.git
cd honjo/hub
npm ci
```

### 2. Siapkan `.env` dari template

```bash
sudo install -d -m 0700 /etc/honjo
sudo cp ../deploy/.env.example /etc/honjo/hub.env
sudo chmod 0600 /etc/honjo/hub.env
```

Ringkasan variabel di [deploy/.env.example](deploy/.env.example):

| Kelompok | Variabel | Default / Catatan |
|---|---|---|
| **Database** | `DATABASE_URL` | Wajib untuk `PrismaAgentRepository` default |
| **Admin Auth** | `HONJO_ADMIN_TOKEN` | Wajib (min. 16 karakter); juga fallback password login |
| | `HONJO_ADMIN_USER` | Default `admin` |
| | `HONJO_ADMIN_PASSWORD` | Opsional; fallback ke `HONJO_ADMIN_TOKEN` |
| **mTLS Server / CA** | `HONJO_AGENT_MTLS_BIND_ADDRESS` | `0.0.0.0:8443` |
| | `HONJO_ADMIN_BIND_ADDRESS` | `127.0.0.1:8444` |
| | `HONJO_HUB_TLS_CERT_PATH` | `/etc/honjo/tls/hub.crt` |
| | `HONJO_HUB_TLS_KEY_PATH` | `/etc/honjo/tls/hub.key` |
| | `HONJO_AGENT_CA_CERT_PATH` | `/etc/honjo/tls/ca.crt` |
| **Ed25519 Signing Keys** | `HONJO_JOB_SIGNING_PRIVATE_KEY_PEM`, `HONJO_JOB_SIGNING_PUBLIC_KEY_PEM` | Simpan persisten di secret manager (jangan generate ulang saat restart) |
| | `HONJO_RELEASE_SIGNING_PRIVATE_KEY_PEM`, `HONJO_RELEASE_SIGNING_PUBLIC_KEY_PEM` | Opsional jika menggunakan self-update via Hub |
| **Health & Reports** | `HONJO_OFFLINE_THRESHOLD_SECS` | Default `180` |
| | `HONJO_REPORT_STORAGE_DIR` | Default `storage/reports` (relatif ke root repo) |
| **LLM API (opsional)** | `HONJO_LLM_API_KEY` | Diperlukan oleh `DirectHttpLlmClient` |
| | `HONJO_LLM_BASE_URL` | Default `https://api.openai.com/v1` |
| | `HONJO_LLM_MODEL` | Default `gpt-4.1-mini` |

### 3. Sinkronisasi schema Prisma

```bash
export DATABASE_URL="postgresql://honjo:STRONG_PASSWORD@localhost:5432/honjo?schema=public"
npx prisma validate
npx prisma generate
npx prisma db push
```

> Repo ini belum menyertakan folder `hub/prisma/migrations/`; gunakan `npx prisma db push` untuk inisialisasi awal (atau `npx prisma migrate deploy` jika Anda menambahkan migrasi sendiri).

### 4. Siapkan sertifikat mTLS

Untuk dev/testing lokal:

```bash
cd ..
./scripts/gen-dev-certs.sh                 # output ke .dev-certs/
./scripts/gen-dev-certs.sh .dev-certs webhost-02
```

Untuk produksi (PKI internal):
- Sertifikat server Hub harus ditandatangani CA pada `HONJO_AGENT_CA_CERT_PATH` dengan SAN sesuai hostname/IP yang diakses Agent.
- Setiap sertifikat klien Agent wajib memiliki `CN=<node_id>` dan `SAN=DNS:<node_id>` yang sama persis dengan `HONJO_NODE_ID`.
- Simpan private key dengan mode `0600` di direktori `0700`.

### 5. Jalankan Hub & Reverse Proxy

Contoh runner (`/opt/honjo/hub-runner.mjs`):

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
  caCertPem: readFileSync(process.env.HONJO_AGENT_CA_CERT_PATH!, "utf8"),
  serverCertPem: readFileSync(process.env.HONJO_HUB_TLS_CERT_PATH!, "utf8"),
  serverKeyPem: readFileSync(process.env.HONJO_HUB_TLS_KEY_PATH!, "utf8"),
});
agentServer.listen(8443, "0.0.0.0");

// Produksi: muat Ed25519 keypair persisten dari secret manager / env.
const { publicKeyPem, privateKeyPem } = generateEd25519KeyPairPem();
const adminServer = createAdminServer({
  adminToken: process.env.HONJO_ADMIN_TOKEN!,
  adminUser: process.env.HONJO_ADMIN_USER,
  adminPassword: process.env.HONJO_ADMIN_PASSWORD,
  signer: new Ed25519BundleSigner(privateKeyPem, publicKeyPem),
  llmClient: DirectHttpLlmClient.fromEnv(),
});
adminServer.listen(8444, "127.0.0.1");
```

**Catatan firewall & reverse proxy:**
- Ekspos port `8443/tcp` (Agent mTLS) hanya dari jaringan/IP webhost Agent.
- Bind Admin server ke `127.0.0.1:8444` (atau interface privat) dan taruh di belakang reverse proxy HTTPS (Nginx/Caddy) untuk operator.

---

## 3. Install Agent di Webhost Linux x64 (dari GitHub Releases)

Pastikan arsitektur server adalah `x86_64`:

```bash
uname -m   # wajib: x86_64
```

Binary Agent dikompilasi **static `musl`** (`x86_64-unknown-linux-musl`), sehingga berjalan lintas distro Linux x64 (Debian, Ubuntu, AlmaLinux, Rocky, CloudLinux) tanpa konflik versi `glibc`.

Release assets di `https://github.com/willtanoe/honjo/releases/latest`:
- `honjo-agent-linux-x86_64-musl` — binary static standalone
- `honjo-agent-linux-x86_64-musl.tar.gz` — binary + `honjo-agent.service` + `agent.env.example`
- `manifest.json` — metadata `{ version, target, filename, sha256 }`
- `manifest.sig` — signature Ed25519 atas `manifest.json` (opsional, ada bila secret signing diset)
- `SHA256SUMS` — checksum SHA-256 seluruh asset rilis

### 1. Download artifacts

**Opsi A — Repo Public (`curl` langsung di server):**

```bash
BASE="https://github.com/willtanoe/honjo/releases/latest/download"
curl -fL -o honjo-agent-linux-x86_64-musl "${BASE}/honjo-agent-linux-x86_64-musl"
curl -fL -o honjo-agent-linux-x86_64-musl.tar.gz "${BASE}/honjo-agent-linux-x86_64-musl.tar.gz"
curl -fL -o manifest.json "${BASE}/manifest.json"
curl -fL -o SHA256SUMS "${BASE}/SHA256SUMS"
curl -fL -o manifest.sig "${BASE}/manifest.sig" || echo "manifest.sig not published (optional)"
```

**Opsi B — Repo Private (`gh` atau `scp` dari laptop operator, tanpa GitHub token di server):**

```bash
# Di laptop operator:
gh release download --repo willtanoe/honjo --dir ./honjo-release
scp ./honjo-release/* root@webhost-01:/tmp/honjo-release/
```

### 2. Verifikasi integritas

```bash
sha256sum -c SHA256SUMS
# Jika hanya mengunduh sebagian file:
# sha256sum -c SHA256SUMS --ignore-missing
```

### 3. Install binary, sertifikat mTLS, dan env Agent

```bash
tar -xzf honjo-agent-linux-x86_64-musl.tar.gz
sudo install -m 0755 honjo-agent-linux-x86_64-musl /usr/local/bin/honjo-agent
sudo install -d -m 0700 /etc/honjo

sudo install -m 0644 ca.crt /etc/honjo/ca.crt
sudo install -m 0644 webhost-01.crt /etc/honjo/webhost-01.crt
sudo install -m 0600 webhost-01.key /etc/honjo/webhost-01.key
sudo chown root:root /etc/honjo/webhost-01.key
```

Buat `/etc/honjo/agent.env` (mode `0600`, dapat disalin dari `agent.env.example` hasil ekstrak tarball):

```bash
sudo tee /etc/honjo/agent.env >/dev/null <<'EOF'
HONJO_HUB_URL=https://hub.example.com:8443
HONJO_CA_CERT=/etc/honjo/ca.crt
HONJO_CLIENT_CERT=/etc/honjo/webhost-01.crt
HONJO_CLIENT_KEY=/etc/honjo/webhost-01.key
HONJO_NODE_ID=webhost-01
HONJO_FS_ROOT=/
HONJO_HEARTBEAT_INTERVAL_SECS=30
HONJO_HEALTH_WATCH_INTERVAL_SECS=15
HONJO_INVENTORY_INTERVAL_SECS=1800
HONJO_POLL_INTERVAL_SECS=5
HONJO_MONITORED_SERVICES=lsws,nginx,mariadb
HONJO_HEALTH_ALERT_COOLDOWN_SECS=300
HONJO_INSTALL_DIR=/usr/local/bin
EOF
sudo chmod 0600 /etc/honjo/agent.env
```

> Seluruh nilai default di atas cocok dengan `agent/src/config.rs`. `HONJO_HUB_URL` wajib `https://`, dan `CN`/`SAN` sertifikat klien wajib cocok dengan `HONJO_NODE_ID` (jika tidak Hub mengembalikan `403 node_id_mismatch`). Flag CLI Agent: `--health-check` (probe pasca-restart self-update) dan `--once` (atau `HONJO_RUN_ONCE=true` untuk satu siklus).

### 4. Pasang dan jalankan `systemd` service

```bash
sudo cp honjo-agent.service /etc/systemd/system/honjo-agent.service
# (atau dari repo: sudo cp deploy/honjo-agent.service /etc/systemd/system/honjo-agent.service)
sudo systemctl daemon-reload
sudo systemctl enable --now honjo-agent
```

Unit [deploy/honjo-agent.service](deploy/honjo-agent.service) menjalankan `/usr/local/bin/honjo-agent` dengan hardening (`NoNewPrivileges`, `PrivateTmp`, `ProtectKernelTunables`, `ProtectControlGroups`, `ProtectKernelModules`, `ProtectClock`, `UMask=0077`) serta `Restart=always` dan `StartLimitIntervalSec=0` untuk mendukung rollback self-update.

### 5. Verifikasi pasca-install

```bash
sudo systemctl status honjo-agent --no-pager
sudo journalctl -u honjo-agent -n 50 --no-pager
```

Di Operational Console:
- Tab **Health**: webhost tampil `ONLINE` beserta load, memory, disk, inode, dan chip service.
- Drawer **Services**: klik `Details` / `+N · Details` pada baris webhost untuk mencari/memfilter seluruh service dan tag `Global PHP`.
- Tab **Assets**: webhost muncul beserta jumlah domain, hardware, global PHP, dan daftar service setelah snapshot Tier 3 diterima.

---

## 4. Upgrade & Uninstall Agent

### Upgrade manual

```bash
BASE="https://github.com/willtanoe/honjo/releases/latest/download"
curl -fL -o honjo-agent-linux-x86_64-musl "${BASE}/honjo-agent-linux-x86_64-musl"
curl -fL -o SHA256SUMS "${BASE}/SHA256SUMS"
sha256sum -c SHA256SUMS --ignore-missing

sudo systemctl stop honjo-agent
sudo cp /usr/local/bin/honjo-agent /usr/local/bin/honjo-agent.prev
sudo install -m 0755 honjo-agent-linux-x86_64-musl /usr/local/bin/honjo-agent
sudo systemctl start honjo-agent
sudo systemctl status honjo-agent --no-pager
```

Jika binary baru gagal start/health check, kembalikan `/usr/local/bin/honjo-agent.prev`. Untuk self-update otomatis via Hub canary release (`POST /api/admin/updates/releases`), Agent memverifikasi Ed25519 + SHA-256, menulis `.update-pending.json`, melakukan atomic swap, dan otomatis rollback bila `--health-check` gagal.

### Uninstall bersih

```bash
sudo systemctl disable --now honjo-agent
sudo rm -f /etc/systemd/system/honjo-agent.service
sudo systemctl daemon-reload
sudo rm -f /usr/local/bin/honjo-agent /usr/local/bin/honjo-agent.prev
sudo rm -rf /etc/honjo
```

> Periksa isi `/var/lib/agent-vault/` sebelum menghapus direktori state agar file karantina tenant tidak terhapus tanpa tinjauan.

---

## 5. Maintainer & Release Guide

### 1. Generate keypair Ed25519 dengan aman (di luar repo)

Jangan pernah mencetak private key ke terminal atau menyimpannya di dalam repositori:

```bash
KEY_DIR="$HOME/.honjo-keys"
mkdir -p "$KEY_DIR" && chmod 700 "$KEY_DIR"

# Job signing keypair (ACC ExecutionBundle)
openssl genpkey -algorithm ED25519 -out "$KEY_DIR/job-signing.pem"
chmod 600 "$KEY_DIR/job-signing.pem"
openssl pkey -in "$KEY_DIR/job-signing.pem" -pubout -outform DER | tail -c 32 | base64 > "$KEY_DIR/job-pubkey.b64"

# Release signing keypair (self-update manifest)
openssl genpkey -algorithm ED25519 -out "$KEY_DIR/release-signing.pem"
chmod 600 "$KEY_DIR/release-signing.pem"
openssl pkey -in "$KEY_DIR/release-signing.pem" -pubout -outform DER | tail -c 32 | base64 > "$KEY_DIR/release-pubkey.b64"

# Di macOS, salin ke clipboard tanpa mencetak isi private key:
pbcopy < "$KEY_DIR/job-pubkey.b64"             # tempel ke HONJO_JOB_PUBKEY
pbcopy < "$KEY_DIR/release-pubkey.b64"         # tempel ke HONJO_RELEASE_PUBKEY
pbcopy < "$KEY_DIR/release-signing.pem"        # tempel ke Secret HONJO_RELEASE_PRIVATE_KEY_PEM
```

### 2. GitHub Actions Secrets & Variables

Atur di **Settings → Secrets and variables → Actions**:

| Nama | Tipe | Wajib | Kegunaan |
|---|---|---|---|
| `HONJO_JOB_PUBKEY` | Secret atau Variable | Ya | Raw 32-byte Ed25519 job public key (base64); diinjeksi saat compile release Agent |
| `HONJO_RELEASE_PUBKEY` | Secret atau Variable | Ya | Raw 32-byte Ed25519 release public key (base64); diinjeksi saat compile release Agent |
| `HONJO_RELEASE_PRIVATE_KEY_PEM` | Secret | Tidak | PKCS8 PEM Ed25519 private key yang cocok dengan `HONJO_RELEASE_PUBKEY` untuk membuat `manifest.sig` |

### 3. Checklist pre-release & trigger tag

- [ ] Samakan `version` di [agent/Cargo.toml](agent/Cargo.toml) (saat ini `0.2.0`) dengan tag tanpa awalan `v`.
- [ ] Seluruh check lokal hijau (`hub`: `npm run typecheck`, `npm test`, `prisma validate`, `node --check src/web/app.js`; `agent`: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`).
- [ ] Secrets/Variables di atas sudah dikonfigurasi.
- [ ] [deploy/honjo-agent.service](deploy/honjo-agent.service) dan [deploy/.env.example](deploy/.env.example) mutakhir.

```bash
git checkout main
git pull --ff-only
git tag -a v0.2.0 -m "Release v0.2.0"
git push origin v0.2.0
```

Workflow [.github/workflows/release.yml](.github/workflows/release.yml) akan memvalidasi versi, menjalankan check Hub, membangun binary static `musl` (menerima `statically linked` / `static-pie linked` dan memastikan tidak ada `PT_INTERP` / `DT_NEEDED`), mengemas asset, lalu mempublikasikan GitHub Release.

Alternatif build & tanda tangan lokal (untuk manifest self-update per-node ber-TTL 15 menit):

```bash
rustup target add x86_64-unknown-linux-musl
HONJO_JOB_PUBKEY="<base64>" HONJO_RELEASE_PUBKEY="<base64>" \
  HONJO_RELEASE_PRIVATE_KEY_FILE="$HOME/.honjo-keys/release-signing.pem" \
  HONJO_VERSION=0.2.0 HONJO_NODE_ID=node-01 ./scripts/build-agent-musl.sh
```

---

## 6. Struktur Repositori & Console (5 Tab)

```text
agent/                Pure Rust outbound-only Agent (static musl)
contracts/            JSON Schemas (single source of truth)
deploy/               .env.example & honjo-agent.service (systemd)
docs/                 ARCHITECTURE_SPEC.md & SECURITY_INVARIANTS.md
hub/                  TypeScript Hub (server.ts, admin-server.ts, preview.ts, web/)
scripts/              gen-dev-certs.sh & build-agent-musl.sh
.github/workflows/    release.yml (CI + GitHub Releases)
```

Operational Console (`hub/src/web/`, dark default + light theme):
1. **Health** (default landing) — ringkasan `Online`/`Degraded`/`Offline`/`Open Alerts`, polling `Live · 30s`, Open Alerts strip, tabel webhost, dan slide-over drawer **Services** (`Details`, search, filter `All`/`Down`/`Active`/`Unknown`, tag `Global PHP`, `Inspect in Chat`).
2. **Inbox** — antrean temuan/ACC (`pending_acc`), bukti untrusted, precondition SHA-256, TTL, `Reject` / `ACC & Sign`.
3. **Chat** — terkunci ke `node_id` (webhost-first) dengan fokus domain opsional; maksimal 8 diagnostic read-only per turn.
4. **Laptri** — generator laporan triwulan `.xlsx` 3-sheet (Hub-side read-only) + daftar **Generated Reports**.
5. **Assets** — tabel 1-baris-per-webhost, baseline/diff/auto-fill/export CSV iTop (`Servers`, `Services`, `Domains`, `Delta`, `Full Merged`), dan slide-over drawer 3 bagian (`System & Global PHP`, `Hosted Sites`, `Asset Metadata`).

---

## 7. Verifikasi Lokal

```bash
# Hub
cd hub
npx prisma generate
DATABASE_URL="postgresql://honjo:honjo@localhost:5432/honjo" npx prisma validate
npm run typecheck
npm test
node --check src/web/app.js

# Agent
cd ../agent
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
