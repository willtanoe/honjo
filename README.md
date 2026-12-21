# Honjo: Zero-Trust Control Plane untuk Shared Hosting

Honjo memantau, menginvestigasi, dan menjalankan remediasi dengan persetujuan manusia pada server shared hosting. Setiap node mewakili satu webhost yang bisa menaungi puluhan domain sekaligus, dengan runtime PHP global seperti `lsphp83`, `lsphp74`, atau `php-fpm`.

Agent ditulis dengan Rust dan hanya membuka koneksi keluar mTLS (TLS 1.3) ke Hub tanpa membuka port masuk sama sekali. Hub mengambil identitas `node_id` langsung dari `CN` dan `SAN` sertifikat klien, jadi body request tidak bisa memalsukan identitas server. Pemantauan berjalan dalam tiga interval: heartbeat ringan tiap 30 detik (`NodeHealthState`), pemantauan event lokal tiap 15 detik (`HealthAlert`, terpisah dari antrean ACC), dan snapshot inventaris tiap 30 menit (`TelemetrySnapshot` untuk Assets, iTop, dan Laptri).

Baik collector maupun LLM bersifat read-only. Setiap rencana perubahan harus lolos `PolicyEngine`, lalu disetujui operator melalui ACC & Sign yang menandatangani `ExecutionBundle` memakai Ed25519, batas waktu TTL, dan `precondition_digest` SHA-256. Di sisi pelaporan, Hub menyediakan sinkronisasi baseline/diff/export CSV iTop dengan proteksi formula injection serta generator laporan triwulan Laptri dalam format `.xlsx` tiga sheet.

Dokumentasi teknis lengkap:
- [docs/ARCHITECTURE_SPEC.md](docs/ARCHITECTURE_SPEC.md): endpoint, allowlist, state machine, dan model data.
- [docs/SECURITY_INVARIANTS.md](docs/SECURITY_INVARIANTS.md): aturan keamanan yang tidak boleh dilanggar.
- [DESIGN.md](DESIGN.md): token desain dan tata letak console tujuh tab (mode gelap dan terang).
- [AGENTS.md](AGENTS.md): aturan rekayasa dan keamanan di repositori ini.

---

## 1. Coba Lokal (Tanpa PostgreSQL dan Sertifikat)

Mode preview menjalankan seluruh Operational Console memakai data contoh (`webhost-01` sampai `webhost-03` dengan status `ONLINE`, `DEGRADED`, dan `OFFLINE`, antrean ACC, diff baseline iTop, serta contoh laporan Laptri):

```bash
cd hub
npm install
npm run preview
```

Buka `http://127.0.0.1:3000` dan masuk dengan username `admin` serta password `dev-preview` (atau nilai `HONJO_ADMIN_PASSWORD` / `HONJO_ADMIN_TOKEN` bila Anda menimpanya). Token Bearer `dev-preview` juga dapat dipakai untuk memanggil API secara langsung.

Untuk menyesuaikan mode preview, Anda dapat mengatur `HONJO_PREVIEW_PORT` (default `3000`), `HONJO_ADMIN_USER`, `HONJO_ADMIN_PASSWORD`, `HONJO_ADMIN_TOKEN`, dan `HONJO_LLM_API_KEY`. Jika `HONJO_LLM_API_KEY` kosong, mode preview memakai fallback deterministik.

---

## 2. Deploy Hub di Linux x64

Hub memisahkan dua server agar jalur Agent dan jalur operator tidak bercampur. Server mTLS (`createAgentMtlsServer`) hanya melayani `/api/agent/*` dengan TLS 1.3 dan sertifikat klien. Server Admin (`createAdminServer`) melayani `/api/admin/*`, endpoint enrollment satu baris (`/enroll/*`), sekaligus antarmuka web di `/`, `/styles.css`, dan `/app.js`.

Entrypoint produksi berada di `hub/src/main.ts` dan dikompilasi ke `hub/dist/main.js` lewat `npm run build`.

Kebutuhan sistem: Node.js 22+, PostgreSQL 14+, dan `openssl`.

### Clone dan pasang dependency

```bash
git clone https://github.com/willtanoe/honjo.git
cd honjo/hub
npm ci
```

### Siapkan file environment

```bash
sudo install -d -m 0700 /etc/honjo
sudo cp ../deploy/.env.example /etc/honjo/hub.env
sudo chmod 0600 /etc/honjo/hub.env
```

Isi variabel sesuai template di [deploy/.env.example](deploy/.env.example):

| Kelompok | Variabel | Default atau catatan |
|---|---|---|
| Database | `DATABASE_URL` | Wajib untuk `PrismaAgentRepository` default |
| Admin auth | `HONJO_ADMIN_TOKEN` | Wajib, minimal 16 karakter; juga menjadi fallback password login |
| | `HONJO_ADMIN_USER` | Default `admin` |
| | `HONJO_ADMIN_PASSWORD` | Opsional; fallback ke `HONJO_ADMIN_TOKEN` |
| mTLS server dan CA | `HONJO_AGENT_HOST`, `HONJO_AGENT_PORT` | Default `0.0.0.0` dan `8443` |
| | `HONJO_ADMIN_HOST`, `HONJO_ADMIN_PORT` | Default `127.0.0.1` dan `8080` |
| | `HONJO_HUB_TLS_CERT_PATH` | `/etc/honjo/tls/hub.crt` |
| | `HONJO_HUB_TLS_KEY_PATH` | `/etc/honjo/tls/hub.key` |
| | `HONJO_AGENT_CA_CERT_PATH` | `/etc/honjo/tls/ca.crt` |
| Enrollment dan mirror | `HONJO_PUBLIC_URL` | URL publik Admin dan endpoint `/enroll/*` (misal `https://honjo.example.com`) |
| | `HONJO_AGENT_PUBLIC_URL` | URL mTLS Agent yang ditulis ke `agent.env` (misal `https://honjo.example.com:8443`) |
| | `HONJO_CA_KEY` | Path private key CA Hub untuk menandatangani CSR node baru |
| | `HONJO_RELEASE_SOURCE` | Default `github` (node mengunduh binary/unit/checksums langsung dari GitHub Releases). Set `hub` untuk fallback mirror lokal di `HONJO_RELEASES_DIR` |
| | `HONJO_AGENT_RELEASE_TAG` | Tag rilis GitHub yang dipin (opsional; kosong = `releases/latest/download`) |
| | `HONJO_RELEASES_DIR` | Default `./storage/releases` (mirror lokal saat `HONJO_RELEASE_SOURCE=hub`) |
| | `HONJO_GITHUB_REPO`, `HONJO_GITHUB_TOKEN`, `HONJO_RELEASE_PUBKEY` | Repo/token sync GitHub Releases (default `willtanoe/honjo`) dan public key Ed25519 raw base64 untuk verifikasi `manifest.sig` |
| Ed25519 signing | `HONJO_JOB_SIGNING_PRIVATE_KEY_PEM`, `HONJO_JOB_SIGNING_PUBLIC_KEY_PEM` | Simpan persisten di secret manager; jangan buat ulang tiap restart |
| | `HONJO_RELEASE_SIGNING_PRIVATE_KEY_PEM`, `HONJO_RELEASE_SIGNING_PUBLIC_KEY_PEM` | Opsional bila memakai self-update lewat Hub |
| Health dan laporan | `HONJO_OFFLINE_THRESHOLD_SECS` | Default `180` |
| | `HONJO_REPORT_STORAGE_DIR` | Default `storage/reports` (relatif ke root repo) |
| LLM API (opsional) | `HONJO_LLM_API_KEY` | Opsi A (`DirectHttpLlmClient`, OpenAI-compatible) |
| | `HONJO_LLM_BASE_URL` | Default `https://api.openai.com/v1` |
| | `HONJO_LLM_MODEL` | Default `gpt-4.1-mini` |
| | `IBM_API_KEY`, `IBM_PROJECT_ID` | Opsi B (`WatsonxLlmClient`, IBM watsonx.ai; aktif bila `HONJO_LLM_API_KEY` kosong) |
| | `IBM_BASE_URL`, `IBM_MODEL_ID` | Default `https://us-south.ml.cloud.ibm.com` dan `ibm/granite-3-8b-instruct` |
| | `IBM_REASONING_EFFORT` | Opsional untuk model `gpt-oss` (mis. `openai/gpt-oss-120b`; default `low`) |
| Diagnostik Chat | `HONJO_DIAGNOSTIC_WAIT_MS` | Waktu tunggu hasil tool diagnostik sebelum kembali ke UI (default `15000` ms) |
| | `HONJO_CHAT_MAX_TOOL_CALLS` | Batas maksimum tool call per turn di Chat (default `20`, rentang `1..40`) |

### Sinkronisasi schema Prisma

```bash
export DATABASE_URL="postgresql://honjo:STRONG_PASSWORD@localhost:5432/honjo?schema=public"
npx prisma validate
npx prisma generate
npx prisma db push
```

Repo ini belum menyertakan folder `hub/prisma/migrations/`, jadi pakai `npx prisma db push` untuk menyiapkan tabel awal. Bila nanti Anda membuat migrasi sendiri, gunakan `npx prisma migrate deploy` di server produksi.

### Siapkan sertifikat mTLS

Untuk kebutuhan pengujian lokal, jalankan skrip pembuat sertifikat dev:

```bash
cd ..
./scripts/gen-dev-certs.sh                 # menyimpan hasil ke .dev-certs/
./scripts/gen-dev-certs.sh .dev-certs webhost-02
```

Untuk produksi, gunakan PKI internal Anda. Sertifikat server Hub harus ditandatangani CA pada `HONJO_AGENT_CA_CERT_PATH` dengan SAN sesuai hostname atau IP tujuan Agent. Sertifikat klien tiap webhost wajib memiliki `CN=<node_id>` dan `SAN=DNS:<node_id>` yang sama persis dengan `HONJO_NODE_ID`. Simpan seluruh private key dengan izin `0600` di dalam direktori `0700`.

### Build, siapkan release mirror, dan jalankan Hub

Build Hub dan salin artifact rilis Agent ke `HONJO_RELEASES_DIR` agar endpoint enrollment bisa menyajikan binary langsung ke node baru:

```bash
cd /opt/honjo/hub
npm ci
npm run build

mkdir -p storage/releases
# Opsi A (repo private atau operator laptop):
gh release download --repo willtanoe/honjo --dir ./storage/releases
# Opsi B (repo public):
# BASE="https://github.com/willtanoe/honjo/releases/latest/download"
# curl -fL -o storage/releases/honjo-agent-linux-x86_64-musl "${BASE}/honjo-agent-linux-x86_64-musl"
# curl -fL -o storage/releases/SHA256SUMS "${BASE}/SHA256SUMS"
```

Jalankan langsung untuk verifikasi:

```bash
set -a && source /etc/honjo/hub.env && set +a
npm start
```

Untuk produksi, pasang unit systemd [deploy/honjo-hub.service](deploy/honjo-hub.service):

```bash
sudo cp /opt/honjo/deploy/honjo-hub.service /etc/systemd/system/honjo-hub.service
sudo systemctl daemon-reload
sudo systemctl enable --now honjo-hub
sudo systemctl status honjo-hub --no-pager
```

Buka port `8443/tcp` (jalur Agent mTLS) hanya dari IP atau jaringan webhost. Biarkan server Admin terikat ke `127.0.0.1:8080` (atau interface privat) di belakang reverse proxy HTTPS seperti Nginx atau Caddy.

---

## 3. Pasang Agent di Webhost Linux x64

### Cara utama: One-Line Enrollment dari Web UI

1. Buka Operational Console, lalu masuk ke tab Health atau Assets.
2. Klik `+ Add Webhost` untuk membuka drawer enrollment.
3. Jika bagian Agent Binary Mirror masih kosong, klik `Sync Latest Release` (atau jalankan `npm run sync-release` di folder `hub/`). Hub akan mengunduh binary dari GitHub Releases dan memverifikasi SHA-256 sebelum menyimpannya ke `HONJO_RELEASES_DIR`.
4. Isi `Node ID` (misal `webhost-04`), daftar `Monitored Services` (opsional, default `auto`), dan pilih `Token TTL` (`15 minutes` atau `1 hour`).
5. Klik `Generate Install Command`, salin perintahnya, lalu jalankan di server target:

```bash
curl -fsSL https://honjo.example.com/enroll/<TOKEN>/install.sh | sudo bash
```

Skrip tersebut mengecek arsitektur `x86_64`, mengunduh binary static `musl` beserta `SHA256SUMS` dan `honjo-agent.service` dari Hub, memverifikasi checksum SHA-256, membuat private key lokal di `/etc/honjo/<node_id>.key` (`0600`), mengirim hanya CSR ke Hub untuk ditandatangani dengan `CN=<node_id>`, menulis `/etc/honjo/agent.env` (`0600`), dan mengaktifkan layanan `honjo-agent`. Private key node tidak pernah dikirim ke Hub, dan token otomatis hangus setelah satu kali penukaran CSR.

### Cara sekunder: Instalasi manual atau air-gapped

Pastikan server memakai arsitektur `x86_64`:

```bash
uname -m   # harus keluar x86_64
```

Binary Agent dikompilasi static dengan target `x86_64-unknown-linux-musl`, sehingga bisa berjalan di Debian, Ubuntu, AlmaLinux, Rocky, maupun CloudLinux tanpa masalah versi `glibc`.

Setiap rilis di `https://github.com/willtanoe/honjo/releases/latest` memuat lima file:
- `honjo-agent-linux-x86_64-musl`: binary static standalone.
- `honjo-agent-linux-x86_64-musl.tar.gz`: paket berisi binary, `honjo-agent.service`, dan `agent.env.example`.
- `manifest.json`: metadata rilis (`version`, `target`, `filename`, `sha256`).
- `manifest.sig`: tanda tangan Ed25519 atas `manifest.json` (muncul bila secret private key diset).
- `SHA256SUMS`: daftar checksum SHA-256 untuk semua asset.

### Unduh file rilis

Jika repositori bersifat public, unduh langsung dari server dengan `curl`:

```bash
BASE="https://github.com/willtanoe/honjo/releases/latest/download"
curl -fL -o honjo-agent-linux-x86_64-musl "${BASE}/honjo-agent-linux-x86_64-musl"
curl -fL -o honjo-agent-linux-x86_64-musl.tar.gz "${BASE}/honjo-agent-linux-x86_64-musl.tar.gz"
curl -fL -o manifest.json "${BASE}/manifest.json"
curl -fL -o SHA256SUMS "${BASE}/SHA256SUMS"
curl -fL -o manifest.sig "${BASE}/manifest.sig" || echo "manifest.sig tidak tersedia (opsional)"
```

Jika repositori bersifat private, unduh dari laptop operator lalu kirim lewat `scp` agar server hosting tidak perlu menyimpan token GitHub:

```bash
gh release download --repo willtanoe/honjo --dir ./honjo-release
scp ./honjo-release/* root@webhost-01:/tmp/honjo-release/
```

### Cek checksum

```bash
sha256sum -c SHA256SUMS
# Jika hanya mengunduh sebagian file:
# sha256sum -c SHA256SUMS --ignore-missing
```

### Pasang binary, sertifikat, dan konfigurasi

```bash
tar -xzf honjo-agent-linux-x86_64-musl.tar.gz
sudo install -m 0755 honjo-agent-linux-x86_64-musl /usr/local/bin/honjo-agent
sudo install -d -m 0700 /etc/honjo

sudo install -m 0644 ca.crt /etc/honjo/ca.crt
sudo install -m 0644 webhost-01.crt /etc/honjo/webhost-01.crt
sudo install -m 0600 webhost-01.key /etc/honjo/webhost-01.key
sudo chown root:root /etc/honjo/webhost-01.key
```

Buat `/etc/honjo/agent.env` dengan izin `0600` (atau salin dari `agent.env.example` di dalam tarball):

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
HONJO_MONITORED_SERVICES=auto
HONJO_HEALTH_ALERT_COOLDOWN_SECS=300
HONJO_INSTALL_DIR=/usr/local/bin
EOF
sudo chmod 0600 /etc/honjo/agent.env
```

Nilai default di atas sesuai dengan `agent/src/config.rs`. `HONJO_HUB_URL` wajib memakai `https://`, dan `CN`/`SAN` sertifikat klien harus cocok dengan `HONJO_NODE_ID` (bila berbeda, Hub menolak request dengan `403 node_id_mismatch`). Agent mendukung flag `--health-check` untuk probe pasca-restart self-update dan `--once` (atau `HONJO_RUN_ONCE=true`) untuk satu siklus jalan.

### Aktifkan layanan systemd

```bash
sudo cp honjo-agent.service /etc/systemd/system/honjo-agent.service
# atau langsung dari repositori:
# sudo cp deploy/honjo-agent.service /etc/systemd/system/honjo-agent.service
sudo systemctl daemon-reload
sudo systemctl enable --now honjo-agent
```

Unit [deploy/honjo-agent.service](deploy/honjo-agent.service) menjalankan `/usr/local/bin/honjo-agent` dengan hardening (`NoNewPrivileges`, `PrivateTmp`, `ProtectKernelTunables`, `ProtectControlGroups`, `ProtectKernelModules`, `ProtectClock`, `UMask=0077`). `Restart=always` dan `StartLimitIntervalSec=0` diaktifkan supaya mekanisme swap dan rollback self-update tidak terhenti oleh rate limiter systemd.

### Verifikasi di server dan console

```bash
sudo systemctl status honjo-agent --no-pager
sudo journalctl -u honjo-agent -n 50 --no-pager
```

Setelah Agent tersambung, cek tiga area di Operational Console. Di tab Health, webhost tampil `ONLINE` lengkap dengan load, memory, disk, inode, dan chip service. Klik `Details` (atau `+N · Details`) pada baris webhost untuk membuka drawer Services yang menampilkan seluruh service beserta filter dan label `Global PHP`. Di tab Assets, data domain, hardware, PHP global, dan daftar service muncul begitu snapshot Tier 3 diterima.

---

## 4. Upgrade dan Uninstall Agent

Untuk upgrade manual dari rilis terbaru, simpan salinan binary lama sebagai cadangan sebelum menggantinya:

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

Jika binary baru gagal berjalan, kembalikan `/usr/local/bin/honjo-agent.prev` lalu start ulang service. Dari tab **Health**, tombol **`Update`** (per node) dan **`Update All`** memeriksa GitHub Releases secara **on-demand** saat diklik (tanpa polling pasif GitHub API ketika halaman dimuat). Jika ada rilis lebih baru, Hub mengunduh & memverifikasi artefak lalu menampilkan `Queued vX.Y.Z`; jika node sudah memakai versi terbaru, tombol menampilkan `This is latest`. Saat self-update berjalan, Agent memverifikasi tanda tangan Ed25519 dan SHA-256, menulis `.update-pending.json`, menukar binary secara atomik, dan otomatis rollback bila `--health-check` gagal.

Untuk menghapus Agent dari server:

```bash
sudo systemctl disable --now honjo-agent
sudo rm -f /etc/systemd/system/honjo-agent.service
sudo systemctl daemon-reload
sudo rm -f /usr/local/bin/honjo-agent /usr/local/bin/honjo-agent.prev
sudo rm -rf /etc/honjo
```

Sebelum menghapus direktori state, periksa isi `/var/lib/agent-vault/` agar file karantina tenant tidak ikut terhapus tanpa peninjauan.

---

## 5. Panduan Maintainer dan Rilis

### Buat keypair Ed25519 di luar repositori

Simpan keypair di direktori dengan izin `0700`, dan jangan mencetak isi private key ke layar terminal:

```bash
KEY_DIR="$HOME/.honjo-keys"
mkdir -p "$KEY_DIR" && chmod 700 "$KEY_DIR"

# Keypair penandatanganan job (ACC ExecutionBundle)
openssl genpkey -algorithm ED25519 -out "$KEY_DIR/job-signing.pem"
chmod 600 "$KEY_DIR/job-signing.pem"
openssl pkey -in "$KEY_DIR/job-signing.pem" -pubout -outform DER | tail -c 32 | base64 > "$KEY_DIR/job-pubkey.b64"

# Keypair penandatanganan rilis (self-update manifest)
openssl genpkey -algorithm ED25519 -out "$KEY_DIR/release-signing.pem"
chmod 600 "$KEY_DIR/release-signing.pem"
openssl pkey -in "$KEY_DIR/release-signing.pem" -pubout -outform DER | tail -c 32 | base64 > "$KEY_DIR/release-pubkey.b64"

# Di macOS, salin ke clipboard tanpa menampilkan isi file:
pbcopy < "$KEY_DIR/job-pubkey.b64"          # isi ke HONJO_JOB_PUBKEY
pbcopy < "$KEY_DIR/release-pubkey.b64"      # isi ke HONJO_RELEASE_PUBKEY
pbcopy < "$KEY_DIR/release-signing.pem"     # isi ke Secret HONJO_RELEASE_PRIVATE_KEY_PEM
```

### GitHub Actions Secrets dan Variables

Tambahkan di Settings, lalu Secrets and variables, lalu Actions:

| Nama | Tipe | Wajib | Kegunaan |
|---|---|---|---|
| `HONJO_JOB_PUBKEY` | Secret atau Variable | Ya | Raw 32-byte Ed25519 job public key (base64); ditanam saat compile release Agent |
| `HONJO_RELEASE_PUBKEY` | Secret atau Variable | Ya | Raw 32-byte Ed25519 release public key (base64); ditanam saat compile release Agent |
| `HONJO_RELEASE_PRIVATE_KEY_PEM` | Secret | Tidak | PKCS8 PEM Ed25519 private key yang cocok dengan `HONJO_RELEASE_PUBKEY` untuk membuat `manifest.sig` |

### Checklist dan trigger rilis

Sebelum membuat tag, pastikan `version` di [agent/Cargo.toml](agent/Cargo.toml) (saat ini `0.2.12`) sama dengan nomor tag tanpa awalan `v`. Jalankan seluruh pengecekan lokal (Hub dan Agent), pastikan Secrets/Variables di atas sudah terisi, dan cek bahwa [deploy/honjo-agent.service](deploy/honjo-agent.service) serta [deploy/.env.example](deploy/.env.example) masih sesuai.

```bash
git checkout main
git pull --ff-only
git tag -a v0.2.12 -m "Release v0.2.12"
git push origin v0.2.12
```

Push tag tersebut menjalankan [.github/workflows/release.yml](.github/workflows/release.yml), yang memvalidasi versi, menguji Hub, membangun binary static `musl` (menerima `statically linked` maupun `static-pie linked` dan menolak `PT_INTERP` / `DT_NEEDED`), mengemas asset, lalu menerbitkan GitHub Release.

Jika perlu membangun dan menandatangani manifest self-update per-node secara lokal (dengan TTL 15 menit):

```bash
rustup target add x86_64-unknown-linux-musl
HONJO_JOB_PUBKEY="<base64>" HONJO_RELEASE_PUBKEY="<base64>" \
  HONJO_RELEASE_PRIVATE_KEY_FILE="$HOME/.honjo-keys/release-signing.pem" \
  HONJO_VERSION=0.2.12 HONJO_NODE_ID=node-01 ./scripts/build-agent-musl.sh
```

---

## 6. Struktur Repo dan Navigasi Console

```text
agent/                Agent Rust outbound-only (static musl)
contracts/            JSON Schema sebagai sumber kebenaran tunggal
deploy/               .env.example dan honjo-agent.service (systemd)
docs/                 ARCHITECTURE_SPEC.md dan SECURITY_INVARIANTS.md
hub/                  Hub TypeScript (server.ts, admin-server.ts, preview.ts, web/)
scripts/              gen-dev-certs.sh dan build-agent-musl.sh
.github/workflows/    release.yml (CI dan GitHub Releases)
```

Operational Console di `hub/src/web/` menyediakan tujuh tab dengan tema gelap (default) dan terang, RBAC multi-user (`admin`, `operator`, `viewer`), fallback clipboard untuk origin HTTP non-HTTPS, serta sinkronisasi hash URL (`#/health`, `#/inbox`, `#/chat`, `#/chat/<id>`, `#/laptri`, `#/assets`, `#/website`, `#/users`):

1. **Health** (halaman utama): ringkasan status armada (`Online`, `Degraded`, `Offline`, `Open Alerts`), polling `Live · 30s` (naik otomatis ke `Updating · 2s` saat rollout berjalan), kolom `INODE` dengan subteks `Used / Total`, tooltip angka pasti + mountpoint, dan threshold warna (`>= 75%` amber, `>= 90%` merah), tombol **`Update`** / **`Update All`** on-demand dengan progress bar bertahap (`queued` → `downloading` → `verifying` → `restarting` → `completed`), serta drawer **Inspect / Services** yang memuat kartu ringkasan `Storage · /` (disk + inode), pengenalan `lsws`/`lshttpd`, filter `All`/`Down`/`Active`/`Unknown`, tag `Global PHP`, dan tombol `Inspect in Chat`.
2. **Inbox**: layout full-bleed split-pane berisi antrean temuan `pending_acc`, bukti untrusted, precondition SHA-256, TTL, serta tombol `Reject` dan `ACC & Sign`.
3. **Chat**: layout full-bleed split-pane yang seragam dengan `Inbox` (sidebar kiri riwayat percakapan + `+ New Chat`, satu baris toolbar scope ringkas dengan dropdown webhost/domain lebar, tombol `Lock Webhost`/`Unlock`, `docroot` tooltip, dan counter `used/max calls` dengan default `20` per turn lewat `HONJO_CHAT_MAX_TOOL_CALLS`). Output tool diagnostik dirangkum ke dalam collapsible `<details>` (tanpa bubble `TOOL RESULT` JSON mentah). Untuk role `viewer`, opsi `All sites (webhost-wide)` disembunyikan, domain pertama otomatis dipilih, dan akses tool dikunci ke direktori situs yang diizinkan (`list_site_files`, `read_site_file`, `search_site_files`, `inspect_site_config`, `tail_site_logs`).
4. **Laptri**: pembuatan laporan triwulan `.xlsx` tiga sheet di sisi Hub (read-only) beserta daftar Generated Reports.
5. **Assets**: tabel satu baris per webhost dengan kolom `STACK & PHP` 2 baris (Baris 1: service inti `LSWS`/`Nginx`/`MariaDB` dengan dukungan alias `lshttpd`; Baris 2: chip versi PHP ringkas `7.4`–`8.5` beserta jumlah situs aktif, warna amber untuk versi EOL `< 8.1`, dapat diklik untuk memfilter tab `Website`), fallback specs/service dari heartbeat, rasio site `live`, upload baseline/diff/auto-fill/export CSV iTop (`Servers`, `Services`, `Domains`, `Delta`, `Full Merged`), dan slide-over drawer tiga bagian (`System & Global PHP`, `Hosted Sites`, `Asset Metadata`).
6. **Website**: inventaris seluruh domain lintas webhost (`GET /api/admin/websites`) dengan deteksi visibilitas DNS & HTTP (`Public`, `Public · Auth`, `Internal`, `Unpointed`, `Error`, cache 10 menit, concurrency limit `8`, `?refresh=1` via tombol **`Refresh`**, isolasi error per-domain), filter pill visibilitas (`All`, `Public`, `Internal`, `Unpointed`, `Error`), dropdown webhost & versi PHP, pencarian instan, status SSL, dan tombol **`Diagnose`** yang membuka `#/chat` dengan scope terkunci.
7. **Users** (khusus `admin`): manajemen akun multi-user dengan hashing password `scrypt`, role `admin` / `operator` / `viewer`, serta pengaturan scope `All Webhosts / All Websites` atau `allowed_nodes` / `allowed_domains`. Role `viewer` otomatis diarahkan ke `#/website` atau `#/chat` tanpa polling endpoint admin-only maupun banner `403`.

---

## 7. Verifikasi Lokal

```bash
# Hub
cd hub
npx prisma generate
DATABASE_URL="postgresql://honjo:honjo@localhost:5432/honjo" npx prisma validate
npm run typecheck
HONJO_DIAGNOSTIC_WAIT_MS=0 npm test
node --check src/web/app.js

# Agent
cd ../agent
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
