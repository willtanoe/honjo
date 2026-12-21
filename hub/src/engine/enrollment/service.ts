import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

export const NODE_ID_PATTERN = /^[a-zA-Z0-9._-]{1,64}$/;
export const MONITORED_SERVICES_PATTERN = /^[a-zA-Z0-9._,-]{0,256}$/;
export const DEFAULT_ENROLLMENT_TTL_MINUTES = 15;
export const MAX_ENROLLMENT_TTL_MINUTES = 1440;
export const DEFAULT_MONITORED_SERVICES = "auto";
export const MAX_CSR_PEM_BYTES = 16 * 1024;

export const ALLOWED_RELEASE_ARTIFACTS: Readonly<Record<string, string>> = {
  "honjo-agent-linux-x86_64-musl": "application/octet-stream",
  "honjo-agent-linux-x86_64-musl.tar.gz": "application/gzip",
  SHA256SUMS: "text/plain; charset=utf-8",
  "manifest.json": "application/json; charset=utf-8",
  "manifest.sig": "text/plain; charset=utf-8",
  "honjo-agent.service": "text/plain; charset=utf-8",
};

export type ReleaseSource = "github" | "hub";
export const DEFAULT_GITHUB_REPO = "willtanoe/honjo";
export const DEFAULT_RELEASE_SOURCE: ReleaseSource = "github";
const GITHUB_REPO_PATTERN = /^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/;
const RELEASE_TAG_PATTERN = /^[a-zA-Z0-9._-]+$/;
const BASE64_PUBKEY_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/;

export interface EnrollmentConfig {
  readonly publicUrl: string;
  readonly agentPublicUrl: string;
  readonly caCertPem?: string;
  readonly caKeyPem?: string;
  readonly releasesDir: string;
  readonly fallbackServicePath?: string;
  readonly releaseSource?: ReleaseSource;
  readonly githubRepo?: string;
  readonly releaseTag?: string;
  readonly releasePubkey?: string;
}

export function isValidNodeId(nodeId: string): boolean {
  return NODE_ID_PATTERN.test(nodeId);
}

export function normalizeMonitoredServices(raw: unknown): string {
  if (raw === undefined || raw === null) {
    return DEFAULT_MONITORED_SERVICES;
  }
  if (typeof raw !== "string") {
    throw new Error("monitored_services must be a comma-separated string");
  }
  const cleaned = raw
    .split(",")
    .map((item) => item.trim().toLowerCase())
    .filter((item) => item.length > 0)
    .join(",");
  if (!MONITORED_SERVICES_PATTERN.test(cleaned)) {
    throw new Error("monitored_services contains invalid characters");
  }
  return cleaned || DEFAULT_MONITORED_SERVICES;
}

export function hashEnrollmentToken(rawToken: string): string {
  return createHash("sha256").update(rawToken, "utf8").digest("hex");
}

export function generateEnrollmentToken(): {
  readonly rawToken: string;
  readonly tokenHash: string;
} {
  const rawToken = randomBytes(32).toString("base64url");
  return { rawToken, tokenHash: hashEnrollmentToken(rawToken) };
}

const UNSAFE_URL_CHARS = /[\u0000-\u0020\u007f'"`$\\;|&<>(){}]/;

export function validatePublicUrl(
  raw: string,
  label: string,
  options?: { readonly allowInsecureHttp?: boolean },
): string {
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (!trimmed || UNSAFE_URL_CHARS.test(trimmed)) {
    throw new Error(`${label} contains invalid or unsafe characters`);
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`${label} must be a valid URL`);
  }
  const allowInsecure =
    options?.allowInsecureHttp ??
    (process.env["NODE_ENV"] !== "production" ||
      process.env["HONJO_ALLOW_INSECURE_HTTP"] === "true");
  if (parsed.protocol !== "https:" && !(allowInsecure && parsed.protocol === "http:")) {
    throw new Error(
      `${label} must use https:// (set HONJO_ALLOW_INSECURE_HTTP=true only for local testing)`,
    );
  }
  if (parsed.username || parsed.password) {
    throw new Error(`${label} must not embed credentials`);
  }
  return trimmed;
}

export function verifyCsrSignature(csrPem: string): boolean {
  if (!isValidCsrPem(csrPem)) {
    return false;
  }
  const dir = mkdtempSync(join(tmpdir(), "honjo-csr-verify-"));
  try {
    const csrPath = join(dir, "node.csr");
    writeFileSync(csrPath, csrPem.trim() + "\n", { mode: 0o600 });
    execFileSync("openssl", ["req", "-in", csrPath, "-noout", "-verify"], {
      stdio: ["ignore", "ignore", "pipe"],
    });
    return true;
  } catch {
    return false;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

export function isValidCsrPem(pem: string): boolean {
  if (pem.length === 0 || Buffer.byteLength(pem, "utf8") > MAX_CSR_PEM_BYTES) {
    return false;
  }
  const trimmed = pem.trim();
  return (
    trimmed.startsWith("-----BEGIN CERTIFICATE REQUEST-----") &&
    trimmed.endsWith("-----END CERTIFICATE REQUEST-----")
  );
}

export const ENROLLMENT_RATE_LIMIT_MAX_ENTRIES = 2048;

export class EnrollmentRateLimiter {
  private readonly hits = new Map<string, { count: number; windowStart: number }>();
  private readonly maxRequests: number;
  private readonly windowMs: number;
  private readonly maxEntries: number;

  public constructor(
    maxRequests = 30,
    windowMs = 60_000,
    maxEntries = ENROLLMENT_RATE_LIMIT_MAX_ENTRIES,
  ) {
    this.maxRequests = maxRequests;
    this.windowMs = windowMs;
    this.maxEntries = maxEntries;
  }

  public get size(): number {
    return this.hits.size;
  }

  public checkAndRecord(ip: string, nowMs: number = Date.now()): boolean {
    const key = ip || "unknown";
    const entry = this.hits.get(key);
    if (!entry || nowMs - entry.windowStart >= this.windowMs) {
      if (!entry && this.hits.size >= this.maxEntries) {
        for (const [k, v] of this.hits) {
          if (nowMs - v.windowStart >= this.windowMs) {
            this.hits.delete(k);
          }
        }
        while (this.hits.size >= this.maxEntries) {
          const oldestKey = this.hits.keys().next().value;
          if (oldestKey === undefined) break;
          this.hits.delete(oldestKey);
        }
      }
      this.hits.set(key, { count: 1, windowStart: nowMs });
      return true;
    }
    if (entry.count >= this.maxRequests) {
      return false;
    }
    entry.count += 1;
    return true;
  }
}

export interface SignCsrInput {
  readonly csrPem: string;
  readonly nodeId: string;
  readonly caCertPem: string;
  readonly caKeyPem: string;
  readonly validityDays?: number;
}

/**
 * Signs a node-generated CSR using the Hub CA while forcefully overriding Subject CN
 * and SAN to the enrollment token's bound node_id. Private keys never leave the node.
 */
export function signEnrollmentCsr(input: SignCsrInput): string {
  if (!isValidNodeId(input.nodeId)) {
    throw new Error("Invalid node_id for CSR signing");
  }
  if (!isValidCsrPem(input.csrPem)) {
    throw new Error("Invalid PEM certificate signing request");
  }
  const validityDays = input.validityDays ?? 365;
  const dir = mkdtempSync(join(tmpdir(), "honjo-enroll-"));
  try {
    const caCertPath = join(dir, "ca.crt");
    const caKeyPath = join(dir, "ca.key");
    const csrPath = join(dir, "node.csr");
    const extPath = join(dir, "node.ext");
    const outPath = join(dir, "node.crt");

    writeFileSync(caCertPath, input.caCertPem, { mode: 0o600 });
    writeFileSync(caKeyPath, input.caKeyPem, { mode: 0o600 });
    writeFileSync(csrPath, input.csrPem.trim() + "\n", { mode: 0o600 });
    writeFileSync(
      extPath,
      [
        "authorityKeyIdentifier = keyid,issuer",
        "subjectKeyIdentifier = hash",
        "basicConstraints = critical, CA:FALSE",
        "keyUsage = critical, digitalSignature, keyEncipherment",
        "extendedKeyUsage = clientAuth",
        `subjectAltName = DNS:${input.nodeId}`,
        "",
      ].join("\n"),
      { mode: 0o600 },
    );

    execFileSync(
      "openssl",
      [
        "x509",
        "-req",
        "-in",
        csrPath,
        "-CA",
        caCertPath,
        "-CAkey",
        caKeyPath,
        "-CAcreateserial",
        "-out",
        outPath,
        "-days",
        String(validityDays),
        "-sha256",
        "-extfile",
        extPath,
        "-subj",
        `/CN=${input.nodeId}`,
      ],
      { stdio: ["ignore", "ignore", "pipe"] },
    );

    return readFileSync(outPath, "utf8");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

export interface ResolvedReleaseArtifact {
  readonly filename: string;
  readonly contentType: string;
  readonly path: string;
}

export function resolveReleaseArtifact(
  filename: string,
  releasesDir: string,
  fallbackServicePath?: string,
): ResolvedReleaseArtifact | { readonly error: "invalid_filename" | "not_found" } {
  if (
    filename.includes("/") ||
    filename.includes("\\") ||
    filename.includes("..") ||
    filename.includes("%")
  ) {
    return { error: "invalid_filename" };
  }
  const contentType = Object.hasOwn(ALLOWED_RELEASE_ARTIFACTS, filename)
    ? ALLOWED_RELEASE_ARTIFACTS[filename]
    : undefined;
  if (!contentType) {
    return { error: "invalid_filename" };
  }
  const base = resolve(releasesDir);
  const candidate = resolve(base, filename);
  if (!candidate.startsWith(base + "/") && candidate !== base) {
    return { error: "invalid_filename" };
  }
  if (existsSync(candidate) && statSync(candidate).isFile()) {
    return { filename, contentType, path: candidate };
  }
  if (
    filename === "honjo-agent.service" &&
    fallbackServicePath &&
    existsSync(fallbackServicePath) &&
    statSync(fallbackServicePath).isFile()
  ) {
    return { filename, contentType, path: fallbackServicePath };
  }
  return { error: "not_found" };
}

function shellSingleQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

export function renderEnrollmentInstallScript(input: {
  readonly publicUrl: string;
  readonly agentPublicUrl: string;
  readonly token: string;
  readonly nodeId: string;
  readonly monitoredServices: string;
  readonly expectedServiceSha256?: string;
  readonly releaseSource?: ReleaseSource;
  readonly githubRepo?: string;
  readonly releaseTag?: string;
  readonly releasePubkey?: string;
}): string {
  if (!isValidNodeId(input.nodeId)) {
    throw new Error("Invalid node_id for install script");
  }
  const safeServices = normalizeMonitoredServices(input.monitoredServices);
  const baseUrl = input.publicUrl.replace(/\/+$/, "");
  const agentUrl = input.agentPublicUrl.replace(/\/+$/, "");
  if (UNSAFE_URL_CHARS.test(baseUrl) || UNSAFE_URL_CHARS.test(agentUrl)) {
    throw new Error("Invalid URL characters for install script");
  }

  const releaseSource: ReleaseSource = input.releaseSource ?? DEFAULT_RELEASE_SOURCE;
  let releaseBaseUrl: string;
  if (releaseSource === "github") {
    const repo = (input.githubRepo ?? DEFAULT_GITHUB_REPO).trim();
    if (!GITHUB_REPO_PATTERN.test(repo)) {
      throw new Error(`Invalid githubRepo for install script: ${repo}`);
    }
    const tag = input.releaseTag?.trim() ?? "";
    if (tag.length > 0 && !RELEASE_TAG_PATTERN.test(tag)) {
      throw new Error(`Invalid releaseTag for install script: ${tag}`);
    }
    releaseBaseUrl = tag.length > 0
      ? `https://github.com/${repo}/releases/download/${tag}`
      : `https://github.com/${repo}/releases/latest/download`;
  } else {
    releaseBaseUrl = `${baseUrl}/enroll/releases`;
  }

  const releasePubkey = input.releasePubkey?.trim() ?? "";
  if (releasePubkey.length > 0 && !BASE64_PUBKEY_PATTERN.test(releasePubkey)) {
    throw new Error("Invalid releasePubkey format for install script");
  }

  const manifestVerifyBlock = releasePubkey.length > 0
    ? `echo "[2/5] Verifying Ed25519 manifest.sig..."
RELEASE_PUBKEY_B64=${shellSingleQuote(releasePubkey)}
curl -fsSL -o "$WORKDIR/manifest.json" "\${RELEASE_BASE_URL}/manifest.json"
curl -fsSL -o "$WORKDIR/manifest.sig" "\${RELEASE_BASE_URL}/manifest.sig"
if ! grep -Eq "(^|[[:space:]])manifest\\.json$" "$WORKDIR/SHA256SUMS"; then
  echo "error: SHA256SUMS does not contain an entry for manifest.json" >&2
  exit 1
fi
(
  PUB_RAW="$WORKDIR/release.pub.raw"
  PUB_DER="$WORKDIR/release.pub.der"
  SIG_BIN="$WORKDIR/manifest.sig.bin"
  printf '%s' "$RELEASE_PUBKEY_B64" | openssl base64 -d -A -out "$PUB_RAW"
  if [ "$(wc -c < "$PUB_RAW" | tr -d '[:space:]')" -ne 32 ]; then
    echo "error: RELEASE_PUBKEY_B64 must decode to 32 raw Ed25519 bytes" >&2
    exit 1
  fi
  printf '\\x30\\x2a\\x30\\x05\\x06\\x03\\x2b\\x65\\x70\\x03\\x21\\x00' > "$PUB_DER"
  cat "$PUB_RAW" >> "$PUB_DER"
  tr -d '\\r\\n[:space:]' < "$WORKDIR/manifest.sig" | openssl base64 -d -A -out "$SIG_BIN"
  openssl pkeyutl -verify -pubin -inkey "$PUB_DER" -keyform DER -rawin -in "$WORKDIR/manifest.json" -sigfile "$SIG_BIN" >/dev/null
)
BIN_SHA="$(sha256sum "$WORKDIR/$BINARY_NAME" | awk '{print $1}')"
MANIFEST_SHA="$(sed -n 's/.*"sha256"[[:space:]]*:[[:space:]]*"\\([0-9a-fA-F]\\{64\\}\\)".*/\\1/p' "$WORKDIR/manifest.json" | head -n1 | tr 'A-F' 'a-f')"
if [ -z "$MANIFEST_SHA" ] || [ "$BIN_SHA" != "$MANIFEST_SHA" ]; then
  echo "error: manifest.json sha256 mismatch (binary=$BIN_SHA manifest=$MANIFEST_SHA)" >&2
  exit 1
fi
SERVICE_SHA="$(sha256sum "$WORKDIR/honjo-agent.service" | awk '{print $1}')"
MANIFEST_SERVICE_SHA="$(sed -n 's/.*"service_sha256"[[:space:]]*:[[:space:]]*"\\([0-9a-fA-F]\\{64\\}\\)".*/\\1/p' "$WORKDIR/manifest.json" | head -n1 | tr 'A-F' 'a-f')"
if [ -z "$MANIFEST_SERVICE_SHA" ] || [ "$SERVICE_SHA" != "$MANIFEST_SERVICE_SHA" ]; then
  echo "error: honjo-agent.service sha256 mismatch against signed manifest.json (unit=$SERVICE_SHA manifest=$MANIFEST_SERVICE_SHA)" >&2
  exit 1
fi`
    : "";

  const EXPECTED_SERVICE_SHA256_BLOCK = input.expectedServiceSha256
    ? `EXPECTED_SERVICE_SHA256=${shellSingleQuote(input.expectedServiceSha256.toLowerCase())}
printf '%s  %s\\n' "$EXPECTED_SERVICE_SHA256" "$WORKDIR/honjo-agent.service" | sha256sum -c -`
    : "";
  return `#!/usr/bin/env bash
set -euo pipefail

NODE_ID=${shellSingleQuote(input.nodeId)}
HUB_PUBLIC_URL=${shellSingleQuote(baseUrl)}
HUB_AGENT_URL=${shellSingleQuote(agentUrl)}
RELEASE_BASE_URL=${shellSingleQuote(releaseBaseUrl)}
ENROLL_TOKEN=${shellSingleQuote(input.token)}
MONITORED_SERVICES=${shellSingleQuote(safeServices)}
BINARY_NAME="honjo-agent-linux-x86_64-musl"

if [ "$(id -u)" -ne 0 ]; then
  echo "error: run this installer as root (sudo bash)" >&2
  exit 1
fi

ARCH="$(uname -m)"
if [ "$ARCH" != "x86_64" ]; then
  echo "error: unsupported architecture '$ARCH' (expected x86_64)" >&2
  exit 1
fi

for cmd in curl openssl sha256sum systemctl install; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "error: required command not found: $cmd" >&2
    exit 1
  fi
done

if ! printf '%s' "$NODE_ID" | grep -Eq '^[a-zA-Z0-9._-]{1,64}$'; then
  echo "error: invalid node_id '$NODE_ID'" >&2
  exit 1
fi

WORKDIR="$(mktemp -d)"
chmod 0700 "$WORKDIR"
cleanup() { rm -rf "$WORKDIR"; }
trap cleanup EXIT

echo "[1/5] Downloading Honjo Agent release artifacts..."
curl -fsSL -o "$WORKDIR/$BINARY_NAME" "\${RELEASE_BASE_URL}/\${BINARY_NAME}"
curl -fsSL -o "$WORKDIR/SHA256SUMS" "\${RELEASE_BASE_URL}/SHA256SUMS"
curl -fsSL -o "$WORKDIR/honjo-agent.service" "\${RELEASE_BASE_URL}/honjo-agent.service"

echo "[2/5] Verifying SHA-256 checksum..."
if ! grep -Eq "(^|[[:space:]])$BINARY_NAME$" "$WORKDIR/SHA256SUMS"; then
  echo "error: SHA256SUMS does not contain an entry for $BINARY_NAME" >&2
  exit 1
fi
if ! grep -Eq "(^|[[:space:]])honjo-agent\\.service$" "$WORKDIR/SHA256SUMS"; then
  echo "error: SHA256SUMS does not contain an entry for honjo-agent.service" >&2
  exit 1
fi
(cd "$WORKDIR" && sha256sum -c SHA256SUMS --ignore-missing)
${EXPECTED_SERVICE_SHA256_BLOCK}
${manifestVerifyBlock}

echo "[3/5] Generating node keypair and CSR locally (private key never leaves this host)..."
install -d -m 0700 /etc/honjo
KEY_PATH="/etc/honjo/\${NODE_ID}.key"
CERT_PATH="/etc/honjo/\${NODE_ID}.crt"
CA_PATH="/etc/honjo/ca.crt"
CSR_PATH="$WORKDIR/\${NODE_ID}.csr"

openssl ecparam -name prime256v1 -genkey -noout -out "$KEY_PATH"
chmod 0600 "$KEY_PATH"
chown root:root "$KEY_PATH"
openssl req -new -key "$KEY_PATH" -subj "/CN=\${NODE_ID}" -out "$CSR_PATH"

echo "[4/5] Exchanging CSR for signed mTLS client certificate..."
CSR_JSON="$(awk 'BEGIN { printf "{\\"csr_pem\\":\\"" } { sub(/\\r$/, ""); printf "%s\\\\n", $0 } END { printf "\\"}" }' "$CSR_PATH")"
RESP_FILE="$WORKDIR/exchange.json"
HTTP_CODE="$(curl -sS -o "$RESP_FILE" -w '%{http_code}' \\
  -X POST -H 'content-type: application/json' \\
  --data "$CSR_JSON" \\
  "\${HUB_PUBLIC_URL}/enroll/\${ENROLL_TOKEN}/exchange")"
if [ "$HTTP_CODE" -ne 200 ]; then
  echo "error: enrollment exchange failed (HTTP $HTTP_CODE):" >&2
  cat "$RESP_FILE" >&2
  exit 1
fi

extract_pem() {
  local field="$1"
  local file="$2"
  local raw
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]], end="")' "$file" "$field"
  elif command -v node >/dev/null 2>&1; then
    node -e 'const fs=require("fs"); process.stdout.write(JSON.parse(fs.readFileSync(process.argv[1],"utf8"))[process.argv[2]]);' "$file" "$field"
  else
    raw="$(sed -n "s/.*\\"$field\\"[[:space:]]*:[[:space:]]*\\"\\([^\\"]*\\)\\".*/\\1/p" "$file")"
    printf '%b' "$raw"
  fi
}

extract_pem agent_cert_pem "$RESP_FILE" > "$CERT_PATH"
extract_pem ca_cert_pem "$RESP_FILE" > "$CA_PATH"
chmod 0644 "$CERT_PATH" "$CA_PATH"

echo "[5/5] Installing Honjo Agent binary and systemd service..."
install -m 0755 "$WORKDIR/$BINARY_NAME" /usr/local/bin/honjo-agent.new
if systemctl is-active --quiet honjo-agent; then
  systemctl stop honjo-agent || true
fi
mv -f /usr/local/bin/honjo-agent.new /usr/local/bin/honjo-agent
cat > /etc/honjo/agent.env <<EOF
HONJO_HUB_URL="\${HUB_AGENT_URL}"
HONJO_CA_CERT=\${CA_PATH}
HONJO_CLIENT_CERT=\${CERT_PATH}
HONJO_CLIENT_KEY=\${KEY_PATH}
HONJO_NODE_ID=\${NODE_ID}
HONJO_FS_ROOT=/
HONJO_HEARTBEAT_INTERVAL_SECS=30
HONJO_HEALTH_WATCH_INTERVAL_SECS=15
HONJO_INVENTORY_INTERVAL_SECS=1800
HONJO_POLL_INTERVAL_SECS=5
HONJO_MONITORED_SERVICES=\${MONITORED_SERVICES}
HONJO_HEALTH_ALERT_COOLDOWN_SECS=300
HONJO_INSTALL_DIR=/usr/local/bin
EOF
chmod 0600 /etc/honjo/agent.env

install -m 0644 "$WORKDIR/honjo-agent.service" /etc/systemd/system/honjo-agent.service
if id -u honjo-agent >/dev/null 2>&1 && getent group lsadm >/dev/null 2>&1; then
  usermod -aG lsadm honjo-agent || true
fi
systemctl daemon-reload
systemctl enable --now honjo-agent
echo "Honjo Agent enrolled and started for node '\${NODE_ID}'."
`;
}
