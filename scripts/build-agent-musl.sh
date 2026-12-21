#!/usr/bin/env bash
# Build the static Linux x86_64 musl Honjo Agent and emit a signed self-update manifest.
#
# Required environment:
#   HONJO_JOB_PUBKEY              raw 32-byte Ed25519 public key, base64 (injected at compile time)
#   HONJO_RELEASE_PUBKEY          raw 32-byte Ed25519 public key, base64 (injected at compile time)
#   HONJO_RELEASE_PRIVATE_KEY_FILE  path to PKCS8 PEM Ed25519 private key matching HONJO_RELEASE_PUBKEY
#
# Optional environment:
#   HONJO_VERSION    release version (default: agent/Cargo.toml version)
#   HONJO_NODE_ID    canary node id embedded in the manifest (default: node-01; override per canary)
#   HONJO_ISSUED_AT  RFC3339 UTC timestamp (default: now)
#   HONJO_EXPIRES_AT RFC3339 UTC timestamp (default: issued_at + 15 minutes)
#   HONJO_DIST_DIR   output directory (default: dist)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="x86_64-unknown-linux-musl"
VERSION="${HONJO_VERSION:-$(sed -n 's/^version = "\(.*\)"/\1/p' "$REPO_ROOT/agent/Cargo.toml" | head -n1)}"
NODE_ID="${HONJO_NODE_ID:-node-01}"
DIST_DIR="${HONJO_DIST_DIR:-$REPO_ROOT/dist}"
ARTIFACT_NAME="honjo-agent-${VERSION}"
ARTIFACT_PATH="$DIST_DIR/$ARTIFACT_NAME"
MANIFEST_PATH="$DIST_DIR/manifest-${VERSION}-${NODE_ID}.json"

if [[ -z "${HONJO_JOB_PUBKEY:-}" || -z "${HONJO_RELEASE_PUBKEY:-}" ]]; then
  echo "error: HONJO_JOB_PUBKEY and HONJO_RELEASE_PUBKEY are required for release builds" >&2
  exit 1
fi
if [[ -z "${HONJO_RELEASE_PRIVATE_KEY_FILE:-}" ]]; then
  echo "error: HONJO_RELEASE_PRIVATE_KEY_FILE is required to sign the manifest" >&2
  exit 1
fi
if [[ ! -f "$HONJO_RELEASE_PRIVATE_KEY_FILE" ]]; then
  echo "error: release private key file not found: $HONJO_RELEASE_PRIVATE_KEY_FILE" >&2
  exit 1
fi
if ! command -v node >/dev/null 2>&1; then
  echo "error: node is required for SHA-256, manifest canonicalization, and Ed25519 signing" >&2
  exit 1
fi
if command -v rustup >/dev/null 2>&1; then
  if ! rustup target list --installed | grep -qx "$TARGET"; then
    echo "error: Rust target $TARGET is not installed; run: rustup target add $TARGET" >&2
    exit 1
  fi
fi

cd "$REPO_ROOT/agent"
HONJO_JOB_PUBKEY="$HONJO_JOB_PUBKEY" \
HONJO_RELEASE_PUBKEY="$HONJO_RELEASE_PUBKEY" \
  cargo build --release --locked --target "$TARGET"

BUILT_BINARY="$REPO_ROOT/agent/target/$TARGET/release/honjo-agent"
if [[ ! -f "$BUILT_BINARY" ]]; then
  echo "error: expected release binary missing: $BUILT_BINARY" >&2
  exit 1
fi
FILE_INFO="$(file "$BUILT_BINARY")"
if ! printf '%s\n' "$FILE_INFO" | grep -Eq "statically linked|static-pie linked"; then
  echo "error: build is not a static musl binary: $BUILT_BINARY" >&2
  echo "$FILE_INFO" >&2
  exit 1
fi
if command -v readelf >/dev/null 2>&1; then
  if readelf -l "$BUILT_BINARY" | grep -qw "INTERP"; then
    echo "error: build unexpectedly contains a dynamic interpreter (PT_INTERP): $BUILT_BINARY" >&2
    readelf -l "$BUILT_BINARY" >&2
    exit 1
  fi
  if readelf -d "$BUILT_BINARY" | grep -q "(NEEDED)"; then
    echo "error: build unexpectedly links dynamic shared libraries (DT_NEEDED): $BUILT_BINARY" >&2
    readelf -d "$BUILT_BINARY" >&2
    exit 1
  fi
fi

mkdir -p "$DIST_DIR"
install -m 0755 "$BUILT_BINARY" "$ARTIFACT_PATH"

HONJO_VERSION="$VERSION" \
HONJO_NODE_ID="$NODE_ID" \
HONJO_RELEASE_PUBKEY="$HONJO_RELEASE_PUBKEY" \
HONJO_RELEASE_PRIVATE_KEY_FILE="$HONJO_RELEASE_PRIVATE_KEY_FILE" \
HONJO_ARTIFACT_PATH="$ARTIFACT_PATH" \
HONJO_MANIFEST_PATH="$MANIFEST_PATH" \
node <<'NODE'
const fs = require("node:fs");
const crypto = require("node:crypto");

const version = process.env.HONJO_VERSION;
const nodeId = process.env.HONJO_NODE_ID;
const artifactPath = process.env.HONJO_ARTIFACT_PATH;
const manifestPath = process.env.HONJO_MANIFEST_PATH;
const privateKeyFile = process.env.HONJO_RELEASE_PRIVATE_KEY_FILE;
const expectedReleasePubKey = process.env.HONJO_RELEASE_PUBKEY;

const artifact = fs.readFileSync(artifactPath);
const sha256 = crypto.createHash("sha256").update(artifact).digest("hex");

const privateKey = crypto.createPrivateKey(fs.readFileSync(privateKeyFile, "utf8"));
if (privateKey.asymmetricKeyType !== "ed25519") {
  throw new Error("release private key must be an Ed25519 PKCS8 PEM key");
}
const publicKey = crypto.createPublicKey(privateKey);
const spki = publicKey.export({ type: "spki", format: "der" });
const rawPubKey = spki.subarray(spki.length - 32).toString("base64");
if (rawPubKey !== expectedReleasePubKey) {
  throw new Error(
    `HONJO_RELEASE_PUBKEY (${expectedReleasePubKey}) does not match the signing key public key (${rawPubKey})`,
  );
}

const issuedAt =
  process.env.HONJO_ISSUED_AT ||
  new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
const expiresAt =
  process.env.HONJO_EXPIRES_AT ||
  new Date(Date.parse(issuedAt) + 15 * 60 * 1000)
    .toISOString()
    .replace(/\.\d{3}Z$/, "Z");

// Keys sorted lexicographically to match Hub canonicalizeUnsignedSelfUpdateManifest.
const unsigned = {
  download_path: `/api/agent/updates/${version}/download`,
  expires_at: expiresAt,
  issued_at: issuedAt,
  node_id: nodeId,
  schema_version: "1.0.0",
  sha256,
  version,
};
const signature = crypto
  .sign(null, Buffer.from(JSON.stringify(unsigned), "utf8"), privateKey)
  .toString("base64");
const manifest = { ...unsigned, signature };
fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, { mode: 0o644 });

console.log(`artifact: ${artifactPath}`);
console.log(`sha256:   ${sha256}`);
console.log(`manifest: ${manifestPath}`);
NODE
