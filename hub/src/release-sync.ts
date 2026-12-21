import { createHash, createPublicKey, verify, type KeyObject } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const AGENT_BINARY_NAME = "honjo-agent-linux-x86_64-musl";
export const SHA256SUMS_NAME = "SHA256SUMS";
export const MANIFEST_JSON_NAME = "manifest.json";
export const MANIFEST_SIG_NAME = "manifest.sig";
export const AGENT_SERVICE_NAME = "honjo-agent.service";
export const DEFAULT_GITHUB_REPO = "willtanoe/honjo";

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const syncLocks = new Map<string, Promise<unknown>>();

const REPO_PATTERN = /^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/;
const TAG_PATTERN = /^[a-zA-Z0-9._-]{1,64}$/;
const LATEST_CACHE_TTL_MS = 60_000;
const latestVersionCache = new Map<string, { version: string | null; expiresAt: number }>();

export async function fetchLatestReleaseVersion(options?: {
  readonly repo?: string;
  readonly githubToken?: string;
  readonly fetchImpl?: typeof fetch;
  readonly bypassCache?: boolean;
}): Promise<string | null> {
  const repo = (options?.repo ?? process.env["HONJO_GITHUB_REPO"] ?? DEFAULT_GITHUB_REPO).trim();
  if (!REPO_PATTERN.test(repo)) {
    return null;
  }
  const now = Date.now();
  if (!options?.bypassCache) {
    const cached = latestVersionCache.get(repo);
    if (cached && cached.expiresAt > now) {
      return cached.version;
    }
  }
  const fetchFn = options?.fetchImpl ?? globalThis.fetch;
  if (!fetchFn) {
    return null;
  }
  const token = options?.githubToken ?? process.env["HONJO_GITHUB_TOKEN"];
  try {
    const res = await fetchFn(`https://api.github.com/repos/${repo}/releases/latest`, {
      headers: buildHeaders(token, "application/vnd.github+json"),
    });
    if (!res.ok) {
      latestVersionCache.set(repo, { version: null, expiresAt: now + LATEST_CACHE_TTL_MS });
      return null;
    }
    const body = (await res.json()) as GitHubReleaseResponse;
    const version =
      typeof body.tag_name === "string" && body.tag_name.trim().length > 0
        ? body.tag_name.trim().replace(/^v/, "")
        : null;
    latestVersionCache.set(repo, { version, expiresAt: now + LATEST_CACHE_TTL_MS });
    return version;
  } catch {
    return null;
  }
}

export interface ReleaseMirrorStatus {
  readonly ready: boolean;
  readonly version: string | null;
  readonly sha256: string | null;
  readonly updated_at: string | null;
  readonly repo: string;
}

export interface SyncReleaseOptions {
  readonly releasesDir: string;
  readonly repo?: string;
  readonly tag?: string;
  readonly githubToken?: string;
  readonly releasePubkey?: string;
  readonly allowUnsigned?: boolean;
  readonly fetchImpl?: typeof fetch;
}

export interface SyncReleaseResult {
  readonly version: string;
  readonly sha256: string;
  readonly files: readonly string[];
  readonly updated_at: string;
}

interface GitHubAsset {
  readonly name: string;
  readonly url: string;
  readonly browser_download_url: string;
}

interface GitHubReleaseResponse {
  readonly tag_name?: string;
  readonly assets?: readonly GitHubAsset[];
}

export function sha256Hex(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

export function parseExpectedSha256(sumsText: string, filename: string): string | null {
  for (const rawLine of sumsText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) {
      continue;
    }
    const match = /^([0-9a-fA-F]{64})\s+\*?(.+)$/.exec(line);
    if (!match?.[1] || !match[2]) {
      continue;
    }
    const candidate = match[2].trim();
    if (candidate === filename || candidate === `./${filename}`) {
      return match[1].toLowerCase();
    }
  }
  return null;
}

export function verifyBinarySha256(
  binaryBytes: Buffer,
  sumsText: string,
  filename: string = AGENT_BINARY_NAME,
): string {
  const expected = parseExpectedSha256(sumsText, filename);
  if (!expected) {
    throw new Error(`SHA256SUMS does not contain an entry for ${filename}`);
  }
  const actual = sha256Hex(binaryBytes).toLowerCase();
  if (actual !== expected) {
    throw new Error(`SHA-256 mismatch for ${filename}: expected ${expected}, got ${actual}`);
  }
  return actual;
}

function parseReleasePublicKey(rawKey: string): KeyObject {
  const trimmed = rawKey.trim().replace(/\\n/g, "\n");
  if (trimmed.startsWith("-----BEGIN PUBLIC KEY-----")) {
    const key = createPublicKey(trimmed);
    if (key.asymmetricKeyType !== "ed25519") {
      throw new Error("HONJO_RELEASE_PUBKEY PEM must be an Ed25519 public key");
    }
    return key;
  }
  const rawBytes = Buffer.from(trimmed, "base64");
  if (rawBytes.length !== 32) {
    throw new Error("HONJO_RELEASE_PUBKEY must be a base64-encoded 32-byte Ed25519 public key or PEM SPKI key");
  }
  const der = Buffer.concat([ED25519_SPKI_PREFIX, rawBytes]);
  return createPublicKey({ key: der, format: "der", type: "spki" });
}

export function verifyManifestEd25519Signature(
  manifestBytes: Buffer,
  sigBytes: Buffer,
  releasePubkey: string,
): void {
  const key = parseReleasePublicKey(releasePubkey);
  const sigText = sigBytes.toString("utf8").trim();
  const signature = Buffer.from(sigText, "base64");
  if (signature.length !== 64) {
    throw new Error("manifest.sig must decode to a 64-byte Ed25519 signature");
  }
  const valid = verify(null, manifestBytes, key, signature);
  if (!valid) {
    throw new Error("Ed25519 signature verification failed for manifest.json");
  }
}

async function withDirLock<T>(key: string, fn: () => Promise<T>): Promise<T> {
  const prev = syncLocks.get(key) ?? Promise.resolve();
  let release!: () => void;
  const gate = new Promise<void>((res) => {
    release = res;
  });
  const chained = prev.then(() => gate);
  syncLocks.set(key, chained);
  await prev;
  try {
    return await fn();
  } finally {
    release();
    if (syncLocks.get(key) === chained) {
      syncLocks.delete(key);
    }
  }
}

export function getReleaseMirrorStatus(
  releasesDir: string,
  repo: string = process.env["HONJO_GITHUB_REPO"]?.trim() || DEFAULT_GITHUB_REPO,
): ReleaseMirrorStatus {
  const dir = resolve(releasesDir);
  const binPath = join(dir, AGENT_BINARY_NAME);
  const manifestPath = join(dir, MANIFEST_JSON_NAME);

  if (!existsSync(binPath) || !statSync(binPath).isFile()) {
    return { ready: false, version: null, sha256: null, updated_at: null, repo };
  }

  let version: string | null = null;
  let sha256: string | null = null;
  if (existsSync(manifestPath) && statSync(manifestPath).isFile()) {
    try {
      const parsed = JSON.parse(readFileSync(manifestPath, "utf8")) as Record<string, unknown>;
      if (typeof parsed["version"] === "string") version = parsed["version"];
      if (typeof parsed["sha256"] === "string") sha256 = parsed["sha256"];
    } catch {
      // ignore malformed manifest
    }
  }
  if (!sha256) {
    try {
      sha256 = sha256Hex(readFileSync(binPath));
    } catch {
      sha256 = null;
    }
  }
  const updatedAt = statSync(binPath).mtime.toISOString();
  return { ready: true, version, sha256, updated_at: updatedAt, repo };
}

function buildHeaders(token?: string, accept = "application/vnd.github+json"): Record<string, string> {
  const headers: Record<string, string> = {
    accept,
    "user-agent": "honjo-hub-release-sync",
  };
  if (token && token.trim().length > 0) {
    headers["authorization"] = `Bearer ${token.trim()}`;
  }
  return headers;
}

async function downloadAsset(
  asset: GitHubAsset,
  githubToken: string | undefined,
  fetchFn: typeof fetch,
): Promise<Buffer> {
  const useApiUrl = Boolean(githubToken && githubToken.trim().length > 0);
  const targetUrl = useApiUrl ? asset.url : asset.browser_download_url;
  const accept = useApiUrl ? "application/octet-stream" : "*/*";
  const res = await fetchFn(targetUrl, {
    headers: buildHeaders(githubToken, accept),
    redirect: "follow",
  });
  if (!res.ok) {
    throw new Error(`Failed to download ${asset.name}: HTTP ${res.status}`);
  }
  const arr = await res.arrayBuffer();
  return Buffer.from(arr);
}

/**
 * Downloads the latest (or tagged) Honjo Agent release artifacts from GitHub Releases
 * into a staging directory inside HONJO_RELEASES_DIR, verifies SHA-256 against SHA256SUMS,
 * and atomically renames them into place. HONJO_GITHUB_TOKEN stays strictly server-side.
 */
export async function syncReleaseFromGitHub(
  options: SyncReleaseOptions,
): Promise<SyncReleaseResult> {
  const releasesDir = resolve(options.releasesDir);
  return withDirLock(releasesDir, () => syncReleaseFromGitHubUnlocked(options, releasesDir));
}

async function syncReleaseFromGitHubUnlocked(
  options: SyncReleaseOptions,
  releasesDir: string,
): Promise<SyncReleaseResult> {
  const repo = (options.repo ?? process.env["HONJO_GITHUB_REPO"] ?? DEFAULT_GITHUB_REPO).trim();
  if (!REPO_PATTERN.test(repo)) {
    throw new Error(`Invalid GitHub repository format: ${repo}`);
  }
  const tag = options.tag?.trim();
  if (tag && !TAG_PATTERN.test(tag)) {
    throw new Error(`Invalid release tag format: ${tag}`);
  }
  const githubToken = options.githubToken ?? process.env["HONJO_GITHUB_TOKEN"];
  const releasePubkey = (options.releasePubkey ?? process.env["HONJO_RELEASE_PUBKEY"])?.trim();
  const isProd = process.env["NODE_ENV"] === "production";
  const envAllowUnsigned =
    process.env["HONJO_ALLOW_UNSIGNED_RELEASES"] === "true" ||
    process.env["HONJO_ALLOW_UNSIGNED_RELEASES"] === "1";
  if (isProd && envAllowUnsigned) {
    throw new Error(
      "HONJO_ALLOW_UNSIGNED_RELEASES is forbidden when NODE_ENV=production",
    );
  }
  const allowUnsigned = options.allowUnsigned === true && !isProd;
  if (!releasePubkey && !allowUnsigned) {
    throw new Error(
      "HONJO_RELEASE_PUBKEY is required to verify manifest.sig (unsigned releases are disabled in production)",
    );
  }
  const fetchFn = options.fetchImpl ?? globalThis.fetch;
  if (!fetchFn) {
    throw new Error("fetch is not available in this runtime");
  }

  const releaseUrl = tag
    ? `https://api.github.com/repos/${repo}/releases/tags/${encodeURIComponent(tag)}`
    : `https://api.github.com/repos/${repo}/releases/latest`;

  const metaRes = await fetchFn(releaseUrl, {
    headers: buildHeaders(githubToken, "application/vnd.github+json"),
  });
  if (!metaRes.ok) {
    throw new Error(`GitHub Releases API error (HTTP ${metaRes.status}) for ${repo}`);
  }
  const release = (await metaRes.json()) as GitHubReleaseResponse;
  const assets = Array.isArray(release.assets) ? release.assets : [];
  const byName = new Map(assets.map((a) => [a.name, a]));

  const binAsset = byName.get(AGENT_BINARY_NAME);
  const sumsAsset = byName.get(SHA256SUMS_NAME);
  if (!binAsset || !sumsAsset) {
    throw new Error(`Release missing required assets (${AGENT_BINARY_NAME} and/or ${SHA256SUMS_NAME})`);
  }

  mkdirSync(releasesDir, { recursive: true, mode: 0o755 });
  const stagingDir = mkdtempSync(join(releasesDir, ".sync-staging-"));

  try {
    const binBytes = await downloadAsset(binAsset, githubToken, fetchFn);
    const sumsBytes = await downloadAsset(sumsAsset, githubToken, fetchFn);
    const sumsText = sumsBytes.toString("utf8");
    const verifiedSha = verifyBinarySha256(binBytes, sumsText, AGENT_BINARY_NAME);

    const stagedFiles: { name: string; bytes: Buffer; mode: number }[] = [
      { name: AGENT_BINARY_NAME, bytes: binBytes, mode: 0o755 },
      { name: SHA256SUMS_NAME, bytes: sumsBytes, mode: 0o644 },
    ];

    let manifestBytes: Buffer | undefined;
    let manifestSigBytes: Buffer | undefined;
    let serviceBytes: Buffer | undefined;

    for (const optionalName of [MANIFEST_JSON_NAME, MANIFEST_SIG_NAME, AGENT_SERVICE_NAME]) {
      const optAsset = byName.get(optionalName);
      if (!optAsset) {
        continue;
      }
      const optBytes = await downloadAsset(optAsset, githubToken, fetchFn);
      const expectedOpt = parseExpectedSha256(sumsText, optionalName);
      if (expectedOpt) {
        const actualOpt = sha256Hex(optBytes).toLowerCase();
        if (actualOpt !== expectedOpt) {
          throw new Error(`SHA-256 mismatch for ${optionalName}: expected ${expectedOpt}, got ${actualOpt}`);
        }
      }
      if (optionalName === MANIFEST_JSON_NAME) manifestBytes = optBytes;
      if (optionalName === MANIFEST_SIG_NAME) manifestSigBytes = optBytes;
      if (optionalName === AGENT_SERVICE_NAME) serviceBytes = optBytes;
      stagedFiles.push({ name: optionalName, bytes: optBytes, mode: 0o644 });
    }

    if (releasePubkey) {
      if (!manifestBytes || !manifestSigBytes) {
        throw new Error(
          `Release missing ${MANIFEST_JSON_NAME} and/or ${MANIFEST_SIG_NAME} required for Ed25519 verification`,
        );
      }
      verifyManifestEd25519Signature(manifestBytes, manifestSigBytes, releasePubkey);
      let manifestParsed: Record<string, unknown>;
      try {
        manifestParsed = JSON.parse(manifestBytes.toString("utf8")) as Record<string, unknown>;
      } catch {
        throw new Error("manifest.json is not valid JSON");
      }
      const manifestSha =
        typeof manifestParsed["sha256"] === "string"
          ? manifestParsed["sha256"].toLowerCase()
          : "";
      if (manifestSha !== verifiedSha) {
        throw new Error(
          `manifest.json sha256 mismatch: expected ${manifestSha || "(missing)"}, binary is ${verifiedSha}`,
        );
      }
      const manifestServiceSha =
        typeof manifestParsed["service_sha256"] === "string"
          ? manifestParsed["service_sha256"].trim().toLowerCase()
          : "";
      if (!/^[0-9a-f]{64}$/.test(manifestServiceSha)) {
        throw new Error(
          "manifest.json missing valid service_sha256 required to verify honjo-agent.service",
        );
      }
      if (serviceBytes) {
        const actualServiceSha = sha256Hex(serviceBytes).toLowerCase();
        if (actualServiceSha !== manifestServiceSha) {
          throw new Error(
            `honjo-agent.service sha256 mismatch against signed manifest.json: expected ${manifestServiceSha}, got ${actualServiceSha}`,
          );
        }
      }
    }

    for (const file of stagedFiles) {
      writeFileSync(join(stagingDir, file.name), file.bytes, { mode: file.mode });
    }
    for (const file of stagedFiles) {
      renameSync(join(stagingDir, file.name), join(releasesDir, file.name));
    }

    const version = (release.tag_name ?? tag ?? "unknown").replace(/^v/, "");
    return {
      version,
      sha256: verifiedSha,
      files: stagedFiles.map((f) => f.name),
      updated_at: new Date().toISOString(),
    };
  } finally {
    rmSync(stagingDir, { recursive: true, force: true });
  }
}

async function runCli(): Promise<void> {
  const releasesDir = resolve(process.env["HONJO_RELEASES_DIR"]?.trim() || "./storage/releases");
  const tagArg = process.argv[2]?.trim() || undefined;
  const result = await syncReleaseFromGitHub({
    releasesDir,
    ...(tagArg ? { tag: tagArg } : {}),
  });
  console.log(
    `[honjo-hub] synced release v${result.version} (${result.sha256.slice(0, 12)}…) -> ${releasesDir}`,
  );
  console.log(`[honjo-hub] files: ${result.files.join(", ")}`);
}

const isMainModule =
  process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMainModule) {
  runCli().catch((err) => {
    console.error("[honjo-hub] release sync failed:", err instanceof Error ? err.message : err);
    process.exit(1);
  });
}
