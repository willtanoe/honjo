import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { recordUpdateQueued } from "../../engine/updates/progress.ts";
import { compareSemver, type HubRepository, type UpdateReleaseRecord } from "../../db/repository.ts";
import type { Ed25519BundleSigner } from "../../engine/signer/ed25519.ts";
import {
  AGENT_BINARY_NAME,
  fetchLatestReleaseVersion,
  getReleaseMirrorStatus,
  sha256Hex,
  syncReleaseFromGitHub,
  verifyManifestEd25519Signature,
} from "../../release-sync.ts";
import type { VerifiedAdminIdentity } from "../../security/admin-auth.ts";
import type { AdminHttpResponse } from "./acc.ts";
import type { ReleasesApiOptions } from "./releases.ts";

const SEMVER_REGEX = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;
const NODE_ID_REGEX = /^[a-zA-Z0-9._-]{1,64}$/;
const BASE64_REGEX = /^[A-Za-z0-9+/]+={0,2}$/;
const MAX_ARTIFACT_BYTES = 8 * 1024 * 1024;

function serializeRelease(
  release: UpdateReleaseRecord,
): Record<string, unknown> {
  return {
    version: release.version,
    sha256: release.sha256,
    artifact_size_bytes: release.artifactSizeBytes,
    canary_node_ids: [...release.canaryNodeIds],
    published_at: release.publishedAt.toISOString(),
  };
}

export async function handlePublishUpdateRelease(
  rawBody: unknown,
  repository: HubRepository,
  options?: { readonly releasePubkey?: string },
): Promise<AdminHttpResponse> {
  const bodyObj =
    typeof rawBody === "object" && rawBody !== null
      ? (rawBody as Record<string, unknown>)
      : {};

  const version = bodyObj["version"];
  if (typeof version !== "string" || !SEMVER_REGEX.test(version)) {
    return {
      statusCode: 400,
      body: { error: "invalid_release_version" },
    };
  }

  const artifactBase64 = bodyObj["artifact_base64"];
  if (
    typeof artifactBase64 !== "string" ||
    artifactBase64.length === 0 ||
    artifactBase64.length % 4 !== 0 ||
    !BASE64_REGEX.test(artifactBase64)
  ) {
    return {
      statusCode: 400,
      body: { error: "invalid_artifact_base64" },
    };
  }
  const artifact = Buffer.from(artifactBase64, "base64");
  if (artifact.length === 0 || artifact.length > MAX_ARTIFACT_BYTES) {
    return {
      statusCode: 413,
      body: { error: "artifact_size_out_of_bounds", max_bytes: MAX_ARTIFACT_BYTES },
    };
  }

  const canaryRaw = bodyObj["canary_node_ids"];
  if (
    !Array.isArray(canaryRaw) ||
    canaryRaw.length === 0 ||
    canaryRaw.length > 500 ||
    !canaryRaw.every(
      (id) => typeof id === "string" && NODE_ID_REGEX.test(id),
    )
  ) {
    return {
      statusCode: 400,
      body: { error: "invalid_canary_node_ids" },
    };
  }
  const canaryNodeIds = [...new Set(canaryRaw as string[])];

  const releasePubkey = (
    options?.releasePubkey ?? process.env["HONJO_RELEASE_PUBKEY"] ?? ""
  ).trim();
  if (!releasePubkey) {
    return {
      statusCode: 503,
      body: {
        error: "release_pubkey_not_configured",
        message: "HONJO_RELEASE_PUBKEY must be configured to verify published releases.",
      },
    };
  }

  const manifestBase64 = bodyObj["manifest_base64"];
  const signatureBase64 = bodyObj["signature_base64"];
  if (
    typeof manifestBase64 !== "string" ||
    manifestBase64.length === 0 ||
    manifestBase64.length % 4 !== 0 ||
    !BASE64_REGEX.test(manifestBase64) ||
    typeof signatureBase64 !== "string" ||
    signatureBase64.length === 0 ||
    signatureBase64.length % 4 !== 0 ||
    !BASE64_REGEX.test(signatureBase64)
  ) {
    return {
      statusCode: 400,
      body: {
        error: "missing_release_signature",
        message: "manifest_base64 and signature_base64 are required for release publication.",
      },
    };
  }

  const manifestBytes = Buffer.from(manifestBase64, "base64");
  const sigBytes = Buffer.from(signatureBase64, "base64");
  try {
    verifyManifestEd25519Signature(manifestBytes, sigBytes, releasePubkey);
  } catch (err) {
    return {
      statusCode: 403,
      body: {
        error: "invalid_release_signature",
        message: err instanceof Error ? err.message : "Release signature verification failed.",
      },
    };
  }

  let parsedManifest: Record<string, unknown>;
  try {
    const raw = JSON.parse(manifestBytes.toString("utf8")) as unknown;
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      throw new Error("manifest must be a JSON object");
    }
    parsedManifest = raw as Record<string, unknown>;
  } catch (err) {
    return {
      statusCode: 400,
      body: {
        error: "invalid_release_manifest",
        message: err instanceof Error ? err.message : "Malformed release manifest JSON.",
      },
    };
  }

  const manifestVersion =
    typeof parsedManifest["version"] === "string"
      ? parsedManifest["version"].replace(/^v/, "")
      : "";
  const manifestSha =
    typeof parsedManifest["sha256"] === "string"
      ? parsedManifest["sha256"].toLowerCase()
      : "";
  const actualSha = sha256Hex(artifact).toLowerCase();
  if (manifestVersion !== version || manifestSha !== actualSha) {
    return {
      statusCode: 403,
      body: {
        error: "release_manifest_mismatch",
        message: "Release manifest version or SHA-256 does not match the uploaded artifact.",
      },
    };
  }

  const release = await repository.publishUpdateRelease({
    version,
    artifact,
    canaryNodeIds,
  });

  return {
    statusCode: 201,
    body: {
      release: serializeRelease(release),
    },
  };
}

export async function handleListUpdateReleases(
  repository: HubRepository,
): Promise<AdminHttpResponse> {
  const releases = await repository.listUpdateReleases();
  return {
    statusCode: 200,
    body: {
      releases: releases.map(serializeRelease),
    },
  };
}

export async function handleRolloutAgentUpdate(
  admin: VerifiedAdminIdentity,
  rawBody: unknown,
  repository: HubRepository,
  releaseSigner: Ed25519BundleSigner | undefined,
  releasesOptions: ReleasesApiOptions | undefined,
): Promise<AdminHttpResponse> {
  const bodyObj =
    typeof rawBody === "object" && rawBody !== null
      ? (rawBody as Record<string, unknown>)
      : {};

  if (bodyObj["confirm"] !== true) {
    return {
      statusCode: 400,
      body: {
        error: "confirmation_required",
        message: "Agent update rollout requires { confirm: true }.",
      },
    };
  }

  if (!releaseSigner) {
    return {
      statusCode: 503,
      body: {
        error: "release_signer_not_configured",
        message: "HONJO_RELEASE_SIGNING_PRIVATE_KEY_FILE is not configured on this Hub.",
      },
    };
  }

  if (!releasesOptions) {
    return {
      statusCode: 503,
      body: {
        error: "release_mirror_not_configured",
        message: "HONJO_RELEASES_DIR is not configured on this Hub.",
      },
    };
  }

  const nodeIdsRaw = bodyObj["node_ids"];
  if (
    !Array.isArray(nodeIdsRaw) ||
    nodeIdsRaw.length === 0 ||
    nodeIdsRaw.length > 500 ||
    !nodeIdsRaw.every((id) => typeof id === "string" && NODE_ID_REGEX.test(id))
  ) {
    return {
      statusCode: 400,
      body: {
        error: "invalid_node_ids",
        message: "node_ids must be a non-empty array of valid node IDs.",
      },
    };
  }
  const targetNodeIds = [...new Set(nodeIdsRaw as string[])];
  const autoSync = bodyObj["auto_sync"] !== false;

  let mirror = getReleaseMirrorStatus(releasesOptions.releasesDir, releasesOptions.repo);
  let synced = false;
  let checkedLatest: string | null = null;

  if (autoSync) {
    const latestFn = releasesOptions.latestVersionFn ?? fetchLatestReleaseVersion;
    checkedLatest = await latestFn({
      ...(releasesOptions.repo ? { repo: releasesOptions.repo } : {}),
      ...(releasesOptions.githubToken ? { githubToken: releasesOptions.githubToken } : {}),
      bypassCache: true,
    });
  }

  let version = checkedLatest ?? mirror.version;
  if (!version || !SEMVER_REGEX.test(version)) {
    return {
      statusCode: 502,
      body: {
        error: "release_version_unavailable",
        message: "Unable to determine latest release from GitHub or local mirror (may be rate-limited).",
      },
    };
  }

  // Compare target version against current agent_version of each requested node.
  const assets = await repository.listAssetNodes();
  const versionByNode = new Map(
    assets.map((a) => [a.node.id, a.node.agentVersion || ""]),
  );
  const outdatedNodeIds = targetNodeIds.filter((id) => {
    const currentVer = versionByNode.get(id) ?? "";
    return currentVer.length === 0 || compareSemver(version!, currentVer) > 0;
  });
  const upToDateCount = targetNodeIds.length - outdatedNodeIds.length;

  if (outdatedNodeIds.length === 0) {
    const firstCurrent = versionByNode.get(targetNodeIds[0]!) || version;
    return {
      statusCode: 200,
      body: {
        status: "up_to_date",
        message: "This is latest",
        current_version: firstCurrent,
        latest_version: version,
        target_version: version,
        queued_count: 0,
        up_to_date_count: upToDateCount,
        node_ids: [],
        synced: false,
      },
    };
  }

  if (autoSync) {
    const needsSync =
      !mirror.ready ||
      !mirror.version ||
      (checkedLatest !== null && checkedLatest !== mirror.version);
    if (needsSync) {
      try {
        const syncImpl = releasesOptions.syncFn ?? syncReleaseFromGitHub;
        const syncRes = await syncImpl({
          releasesDir: releasesOptions.releasesDir,
          ...(releasesOptions.repo ? { repo: releasesOptions.repo } : {}),
          ...(releasesOptions.githubToken ? { githubToken: releasesOptions.githubToken } : {}),
          ...(releasesOptions.releasePubkey ? { releasePubkey: releasesOptions.releasePubkey } : {}),
          ...(releasesOptions.allowUnsigned !== undefined
            ? { allowUnsigned: releasesOptions.allowUnsigned }
            : {}),
        });
        synced = true;
        version = syncRes.version;
        mirror = getReleaseMirrorStatus(releasesOptions.releasesDir, releasesOptions.repo);
      } catch (err) {
        if (!mirror.ready || !mirror.version) {
          return {
            statusCode: 502,
            body: {
              error: "release_sync_failed",
              message: err instanceof Error ? err.message : "Failed to sync release from GitHub",
            },
          };
        }
        version = mirror.version;
      }
    }
  }

  if (!mirror.ready || !version || !SEMVER_REGEX.test(version)) {
    return {
      statusCode: 502,
      body: {
        error: "release_artifact_unavailable",
        message: "No verified agent release binary is available to roll out.",
      },
    };
  }

  const binPath = join(resolve(releasesOptions.releasesDir), AGENT_BINARY_NAME);
  let artifact: Buffer;
  try {
    artifact = readFileSync(binPath);
  } catch (err) {
    return {
      statusCode: 502,
      body: {
        error: "release_artifact_unavailable",
        message: err instanceof Error ? err.message : "Failed to read mirrored agent binary",
      },
    };
  }

  const existingReleases = await repository.listUpdateReleases();
  const sameVersion = existingReleases.find((r) => r.version === version);
  const canaryNodeIds = [
    ...new Set([...(sameVersion?.canaryNodeIds ?? []), ...outdatedNodeIds]),
  ];

  const published = await repository.publishUpdateRelease({
    version,
    artifact,
    canaryNodeIds,
  });

  const nowMs = Date.now();
  for (const nodeId of outdatedNodeIds) {
    recordUpdateQueued(nodeId, published.version, nowMs);
  }

  await repository.appendAuditLog({
    actorType: "admin",
    actorId: admin.adminId,
    action: "admin.updates.rollout",
    metadataJson: {
      version: published.version,
      sha256: published.sha256,
      node_ids: outdatedNodeIds,
      up_to_date_count: upToDateCount,
      synced,
    },
  });

  return {
    statusCode: 200,
    body: {
      status: "queued",
      message: `Queued v${published.version}`,
      version: published.version,
      target_version: published.version,
      sha256: published.sha256,
      queued_count: outdatedNodeIds.length,
      up_to_date_count: upToDateCount,
      node_ids: outdatedNodeIds,
      synced,
      release: serializeRelease(published),
    },
  };
}
