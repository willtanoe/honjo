import type { HubRepository, UpdateReleaseRecord } from "../../db/repository.ts";
import type { AdminHttpResponse } from "./acc.ts";

const SEMVER_REGEX = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;
const NODE_ID_REGEX = /^[a-zA-Z0-9._-]{1,128}$/;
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
