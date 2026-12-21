import {
  recordUpdateDownloading,
  recordUpdateRestarting,
  recordUpdateStatus,
  type UpdateStage,
} from "../../engine/updates/progress.ts";
import type { AgentRepository } from "../../db/repository.ts";
import type { Ed25519BundleSigner } from "../../engine/signer/ed25519.ts";
import type { VerifiedAgentIdentity } from "../../security/mtls.ts";

const SEMVER_REGEX = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;
const UPDATE_MANIFEST_TTL_SECONDS = 900;

export const AGENT_NEXT_UPDATE_PATH = "/api/agent/updates/next";

export function matchAgentUpdateDownloadPath(pathname: string): string | null {
  const match = /^\/api\/agent\/updates\/([^/]+)\/download$/.exec(pathname);
  if (!match?.[1] || !SEMVER_REGEX.test(match[1])) {
    return null;
  }
  return match[1];
}

export function matchAgentUpdateStatusPath(pathname: string): string | null {
  const match = /^\/api\/agent\/updates\/([^/]+)\/status$/.exec(pathname);
  return match?.[1] ? decodeURIComponent(match[1]) : null;
}

export function isKnownAgentUpdateRoute(pathname: string): boolean {
  return (
    pathname === AGENT_NEXT_UPDATE_PATH ||
    matchAgentUpdateDownloadPath(pathname) !== null ||
    matchAgentUpdateStatusPath(pathname) !== null
  );
}

const VALID_UPDATE_STAGES = new Set<string>([
  "queued",
  "downloading",
  "verifying",
  "restarting",
  "completed",
  "failed",
]);

export function handleAgentUpdateStatus(
  identity: VerifiedAgentIdentity,
  versionOrId: string,
  rawBody: unknown,
  now: Date = new Date(),
): { readonly statusCode: number; readonly body: Record<string, unknown> } {
  const obj =
    rawBody && typeof rawBody === "object" ? (rawBody as Record<string, unknown>) : {};
  const stageRaw = typeof obj["stage"] === "string" ? obj["stage"].trim().toLowerCase() : "";
  if (!VALID_UPDATE_STAGES.has(stageRaw)) {
    return { statusCode: 400, body: { error: "invalid_update_stage" } };
  }
  const targetVersion =
    typeof obj["target_version"] === "string" && obj["target_version"].trim().length > 0
      ? obj["target_version"].trim()
      : versionOrId;
  const progressPct =
    typeof obj["progress_pct"] === "number" ? obj["progress_pct"] : undefined;
  const stageLabel =
    typeof obj["stage_label"] === "string" ? obj["stage_label"] : undefined;
  const errorMessage =
    typeof obj["error_message"] === "string" ? obj["error_message"] : null;

  const progress = recordUpdateStatus(identity.nodeId, targetVersion, stageRaw as UpdateStage, {
    ...(progressPct !== undefined ? { progressPct } : {}),
    ...(stageLabel !== undefined ? { stageLabel } : {}),
    errorMessage,
    nowMs: now.getTime(),
  });
  return { statusCode: 200, body: { ok: true, active_update: progress } };
}

export async function handleAgentNextUpdate(
  identity: VerifiedAgentIdentity,
  repository: AgentRepository,
  signer: Ed25519BundleSigner | undefined,
  now: Date = new Date(),
): Promise<{ readonly statusCode: number; readonly body: Record<string, unknown> }> {
  if (!signer || !repository.getCanaryUpdateRelease) {
    return { statusCode: 200, body: { manifest: null } };
  }

  const release = await repository.getCanaryUpdateRelease(identity.nodeId, now);
  if (!release) {
    return { statusCode: 200, body: { manifest: null } };
  }

  recordUpdateDownloading(identity.nodeId, release.version, now.getTime());

  const manifest = signer.signSelfUpdateManifest(
    {
      nodeId: identity.nodeId,
      version: release.version,
      sha256: release.sha256,
      downloadPath: `/api/agent/updates/${release.version}/download`,
    },
    { now, ttlSeconds: UPDATE_MANIFEST_TTL_SECONDS },
  );

  return {
    statusCode: 200,
    body: { manifest },
  };
}

export async function handleAgentUpdateDownload(
  identity: VerifiedAgentIdentity,
  version: string,
  repository: AgentRepository,
): Promise<{ readonly statusCode: number; readonly artifact: Buffer | null }> {
  if (!repository.getUpdateArtifact) {
    return { statusCode: 404, artifact: null };
  }
  const artifact = await repository.getUpdateArtifact(identity, version);
  if (!artifact) {
    return { statusCode: 404, artifact: null };
  }
  recordUpdateRestarting(identity.nodeId, version);
  return { statusCode: 200, artifact };
}
