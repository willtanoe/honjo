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

export function isKnownAgentUpdateRoute(pathname: string): boolean {
  return (
    pathname === AGENT_NEXT_UPDATE_PATH ||
    matchAgentUpdateDownloadPath(pathname) !== null
  );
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
  return { statusCode: 200, artifact };
}
