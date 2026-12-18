import { validateHeartbeatPayload } from "../../contracts/validator.ts";
import type { AgentRepository } from "../../db/repository.ts";
import type { Ed25519BundleSigner } from "../../engine/signer/ed25519.ts";
import type { VerifiedAgentIdentity } from "../../security/mtls.ts";

export interface AgentHttpResponse {
  readonly statusCode: number;
  readonly body: Record<string, unknown>;
}

// Schema sets additionalProperties: false, so any body attempting to pass node_id fails with 400.
export async function handleAgentHeartbeat(
  identity: VerifiedAgentIdentity,
  rawJsonBody: unknown,
  repository: AgentRepository,
  signer?: Ed25519BundleSigner,
  now: Date = new Date(),
): Promise<AgentHttpResponse> {
  const validation = validateHeartbeatPayload(rawJsonBody);
  if (!validation.ok) {
    return {
      statusCode: 400,
      body: {
        error: "invalid_heartbeat_payload",
        details: validation.errors,
      },
    };
  }

  const result = await repository.recordHeartbeat(identity, validation.data);

  let selfUpdate: Record<string, unknown> | null = null;
  if (signer && repository.getCanaryUpdateRelease) {
    const release = await repository.getCanaryUpdateRelease(
      identity.nodeId,
      now,
    );
    if (release) {
      selfUpdate = {
        ...signer.signSelfUpdateManifest(
          {
            nodeId: identity.nodeId,
            version: release.version,
            sha256: release.sha256,
            downloadPath: `/api/agent/updates/${release.version}/download`,
          },
          { now },
        ),
      };
    }
  }

  return {
    statusCode: 200,
    body: {
      status: "ok",
      node_id: identity.nodeId,
      server_time: result.recordedAt,
      self_update: selfUpdate,
    },
  };
}
