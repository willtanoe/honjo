import {
  recordUpdateCompletedIfReached,
  recordUpdateDownloading,
} from "../../engine/updates/progress.ts";
import { validateHeartbeat, validateHeartbeatPayload } from "../../contracts/validator.ts";
import type { AgentRepository } from "../../db/repository.ts";
import type { HubRepository } from "../../db/repository.ts";
import { applyHealthHeartbeatAlerts, resolveHealthThresholds } from "../../engine/health/evaluator.ts";
import type { Ed25519BundleSigner } from "../../engine/signer/ed25519.ts";
import type { VerifiedAgentIdentity } from "../../security/mtls.ts";

export interface AgentHttpResponse {
  readonly statusCode: number;
  readonly body: Record<string, unknown>;
}

function isHubRepository(repo: AgentRepository): repo is HubRepository {
  return (
    typeof (repo as Partial<HubRepository>).recordHealthHeartbeat === "function" &&
    typeof (repo as Partial<HubRepository>).upsertHealthAlert === "function" &&
    typeof (repo as Partial<HubRepository>).listHealthAlerts === "function"
  );
}

// Accepts either the Phase 1 legacy liveness payload or the Phase 8 strict health heartbeat.
// node_id is extracted only from the verified mTLS client certificate CN/SAN.
export async function handleAgentHeartbeat(
  identity: VerifiedAgentIdentity,
  rawJsonBody: unknown,
  repository: AgentRepository,
  signer?: Ed25519BundleSigner,
  now: Date = new Date(),
): Promise<AgentHttpResponse> {
  const healthValidation = validateHeartbeat(rawJsonBody);
  if (healthValidation.ok) {
    const payload = healthValidation.data;
    if (payload.node_id !== identity.nodeId) {
      return {
        statusCode: 403,
        body: {
          error: "node_id_mismatch",
          message: "Heartbeat node_id must match the verified mTLS client certificate identity.",
        },
      };
    }
    if (!isHubRepository(repository)) {
      return { statusCode: 500, body: { error: "health_repository_unavailable" } };
    }
    const state = await repository.recordHealthHeartbeat(identity, payload, now);
    recordUpdateCompletedIfReached(identity.nodeId, payload.agent_version, now.getTime());
    const thresholds = resolveHealthThresholds();
    await applyHealthHeartbeatAlerts(repository, identity.nodeId, payload, thresholds, now);
    const openAlerts = await repository.listHealthAlerts({ status: "open" });
    const degraded = openAlerts.some(
      (alert) =>
        alert.nodeId === identity.nodeId &&
        (alert.severity === "critical" || alert.severity === "warning"),
    );
    const status = degraded ? "degraded" : state.status === "offline" ? "online" : "online";
    if (status !== state.status) {
      await repository.setNodeHealthStatus(identity.nodeId, status, now);
    }

    let selfUpdate: Record<string, unknown> | null = null;
    if (signer && repository.getCanaryUpdateRelease) {
      const release = await repository.getCanaryUpdateRelease(identity.nodeId, now);
      if (release) {
        recordUpdateDownloading(identity.nodeId, release.version, now.getTime());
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

    const hasPendingJobs = repository.hasPendingDiagnosticJobs
      ? await repository.hasPendingDiagnosticJobs(identity.nodeId)
      : false;

    // Response is strictly minimal: no commands, no instructions, no mutation directives.
    return {
      statusCode: 200,
      body: {
        ok: true,
        status,
        server_time: now.toISOString(),
        has_pending_jobs: hasPendingJobs,
        ...(selfUpdate ? { self_update: selfUpdate } : {}),
      },
    };
  }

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

  const result = await repository.recordHeartbeat(identity, validation.data, now);

  let selfUpdate: Record<string, unknown> | null = null;
  if (signer && repository.getCanaryUpdateRelease) {
    const release = await repository.getCanaryUpdateRelease(identity.nodeId, now);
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

  const hasPendingJobs = repository.hasPendingDiagnosticJobs
    ? await repository.hasPendingDiagnosticJobs(identity.nodeId)
    : false;

  return {
    statusCode: 200,
    body: {
      status: "ok",
      node_id: identity.nodeId,
      server_time: result.recordedAt,
      has_pending_jobs: hasPendingJobs,
      self_update: selfUpdate,
    },
  };
}
