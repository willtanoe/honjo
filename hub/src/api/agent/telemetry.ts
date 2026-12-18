import { validateTelemetryPayload } from "../../contracts/validator.ts";
import type { AgentRepository } from "../../db/repository.ts";
import type { VerifiedAgentIdentity } from "../../security/mtls.ts";
import type { AgentHttpResponse } from "./heartbeat.ts";

export async function handleAgentTelemetry(
  identity: VerifiedAgentIdentity,
  rawJsonBody: unknown,
  repository: AgentRepository,
): Promise<AgentHttpResponse> {
  const validation = validateTelemetryPayload(rawJsonBody);
  if (!validation.ok) {
    return {
      statusCode: 400,
      body: {
        error: "invalid_telemetry_payload",
        details: validation.errors,
      },
    };
  }

  const result = await repository.recordTelemetry(identity, validation.data);

  return {
    statusCode: 200,
    body: {
      status: "ok",
      node_id: identity.nodeId,
      snapshot_id: result.snapshotId,
      domains_upserted: result.domainsUpserted,
      warnings_recorded: result.warningsCount,
    },
  };
}
