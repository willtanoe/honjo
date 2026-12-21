import { canAccessNode, forbiddenResponse } from "../../auth/rbac.ts";
import type { HubRepository } from "../../db/repository.ts";
import type { LlmProviderClient } from "../../engine/llm/client.ts";
import { runTelemetryTriagePipeline } from "../../engine/triage-pipeline.ts";
import type { VerifiedAdminIdentity } from "../../security/admin-auth.ts";
import { type AdminHttpResponse, serializeAccJob } from "./acc.ts";

export async function handleAdminRunTriage(
  rawBody: unknown,
  repository: HubRepository,
  llmClient: LlmProviderClient,
  admin?: VerifiedAdminIdentity,
): Promise<AdminHttpResponse> {
  const bodyObj =
    typeof rawBody === "object" && rawBody !== null
      ? (rawBody as Record<string, unknown>)
      : {};
  const nodeId =
    typeof bodyObj["node_id"] === "string" ? bodyObj["node_id"].trim() : "";

  if (!nodeId) {
    return {
      statusCode: 400,
      body: { error: "missing_node_id" },
    };
  }
  if (admin && !canAccessNode(admin, nodeId)) {
    return forbiddenResponse(`Node '${nodeId}' is outside your access scope.`);
  }

  const snapshot = await repository.getLatestTelemetrySnapshot(nodeId);
  if (!snapshot) {
    return {
      statusCode: 404,
      body: { error: "telemetry_snapshot_not_found", node_id: nodeId },
    };
  }

  const domainsForNode = [];
  if ("domainsInventory" in repository) {
    const map = (
      repository as unknown as {
        domainsInventory: ReadonlyMap<
          string,
          {
            nodeId: string;
            domain: string;
            docroot: string;
            webServer: "nginx" | "apache2" | "lsws" | "unknown";
            runtimeVersion: string | null;
            vhostConfigPath: string;
          }
        >;
      }
    ).domainsInventory;
    for (const item of map.values()) {
      if (item.nodeId === nodeId) {
        domainsForNode.push({
          domain: item.domain,
          docroot: item.docroot,
          web_server: item.webServer,
          runtime_version: item.runtimeVersion,
          vhost_config_path: item.vhostConfigPath,
        });
      }
    }
  }

  const outcome = await runTelemetryTriagePipeline(
    repository,
    llmClient,
    nodeId,
    {
      schema_version: "1.0.0",
      collected_at: snapshot.collectedAt.toISOString(),
      agent_version: snapshot.agentVersion,
      os_info: snapshot.osInfoJson,
      domains: domainsForNode,
      os_packages: snapshot.osPackagesJson,
      webroot_deltas: snapshot.webrootDeltasJson,
      persistence: snapshot.persistenceJson,
      collector_warnings: snapshot.collectorWarningsJson,
      service_config_digests: snapshot.serviceConfigDigestsJson,
    },
  );

  return {
    statusCode: 200,
    body: {
      skipped_llm_as_benign_noise: outcome.skippedLlmAsBenignNoise,
      dropped_noise_count: outcome.droppedNoiseCount,
      finding_id: outcome.finding?.id ?? null,
      pending_acc_job: outcome.pendingAccJob
        ? serializeAccJob(outcome.pendingAccJob)
        : null,
      policy_rejection_reason: outcome.policyRejectionReason,
    },
  };
}
