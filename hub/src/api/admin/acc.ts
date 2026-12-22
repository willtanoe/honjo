import {
  canAccessDomain,
  canAccessNode,
  classifyAccJobScope,
  forbiddenResponse,
  getEffectiveScope,
} from "../../auth/rbac.ts";
import {
  AccJobExpiredError,
  AccJobStateConflictError,
  type AccJobRecord,
  type HubRepository,
} from "../../db/repository.ts";
import { evaluateProposedPlan, type VaultJobScope } from "../../engine/policy/policy-engine.ts";
import { computePreconditionDigestForPlan } from "../../engine/precondition.ts";
import type { Ed25519BundleSigner } from "../../engine/signer/ed25519.ts";
import type { VerifiedAdminIdentity } from "../../security/admin-auth.ts";

export interface AdminHttpResponse {
  readonly statusCode: number;
  readonly body: Record<string, unknown>;
  /** When present, sent verbatim instead of JSON (e.g. CSV/XLSX downloads). */
  readonly rawBody?: string | Buffer;
  readonly contentType?: string;
  readonly headers?: Readonly<Record<string, string | string[]>>;
}

export function serializeAccJob(job: AccJobRecord): Record<string, unknown> {
  const tier = classifyAccJobScope(job);
  return {
    id: job.id,
    node_id: job.nodeId,
    finding_id: job.findingId,
    domain: job.domain,
    scope_tier: tier.scope_tier,
    required_approver_role: tier.required_approver_role,
    summary: job.summary,
    severity: job.severity,
    compatibility_verdict: job.compatibilityVerdict,
    compatibility_notes: job.compatibilityNotes,
    evidence: job.evidence,
    status: job.status,
    acc_decision: job.accDecision,
    action_type: job.actionType,
    action_params: job.actionParams,
    precondition_digest: job.preconditionDigest,
    issued_at: job.issuedAt ? job.issuedAt.toISOString() : null,
    expires_at: job.expiresAt.toISOString(),
    approved_by: job.approvedBy,
    rejected_by: job.rejectedBy,
    rejected_reason: job.rejectedReason,
    signature: job.signature,
    execution_result: job.executionResult,
    created_at: job.createdAt.toISOString(),
    updated_at: job.updatedAt.toISOString(),
  };
}

function canAccessAccJob(
  identity: VerifiedAdminIdentity,
  job: Pick<AccJobRecord, "nodeId" | "domain">,
): boolean {
  if (job.domain && job.domain.length > 0) {
    return canAccessDomain(identity, job.nodeId, job.domain);
  }
  return canAccessNode(identity, job.nodeId);
}

export async function handleListAccJobs(
  repository: HubRepository,
  filter: { readonly status?: string; readonly severity?: string },
  identity?: VerifiedAdminIdentity,
): Promise<AdminHttpResponse> {
  const [fleet, allJobs] = await Promise.all([
    repository.getFleetSummary(),
    repository.listAccJobs(filter),
  ]);

  const effectiveScope = identity ? getEffectiveScope(identity) : null;
  const restrictByScope = Boolean(
    effectiveScope && effectiveScope.role !== "admin" && !effectiveScope.allAccess,
  );
  const jobs = restrictByScope && identity
    ? allJobs.filter((job) => canAccessAccJob(identity, job))
    : allJobs;

  const domains: Record<string, string>[] = [];
  if ("domainsInventory" in repository) {
    const map = (
      repository as unknown as {
        domainsInventory: ReadonlyMap<
          string,
          { domain: string; nodeId: string; docroot: string }
        >;
      }
    ).domainsInventory;
    for (const entry of map.values()) {
      if (restrictByScope && identity && !canAccessDomain(identity, entry.nodeId, entry.domain)) {
        continue;
      }
      domains.push({
        domain: entry.domain,
        node_id: entry.nodeId,
        docroot: entry.docroot,
      });
    }
  }

  return {
    statusCode: 200,
    body: {
      fleet: {
        total_nodes: fleet.totalNodes,
        online_nodes: fleet.onlineNodes,
        pending_acc_count: fleet.pendingAccCount,
      },
      domains,
      jobs: jobs.map(serializeAccJob),
    },
  };
}

export async function handleApproveAccJob(
  admin: VerifiedAdminIdentity,
  jobId: string,
  rawBody: unknown,
  repository: HubRepository,
  signer: Ed25519BundleSigner,
): Promise<AdminHttpResponse> {
  const bodyObj =
    typeof rawBody === "object" && rawBody !== null
      ? (rawBody as Record<string, unknown>)
      : {};

  if (bodyObj["confirm"] !== true) {
    return {
      statusCode: 400,
      body: {
        error: "explicit_confirmation_required",
        message: "ACC confirmation guard requires { confirm: true }",
      },
    };
  }

  const job = await repository.getAccJob(jobId);
  if (!job) {
    return { statusCode: 404, body: { error: "job_not_found" } };
  }
  if (!canAccessAccJob(admin, job)) {
    return forbiddenResponse("This remediation job is outside your access scope.");
  }
  const jobScope = classifyAccJobScope(job);
  const actorScope = getEffectiveScope(admin);
  if (actorScope.role === "content" && jobScope.scope_tier === "host") {
    return forbiddenResponse(
      "Host-level remediation requires operator or admin approval; escalated to Ops.",
    );
  }
  if (job.status !== "pending_acc" || job.accDecision !== "pending") {
    return {
      statusCode: 409,
      body: { error: "job_not_pending_acc", current_status: job.status },
    };
  }

  const now = new Date();
  if (now.getTime() > job.expiresAt.getTime()) {
    return {
      statusCode: 409,
      body: {
        error: "job_expired_rescan_required",
        expires_at: job.expiresAt.toISOString(),
      },
    };
  }

  // Re-evaluate PolicyEngine and verify current precondition/telemetry state before signing.
  const asset = await repository.getAssetNode(job.nodeId);
  const latestSnapshot = await repository.getLatestTelemetrySnapshot(job.nodeId);
  const domainDocroots = new Map<string, string>();
  for (const d of asset?.domains ?? []) {
    domainDocroots.set(d.domain.toLowerCase(), d.docroot);
  }
  const validatedDryRunPackages = new Set<string>(
    (latestSnapshot?.osPackagesJson ?? [])
      .filter(
        (p) =>
          typeof p.candidate_version === "string" &&
          p.candidate_version.length > 0 &&
          p.candidate_version !== p.installed_version,
      )
      .map((p) => p.name),
  );
  const vaultJobNodes = new Map<string, VaultJobScope>();
  if (job.actionType === "restore_vault" && job.actionParams.vault_job_id) {
    const vaultJob = await repository.getAccJob(job.actionParams.vault_job_id);
    if (vaultJob) {
      vaultJobNodes.set(vaultJob.id, {
        nodeId: vaultJob.nodeId,
        domain: vaultJob.domain,
      });
    }
  }
  const recheck = evaluateProposedPlan(
    {
      action_type: job.actionType,
      domain: job.domain,
      rationale: job.summary,
      action_params: {
        target_path: job.actionParams.target_path ?? null,
        service_name: job.actionParams.service_name ?? null,
        package_names: job.actionParams.package_names ?? null,
        vault_job_id: job.actionParams.vault_job_id ?? null,
      },
      precondition_digest: job.preconditionDigest,
    },
    {
      domainDocroots,
      nodeId: job.nodeId,
      siteCount: asset?.domains.length ?? 0,
      validatedDryRunPackages,
      vaultJobNodes,
    },
  );
  if (!recheck.allowed) {
    return {
      statusCode: 409,
      body: {
        error: "policy_recheck_failed",
        message: recheck.reason,
      },
    };
  }
  if (!latestSnapshot) {
    return {
      statusCode: 409,
      body: {
        error: "precondition_unverifiable",
        message: "Latest node snapshot unavailable to verify job precondition.",
      },
    };
  }
  const freshDigest = computePreconditionDigestForPlan(
    recheck.actionType,
    job.domain,
    recheck.normalizedParams,
    {
      schema_version: "1.0.0",
      collected_at: latestSnapshot.collectedAt.toISOString(),
      agent_version: latestSnapshot.agentVersion,
      os_info: latestSnapshot.osInfoJson,
      domains: [],
      os_packages: latestSnapshot.osPackagesJson,
      webroot_deltas: latestSnapshot.webrootDeltasJson,
      persistence: latestSnapshot.persistenceJson,
      collector_warnings: latestSnapshot.collectorWarningsJson,
      service_config_digests: latestSnapshot.serviceConfigDigestsJson,
    },
  );
  if (!freshDigest.ok) {
    return {
      statusCode: 409,
      body: {
        error: "precondition_unverifiable",
        message: "Unable to recompute precondition digest from current node state.",
      },
    };
  }
  if (freshDigest.digest !== job.preconditionDigest.toLowerCase()) {
    return {
      statusCode: 409,
      body: {
        error: "precondition_drift_detected",
        message: "Node state has drifted since this remediation job was created; rescan required.",
      },
    };
  }

  const ttlSeconds =
    typeof bodyObj["ttl_seconds"] === "number" &&
    Number.isInteger(bodyObj["ttl_seconds"]) &&
    bodyObj["ttl_seconds"] >= 60 &&
    bodyObj["ttl_seconds"] <= 3600
      ? bodyObj["ttl_seconds"]
      : 900;

  const signedBundle = signer.signApprovedAccJob(job, admin.adminId, {
    now,
    ttlSeconds,
  });

  if (
    "nodeSigners" in repository &&
    repository.nodeSigners instanceof Map &&
    !repository.nodeSigners.has(job.nodeId)
  ) {
    repository.nodeSigners.set(job.nodeId, signer);
  }

  let updated: AccJobRecord;
  try {
    updated = await repository.approveAccJob(jobId, {
      approvedBy: admin.adminId,
      issuedAt: new Date(signedBundle.issued_at),
      expiresAt: new Date(signedBundle.expires_at),
      preconditionDigest: signedBundle.precondition_digest,
      signature: signedBundle.signature,
    });
  } catch (err) {
    if (err instanceof AccJobExpiredError) {
      return {
        statusCode: 410,
        body: {
          error: "job_expired_rescan_required",
          expires_at: err.expiresAt.toISOString(),
        },
      };
    }
    if (err instanceof AccJobStateConflictError) {
      return {
        statusCode: 409,
        body: { error: "job_not_pending_acc", current_status: err.currentStatus },
      };
    }
    throw err;
  }

  return {
    statusCode: 200,
    body: {
      job: serializeAccJob(updated),
      signed_bundle: signedBundle,
    },
  };
}

export async function handleRejectAccJob(
  admin: VerifiedAdminIdentity,
  jobId: string,
  rawBody: unknown,
  repository: HubRepository,
): Promise<AdminHttpResponse> {
  const bodyObj =
    typeof rawBody === "object" && rawBody !== null
      ? (rawBody as Record<string, unknown>)
      : {};
  const reason =
    typeof bodyObj["reason"] === "string" && bodyObj["reason"].trim().length > 0
      ? bodyObj["reason"].trim().slice(0, 500)
      : "Rejected by operator in ACC";

  const job = await repository.getAccJob(jobId);
  if (!job) {
    return { statusCode: 404, body: { error: "job_not_found" } };
  }
  if (!canAccessAccJob(admin, job)) {
    return forbiddenResponse("This remediation job is outside your access scope.");
  }
  const jobScope = classifyAccJobScope(job);
  const actorScope = getEffectiveScope(admin);
  if (actorScope.role === "content" && jobScope.scope_tier === "host") {
    return forbiddenResponse(
      "Host-level remediation requires operator or admin approval; escalated to Ops.",
    );
  }
  if (job.status !== "pending_acc" || job.accDecision !== "pending") {
    return {
      statusCode: 409,
      body: { error: "job_not_pending_acc", current_status: job.status },
    };
  }

  let updated: AccJobRecord;
  try {
    updated = await repository.rejectAccJob(jobId, {
      rejectedBy: admin.adminId,
      reason,
    });
  } catch (err) {
    if (err instanceof AccJobStateConflictError) {
      return {
        statusCode: 409,
        body: { error: "job_not_pending_acc", current_status: err.currentStatus },
      };
    }
    throw err;
  }

  return {
    statusCode: 200,
    body: {
      job: serializeAccJob(updated),
    },
  };
}
