import type { TelemetryPayload } from "../contracts/types.ts";
import { validateLlmTriageOutput } from "../contracts/validator.ts";
import type {
  AccJobRecord,
  FindingRecord,
  HubRepository,
} from "../db/repository.ts";
import { runDeterministicPreFilter } from "./deterministic/noise-filter.ts";
import type { LlmProviderClient } from "./llm/client.ts";
import { evaluateProposedPlan, type VaultJobScope } from "./policy/policy-engine.ts";
import { computePreconditionDigestForPlan } from "./precondition.ts";

export interface TriagePipelineOutcome {
  readonly skippedLlmAsBenignNoise: boolean;
  readonly droppedNoiseCount: number;
  readonly finding: FindingRecord | null;
  readonly pendingAccJob: AccJobRecord | null;
  readonly policyRejectionReason: string | null;
}

export async function runTelemetryTriagePipeline(
  repository: HubRepository,
  llmClient: LlmProviderClient,
  nodeId: string,
  telemetry: TelemetryPayload,
  now: Date = new Date(),
): Promise<TriagePipelineOutcome> {
  const preFilter = runDeterministicPreFilter(telemetry);
  if (!preFilter.shouldInvokeLlm) {
    return {
      skippedLlmAsBenignNoise: true,
      droppedNoiseCount: preFilter.droppedNoiseCount,
      finding: null,
      pendingAccJob: null,
      policyRejectionReason: null,
    };
  }

  const rawTriage = await llmClient.triageTelemetry({
    nodeId,
    filteredTelemetry: preFilter.filteredTelemetry,
    deterministicSignals: preFilter.signals,
  });

  const schemaCheck = validateLlmTriageOutput(rawTriage);
  if (!schemaCheck.ok) {
    throw new Error(
      `LLM triage output failed schema validation: ${schemaCheck.errors.join("; ")}`,
    );
  }
  const triage = schemaCheck.data;

  if (!triage.requires_acc || triage.proposed_plan === null) {
    const finding = await repository.recordFindingOnly(
      {
        nodeId,
        domain: null,
        source: "llm_triage",
        summary: triage.summary,
        severity: triage.severity,
        confidence: triage.confidence,
        compatibilityVerdict: triage.compatibility_verdict,
        compatibilityNotes: triage.compatibility_notes,
        evidence: triage.evidence,
      },
      now,
    );
    return {
      skippedLlmAsBenignNoise: false,
      droppedNoiseCount: preFilter.droppedNoiseCount,
      finding,
      pendingAccJob: null,
      policyRejectionReason: null,
    };
  }

  const domainDocroots = new Map<string, string>();
  for (const dom of telemetry.domains) {
    domainDocroots.set(dom.domain.toLowerCase(), dom.docroot);
  }
  const validatedDryRunPackages = new Set<string>(
    preFilter.filteredTelemetry.os_packages.map((p) => p.name),
  );

  const vaultJobNodes = new Map<string, VaultJobScope>();
  if (
    triage.proposed_plan.action_type === "restore_vault" &&
    triage.proposed_plan.action_params.vault_job_id
  ) {
    const vaultJob = await repository.getAccJob(triage.proposed_plan.action_params.vault_job_id);
    if (vaultJob) {
      vaultJobNodes.set(vaultJob.id, {
        nodeId: vaultJob.nodeId,
        domain: vaultJob.domain,
      });
    }
  }
  const policy = evaluateProposedPlan(triage.proposed_plan, {
    domainDocroots,
    nodeId,
    siteCount: telemetry.domains.length,
    validatedDryRunPackages,
    vaultJobNodes,
  });

  const digestOutcome = policy.allowed
    ? computePreconditionDigestForPlan(
        policy.actionType,
        triage.proposed_plan.domain,
        policy.normalizedParams,
        preFilter.filteredTelemetry,
      )
    : null;
  const rejectionReason =
    policy.allowed === false
      ? policy.reason
      : digestOutcome && !digestOutcome.ok
        ? digestOutcome.reason
        : null;

  if (!policy.allowed || !digestOutcome || !digestOutcome.ok) {
    const reason = rejectionReason ?? "policy evaluation rejected plan";
    await repository.appendAuditLog(
      {
        actorType: "system",
        actorId: "policy_engine",
        action: "policy.triage_plan_rejected",
        nodeId,
        metadataJson: {
          domain: triage.proposed_plan.domain,
          action_type: triage.proposed_plan.action_type,
          reason,
        },
      },
      now,
    );

    const finding = await repository.recordFindingOnly(
      {
        nodeId,
        domain: triage.proposed_plan.domain,
        source: "llm_triage",
        summary: triage.summary,
        severity: triage.severity,
        confidence: triage.confidence,
        compatibilityVerdict: "CONFLICT",
        compatibilityNotes: `Blocked by PolicyEngine: ${reason}`,
        evidence: triage.evidence,
      },
      now,
    );

    return {
      skippedLlmAsBenignNoise: false,
      droppedNoiseCount: preFilter.droppedNoiseCount,
      finding,
      pendingAccJob: null,
      policyRejectionReason: reason,
    };
  }

  const created = await repository.createPendingAccJob(
    {
      nodeId,
      domain: triage.proposed_plan.domain,
      source: "llm_triage",
      summary: triage.summary,
      severity: triage.severity,
      confidence: triage.confidence,
      compatibilityVerdict: triage.compatibility_verdict,
      compatibilityNotes: triage.compatibility_notes,
      evidence: triage.evidence,
      actionType: policy.actionType,
      actionParams: policy.normalizedParams,
      preconditionDigest: digestOutcome.digest,
    },
    now,
  );

  return {
    skippedLlmAsBenignNoise: false,
    droppedNoiseCount: preFilter.droppedNoiseCount,
    finding: created.finding,
    pendingAccJob: created.job,
    policyRejectionReason: null,
  };
}
