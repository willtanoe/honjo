import { randomUUID } from "node:crypto";
import type { DiagnosticTask } from "../../contracts/types.ts";
import { validateDiagnosticTask } from "../../contracts/validator.ts";
import type {
  AccJobRecord,
  ChatSessionRecord,
  HubRepository,
  ReportArtifactRecord,
} from "../../db/repository.ts";
import {
  evaluateProposedPlan,
  validateScopedDiagnosticCall,
} from "../policy/policy-engine.ts";
import {
  computePreconditionDigestForPlan,
  type PreconditionDigestOutcome,
} from "../precondition.ts";
import {
  createDeterministicNarrativeDrafter,
  createLlmNarrativeDrafter,
  type LaptriNarrativeDrafter,
} from "../reports/drafter.ts";
import { generateLaptriXlsx } from "../reports/service.ts";
import type { LlmProviderClient } from "./client.ts";

export const MAX_DIAGNOSTIC_CALLS_PER_TURN = 8;
const DIAGNOSTIC_TASK_TTL_SECONDS = 300;

export interface ScopedChatTurnResult {
  readonly session: ChatSessionRecord;
  readonly reply: string;
  readonly queuedDiagnostics: readonly DiagnosticTask[];
  readonly rejectedDiagnostics: readonly string[];
  readonly draftAccJob: AccJobRecord | null;
  readonly rejectedPlanReason: string | null;
  readonly reportArtifacts: readonly ReportArtifactRecord[];
}

export async function startScopedChatSession(
  repository: HubRepository,
  domain: string,
  adminActor: string,
  now: Date = new Date(),
): Promise<ChatSessionRecord> {
  const scope = await repository.findDomainScope(domain);
  if (!scope) {
    throw new Error(
      `Domain '${domain}' was not found in domains_inventory`,
    );
  }

  const session = await repository.createChatSession(
    {
      domain: scope.domain,
      nodeId: scope.nodeId,
      scopedDocroot: scope.docroot,
      vhostConfigPath: scope.vhostConfigPath,
      createdBy: adminActor,
    },
    now,
  );

  await repository.appendAuditLog(
    {
      actorType: "admin",
      actorId: adminActor,
      action: "admin.chat.session_start",
      nodeId: scope.nodeId,
      metadataJson: {
        session_id: session.id,
        domain: scope.domain,
        scoped_docroot: scope.docroot,
      },
    },
    now,
  );

  return session;
}

// General chat session without a locked server scope. Supports general Q&A and Laptri reports,
// but never diagnostic tools or execution plans because there is no scoped docroot.
export async function startGeneralChatSession(
  repository: HubRepository,
  adminActor: string,
  now: Date = new Date(),
): Promise<ChatSessionRecord> {
  const session = await repository.createChatSession(
    {
      domain: null,
      nodeId: null,
      scopedDocroot: null,
      vhostConfigPath: null,
      createdBy: adminActor,
    },
    now,
  );
  await repository.appendAuditLog(
    {
      actorType: "admin",
      actorId: adminActor,
      action: "admin.chat.session_start",
      nodeId: null,
      metadataJson: {
        session_id: session.id,
        domain: null,
        general: true,
      },
    },
    now,
  );
  return session;
}

// Resolves the locked domain scope, caps read-only diagnostic calls at 8/turn, and routes any draft plan through PolicyEngine into pending_acc.
export async function executeScopedChatTurn(
  repository: HubRepository,
  llmClient: LlmProviderClient,
  sessionId: string,
  userMessage: string,
  adminActor: string,
  now: Date = new Date(),
): Promise<ScopedChatTurnResult> {
  const session = await repository.getChatSession(sessionId);
  if (!session) {
    throw new Error("Chat session not found");
  }

  const trimmedMsg = userMessage.trim();
  if (trimmedMsg.length === 0 || trimmedMsg.length > 4000) {
    throw new Error("Message length must be between 1 and 4000 characters");
  }

  await repository.appendChatMessage(
    {
      sessionId: session.id,
      role: "user",
      content: trimmedMsg,
    },
    now,
  );

  const isGeneralSession = session.domain.length === 0 || session.nodeId.length === 0;
  const llmOut = await llmClient.runScopedChatTurn({
    domain: isGeneralSession ? null : session.domain,
    nodeId: isGeneralSession ? null : session.nodeId,
    scopedDocroot: isGeneralSession ? null : session.scopedDocroot,
    vhostConfigPath: isGeneralSession ? null : session.vhostConfigPath,
    history: session.messages.map((m) => ({
      role: m.role,
      content: m.content,
    })),
    userMessage: trimmedMsg,
  });

  if (llmOut.diagnostic_calls.length > MAX_DIAGNOSTIC_CALLS_PER_TURN) {
    await repository.appendAuditLog(
      {
        actorType: "system",
        actorId: "scoped_chat_guard",
        action: "chat.tool_budget_exceeded",
        nodeId: session.nodeId,
        metadataJson: {
          session_id: session.id,
          requested_calls: llmOut.diagnostic_calls.length,
          max_allowed: MAX_DIAGNOSTIC_CALLS_PER_TURN,
        },
      },
      now,
    );
    throw new Error(
      `Diagnostic tool call limit exceeded (${llmOut.diagnostic_calls.length} > ${MAX_DIAGNOSTIC_CALLS_PER_TURN} max per turn)`,
    );
  }

  const queuedDiagnostics: DiagnosticTask[] = [];
  const rejectedDiagnostics: string[] = [];
  const issuedAt = now.toISOString();
  const expiresAt = new Date(
    now.getTime() + DIAGNOSTIC_TASK_TTL_SECONDS * 1000,
  ).toISOString();

  if (isGeneralSession) {
    for (const call of llmOut.diagnostic_calls) {
      rejectedDiagnostics.push(
        `${call.tool}: general chat session has no locked domain scope`,
      );
    }
  }

  for (const call of isGeneralSession ? [] : llmOut.diagnostic_calls) {
    const scopeCheck = validateScopedDiagnosticCall(call.tool, call.args, {
      domain: session.domain,
      docroot: session.scopedDocroot,
      vhostConfigPath: session.vhostConfigPath,
    });
    if (!scopeCheck.ok) {
      rejectedDiagnostics.push(`${call.tool}: ${scopeCheck.reason}`);
      continue;
    }

    const candidateTask: DiagnosticTask = {
      schema_version: "1.0.0",
      job_id: randomUUID(),
      job_kind: "diagnostic",
      domain: session.domain,
      scoped_docroot: session.scopedDocroot,
      vhost_config_path: session.vhostConfigPath,
      tool: call.tool,
      args: scopeCheck.normalizedArgs,
      issued_at: issuedAt,
      expires_at: expiresAt,
    };

    const validatedTask = validateDiagnosticTask(candidateTask);
    if (!validatedTask.ok) {
      rejectedDiagnostics.push(
        `${call.tool}: ${validatedTask.errors.join(", ")}`,
      );
      continue;
    }

    await repository.enqueueDiagnosticJob(
      session.nodeId,
      validatedTask.data,
      session.id,
      now,
    );
    queuedDiagnostics.push(validatedTask.data);
  }

  let draftAccJob: AccJobRecord | null = null;
  let rejectedPlanReason: string | null = null;

  if (isGeneralSession && llmOut.proposed_plan !== null) {
    // eslint-disable-next-line no-empty
    rejectedPlanReason = "general chat session has no locked domain scope";
    await repository.appendAuditLog(
      {
        actorType: "system",
        actorId: "policy_engine",
        action: "policy.chat_plan_rejected",
        nodeId: null,
        metadataJson: {
          session_id: session.id,
          domain: null,
          reason: rejectedPlanReason,
        },
      },
      now,
    );
  }

  if (!isGeneralSession && llmOut.proposed_plan !== null) {
    const domainDocroots = new Map<string, string>([
      [session.domain.toLowerCase(), session.scopedDocroot],
    ]);
    const policy = evaluateProposedPlan(llmOut.proposed_plan, {
      domainDocroots,
    });

    let digestOutcome: PreconditionDigestOutcome | null = null;
    if (policy.allowed) {
      const snapshot = await repository.getLatestTelemetrySnapshot(
        session.nodeId,
      );
      if (!snapshot) {
        digestOutcome = {
          ok: false,
          reason: `no telemetry snapshot available for node '${session.nodeId}'`,
        };
      } else {
        digestOutcome = computePreconditionDigestForPlan(
          policy.actionType,
          session.domain,
          policy.normalizedParams,
          {
            schema_version: "1.0.0",
            collected_at: snapshot.collectedAt.toISOString(),
            agent_version: snapshot.agentVersion,
            os_info: snapshot.osInfoJson,
            domains: [],
            os_packages: snapshot.osPackagesJson,
            webroot_deltas: snapshot.webrootDeltasJson,
            persistence: snapshot.persistenceJson,
            collector_warnings: snapshot.collectorWarningsJson,
            service_config_digests: snapshot.serviceConfigDigestsJson,
          },
        );
      }
    }

    const rejectionReason =
      policy.allowed === false
        ? policy.reason
        : digestOutcome && !digestOutcome.ok
          ? digestOutcome.reason
          : null;

    if (policy.allowed && digestOutcome && digestOutcome.ok) {
      const created = await repository.createPendingAccJob(
        {
          nodeId: session.nodeId,
          domain: session.domain,
          source: "llm_triage",
          summary: llmOut.proposed_plan.rationale,
          severity: "high",
          confidence: 0.85,
          compatibilityVerdict:
            policy.actionType === "reload_svc" ? "RESTART_REQUIRED" : "PASSED",
          compatibilityNotes: `Proposed during scoped investigation by ${adminActor}; requires human ACC & Ed25519 signature.`,
          evidence: [
            {
              source: "scoped_chat",
              path:
                policy.normalizedParams.target_path ?? session.scopedDocroot,
              snippet: llmOut.proposed_plan.rationale,
            },
          ],
          actionType: policy.actionType,
          actionParams: policy.normalizedParams,
          preconditionDigest: digestOutcome.digest,
        },
        now,
      );
      draftAccJob = created.job;
    } else {
      const reason = rejectionReason ?? "policy evaluation rejected plan";
      rejectedPlanReason = reason;
      await repository.appendAuditLog(
        {
          actorType: "system",
          actorId: "policy_engine",
          action: "policy.chat_plan_rejected",
          nodeId: session.nodeId,
          metadataJson: {
            session_id: session.id,
            domain: session.domain,
            reason,
          },
        },
        now,
      );
    }
  }

  const reportArtifacts: ReportArtifactRecord[] = [];
  const reportCalls = llmOut.report_calls ?? [];
  if (reportCalls.length > 0) {
    let drafter: LaptriNarrativeDrafter = createDeterministicNarrativeDrafter();
    for (const call of reportCalls.slice(0, 2)) {
      const title = call.title ?? undefined;
      if (llmClient.draftLaptriNarrative) {
        const draftNarrative = llmClient.draftLaptriNarrative.bind(llmClient);
        drafter = createLlmNarrativeDrafter((input) =>
          draftNarrative({
            title: title ?? String(input.facts["period_start"] ?? ""),
            periodStart: String(input.facts["period_start"] ?? ""),
            periodEnd: String(input.facts["period_end"] ?? ""),
            facts: input.facts,
          }),
        );
      }
      try {
        const generated = await generateLaptriXlsx(
          repository,
          {
            periodStart: call.period_start,
            periodEnd: call.period_end,
            ...(call.title ? { title: call.title } : {}),
            chatSessionId: session.id,
            chatMessageId: null,
            actor: adminActor,
          },
          drafter,
          now,
        );
        reportArtifacts.push(generated.artifact);
      } catch (err) {
        rejectedDiagnostics.push(
          `generate_laptri_xlsx: ${err instanceof Error ? err.message : "generation failed"}`,
        );
      }
    }
  }

  await repository.appendChatMessage(
    {
      sessionId: session.id,
      role: "assistant",
      content: llmOut.reply,
      toolCalls: queuedDiagnostics.length > 0 ? queuedDiagnostics : null,
      reportArtifactId: reportArtifacts[0]?.id ?? null,
    },
    now,
  );

  const updatedSession = await repository.getChatSession(session.id);
  if (!updatedSession) {
    throw new Error("Chat session lost after update");
  }

  return {
    session: updatedSession,
    reply: llmOut.reply,
    queuedDiagnostics,
    rejectedDiagnostics,
    draftAccJob,
    rejectedPlanReason,
    reportArtifacts,
  };
}
