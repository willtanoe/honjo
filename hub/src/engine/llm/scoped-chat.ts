import {
  classifyAccJobScope,
  CONTENT_ALLOWED_TOOLS,
  VIEWER_ALLOWED_TOOLS,
} from "../../auth/rbac.ts";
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
  type VaultJobScope,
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
export const MAX_TOOL_CALLS_PER_SESSION = 40;
export const MAX_USER_MESSAGE_CHARS = 4000;

export function resolveChatMaxToolCalls(): number {
  const raw = process.env["HONJO_CHAT_MAX_TOOL_CALLS"]?.trim();
  if (!raw) {
    return MAX_DIAGNOSTIC_CALLS_PER_TURN;
  }
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isInteger(parsed)) {
    return MAX_DIAGNOSTIC_CALLS_PER_TURN;
  }
  return Math.max(1, Math.min(MAX_DIAGNOSTIC_CALLS_PER_TURN, parsed));
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function matchesExactDomainBoundary(lowerMessage: string, lowerDomain: string): boolean {
  const pattern = new RegExp(`(?:^|[^a-z0-9.-])${escapeRegExp(lowerDomain)}(?:[^a-z0-9.-]|$)`, "i");
  return pattern.test(lowerMessage);
}
const DIAGNOSTIC_TASK_TTL_SECONDS = 300;
const EXPLICIT_REPORT_REQUEST_RE = /\b(laptri|laporan|triwulan|quarter|xlsx|excel|report)\b/i;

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

// Webhost-first chat session: node_id is the primary scope lock (one webhost hosting many sites).
// A focus_domain is optional; when omitted the session is webhost-wide.
export async function startWebhostChatSession(
  repository: HubRepository,
  nodeId: string,
  focusDomain: string | null,
  adminActor: string,
  now: Date = new Date(),
  userId?: string,
): Promise<ChatSessionRecord> {
  const trimmedNode = nodeId.trim();
  const asset = await repository.getAssetNode(trimmedNode);
  if (!asset) {
    throw new Error(`Webhost '${trimmedNode}' was not found in node inventory`);
  }

  const requestedDomain = (focusDomain ?? "").trim();
  let domain: string | null = null;
  let scopedDocroot: string | null = null;
  let vhostConfigPath: string | null = null;
  if (requestedDomain.length > 0) {
    const match = asset.domains.find(
      (item) => item.domain.toLowerCase() === requestedDomain.toLowerCase(),
    );
    if (!match) {
      throw new Error(
        `Domain '${requestedDomain}' is not hosted on webhost '${asset.node.id}'`,
      );
    }
    domain = match.domain;
    scopedDocroot = match.docroot;
    vhostConfigPath = match.vhostConfigPath;
  }

  const session = await repository.createChatSession(
    {
      ...(userId ? { userId } : {}),
      domain,
      nodeId: asset.node.id,
      scopedDocroot,
      vhostConfigPath,
      createdBy: adminActor,
    },
    now,
  );

  const phpRuntimes =
    asset.latestTelemetry?.hardwareInfoJson?.php_runtimes ?? [];
  await repository.appendAuditLog(
    {
      actorType: "admin",
      actorId: adminActor,
      action: "admin.chat.session_start",
      nodeId: asset.node.id,
      metadataJson: {
        session_id: session.id,
        node_id: asset.node.id,
        focus_domain: domain,
        webhost_wide: domain === null,
        site_count: asset.domains.length,
        php_runtimes: phpRuntimes,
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
  options?: {
    readonly diagnosticWaitMs?: number;
    readonly pollIntervalMs?: number;
    readonly userRole?: "admin" | "operator" | "content" | "viewer";
    readonly canGenerateFleetReports?: boolean;
  },
): Promise<ScopedChatTurnResult> {
  const session = await repository.getChatSession(sessionId);
  if (!session) {
    throw new Error("Chat session not found");
  }

  const trimmedMsg = userMessage.trim();
  if (trimmedMsg.length === 0 || trimmedMsg.length > MAX_USER_MESSAGE_CHARS) {
    throw new Error(`Message length must be between 1 and ${MAX_USER_MESSAGE_CHARS} characters`);
  }

  await repository.appendChatMessage(
    {
      sessionId: session.id,
      role: "user",
      content: trimmedMsg,
    },
    now,
  );

  const hasNodeScope = session.nodeId.length > 0;
  const hasFocusDomain = session.domain.length > 0;
  const isGeneralSession = !hasNodeScope;
  const isWebhostWideSession = hasNodeScope && !hasFocusDomain;
  const chatMode = isGeneralSession
    ? "general"
    : isWebhostWideSession
      ? "webhost"
      : "domain";
  const asset = hasNodeScope
    ? await repository.getAssetNode(session.nodeId)
    : null;
  const siteCount = asset?.domains.length ?? 0;
  const globalPhpRuntimes =
    asset?.latestTelemetry?.hardwareInfoJson?.php_runtimes ?? [];
  const isViewer = options?.userRole === "viewer";
  const isContent = options?.userRole === "content";
  const sourceDomains = isViewer && hasFocusDomain
    ? (asset?.domains ?? []).filter(
        (d) => d.domain.toLowerCase() === session.domain.toLowerCase(),
      )
    : asset?.domains ?? [];
  const hostedDomains = sourceDomains.slice(0, 50).map((d) => {
    const ext = d as unknown as {
      isLive?: boolean | null;
      phpRuntime?: string | null;
      appStack?: {
        framework?: string;
        framework_version?: string | null;
        webserver?: string;
      } | null;
    };
    return {
      domain: d.domain,
      docroot: d.docroot,
      is_live: typeof ext.isLive === "boolean" ? ext.isLive : null,
      php_runtime: ext.phpRuntime ?? d.runtimeVersion ?? null,
      app_stack: ext.appStack ?? null,
    };
  });

  const llmOut = await llmClient.runScopedChatTurn({
    domain: hasFocusDomain ? session.domain : null,
    nodeId: hasNodeScope ? session.nodeId : null,
    scopedDocroot: hasFocusDomain ? session.scopedDocroot : null,
    vhostConfigPath: hasFocusDomain ? session.vhostConfigPath : null,
    mode: chatMode,
    focusDomain: hasFocusDomain ? session.domain : null,
    siteCount,
    phpRuntimes: globalPhpRuntimes,
    webhostHostname: asset?.node.hostname ?? null,
    hostedDomains,
    history: session.messages.map((m) => ({
      role: m.role,
      content: m.content,
    })),
    userMessage: trimmedMsg,
  });

  const maxToolCalls = resolveChatMaxToolCalls();
  const priorToolCallsCount = session.messages.reduce(
    (sum, m) => sum + (Array.isArray(m.toolCalls) ? m.toolCalls.length : 0),
    0,
  );
  if (llmOut.diagnostic_calls.length > maxToolCalls) {
    await repository.appendAuditLog(
      {
        actorType: "system",
        actorId: "scoped_chat_guard",
        action: "chat.tool_budget_exceeded",
        nodeId: session.nodeId,
        metadataJson: {
          session_id: session.id,
          requested_calls: llmOut.diagnostic_calls.length,
          max_allowed: maxToolCalls,
        },
      },
      now,
    );
    throw new Error(
      `Diagnostic tool call limit exceeded (${llmOut.diagnostic_calls.length} > ${maxToolCalls} max per turn)`,
    );
  }
  if (priorToolCallsCount + llmOut.diagnostic_calls.length > MAX_TOOL_CALLS_PER_SESSION) {
    await repository.appendAuditLog(
      {
        actorType: "system",
        actorId: "scoped_chat_guard",
        action: "chat.session_tool_budget_exceeded",
        nodeId: session.nodeId,
        metadataJson: {
          session_id: session.id,
          prior_calls: priorToolCallsCount,
          requested_calls: llmOut.diagnostic_calls.length,
          max_session_calls: MAX_TOOL_CALLS_PER_SESSION,
        },
      },
      now,
    );
    throw new Error(
      `Diagnostic tool call limit exceeded (${priorToolCallsCount + llmOut.diagnostic_calls.length} > ${MAX_TOOL_CALLS_PER_SESSION} max per session)`,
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
    if (isViewer && !VIEWER_ALLOWED_TOOLS.has(call.tool)) {
      rejectedDiagnostics.push(
        `${call.tool}: viewer role is restricted to site-home read-only tools`,
      );
      continue;
    }
    if (isContent && !CONTENT_ALLOWED_TOOLS.has(call.tool)) {
      rejectedDiagnostics.push(
        `${call.tool}: content role is restricted to docroot tools; escalate host/vhost checks to Ops/Admin`,
      );
      continue;
    }
    const isHostWideTool = call.tool === "check_persistence";
    if (isWebhostWideSession && !isHostWideTool) {
      rejectedDiagnostics.push(
        `${call.tool}: webhost-wide scope requires a focus_domain; only check_persistence is permitted host-wide`,
      );
      continue;
    }

    // Webhost-wide mode permits ONLY host-level check_persistence without a focus_domain lock.
    const scope =
      isWebhostWideSession && isHostWideTool
        ? {
            domain: session.nodeId,
            docroot: "/",
            vhostConfigPath: "/etc/hosts",
          }
        : {
            domain: session.domain,
            docroot: session.scopedDocroot,
            vhostConfigPath: session.vhostConfigPath,
          };
    const scopeCheck = validateScopedDiagnosticCall(call.tool, call.args, scope);
    if (!scopeCheck.ok) {
      rejectedDiagnostics.push(`${call.tool}: ${scopeCheck.reason}`);
      continue;
    }

    const candidateTask: DiagnosticTask = {
      schema_version: "1.0.0",
      job_id: randomUUID(),
      job_kind: "diagnostic",
      domain: scope.domain,
      scoped_docroot: scope.docroot,
      vhost_config_path: scope.vhostConfigPath,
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

  if (!isGeneralSession && !isViewer && llmOut.proposed_plan !== null) {
    const domainDocroots = new Map<string, string>();
    if (hasFocusDomain) {
      domainDocroots.set(session.domain.toLowerCase(), session.scopedDocroot);
    } else {
      for (const hosted of asset?.domains ?? []) {
        domainDocroots.set(hosted.domain.toLowerCase(), hosted.docroot);
      }
    }
    const latestSnapshot = await repository.getLatestTelemetrySnapshot(
      session.nodeId,
    );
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
    if (
      llmOut.proposed_plan.action_type === "restore_vault" &&
      llmOut.proposed_plan.action_params.vault_job_id
    ) {
      const vaultJob = await repository.getAccJob(llmOut.proposed_plan.action_params.vault_job_id);
      if (vaultJob) {
        vaultJobNodes.set(vaultJob.id, {
          nodeId: vaultJob.nodeId,
          domain: vaultJob.domain,
        });
      }
    }
    const planDomain =
      (hasFocusDomain ? session.domain : llmOut.proposed_plan.domain) ?? null;
    const policy = evaluateProposedPlan(
      { ...llmOut.proposed_plan, domain: planDomain },
      {
        domainDocroots,
        nodeId: session.nodeId,
        siteCount,
        validatedDryRunPackages,
        vaultJobNodes,
      },
    );

    let digestOutcome: PreconditionDigestOutcome | null = null;
    if (policy.allowed) {
      const snapshot = latestSnapshot;
      if (!snapshot) {
        digestOutcome = {
          ok: false,
          reason: `no telemetry snapshot available for node '${session.nodeId}'`,
        };
      } else {
        digestOutcome = computePreconditionDigestForPlan(
          policy.actionType,
          planDomain,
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
      const tier = classifyAccJobScope({
        actionType: policy.actionType,
        domain: planDomain,
        actionParams: policy.normalizedParams,
      });
      const isGlobalAction = tier.scope_tier === "host";
      const escalatedPrefix = isContent && isGlobalAction ? "[Escalated to Ops] " : "";
      const blastRadiusNote = isGlobalAction
        ? `Global ${policy.actionType} on webhost ${session.nodeId} affects all ${siteCount} sites (global PHP runtimes: ${globalPhpRuntimes.join(", ") || "none reported"}).`
        : planDomain
          ? `Targeted to site ${planDomain} on webhost ${session.nodeId} (${siteCount} sites total).`
          : `Webhost-wide scope on ${session.nodeId} (${siteCount} sites total).`;
      const created = await repository.createPendingAccJob(
        {
          nodeId: session.nodeId,
          domain: planDomain,
          source: "llm_triage",
          summary: `${escalatedPrefix}${llmOut.proposed_plan.rationale}`,
          severity: "high",
          confidence: 0.85,
          compatibilityVerdict:
            policy.actionType === "reload_svc" ? "RESTART_REQUIRED" : "PASSED",
          compatibilityNotes: `Proposed during ${chatMode} investigation by ${adminActor}; requires human ACC & Ed25519 signature. ${blastRadiusNote}`,
          evidence: [
            {
              source: "scoped_chat",
              path:
                policy.normalizedParams.target_path ??
                (session.scopedDocroot || session.nodeId),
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
            node_id: session.nodeId,
            focus_domain: hasFocusDomain ? session.domain : null,
            mode: chatMode,
            site_count: siteCount,
            reason,
          },
        },
        now,
      );
    }
  }

  const diagnosticWaitMs = options?.diagnosticWaitMs ?? Number(process.env["HONJO_DIAGNOSTIC_WAIT_MS"] ?? 15_000);
  const pollIntervalMs = options?.pollIntervalMs ?? 400;
  let finalReply = llmOut.reply;
  const collectedResults: { role: "tool_result"; content: string }[] = [];
  // Execute & collect diagnostic tool results first so report_calls guards see current-turn untrusted output.
  if (queuedDiagnostics.length > 0 && diagnosticWaitMs > 0) {
    const deadlineMs = Date.now() + diagnosticWaitMs;
    const pendingIds = new Set(queuedDiagnostics.map((t) => t.job_id));

    while (pendingIds.size > 0 && Date.now() < deadlineMs) {
      for (const jobId of [...pendingIds]) {
        const job = await repository.getDiagnosticJob(jobId);
        if (job && (job.status === "completed" || job.status === "failed")) {
          pendingIds.delete(jobId);
          const summary = job.result
            ? JSON.stringify({
                tool: job.task.tool,
                status: job.status,
                output: job.result.output,
              })
            : JSON.stringify({
                tool: job.task.tool,
                status: job.status,
                output: "no output",
              });
          collectedResults.push({ role: "tool_result", content: summary });
        }
      }
      if (pendingIds.size > 0) {
        await new Promise((resolvePromise) => setTimeout(resolvePromise, pollIntervalMs));
      }
    }

    if (collectedResults.length > 0) {
      const synthesisHistory = [
        ...session.messages.map((m) => ({ role: m.role, content: m.content })),
        { role: "user" as const, content: trimmedMsg },
        { role: "assistant" as const, content: llmOut.reply },
        ...collectedResults,
      ];
      try {
        const synthesis = await llmClient.runScopedChatTurn({
          domain: hasFocusDomain ? session.domain : null,
          nodeId: hasNodeScope ? session.nodeId : null,
          scopedDocroot: hasFocusDomain ? session.scopedDocroot : null,
          vhostConfigPath: hasFocusDomain ? session.vhostConfigPath : null,
          mode: chatMode,
          focusDomain: hasFocusDomain ? session.domain : null,
          siteCount,
          phpRuntimes: globalPhpRuntimes,
          webhostHostname: asset?.node.hostname ?? null,
          hostedDomains,
          history: synthesisHistory,
          userMessage:
            "Synthesize the tool_result output above into a concise, direct final answer without queuing more tools unless essential.",
        });
        if (synthesis.reply.trim().length > 0) {
          finalReply = synthesis.reply;
        }
      } catch {
        // Keep initial reply if synthesis call fails; tool outputs are already persisted.
      }
    }
  }

  const reportArtifacts: ReportArtifactRecord[] = [];
  const reportCalls = llmOut.report_calls ?? [];
  const canGenerateFleetReports = options?.canGenerateFleetReports === true;
  const sawCurrentTurnUntrustedTool =
    queuedDiagnostics.length > 0 || collectedResults.length > 0;
  const sawPriorUntrustedToolResult = session.messages.some(
    (m) => m.role === "tool_result",
  );
  const sawUntrustedToolResult =
    sawPriorUntrustedToolResult || sawCurrentTurnUntrustedTool;
  const explicitReportRequest = EXPLICIT_REPORT_REQUEST_RE.test(trimmedMsg);
  if (reportCalls.length > 0 && !canGenerateFleetReports) {
    const reason = "fleet-wide Laptri reports require admin or all_access permissions";
    rejectedDiagnostics.push(`generate_laptri_xlsx: ${reason}`);
    await repository.appendAuditLog(
      {
        actorType: "system",
        actorId: "policy_engine",
        action: "policy.report_rejected",
        nodeId: session.nodeId || null,
        metadataJson: {
          session_id: session.id,
          user_role: options?.userRole ?? "unknown",
          requested_count: reportCalls.length,
          reason,
        },
      },
      now,
    );
  } else if (reportCalls.length > 0 && sawCurrentTurnUntrustedTool) {
    rejectedDiagnostics.push(
      "generate_laptri_xlsx: blocked report generation in the same turn as diagnostic tool execution/output",
    );
  } else if (reportCalls.length > 0 && sawUntrustedToolResult && !explicitReportRequest) {
    rejectedDiagnostics.push(
      "generate_laptri_xlsx: skipped automatic report generation after untrusted tool_result without explicit user request",
    );
  } else if (reportCalls.length > 0) {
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
      content: finalReply,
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
    reply: finalReply,
    queuedDiagnostics,
    rejectedDiagnostics,
    draftAccJob,
    rejectedPlanReason,
    reportArtifacts,
  };
}
