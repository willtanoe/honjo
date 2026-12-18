import type { ChatSessionRecord, HubRepository } from "../../db/repository.ts";
import type { LlmProviderClient } from "../../engine/llm/client.ts";
import {
  executeScopedChatTurn,
  MAX_DIAGNOSTIC_CALLS_PER_TURN,
  startGeneralChatSession,
  startScopedChatSession,
} from "../../engine/llm/scoped-chat.ts";
import type { VerifiedAdminIdentity } from "../../security/admin-auth.ts";
import { type AdminHttpResponse, serializeAccJob } from "./acc.ts";
import { serializeReportArtifact } from "./reports.ts";

function serializeChatSession(
  session: ChatSessionRecord,
): Record<string, unknown> {
  const general = session.domain.length === 0 || session.nodeId.length === 0;
  return {
    id: session.id,
    mode: general ? "general" : "scoped",
    domain: general ? null : session.domain,
    node_id: general ? null : session.nodeId,
    scoped_docroot: general ? null : session.scopedDocroot,
    vhost_config_path: general ? null : session.vhostConfigPath,
    max_calls_per_turn: MAX_DIAGNOSTIC_CALLS_PER_TURN,
    created_by: session.createdBy,
    created_at: session.createdAt.toISOString(),
    messages: session.messages.map((m) => ({
      id: m.id,
      role: m.role,
      content: m.content,
      tool_calls: m.toolCalls,
      report_artifact: m.reportArtifact
        ? serializeReportArtifact(m.reportArtifact)
        : null,
      created_at: m.createdAt.toISOString(),
    })),
  };
}

export async function handleCreateChatSession(
  admin: VerifiedAdminIdentity,
  rawBody: unknown,
  repository: HubRepository,
): Promise<AdminHttpResponse> {
  const bodyObj =
    typeof rawBody === "object" && rawBody !== null
      ? (rawBody as Record<string, unknown>)
      : {};
  const domain =
    typeof bodyObj["domain"] === "string" ? bodyObj["domain"].trim() : "";

  if (!domain) {
    const session = await startGeneralChatSession(repository, admin.adminId);
    return {
      statusCode: 201,
      body: { session: serializeChatSession(session) },
    };
  }

  try {
    const session = await startScopedChatSession(
      repository,
      domain,
      admin.adminId,
    );
    return {
      statusCode: 201,
      body: { session: serializeChatSession(session) },
    };
  } catch (err) {
    return {
      statusCode: 404,
      body: {
        error: "domain_not_in_inventory",
        message: err instanceof Error ? err.message : "Unknown domain",
      },
    };
  }
}

export async function handleGetChatSession(
  sessionId: string,
  repository: HubRepository,
): Promise<AdminHttpResponse> {
  const session = await repository.getChatSession(sessionId);
  if (!session) {
    return { statusCode: 404, body: { error: "chat_session_not_found" } };
  }
  return {
    statusCode: 200,
    body: { session: serializeChatSession(session) },
  };
}

export async function handlePostChatMessage(
  admin: VerifiedAdminIdentity,
  sessionId: string,
  rawBody: unknown,
  repository: HubRepository,
  llmClient: LlmProviderClient,
): Promise<AdminHttpResponse> {
  const bodyObj =
    typeof rawBody === "object" && rawBody !== null
      ? (rawBody as Record<string, unknown>)
      : {};
  const message =
    typeof bodyObj["message"] === "string" ? bodyObj["message"] : "";

  if (message.trim().length === 0) {
    return { statusCode: 400, body: { error: "empty_message" } };
  }

  try {
    const turn = await executeScopedChatTurn(
      repository,
      llmClient,
      sessionId,
      message,
      admin.adminId,
    );

    return {
      statusCode: 200,
      body: {
        session: serializeChatSession(turn.session),
        reply: turn.reply,
        queued_diagnostics: turn.queuedDiagnostics,
        rejected_diagnostics: turn.rejectedDiagnostics,
        draft_acc_job: turn.draftAccJob
          ? serializeAccJob(turn.draftAccJob)
          : null,
        rejected_plan_reason: turn.rejectedPlanReason,
        report_artifacts: turn.reportArtifacts.map(serializeReportArtifact),
      },
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Chat turn failed";
    const isBudgetError = msg.includes("Diagnostic tool call limit exceeded");
    const isNotFound = msg === "Chat session not found";
    return {
      statusCode: isNotFound ? 404 : isBudgetError ? 429 : 400,
      body: {
        error: isBudgetError ? "tool_call_budget_exceeded" : "chat_turn_error",
        message: msg,
      },
    };
  }
}
