import {
  canAccessDomain,
  canAccessNode,
  forbiddenResponse,
  getEffectiveScope,
} from "../../auth/rbac.ts";
import type { ChatSessionRecord, HubRepository } from "../../db/repository.ts";
import type { LlmProviderClient } from "../../engine/llm/client.ts";
import {
  executeScopedChatTurn,
  resolveChatMaxToolCalls,
  startGeneralChatSession,
  startScopedChatSession,
  startWebhostChatSession,
} from "../../engine/llm/scoped-chat.ts";
import type { VerifiedAdminIdentity } from "../../security/admin-auth.ts";
import { type AdminHttpResponse, serializeAccJob } from "./acc.ts";
import { serializeReportArtifact } from "./reports.ts";

interface ChatSessionContext {
  readonly siteCount: number;
  readonly phpRuntimes: readonly string[];
  readonly hostname: string | null;
}

async function loadChatSessionContext(
  repository: HubRepository,
  session: ChatSessionRecord,
): Promise<ChatSessionContext> {
  if (session.nodeId.length === 0) {
    return { siteCount: 0, phpRuntimes: [], hostname: null };
  }
  const asset = await repository.getAssetNode(session.nodeId);
  return {
    siteCount: asset?.domains.length ?? 0,
    phpRuntimes: asset?.latestTelemetry?.hardwareInfoJson?.php_runtimes ?? [],
    hostname: asset?.node.hostname ?? null,
  };
}

function deriveSessionTitle(session: ChatSessionRecord): string {
  const firstUser = session.messages.find((m) => m.role === "user");
  if (!firstUser) {
    return session.domain.length > 0
      ? session.domain
      : session.nodeId.length > 0
        ? `Session · ${session.nodeId}`
        : "New chat";
  }
  const clean = firstUser.content.replace(/\s+/g, " ").trim();
  if (clean.length <= 48) {
    return clean;
  }
  return `${clean.slice(0, 47).trimEnd()}\u2026`;
}

function deriveSessionUpdatedAt(session: ChatSessionRecord): Date {
  const last = session.messages[session.messages.length - 1];
  return last ? last.createdAt : session.createdAt;
}

async function serializeChatSession(
  repository: HubRepository,
  session: ChatSessionRecord,
): Promise<Record<string, unknown>> {
  const context = await loadChatSessionContext(repository, session);
  const hasNode = session.nodeId.length > 0;
  const hasFocusDomain = session.domain.length > 0;
  const general = !hasNode;
  const mode = general ? "general" : hasFocusDomain ? "scoped" : "webhost";
  const updatedAt = deriveSessionUpdatedAt(session);
  return {
    id: session.id,
    title: deriveSessionTitle(session),
    mode,
    scope: general ? "general" : hasFocusDomain ? "domain" : "webhost",
    domain: hasFocusDomain ? session.domain : null,
    focus_domain: hasFocusDomain ? session.domain : null,
    node_id: hasNode ? session.nodeId : null,
    webhost_hostname: context.hostname,
    scoped_docroot: hasFocusDomain ? session.scopedDocroot : null,
    vhost_config_path: hasFocusDomain ? session.vhostConfigPath : null,
    site_count: context.siteCount,
    php_runtimes: [...context.phpRuntimes],
    message_count: session.messages.length,
    max_calls_per_turn: resolveChatMaxToolCalls(),
    max_tool_calls: resolveChatMaxToolCalls(),
    created_by: session.createdBy,
    created_at: session.createdAt.toISOString(),
    updated_at: updatedAt.toISOString(),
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

function ownsChatSession(
  session: ChatSessionRecord,
  identity?: VerifiedAdminIdentity,
): boolean {
  if (!identity) {
    return true;
  }
  const scope = getEffectiveScope(identity);
  if (session.userId) {
    return session.userId === scope.userId;
  }
  return session.createdBy === scope.username;
}

export async function handleListChatSessions(
  repository: HubRepository,
  limitParam: number = 50,
  identity?: VerifiedAdminIdentity,
): Promise<AdminHttpResponse> {
  if (!repository.listChatSessions) {
    return { statusCode: 200, body: { sessions: [] } };
  }
  const all = await repository.listChatSessions(limitParam);
  // Keep general Laptri sessions out of the webhost investigation sidebar and isolate per user.
  const sessions = all
    .filter(
      (s) =>
        s.nodeId.length > 0 &&
        ownsChatSession(s, identity) &&
        canAccessChatSessionScope(s, identity),
    )
    .map((s) => ({
      id: s.id,
      title: deriveSessionTitle(s),
      node_id: s.nodeId || null,
      focus_domain: s.domain || null,
      site_domain: s.domain || null,
      message_count: s.messages.length,
      created_at: s.createdAt.toISOString(),
      updated_at: deriveSessionUpdatedAt(s).toISOString(),
    }));
  return {
    statusCode: 200,
    body: { sessions },
  };
}

function canAccessChatSessionScope(
  session: ChatSessionRecord,
  identity?: VerifiedAdminIdentity,
): boolean {
  if (!identity) {
    return true;
  }
  const scope = getEffectiveScope(identity);
  if (scope.role === null) {
    return false;
  }
  if (scope.role === "admin" || scope.allAccess) {
    return true;
  }
  if (session.nodeId.length === 0) {
    // Scoped operator/viewer cannot access general unscoped chat sessions.
    return false;
  }
  if (session.domain.length > 0) {
    return canAccessDomain(identity, session.nodeId, session.domain);
  }
  if (scope.role === "viewer" || scope.role === "content") {
    return false;
  }
  return canAccessNode(identity, session.nodeId);
}

export async function handleDeleteChatSession(
  sessionId: string,
  repository: HubRepository,
  identity?: VerifiedAdminIdentity,
): Promise<AdminHttpResponse> {
  if (!repository.deleteChatSession) {
    return { statusCode: 501, body: { error: "delete_chat_session_unsupported" } };
  }
  const existing = await repository.getChatSession(sessionId);
  if (!existing) {
    return { statusCode: 404, body: { error: "chat_session_not_found" } };
  }
  if (!ownsChatSession(existing, identity)) {
    return forbiddenResponse("You can only delete your own chat sessions.");
  }
  if (!canAccessChatSessionScope(existing, identity)) {
    return forbiddenResponse("This chat session is outside your access scope.");
  }
  const deleted = await repository.deleteChatSession(sessionId);
  if (!deleted) {
    return { statusCode: 404, body: { error: "chat_session_not_found" } };
  }
  return {
    statusCode: 200,
    body: { deleted: true, id: sessionId },
  };
}

export async function handleDirectChat(
  admin: VerifiedAdminIdentity,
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
  const existingSessionId =
    typeof bodyObj["session_id"] === "string" ? bodyObj["session_id"].trim() : "";

  let sessionId = existingSessionId;
  if (!sessionId) {
    const created = await handleCreateChatSession(admin, bodyObj, repository);
    if (created.statusCode >= 400) {
      return created;
    }
    const createdSession = created.body["session"] as { id?: string } | undefined;
    if (!createdSession?.id) {
      return { statusCode: 500, body: { error: "failed_to_create_session" } };
    }
    sessionId = createdSession.id;
  }

  const res = await handlePostChatMessage(
    admin,
    sessionId,
    { message },
    repository,
    llmClient,
  );
  if (res.statusCode >= 400) {
    return res;
  }
  return {
    ...res,
    body: {
      session_id: sessionId,
      ...res.body,
    },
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
  const rawNodeId =
    typeof bodyObj["node_id"] === "string"
      ? bodyObj["node_id"]
      : typeof bodyObj["nodeId"] === "string"
        ? bodyObj["nodeId"]
        : "";
  const nodeId = rawNodeId.trim();
  const rawDomain =
    typeof bodyObj["domain"] === "string"
      ? bodyObj["domain"]
      : typeof bodyObj["focus_domain"] === "string"
        ? bodyObj["focus_domain"]
        : "";
  const domain = rawDomain.trim();

  const scope = getEffectiveScope(admin);

  if (nodeId.length > 0) {
    if ((scope.role === "viewer" || scope.role === "content") && domain.length === 0) {
      return forbiddenResponse(
        "This role must select a specific website; webhost-wide chat is disabled.",
      );
    }
    if (domain.length > 0 && !canAccessDomain(admin, nodeId, domain)) {
      return forbiddenResponse(`Domain '${domain}' on '${nodeId}' is outside your access scope.`);
    }
    if (domain.length === 0 && !canAccessNode(admin, nodeId)) {
      return forbiddenResponse(`Webhost '${nodeId}' is outside your access scope.`);
    }
    try {
      const session = await startWebhostChatSession(
        repository,
        nodeId,
        domain.length > 0 ? domain : null,
        admin.adminId,
        new Date(),
        scope.userId,
      );
      return {
        statusCode: 201,
        body: { session: await serializeChatSession(repository, session) },
      };
    } catch (err) {
      const message = err instanceof Error ? err.message : "Unknown webhost";
      return {
        statusCode: 404,
        body: {
          error: message.startsWith("Domain")
            ? "domain_not_in_inventory"
            : "webhost_not_in_inventory",
          message,
        },
      };
    }
  }

  if (domain.length === 0) {
    if (scope.role === null || (scope.role !== "admin" && !scope.allAccess)) {
      return forbiddenResponse("Scoped users must select a specific webhost or website.");
    }
    const session = await startGeneralChatSession(repository, admin.adminId);
    return {
      statusCode: 201,
      body: { session: await serializeChatSession(repository, session) },
    };
  }

  // Legacy { domain } path: resolve node scope first and enforce RBAC for both viewer and scoped operator.
  const domainScope = await repository.findDomainScope(domain);
  if (!domainScope) {
    return {
      statusCode: 404,
      body: {
        error: "domain_not_in_inventory",
        message: `Domain '${domain}' was not found in domains_inventory`,
      },
    };
  }
  if (!canAccessDomain(admin, domainScope.nodeId, domainScope.domain)) {
    return forbiddenResponse(
      `Domain '${domainScope.domain}' on '${domainScope.nodeId}' is outside your access scope.`,
    );
  }

  try {
    const session = await startScopedChatSession(
      repository,
      domain,
      admin.adminId,
    );
    return {
      statusCode: 201,
      body: { session: await serializeChatSession(repository, session) },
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
  identity?: VerifiedAdminIdentity,
): Promise<AdminHttpResponse> {
  const session = await repository.getChatSession(sessionId);
  if (!session) {
    return { statusCode: 404, body: { error: "chat_session_not_found" } };
  }
  if (!ownsChatSession(session, identity)) {
    return forbiddenResponse("You can only access your own chat sessions.");
  }
  if (!canAccessChatSessionScope(session, identity)) {
    return forbiddenResponse("This chat session is outside your access scope.");
  }
  return {
    statusCode: 200,
    body: { session: await serializeChatSession(repository, session) },
  };
}

export async function handlePostChatMessage(
  admin: VerifiedAdminIdentity,
  sessionId: string,
  rawBody: unknown,
  repository: HubRepository,
  llmClient: LlmProviderClient,
): Promise<AdminHttpResponse> {
  const existingSession = await repository.getChatSession(sessionId);
  if (!existingSession) {
    return { statusCode: 404, body: { error: "chat_session_not_found" } };
  }
  if (!ownsChatSession(existingSession, admin)) {
    return forbiddenResponse("You can only post messages to your own chat sessions.");
  }
  const scope = getEffectiveScope(admin);
  if (scope.role === null || !canAccessChatSessionScope(existingSession, admin)) {
    return forbiddenResponse("This chat session is outside your access scope.");
  }
  const canGenerateFleetReports = scope.role === "admin" || scope.allAccess;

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
      new Date(),
      {
        userRole: scope.role ?? "viewer",
        canGenerateFleetReports,
      },
    );

    return {
      statusCode: 200,
      body: {
        session: await serializeChatSession(repository, turn.session),
        max_tool_calls: resolveChatMaxToolCalls(),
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
