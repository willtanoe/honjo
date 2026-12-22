import type { HubRepository } from "../../db/repository.ts";
import type { LlmProviderClient } from "../../engine/llm/client.ts";
import type { Ed25519BundleSigner } from "../../engine/signer/ed25519.ts";
import type { AdminSessionStore, VerifiedAdminIdentity } from "../../security/admin-auth.ts";
import {
  type AdminHttpResponse,
  handleApproveAccJob,
  handleListAccJobs,
  handleRejectAccJob,
} from "./acc.ts";
import {
  handleCreateChatSession,
  handleDeleteChatSession,
  handleDirectChat,
  handleGetChatSession,
  handleListChatSessions,
  handlePostChatMessage,
} from "./chat.ts";
import {
  handleItopAutofill,
  handleItopDiff,
  handleItopExport,
  handleListItopAssets,
  handlePatchItopAsset,
  handleUploadItopBaseline,
} from "./itop.ts";
import {
  handleCreateEnrollment,
  handleListEnrollments,
} from "./enrollments.ts";
import {
  handleGetHealth,
  handleGetHealthNodes,
  handleListHealthAlerts,
} from "./health.ts";
import {
  handleGetReleaseMirrorStatus,
  handleSyncReleaseMirror,
  type ReleasesApiOptions,
} from "./releases.ts";
import { handleDownloadReport, handleListReports } from "./reports.ts";
import { handleAdminRunTriage } from "./triage.ts";
import { handleListUpdateReleases, handlePublishUpdateRelease, handleRolloutAgentUpdate } from "./updates.ts";
import {
  forbiddenResponse,
  getEffectiveScope,
  isAdminRole,
  isContentOrAbove,
  isOperatorOrAdmin,
} from "../../auth/rbac.ts";
import {
  handleCreateUser,
  handleDeleteUser,
  handleListUsers,
  handleUpdateUser,
} from "./users.ts";
import { handleGetWebsiteProbes, handleListWebsites } from "./websites.ts";

const APPROVE_JOB_REGEX = /^\/api\/admin\/acc\/jobs\/([^/]+)\/approve$/;
const REJECT_JOB_REGEX = /^\/api\/admin\/acc\/jobs\/([^/]+)\/reject$/;
const CHAT_SESSION_REGEX = /^\/api\/admin\/chat\/sessions\/([^/]+)$/;
const CHAT_MESSAGES_REGEX =
  /^\/api\/admin\/chat\/sessions\/([^/]+)\/messages$/;
const ITOP_ASSET_NODE_REGEX = /^\/api\/admin\/itop\/assets\/([^/]+)$/;
const REPORT_DOWNLOAD_REGEX = /^\/api\/admin\/reports\/([^/]+)\/download$/;
const USER_ID_REGEX = /^\/api\/admin\/users\/([^/]+)$/;
const WEBSITE_PROBES_REGEX = /^\/api\/admin\/websites\/([^/]+)\/probes$/;

export const CHAT_RATE_LIMIT_MAX_REQUESTS = 30;
export const CHAT_RATE_LIMIT_WINDOW_MS = 60_000;
export const CHAT_RATE_LIMIT_MAX_ENTRIES = 2048;

export class ChatRateLimiter {
  private readonly hits = new Map<string, { count: number; windowStart: number }>();
  private readonly maxRequests: number;
  private readonly windowMs: number;
  private readonly maxEntries: number;

  public constructor(
    maxRequests: number = CHAT_RATE_LIMIT_MAX_REQUESTS,
    windowMs: number = CHAT_RATE_LIMIT_WINDOW_MS,
    maxEntries: number = CHAT_RATE_LIMIT_MAX_ENTRIES,
  ) {
    this.maxRequests = maxRequests;
    this.windowMs = windowMs;
    this.maxEntries = maxEntries;
  }

  public allow(key: string, nowMs: number = Date.now()): boolean {
    const entry = this.hits.get(key);
    if (!entry || nowMs - entry.windowStart >= this.windowMs) {
      if (!entry && this.hits.size >= this.maxEntries) {
        for (const [k, v] of this.hits) {
          if (nowMs - v.windowStart >= this.windowMs) {
            this.hits.delete(k);
          }
        }
        while (this.hits.size >= this.maxEntries) {
          const oldestKey = this.hits.keys().next().value;
          if (oldestKey === undefined) break;
          this.hits.delete(oldestKey);
        }
      }
      this.hits.set(key, { count: 1, windowStart: nowMs });
      return true;
    }
    if (entry.count >= this.maxRequests) {
      return false;
    }
    entry.count += 1;
    return true;
  }
}

const defaultChatRateLimiter = new ChatRateLimiter();

export interface AdminRouterDeps {
  readonly repository: HubRepository;
  readonly signer: Ed25519BundleSigner;
  readonly releaseSigner?: Ed25519BundleSigner;
  readonly llmClient: LlmProviderClient;
  readonly sessions?: AdminSessionStore;
  readonly chatRateLimiter?: ChatRateLimiter;
  readonly clientIp?: string;
  readonly enrollmentPublicUrl?: string;
  readonly releases?: ReleasesApiOptions;
}

function safeDecodeURIComponent(raw: string): string | null {
  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
}

export async function routeAdminApiRequest(
  method: string | undefined,
  url: URL,
  admin: VerifiedAdminIdentity,
  parsedBody: unknown,
  deps: AdminRouterDeps,
): Promise<AdminHttpResponse> {
  const pathname = url.pathname;

  if (pathname === "/api/admin/me" && method === "GET") {
    const scope = getEffectiveScope(admin);
    return {
      statusCode: 200,
      body: {
        authenticated: true,
        id: scope.userId,
        username: scope.username,
        role: scope.role,
        all_access: scope.allAccess,
        allowed_node_ids: [...scope.allowedNodeIds],
        allowed_domains: [...scope.allowedDomains],
      },
    };
  }

  if (pathname === "/api/admin/users" && method === "GET") {
    return handleListUsers(admin, deps.repository);
  }
  if (pathname === "/api/admin/users" && method === "POST") {
    return handleCreateUser(admin, parsedBody, deps.repository);
  }
  const userMatch = USER_ID_REGEX.exec(pathname);
  if (userMatch?.[1] && (method === "PATCH" || method === "PUT")) {
    const userId = safeDecodeURIComponent(userMatch[1]);
    if (userId === null) {
      return { statusCode: 400, body: { error: "invalid_path_encoding" } };
    }
    return handleUpdateUser(
      admin,
      userId,
      parsedBody,
      deps.repository,
      deps.sessions,
    );
  }
  if (userMatch?.[1] && method === "DELETE") {
    const userId = safeDecodeURIComponent(userMatch[1]);
    if (userId === null) {
      return { statusCode: 400, body: { error: "invalid_path_encoding" } };
    }
    return handleDeleteUser(
      admin,
      userId,
      deps.repository,
      deps.sessions,
    );
  }

  if (pathname === "/api/admin/health" && method === "GET") {
    if (!isOperatorOrAdmin(admin)) return forbiddenResponse();
    return handleGetHealth(deps.repository, undefined, admin);
  }

  if (pathname === "/api/admin/health/nodes" && method === "GET") {
    if (!isOperatorOrAdmin(admin)) return forbiddenResponse();
    return handleGetHealthNodes(deps.repository, undefined, admin);
  }

  if (pathname === "/api/admin/releases/status" && method === "GET") {
    if (!isAdminRole(admin)) return forbiddenResponse("Only admin users may manage releases.");
    if (!deps.releases) {
      return {
        statusCode: 200,
        body: {
          ready: false,
          version: null,
          mirrored_version: null,
          latest_version: null,
          sha256: null,
          updated_at: null,
          repo: "willtanoe/honjo",
          can_sign_updates: Boolean(deps.releaseSigner),
        },
      };
    }
    return handleGetReleaseMirrorStatus(deps.releases, Boolean(deps.releaseSigner));
  }

  if (pathname === "/api/admin/updates/rollout" && method === "POST") {
    if (!isAdminRole(admin)) return forbiddenResponse("Only admin users may trigger agent updates.");
    return handleRolloutAgentUpdate(
      admin,
      parsedBody,
      deps.repository,
      deps.releaseSigner,
      deps.releases,
    );
  }

  if (pathname === "/api/admin/releases/sync" && method === "POST") {
    if (!isAdminRole(admin)) return forbiddenResponse("Only admin users may sync releases.");
    if (!deps.releases) {
      return {
        statusCode: 503,
        body: { error: "release_mirror_not_configured" },
      };
    }
    return handleSyncReleaseMirror(admin, parsedBody, deps.repository, deps.releases);
  }

  if (pathname === "/api/admin/health/alerts" && method === "GET") {
    if (!isOperatorOrAdmin(admin)) return forbiddenResponse();
    return handleListHealthAlerts(deps.repository, url.searchParams.get("status"), admin);
  }

  if (pathname === "/api/admin/enrollments" && method === "POST") {
    if (!isAdminRole(admin)) return forbiddenResponse("Only admin users may enroll nodes.");
    return handleCreateEnrollment(
      admin,
      parsedBody,
      deps.repository,
      deps.enrollmentPublicUrl ?? "http://127.0.0.1:8080",
    );
  }

  if (pathname === "/api/admin/enrollments" && method === "GET") {
    if (!isAdminRole(admin)) return forbiddenResponse("Only admin users may view enrollments.");
    return handleListEnrollments(deps.repository);
  }

  if (pathname === "/api/admin/acc/jobs" && method === "GET") {
    if (!isContentOrAbove(admin)) return forbiddenResponse();
    const statusParam = url.searchParams.get("status") ?? undefined;
    const severityParam = url.searchParams.get("severity") ?? undefined;
    return handleListAccJobs(
      deps.repository,
      {
        ...(statusParam !== undefined ? { status: statusParam } : {}),
        ...(severityParam !== undefined ? { severity: severityParam } : {}),
      },
      admin,
    );
  }

  const approveMatch = APPROVE_JOB_REGEX.exec(pathname);
  if (approveMatch?.[1] && method === "POST") {
    if (!isContentOrAbove(admin)) return forbiddenResponse("Viewer role cannot approve remediation jobs.");
    return handleApproveAccJob(
      admin,
      approveMatch[1],
      parsedBody,
      deps.repository,
      deps.signer,
    );
  }

  const rejectMatch = REJECT_JOB_REGEX.exec(pathname);
  if (rejectMatch?.[1] && method === "POST") {
    if (!isContentOrAbove(admin)) return forbiddenResponse("Viewer role cannot reject remediation jobs.");
    return handleRejectAccJob(
      admin,
      rejectMatch[1],
      parsedBody,
      deps.repository,
    );
  }

  if (pathname === "/api/admin/triage" && method === "POST") {
    if (!isOperatorOrAdmin(admin)) return forbiddenResponse();
    return handleAdminRunTriage(parsedBody, deps.repository, deps.llmClient, admin);
  }

  if (pathname === "/api/admin/updates/releases" && method === "POST") {
    if (!isAdminRole(admin)) return forbiddenResponse("Only admin users may publish update releases.");
    return handlePublishUpdateRelease(
      parsedBody,
      deps.repository,
      deps.releases?.releasePubkey ? { releasePubkey: deps.releases.releasePubkey } : undefined,
    );
  }

  if (pathname === "/api/admin/updates/releases" && method === "GET") {
    if (!isAdminRole(admin)) return forbiddenResponse("Only admin users may view update releases.");
    return handleListUpdateReleases(deps.repository);
  }

  if (pathname === "/api/admin/itop/assets" && method === "GET") {
    if (!isOperatorOrAdmin(admin)) return forbiddenResponse();
    return handleListItopAssets(deps.repository, admin);
  }

  if (pathname === "/api/admin/websites" && method === "GET") {
    return handleListWebsites(deps.repository, admin, {
      refresh: url.searchParams.get("refresh") === "1",
    });
  }

  const websiteProbesMatch = WEBSITE_PROBES_REGEX.exec(pathname);
  if (websiteProbesMatch?.[1] && method === "GET") {
    const domain = safeDecodeURIComponent(websiteProbesMatch[1]);
    if (domain === null) {
      return { statusCode: 400, body: { error: "invalid_path_encoding" } };
    }
    return handleGetWebsiteProbes(deps.repository, domain, admin, {
      refresh: url.searchParams.get("refresh") === "1",
    });
  }

  const itopAssetMatch = ITOP_ASSET_NODE_REGEX.exec(pathname);
  if (itopAssetMatch?.[1] && method === "PATCH") {
    const nodeId = safeDecodeURIComponent(itopAssetMatch[1]);
    if (nodeId === null) {
      return { statusCode: 400, body: { error: "invalid_path_encoding" } };
    }
    if (!isOperatorOrAdmin(admin)) return forbiddenResponse();
    return handlePatchItopAsset(
      admin,
      nodeId,
      parsedBody,
      deps.repository,
    );
  }

  if (pathname === "/api/admin/itop/export" && method === "GET") {
    if (!isOperatorOrAdmin(admin)) return forbiddenResponse();
    return handleItopExport(
      admin,
      url.searchParams.get("type"),
      url.searchParams.get("mode"),
      deps.repository,
    );
  }

  if (pathname === "/api/admin/itop/baseline" && method === "POST") {
    if (!isOperatorOrAdmin(admin)) return forbiddenResponse();
    return handleUploadItopBaseline(
      admin,
      url.searchParams.get("type"),
      url.searchParams.get("filename"),
      parsedBody,
      deps.repository,
    );
  }

  if (pathname === "/api/admin/itop/diff" && method === "GET") {
    if (!isOperatorOrAdmin(admin)) return forbiddenResponse();
    return handleItopDiff(url.searchParams.get("type"), deps.repository, admin);
  }

  if (pathname === "/api/admin/itop/baseline/autofill" && method === "POST") {
    if (!isOperatorOrAdmin(admin)) return forbiddenResponse();
    return handleItopAutofill(
      admin,
      url.searchParams.get("type"),
      parsedBody,
      deps.repository,
    );
  }

  if (pathname === "/api/admin/reports" && method === "GET") {
    if (!isOperatorOrAdmin(admin)) return forbiddenResponse();
    return handleListReports(deps.repository, admin);
  }

  const reportDownloadMatch = REPORT_DOWNLOAD_REGEX.exec(pathname);
  if (reportDownloadMatch?.[1] && method === "GET") {
    const reportId = safeDecodeURIComponent(reportDownloadMatch[1]);
    if (reportId === null) {
      return { statusCode: 400, body: { error: "invalid_path_encoding" } };
    }
    if (!isOperatorOrAdmin(admin)) return forbiddenResponse();
    return handleDownloadReport(
      admin,
      reportId,
      deps.repository,
    );
  }

  if (pathname.startsWith("/api/admin/chat")) {
    const limiter = deps.chatRateLimiter ?? defaultChatRateLimiter;
    const rateKey = `${admin.userId ?? admin.adminId}:${deps.clientIp ?? "unknown"}`;
    if (!limiter.allow(rateKey)) {
      return {
        statusCode: 429,
        body: {
          error: "rate_limited",
          message: "Too many chat requests. Please wait before retrying.",
        },
        headers: { "retry-after": "60" },
      };
    }
  }

  if (pathname === "/api/admin/chat" && method === "POST") {
    return handleDirectChat(admin, parsedBody, deps.repository, deps.llmClient);
  }

  if (pathname === "/api/admin/chat/sessions" && method === "GET") {
    const rawLimit = Number.parseInt(url.searchParams.get("limit") ?? "50", 10);
    const limit = Number.isFinite(rawLimit) ? rawLimit : 50;
    return handleListChatSessions(deps.repository, limit, admin);
  }

  if (pathname === "/api/admin/chat/sessions" && method === "POST") {
    return handleCreateChatSession(admin, parsedBody, deps.repository);
  }

  const getSessionMatch = CHAT_SESSION_REGEX.exec(pathname);
  if (getSessionMatch?.[1] && method === "GET") {
    return handleGetChatSession(getSessionMatch[1], deps.repository, admin);
  }

  if (getSessionMatch?.[1] && method === "DELETE") {
    return handleDeleteChatSession(getSessionMatch[1], deps.repository, admin);
  }

  const postMsgMatch = CHAT_MESSAGES_REGEX.exec(pathname);
  if (postMsgMatch?.[1] && method === "POST") {
    return handlePostChatMessage(
      admin,
      postMsgMatch[1],
      parsedBody,
      deps.repository,
      deps.llmClient,
    );
  }

  return {
    statusCode: 404,
    body: { error: "admin_route_not_found" },
  };
}
