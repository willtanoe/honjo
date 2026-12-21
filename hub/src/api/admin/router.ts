import type { HubRepository } from "../../db/repository.ts";
import type { LlmProviderClient } from "../../engine/llm/client.ts";
import type { Ed25519BundleSigner } from "../../engine/signer/ed25519.ts";
import type { VerifiedAdminIdentity } from "../../security/admin-auth.ts";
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
import { handleListWebsites } from "./websites.ts";

const APPROVE_JOB_REGEX = /^\/api\/admin\/acc\/jobs\/([^/]+)\/approve$/;
const REJECT_JOB_REGEX = /^\/api\/admin\/acc\/jobs\/([^/]+)\/reject$/;
const CHAT_SESSION_REGEX = /^\/api\/admin\/chat\/sessions\/([^/]+)$/;
const CHAT_MESSAGES_REGEX =
  /^\/api\/admin\/chat\/sessions\/([^/]+)\/messages$/;
const ITOP_ASSET_NODE_REGEX = /^\/api\/admin\/itop\/assets\/([^/]+)$/;
const REPORT_DOWNLOAD_REGEX = /^\/api\/admin\/reports\/([^/]+)\/download$/;

export interface AdminRouterDeps {
  readonly repository: HubRepository;
  readonly signer: Ed25519BundleSigner;
  readonly releaseSigner?: Ed25519BundleSigner;
  readonly llmClient: LlmProviderClient;
  readonly enrollmentPublicUrl?: string;
  readonly releases?: ReleasesApiOptions;
}

export async function routeAdminApiRequest(
  method: string | undefined,
  url: URL,
  admin: VerifiedAdminIdentity,
  parsedBody: unknown,
  deps: AdminRouterDeps,
): Promise<AdminHttpResponse> {
  const pathname = url.pathname;

  if (pathname === "/api/admin/health" && method === "GET") {
    return handleGetHealth(deps.repository);
  }

  if (pathname === "/api/admin/health/nodes" && method === "GET") {
    return handleGetHealthNodes(deps.repository);
  }

  if (pathname === "/api/admin/releases/status" && method === "GET") {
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
    return handleRolloutAgentUpdate(
      admin,
      parsedBody,
      deps.repository,
      deps.releaseSigner,
      deps.releases,
    );
  }

  if (pathname === "/api/admin/releases/sync" && method === "POST") {
    if (!deps.releases) {
      return {
        statusCode: 503,
        body: { error: "release_mirror_not_configured" },
      };
    }
    return handleSyncReleaseMirror(admin, parsedBody, deps.repository, deps.releases);
  }

  if (pathname === "/api/admin/health/alerts" && method === "GET") {
    return handleListHealthAlerts(deps.repository, url.searchParams.get("status"));
  }

  if (pathname === "/api/admin/enrollments" && method === "POST") {
    return handleCreateEnrollment(
      admin,
      parsedBody,
      deps.repository,
      deps.enrollmentPublicUrl ?? "http://127.0.0.1:8080",
    );
  }

  if (pathname === "/api/admin/enrollments" && method === "GET") {
    return handleListEnrollments(deps.repository);
  }

  if (pathname === "/api/admin/acc/jobs" && method === "GET") {
    const statusParam = url.searchParams.get("status") ?? undefined;
    const severityParam = url.searchParams.get("severity") ?? undefined;
    return handleListAccJobs(deps.repository, {
      ...(statusParam !== undefined ? { status: statusParam } : {}),
      ...(severityParam !== undefined ? { severity: severityParam } : {}),
    });
  }

  const approveMatch = APPROVE_JOB_REGEX.exec(pathname);
  if (approveMatch?.[1] && method === "POST") {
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
    return handleRejectAccJob(
      admin,
      rejectMatch[1],
      parsedBody,
      deps.repository,
    );
  }

  if (pathname === "/api/admin/triage" && method === "POST") {
    return handleAdminRunTriage(parsedBody, deps.repository, deps.llmClient);
  }

  if (pathname === "/api/admin/updates/releases" && method === "POST") {
    return handlePublishUpdateRelease(parsedBody, deps.repository);
  }

  if (pathname === "/api/admin/updates/releases" && method === "GET") {
    return handleListUpdateReleases(deps.repository);
  }

  if (pathname === "/api/admin/itop/assets" && method === "GET") {
    return handleListItopAssets(deps.repository);
  }

  if (pathname === "/api/admin/websites" && method === "GET") {
    return handleListWebsites(deps.repository);
  }

  const itopAssetMatch = ITOP_ASSET_NODE_REGEX.exec(pathname);
  if (itopAssetMatch?.[1] && method === "PATCH") {
    return handlePatchItopAsset(
      admin,
      decodeURIComponent(itopAssetMatch[1]),
      parsedBody,
      deps.repository,
    );
  }

  if (pathname === "/api/admin/itop/export" && method === "GET") {
    return handleItopExport(
      admin,
      url.searchParams.get("type"),
      url.searchParams.get("mode"),
      deps.repository,
    );
  }

  if (pathname === "/api/admin/itop/baseline" && method === "POST") {
    return handleUploadItopBaseline(
      admin,
      url.searchParams.get("type"),
      url.searchParams.get("filename"),
      parsedBody,
      deps.repository,
    );
  }

  if (pathname === "/api/admin/itop/diff" && method === "GET") {
    return handleItopDiff(url.searchParams.get("type"), deps.repository);
  }

  if (pathname === "/api/admin/itop/baseline/autofill" && method === "POST") {
    return handleItopAutofill(
      admin,
      url.searchParams.get("type"),
      parsedBody,
      deps.repository,
    );
  }

  if (pathname === "/api/admin/reports" && method === "GET") {
    return handleListReports(deps.repository);
  }

  const reportDownloadMatch = REPORT_DOWNLOAD_REGEX.exec(pathname);
  if (reportDownloadMatch?.[1] && method === "GET") {
    return handleDownloadReport(
      admin,
      decodeURIComponent(reportDownloadMatch[1]),
      deps.repository,
    );
  }

  if (pathname === "/api/admin/chat" && method === "POST") {
    return handleDirectChat(admin, parsedBody, deps.repository, deps.llmClient);
  }

  if (pathname === "/api/admin/chat/sessions" && method === "GET") {
    const rawLimit = Number.parseInt(url.searchParams.get("limit") ?? "50", 10);
    const limit = Number.isFinite(rawLimit) ? rawLimit : 50;
    return handleListChatSessions(deps.repository, limit);
  }

  if (pathname === "/api/admin/chat/sessions" && method === "POST") {
    return handleCreateChatSession(admin, parsedBody, deps.repository);
  }

  const getSessionMatch = CHAT_SESSION_REGEX.exec(pathname);
  if (getSessionMatch?.[1] && method === "GET") {
    return handleGetChatSession(getSessionMatch[1], deps.repository);
  }

  if (getSessionMatch?.[1] && method === "DELETE") {
    return handleDeleteChatSession(getSessionMatch[1], deps.repository);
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
