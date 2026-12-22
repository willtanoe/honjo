import type { VerifiedAdminIdentity } from "../security/admin-auth.ts";

export type UserRole = "admin" | "operator" | "content" | "viewer";

export const VALID_USER_ROLES = new Set<string>(["admin", "operator", "content", "viewer"]);

export const VIEWER_ALLOWED_TOOLS = new Set<string>([
  "list_site_files",
  "read_site_file",
  "search_site_files",
  "inspect_site_config",
  "tail_site_logs",
]);

export const CONTENT_ALLOWED_TOOLS = new Set<string>([
  "list_site_files",
  "read_site_file",
  "search_site_files",
  "tail_site_logs",
  "read_file_snippet",
  "list_recent_modified",
  "tail_error_log",
]);

export type AccScopeTier = "site" | "host";

export function classifyAccJobScope(job: {
  readonly actionType: string;
  readonly domain?: string | null;
  readonly actionParams?: object | null;
}): { readonly scope_tier: AccScopeTier; readonly required_approver_role: "content" | "operator" } {
  const action = String(job.actionType || "").toLowerCase();
  const domain = typeof job.domain === "string" ? job.domain.trim() : "";
  const isHostAction =
    action === "reload_svc" || action === "patch_pkg" || action === "self_update";
  if (!domain || isHostAction) {
    return { scope_tier: "host", required_approver_role: "operator" };
  }
  const params = (job.actionParams ?? {}) as Readonly<Record<string, unknown>>;
  const pathVal =
    typeof params["path"] === "string"
      ? params["path"]
      : typeof params["target_path"] === "string"
        ? params["target_path"]
        : typeof params["file_path"] === "string"
          ? params["file_path"]
          : "";
  if (
    pathVal.startsWith("/etc/") ||
    pathVal.startsWith("/usr/local/lsws/") ||
    pathVal.startsWith("/usr/") ||
    pathVal.startsWith("/lib/")
  ) {
    return { scope_tier: "host", required_approver_role: "operator" };
  }
  return { scope_tier: "site", required_approver_role: "content" };
}

export interface EffectiveUserScope {
  readonly userId: string;
  readonly username: string;
  readonly role: UserRole | null;
  readonly allAccess: boolean;
  readonly allowedNodeIds: readonly string[];
  readonly allowedDomains: readonly string[];
}

export function getEffectiveScope(identity: VerifiedAdminIdentity): EffectiveUserScope {
  const role: UserRole | null =
    identity.role === "operator" ||
    identity.role === "content" ||
    identity.role === "viewer" ||
    identity.role === "admin"
      ? identity.role
      : null;
  const allAccess =
    role === "admin" || role === "content"
      ? true
      : role !== null && identity.allAccess === true;
  return {
    userId: identity.userId ?? identity.adminId,
    username: identity.username ?? identity.adminId,
    role,
    allAccess,
    allowedNodeIds: identity.allowedNodeIds ?? [],
    allowedDomains: identity.allowedDomains ?? [],
  };
}

export function isAdminRole(identity: VerifiedAdminIdentity): boolean {
  return getEffectiveScope(identity).role === "admin";
}

export function isOperatorOrAdmin(identity: VerifiedAdminIdentity): boolean {
  const role = getEffectiveScope(identity).role;
  return role === "admin" || role === "operator";
}

export function isContentOrAbove(identity: VerifiedAdminIdentity): boolean {
  const role = getEffectiveScope(identity).role;
  return role === "admin" || role === "operator" || role === "content";
}

export function canAccessNode(identity: VerifiedAdminIdentity, nodeId: string): boolean {
  const scope = getEffectiveScope(identity);
  if (scope.role === null) {
    return false;
  }
  if (scope.role === "admin" || scope.allAccess) {
    return true;
  }
  return scope.allowedNodeIds.includes(nodeId);
}

export function canAccessDomain(
  identity: VerifiedAdminIdentity,
  nodeId: string,
  domain: string,
): boolean {
  const scope = getEffectiveScope(identity);
  if (scope.role === null) {
    return false;
  }
  if (scope.role === "admin" || scope.allAccess) {
    return true;
  }
  if (scope.allowedNodeIds.includes(nodeId)) {
    return true;
  }
  const lower = domain.toLowerCase();
  return scope.allowedDomains.some((d) => d.toLowerCase() === lower);
}

export function forbiddenResponse(message: string = "Forbidden for current role or scope") {
  return {
    statusCode: 403,
    body: {
      error: "forbidden",
      message,
    },
  };
}
