import type { VerifiedAdminIdentity } from "../security/admin-auth.ts";

export type UserRole = "admin" | "operator" | "viewer";

export const VALID_USER_ROLES = new Set<string>(["admin", "operator", "viewer"]);

export const VIEWER_ALLOWED_TOOLS = new Set<string>([
  "list_site_files",
  "read_site_file",
  "search_site_files",
  "inspect_site_config",
  "tail_site_logs",
]);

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
    identity.role === "operator" || identity.role === "viewer" || identity.role === "admin"
      ? identity.role
      : null;
  const allAccess =
    role === "admin"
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
