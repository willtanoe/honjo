import { hashPassword } from "../../auth/password.ts";
import { forbiddenResponse, isAdminRole, VALID_USER_ROLES, type UserRole } from "../../auth/rbac.ts";
import type { HubRepository, UserRecord } from "../../db/repository.ts";
import type { AdminSessionStore, VerifiedAdminIdentity } from "../../security/admin-auth.ts";
import type { AdminHttpResponse } from "./acc.ts";

const USERNAME_RE = /^[a-zA-Z0-9._-]{2,64}$/;

export function serializeUser(user: UserRecord): Record<string, unknown> {
  return {
    id: user.id,
    username: user.username,
    role: user.role,
    is_active: user.isActive,
    all_access: user.allAccess,
    allowed_node_ids: [...user.allowedNodeIds],
    allowed_domains: [...user.allowedDomains],
    last_login_at: user.lastLoginAt ? user.lastLoginAt.toISOString() : null,
    created_at: user.createdAt.toISOString(),
    updated_at: user.updatedAt.toISOString(),
  };
}

function parseStringArray(raw: unknown): string[] {
  if (!Array.isArray(raw)) {
    return [];
  }
  return [
    ...new Set(
      raw
        .filter((v): v is string => typeof v === "string")
        .map((v) => v.trim())
        .filter((v) => v.length > 0 && v.length <= 253),
    ),
  ];
}

export async function handleListUsers(
  admin: VerifiedAdminIdentity,
  repository: HubRepository,
): Promise<AdminHttpResponse> {
  if (!isAdminRole(admin)) {
    return forbiddenResponse("Only admin users may manage accounts.");
  }
  if (!repository.listUsers) {
    return { statusCode: 200, body: { users: [] } };
  }
  const users = await repository.listUsers();
  return {
    statusCode: 200,
    body: { users: users.map(serializeUser) },
  };
}

export async function handleCreateUser(
  admin: VerifiedAdminIdentity,
  rawBody: unknown,
  repository: HubRepository,
): Promise<AdminHttpResponse> {
  if (!isAdminRole(admin)) {
    return forbiddenResponse("Only admin users may create accounts.");
  }
  if (!repository.createUser || !repository.getUserByUsername) {
    return { statusCode: 501, body: { error: "user_store_unsupported" } };
  }
  const body =
    rawBody && typeof rawBody === "object" ? (rawBody as Record<string, unknown>) : {};
  const username = typeof body["username"] === "string" ? body["username"].trim() : "";
  const password = typeof body["password"] === "string" ? body["password"] : "";
  const roleRaw = typeof body["role"] === "string" ? body["role"].trim().toLowerCase() : "viewer";

  if (!USERNAME_RE.test(username)) {
    return {
      statusCode: 400,
      body: { error: "invalid_username", message: "Username must be 2-64 chars (a-z, 0-9, ._-)." },
    };
  }
  if (password.length < 8) {
    return {
      statusCode: 400,
      body: { error: "weak_password", message: "Password must be at least 8 characters." },
    };
  }
  if (!VALID_USER_ROLES.has(roleRaw)) {
    return {
      statusCode: 400,
      body: {
        error: "invalid_role",
        message: "Role must be admin, operator, content, or viewer.",
      },
    };
  }

  const existing = await repository.getUserByUsername(username);
  if (existing) {
    return {
      statusCode: 409,
      body: { error: "username_exists", message: `User '${username}' already exists.` },
    };
  }

  const role = roleRaw as UserRole;
  const allAccess =
    role === "admin"
      ? true
      : role === "content"
        ? body["all_access"] !== false
        : body["all_access"] === true;
  const isActive = body["is_active"] !== false;
  const allowedNodeIds = parseStringArray(body["allowed_node_ids"]);
  const allowedDomains = parseStringArray(body["allowed_domains"]);

  const created = await repository.createUser({
    username,
    passwordHash: hashPassword(password),
    role,
    isActive,
    allAccess,
    allowedNodeIds,
    allowedDomains,
  });

  await repository.appendAuditLog({
    actorType: "admin",
    actorId: admin.adminId,
    action: "admin.users.created",
    metadataJson: {
      target_user_id: created.id,
      username: created.username,
      role: created.role,
      all_access: created.allAccess,
    },
  });

  return {
    statusCode: 201,
    body: { user: serializeUser(created) },
  };
}

export async function handleUpdateUser(
  admin: VerifiedAdminIdentity,
  userId: string,
  rawBody: unknown,
  repository: HubRepository,
  sessions?: AdminSessionStore,
): Promise<AdminHttpResponse> {
  if (!isAdminRole(admin)) {
    return forbiddenResponse("Only admin users may modify accounts.");
  }
  if (!repository.getUserById || !repository.updateUser || !repository.listUsers) {
    return { statusCode: 501, body: { error: "user_store_unsupported" } };
  }
  const target = await repository.getUserById(userId);
  if (!target) {
    return { statusCode: 404, body: { error: "user_not_found" } };
  }

  const body =
    rawBody && typeof rawBody === "object" ? (rawBody as Record<string, unknown>) : {};
  const nextRoleRaw =
    typeof body["role"] === "string" ? body["role"].trim().toLowerCase() : target.role;
  if (!VALID_USER_ROLES.has(nextRoleRaw)) {
    return {
      statusCode: 400,
      body: { error: "invalid_role", message: "Role must be admin, operator, content, or viewer." },
    };
  }
  const nextRole = nextRoleRaw as UserRole;
  const nextIsActive = typeof body["is_active"] === "boolean" ? body["is_active"] : target.isActive;
  const nextAllAccess =
    nextRole === "admin"
      ? true
      : typeof body["all_access"] === "boolean"
        ? body["all_access"]
        : target.allAccess;

  // Prevent locking out the last active admin.
  if (target.role === "admin" && target.isActive && (nextRole !== "admin" || !nextIsActive)) {
    const allUsers = await repository.listUsers();
    const otherActiveAdmins = allUsers.filter(
      (u) => u.id !== target.id && u.role === "admin" && u.isActive,
    );
    if (otherActiveAdmins.length === 0) {
      return {
        statusCode: 409,
        body: {
          error: "last_admin_protected",
          message: "Cannot demote or disable the last active admin user.",
        },
      };
    }
  }

  let nextPasswordHash: string | undefined;
  if (typeof body["password"] === "string" && body["password"].length > 0) {
    if (body["password"].length < 8) {
      return {
        statusCode: 400,
        body: { error: "weak_password", message: "Password must be at least 8 characters." },
      };
    }
    nextPasswordHash = hashPassword(body["password"]);
  }

  const updated = await repository.updateUser(userId, {
    role: nextRole,
    isActive: nextIsActive,
    allAccess: nextAllAccess,
    ...(body["allowed_node_ids"] !== undefined
      ? { allowedNodeIds: parseStringArray(body["allowed_node_ids"]) }
      : {}),
    ...(body["allowed_domains"] !== undefined
      ? { allowedDomains: parseStringArray(body["allowed_domains"]) }
      : {}),
    ...(nextPasswordHash ? { passwordHash: nextPasswordHash } : {}),
  });

  if (!updated) {
    return { statusCode: 404, body: { error: "user_not_found" } };
  }

  if (sessions) {
    sessions.revokeUserSessions(userId);
  }

  await repository.appendAuditLog({
    actorType: "admin",
    actorId: admin.adminId,
    action: "admin.users.updated",
    metadataJson: {
      target_user_id: updated.id,
      username: updated.username,
      role: updated.role,
      is_active: updated.isActive,
      all_access: updated.allAccess,
      password_reset: Boolean(nextPasswordHash),
    },
  });

  return {
    statusCode: 200,
    body: { user: serializeUser(updated) },
  };
}

export async function handleDeleteUser(
  admin: VerifiedAdminIdentity,
  userId: string,
  repository: HubRepository,
  sessions?: AdminSessionStore,
): Promise<AdminHttpResponse> {
  if (!isAdminRole(admin)) {
    return forbiddenResponse("Only admin users may delete accounts.");
  }
  if (!repository.getUserById || !repository.deleteUser) {
    return { statusCode: 501, body: { error: "user_store_unsupported" } };
  }
  const target = await repository.getUserById(userId);
  if (!target) {
    return { statusCode: 404, body: { error: "user_not_found" } };
  }
  if (
    target.username === admin.username ||
    target.id === admin.userId
  ) {
    return {
      statusCode: 409,
      body: { error: "cannot_delete_self", message: "You cannot delete your own account." },
    };
  }
  await repository.deleteUser(userId);
  if (sessions) {
    sessions.revokeUserSessions(userId);
  }
  await repository.appendAuditLog({
    actorType: "admin",
    actorId: admin.adminId,
    action: "admin.users.deleted",
    metadataJson: { target_user_id: target.id, username: target.username },
  });
  return {
    statusCode: 200,
    body: { deleted: true, id: userId },
  };
}
