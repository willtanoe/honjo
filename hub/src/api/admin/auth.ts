import { hashPassword, verifyPassword } from "../../auth/password.ts";
import type { HubRepository } from "../../db/repository.ts";
import {
  AdminLoginRateLimiter,
  AdminSessionStore,
  buildAdminSessionCookie,
  clearAdminSessionCookie,
  verifyAdminCredentials,
} from "../../security/admin-auth.ts";
import type { AdminHttpResponse } from "./acc.ts";

export interface AdminAuthConfig {
  readonly adminUser: string;
  readonly adminPassword: string;
  readonly sessions: AdminSessionStore;
  readonly loginLimiter: AdminLoginRateLimiter;
  readonly repository: HubRepository;
}

export interface AdminAuthRequestContext {
  readonly ip: string;
  readonly secure: boolean;
  readonly sessionToken: string | null;
  readonly csrfValid: boolean;
}

const DUMMY_PASSWORD_HASH = hashPassword("honjo-timing-guard-dummy-password-do-not-use");
const bootstrapLocks = new WeakMap<HubRepository, Promise<void>>();

export async function hasAdminUserInDb(repository: HubRepository): Promise<boolean> {
  if (!repository.listUsers) {
    return false;
  }
  const existingUsers = await repository.listUsers();
  return existingUsers.some((u) => u.role === "admin");
}

export async function ensureInitialAdminUser(config: AdminAuthConfig): Promise<void> {
  if (
    !config.adminPassword ||
    !config.repository.listUsers ||
    !config.repository.createUser ||
    !config.repository.getUserByUsername
  ) {
    return;
  }
  const existingLock = bootstrapLocks.get(config.repository);
  if (existingLock) {
    await existingLock;
    return;
  }
  const promise = (async () => {
    const existingUsers = await config.repository.listUsers!();
    if (existingUsers.length === 0) {
      await config.repository.createUser!({
        username: config.adminUser,
        passwordHash: hashPassword(config.adminPassword),
        role: "admin",
        isActive: true,
        allAccess: true,
        allowedNodeIds: [],
        allowedDomains: [],
      });
    }
  })().finally(() => {
    bootstrapLocks.delete(config.repository);
  });
  bootstrapLocks.set(config.repository, promise);
  await promise;
}

function readString(
  body: unknown,
  key: string,
): string {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return "";
  }
  const value = (body as Record<string, unknown>)[key];
  return typeof value === "string" ? value : "";
}

export async function handleAdminLogin(
  parsedBody: unknown,
  context: AdminAuthRequestContext,
  config: AdminAuthConfig,
  now: Date = new Date(),
): Promise<AdminHttpResponse> {
  if (!context.csrfValid) {
    return {
      statusCode: 403,
      body: {
        error: "csrf_validation_failed",
        message: "Missing or invalid Origin/Referer header.",
      },
    };
  }
  const nowMs = now.getTime();
  if (config.loginLimiter.isLimited(context.ip, nowMs)) {
    return {
      statusCode: 429,
      body: {
        error: "rate_limited",
        message: "Too many failed login attempts. Try again in a minute.",
      },
      headers: { "retry-after": "60" },
    };
  }

  const username = readString(parsedBody, "username").trim();
  const password = readString(parsedBody, "password");
  if (username.length === 0 || password.length === 0) {
    return {
      statusCode: 400,
      body: {
        error: "invalid_login_payload",
        message: "Username and password are required.",
      },
    };
  }

  let matchedUserId: string | undefined;
  let matchedRole: "admin" | "operator" | "content" | "viewer" = "admin";
  let matchedAllAccess = true;
  let matchedNodeIds: readonly string[] = [];
  let matchedDomains: readonly string[] = [];
  let authenticated = false;

  if (
    config.repository.listUsers &&
    config.repository.createUser &&
    config.repository.getUserByUsername
  ) {
    const dbUser = await config.repository.getUserByUsername(username);
    if (dbUser) {
      if (dbUser.isActive && verifyPassword(password, dbUser.passwordHash)) {
        authenticated = true;
        matchedUserId = dbUser.id;
        matchedRole = dbUser.role;
        matchedAllAccess = dbUser.allAccess;
        matchedNodeIds = dbUser.allowedNodeIds;
        matchedDomains = dbUser.allowedDomains;
        if (config.repository.updateUser) {
          await config.repository.updateUser(dbUser.id, { lastLoginAt: now });
        }
      } else {
        verifyPassword(password, DUMMY_PASSWORD_HASH);
      }
    } else {
      const hasDbAdmin = await hasAdminUserInDb(config.repository);
      if (!hasDbAdmin && config.adminPassword.length > 0) {
        authenticated = verifyAdminCredentials(
          username,
          password,
          config.adminUser,
          config.adminPassword,
        );
      } else {
        // Constant-work dummy scrypt verification prevents username/status timing enumeration.
        verifyPassword(password, DUMMY_PASSWORD_HASH);
      }
    }
  } else if (config.adminPassword.length > 0) {
    authenticated = verifyAdminCredentials(
      username,
      password,
      config.adminUser,
      config.adminPassword,
    );
  }

  if (!authenticated) {
    config.loginLimiter.recordFailure(context.ip, nowMs);
    await config.repository.appendAuditLog(
      {
        actorType: "admin",
        actorId: username,
        action: "admin.auth.login_failed",
        metadataJson: { username, ip: context.ip },
      },
      now,
    );
    return {
      statusCode: 401,
      body: {
        error: "invalid_credentials",
        message: "Invalid username or password.",
      },
    };
  }

  config.loginLimiter.reset(context.ip);
  const session = config.sessions.create(username, nowMs, {
    ...(matchedUserId ? { userId: matchedUserId } : {}),
    role: matchedRole,
    allAccess: matchedAllAccess,
    allowedNodeIds: matchedNodeIds,
    allowedDomains: matchedDomains,
  });
  await config.repository.appendAuditLog(
    {
      actorType: "admin",
      actorId: username,
      action: "admin.auth.login",
      metadataJson: { username, role: matchedRole, ip: context.ip },
    },
    now,
  );
  return {
    statusCode: 200,
    body: {
      authenticated: true,
      id: matchedUserId ?? username,
      username,
      role: matchedRole,
      all_access: matchedAllAccess,
      allowed_node_ids: [...matchedNodeIds],
      allowed_domains: [...matchedDomains],
      expires_at: new Date(session.expiresAt).toISOString(),
    },
    headers: {
      "set-cookie": buildAdminSessionCookie(
        session.token,
        context.secure,
        config.sessions.ttlSeconds,
      ),
    },
  };
}

export async function handleAdminLogout(
  context: AdminAuthRequestContext,
  config: AdminAuthConfig,
  now: Date = new Date(),
): Promise<AdminHttpResponse> {
  if (context.sessionToken && !context.csrfValid) {
    return {
      statusCode: 403,
      body: {
        error: "csrf_rejected",
        message: "Missing or invalid Origin/Referer for cookie-authenticated request.",
      },
    };
  }
  config.sessions.revoke(context.sessionToken);
  if (context.sessionToken) {
    await config.repository.appendAuditLog(
      {
        actorType: "admin",
        actorId: "session",
        action: "admin.auth.logout",
        metadataJson: { ip: context.ip },
      },
      now,
    );
  }
  return {
    statusCode: 200,
    body: { authenticated: false },
    headers: {
      "set-cookie": clearAdminSessionCookie(context.secure),
    },
  };
}

export function handleAdminMe(
  context: Pick<AdminAuthRequestContext, "sessionToken">,
  config: AdminAuthConfig,
  now: Date = new Date(),
): AdminHttpResponse {
  const session = config.sessions.validate(context.sessionToken, now.getTime());
  if (!session) {
    return {
      statusCode: 401,
      body: { authenticated: false, error: "unauthorized_admin" },
    };
  }
  const role =
    session.role === "admin" ||
    session.role === "operator" ||
    session.role === "content" ||
    session.role === "viewer"
      ? session.role
      : null;
  if (!role) {
    config.sessions.revoke(context.sessionToken);
    return {
      statusCode: 401,
      body: { authenticated: false, error: "unauthorized_admin" },
    };
  }
  return {
    statusCode: 200,
    body: {
      authenticated: true,
      id: session.userId ?? session.username,
      username: session.username,
      role,
      all_access: session.allAccess === true,
      allowed_node_ids: [...(session.allowedNodeIds ?? [])],
      allowed_domains: [...(session.allowedDomains ?? [])],
      expires_at: new Date(session.expiresAt).toISOString(),
    },
  };
}
