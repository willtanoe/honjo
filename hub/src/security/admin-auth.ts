import { randomBytes, timingSafeEqual } from "node:crypto";
import type { IncomingMessage } from "node:http";

export interface VerifiedAdminIdentity {
  readonly adminId: string;
  readonly userId?: string;
  readonly username?: string;
  readonly role?: "admin" | "operator" | "content" | "viewer";
  readonly allAccess?: boolean;
  readonly allowedNodeIds?: readonly string[];
  readonly allowedDomains?: readonly string[];
  readonly authMethod?: "bearer" | "session";
}

export const ADMIN_SESSION_COOKIE_NAME = "honjo_admin_session";
export const DEFAULT_ADMIN_SESSION_TTL_MS = 12 * 60 * 60 * 1000;
export const ADMIN_LOGIN_MAX_FAILURES = 10;
export const ADMIN_LOGIN_WINDOW_MS = 60_000;
const MAX_ADMIN_SESSIONS = 1_000;
const MAX_LOGIN_LIMITER_ENTRIES = 10_000;

export interface AdminSessionMeta {
  readonly userId?: string;
  readonly role?: "admin" | "operator" | "content" | "viewer";
  readonly allAccess?: boolean;
  readonly allowedNodeIds?: readonly string[];
  readonly allowedDomains?: readonly string[];
}

export interface AdminSession extends AdminSessionMeta {
  readonly token: string;
  readonly username: string;
  readonly expiresAt: number;
}

// Constant-time string comparison. Length mismatch still performs a dummy comparison.
function timingSafeStringEqual(left: string, right: string): boolean {
  const leftBuf = Buffer.from(left, "utf8");
  const rightBuf = Buffer.from(right, "utf8");
  if (leftBuf.length !== rightBuf.length) {
    timingSafeEqual(leftBuf, leftBuf);
    return false;
  }
  return timingSafeEqual(leftBuf, rightBuf);
}

export function verifyAdminCredentials(
  username: string,
  password: string,
  expectedUser: string,
  expectedPassword: string,
): boolean {
  const userOk = timingSafeStringEqual(username, expectedUser);
  const passwordOk = timingSafeStringEqual(password, expectedPassword);
  return userOk && passwordOk;
}

// Bearer token verification kept for backward-compatible API/CLI clients.
export function authenticateAdminRequest(
  req: IncomingMessage,
  expectedToken: string,
  adminId = "ops-admin",
): VerifiedAdminIdentity | null {
  if (!expectedToken || expectedToken.length < 16) {
    return null;
  }

  const authHeader = req.headers["authorization"];
  let supplied: string | null = null;
  if (typeof authHeader === "string" && authHeader.startsWith("Bearer ")) {
    supplied = authHeader.slice("Bearer ".length).trim();
  }
  if (!supplied) {
    return null;
  }
  if (!timingSafeStringEqual(supplied, expectedToken)) {
    return null;
  }
  return {
    adminId,
    role: "admin",
    allAccess: true,
    allowedNodeIds: [],
    allowedDomains: [],
    authMethod: "bearer",
  };
}

export class AdminSessionStore {
  private readonly sessions = new Map<
    string,
    AdminSessionMeta & { readonly username: string; readonly expiresAt: number }
  >();
  private readonly userSessions = new Map<string, Set<string>>();
  private readonly ttlMs: number;

  public constructor(ttlMs: number = DEFAULT_ADMIN_SESSION_TTL_MS) {
    this.ttlMs = ttlMs;
  }

  public get ttlSeconds(): number {
    return Math.floor(this.ttlMs / 1000);
  }

  public create(
    username: string,
    nowMs: number = Date.now(),
    meta?: AdminSessionMeta,
  ): AdminSession {
    this.pruneExpired(nowMs);
    while (this.sessions.size >= MAX_ADMIN_SESSIONS) {
      const oldestToken = this.sessions.keys().next().value;
      if (oldestToken === undefined) break;
      const oldest = this.sessions.get(oldestToken);
      this.deleteToken(oldestToken, oldest?.userId);
    }
    const token = randomBytes(32).toString("base64url");
    const expiresAt = nowMs + this.ttlMs;
    const entry = {
      username,
      expiresAt,
      ...(meta?.userId ? { userId: meta.userId } : {}),
      ...(meta?.role ? { role: meta.role } : {}),
      ...(meta?.allAccess !== undefined ? { allAccess: meta.allAccess } : {}),
      ...(meta?.allowedNodeIds ? { allowedNodeIds: [...meta.allowedNodeIds] } : {}),
      ...(meta?.allowedDomains ? { allowedDomains: [...meta.allowedDomains] } : {}),
    };
    this.sessions.set(token, entry);
    if (entry.userId) {
      let set = this.userSessions.get(entry.userId);
      if (!set) {
        set = new Set<string>();
        this.userSessions.set(entry.userId, set);
      }
      set.add(token);
    }
    return { token, ...entry };
  }

  public validate(
    token: string | null,
    nowMs: number = Date.now(),
  ): (AdminSessionMeta & { readonly username: string; readonly expiresAt: number }) | null {
    if (!token) {
      return null;
    }
    const session = this.sessions.get(token);
    if (!session) {
      return null;
    }
    if (session.expiresAt <= nowMs) {
      this.deleteToken(token, session.userId);
      return null;
    }
    return { ...session };
  }

  public revoke(token: string | null): void {
    if (!token) {
      return;
    }
    const session = this.sessions.get(token);
    this.deleteToken(token, session?.userId);
  }

  public revokeUserSessions(userId: string): number {
    const set = this.userSessions.get(userId);
    if (!set) {
      return 0;
    }
    let count = 0;
    for (const token of set) {
      if (this.sessions.delete(token)) {
        count += 1;
      }
    }
    this.userSessions.delete(userId);
    return count;
  }

  private pruneExpired(nowMs: number): void {
    if (this.sessions.size < MAX_ADMIN_SESSIONS) {
      return;
    }
    for (const [token, session] of this.sessions) {
      if (session.expiresAt <= nowMs) {
        this.deleteToken(token, session.userId);
      }
    }
  }

  private deleteToken(token: string, userId?: string): void {
    this.sessions.delete(token);
    if (userId) {
      const set = this.userSessions.get(userId);
      if (set) {
        set.delete(token);
        if (set.size === 0) {
          this.userSessions.delete(userId);
        }
      }
    }
  }
}

export class AdminLoginRateLimiter {
  private readonly attempts = new Map<
    string,
    { count: number; windowStart: number }
  >();
  private readonly maxFailures: number;
  private readonly windowMs: number;

  public constructor(
    maxFailures: number = ADMIN_LOGIN_MAX_FAILURES,
    windowMs: number = ADMIN_LOGIN_WINDOW_MS,
  ) {
    this.maxFailures = maxFailures;
    this.windowMs = windowMs;
  }

  public isLimited(ip: string, nowMs: number = Date.now()): boolean {
    const entry = this.attempts.get(ip);
    if (!entry) {
      return false;
    }
    if (nowMs - entry.windowStart >= this.windowMs) {
      this.attempts.delete(ip);
      return false;
    }
    return entry.count >= this.maxFailures;
  }

  public recordFailure(ip: string, nowMs: number = Date.now()): void {
    if (this.attempts.size >= MAX_LOGIN_LIMITER_ENTRIES) {
      for (const [key, item] of this.attempts) {
        if (nowMs - item.windowStart >= this.windowMs) {
          this.attempts.delete(key);
        }
      }
      while (this.attempts.size >= MAX_LOGIN_LIMITER_ENTRIES) {
        const oldestKey = this.attempts.keys().next().value;
        if (oldestKey === undefined) break;
        this.attempts.delete(oldestKey);
      }
    }
    const entry = this.attempts.get(ip);
    if (!entry || nowMs - entry.windowStart >= this.windowMs) {
      this.attempts.set(ip, { count: 1, windowStart: nowMs });
      return;
    }
    entry.count += 1;
  }

  public reset(ip: string): void {
    this.attempts.delete(ip);
  }
}

function parseCookies(req: IncomingMessage): Record<string, string> {
  const header = req.headers["cookie"];
  if (typeof header !== "string" || header.length === 0) {
    return {};
  }
  const cookies: Record<string, string> = {};
  for (const part of header.split(";")) {
    const separator = part.indexOf("=");
    if (separator < 0) {
      continue;
    }
    const name = part.slice(0, separator).trim();
    const rawValue = part.slice(separator + 1).trim();
    if (name.length === 0) {
      continue;
    }
    try {
      cookies[name] = decodeURIComponent(rawValue);
    } catch {
      cookies[name] = rawValue;
    }
  }
  return cookies;
}

export function getAdminSessionToken(req: IncomingMessage): string | null {
  const token = parseCookies(req)[ADMIN_SESSION_COOKIE_NAME];
  return token && token.length > 0 ? token : null;
}

export function isHttpsRequest(
  req: IncomingMessage,
  options?: { readonly trustProxy?: boolean },
): boolean {
  if (options?.trustProxy) {
    const forwardedProto = req.headers["x-forwarded-proto"];
    if (typeof forwardedProto === "string") {
      if (forwardedProto.split(",")[0]?.trim().toLowerCase() === "https") {
        return true;
      }
    }
  }
  return (req.socket as { encrypted?: boolean }).encrypted === true;
}

export function buildAdminSessionCookie(
  token: string,
  secure: boolean,
  maxAgeSeconds: number,
): string {
  const parts = [
    `${ADMIN_SESSION_COOKIE_NAME}=${token}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Strict",
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (secure) {
    parts.push("Secure");
  }
  return parts.join("; ");
}

export function clearAdminSessionCookie(secure: boolean): string {
  const parts = [
    `${ADMIN_SESSION_COOKIE_NAME}=`,
    "Path=/",
    "HttpOnly",
    "SameSite=Strict",
    "Max-Age=0",
    "Expires=Thu, 01 Jan 1970 00:00:00 GMT",
  ];
  if (secure) {
    parts.push("Secure");
  }
  return parts.join("; ");
}

// Same-origin CSRF check for cookie-authenticated state-changing requests.
// Accepts either exact Host match or an explicitly configured HONJO_ADMIN_PUBLIC_URL allowlist.
export function validateCsrfRequest(
  req: IncomingMessage,
  options?: { readonly allowedOrigins?: readonly string[] },
): boolean {
  const origin = req.headers["origin"];
  const referer = req.headers["referer"];
  const source =
    typeof origin === "string" ? origin : typeof referer === "string" ? referer : null;
  if (!source) {
    return false;
  }
  const host = req.headers["host"];
  if (typeof host !== "string" || host.length === 0) {
    return false;
  }
  try {
    const url = new URL(source);
    if (url.host === host) {
      return true;
    }
    const configuredPublic = (process.env["HONJO_ADMIN_PUBLIC_URL"] ?? "").trim();
    const allowlist = [
      ...(options?.allowedOrigins ?? []),
      ...(configuredPublic.length > 0 ? [configuredPublic] : []),
    ];
    for (const allowed of allowlist) {
      try {
        if (new URL(allowed).origin === url.origin) {
          return true;
        }
      } catch {
        // Ignore malformed allowlist entry
      }
    }
    return false;
  } catch {
    return false;
  }
}

export function authenticateAdminSession(
  req: IncomingMessage,
  sessions: AdminSessionStore,
  nowMs: number = Date.now(),
): VerifiedAdminIdentity | null {
  const session = sessions.validate(getAdminSessionToken(req), nowMs);
  if (!session) {
    return null;
  }
  const role =
    session.role === "admin" ||
    session.role === "operator" ||
    session.role === "content" ||
    session.role === "viewer"
      ? session.role
      : null;
  if (!role) {
    // Fail closed: reject sessions missing a valid explicit role.
    sessions.revoke(getAdminSessionToken(req));
    return null;
  }
  return {
    adminId: session.username,
    ...(session.userId ? { userId: session.userId } : {}),
    username: session.username,
    role,
    allAccess: session.allAccess === true,
    allowedNodeIds: session.allowedNodeIds ?? [],
    allowedDomains: session.allowedDomains ?? [],
    authMethod: "session",
  };
}
