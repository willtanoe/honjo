import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import {
  createServer as createHttpServer,
  type Server as HttpServer,
  type ServerResponse,
} from "node:http";
import { isIP } from "node:net";
import {
  ensureInitialAdminUser,
  handleAdminLogin,
  handleAdminLogout,
  handleAdminMe,
  hasAdminUserInDb,
} from "./api/admin/auth.ts";
import type { ReleasesApiOptions } from "./api/admin/releases.ts";
import { ChatRateLimiter, routeAdminApiRequest } from "./api/admin/router.ts";
import { handleGetPublicStatus } from "./api/public/status.ts";
import { createDefaultHubRepository, type HubRepository } from "./db/repository.ts";
import {
  DEFAULT_MONITORED_SERVICES,
  type EnrollmentConfig,
  EnrollmentRateLimiter,
  hashEnrollmentToken,
  isValidCsrPem,
  renderEnrollmentInstallScript,
  resolveReleaseArtifact,
  signEnrollmentCsr,
  verifyCsrSignature,
} from "./engine/enrollment/service.ts";
import type { LlmProviderClient } from "./engine/llm/client.ts";
import type { Ed25519BundleSigner } from "./engine/signer/ed25519.ts";
import {
  AdminLoginRateLimiter,
  AdminSessionStore,
  authenticateAdminRequest,
  authenticateAdminSession,
  getAdminSessionToken,
  isHttpsRequest,
  validateCsrfRequest,
  type VerifiedAdminIdentity,
} from "./security/admin-auth.ts";
import {
  InvalidJsonError,
  PayloadTooLargeError,
  readBoundedJsonBody,
  readBoundedRawBody,
  writeJson,
} from "./server.ts";
import {
  getConsoleAppJs,
  getConsoleFaviconSvg,
  getConsoleStylesCss,
  renderOperationalConsoleHtml,
  renderPublicStatusHtml,
} from "./web/index.ts";

const MAX_ADMIN_BODY_BYTES = 16 * 1024 * 1024;
const MAX_ITOP_UPLOAD_BYTES = 5 * 1024 * 1024;

const UI_ROUTES = new Set<string>([
  "/",
  "/overview",
  "/health",
  "/inbox",
  "/acc",
  "/chat",
  "/laptri",
  "/assets",
  "/website",
  "/users",
  "/releases",
  "/enrollment",
]);
const CHAT_SESSION_UI_ROUTE_REGEX = /^\/chat\/[a-zA-Z0-9_-]{1,128}$/;

export interface AdminServerConfig {
  /** Bootstrap bearer token (optional once a DB admin user exists). */
  readonly adminToken?: string;
  /** Username for console login; defaults to HONJO_ADMIN_USER or "admin". */
  readonly adminUser?: string;
  /** Password for console login; defaults to HONJO_ADMIN_PASSWORD or adminToken. */
  readonly adminPassword?: string;
  /** Defaults to the Prisma-backed repository when DATABASE_URL is set. */
  readonly repository?: HubRepository;
  readonly signer: Ed25519BundleSigner;
  readonly releaseSigner?: Ed25519BundleSigner;
  readonly llmClient: LlmProviderClient;
  readonly enrollment?: EnrollmentConfig;
  readonly releases?: ReleasesApiOptions;
}

function buildSecurityHeaders(opts?: {
  readonly secure?: boolean;
  readonly cspNonce?: string;
}): Record<string, string> {
  const headers: Record<string, string> = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
  };
  if (opts?.secure || process.env["NODE_ENV"] === "production") {
    headers["strict-transport-security"] = "max-age=31536000; includeSubDomains";
  }
  if (opts?.cspNonce) {
    headers["content-security-policy"] =
      `default-src 'self'; script-src 'self' 'nonce-${opts.cspNonce}'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`;
  }
  return headers;
}

function writeJsonWithHeaders(
  res: ServerResponse,
  response: {
    readonly statusCode: number;
    readonly body: Record<string, unknown>;
    readonly headers?: Readonly<Record<string, string | string[]>>;
  },
  opts?: { readonly secure?: boolean },
): void {
  const serialized = JSON.stringify(response.body);
  res.writeHead(response.statusCode, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(serialized, "utf8"),
    ...buildSecurityHeaders(opts),
    ...(response.headers ?? {}),
  });
  res.end(serialized);
}

export function resolveClientIp(
  req: {
    readonly headers: Record<string, string | string[] | undefined>;
    readonly socket: { readonly remoteAddress?: string | undefined };
  },
  trustProxy: boolean,
): string {
  if (trustProxy) {
    const rawForwarded = req.headers["x-forwarded-for"];
    const first =
      typeof rawForwarded === "string"
        ? rawForwarded.split(",")[0]?.trim()
        : Array.isArray(rawForwarded)
          ? rawForwarded[0]?.split(",")[0]?.trim()
          : undefined;
    if (first && isIP(first) !== 0) {
      return first;
    }
  }
  return (typeof req.socket.remoteAddress === "string" && req.socket.remoteAddress) || "unknown";
}

function safeDecodeURIComponent(raw: string): string | null {
  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
}

function writeStaticAsset(
  res: ServerResponse,
  contentType: string,
  content: string,
  cacheControl?: string,
  opts?: { readonly secure?: boolean; readonly cspNonce?: string; readonly headOnly?: boolean },
): void {
  res.writeHead(200, {
    "content-type": contentType,
    "content-length": Buffer.byteLength(content, "utf8"),
    ...buildSecurityHeaders(opts),
    ...(cacheControl ? { "cache-control": cacheControl } : {}),
  });
  if (opts?.headOnly) {
    res.end();
    return;
  }
  res.end(content);
}

// Isolated Admin HTTP server serving the Honjo Operational Console and /api/admin/* routes.
// Never mounts /api/agent/* and never accepts mTLS agent certificates as admin auth.
export function createAdminServer(config: AdminServerConfig): HttpServer {
  const repository = config.repository ?? createDefaultHubRepository();
  const adminToken = config.adminToken?.trim() ?? "";
  if (adminToken.length > 0 && adminToken.length < 16) {
    throw new Error("AdminServerConfig.adminToken must be at least 16 characters");
  }
  const adminUser = (config.adminUser ?? process.env["HONJO_ADMIN_USER"] ?? "admin").trim();
  if (adminUser.length === 0) {
    throw new Error("Admin username must not be empty");
  }
  const adminPassword = config.adminPassword ?? process.env["HONJO_ADMIN_PASSWORD"] ?? adminToken;
  const sessions = new AdminSessionStore();
  const loginLimiter = new AdminLoginRateLimiter();
  const enrollLimiter = new EnrollmentRateLimiter(30, 60_000);
  const chatRateLimiter = new ChatRateLimiter();
  const enrollmentReleaseRegex = /^\/enroll\/releases\/([^/]+)$/;
  const enrollmentScriptRegex = /^\/enroll\/([^/]+)\/install\.sh$/;
  const enrollmentExchangeRegex = /^\/enroll\/([^/]+)\/exchange$/;
  const authConfig = {
    adminUser,
    adminPassword,
    sessions,
    loginLimiter,
    repository,
  };
  const trustProxy = process.env["HONJO_TRUST_PROXY"] === "1";

  return createHttpServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? "/", "http://localhost");
      const pathname = url.pathname;
      const isSecure = isHttpsRequest(req, { trustProxy });

      if (pathname.startsWith("/api/agent/")) {
        writeJsonWithHeaders(res, { statusCode: 404, body: { error: "not_found" } }, { secure: isSecure });
        return;
      }

      const isGetOrHead = req.method === "GET" || req.method === "HEAD";
      const headOnly = req.method === "HEAD";
      if (
        isGetOrHead &&
        (UI_ROUTES.has(pathname) || CHAT_SESSION_UI_ROUTE_REGEX.test(pathname))
      ) {
        const cspNonce = randomBytes(16).toString("base64");
        writeStaticAsset(
          res,
          "text/html; charset=utf-8",
          renderOperationalConsoleHtml(cspNonce),
          undefined,
          { secure: isSecure, cspNonce, headOnly },
        );
        return;
      }
      if (isGetOrHead && pathname === "/styles.css") {
        writeStaticAsset(
          res,
          "text/css; charset=utf-8",
          getConsoleStylesCss(),
          undefined,
          { secure: isSecure, headOnly },
        );
        return;
      }
      if (isGetOrHead && pathname === "/app.js") {
        writeStaticAsset(
          res,
          "application/javascript; charset=utf-8",
          getConsoleAppJs(),
          undefined,
          { secure: isSecure, headOnly },
        );
        return;
      }
      if (isGetOrHead && pathname === "/status") {
        const cspNonce = randomBytes(16).toString("base64");
        writeStaticAsset(
          res,
          "text/html; charset=utf-8",
          renderPublicStatusHtml(cspNonce),
          "no-cache",
          { secure: isSecure, cspNonce, headOnly },
        );
        return;
      }
      if (isGetOrHead && pathname === "/api/public/status") {
        const response = await handleGetPublicStatus(repository);
        writeJsonWithHeaders(res, response, { secure: isSecure });
        return;
      }
      if (isGetOrHead && pathname === "/favicon.svg") {
        writeStaticAsset(
          res,
          "image/svg+xml; charset=utf-8",
          getConsoleFaviconSvg(),
          "public, max-age=86400",
          { secure: isSecure, headOnly },
        );
        return;
      }

      if (pathname.startsWith("/enroll/")) {
        const clientIp = resolveClientIp(req, trustProxy);
        if (!enrollLimiter.checkAndRecord(clientIp)) {
          writeJson(res, 429, { error: "rate_limited" });
          return;
        }
        const enrollConfig = config.enrollment;
        if (!enrollConfig) {
          writeJson(res, 503, { error: "enrollment_not_configured" });
          return;
        }

        const releaseMatch = enrollmentReleaseRegex.exec(pathname);
        if (releaseMatch?.[1] && req.method === "GET") {
          const decoded = safeDecodeURIComponent(releaseMatch[1]);
          if (decoded === null) {
            writeJson(res, 400, { error: "invalid_path_encoding" });
            return;
          }
          const resolved = resolveReleaseArtifact(
            decoded,
            enrollConfig.releasesDir,
            enrollConfig.fallbackServicePath,
          );
          if ("error" in resolved) {
            if (resolved.error === "invalid_filename") {
              writeJson(res, 400, { error: "invalid_filename" });
            } else {
              writeJson(res, 404, {
                error: "release_artifact_not_found",
                filename: decoded,
                message: "Requested release artifact is not available on this Hub.",
              });
            }
            return;
          }
          const content = readFileSync(resolved.path);
          res.writeHead(200, {
            "content-type": resolved.contentType,
            "content-length": content.length,
            "x-content-type-options": "nosniff",
          });
          res.end(content);
          return;
        }

        const scriptMatch = enrollmentScriptRegex.exec(pathname);
        if (scriptMatch?.[1] && req.method === "GET") {
          if (!repository.getEnrollmentTokenByHash) {
            writeJson(res, 501, { error: "enrollment_not_supported" });
            return;
          }
          const rawToken = scriptMatch[1];
          const tokenHash = hashEnrollmentToken(rawToken);
          const tokenRecord = await repository.getEnrollmentTokenByHash(tokenHash);
          const now = new Date();
          if (!tokenRecord || tokenRecord.usedAt !== null || tokenRecord.expiresAt.getTime() <= now.getTime()) {
            writeJson(res, tokenRecord?.usedAt ? 410 : 404, {
              error: tokenRecord?.usedAt ? "enrollment_token_used" : "enrollment_token_invalid_or_expired",
            });
            return;
          }
          const releaseSource = enrollConfig.releaseSource ?? "github";
          let expectedServiceSha256: string | undefined;
          const resolvedManifest = resolveReleaseArtifact(
            "manifest.json",
            enrollConfig.releasesDir,
          );
          if (!("error" in resolvedManifest)) {
            try {
              const parsedManifest = JSON.parse(
                readFileSync(resolvedManifest.path, "utf8"),
              ) as Record<string, unknown>;
              const svcSha = parsedManifest["service_sha256"];
              if (typeof svcSha === "string" && /^[0-9a-fA-F]{64}$/.test(svcSha.trim())) {
                expectedServiceSha256 = svcSha.trim().toLowerCase();
              }
            } catch {
              // ignore malformed manifest here; installer verifies signed manifest.json
            }
          }
          if (!expectedServiceSha256 && releaseSource === "hub") {
            const resolvedService = resolveReleaseArtifact(
              "honjo-agent.service",
              enrollConfig.releasesDir,
              enrollConfig.fallbackServicePath,
            );
            if (!("error" in resolvedService)) {
              expectedServiceSha256 = createHash("sha256")
                .update(readFileSync(resolvedService.path))
                .digest("hex");
            }
          }
          const script = renderEnrollmentInstallScript({
            publicUrl: enrollConfig.publicUrl,
            agentPublicUrl: enrollConfig.agentPublicUrl,
            token: rawToken,
            nodeId: tokenRecord.nodeId,
            monitoredServices: tokenRecord.monitoredServices ?? DEFAULT_MONITORED_SERVICES,
            releaseSource,
            ...(enrollConfig.githubRepo ? { githubRepo: enrollConfig.githubRepo } : {}),
            ...(enrollConfig.releaseTag ? { releaseTag: enrollConfig.releaseTag } : {}),
            ...(enrollConfig.releasePubkey ? { releasePubkey: enrollConfig.releasePubkey } : {}),
            ...(expectedServiceSha256 ? { expectedServiceSha256 } : {}),
          });
          res.writeHead(200, {
            "content-type": "text/x-shellscript; charset=utf-8",
            "content-length": Buffer.byteLength(script, "utf8"),
            "cache-control": "no-store",
            "x-content-type-options": "nosniff",
          });
          res.end(script);
          return;
        }

        const exchangeMatch = enrollmentExchangeRegex.exec(pathname);
        if (exchangeMatch?.[1] && req.method === "POST") {
          if (!repository.consumeEnrollmentToken || !repository.getEnrollmentTokenByHash) {
            writeJson(res, 501, { error: "enrollment_not_supported" });
            return;
          }
          if (!enrollConfig.caCertPem || !enrollConfig.caKeyPem) {
            writeJson(res, 503, { error: "ca_signing_key_not_configured" });
            return;
          }
          const body = await readBoundedJsonBody(req, 64 * 1024);
          const csrPem =
            body && typeof body === "object" && typeof (body as Record<string, unknown>)["csr_pem"] === "string"
              ? String((body as Record<string, unknown>)["csr_pem"])
              : "";
          if (!isValidCsrPem(csrPem) || !verifyCsrSignature(csrPem)) {
            writeJson(res, 400, { error: "invalid_csr_pem" });
            return;
          }

          const rawToken = exchangeMatch[1];
          const tokenHash = hashEnrollmentToken(rawToken);
          const now = new Date();
          const consumed = await repository.consumeEnrollmentToken(tokenHash, clientIp, now);
          if (!consumed) {
            const existing = await repository.getEnrollmentTokenByHash(tokenHash);
            if (existing?.usedAt) {
              writeJson(res, 410, { error: "enrollment_token_used" });
            } else {
              writeJson(res, 401, { error: "enrollment_token_invalid_or_expired" });
            }
            return;
          }

          const agentCertPem = signEnrollmentCsr({
            csrPem,
            nodeId: consumed.nodeId,
            caCertPem: enrollConfig.caCertPem,
            caKeyPem: enrollConfig.caKeyPem,
            validityDays: 365,
          });

          await repository.appendAuditLog(
            {
              actorType: "system",
              actorId: "enroll-exchange",
              action: "agent.enrollment.completed",
              metadataJson: {
                enrollment_id: consumed.id,
                node_id: consumed.nodeId,
                used_from_ip: clientIp,
              },
            },
            now,
          );

          writeJson(res, 200, {
            node_id: consumed.nodeId,
            agent_cert_pem: agentCertPem,
            ca_cert_pem: enrollConfig.caCertPem,
          });
          return;
        }

        writeJson(res, 404, { error: "not_found" });
        return;
      }

      if (!pathname.startsWith("/api/admin/")) {
        writeJson(res, 404, { error: "not_found" });
        return;
      }

      const sessionToken = getAdminSessionToken(req);
      const secure = isSecure;
      const clientIp = resolveClientIp(req, trustProxy);
      const csrfValid = validateCsrfRequest(req);

      if (pathname === "/api/admin/auth/login" && req.method === "POST") {
        const contentType = String(req.headers["content-type"] ?? "").toLowerCase();
        if (!contentType.startsWith("application/json")) {
          req.resume();
          writeJson(res, 415, {
            error: "unsupported_media_type",
            message: "Content-Type must be application/json.",
          });
          return;
        }
        if (!csrfValid) {
          req.resume();
          writeJson(res, 403, {
            error: "csrf_validation_failed",
            message: "Missing or invalid Origin/Referer header.",
          });
          return;
        }
        const parsedBody = await readBoundedJsonBody(req, MAX_ADMIN_BODY_BYTES);
        const response = await handleAdminLogin(
          parsedBody,
          { ip: clientIp, secure, sessionToken, csrfValid },
          authConfig,
        );
        writeJsonWithHeaders(res, response);
        return;
      }
      if (pathname === "/api/admin/auth/logout" && req.method === "POST") {
        req.resume();
        const response = await handleAdminLogout(
          { ip: clientIp, secure, sessionToken, csrfValid },
          authConfig,
        );
        writeJsonWithHeaders(res, response);
        return;
      }
      if (pathname === "/api/admin/auth/me" && req.method === "GET") {
        const response = handleAdminMe({ sessionToken }, authConfig);
        writeJsonWithHeaders(res, response);
        return;
      }

      // Backward-compatible Bearer token auth for API/CLI clients.
      const hasDbAdmin = await hasAdminUserInDb(repository);
      const bearerAdmin =
        !hasDbAdmin && adminToken.length >= 16
          ? authenticateAdminRequest(req, adminToken)
          : null;
      let admin: VerifiedAdminIdentity | null = bearerAdmin;
      if (!admin) {
        admin = authenticateAdminSession(req, sessions);
        if (admin?.userId && repository.getUserById) {
          const dbUser = await repository.getUserById(admin.userId);
          if (!dbUser || !dbUser.isActive) {
            sessions.revokeUserSessions(admin.userId);
            admin = null;
          } else {
            admin = {
              ...admin,
              role: dbUser.role,
              allAccess: dbUser.allAccess,
              allowedNodeIds: dbUser.allowedNodeIds,
              allowedDomains: dbUser.allowedDomains,
            };
          }
        }
        if (admin && (req.method === "POST" || req.method === "PATCH" || req.method === "PUT" || req.method === "DELETE")) {
          if (!csrfValid) {
            writeJson(res, 403, {
              error: "csrf_rejected",
              message: "Missing or invalid Origin/Referer for cookie-authenticated request.",
            });
            return;
          }
        }
      }
      if (!admin) {
        writeJson(res, 401, { error: "unauthorized_admin" });
        return;
      }

      let parsedBody: unknown = null;
      if (
        (req.method === "POST" || req.method === "PATCH" || req.method === "PUT") &&
        pathname !== "/api/admin/auth/login" &&
        pathname !== "/api/admin/auth/logout"
      ) {
        if (pathname === "/api/admin/itop/baseline" && req.method === "POST") {
          const contentType = String(req.headers["content-type"] ?? "").toLowerCase();
          if (contentType.includes("application/json")) {
            parsedBody = await readBoundedJsonBody(req, MAX_ITOP_UPLOAD_BYTES);
          } else {
            parsedBody = await readBoundedRawBody(req, MAX_ITOP_UPLOAD_BYTES);
          }
        } else {
          parsedBody = await readBoundedJsonBody(req, MAX_ADMIN_BODY_BYTES);
        }
      }

      const response = await routeAdminApiRequest(
        req.method,
        url,
        admin,
        parsedBody,
        {
          repository,
          signer: config.signer,
          ...(config.releaseSigner ? { releaseSigner: config.releaseSigner } : {}),
          llmClient: config.llmClient,
          sessions,
          chatRateLimiter,
          clientIp,
          ...(config.enrollment?.publicUrl ? { enrollmentPublicUrl: config.enrollment.publicUrl } : {}),
          ...(config.releases
            ? { releases: config.releases }
            : config.enrollment?.releasesDir
              ? { releases: { releasesDir: config.enrollment.releasesDir } }
              : {}),
        },
      );

      if (response.rawBody !== undefined) {
        const contentType = response.contentType ?? "text/plain; charset=utf-8";
        const payload = Buffer.isBuffer(response.rawBody)
          ? response.rawBody
          : Buffer.from(response.rawBody, "utf8");
        res.writeHead(response.statusCode, {
          "content-type": contentType,
          "content-length": payload.length,
          ...buildSecurityHeaders({ secure }),
          ...(response.headers ?? {}),
        });
        res.end(payload);
        return;
      }
      writeJsonWithHeaders(res, response, { secure });
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        writeJson(
          res,
          413,
          { error: "payload_too_large", max_bytes: err.maxBytes },
          true,
        );
        req.destroy();
        return;
      }
      if (err instanceof InvalidJsonError) {
        writeJson(res, 400, { error: "invalid_json" });
        return;
      }
      writeJson(res, 500, { error: "internal_server_error" });
    }
  });
}
