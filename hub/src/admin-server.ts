import {
  createServer as createHttpServer,
  type Server as HttpServer,
  type ServerResponse,
} from "node:http";
import {
  handleAdminLogin,
  handleAdminLogout,
  handleAdminMe,
} from "./api/admin/auth.ts";
import { routeAdminApiRequest } from "./api/admin/router.ts";
import { createDefaultHubRepository, type HubRepository } from "./db/repository.ts";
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
  getConsoleStylesCss,
  renderOperationalConsoleHtml,
} from "./web/index.ts";

const MAX_ADMIN_BODY_BYTES = 16 * 1024 * 1024;
const MAX_ITOP_UPLOAD_BYTES = 5 * 1024 * 1024;

export interface AdminServerConfig {
  readonly adminToken: string;
  /** Username for console login; defaults to HONJO_ADMIN_USER or "admin". */
  readonly adminUser?: string;
  /** Password for console login; defaults to HONJO_ADMIN_PASSWORD or adminToken. */
  readonly adminPassword?: string;
  /** Defaults to the Prisma-backed repository when DATABASE_URL is set. */
  readonly repository?: HubRepository;
  readonly signer: Ed25519BundleSigner;
  readonly llmClient: LlmProviderClient;
}

function writeJsonWithHeaders(
  res: ServerResponse,
  response: {
    readonly statusCode: number;
    readonly body: Record<string, unknown>;
    readonly headers?: Readonly<Record<string, string | string[]>>;
  },
): void {
  if (!response.headers) {
    writeJson(res, response.statusCode, response.body);
    return;
  }
  const serialized = JSON.stringify(response.body);
  res.writeHead(response.statusCode, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(serialized, "utf8"),
    "x-content-type-options": "nosniff",
    ...response.headers,
  });
  res.end(serialized);
}

function writeStaticAsset(
  res: ServerResponse,
  contentType: string,
  content: string,
): void {
  res.writeHead(200, {
    "content-type": contentType,
    "content-length": Buffer.byteLength(content, "utf8"),
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
  });
  res.end(content);
}

// Isolated Admin HTTP server serving the Honjo Operational Console and /api/admin/* routes.
// Never mounts /api/agent/* and never accepts mTLS agent certificates as admin auth.
export function createAdminServer(config: AdminServerConfig): HttpServer {
  const repository = config.repository ?? createDefaultHubRepository();
  if (!config.adminToken || config.adminToken.length < 16) {
    throw new Error("AdminServerConfig.adminToken must be at least 16 characters");
  }
  const adminUser = (config.adminUser ?? process.env["HONJO_ADMIN_USER"] ?? "admin").trim();
  if (adminUser.length === 0) {
    throw new Error("Admin username must not be empty");
  }
  const adminPassword = config.adminPassword ?? process.env["HONJO_ADMIN_PASSWORD"] ?? config.adminToken;
  if (adminPassword.length === 0) {
    throw new Error("Admin password must not be empty");
  }
  const sessions = new AdminSessionStore();
  const loginLimiter = new AdminLoginRateLimiter();
  const authConfig = {
    adminUser,
    adminPassword,
    sessions,
    loginLimiter,
    repository,
  };

  return createHttpServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? "/", "http://localhost");
      const pathname = url.pathname;

      if (pathname.startsWith("/api/agent/")) {
        writeJson(res, 404, { error: "not_found" });
        return;
      }

      if (req.method === "GET" && pathname === "/") {
        writeStaticAsset(
          res,
          "text/html; charset=utf-8",
          renderOperationalConsoleHtml(),
        );
        return;
      }
      if (req.method === "GET" && pathname === "/styles.css") {
        writeStaticAsset(
          res,
          "text/css; charset=utf-8",
          getConsoleStylesCss(),
        );
        return;
      }
      if (req.method === "GET" && pathname === "/app.js") {
        writeStaticAsset(
          res,
          "application/javascript; charset=utf-8",
          getConsoleAppJs(),
        );
        return;
      }

      if (!pathname.startsWith("/api/admin/")) {
        writeJson(res, 404, { error: "not_found" });
        return;
      }

      const sessionToken = getAdminSessionToken(req);
      const secure = isHttpsRequest(req);
      const clientIp =
        (typeof req.socket.remoteAddress === "string" && req.socket.remoteAddress) ||
        "unknown";
      const csrfValid = validateCsrfRequest(req);

      if (pathname === "/api/admin/auth/login" && req.method === "POST") {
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
      const bearerAdmin = authenticateAdminRequest(req, config.adminToken);
      let admin: VerifiedAdminIdentity | null = bearerAdmin;
      if (!admin) {
        admin = authenticateAdminSession(req, sessions);
        if (admin && (req.method === "POST" || req.method === "PATCH" || req.method === "DELETE")) {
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
        (req.method === "POST" || req.method === "PATCH") &&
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
          llmClient: config.llmClient,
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
          "x-content-type-options": "nosniff",
          ...(response.headers ?? {}),
        });
        res.end(payload);
        return;
      }
      writeJsonWithHeaders(res, response);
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
