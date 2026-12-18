import {
  type IncomingMessage,
  type ServerResponse,
} from "node:http";
import { createServer, type Server } from "node:https";
import type { TLSSocket } from "node:tls";
import {
  AGENT_NEXT_JOB_PATH,
  isKnownAgentRoute,
  routeAgentRequest,
} from "./api/agent/router.ts";
import { createDefaultHubRepository, type AgentRepository } from "./db/repository.ts";
import type { Ed25519BundleSigner } from "./engine/signer/ed25519.ts";
import { extractVerifiedAgentIdentity } from "./security/mtls.ts";

// Cap agent request bodies (2 MiB default, 5 MiB ceiling) to prevent OOM from compromised nodes.
export const DEFAULT_MAX_AGENT_BODY_BYTES = 2 * 1024 * 1024;
export const HARD_CEILING_AGENT_BODY_BYTES = 5 * 1024 * 1024;

export interface AgentMtlsServerConfig {
  readonly caCertPem: string | Buffer;
  readonly serverCertPem: string | Buffer;
  readonly serverKeyPem: string | Buffer;
  /** Defaults to the Prisma-backed repository when DATABASE_URL is set. */
  readonly repository?: AgentRepository;
  /** Signs self-update manifests for canary nodes; required only for self-update endpoints. */
  readonly signer?: Ed25519BundleSigner;
  /** Max request body size in bytes (1..=5 MiB, defaults to 2 MiB). */
  readonly maxBodyBytes?: number;
}

export class PayloadTooLargeError extends Error {
  public readonly maxBytes: number;

  public constructor(maxBytes: number) {
    super(`Request body exceeds ${maxBytes} bytes`);
    this.maxBytes = maxBytes;
  }
}

export class InvalidJsonError extends Error {}

export function readBoundedRawBody(
  req: IncomingMessage,
  maxBytes: number,
): Promise<string> {
  return new Promise((resolvePromise, rejectPromise) => {
    const declaredLengthHeader = req.headers["content-length"];
    if (typeof declaredLengthHeader === "string") {
      const declaredLength = Number.parseInt(declaredLengthHeader, 10);
      if (!Number.isNaN(declaredLength) && declaredLength > maxBytes) {
        req.resume();
        rejectPromise(new PayloadTooLargeError(maxBytes));
        return;
      }
    }
    const chunks: Buffer[] = [];
    let receivedBytes = 0;
    let settled = false;
    req.on("data", (chunk: Buffer | string) => {
      if (settled) {
        return;
      }
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
      receivedBytes += buf.length;
      if (receivedBytes > maxBytes) {
        settled = true;
        chunks.length = 0;
        rejectPromise(new PayloadTooLargeError(maxBytes));
        return;
      }
      chunks.push(buf);
    });
    req.once("end", () => {
      if (settled) {
        return;
      }
      settled = true;
      resolvePromise(Buffer.concat(chunks).toString("utf8"));
    });
    req.once("error", (err) => {
      if (settled) {
        return;
      }
      settled = true;
      rejectPromise(err);
    });
  });
}

export function writeJson(
  res: ServerResponse,
  statusCode: number,
  payload: Record<string, unknown>,
  closeConnection = false,
): void {
  if (res.writableEnded) {
    return;
  }
  const serialized = JSON.stringify(payload);
  const headers: Record<string, string | number> = {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(serialized, "utf8"),
    "x-content-type-options": "nosniff",
  };
  if (closeConnection) {
    headers["connection"] = "close";
  }
  res.writeHead(statusCode, headers);
  res.end(serialized);
}

export function readBoundedJsonBody(
  req: IncomingMessage,
  maxBytes: number,
): Promise<unknown> {
  return new Promise((resolvePromise, rejectPromise) => {
    const declaredLengthHeader = req.headers["content-length"];
    if (typeof declaredLengthHeader === "string") {
      const declaredLength = Number.parseInt(declaredLengthHeader, 10);
      if (!Number.isNaN(declaredLength) && declaredLength > maxBytes) {
        req.resume();
        rejectPromise(new PayloadTooLargeError(maxBytes));
        return;
      }
    }

    const chunks: Buffer[] = [];
    let receivedBytes = 0;
    let settled = false;

    const onData = (chunk: Buffer | string): void => {
      if (settled) {
        return;
      }
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
      receivedBytes += buf.length;
      if (receivedBytes > maxBytes) {
        settled = true;
        req.off("data", onData);
        chunks.length = 0;
        rejectPromise(new PayloadTooLargeError(maxBytes));
        return;
      }
      chunks.push(buf);
    };

    req.on("data", onData);

    req.once("end", () => {
      if (settled) {
        return;
      }
      settled = true;
      const raw = Buffer.concat(chunks).toString("utf8");
      if (raw.trim().length === 0) {
        rejectPromise(new InvalidJsonError("Empty JSON request body"));
        return;
      }
      try {
        resolvePromise(JSON.parse(raw));
      } catch {
        rejectPromise(new InvalidJsonError("Malformed JSON request body"));
      }
    });

    req.once("error", (err) => {
      if (settled) {
        return;
      }
      settled = true;
      rejectPromise(err);
    });
  });
}

// Dedicated mTLS server for /api/agent/*, isolated from admin routes and auth.
export function createAgentMtlsServer(config: AgentMtlsServerConfig): Server {
  const repository = config.repository ?? createDefaultHubRepository();
  const maxBodyBytes = config.maxBodyBytes ?? DEFAULT_MAX_AGENT_BODY_BYTES;
  if (
    !Number.isInteger(maxBodyBytes) ||
    maxBodyBytes <= 0 ||
    maxBodyBytes > HARD_CEILING_AGENT_BODY_BYTES
  ) {
    throw new RangeError(
      `maxBodyBytes must be an integer between 1 and ${HARD_CEILING_AGENT_BODY_BYTES}`,
    );
  }

  return createServer(
    {
      ca: config.caCertPem,
      cert: config.serverCertPem,
      key: config.serverKeyPem,
      requestCert: true,
      rejectUnauthorized: true,
      minVersion: "TLSv1.3",
    },
    async (req, res) => {
      try {
        const tlsSocket = req.socket as TLSSocket;
        const identity = extractVerifiedAgentIdentity(tlsSocket);
        if (!identity) {
          writeJson(res, 401, { error: "unverified_mtls_client_certificate" }, true);
          return;
        }

        const url = new URL(req.url ?? "/", "https://hub.honjo.local");
        const pathname = url.pathname;

        if (!isKnownAgentRoute(pathname)) {
          writeJson(res, 404, { error: "not_found" });
          return;
        }

        if (req.method === "GET") {
          const response = await routeAgentRequest(
            req.method,
            pathname,
            identity,
            null,
            repository,
            config.signer,
          );
          if (response.statusCode === 200 && typeof response.body["__binary"] === "string") {
            const bytes = Buffer.from(response.body["__binary"], "base64");
            res.writeHead(200, {
              "content-type": "application/octet-stream",
              "content-length": bytes.length,
              "x-content-type-options": "nosniff",
            });
            res.end(bytes);
            return;
          }
          writeJson(res, response.statusCode, response.body);
          return;
        }

        if (req.method !== "POST") {
          writeJson(res, 405, { error: "method_not_allowed" });
          return;
        }

        const parsedBody = await readBoundedJsonBody(req, maxBodyBytes);
        const response = await routeAgentRequest(
          req.method,
          pathname,
          identity,
          parsedBody,
          repository,
          config.signer,
        );

        writeJson(res, response.statusCode, response.body);
      } catch (err) {
        if (err instanceof PayloadTooLargeError) {
          writeJson(
            res,
            413,
            {
              error: "payload_too_large",
              max_bytes: err.maxBytes,
            },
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
    },
  );
}
