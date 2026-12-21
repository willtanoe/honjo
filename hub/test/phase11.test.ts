import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { X509Certificate } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { Agent as HttpAgent, request as httpRequest, type Server as HttpServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { duplexPair } from "node:stream";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  createAdminServer,
  Ed25519BundleSigner,
  generateEd25519KeyPairPem,
  InMemoryAgentRepository,
  type LlmProviderClient,
} from "../src/index.ts";
import { hashEnrollmentToken } from "../src/engine/enrollment/service.ts";

const TEST_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(TEST_DIR, "../..");
const GEN_CERTS_SCRIPT = resolve(REPO_ROOT, "scripts/gen-dev-certs.sh");
const FALLBACK_SERVICE = resolve(REPO_ROOT, "deploy/honjo-agent.service");
const ADMIN_TOKEN = "honjo-phase11-admin-secret-token";

interface HttpResult {
  readonly statusCode: number;
  readonly text: string;
  readonly json: Record<string, unknown>;
}

function callServer(
  server: HttpServer,
  method: string,
  path: string,
  options?: { readonly token?: string; readonly body?: unknown },
): Promise<HttpResult> {
  return new Promise((resolvePromise, rejectPromise) => {
    const [clientStream, serverStream] = duplexPair();
    server.emit("connection", serverStream);
    const rawBody = options?.body !== undefined ? JSON.stringify(options.body) : "";
    const headers: Record<string, string | number> = {};
    if (options?.token) {
      headers["authorization"] = `Bearer ${options.token}`;
    }
    if (options?.body !== undefined) {
      headers["content-type"] = "application/json";
      headers["content-length"] = Buffer.byteLength(rawBody, "utf8");
    }
    const customAgent = new HttpAgent({ keepAlive: false });
    customAgent.createConnection = () =>
      clientStream as unknown as ReturnType<HttpAgent["createConnection"]>;
    let settled = false;
    let statusCode = 0;
    const chunks: Buffer[] = [];
    const cleanup = (): void => {
      clientStream.destroy();
      serverStream.destroy();
      customAgent.destroy();
    };
    const finish = (): void => {
      if (settled) return;
      settled = true;
      const text = Buffer.concat(chunks).toString("utf8");
      let json: Record<string, unknown> = {};
      try {
        json = JSON.parse(text) as Record<string, unknown>;
      } catch {
        json = {};
      }
      resolvePromise({ statusCode, text, json });
      cleanup();
    };
    const req = httpRequest(
      { hostname: "localhost", method, path, headers, agent: customAgent },
      (res) => {
        statusCode = res.statusCode ?? 0;
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", finish);
        res.on("aborted", finish);
        res.on("close", finish);
        res.on("error", (err) => {
          if (!settled) {
            settled = true;
            rejectPromise(err);
            cleanup();
          }
        });
      },
    );
    req.on("error", (err) => {
      if (!settled) {
        settled = true;
        rejectPromise(err);
        cleanup();
      }
    });
    if (rawBody.length > 0) {
      req.write(rawBody);
    }
    req.end();
  });
}

function dummyLlm(): LlmProviderClient {
  return {
    async triageTelemetry() {
      throw new Error("unused");
    },
    async runScopedChatTurn() {
      throw new Error("unused");
    },
  };
}

describe("Phase 9/11: Zero-Trust One-Line Node Enrollment & Release Mirror", () => {
  let certDir = "";
  let releasesDir = "";
  let caCertPem = "";
  let caKeyPem = "";
  let spoofedCsrPem = "";

  before(() => {
    certDir = mkdtempSync(join(tmpdir(), "honjo-p11-certs-"));
    releasesDir = mkdtempSync(join(tmpdir(), "honjo-p11-releases-"));
    execFileSync(GEN_CERTS_SCRIPT, [certDir, "hub-ca-node"], { stdio: "ignore" });
    caCertPem = readFileSync(join(certDir, "ca.crt"), "utf8");
    caKeyPem = readFileSync(join(certDir, "ca.key"), "utf8");

    // Generate a real node key + CSR with a deliberately spoofed CN.
    const nodeKeyPath = join(certDir, "spoofed.key");
    const nodeCsrPath = join(certDir, "spoofed.csr");
    execFileSync("openssl", ["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", nodeKeyPath]);
    execFileSync("openssl", ["req", "-new", "-key", nodeKeyPath, "-subj", "/CN=evil-spoofed-host", "-out", nodeCsrPath]);
    spoofedCsrPem = readFileSync(nodeCsrPath, "utf8");

    writeFileSync(join(releasesDir, "SHA256SUMS"), "abc123  honjo-agent-linux-x86_64-musl\n");
  });

  after(() => {
    if (certDir) rmSync(certDir, { recursive: true, force: true });
    if (releasesDir) rmSync(releasesDir, { recursive: true, force: true });
  });

  function makeServer(repo: InMemoryAgentRepository): HttpServer {
    const { publicKeyPem, privateKeyPem } = generateEd25519KeyPairPem();
    return createAdminServer({
      adminToken: ADMIN_TOKEN,
      repository: repo,
      signer: new Ed25519BundleSigner(privateKeyPem, publicKeyPem),
      llmClient: dummyLlm(),
      enrollment: {
        publicUrl: "https://honjo.example.com",
        agentPublicUrl: "https://honjo.example.com:8443",
        caCertPem,
        caKeyPem,
        releasesDir,
        fallbackServicePath: FALLBACK_SERVICE,
      },
    });
  }

  it("creates enrollment tokens, rejects invalid node_id, and renders valid install.sh", async () => {
    const repo = new InMemoryAgentRepository();
    const server = makeServer(repo);
    try {
      const bad = await callServer(server, "POST", "/api/admin/enrollments", {
        token: ADMIN_TOKEN,
        body: { node_id: "webhost; rm -rf /" },
      });
      assert.equal(bad.statusCode, 400);
      assert.equal(bad.json["error"], "invalid_node_id");

      const created = await callServer(server, "POST", "/api/admin/enrollments", {
        token: ADMIN_TOKEN,
        body: { node_id: "webhost-04", ttl_minutes: 15 },
      });
      assert.equal(created.statusCode, 201);
      assert.equal(created.json["node_id"], "webhost-04");
      assert.equal(created.json["monitored_services"], "auto");
      const command = String(created.json["command"]);
      assert.match(command, /^curl -fsSL https:\/\/honjo\.example\.com\/enroll\/[A-Za-z0-9_-]+\/install\.sh \| sudo bash$/);

      const scriptUrl = new URL(String(created.json["script_url"]));
      const rawToken = scriptUrl.pathname.split("/")[2] ?? "";
      assert.ok(rawToken.length >= 32);

      // Token hash stored, never raw token.
      assert.equal(repo.enrollmentTokens.has(rawToken), false);
      assert.equal(repo.enrollmentTokens.has(hashEnrollmentToken(rawToken)), true);

      const scriptRes = await callServer(server, "GET", scriptUrl.pathname);
      assert.equal(scriptRes.statusCode, 200);
      assert.match(scriptRes.text, /set -euo pipefail/);
      assert.match(scriptRes.text, /sha256sum -c SHA256SUMS --ignore-missing/);
      assert.match(scriptRes.text, /NODE_ID='webhost-04'/);
      assert.match(scriptRes.text, /HONJO_HUB_URL=\$\{HUB_AGENT_URL\}/);
      assert.match(scriptRes.text, /openssl ecparam -name prime256v1 -genkey/);

      // GET install.sh must not consume the token.
      const listed = await callServer(server, "GET", "/api/admin/enrollments", { token: ADMIN_TOKEN });
      assert.equal(listed.statusCode, 200);
      const enrollments = listed.json["enrollments"] as { status: string; node_id: string }[];
      assert.equal(enrollments[0]?.node_id, "webhost-04");
      assert.equal(enrollments[0]?.status, "active");
    } finally {
      server.close();
    }
  });

  it("signs CSR with forced CN=node_id, consumes token once, and rejects expired tokens", async () => {
    const repo = new InMemoryAgentRepository();
    const server = makeServer(repo);
    try {
      const created = await callServer(server, "POST", "/api/admin/enrollments", {
        token: ADMIN_TOKEN,
        body: { node_id: "webhost-04", ttl_minutes: 15 },
      });
      const scriptUrl = new URL(String(created.json["script_url"]));
      const rawToken = scriptUrl.pathname.split("/")[2] ?? "";

      const exchange = await callServer(server, "POST", `/enroll/${rawToken}/exchange`, {
        body: { csr_pem: spoofedCsrPem },
      });
      assert.equal(exchange.statusCode, 200);
      assert.equal(exchange.json["node_id"], "webhost-04");
      const certPem = String(exchange.json["agent_cert_pem"]);
      const x509 = new X509Certificate(certPem);
      assert.equal(x509.subject, "CN=webhost-04");
      assert.match(String(x509.subjectAltName ?? ""), /DNS:webhost-04/);

      // Second exchange must fail (single-use).
      const replay = await callServer(server, "POST", `/enroll/${rawToken}/exchange`, {
        body: { csr_pem: spoofedCsrPem },
      });
      assert.equal(replay.statusCode, 410);
      assert.equal(replay.json["error"], "enrollment_token_used");

      // Expired token must fail.
      const expCreated = await callServer(server, "POST", "/api/admin/enrollments", {
        token: ADMIN_TOKEN,
        body: { node_id: "webhost-05", ttl_minutes: 1 },
      });
      const expRaw = new URL(String(expCreated.json["script_url"])).pathname.split("/")[2] ?? "";
      const expHash = hashEnrollmentToken(expRaw);
      const expRecord = repo.enrollmentTokens.get(expHash);
      assert.ok(expRecord);
      repo.enrollmentTokens.set(expHash, {
        ...expRecord,
        expiresAt: new Date(Date.now() - 1000),
      });
      const expExchange = await callServer(server, "POST", `/enroll/${expRaw}/exchange`, {
        body: { csr_pem: spoofedCsrPem },
      });
      assert.equal(expExchange.statusCode, 401);
      assert.equal(expExchange.json["error"], "enrollment_token_invalid_or_expired");
    } finally {
      server.close();
    }
  });

  it("blocks path traversal on /enroll/releases/:filename and serves allowlisted files + fallback", async () => {
    const repo = new InMemoryAgentRepository();
    const server = makeServer(repo);
    try {
      const trav = await callServer(server, "GET", "/enroll/releases/..%2F..%2Fetc%2Fpasswd");
      assert.equal(trav.statusCode, 400);
      assert.equal(trav.json["error"], "invalid_filename");

      const unknown = await callServer(server, "GET", "/enroll/releases/secret.key");
      assert.equal(unknown.statusCode, 400);
      assert.equal(unknown.json["error"], "invalid_filename");

      const missing = await callServer(server, "GET", "/enroll/releases/honjo-agent-linux-x86_64-musl");
      assert.equal(missing.statusCode, 404);
      assert.equal(missing.json["error"], "release_artifact_not_found");

      const sums = await callServer(server, "GET", "/enroll/releases/SHA256SUMS");
      assert.equal(sums.statusCode, 200);
      assert.match(sums.text, /honjo-agent-linux-x86_64-musl/);

      const svc = await callServer(server, "GET", "/enroll/releases/honjo-agent.service");
      assert.equal(svc.statusCode, 200);
      assert.match(svc.text, /ExecStart=\/usr\/local\/bin\/honjo-agent/);
    } finally {
      server.close();
    }
  });
});
