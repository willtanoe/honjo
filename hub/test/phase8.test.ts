import assert from "node:assert/strict";
import { Agent as HttpAgent, request as httpRequest, type Server as HttpServer } from "node:http";
import { duplexPair } from "node:stream";
import { describe, it } from "node:test";
import {
  createAdminServer,
  Ed25519BundleSigner,
  generateEd25519KeyPairPem,
  InMemoryAgentRepository,
  type LlmProviderClient,
} from "../src/index.ts";

const ADMIN_TOKEN = "honjo-phase8-long-admin-token";
const ADMIN_USER = "admin";
const ADMIN_PASSWORD = "correct-password";

interface CallResult {
  readonly statusCode: number;
  readonly text: string;
  readonly json: Record<string, unknown>;
  readonly headers: Record<string, string | string[] | undefined>;
}

function callAdmin(
  server: HttpServer,
  method: string,
  path: string,
  options?: {
    readonly headers?: Record<string, string>;
    readonly body?: unknown;
  },
): Promise<CallResult> {
  return new Promise((resolvePromise, rejectPromise) => {
    const [clientStream, serverStream] = duplexPair();
    server.emit("connection", serverStream);
    const rawBody = options?.body !== undefined ? JSON.stringify(options.body) : "";
    const headers: Record<string, string | number> = { ...(options?.headers ?? {}) };
    if (options?.body !== undefined && !headers["content-type"]) {
      headers["content-type"] = "application/json";
    }
    if (rawBody.length > 0) {
      headers["content-length"] = Buffer.byteLength(rawBody, "utf8");
    }
    const customAgent = new HttpAgent({ keepAlive: false });
    customAgent.createConnection = () =>
      clientStream as unknown as ReturnType<HttpAgent["createConnection"]>;
    const req = httpRequest(
      { hostname: "localhost", method, path, headers, agent: customAgent },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json: Record<string, unknown> = {};
          try {
            json = JSON.parse(text) as Record<string, unknown>;
          } catch {
            json = {};
          }
          resolvePromise({
            statusCode: res.statusCode ?? 0,
            text,
            json,
            headers: res.headers as Record<string, string | string[] | undefined>,
          });
        });
      },
    );
    req.on("error", rejectPromise);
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

function buildServer(overrides?: {
  readonly adminPassword?: string;
}): HttpServer {
  const { publicKeyPem, privateKeyPem } = generateEd25519KeyPairPem();
  const repository = new InMemoryAgentRepository();
  return createAdminServer({
    adminToken: ADMIN_TOKEN,
    adminUser: ADMIN_USER,
    ...(overrides?.adminPassword !== undefined ? { adminPassword: overrides.adminPassword } : {}),
    repository,
    signer: new Ed25519BundleSigner(privateKeyPem, publicKeyPem),
    llmClient: dummyLlm(),
  });
}

function extractCookie(headers: Record<string, string | string[] | undefined>): string {
  const raw = headers["set-cookie"];
  const list = Array.isArray(raw) ? raw : raw ? [raw] : [];
  const cookie = list.find((value) => value.startsWith("honjo_admin_session="));
  assert.ok(cookie, "expected honjo_admin_session Set-Cookie header");
  return cookie.split(";")[0] ?? "";
}

describe("Phase 8: standalone admin session auth", () => {
  it("logs in with HttpOnly SameSite=Strict cookie, verifies me, enforces CSRF, and revokes on logout", async () => {
    const prevTrustProxy = process.env["HONJO_TRUST_PROXY"];
    delete process.env["HONJO_TRUST_PROXY"];
    try {
      // Without HONJO_TRUST_PROXY=1, x-forwarded-proto: https must NOT set Secure.
      const untrustedServer = buildServer({ adminPassword: ADMIN_PASSWORD });
      const untrustedLogin = await callAdmin(untrustedServer, "POST", "/api/admin/auth/login", {
        headers: { "x-forwarded-proto": "https", origin: "https://localhost" },
        body: { username: ADMIN_USER, password: ADMIN_PASSWORD },
      });
      assert.equal(untrustedLogin.statusCode, 200);
      const untrustedCookies = untrustedLogin.headers["set-cookie"];
      const untrustedList = Array.isArray(untrustedCookies)
        ? untrustedCookies
        : untrustedCookies
          ? [untrustedCookies]
          : [];
      const untrustedSession = untrustedList.find((value) =>
        value.startsWith("honjo_admin_session="),
      );
      assert.ok(untrustedSession, "missing untrusted session Set-Cookie");
      assert.doesNotMatch(untrustedSession, /;\s*Secure\b/i);
      untrustedServer.close();

      // With HONJO_TRUST_PROXY=1, x-forwarded-proto: https sets Secure.
      process.env["HONJO_TRUST_PROXY"] = "1";
      const server = buildServer({ adminPassword: ADMIN_PASSWORD });

      const login = await callAdmin(server, "POST", "/api/admin/auth/login", {
        headers: { "x-forwarded-proto": "https", origin: "https://localhost" },
        body: { username: ADMIN_USER, password: ADMIN_PASSWORD },
      });
      assert.equal(login.statusCode, 200);
      const loginJson = login.json as { authenticated: boolean; username: string };
      assert.equal(loginJson.authenticated, true);
      assert.equal(loginJson.username, ADMIN_USER);

      const setCookieRaw = login.headers["set-cookie"];
      const setCookieList = Array.isArray(setCookieRaw)
        ? setCookieRaw
        : setCookieRaw
          ? [setCookieRaw]
          : [];
      const sessionSetCookie = setCookieList.find((value) =>
        value.startsWith("honjo_admin_session="),
      );
      assert.ok(sessionSetCookie, "missing session Set-Cookie");
      assert.match(sessionSetCookie, /HttpOnly/i);
      assert.match(sessionSetCookie, /SameSite=Strict/i);
      assert.match(sessionSetCookie, /Path=\//i);
      assert.match(sessionSetCookie, /Secure/i);
      assert.match(sessionSetCookie, /Max-Age=\d+/i);
      const cookie = sessionSetCookie.split(";")[0] ?? "";

      const me = await callAdmin(server, "GET", "/api/admin/auth/me", {
        headers: { cookie },
      });
      assert.equal(me.statusCode, 200);
      assert.equal(me.json["authenticated"], true);
      assert.equal(me.json["username"], ADMIN_USER);

      const jobs = await callAdmin(server, "GET", "/api/admin/acc/jobs?status=all&severity=all", {
        headers: { cookie },
      });
      assert.equal(jobs.statusCode, 200);

      const noOriginPost = await callAdmin(
        server,
        "POST",
        "/api/admin/itop/baseline/autofill?type=servers",
        { headers: { cookie }, body: {} },
      );
      assert.equal(noOriginPost.statusCode, 403);
      assert.equal(noOriginPost.json["error"], "csrf_rejected");

      const withOriginPost = await callAdmin(
        server,
        "POST",
        "/api/admin/itop/baseline/autofill?type=servers",
        {
          headers: { cookie, origin: "http://localhost" },
          body: {},
        },
      );
      assert.equal(withOriginPost.statusCode, 200);

      const logoutNoOrigin = await callAdmin(server, "POST", "/api/admin/auth/logout", {
        headers: { cookie },
      });
      assert.equal(logoutNoOrigin.statusCode, 403);
      assert.equal(logoutNoOrigin.json["error"], "csrf_rejected");

      const logout = await callAdmin(server, "POST", "/api/admin/auth/logout", {
        headers: { cookie, origin: "http://localhost" },
      });
      assert.equal(logout.statusCode, 200);
      const cleared = logout.headers["set-cookie"];
      const clearedList = Array.isArray(cleared) ? cleared : cleared ? [cleared] : [];
      assert.ok(
        clearedList.some((value) => value.includes("honjo_admin_session=") && value.includes("Max-Age=0")),
      );

      const meAfterLogout = await callAdmin(server, "GET", "/api/admin/auth/me", {
        headers: { cookie },
      });
      assert.equal(meAfterLogout.statusCode, 401);

      const jobsAfterLogout = await callAdmin(
        server,
        "GET",
        "/api/admin/acc/jobs?status=all&severity=all",
        { headers: { cookie } },
      );
      assert.equal(jobsAfterLogout.statusCode, 401);

      server.close();
    } finally {
      if (prevTrustProxy === undefined) {
        delete process.env["HONJO_TRUST_PROXY"];
      } else {
        process.env["HONJO_TRUST_PROXY"] = prevTrustProxy;
      }
    }
  });

  it("returns 401 for invalid credentials and 429 after ten failed login attempts", async () => {
    const server = buildServer({ adminPassword: ADMIN_PASSWORD });

    const bad = await callAdmin(server, "POST", "/api/admin/auth/login", {
      headers: { origin: "http://localhost" },
      body: { username: ADMIN_USER, password: "wrong-password" },
    });
    assert.equal(bad.statusCode, 401);
    assert.equal(bad.json["error"], "invalid_credentials");

    for (let attempt = 0; attempt < 9; attempt += 1) {
      const failed = await callAdmin(server, "POST", "/api/admin/auth/login", {
        headers: { origin: "http://localhost" },
        body: { username: ADMIN_USER, password: "wrong-password" },
      });
      assert.equal(failed.statusCode, 401, `attempt ${attempt + 2} should be rejected as bad credentials`);
    }

    const limited = await callAdmin(server, "POST", "/api/admin/auth/login", {
      headers: { origin: "http://localhost" },
      body: { username: ADMIN_USER, password: ADMIN_PASSWORD },
    });
    assert.equal(limited.statusCode, 429);
    assert.equal(limited.json["error"], "rate_limited");
    assert.equal(String(limited.headers["retry-after"]), "60");

    server.close();
  });

  it("keeps Bearer token compatibility and falls back to adminToken as login password", async () => {
    const server = buildServer();

    const bearer = await callAdmin(server, "GET", "/api/admin/acc/jobs?status=all&severity=all", {
      headers: { authorization: `Bearer ${ADMIN_TOKEN}` },
    });
    assert.equal(bearer.statusCode, 200);

    const login = await callAdmin(server, "POST", "/api/admin/auth/login", {
      headers: { origin: "http://localhost" },
      body: { username: ADMIN_USER, password: ADMIN_TOKEN },
    });
    assert.equal(login.statusCode, 200);
    assert.equal(login.json["authenticated"], true);

    server.close();
  });

  it("serves a standalone full-screen login page with no token storage in client code", async () => {
    const server = buildServer({ adminPassword: ADMIN_PASSWORD });
    const html = await callAdmin(server, "GET", "/");
    assert.equal(html.statusCode, 200);
    assert.match(html.text, /<title>Honjo<\/title>/);
    assert.match(html.text, /<link rel="icon" type="image\/svg\+xml" href="\/favicon\.svg">/);
    assert.match(html.text, /id="login-page"/);
    assert.match(html.text, /id="login-form"/);
    assert.match(html.text, /id="login-username"/);
    assert.match(html.text, /id="login-password"/);
    assert.match(html.text, /id="btn-toggle-password"/);
    assert.match(html.text, /Sign in/);
    assert.match(html.text, /id="app-shell" hidden/);
    assert.equal(html.text.includes("admin-token-input"), false);

    const favicon = await callAdmin(server, "GET", "/favicon.svg");
    assert.equal(favicon.statusCode, 200);
    assert.match(String(favicon.headers["content-type"] ?? ""), /^image\/svg\+xml/);
    assert.equal(favicon.headers["cache-control"], "public, max-age=86400");
    assert.match(favicon.text, /<svg[\s\S]*#0b0f14[\s\S]*#10b981[\s\S]*#34d399[\s\S]*M12 3l7 4v5c0 4\.2[\s\S]*<\/svg>/);

    const js = await callAdmin(server, "GET", "/app.js");
    assert.match(js.text, /\/api\/admin\/auth\/me/);
    assert.match(js.text, /\/api\/admin\/auth\/login/);
    assert.match(js.text, /\/api\/admin\/auth\/logout/);
    assert.match(js.text, /Session expired\. Please sign in again\./);
    assert.match(js.text, /honjo-theme/);
    assert.equal(js.text.includes("sessionStorage"), false);
    assert.equal(/localStorage\.setItem\([^)]*(token|password)/i.test(js.text), false);

    assert.match(html.text, /id="tab-health"/);
    assert.match(html.text, /id="view-health"/);
    assert.match(html.text, /id="tab-inbox"/);
    assert.match(html.text, /id="tab-chat"/);
    assert.match(html.text, /id="tab-laptri"/);
    assert.match(html.text, /id="tab-assets"/);
    assert.match(html.text, /id="btn-theme-toggle"/);
    assert.match(html.text, /id="btn-theme-login"/);

    const css = await callAdmin(server, "GET", "/styles.css");
    assert.match(css.text, /\.login-page/);
    assert.match(css.text, /\.login-card/);
    assert.match(css.text, /max-width: 380px/);
    assert.match(css.text, /\[data-theme="light"\]/);

    // Clean path SPA routes return HTML + CSP header; unknown paths remain 404.
    for (const route of [
      "/overview",
      "/health",
      "/website",
      "/laptri",
      "/acc",
      "/users",
      "/releases",
      "/enrollment",
      "/chat/session-123",
    ]) {
      const routeRes = await callAdmin(server, "GET", route);
      assert.equal(routeRes.statusCode, 200, `${route} should return 200`);
      assert.match(String(routeRes.headers["content-type"] ?? ""), /^text\/html/);
      assert.match(String(routeRes.headers["content-security-policy"] ?? ""), /default-src 'self'/);
      assert.match(routeRes.text, /id="view-overview"/);
    }
    const notFoundRes = await callAdmin(server, "GET", "/tidak-ada");
    assert.equal(notFoundRes.statusCode, 404);
    const apiUnknownRes = await callAdmin(server, "GET", "/api/unknown");
    assert.equal(apiUnknownRes.statusCode, 404);
    assert.equal(apiUnknownRes.json["error"], "not_found");

    // Malformed URI encoding returns 400 invalid_path_encoding (not 500).
    const malformedRes = await callAdmin(server, "DELETE", "/api/admin/users/%E0%A4%A", {
      headers: { authorization: `Bearer ${ADMIN_TOKEN}` },
    });
    assert.equal(malformedRes.statusCode, 400);
    assert.equal(malformedRes.json["error"], "invalid_path_encoding");

    server.close();
  });

  it("disables env adminToken/adminPassword fallback once a DB admin user exists and allows tokenless startup", async () => {
    const { hashPassword } = await import("../src/auth/password.ts");
    const { publicKeyPem, privateKeyPem } = generateEd25519KeyPairPem();
    const repo = new InMemoryAgentRepository();
    const signer = new Ed25519BundleSigner(privateKeyPem, publicKeyPem);

    // (a) Before any DB admin exists, Bearer env adminToken still works for bootstrap.
    const bootstrapServer = createAdminServer({
      adminToken: ADMIN_TOKEN,
      adminUser: ADMIN_USER,
      adminPassword: ADMIN_PASSWORD,
      repository: repo,
      signer,
      llmClient: dummyLlm(),
    });
    const beforeDbAdmin = await callAdmin(bootstrapServer, "GET", "/api/admin/me", {
      headers: { authorization: `Bearer ${ADMIN_TOKEN}` },
    });
    assert.equal(beforeDbAdmin.statusCode, 200);

    // Register a real DB admin user with a different password.
    await repo.createUser({
      username: "real-admin",
      passwordHash: hashPassword("DbAdminPassword123!"),
      role: "admin",
      isActive: true,
      allAccess: true,
      allowedNodeIds: [],
      allowedDomains: [],
    });

    // (b) Once DB admin exists, Bearer env adminToken AND env login password MUST return 401.
    const bearerAfter = await callAdmin(bootstrapServer, "GET", "/api/admin/me", {
      headers: { authorization: `Bearer ${ADMIN_TOKEN}` },
    });
    assert.equal(bearerAfter.statusCode, 401);

    const envLoginAfter = await callAdmin(bootstrapServer, "POST", "/api/admin/auth/login", {
      headers: { origin: "http://localhost" },
      body: { username: ADMIN_USER, password: ADMIN_PASSWORD },
    });
    assert.equal(envLoginAfter.statusCode, 401);

    // (c) Server starts normally WITHOUT adminToken or adminPassword when DB admin exists.
    const tokenlessServer = createAdminServer({
      repository: repo,
      signer,
      llmClient: dummyLlm(),
    });
    const dbLogin = await callAdmin(tokenlessServer, "POST", "/api/admin/auth/login", {
      headers: { origin: "http://localhost" },
      body: { username: "real-admin", password: "DbAdminPassword123!" },
    });
    assert.equal(dbLogin.statusCode, 200);
    bootstrapServer.close();
    tokenlessServer.close();
  });
});
