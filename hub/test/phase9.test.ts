import assert from "node:assert/strict";
import { Agent as HttpAgent, request as httpRequest, type Server as HttpServer } from "node:http";
import { duplexPair } from "node:stream";
import { describe, it } from "node:test";
import {
  createAdminServer,
  DirectHttpLlmClient,
  Ed25519BundleSigner,
  generateEd25519KeyPairPem,
  InMemoryAgentRepository,
  type LlmProviderClient,
  type ScopedChatLlmOutput,
  type ScopedChatTurnInput,
  type TelemetryPayload,
} from "../src/index.ts";

const ADMIN_TOKEN = "honjo-phase9-admin-secret-token";
const NODE_ID = "webhost-01";
const IDENTITY = { nodeId: NODE_ID, certFingerprintSha256: "AA:BB:CC" };

interface CallResult {
  readonly statusCode: number;
  readonly text: string;
  readonly json: Record<string, unknown>;
}

function callAdmin(
  server: HttpServer,
  method: string,
  path: string,
  options?: { readonly token?: string; readonly body?: unknown },
): Promise<CallResult> {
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
          resolvePromise({ statusCode: res.statusCode ?? 0, text, json });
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

function multiSiteTelemetry(): TelemetryPayload {
  return {
    schema_version: "1.0.0",
    collected_at: "2026-12-18T11:00:00Z",
    agent_version: "0.3.0",
    os_info: {
      distro: "ubuntu",
      version: "24.04",
      kernel: "6.8.0",
      arch: "x86_64",
      hostname: NODE_ID,
      uptime_seconds: 7200,
    },
    domains: [
      {
        domain: "tenant-a.example.com",
        docroot: "/var/www/tenant-a/public_html",
        web_server: "lsws",
        runtime_version: "lsphp83",
        vhost_config_path: "/usr/local/lsws/conf/vhosts/tenant-a.conf",
      },
      {
        domain: "tenant-b.example.com",
        docroot: "/var/www/tenant-b/public_html",
        web_server: "lsws",
        runtime_version: "lsphp74",
        vhost_config_path: "/usr/local/lsws/conf/vhosts/tenant-b.conf",
      },
    ],
    os_packages: [],
    webroot_deltas: [],
    persistence: { cron_entries: [], systemd_units: [] },
    collector_warnings: [],
    service_config_digests: [],
    hardware_info: {
      brand: "Dell Inc.",
      model: "PowerEdge R640",
      serial_number: "ABC1234",
      cpu_cores: 8,
      ram_total_mb: 16384,
      ip_addresses: ["10.20.0.11"],
      php_runtimes: ["lsphp83", "lsphp74"],
    },
    active_services: ["lsws", "php-fpm", "mariadb"],
  };
}

function buildLlm(onTurn: (input: ScopedChatTurnInput) => ScopedChatLlmOutput): LlmProviderClient {
  return {
    async triageTelemetry() {
      throw new Error("unused");
    },
    async runScopedChatTurn(input) {
      return onTurn(input);
    },
  };
}

describe("Phase 9: webhost-first chat scope", () => {
  it("locks by node_id, supports webhost-wide and focused diagnostics, and keeps legacy domain lock", async () => {
    const repo = new InMemoryAgentRepository();
    const now = new Date("2026-12-18T11:00:00Z");
    await repo.recordTelemetry(IDENTITY, multiSiteTelemetry(), now);

    let behavior: "webhost" | "focus" = "webhost";
    let lastInput: ScopedChatTurnInput | null = null;
    const llm = buildLlm((input) => {
      lastInput = input;
      if (behavior === "webhost") {
        return {
          reply: "Queued host-level persistence check; file tool requires a focus domain.",
          diagnostic_calls: [
            {
              tool: "read_file_snippet",
              args: { path: "/var/www/tenant-a/public_html/x.php" },
            },
            { tool: "check_persistence", args: { user: "www-data" } },
          ],
          proposed_plan: null,
        };
      }
      return {
        reply: "Queued focused snippet inspections with containment checks.",
        diagnostic_calls: [
          {
            tool: "read_file_snippet",
            args: { path: "/var/www/tenant-b/public_html/index.php" },
          },
          {
            tool: "read_file_snippet",
            args: { path: "/var/www/tenant-a/public_html/outside.php" },
          },
        ],
        proposed_plan: null,
      };
    });

    const { publicKeyPem, privateKeyPem } = generateEd25519KeyPairPem();
    const server = createAdminServer({
      adminToken: ADMIN_TOKEN,
      repository: repo,
      signer: new Ed25519BundleSigner(privateKeyPem, publicKeyPem),
      llmClient: llm,
    });

    try {
      const webhostResp = await callAdmin(server, "POST", "/api/admin/chat/sessions", {
        token: ADMIN_TOKEN,
        body: { node_id: NODE_ID },
      });
      assert.equal(webhostResp.statusCode, 201);
      const webhostSession = webhostResp.json["session"] as Record<string, unknown>;
      assert.equal(webhostSession["mode"], "webhost");
      assert.equal(webhostSession["scope"], "webhost");
      assert.equal(webhostSession["node_id"], NODE_ID);
      assert.equal(webhostSession["domain"], null);
      assert.equal(webhostSession["focus_domain"], null);
      assert.equal(webhostSession["scoped_docroot"], null);
      assert.equal(webhostSession["site_count"], 2);
      assert.deepEqual(webhostSession["php_runtimes"], ["lsphp83", "lsphp74"]);

      const webhostTurn = await callAdmin(
        server,
        "POST",
        `/api/admin/chat/sessions/${String(webhostSession["id"])}/messages`,
        { token: ADMIN_TOKEN, body: { message: "Check host-wide persistence and PHP" } },
      );
      assert.equal(webhostTurn.statusCode, 200);
      assert.ok(lastInput);
      const captured = lastInput as ScopedChatTurnInput;
      assert.equal(captured.mode, "webhost");
      assert.equal(captured.focusDomain, null);
      assert.equal(captured.siteCount, 2);
      assert.deepEqual(captured.phpRuntimes, ["lsphp83", "lsphp74"]);
      assert.equal(captured.domain, null);
      const queued = webhostTurn.json["queued_diagnostics"] as Record<string, unknown>[];
      const rejected = webhostTurn.json["rejected_diagnostics"] as string[];
      assert.equal(queued.length, 1);
      assert.equal(queued[0]?.["tool"], "check_persistence");
      assert.ok(rejected.some((line) => line.includes("focus_domain")));

      behavior = "focus";
      const focusResp = await callAdmin(server, "POST", "/api/admin/chat/sessions", {
        token: ADMIN_TOKEN,
        body: { node_id: NODE_ID, domain: "tenant-b.example.com" },
      });
      assert.equal(focusResp.statusCode, 201);
      const focusSession = focusResp.json["session"] as Record<string, unknown>;
      assert.equal(focusSession["mode"], "scoped");
      assert.equal(focusSession["scope"], "domain");
      assert.equal(focusSession["node_id"], NODE_ID);
      assert.equal(focusSession["domain"], "tenant-b.example.com");
      assert.equal(focusSession["focus_domain"], "tenant-b.example.com");
      assert.equal(
        focusSession["scoped_docroot"],
        "/var/www/tenant-b/public_html",
      );
      assert.equal(focusSession["site_count"], 2);

      const focusTurn = await callAdmin(
        server,
        "POST",
        `/api/admin/chat/sessions/${String(focusSession["id"])}/messages`,
        { token: ADMIN_TOKEN, body: { message: "Inspect tenant-b index.php" } },
      );
      assert.equal(focusTurn.statusCode, 200);
      assert.ok(lastInput);
      const focusedInput = lastInput as ScopedChatTurnInput;
      assert.equal(focusedInput.mode, "domain");
      assert.equal(focusedInput.focusDomain, "tenant-b.example.com");
      assert.equal(focusedInput.siteCount, 2);
      const focusedQueued = focusTurn.json["queued_diagnostics"] as Record<string, unknown>[];
      const focusedRejected = focusTurn.json["rejected_diagnostics"] as string[];
      assert.equal(focusedQueued.length, 1);
      assert.equal(focusedQueued[0]?.["scoped_docroot"], "/var/www/tenant-b/public_html");
      assert.equal(focusedRejected.length, 1);
      assert.ok(focusedRejected[0]?.includes("outside scoped docroot"));

      const legacyResp = await callAdmin(server, "POST", "/api/admin/chat/sessions", {
        token: ADMIN_TOKEN,
        body: { domain: "tenant-a.example.com" },
      });
      assert.equal(legacyResp.statusCode, 201);
      const legacySession = legacyResp.json["session"] as Record<string, unknown>;
      assert.equal(legacySession["node_id"], NODE_ID);
      assert.equal(legacySession["focus_domain"], "tenant-a.example.com");
      assert.equal(
        legacySession["scoped_docroot"],
        "/var/www/tenant-a/public_html",
      );

      const missingNode = await callAdmin(server, "POST", "/api/admin/chat/sessions", {
        token: ADMIN_TOKEN,
        body: { node_id: "missing-webhost" },
      });
      assert.equal(missingNode.statusCode, 404);
      assert.equal(missingNode.json["error"], "webhost_not_in_inventory");

      const wrongDomain = await callAdmin(server, "POST", "/api/admin/chat/sessions", {
        token: ADMIN_TOKEN,
        body: { node_id: NODE_ID, domain: "tenant-c.example.com" },
      });
      assert.equal(wrongDomain.statusCode, 404);
      assert.equal(wrongDomain.json["error"], "domain_not_in_inventory");
    } finally {
      server.close();
    }
  });

  it("masterprompt states webhost-first, host-global PHP, blast radius, and no-fabrication rules", async () => {
    const originalFetch = globalThis.fetch;
    const prompts: string[] = [];
    globalThis.fetch = (async (_url: string | URL | Request, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body ?? "{}")) as {
        messages?: { role: string; content: string }[];
      };
      prompts.push(body.messages?.find((m) => m.role === "system")?.content ?? "");
      return new Response(
        JSON.stringify({
          choices: [
            {
              message: {
                content: JSON.stringify({
                  reply: "ok",
                  diagnostic_calls: [],
                  proposed_plan: null,
                }),
              },
            },
          ],
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }) as typeof fetch;

    try {
      const client = new DirectHttpLlmClient({
        apiKey: "test-key",
        baseUrl: "https://llm.invalid/v1",
        model: "test-model",
      });
      await client.runScopedChatTurn({
        domain: "tenant-a.example.com",
        nodeId: NODE_ID,
        scopedDocroot: "/var/www/tenant-a/public_html",
        vhostConfigPath: "/usr/local/lsws/conf/vhosts/tenant-a.conf",
        mode: "domain",
        focusDomain: "tenant-a.example.com",
        siteCount: 14,
        phpRuntimes: ["lsphp83", "lsphp74"],
        webhostHostname: NODE_ID,
        history: [],
        userMessage: "check php config",
      });
      await client.runScopedChatTurn({
        domain: null,
        nodeId: NODE_ID,
        scopedDocroot: null,
        vhostConfigPath: null,
        mode: "webhost",
        focusDomain: null,
        siteCount: 14,
        phpRuntimes: ["lsphp83", "lsphp74"],
        webhostHostname: NODE_ID,
        history: [],
        userMessage: "check host",
      });
      assert.equal(prompts.length, 2);
      for (const prompt of prompts) {
        assert.match(prompt, /one node is one webhost hosting many websites/i);
        assert.match(prompt, /PHP runtimes are host-global/i);
        assert.match(prompt, /Blast-radius rule/i);
        assert.match(prompt, /Never invent PHP versions, site counts/i);
        assert.match(prompt, /site_count=14/);
        assert.match(prompt, /lsphp83, lsphp74/);
      }
      assert.match(prompts[0] ?? "", /Locked site-focus scope/);
      assert.match(prompts[1] ?? "", /Locked webhost-wide scope/);
      assert.match(prompts[1] ?? "", /check_persistence/);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
