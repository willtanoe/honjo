import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { describe, it } from "node:test";
import { InMemoryAgentRepository } from "../src/db/repository.ts";
import { executeScopedChatTurn, startWebhostChatSession } from "../src/engine/llm/scoped-chat.ts";
import { WatsonxLlmClient } from "../src/engine/llm/watsonx.ts";

function listen(server: Server): Promise<string> {
  return new Promise((resolvePromise) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address() as AddressInfo;
      resolvePromise(`http://127.0.0.1:${addr.port}`);
    });
  });
}

function close(server: Server): Promise<void> {
  return new Promise((resolvePromise) => server.close(() => resolvePromise()));
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolvePromise) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => resolvePromise(Buffer.concat(chunks).toString("utf8")));
  });
}

describe("IBM watsonx.ai LLM provider", () => {
  it("fails fast when IBM_API_KEY or IBM_PROJECT_ID is missing", () => {
    assert.throws(
      () => new WatsonxLlmClient({ apiKey: "", projectId: "proj-123" }),
      /IBM_API_KEY/,
    );
    assert.throws(
      () => new WatsonxLlmClient({ apiKey: "secret-key", projectId: "" }),
      /IBM_PROJECT_ID/,
    );
  });

  it("exchanges IAM token once, reuses cache, refreshes before expiry, and posts to /ml/v1/text/chat", async () => {
    let iamCalls = 0;
    const chatRequests: {
      url: string;
      auth: string | undefined;
      body: Record<string, unknown>;
    }[] = [];
    let iamFormBody = "";
    let nowMs = 1_700_000_000_000;

    const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
      const raw = await readBody(req);
      if (req.url === "/identity/token" && req.method === "POST") {
        iamCalls += 1;
        iamFormBody = raw;
        assert.equal(req.headers["content-type"], "application/x-www-form-urlencoded");
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            access_token: `iam-tok-${iamCalls}`,
            expires_in: 3600,
            expiration: Math.floor(nowMs / 1000) + 3600,
          }),
        );
        return;
      }

      if (req.url?.startsWith("/ml/v1/text/chat?version=2024-05-31") && req.method === "POST") {
        const parsed = JSON.parse(raw) as Record<string, unknown>;
        chatRequests.push({
          url: req.url,
          auth: req.headers.authorization,
          body: parsed,
        });
        res.writeHead(200, { "content-type": "application/json" });
        const content =
          chatRequests.length === 1
            ? JSON.stringify({
                reply: "Server webhost-01 sehat.",
                diagnostic_calls: [],
                proposed_plan: null,
                report_calls: [],
              })
            : "Plain assistant reply from Granite.";
        res.end(
          JSON.stringify({
            choices: [{ message: { role: "assistant", content } }],
          }),
        );
        return;
      }

      res.writeHead(404);
      res.end("not found");
    });

    const baseUrl = await listen(server);
    try {
      const client = new WatsonxLlmClient({
        apiKey: "ibm-super-secret-api-key",
        projectId: "proj-honjo-01",
        baseUrl,
        iamUrl: `${baseUrl}/identity/token`,
        modelId: "ibm/granite-3-8b-instruct",
        nowFn: () => nowMs,
      });

      const first = await client.runScopedChatTurn({
        domain: null,
        nodeId: "webhost-01",
        scopedDocroot: null,
        vhostConfigPath: null,
        mode: "webhost",
        siteCount: 12,
        phpRuntimes: ["lsphp83"],
        history: [{ role: "user", content: "Halo" }],
        userMessage: "Cek status webhost-01",
      });
      assert.equal(first.reply, "Server webhost-01 sehat.");
      assert.equal(iamCalls, 1);

      const params = new URLSearchParams(iamFormBody);
      assert.equal(params.get("grant_type"), "urn:ibm:params:oauth:grant-type:apikey");
      assert.equal(params.get("apikey"), "ibm-super-secret-api-key");

      // Second call within token lifetime must reuse cached token.
      nowMs += 30 * 60 * 1000;
      const second = await client.runScopedChatTurn({
        domain: null,
        nodeId: null,
        scopedDocroot: null,
        vhostConfigPath: null,
        mode: "general",
        history: [],
        userMessage: "Ringkas kondisi fleet",
      });
      assert.equal(second.reply, "Plain assistant reply from Granite.");
      assert.equal(iamCalls, 1);

      // Within 60s of expiry -> must refresh IAM token automatically.
      nowMs += 29 * 60 * 1000 + 5_000;
      await client.runScopedChatTurn({
        domain: null,
        nodeId: null,
        scopedDocroot: null,
        vhostConfigPath: null,
        mode: "general",
        history: [],
        userMessage: "Cek ulang",
      });
      assert.equal(iamCalls, 2);

      assert.equal(chatRequests.length, 3);
      assert.equal(chatRequests[0]!.url, "/ml/v1/text/chat?version=2024-05-31");
      assert.equal(chatRequests[0]!.auth, "Bearer iam-tok-1");
      assert.equal(chatRequests[1]!.auth, "Bearer iam-tok-1");
      assert.equal(chatRequests[2]!.auth, "Bearer iam-tok-2");
      assert.equal(chatRequests[0]!.body["project_id"], "proj-honjo-01");
      assert.equal(chatRequests[0]!.body["model_id"], "ibm/granite-3-8b-instruct");
      assert.equal(chatRequests[0]!.body["max_tokens"], 4096);
      assert.equal(chatRequests[0]!.body["temperature"], 0.35);
      assert.ok(Array.isArray(chatRequests[0]!.body["messages"]));
    } finally {
      await close(server);
    }
  });

  it("never leaks API key or IAM token in error messages", async () => {
    const server = createServer((req: IncomingMessage, res: ServerResponse) => {
      if (req.url === "/identity/token") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ access_token: "secret-iam-token-xyz", expires_in: 3600 }));
        return;
      }
      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "model not found secret-iam-token-xyz ibm-raw-key-999" }));
    });

    const baseUrl = await listen(server);
    try {
      const client = new WatsonxLlmClient({
        apiKey: "ibm-raw-key-999",
        projectId: "proj-123",
        baseUrl,
        iamUrl: `${baseUrl}/identity/token`,
        modelId: "ibm/missing-model",
      });

      await assert.rejects(
        () =>
          client.runScopedChatTurn({
            domain: null,
            nodeId: null,
            scopedDocroot: null,
            vhostConfigPath: null,
            mode: "general",
            history: [],
            userMessage: "hi",
          }),
        (err: Error) => {
          assert.match(err.message, /HTTP 404/);
          assert.match(err.message, /IBM_MODEL_ID/);
          assert.equal(err.message.includes("ibm-raw-key-999"), false);
          assert.equal(err.message.includes("secret-iam-token-xyz"), false);
          return true;
        },
      );
    } finally {
      await close(server);
    }
  });

  it("includes official tool catalog & hosted domains in prompt, retries invalid tool names, and runs webhost-wide site diagnostics", async () => {
    const prompts: string[] = [];
    let chatCallCount = 0;

    const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
      const raw = await readBody(req);
      if (req.url === "/identity/token") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ access_token: "tok-tools", expires_in: 3600 }));
        return;
      }
      if (req.url?.startsWith("/ml/v1/text/chat?version=2024-05-31")) {
        chatCallCount += 1;
        const parsed = JSON.parse(raw) as {
          messages: { role: string; content: string }[];
        };
        prompts.push(parsed.messages[0]?.content ?? "");
        res.writeHead(200, { "content-type": "application/json" });
        if (chatCallCount === 1) {
          // Model hallucinates an unknown tool name -> WatsonxLlmClient must auto-retry.
          res.end(
            JSON.stringify({
              choices: [
                {
                  message: {
                    role: "assistant",
                    content: JSON.stringify({
                      reply: "Checking site...",
                      diagnostic_calls: [{ tool: "list_all_files", args: {} }],
                      proposed_plan: null,
                      report_calls: [],
                    }),
                  },
                },
              ],
            }),
          );
          return;
        }
        // Retry returns a valid read-only tool call.
        res.end(
          JSON.stringify({
            choices: [
              {
                message: {
                  role: "assistant",
                  content: JSON.stringify({
                    reply: "site-a.example.test memakai lsphp83.",
                    diagnostic_calls: [
                      { tool: "tail_error_log", args: { lines: 20 } },
                    ],
                    proposed_plan: null,
                    report_calls: [],
                  }),
                },
              },
            ],
          }),
        );
        return;
      }
      res.writeHead(404);
      res.end("not found");
    });

    const baseUrl = await listen(server);
    try {
      const repo = new InMemoryAgentRepository();
      await repo.recordTelemetry(
        { nodeId: "webhost-chikara", certFingerprintSha256: "AA:11" },
        {
          schema_version: "1.0.0",
          collected_at: new Date().toISOString(),
          agent_version: "0.2.5",
          os_info: {
            hostname: "webhost-chikara",
            distro: "AlmaLinux",
            version: "9.4",
            kernel: "5.14.0",
            arch: "x86_64",
            uptime_seconds: 1000,
          },
          hardware_info: {
            brand: "VMware",
            model: "VMware Virtual Platform",
            serial_number: null,
            cpu_cores: 4,
            ram_total_mb: 4096,
            ip_addresses: ["10.0.0.10"],
            php_runtimes: ["lsphp81", "lsphp83"],
          },
          domains: [
            {
              domain: "site-a.example.test",
              docroot: "/home/site-a.example.test/public_html",
              web_server: "lsws",
              runtime_version: "lsphp83",
              vhost_config_path: "/usr/local/lsws/conf/vhosts/site-a.example.test/vhconf.conf",
            },
          ],
          os_packages: [],
          webroot_deltas: [],
          persistence: { cron_entries: [], systemd_units: [] },
          collector_warnings: [],
        },
      );

      const session = await startWebhostChatSession(
        repo,
        "webhost-chikara",
        "site-a.example.test",
        "admin",
      );
      const client = new WatsonxLlmClient({
        apiKey: "ibm-test-key",
        projectId: "proj-test",
        baseUrl,
        iamUrl: `${baseUrl}/identity/token`,
      });

      const turn = await executeScopedChatTurn(
        repo,
        client,
        session.id,
        "coba cek site-a.example.test pake php berapa dan cek error log",
        "admin",
        new Date(),
        { diagnosticWaitMs: 0 },
      );

      // 1) System prompt contains exact tool catalog and hosted domain inventory.
      assert.match(prompts[0] ?? "", /check_persistence/);
      assert.match(prompts[0] ?? "", /tail_error_log/);
      assert.match(prompts[0] ?? "", /site-a\.example\.test/);
      assert.match(prompts[0] ?? "", /lsphp83/);
      // 2) Invalid tool triggered 1x retry instead of throwing Invalid diagnostic_call tool.
      assert.equal(chatCallCount, 2);
      assert.equal(turn.reply, "site-a.example.test memakai lsphp83.");
      // 3) Valid site-level diagnostic queued against hosted domain from webhost-wide mode.
      assert.equal(turn.queuedDiagnostics.length, 1);
      assert.equal(turn.queuedDiagnostics[0]!.tool, "tail_error_log");
      assert.equal(turn.queuedDiagnostics[0]!.domain, "site-a.example.test");
    } finally {
      await close(server);
    }
  });

  it("supports openai/gpt-oss-120b Harmony format, reasoning_effort=low, and retries empty promise replies", async () => {
    const payloads: Record<string, unknown>[] = [];
    let callIdx = 0;

    const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
      const raw = await readBody(req);
      if (req.url === "/identity/token") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ access_token: "tok-oss", expires_in: 3600 }));
        return;
      }
      if (req.url?.startsWith("/ml/v1/text/chat?version=2024-05-31")) {
        callIdx += 1;
        payloads.push(JSON.parse(raw) as Record<string, unknown>);
        res.writeHead(200, { "content-type": "application/json" });
        if (callIdx === 1) {
          res.end(
            JSON.stringify({
              choices: [
                {
                  message: {
                    role: "assistant",
                    content:
                      "<|channel|>analysis<|message|>user asked about php version<|end|><|start|>assistant<|channel|>final<|message|>{\"reply\":\"Sedang memeriksa versi PHP situs ini...\",\"diagnostic_calls\":[],\"proposed_plan\":null,\"report_calls\":[]}<|return|>",
                  },
                },
              ],
            }),
          );
          return;
        }
        res.end(
          JSON.stringify({
            choices: [
              {
                message: {
                  role: "assistant",
                  content:
                    "<|channel|>analysis<|message|>call inspect_site_config<|end|><|start|>assistant<|channel|>final<|message|>{\"reply\":\"Oke, aku cek konfigurasi vhost site-a.example.test sekarang.\",\"diagnostic_calls\":[{\"tool\":\"inspect_site_config\",\"args\":{\"vhost\":\"site-a.example.test\"}}],\"proposed_plan\":null,\"report_calls\":[]}<|return|>",
                },
              },
            ],
          }),
        );
        return;
      }
      res.writeHead(404);
      res.end("not found");
    });

    const baseUrl = await listen(server);
    try {
      const client = new WatsonxLlmClient({
        apiKey: "ibm-oss-key",
        projectId: "proj-oss",
        baseUrl,
        iamUrl: `${baseUrl}/identity/token`,
        modelId: "openai/gpt-oss-120b",
      });

      const out = await client.runScopedChatTurn({
        domain: "site-a.example.test",
        nodeId: "webhost-01",
        scopedDocroot: "/home/site-a.example.test/public_html",
        vhostConfigPath: "/usr/local/lsws/conf/vhosts/site-a.example.test/vhconf.conf",
        mode: "domain",
        siteCount: 5,
        phpRuntimes: ["lsphp82", "lsphp83"],
        history: [],
        userMessage: "site-a pake php berapa?",
      });

      assert.equal(callIdx, 2);
      assert.equal(payloads[0]!["max_tokens"], 4096);
      assert.equal(payloads[0]!["reasoning_effort"], "low");
      assert.equal(out.diagnostic_calls.length, 1);
      assert.equal(out.diagnostic_calls[0]!.tool, "inspect_site_config");
      assert.equal(out.reply.includes("<|channel|>"), false);
    } finally {
      await close(server);
    }
  });
});
