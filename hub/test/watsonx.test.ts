import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { describe, it } from "node:test";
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
      assert.equal(chatRequests[0]!.body["max_tokens"], 1024);
      assert.equal(chatRequests[0]!.body["temperature"], 0.2);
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
});
