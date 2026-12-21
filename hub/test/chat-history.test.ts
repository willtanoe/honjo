import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { describe, it } from "node:test";
import { createAdminServer } from "../src/admin-server.ts";
import { InMemoryAgentRepository } from "../src/db/repository.ts";
import type { LlmProviderClient } from "../src/engine/llm/client.ts";
import { Ed25519BundleSigner } from "../src/engine/signer/ed25519.ts";

function makeSigner(): Ed25519BundleSigner {
  const kp = generateKeyPairSync("ed25519");
  return new Ed25519BundleSigner(
    kp.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    kp.publicKey.export({ type: "spki", format: "pem" }).toString(),
  );
}

const mockLlm: LlmProviderClient = {
  async triageTelemetry() {
    throw new Error("unused");
  },
  async runScopedChatTurn(input) {
    return {
      reply: `Reply to: ${input.userMessage} (history=${input.history.length})`,
      diagnostic_calls: [],
      proposed_plan: null,
      report_calls: [],
    };
  },
};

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

describe("Persistent Chat History & Sessions API", () => {
  it("auto-creates session on POST /api/admin/chat, supports multi-turn resume, lists sorted, and deletes", async () => {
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
          php_runtimes: ["lsphp83"],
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

    const server = createAdminServer({
      adminToken: "super-secret-admin-token-1234",
      repository: repo,
      signer: makeSigner(),
      llmClient: mockLlm,
    });
    const baseUrl = await listen(server);
    const authHeaders = {
      authorization: "Bearer super-secret-admin-token-1234",
      "content-type": "application/json",
    };

    try {
      // 1) POST /api/admin/chat without session_id auto-creates session with derived title.
      const firstRes = await fetch(`${baseUrl}/api/admin/chat`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          node_id: "webhost-chikara",
          domain: "site-a.example.test",
          message: "cek versi php dan status situs ini",
        }),
      });
      assert.equal(firstRes.status, 200);
      const firstBody = (await firstRes.json()) as {
        session_id: string;
        reply: string;
        max_tool_calls: number;
        session: {
          id: string;
          title: string;
          node_id: string;
          focus_domain: string;
          max_tool_calls: number;
          messages: unknown[];
        };
      };
      assert.ok(firstBody.session_id);
      assert.equal(firstBody.max_tool_calls, 8);
      assert.equal(firstBody.session.max_tool_calls, 8);
      assert.equal(firstBody.session.id, firstBody.session_id);
      assert.equal(firstBody.session.node_id, "webhost-chikara");
      assert.equal(firstBody.session.focus_domain, "site-a.example.test");
      assert.equal(firstBody.session.title, "cek versi php dan status situs ini");
      assert.equal(firstBody.session.messages.length, 2);

      // 2) Second turn reuses session_id and env override is capped at 8.
      const prevBudgetEnv = process.env.HONJO_CHAT_MAX_TOOL_CALLS;
      process.env.HONJO_CHAT_MAX_TOOL_CALLS = "12";
      let secondBody: {
        reply: string;
        max_tool_calls: number;
        session: { max_tool_calls: number; messages: unknown[] };
      };
      try {
        const secondRes = await fetch(`${baseUrl}/api/admin/chat`, {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({
            session_id: firstBody.session_id,
            message: "ada error log terbaru?",
          }),
        });
        assert.equal(secondRes.status, 200);
        secondBody = (await secondRes.json()) as typeof secondBody;
        assert.match(secondBody.reply, /history=2/);
        assert.equal(secondBody.max_tool_calls, 8);
        assert.equal(secondBody.session.max_tool_calls, 8);
        assert.equal(secondBody.session.messages.length, 4);
      } finally {
        if (prevBudgetEnv === undefined) {
          delete process.env.HONJO_CHAT_MAX_TOOL_CALLS;
        } else {
          process.env.HONJO_CHAT_MAX_TOOL_CALLS = prevBudgetEnv;
        }
      }

      // 3) GET /api/admin/chat/sessions returns the persisted session.
      const listRes = await fetch(`${baseUrl}/api/admin/chat/sessions`, {
        headers: { authorization: "Bearer super-secret-admin-token-1234" },
      });
      assert.equal(listRes.status, 200);
      const listBody = (await listRes.json()) as {
        sessions: { id: string; title: string; node_id: string; site_domain: string; message_count: number }[];
      };
      assert.equal(listBody.sessions.length, 1);
      assert.equal(listBody.sessions[0]!.id, firstBody.session_id);
      assert.equal(listBody.sessions[0]!.message_count, 4);
      assert.equal(listBody.sessions[0]!.site_domain, "site-a.example.test");

      // 4) GET /api/admin/chat/sessions/:id returns full history.
      const detailRes = await fetch(`${baseUrl}/api/admin/chat/sessions/${firstBody.session_id}`, {
        headers: { authorization: "Bearer super-secret-admin-token-1234" },
      });
      assert.equal(detailRes.status, 200);
      const detailBody = (await detailRes.json()) as {
        session: { max_tool_calls: number; messages: { role: string; content: string }[] };
      };
      assert.equal(detailBody.session.max_tool_calls, 8);
      assert.equal(detailBody.session.messages.length, 4);
      assert.equal(detailBody.session.messages[0]!.role, "user");
      assert.equal(detailBody.session.messages[1]!.role, "assistant");

      // 5) DELETE /api/admin/chat/sessions/:id removes it.
      const delRes = await fetch(`${baseUrl}/api/admin/chat/sessions/${firstBody.session_id}`, {
        method: "DELETE",
        headers: { authorization: "Bearer super-secret-admin-token-1234" },
      });
      assert.equal(delRes.status, 200);
      const missingRes = await fetch(`${baseUrl}/api/admin/chat/sessions/${firstBody.session_id}`, {
        headers: { authorization: "Bearer super-secret-admin-token-1234" },
      });
      assert.equal(missingRes.status, 404);
    } finally {
      await close(server);
    }
  });

  it("serves GET /api/admin/websites sorted with summary, webhosts, and php_runtimes", async () => {
    const repo = new InMemoryAgentRepository();
    await repo.recordTelemetry(
      { nodeId: "webhost-b", certFingerprintSha256: "BB:22" },
      {
        schema_version: "1.0.0",
        collected_at: new Date().toISOString(),
        agent_version: "0.2.6",
        os_info: {
          hostname: "webhost-b",
          distro: "AlmaLinux",
          version: "9.4",
          kernel: "5.14.0",
          arch: "x86_64",
          uptime_seconds: 1000,
        },
        domains: [
          {
            domain: "z-site.example.test",
            docroot: "/home/$VH_NAME/public_html",
            web_server: "lsws",
            runtime_version: "lsphp82",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/z-site.example.test/vhconf.conf",
            is_live: true,
            live_reason: "docroot + ssl",
            php_runtime: "lsphp82",
            php_source: "vhost",
            ssl_enabled: true,
          },
          {
            domain: "a-site.example.test",
            docroot: "/home/a-site.example.test/public_html",
            web_server: "lsws",
            runtime_version: "lsphp83",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/a-site.example.test/vhconf.conf",
            is_live: false,
            live_reason: "empty docroot",
            php_runtime: "lsphp83",
            php_source: "htaccess",
            ssl_enabled: false,
          },
        ],
        os_packages: [],
        webroot_deltas: [],
        persistence: { cron_entries: [], systemd_units: [] },
        collector_warnings: [],
      },
    );

    const server = createAdminServer({
      adminToken: "super-secret-admin-token-1234",
      repository: repo,
      signer: makeSigner(),
      llmClient: mockLlm,
    });
    const baseUrl = await listen(server);
    try {
      const res = await fetch(`${baseUrl}/api/admin/websites`, {
        headers: { authorization: "Bearer super-secret-admin-token-1234" },
      });
      assert.equal(res.status, 200);
      const body = (await res.json()) as {
        summary: { total: number; live: number; inactive: number };
        webhosts: { node_id: string; site_count: number }[];
        php_runtimes: string[];
        websites: {
          domain: string;
          is_live: boolean;
          php_runtime: string;
          php_source: string;
          ssl_enabled: boolean;
          docroot: string;
        }[];
      };
      assert.equal(body.summary.total, 2);
      assert.equal(body.summary.live, 1);
      assert.equal(body.summary.inactive, 1);
      assert.deepEqual(body.webhosts, [{ node_id: "webhost-b", site_count: 2 }]);
      assert.deepEqual(body.php_runtimes, ["lsphp82", "lsphp83"]);
      assert.equal(body.websites[0]!.domain, "a-site.example.test");
      assert.equal(body.websites[0]!.is_live, false);
      assert.equal(body.websites[0]!.php_source, "htaccess");
      assert.equal(body.websites[0]!.ssl_enabled, false);
      assert.equal(body.websites[1]!.domain, "z-site.example.test");
      assert.equal(body.websites[1]!.is_live, true);
      assert.equal(body.websites[1]!.php_source, "vhost");
      assert.equal(body.websites[1]!.ssl_enabled, true);
      assert.equal(body.websites[1]!.docroot, "/home/z-site.example.test/public_html");
    } finally {
      await close(server);
    }
  });

  it("waits for diagnostic job completion and synthesizes final LLM reply", async () => {
    const { executeScopedChatTurn, startWebhostChatSession } = await import(
      "../src/engine/llm/scoped-chat.ts"
    );
    const repo = new InMemoryAgentRepository();
    await repo.recordTelemetry(
      { nodeId: "webhost-synth", certFingerprintSha256: "CC:33" },
      {
        schema_version: "1.0.0",
        collected_at: new Date().toISOString(),
        agent_version: "0.2.6",
        os_info: {
          hostname: "webhost-synth",
          distro: "AlmaLinux",
          version: "9.4",
          kernel: "5.14.0",
          arch: "x86_64",
          uptime_seconds: 1000,
        },
        domains: [
          {
            domain: "site-synth.example.test",
            docroot: "/home/site-synth.example.test/public_html",
            web_server: "lsws",
            runtime_version: "lsphp82",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/site-synth.example.test/vhconf.conf",
          },
        ],
        os_packages: [],
        webroot_deltas: [],
        persistence: { cron_entries: [], systemd_units: [] },
        collector_warnings: [],
      },
    );

    let llmCalls = 0;
    const synthLlm: LlmProviderClient = {
      async triageTelemetry() {
        throw new Error("unused");
      },
      async runScopedChatTurn(input) {
        llmCalls += 1;
        if (llmCalls === 1) {
          return {
            reply: "Checking site config...",
            diagnostic_calls: [
              { tool: "inspect_site_config", args: { vhost: "site-synth.example.test" } },
            ],
            proposed_plan: null,
            report_calls: [],
          };
        }
        const toolMsg = input.history.find((m) => m.role === "tool_result");
        assert.ok(toolMsg?.content.includes("lsphp84"));
        return {
          reply: "site-synth.example.test aktif memakai lsphp84 (source: htaccess).",
          diagnostic_calls: [],
          proposed_plan: null,
          report_calls: [],
        };
      },
    };

    const session = await startWebhostChatSession(repo, "webhost-synth", "site-synth.example.test", "admin");

    // Simulate the Agent fast-polling and completing the diagnostic job 60ms later.
    const agentTimer = setInterval(async () => {
      const next = await repo.claimNextDiagnosticJob({
        nodeId: "webhost-synth",
        certFingerprintSha256: "CC:33",
      });
      if (next) {
        clearInterval(agentTimer);
        await repo.completeDiagnosticJob(
          { nodeId: "webhost-synth", certFingerprintSha256: "CC:33" },
          next.job_id,
          {
            schema_version: "1.0.0",
            completed_at: new Date().toISOString(),
            status: "ok",
            tool: "inspect_site_config",
            output: "php_runtime: lsphp84\nphp_source: htaccess",
            truncated: false,
          },
        );
      }
    }, 30);

    try {
      const turn = await executeScopedChatTurn(
        repo,
        synthLlm,
        session.id,
        "cek php site-synth",
        "admin",
        new Date(),
        { diagnosticWaitMs: 2000, pollIntervalMs: 40 },
      );
      assert.equal(llmCalls, 2);
      assert.equal(turn.reply, "site-synth.example.test aktif memakai lsphp84 (source: htaccess).");
    } finally {
      clearInterval(agentTimer);
    }
  });

  it("blocks same-turn report_calls after diagnostic calls, removes fuzzy domain match, and caps tool calls at 8", async () => {
    const {
      MAX_DIAGNOSTIC_CALLS_PER_TURN,
      executeScopedChatTurn,
      resolveChatMaxToolCalls,
      startWebhostChatSession,
    } = await import("../src/engine/llm/scoped-chat.ts");
    const prevEnv = process.env["HONJO_CHAT_MAX_TOOL_CALLS"];
    process.env["HONJO_CHAT_MAX_TOOL_CALLS"] = "99";
    try {
      assert.equal(MAX_DIAGNOSTIC_CALLS_PER_TURN, 8);
      assert.equal(resolveChatMaxToolCalls(), 8);
    } finally {
      if (prevEnv === undefined) {
        delete process.env["HONJO_CHAT_MAX_TOOL_CALLS"];
      } else {
        process.env["HONJO_CHAT_MAX_TOOL_CALLS"] = prevEnv;
      }
    }

    const repo = new InMemoryAgentRepository();
    await repo.recordTelemetry(
      { nodeId: "webhost-guard", certFingerprintSha256: "DD:44" },
      {
        schema_version: "1.0.0",
        collected_at: new Date().toISOString(),
        agent_version: "0.2.12",
        os_info: {
          hostname: "webhost-guard",
          distro: "AlmaLinux",
          version: "9.4",
          kernel: "5.14.0",
          arch: "x86_64",
          uptime_seconds: 100,
        },
        domains: [
          {
            domain: "portal.example.test",
            docroot: "/home/portal.example.test/public_html",
            web_server: "lsws",
            runtime_version: "lsphp83",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/portal.example.test/vhconf.conf",
          },
        ],
        os_packages: [],
        webroot_deltas: [],
        persistence: { cron_entries: [], systemd_units: [] },
        collector_warnings: [],
      },
    );

    const guardLlm: LlmProviderClient = {
      async triageTelemetry() {
        throw new Error("unused");
      },
      async runScopedChatTurn() {
        return {
          reply: "Running diagnostics and trying report",
          diagnostic_calls: [
            { tool: "inspect_site_config", args: { vhost: "portal.example.test" } },
          ],
          proposed_plan: null,
          report_calls: [
            {
              period_start: "2026-10-01",
              period_end: "2026-12-31",
              title: "Injected Report",
            },
          ],
        };
      },
    };

    const webhostSession = await startWebhostChatSession(repo, "webhost-guard", null, "admin");
    // Webhost-wide mode rejects site-level tools even when full domain is mentioned (requires focus_domain).
    const fuzzyTurn = await executeScopedChatTurn(
      repo,
      guardLlm,
      webhostSession.id,
      "cek laporan portal dong",
      "admin",
      new Date(),
      { diagnosticWaitMs: 0, canGenerateFleetReports: true },
    );
    assert.equal(fuzzyTurn.queuedDiagnostics.length, 0);
    assert.ok(fuzzyTurn.rejectedDiagnostics.some((r) => r.includes("focus_domain")));

    const wideFullDomainTurn = await executeScopedChatTurn(
      repo,
      guardLlm,
      webhostSession.id,
      "cek laporan portal.example.test",
      "admin",
      new Date(),
      { diagnosticWaitMs: 0, canGenerateFleetReports: true },
    );
    assert.equal(wideFullDomainTurn.queuedDiagnostics.length, 0);
    assert.ok(wideFullDomainTurn.rejectedDiagnostics.some((r) => r.includes("focus_domain")));

    // Focused domain session queues diagnostic and blocks same-turn report_calls.
    const focusedSession = await startWebhostChatSession(
      repo,
      "webhost-guard",
      "portal.example.test",
      "admin",
    );
    const exactTurn = await executeScopedChatTurn(
      repo,
      guardLlm,
      focusedSession.id,
      "cek laporan portal.example.test",
      "admin",
      new Date(),
      { diagnosticWaitMs: 0, canGenerateFleetReports: true },
    );
    assert.equal(exactTurn.queuedDiagnostics.length, 1);
    assert.equal(exactTurn.reportArtifacts.length, 0);
    assert.ok(exactTurn.rejectedDiagnostics.some((r) => r.includes("same turn")));

    // Viewer / scoped operator report_calls are blocked before drafter/aggregator runs.
    let drafterCalled = false;
    const reportOnlyLlm: LlmProviderClient = {
      async triageTelemetry() {
        throw new Error("unused");
      },
      async runScopedChatTurn() {
        return {
          reply: "Attempting fleet report",
          diagnostic_calls: [],
          proposed_plan: null,
          report_calls: [
            { period_start: "2026-10-01", period_end: "2026-12-31", title: "Blocked Report" },
          ],
        };
      },
      async draftLaptriNarrative() {
        drafterCalled = true;
        throw new Error("drafter must not be called for scoped users");
      },
    };
    const blockedTurn = await executeScopedChatTurn(
      repo,
      reportOnlyLlm,
      focusedSession.id,
      "buatkan laptri Q4 2026",
      "scoped-op",
      new Date(),
      { diagnosticWaitMs: 0, userRole: "operator", canGenerateFleetReports: false },
    );
    assert.equal(blockedTurn.reportArtifacts.length, 0);
    assert.equal(drafterCalled, false);
    assert.ok(blockedTurn.rejectedDiagnostics.some((r) => r.includes("admin or all_access")));
    assert.ok(repo.auditLogs.some((l) => l.action === "policy.report_rejected"));

    // Reject >8 diagnostic tool calls in one turn.
    const tooManyLlm: LlmProviderClient = {
      async triageTelemetry() {
        throw new Error("unused");
      },
      async runScopedChatTurn() {
        return {
          reply: "Too many calls",
          diagnostic_calls: Array.from({ length: 9 }, () => ({
            tool: "check_node_services" as const,
            args: {},
          })),
          proposed_plan: null,
          report_calls: [],
        };
      },
    };
    await assert.rejects(
      () =>
        executeScopedChatTurn(
          repo,
          tooManyLlm,
          webhostSession.id,
          "check everything",
          "admin",
          new Date(),
          { diagnosticWaitMs: 0 },
        ),
      /Diagnostic tool call limit exceeded \(9 > 8 max per turn\)/,
    );
  });
});
