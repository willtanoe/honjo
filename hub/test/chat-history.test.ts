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
        session: { id: string; title: string; node_id: string; focus_domain: string; messages: unknown[] };
      };
      assert.ok(firstBody.session_id);
      assert.equal(firstBody.session.id, firstBody.session_id);
      assert.equal(firstBody.session.node_id, "webhost-chikara");
      assert.equal(firstBody.session.focus_domain, "site-a.example.test");
      assert.equal(firstBody.session.title, "cek versi php dan status situs ini");
      assert.equal(firstBody.session.messages.length, 2);

      // 2) Second turn reuses session_id and receives history.
      const secondRes = await fetch(`${baseUrl}/api/admin/chat`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          session_id: firstBody.session_id,
          message: "ada error log terbaru?",
        }),
      });
      assert.equal(secondRes.status, 200);
      const secondBody = (await secondRes.json()) as {
        reply: string;
        session: { messages: unknown[] };
      };
      assert.match(secondBody.reply, /history=2/);
      assert.equal(secondBody.session.messages.length, 4);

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
        session: { messages: { role: string; content: string }[] };
      };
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
});
