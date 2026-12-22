import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { describe, it } from "node:test";
import { createAdminServer } from "../src/admin-server.ts";
import { handleGetPublicStatus, type PublicStatusResponse } from "../src/api/public/status.ts";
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

const unusedLlm: LlmProviderClient = {
  async triageTelemetry() {
    throw new Error("unused");
  },
  async runScopedChatTurn() {
    throw new Error("unused");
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

async function seedPublicStatusRepo(): Promise<InMemoryAgentRepository> {
  const repo = new InMemoryAgentRepository();
  await repo.recordTelemetry(
    {
      nodeId: "webhost-01",
      certFingerprintSha256: "a".repeat(64),
    },
    {
      schema_version: "1.0.0",
      agent_version: "0.2.15",
      collected_at: "2026-12-22T06:00:00.000Z",
      os_info: {
        hostname: "webhost-01.example.internal",
        distro: "Ubuntu",
        version: "22.04",
        kernel: "5.15.0",
        arch: "x86_64",
        uptime_seconds: 86400,
      },
      domains: [
        {
          domain: "portal.example.test",
          docroot: "/home/portal.example.test/public_html",
          web_server: "lsws",
          runtime_version: "lsphp82",
          vhost_config_path: "/usr/local/lsws/conf/vhosts/portal.example.test/vhconf.conf",
          is_live: true,
          php_runtime: "lsphp82",
          ssl_enabled: true,
          cert_file: "/etc/letsencrypt/live/portal.example.test/fullchain.pem",
        },
        {
          domain: "intranet.example.test",
          docroot: "/home/intranet.example.test/public_html",
          web_server: "lsws",
          runtime_version: "lsphp82",
          vhost_config_path: "/usr/local/lsws/conf/vhosts/intranet.example.test/vhconf.conf",
          is_live: true,
          php_runtime: "lsphp82",
          ssl_enabled: false,
        },
        {
          domain: "unpointed.example.test",
          docroot: "/home/unpointed.example.test/public_html",
          web_server: "lsws",
          runtime_version: "lsphp82",
          vhost_config_path: "/usr/local/lsws/conf/vhosts/unpointed.example.test/vhconf.conf",
          is_live: false,
          php_runtime: "lsphp82",
          ssl_enabled: false,
        },
        {
          domain: "localhost.localdomain",
          docroot: "/usr/local/lsws/Example/html",
          web_server: "lsws",
          runtime_version: "lsphp82",
          vhost_config_path: "/usr/local/lsws/conf/vhosts/Example/vhconf.conf",
          is_live: true,
          php_runtime: "lsphp82",
          ssl_enabled: false,
        },
      ],
      os_packages: [],
      webroot_deltas: [],
      persistence: { cron_entries: [], systemd_units: [] },
      collector_warnings: [],
    },
    new Date("2026-12-22T06:00:00.000Z"),
  );

  await repo.upsertNodeHealthState(
    "webhost-01",
    {
      status: "online",
      lastHeartbeatAt: new Date("2026-12-22T07:00:00.000Z"),
      uptimeSecs: 86400n,
      load1m: 0.4,
      load5m: 0.3,
      load15m: 0.2,
      cpuUsagePct: 12,
      ramTotalMb: 16000,
      ramAvailableMb: 8000,
      ramUsedPct: 50,
      swapTotalMb: 0,
      swapUsedMb: 0,
      diskTotalGb: 100,
      diskUsedGb: 40,
      diskUsedPct: 40,
      inodeTotal: 1_000_000n,
      inodeUsed: 100_000n,
      inodeUsedPct: 10,
      serviceStatesJson: [],
      lastTriggersJson: [],
    },
    new Date("2026-12-22T07:00:00.000Z"),
  );

  // Record 50 ticks for portal.example.test (should return latest 48 chronologically).
  const baseMs = Date.parse("2026-12-22T06:00:00.000Z");
  for (let i = 0; i < 50; i++) {
    await repo.recordWebsiteProbe(
      {
        domain: "portal.example.test",
        isUp: i !== 40,
        statusCode: i === 40 ? null : 200,
        latencyMs: 100 + i * 2,
        errorMessage: i === 40 ? "prtg:warning" : null,
        publicIp: "93.184.216.34",
        internalIp: "10.252.253.22",
      },
      new Date(baseMs + i * 60_000),
    );
  }

  // Record internal-only domain (must NOT appear on /api/public/status).
  await repo.recordWebsiteProbe(
    {
      domain: "intranet.example.test",
      isUp: true,
      statusCode: 200,
      latencyMs: 5,
      errorMessage: null,
      publicIp: null,
      internalIp: "10.252.253.23",
    },
    new Date("2026-12-22T06:50:00.000Z"),
  );

  return repo;
}

describe("Public Uptime Kuma-style /status page", () => {
  it("serves GET /status and GET /api/public/status without authentication and leaks no internal fields", async () => {
    const repo = await seedPublicStatusRepo();
    const server = createAdminServer({
      repository: repo,
      signer: makeSigner(),
      llmClient: unusedLlm,
    });
    const baseUrl = await listen(server);
    try {
      const htmlRes = await fetch(`${baseUrl}/status`);
      assert.equal(htmlRes.status, 200);
      assert.match(htmlRes.headers.get("content-type") ?? "", /text\/html/);
      const html = await htmlRes.text();
      assert.match(html, /Honjo Status/);
      assert.match(html, /data-page="public-status"/);
      assert.doesNotMatch(html, /\bonclick=/i);
      assert.doesNotMatch(html, /\u2014/);

      const apiRes = await fetch(`${baseUrl}/api/public/status`);
      assert.equal(apiRes.status, 200);
      assert.match(apiRes.headers.get("content-type") ?? "", /application\/json/);
      const rawJson = await apiRes.text();
      assert.doesNotMatch(rawJson, /10\.252\.253\.22/);
      assert.doesNotMatch(rawJson, /10\.252\.253\.23/);
      assert.doesNotMatch(rawJson, /public_html/);
      assert.doesNotMatch(rawJson, /fullchain\.pem/);
      assert.doesNotMatch(rawJson, /vhconf\.conf/);
      assert.doesNotMatch(rawJson, /intranet\.example\.test/);
      assert.doesNotMatch(rawJson, /unpointed\.example\.test/);
      assert.doesNotMatch(rawJson, /localhost\.localdomain/);
      assert.doesNotMatch(rawJson, /"internal_ip"/);
      assert.doesNotMatch(rawJson, /"docroot"/);
      assert.doesNotMatch(rawJson, /"cert_file"/);

      const data = JSON.parse(rawJson) as PublicStatusResponse;
      assert.equal(data.overall_status, "operational");
      assert.equal(data.overall_label, "All Systems Operational");
      assert.equal(data.refresh_interval_seconds, 60);
      assert.equal(data.webhosts.length, 1);
      assert.equal(data.websites.length, 1);

      const site = data.websites[0]!;
      assert.equal(site.domain, "portal.example.test");
      assert.equal(site.visibility, "public");
      assert.equal(site.status, "operational");
      assert.equal(site.heartbeats.length, 48);
      assert.equal(site.source, "prtg");
      // Verify chronological order (oldest -> newest)
      assert.ok(Date.parse(site.heartbeats[0]!.t) < Date.parse(site.heartbeats[47]!.t));
      // Verify warning state preserved on tick #40 (index 38 after trimming first 2 of 50)
      assert.equal(site.heartbeats[38]!.state, "warning");
      assert.equal(site.heartbeats[47]!.state, "up");
      assert.equal(site.latest_latency_ms, 198);
      assert.equal(site.min_latency_ms, 104);
      assert.ok(typeof site.avg_latency_ms === "number" && site.avg_latency_ms > 100);
    } finally {
      await close(server);
    }
  });

  it("reports degraded and outage overall states accurately", async () => {
    const repo = await seedPublicStatusRepo();
    await repo.setNodeHealthStatus("webhost-01", "degraded", new Date("2026-12-22T07:05:00.000Z"));
    const degradedRes = await handleGetPublicStatus(repo, {
      now: new Date("2026-12-22T07:05:00.000Z"),
    });
    const degraded = degradedRes.body as unknown as PublicStatusResponse;
    assert.equal(degraded.overall_status, "degraded");
    assert.equal(degraded.overall_label, "Partial Service Degradation");

    await repo.setNodeHealthStatus("webhost-01", "offline", new Date("2026-12-22T07:06:00.000Z"));
    const outageRes = await handleGetPublicStatus(repo, {
      now: new Date("2026-12-22T07:06:00.000Z"),
    });
    const outage = outageRes.body as unknown as PublicStatusResponse;
    assert.equal(outage.overall_status, "outage");
    assert.equal(outage.overall_label, "Major Service Outage");
  });
});
