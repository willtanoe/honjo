import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { dirname, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { createAdminServer } from "../src/admin-server.ts";
import { runInternalOriginProbeCycle } from "../src/api/admin/websites.ts";
import { handleGetPublicStatus, type PublicStatusResponse } from "../src/api/public/status.ts";
import { InMemoryAgentRepository } from "../src/db/repository.ts";
import type { LlmProviderClient } from "../src/engine/llm/client.ts";
import { Ed25519BundleSigner } from "../src/engine/signer/ed25519.ts";

const TEST_DIR = dirname(fileURLToPath(import.meta.url));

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
      nodeId: "webhost-secret-01",
      certFingerprintSha256: "a".repeat(64),
    },
    {
      schema_version: "1.0.0",
      agent_version: "0.2.15",
      collected_at: "2026-12-22T06:00:00.000Z",
      os_info: {
        hostname: "webhost-secret-01.example.internal",
        distro: "Ubuntu",
        version: "22.04",
        kernel: "5.15.0",
        arch: "x86_64",
        uptime_seconds: 86400,
      },
      domains: [
        {
          domain: "zeta.telkomuniversity.ac.id",
          docroot: "/home/zeta/public_html",
          web_server: "lsws",
          runtime_version: "lsphp82",
          vhost_config_path: "/usr/local/lsws/conf/vhosts/zeta/vhconf.conf",
          is_live: true,
          php_runtime: "lsphp82",
          ssl_enabled: true,
          cert_file: "/etc/letsencrypt/live/zeta/fullchain.pem",
        },
        {
          domain: "alpha.telkomuniversity.ac.id",
          docroot: "/home/alpha/public_html",
          web_server: "lsws",
          runtime_version: "lsphp82",
          vhost_config_path: "/usr/local/lsws/conf/vhosts/alpha/vhconf.conf",
          is_live: true,
          php_runtime: "lsphp82",
          ssl_enabled: true,
        },
        {
          domain: "warn.telkomuniversity.ac.id",
          docroot: "/home/warn/public_html",
          web_server: "lsws",
          runtime_version: "lsphp82",
          vhost_config_path: "/usr/local/lsws/conf/vhosts/warn/vhconf.conf",
          is_live: true,
          php_runtime: "lsphp82",
          ssl_enabled: true,
        },
        {
          domain: "down.telkomuniversity.ac.id",
          docroot: "/home/down/public_html",
          web_server: "lsws",
          runtime_version: "lsphp82",
          vhost_config_path: "/usr/local/lsws/conf/vhosts/down/vhconf.conf",
          is_live: true,
          php_runtime: "lsphp82",
          ssl_enabled: true,
        },
        {
          domain: "intranet.example.test",
          docroot: "/home/intranet/public_html",
          web_server: "lsws",
          runtime_version: "lsphp82",
          vhost_config_path: "/usr/local/lsws/conf/vhosts/intranet/vhconf.conf",
          is_live: true,
          php_runtime: "lsphp82",
          ssl_enabled: false,
        },
        {
          domain: "unpointed.example.test",
          docroot: "/home/unpointed/public_html",
          web_server: "lsws",
          runtime_version: "lsphp82",
          vhost_config_path: "/usr/local/lsws/conf/vhosts/unpointed/vhconf.conf",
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

  // Record 50 ticks for alpha (should return latest 48 chronologically).
  const baseMs = Date.parse("2026-12-22T06:00:00.000Z");
  for (let i = 0; i < 50; i++) {
    await repo.recordWebsiteProbe(
      {
        domain: "alpha.telkomuniversity.ac.id",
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

  await repo.recordWebsiteProbe(
    {
      domain: "zeta.telkomuniversity.ac.id",
      isUp: true,
      statusCode: 403,
      latencyMs: 25,
      errorMessage: null,
      publicIp: "93.184.216.35",
      internalIp: "10.252.253.22",
    },
    new Date("2026-12-22T06:50:00.000Z"),
  );

  await repo.recordWebsiteProbe(
    {
      domain: "warn.telkomuniversity.ac.id",
      isUp: false,
      statusCode: null,
      latencyMs: 900,
      errorMessage: "prtg:warning",
      publicIp: "93.184.216.36",
      internalIp: "10.252.253.22",
    },
    new Date("2026-12-22T06:50:00.000Z"),
  );

  await repo.recordWebsiteProbe(
    {
      domain: "down.telkomuniversity.ac.id",
      isUp: false,
      statusCode: 502,
      latencyMs: null,
      errorMessage: "prtg:down",
      publicIp: "93.184.216.37",
      internalIp: "10.252.253.22",
    },
    new Date("2026-12-22T06:50:00.000Z"),
  );

  // Internal-only domain must NOT appear on /api/public/status.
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

describe("Public high-density /status page (websites only)", () => {
  it("serves GET /status and GET /api/public/status without auth, omits webhosts/node_id/internal fields, and sorts Down -> Degraded -> Operational", async () => {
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
      assert.match(html, /status-compact-grid/);
      assert.doesNotMatch(html, /\bonclick=/i);
      assert.doesNotMatch(html, /\u2014/);

      const apiRes = await fetch(`${baseUrl}/api/public/status`);
      assert.equal(apiRes.status, 200);
      assert.match(apiRes.headers.get("content-type") ?? "", /application\/json/);
      const rawJson = await apiRes.text();

      // Strict privacy assertions: zero webhost/node_id/internal leakage.
      assert.doesNotMatch(rawJson, /webhost-secret-01/);
      assert.doesNotMatch(rawJson, /"webhosts"/);
      assert.doesNotMatch(rawJson, /"webhost"/);
      assert.doesNotMatch(rawJson, /"node_id"/);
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
      // 1 of 4 down (< 50%) -> Partial Service Degradation (yellow), not Major Outage.
      assert.equal(data.overall_status, "degraded");
      assert.equal(data.overall_label, "Partial Service Degradation");
      assert.equal(data.refresh_interval_seconds, 60);
      assert.deepEqual(data.summary, {
        total: 4,
        operational: 2,
        degraded: 1,
        down: 1,
        avg_uptime_pct: 49.5,
      });

      assert.deepEqual(
        data.websites.map((w) => w.domain),
        [
          "down.telkomuniversity.ac.id",
          "warn.telkomuniversity.ac.id",
          "alpha.telkomuniversity.ac.id",
          "zeta.telkomuniversity.ac.id",
        ],
      );

      const alpha = data.websites[2]!;
      assert.equal(alpha.visibility, "public");
      assert.equal(alpha.status, "operational");
      assert.equal(alpha.heartbeats.length, 48);
      assert.equal(alpha.source, "prtg");
      assert.ok(Date.parse(alpha.heartbeats[0]!.timestamp) < Date.parse(alpha.heartbeats[47]!.timestamp));
      assert.equal(alpha.heartbeats[38]!.status, "warning");
      assert.equal(alpha.heartbeats[47]!.status, "up");
      assert.equal(alpha.latest_latency_ms, 198);
      assert.equal(alpha.min_latency_ms, 104);

      const zeta = data.websites[3]!;
      assert.equal(zeta.visibility, "public_auth");
    } finally {
      await close(server);
    }
  });

  it("reports operational and degraded overall labels accurately", async () => {
    const repo = new InMemoryAgentRepository();
    await repo.recordTelemetry(
      { nodeId: "webhost-a", certFingerprintSha256: "b".repeat(64) },
      {
        schema_version: "1.0.0",
        agent_version: "0.2.15",
        collected_at: "2026-12-22T06:00:00.000Z",
        os_info: {
          hostname: "webhost-a.internal",
          distro: "Ubuntu",
          version: "22.04",
          kernel: "5.15.0",
          arch: "x86_64",
          uptime_seconds: 1000,
        },
        domains: [
          {
            domain: "ok.telkomuniversity.ac.id",
            docroot: "/home/ok/public_html",
            web_server: "lsws",
            runtime_version: "lsphp82",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/ok/vhconf.conf",
            is_live: true,
            php_runtime: "lsphp82",
            ssl_enabled: true,
          },
        ],
        os_packages: [],
        webroot_deltas: [],
        persistence: { cron_entries: [], systemd_units: [] },
        collector_warnings: [],
      },
    );
    await repo.recordWebsiteProbe(
      {
        domain: "ok.telkomuniversity.ac.id",
        isUp: true,
        statusCode: 200,
        latencyMs: 12,
        errorMessage: null,
        publicIp: "93.184.216.10",
        internalIp: "10.0.0.10",
      },
      new Date("2026-12-22T07:00:00.000Z"),
    );

    const okRes = await handleGetPublicStatus(repo);
    const okData = okRes.body as unknown as PublicStatusResponse;
    assert.equal(okData.overall_status, "operational");
    assert.equal(okData.overall_label, "All Websites Operational");

    await repo.recordWebsiteProbe(
      {
        domain: "ok.telkomuniversity.ac.id",
        isUp: false,
        statusCode: null,
        latencyMs: 850,
        errorMessage: "prtg:warning",
        publicIp: "93.184.216.10",
        internalIp: "10.0.0.10",
      },
      new Date("2026-12-22T07:01:00.000Z"),
    );
    const warnRes = await handleGetPublicStatus(repo);
    const warnData = warnRes.body as unknown as PublicStatusResponse;
    assert.equal(warnData.overall_status, "degraded");
    assert.equal(warnData.overall_label, "Partial Service Degradation");

    await repo.recordWebsiteProbe(
      {
        domain: "ok.telkomuniversity.ac.id",
        isUp: false,
        statusCode: 502,
        latencyMs: null,
        errorMessage: "Origin HTTP 502",
        publicIp: "93.184.216.10",
        internalIp: "10.0.0.10",
      },
      new Date("2026-12-22T07:02:00.000Z"),
    );
    const outageRes = await handleGetPublicStatus(repo);
    const outageData = outageRes.body as unknown as PublicStatusResponse;
    // 1 of 1 down (>= 50%) -> Major Outage (red).
    assert.equal(outageData.overall_status, "outage");
    assert.equal(outageData.overall_label, "Major Outage");
  });

  it("falls back to HTTP when internal HTTPS fails with ECONNREFUSED and keeps 3xx as Up if redirect fails", async () => {
    const websitesSrc = readFileSync(resolve(TEST_DIR, "../src/api/admin/websites.ts"), "utf8");
    assert.match(websitesSrc, /rejectUnauthorized:\s*false/);
    assert.match(websitesSrc, /ORIGIN_PROBE_TIMEOUT_MS\s*=\s*4000/);

    const repo = new InMemoryAgentRepository();
    await repo.recordTelemetry(
      { nodeId: "webhost-c", certFingerprintSha256: "d".repeat(64) },
      {
        schema_version: "1.0.0",
        agent_version: "0.2.15",
        collected_at: "2026-12-22T06:00:00.000Z",
        os_info: {
          hostname: "webhost-c.internal",
          distro: "Ubuntu",
          version: "22.04",
          kernel: "5.15.0",
          arch: "x86_64",
          uptime_seconds: 1000,
        },
        domains: [
          {
            domain: "http-only.telkomuniversity.ac.id",
            docroot: "/home/http-only/public_html",
            web_server: "lsws",
            runtime_version: "lsphp82",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/http-only/vhconf.conf",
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
    );
    await repo.recordWebsiteProbe(
      {
        domain: "http-only.telkomuniversity.ac.id",
        isUp: true,
        statusCode: 200,
        latencyMs: 20,
        errorMessage: null,
        publicIp: null,
        internalIp: "10.252.244.55",
      },
      new Date("2026-12-22T07:50:00.000Z"),
    );

    const calls: string[] = [];
    const summary = await runInternalOriginProbeCycle(repo, {
      delayMs: 0,
      now: () => Date.parse("2026-12-22T07:55:00.000Z"),
      fetchFn: async (url) => {
        calls.push(url);
        if (url.startsWith("https://")) {
          const err = new Error("connect ECONNREFUSED 10.252.244.55:443") as Error & { code?: string };
          err.code = "ECONNREFUSED";
          throw err;
        }
        return {
          status: 301,
          headers: { get: () => "https://http-only.telkomuniversity.ac.id/" },
        };
      },
    });

    assert.equal(summary.checked, 1);
    assert.equal(summary.recorded, 1);
    assert.deepEqual(calls, [
      "https://http-only.telkomuniversity.ac.id/",
      "http://http-only.telkomuniversity.ac.id/",
      "https://http-only.telkomuniversity.ac.id/",
    ]);

    const stats = (await repo.getWebsiteProbeStatsMap()).get("http-only.telkomuniversity.ac.id");
    assert.equal(stats?.isUp, true);
    assert.equal(stats?.lastStatusCode, 301);
    const statusRes = await handleGetPublicStatus(repo);
    const data = statusRes.body as unknown as PublicStatusResponse;
    // Internal-only domains (no public_ip) must never appear on /api/public/status.
    assert.equal(data.websites.length, 0);
  });

  it("runs HTTPS origin check with 1x same-domain redirect for PRTG-monitored domains while keeping PRTG status", async () => {
    const repo = new InMemoryAgentRepository();
    await repo.recordTelemetry(
      { nodeId: "webhost-b", certFingerprintSha256: "c".repeat(64) },
      {
        schema_version: "1.0.0",
        agent_version: "0.2.15",
        collected_at: "2026-12-22T06:00:00.000Z",
        os_info: {
          hostname: "webhost-b.internal",
          distro: "Ubuntu",
          version: "22.04",
          kernel: "5.15.0",
          arch: "x86_64",
          uptime_seconds: 1000,
        },
        domains: [
          {
            domain: "prtg-site.telkomuniversity.ac.id",
            docroot: "/home/prtg-site/public_html",
            web_server: "lsws",
            runtime_version: "lsphp82",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/prtg-site/vhconf.conf",
            is_live: true,
            php_runtime: "lsphp82",
            ssl_enabled: true,
          },
        ],
        os_packages: [],
        webroot_deltas: [],
        persistence: { cron_entries: [], systemd_units: [] },
        collector_warnings: [],
      },
    );
    await repo.recordWebsiteProbe(
      {
        domain: "prtg-site.telkomuniversity.ac.id",
        isUp: true,
        statusCode: null,
        latencyMs: 3052,
        errorMessage: null,
        publicIp: "93.184.216.99",
        internalIp: "10.252.244.99",
      },
      new Date("2026-12-22T07:50:00.000Z"),
    );

    const probedUrls: string[] = [];
    const cycleRes = await runInternalOriginProbeCycle(repo, {
      delayMs: 0,
      now: () => Date.parse("2026-12-22T07:55:00.000Z"),
      prtgDomainUptimeProvider: {
        isConfigured: true,
        getDomainUptimeMap: async () =>
          new Map([
            [
              "prtg-site.telkomuniversity.ac.id",
              {
                configured: true,
                monitored: true,
                source: "prtg-domain",
                state: "warning",
                status_text: "Warning",
                status_raw: 4,
                sensor_id: 1234,
                sensor_name: "HTTP Transaction",
                sensor_type: "HTTP Transaction",
                group: "CONTENT",
                device: "prtg-site.telkomuniversity.ac.id",
                uptime_pct: 98.5,
                uptime_raw: "98,5000%",
                downtime_pct: 1.5,
                downtime_raw: "1,5000%",
                response_ms: 4800,
                lastvalue_raw: "4.800 msec",
                last_check: "22/12/2026 14.55.00",
                last_check_iso: "2026-12-22T07:55:00.000Z",
                message: "Slow response",
                error: null,
                fetched_at: "2026-12-22T07:55:00.000Z",
              },
            ],
          ]),
      },
      fetchFn: async (url) => {
        probedUrls.push(url);
        if (probedUrls.length === 1) {
          return { status: 301, headers: { get: () => "https://prtg-site.telkomuniversity.ac.id/id/" } };
        }
        return { status: 200, headers: { get: () => null } };
      },
    });

    assert.equal(cycleRes.checked, 1);
    assert.equal(cycleRes.recorded, 1);
    assert.deepEqual(probedUrls, [
      "https://prtg-site.telkomuniversity.ac.id/",
      "https://prtg-site.telkomuniversity.ac.id/id/",
    ]);

    const statusRes = await handleGetPublicStatus(repo);
    const data = statusRes.body as unknown as PublicStatusResponse;
    const site = data.websites[0]!;
    // PRTG warning state is preserved even though origin returned 200,
    // while latency reflects the fast normalized origin check (not 4800ms).
    assert.equal(site.status, "degraded");
    assert.ok(site.latest_latency_ms !== null && site.latest_latency_ms < 1000);
  });

  it("formats latency values under 1000ms as ms and >= 1000ms as seconds in app.js", () => {
    const appJs = readFileSync(resolve(TEST_DIR, "../src/web/app.js"), "utf8");
    const match = /function formatLatencyDuration\(ms\)\s*\{[\s\S]*?\n  \}/.exec(appJs);
    assert.ok(match, "formatLatencyDuration helper must exist in app.js");
    // Evaluate pure formatter helper in isolation.
    const formatLatencyDuration = new Function(`return (${match[0]})`)() as (ms: number | null) => string;
    assert.equal(formatLatencyDuration(null), "-");
    assert.equal(formatLatencyDuration(85), "85ms");
    assert.equal(formatLatencyDuration(999), "999ms");
    assert.equal(formatLatencyDuration(1450), "1.5s");
    assert.equal(formatLatencyDuration(3052), "3.1s");
  });

  it("excludes exact and wildcard domains listed in HONJO_STATUS_EXCLUDE_DOMAINS from /api/public/status and summary", async () => {
    const repo = new InMemoryAgentRepository();
    await repo.recordTelemetry(
      { nodeId: "webhost-excl", certFingerprintSha256: "f".repeat(64) },
      {
        schema_version: "1.0.0",
        agent_version: "0.2.15",
        collected_at: "2026-12-22T06:00:00.000Z",
        os_info: {
          hostname: "webhost-excl.internal",
          distro: "Ubuntu",
          version: "22.04",
          kernel: "5.15.0",
          arch: "x86_64",
          uptime_seconds: 1000,
        },
        domains: [
          {
            domain: "prod.telkomuniversity.ac.id",
            docroot: "/home/prod/public_html",
            web_server: "lsws",
            runtime_version: "lsphp82",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/prod/vhconf.conf",
            is_live: true,
            php_runtime: "lsphp82",
            ssl_enabled: true,
          },
          {
            domain: "bobbyganteng.telkomuniversity.ac.id",
            docroot: "/home/bobby/public_html",
            web_server: "lsws",
            runtime_version: "lsphp82",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/bobby/vhconf.conf",
            is_live: true,
            php_runtime: "lsphp82",
            ssl_enabled: true,
          },
          {
            domain: "beta.staging.telkomuniversity.ac.id",
            docroot: "/home/beta/public_html",
            web_server: "lsws",
            runtime_version: "lsphp82",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/beta/vhconf.conf",
            is_live: true,
            php_runtime: "lsphp82",
            ssl_enabled: true,
          },
        ],
        os_packages: [],
        webroot_deltas: [],
        persistence: { cron_entries: [], systemd_units: [] },
        collector_warnings: [],
      },
    );

    const ts = new Date("2026-12-22T07:00:00.000Z");
    await repo.recordWebsiteProbe(
      {
        domain: "prod.telkomuniversity.ac.id",
        isUp: true,
        statusCode: 200,
        latencyMs: 42,
        errorMessage: null,
        publicIp: "104.26.1.1",
        internalIp: "10.0.0.1",
      },
      ts,
    );
    await repo.recordWebsiteProbe(
      {
        domain: "bobbyganteng.telkomuniversity.ac.id",
        isUp: false,
        statusCode: 500,
        latencyMs: null,
        errorMessage: "HTTP 500",
        publicIp: "104.26.1.2",
        internalIp: "10.0.0.2",
      },
      ts,
    );
    await repo.recordWebsiteProbe(
      {
        domain: "beta.staging.telkomuniversity.ac.id",
        isUp: false,
        statusCode: 502,
        latencyMs: null,
        errorMessage: "HTTP 502",
        publicIp: "104.26.1.3",
        internalIp: "10.0.0.3",
      },
      ts,
    );

    const prev = process.env["HONJO_STATUS_EXCLUDE_DOMAINS"];
    process.env["HONJO_STATUS_EXCLUDE_DOMAINS"] =
      " BobbyGanteng.telkomuniversity.ac.id. , *.staging.telkomuniversity.ac.id ";
    try {
      const res = await handleGetPublicStatus(repo);
      const data = res.body as unknown as PublicStatusResponse;
      assert.deepEqual(
        data.websites.map((w) => w.domain),
        ["prod.telkomuniversity.ac.id"],
      );
      assert.equal(data.overall_status, "operational");
      assert.equal(data.overall_label, "All Websites Operational");
      assert.deepEqual(data.summary, {
        total: 1,
        operational: 1,
        degraded: 0,
        down: 0,
        avg_uptime_pct: 100,
      });
    } finally {
      if (prev === undefined) {
        delete process.env["HONJO_STATUS_EXCLUDE_DOMAINS"];
      } else {
        process.env["HONJO_STATUS_EXCLUDE_DOMAINS"] = prev;
      }
    }
  });

  it("retries public probes once on transient timeout, sanitizes error_label, and exposes segmented down ticks", async () => {
    const repo = new InMemoryAgentRepository();
    await repo.recordTelemetry(
      { nodeId: "webhost-retry", certFingerprintSha256: "1".repeat(64) },
      {
        schema_version: "1.0.0",
        agent_version: "0.2.15",
        collected_at: "2026-12-22T06:00:00.000Z",
        os_info: {
          hostname: "webhost-retry.internal",
          distro: "Ubuntu",
          version: "22.04",
          kernel: "5.15.0",
          arch: "x86_64",
          uptime_seconds: 1000,
        },
        domains: [
          {
            domain: "flaky.telkomuniversity.ac.id",
            docroot: "/home/flaky/public_html",
            web_server: "lsws",
            runtime_version: "lsphp82",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/flaky/vhconf.conf",
            is_live: true,
            php_runtime: "lsphp82",
            ssl_enabled: true,
          },
        ],
        os_packages: [],
        webroot_deltas: [],
        persistence: { cron_entries: [], systemd_units: [] },
        collector_warnings: [],
      },
    );

    await repo.recordWebsiteProbe(
      {
        domain: "flaky.telkomuniversity.ac.id",
        isUp: true,
        statusCode: 200,
        latencyMs: 210,
        errorMessage: null,
        publicIp: "104.26.9.9",
        internalIp: "10.252.253.9",
      },
      new Date("2026-12-22T07:50:00.000Z"),
    );

    // 1st attempt times out, 2nd attempt succeeds -> domain stays Up.
    let attempts = 0;
    const retryRes = await runInternalOriginProbeCycle(repo, {
      delayMs: 0,
      retryDelayMs: 0,
      now: () => Date.parse("2026-12-22T07:51:00.000Z"),
      fetchFn: async () => {
        attempts += 1;
        if (attempts === 1) {
          const err = new Error("HTTP probe timed out (8s)");
          err.name = "TimeoutError";
          throw err;
        }
        return { status: 200, headers: { get: () => null } };
      },
    });
    assert.equal(attempts, 2);
    assert.equal(retryRes.recorded, 1);

    // Record a timeout failure containing an internal IP to confirm sanitization.
    await repo.recordWebsiteProbe(
      {
        domain: "flaky.telkomuniversity.ac.id",
        isUp: false,
        statusCode: null,
        latencyMs: null,
        errorMessage: "connect ETIMEDOUT 10.252.253.9:443",
        publicIp: "104.26.9.9",
        internalIp: "10.252.253.9",
      },
      new Date("2026-12-22T07:52:00.000Z"),
    );

    // Record a recovery point so heartbeats have up -> up -> down -> up (gap for segmented SVG).
    await repo.recordWebsiteProbe(
      {
        domain: "flaky.telkomuniversity.ac.id",
        isUp: true,
        statusCode: 200,
        latencyMs: 180,
        errorMessage: null,
        publicIp: "104.26.9.9",
        internalIp: "10.252.253.9",
      },
      new Date("2026-12-22T07:53:00.000Z"),
    );

    const statusRes = await handleGetPublicStatus(repo);
    const raw = JSON.stringify(statusRes.body);
    assert.doesNotMatch(raw, /10\.252\.253\.9/);

    const data = statusRes.body as unknown as PublicStatusResponse;
    const site = data.websites[0]!;
    assert.equal(site.heartbeats.length, 4);
    assert.equal(site.heartbeats[0]?.status, "up");
    assert.equal(site.heartbeats[0]?.error_label, null);
    assert.equal(site.heartbeats[1]?.status, "up");
    assert.equal(site.heartbeats[2]?.status, "down");
    assert.equal(site.heartbeats[2]?.latency_ms, null);
    assert.equal(site.heartbeats[2]?.error_label, "Timeout");
    assert.equal(site.heartbeats[3]?.status, "up");
    assert.equal(site.heartbeats[3]?.latency_ms, 180);
  });
});
