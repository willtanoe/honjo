import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { handleGetHealth } from "../src/api/admin/health.ts";
import { handleListWebsites } from "../src/api/admin/websites.ts";
import { InMemoryAgentRepository } from "../src/db/repository.ts";
import { parsePrtgPercentage, parsePrtgResponseMs } from "../src/engine/prtg/client.ts";
import {
  buildDomainSensorIndex,
  normalizeDomainTarget,
  PrtgDomainUptimeService,
  stripPrtgHtml,
} from "../src/engine/prtg/domain-service.ts";

describe("PRTG per-domain PROBE_DC uptime resolver", () => {
  it("parses European comma decimals and thousands-dot response times accurately", () => {
    assert.equal(parsePrtgPercentage("96,2204%"), 96.22);
    assert.equal(parsePrtgPercentage("3,7796%"), 3.78);
    assert.equal(parsePrtgResponseMs("5.677 msec"), 5677);
    assert.equal(parsePrtgResponseMs("590 msec"), 590);
    assert.equal(parsePrtgResponseMs("-"), null);
    assert.equal(parsePrtgResponseMs(""), null);
    assert.equal(normalizeDomainTarget("https://beee.telkomuniversity.ac.id/path?x=1"), "beee.telkomuniversity.ac.id");
    assert.equal(normalizeDomainTarget("bms.telkomuniversity.ac.id:443"), "bms.telkomuniversity.ac.id");
    assert.equal(
      stripPrtgHtml('22/12/2026 14.20.17 <span class="percent">[194 s ago]</span>'),
      "22/12/2026 14.20.17 [194 s ago]",
    );
  });

  it("joins PROBE_DC devices and HTTP sensors with priority (non-paused > HTTP Transaction > highest objid)", () => {
    const fetchedAt = "2026-12-22T07:00:00.000Z";
    const index = buildDomainSensorIndex(
      [
        { objid: 1, device: "BEEE", host: "https://beee.telkomuniversity.ac.id/", group: "CONTENT" },
        { objid: 2, device: "BEEE Dup", host: "beee.telkomuniversity.ac.id", group: "FAKULTAS" },
        { objid: 3, device: "BMS", host: "bms.telkomuniversity.ac.id", group: "CONTENT" },
      ],
      [
        // Paused HTTP Transaction should lose to active HTTP Transaction
        {
          objid: 9001,
          sensor: "HTTP Transaction Paused",
          type: "HTTP Transaction",
          status: "Paused",
          status_raw: 7,
          uptime: "50,0000%",
          downtime: "50,0000%",
          lastvalue: "100 msec",
          group: "FAKULTAS",
          device: "BEEE Dup",
          host: "",
          lastcheck: "1 m ago",
        },
        // Active HTTP Transaction should beat active plain HTTP
        {
          objid: 5001,
          sensor: "HTTP Transaction Active",
          type: "HTTP Transaction",
          status: "Up",
          status_raw: 3,
          uptime: "96,2204%",
          downtime: "3,7796%",
          lastvalue: "5.677 msec",
          group: "CONTENT",
          device: "BEEE",
          host: "",
          lastcheck: "20 s ago",
        },
        // Non-HTTP sensor must be ignored completely
        {
          objid: 9999,
          sensor: "SNMP System Uptime",
          type: "SNMP System Uptime",
          status: "Up",
          status_raw: 3,
          uptime: "100,0000%",
          downtime: "0,0000%",
          lastvalue: "99 d",
          group: "CONTENT",
          device: "BMS",
          host: "",
          lastcheck: "10 s ago",
        },
      ],
      fetchedAt,
    );

    const beee = index.get("beee.telkomuniversity.ac.id");
    assert.ok(beee);
    assert.equal(beee.sensor_id, 5001);
    assert.equal(beee.state, "up");
    assert.equal(beee.uptime_pct, 96.22);
    assert.equal(beee.downtime_pct, 3.78);
    assert.equal(beee.response_ms, 5677);
    assert.equal(beee.group, "CONTENT");

    // BMS only had SNMP System Uptime, never HTTP -> must NOT be in domain index
    assert.equal(index.get("bms.telkomuniversity.ac.id"), undefined);
  });

  it("marks unmonitored domains as Not in PRTG without inheriting host uptime, and /health stays agent-only", async () => {
    const repo = new InMemoryAgentRepository();
    await repo.recordTelemetry(
      { nodeId: "webhost-dc", certFingerprintSha256: "AA:77" },
      {
        schema_version: "1.0.0",
        collected_at: new Date().toISOString(),
        agent_version: "0.2.15",
        os_info: {
          hostname: "webhost-dc",
          distro: "AlmaLinux",
          version: "9.4",
          kernel: "5.14.0",
          arch: "x86_64",
          uptime_seconds: 5000,
        },
        domains: [
          {
            domain: "beee.example.test",
            docroot: "/home/beee.example.test/public_html",
            web_server: "lsws",
            runtime_version: "lsphp83",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/beee.example.test/vhconf.conf",
          },
          {
            domain: "unlisted.example.test",
            docroot: "/home/unlisted.example.test/public_html",
            web_server: "lsws",
            runtime_version: "lsphp83",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/unlisted.example.test/vhconf.conf",
          },
        ],
        os_packages: [],
        webroot_deltas: [],
        persistence: { cron_entries: [], systemd_units: [] },
        collector_warnings: [],
      },
    );

    const domainService = new PrtgDomainUptimeService({
      probeName: "PROBE_DC",
      cacheTtlMs: 60_000,
      client: {
        async listProbeDevices() {
          return [{ objid: 10, device: "BEEE", host: "https://beee.example.test", group: "CONTENT" }];
        },
        async listProbeSensors() {
          return [
            {
              objid: 202,
              sensor: "HTTP Transaction",
              type: "HTTP Transaction",
              status: "Down",
              status_raw: 5,
              uptime: "94,5000%",
              downtime: "5,5000%",
              lastvalue: "590 msec",
              group: "CONTENT",
              device: "BEEE",
              host: "",
              lastcheck: "15 s ago",
            },
          ];
        },
      },
    });

    const websitesRes = await handleListWebsites(repo, undefined, {
      prtgDomainUptimeProvider: domainService,
    });
    assert.equal(websitesRes.statusCode, 200);
    const body = websitesRes.body as {
      summary: { error: number };
      websites: Array<{
        domain: string;
        http_error: boolean;
        prtg_domain: { state: string; monitored: boolean; uptime_pct: number | null; response_ms: number | null };
      }>;
    };
    const beee = body.websites.find((w) => w.domain === "beee.example.test");
    const unlisted = body.websites.find((w) => w.domain === "unlisted.example.test");
    assert.equal(body.summary.error, 1);
    assert.equal(beee?.http_error, true);
    assert.equal(beee?.prtg_domain.state, "down");
    assert.equal(beee?.prtg_domain.uptime_pct, 94.5);
    assert.equal(beee?.prtg_domain.response_ms, 590);
    assert.equal(unlisted?.http_error, false);
    assert.equal(unlisted?.prtg_domain.state, "unmonitored");
    assert.equal(unlisted?.prtg_domain.monitored, false);
    assert.equal(unlisted?.prtg_domain.uptime_pct, null);

    // /health works purely from agent telemetry with zero PRTG dependency
    const healthRes = await handleGetHealth(repo);
    assert.equal(healthRes.statusCode, 200);
    assert.equal(JSON.stringify(healthRes.body).includes("prtg"), false);
  });
});
