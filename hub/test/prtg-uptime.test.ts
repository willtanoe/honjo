import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { beforeEach, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  handleGetWebsiteProbes,
  handleListWebsites,
  resetVisibilityCache,
} from "../src/api/admin/websites.ts";
import { InMemoryAgentRepository } from "../src/db/repository.ts";
import {
  extractCoreHostToken,
  normalizePrtgHostToken,
} from "../src/engine/prtg/catalog.ts";
import {
  parsePrtgPercentage,
  PrtgApiClient,
  sanitizePrtgError,
  type PrtgDeviceRow,
  type PrtgSensorDetails,
  type PrtgSensorRow,
} from "../src/engine/prtg/client.ts";
import {
  matchHostInCatalog,
  matchHostInPrtgDevices,
  parsePrtgHostMapEnv,
  PrtgUptimeService,
  resetDefaultPrtgUptimeService,
  selectPreferredUptimeSensor,
  type PrtgClientLike,
  type PrtgHostUptimeInfo,
} from "../src/engine/prtg/service.ts";

describe("PRTG host-matched website uptime", () => {
  beforeEach(() => {
    resetVisibilityCache();
    resetDefaultPrtgUptimeService();
  });

  it("parses PRTG percentage strings and redacts credentials from errors", () => {
    assert.equal(parsePrtgPercentage("100 %"), 100);
    assert.equal(parsePrtgPercentage("99,984 %"), 99.98);
    assert.equal(parsePrtgPercentage("98.5%"), 98.5);
    assert.equal(parsePrtgPercentage("0 %"), 0);
    assert.equal(parsePrtgPercentage("105%"), 100);
    assert.equal(parsePrtgPercentage("-"), null);
    assert.equal(parsePrtgPercentage(""), null);
    assert.equal(parsePrtgPercentage(null), null);

    const leaked =
      "GET https://netmon.telkomuniversity.ac.id/api/getsensordetails.json?id=18189&username=ops&passhash=99887766 failed";
    assert.equal(
      sanitizePrtgError(leaked),
      "GET https://netmon.telkomuniversity.ac.id/api/getsensordetails.json?id=18189&username=ops&passhash=***REDACTED*** failed",
    );
    const leakedPw = "error on ?username=ops&password=superSecret!123&id=1";
    assert.equal(
      sanitizePrtgError(leakedPw),
      "error on ?username=ops&password=***REDACTED***&id=1",
    );
  });

  it("uses passhash param for numeric secrets and password param for non-numeric secrets", async () => {
    const seenUrls: string[] = [];
    const numericClient = new PrtgApiClient({
      baseUrl: "https://netmon.telkomuniversity.ac.id/",
      username: "monitor",
      passhash: "1234567890",
      retryBaseDelayMs: 0,
      requestFn: async (url) => {
        seenUrls.push(url);
        return {
          statusCode: 200,
          body: JSON.stringify({
            sensordata: {
              name: "SNMP System Uptime",
              parentdevicename: "WEBHOST-FIT",
              statustext: "Up",
              uptime: "99,984 %",
              downtime: "0,016 %",
              lastvalue: "42 d 5 h",
            },
          }),
        };
      },
    });
    const details = await numericClient.getSensorDetails(18189);
    assert.equal(details.uptimePct, 99.98);
    assert.equal(details.downtimePct, 0.02);
    assert.equal(details.parentDeviceName, "WEBHOST-FIT");
    assert.equal(details.lastValue, "42 d 5 h");
    assert.match(seenUrls[0] ?? "", /passhash=1234567890/);
    assert.doesNotMatch(seenUrls[0] ?? "", /password=/);

    const passwordClient = new PrtgApiClient({
      baseUrl: "https://netmon.telkomuniversity.ac.id",
      username: "monitor",
      passhash: "MyS3cretPass",
      retryBaseDelayMs: 0,
      requestFn: async (url) => {
        seenUrls.push(url);
        return { statusCode: 200, body: JSON.stringify({ sensordata: { uptime: "100 %" } }) };
      },
    });
    await passwordClient.getSensorDetails(18199);
    assert.match(seenUrls[1] ?? "", /password=MyS3cretPass/);
  });

  it("retries retryable PRTG HTTP errors (502/503) and redacts secrets on final failure", async () => {
    let attempts = 0;
    const retryClient = new PrtgApiClient({
      baseUrl: "https://netmon.telkomuniversity.ac.id",
      username: "monitor",
      passhash: "55443322",
      maxRetries: 3,
      retryBaseDelayMs: 0,
      requestFn: async () => {
        attempts += 1;
        if (attempts < 3) {
          return { statusCode: 503, statusMessage: "Service Unavailable", body: "" };
        }
        return {
          statusCode: 200,
          body: JSON.stringify({ sensordata: { uptime: "100 %", statustext: "Up" } }),
        };
      },
    });
    const ok = await retryClient.getSensorDetails(18189);
    assert.equal(attempts, 3);
    assert.equal(ok.uptimePct, 100);

    const failingClient = new PrtgApiClient({
      baseUrl: "https://netmon.telkomuniversity.ac.id",
      username: "monitor",
      passhash: "secretpass99",
      maxRetries: 1,
      retryBaseDelayMs: 0,
      requestFn: async (url) => {
        throw new Error(`connect ECONNREFUSED ${url}`);
      },
    });
    await assert.rejects(
      () => failingClient.getSensorDetails(18189),
      (err: Error) => {
        assert.doesNotMatch(err.message, /secretpass99/);
        assert.match(err.message, /password=\*\*\*REDACTED\*\*\*/);
        return true;
      },
    );
  });

  it("matches webhosts to PRTG hosts via override, catalog name, alias, FQDN, IP, and dynamic table", () => {
    assert.equal(normalizePrtgHostToken("WEBHOST_FIT.telkomuniversity.ac.id"), "webhost-fit");
    assert.equal(extractCoreHostToken("webhost-chikara.telkomuniversity.ac.id"), "chikara");

    const overrides = parsePrtgHostMapEnv(
      JSON.stringify({ "webhost-custom": 77777, "webhost-fit": { sensor_id: 99999, prtg_host: "FIT-CUSTOM" } }),
    );
    const byOverride = matchHostInCatalog({ nodeId: "webhost-fit" }, overrides);
    assert.equal(byOverride?.sensorId, 99999);
    assert.equal(byOverride?.prtgHost, "FIT-CUSTOM");
    assert.equal(byOverride?.matchMethod, "override");

    const noOverrides = new Map();
    const byName = matchHostInCatalog({ nodeId: "webhost-chikara" }, noOverrides);
    assert.equal(byName?.sensorId, 18199);
    assert.equal(byName?.prtgHost, "Webhost-Chikara");
    assert.equal(byName?.matchMethod, "catalog_name");

    const byFqdn = matchHostInCatalog(
      { nodeId: "node-tanaka-01", hostname: "webhost-tanaka.telkomuniversity.ac.id" },
      noOverrides,
    );
    assert.equal(byFqdn?.sensorId, 18191);
    assert.equal(byFqdn?.prtgHost, "Webhost-Tanaka");

    const byAlias = matchHostInCatalog(
      { nodeId: "srv-01", assetName: "webhost-akademik" },
      noOverrides,
    );
    assert.equal(byAlias?.sensorId, 18173);
    assert.equal(byAlias?.prtgHost, "Santana-Hosting");
    assert.equal(byAlias?.matchMethod, "catalog_alias");

    const byIp = matchHostInCatalog(
      { nodeId: "srv-unknown-label", ipAddresses: ["10.252.244.26"] },
      noOverrides,
    );
    assert.equal(byIp?.sensorId, 18189);
    assert.equal(byIp?.prtgHost, "Webhost-FIT");
    assert.equal(byIp?.matchMethod, "catalog_ip");

    const unmapped = matchHostInCatalog(
      { nodeId: "webhost-brand-new", hostname: "brand-new", ipAddresses: ["10.99.99.99"] },
      noOverrides,
    );
    assert.equal(unmapped, null);

    const devices: PrtgDeviceRow[] = [
      { objid: 21001, device: "Webhost-NewHost", host: "10.252.244.88", group: "SHARE HOSTING" },
      { objid: 21002, device: "Other-Host", host: "10.252.244.89", group: "OTHER" },
    ];
    const dynIp = matchHostInPrtgDevices(
      { nodeId: "node-88", ipAddresses: ["10.252.244.88"] },
      devices,
    );
    assert.equal(dynIp?.deviceId, 21001);
    assert.equal(dynIp?.matchMethod, "prtg_ip");

    const dynName = matchHostInPrtgDevices(
      { nodeId: "webhost-newhost" },
      devices,
    );
    assert.equal(dynName?.deviceId, 21001);
    assert.equal(dynName?.matchMethod, "prtg_name");

    const sensors: PrtgSensorRow[] = [
      { objid: 1, sensor: "Ping", type: "ping", status: "Up", uptime: "99%", downtime: "1%", lastvalue: "1 ms" },
      { objid: 2, sensor: "SNMP System Uptime", type: "snmpuptime", status: "Up", uptime: "99,95%", downtime: "0,05%", lastvalue: "12 d" },
    ];
    assert.equal(selectPreferredUptimeSensor(sensors)?.objid, 2);
    assert.equal(selectPreferredUptimeSensor([sensors[0]!])?.objid, 1);
  });

  it("deduplicates PRTG lookups per webhost, caches by TTL, and maps websites to host uptime", async () => {
    const repo = new InMemoryAgentRepository();
    await repo.recordTelemetry(
      { nodeId: "webhost-fit", certFingerprintSha256: "FIT:01" },
      {
        schema_version: "1.0.0",
        collected_at: new Date().toISOString(),
        agent_version: "0.2.15",
        os_info: {
          hostname: "webhost-fit",
          distro: "AlmaLinux",
          version: "9.4",
          kernel: "5.14.0",
          arch: "x86_64",
          uptime_seconds: 86_400,
        },
        hardware_info: {
          brand: "Dell",
          model: "R640",
          serial_number: "SN-FIT",
          cpu_cores: 8,
          ram_total_mb: 16384,
          ip_addresses: ["10.252.244.26"],
          php_runtimes: ["lsphp83"],
        },
        domains: [
          {
            domain: "site1.fit.telkomuniversity.ac.id",
            docroot: "/home/site1/public_html",
            web_server: "lsws",
            runtime_version: "lsphp83",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/site1/vhconf.conf",
          },
          {
            domain: "site2.fit.telkomuniversity.ac.id",
            docroot: "/home/site2/public_html",
            web_server: "lsws",
            runtime_version: "lsphp83",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/site2/vhconf.conf",
          },
        ],
        os_packages: [],
        webroot_deltas: [],
        persistence: { cron_entries: [], systemd_units: [] },
        collector_warnings: [],
      },
    );
    await repo.recordTelemetry(
      { nodeId: "webhost-unmapped-lab", certFingerprintSha256: "UNM:01" },
      {
        schema_version: "1.0.0",
        collected_at: new Date().toISOString(),
        agent_version: "0.2.15",
        os_info: {
          hostname: "webhost-unmapped-lab",
          distro: "Ubuntu",
          version: "24.04",
          kernel: "6.8.0",
          arch: "x86_64",
          uptime_seconds: 3_600,
        },
        domains: [
          {
            domain: "lab.example.test",
            docroot: "/var/www/lab",
            web_server: "nginx",
            runtime_version: "php-fpm 8.2",
            vhost_config_path: "/etc/nginx/sites-enabled/lab.conf",
          },
        ],
        os_packages: [],
        webroot_deltas: [],
        persistence: { cron_entries: [], systemd_units: [] },
        collector_warnings: [],
      },
    );

    let sensorFetchCount = 0;
    const mockClient: PrtgClientLike = {
      async getSensorDetails(sensorId: number): Promise<PrtgSensorDetails> {
        sensorFetchCount += 1;
        assert.equal(sensorId, 18189);
        return {
          sensorId,
          name: "SNMP System Uptime",
          parentDeviceName: "WEBHOST-FIT",
          statusText: "Up",
          uptimeRaw: "99,984 %",
          uptimePct: 99.98,
          downtimeRaw: "0,016 %",
          downtimePct: 0.02,
          lastValue: "61 d 4 h",
          uptimeTime: "61 d",
          downtimeTime: "10 m",
        };
      },
      async listDevices(): Promise<PrtgDeviceRow[]> {
        return [];
      },
      async listDeviceSensors(): Promise<PrtgSensorRow[]> {
        return [];
      },
    };
    const prtgService = new PrtgUptimeService({
      client: mockClient,
      cacheTtlMs: 300_000,
    });

    const t0 = Date.parse("2026-12-22T02:00:00.000Z");
    const listRes = await handleListWebsites(repo, undefined, {
      now: () => t0,
      prtgUptimeProvider: prtgService,
      publicDnsLookup: async () => ({ address: "93.184.216.34", family: 4 }),
      internalDnsLookup: async () => ({ address: "10.252.244.26", family: 4 }),
      fetchFn: async () => ({ status: 200, headers: { get: () => null } }),
    });

    assert.equal(listRes.statusCode, 200);
    // Two websites share webhost-fit, so PRTG must only be queried once.
    assert.equal(sensorFetchCount, 1);

    const body = listRes.body as {
      prtg: { configured: boolean; mapped_hosts: number; unmapped_hosts: number; total_hosts: number };
      websites: Array<{
        domain: string;
        node_id: string;
        uptime_pct: number | null;
        uptime_source: string;
        prtg_uptime: PrtgHostUptimeInfo;
      }>;
    };
    assert.equal(body.prtg.configured, true);
    assert.equal(body.prtg.mapped_hosts, 1);
    assert.equal(body.prtg.unmapped_hosts, 1);
    assert.equal(body.prtg.total_hosts, 2);

    const fitSite1 = body.websites.find((w) => w.domain === "site1.fit.telkomuniversity.ac.id");
    const fitSite2 = body.websites.find((w) => w.domain === "site2.fit.telkomuniversity.ac.id");
    const unmappedSite = body.websites.find((w) => w.domain === "lab.example.test");

    assert.equal(fitSite1?.uptime_source, "prtg");
    assert.equal(fitSite1?.uptime_pct, 99.98);
    assert.equal(fitSite1?.prtg_uptime.status, "ok");
    assert.equal(fitSite1?.prtg_uptime.sensor_id, 18189);
    assert.equal(fitSite1?.prtg_uptime.prtg_host, "WEBHOST-FIT");
    assert.equal(fitSite1?.prtg_uptime.uptime_duration, "61 d 4 h");
    assert.equal(fitSite2?.uptime_pct, 99.98);
    assert.equal(fitSite2?.prtg_uptime.sensor_id, 18189);

    assert.equal(unmappedSite?.uptime_pct, null);
    assert.equal(unmappedSite?.prtg_uptime.status, "unmapped");
    assert.equal(unmappedSite?.prtg_uptime.mapped, false);

    // Calling probes endpoint hits warm host cache without extra PRTG call.
    const probeRes = await handleGetWebsiteProbes(
      repo,
      "site1.fit.telkomuniversity.ac.id",
      undefined,
      { now: () => t0 + 10_000, prtgUptimeProvider: prtgService },
    );
    assert.equal(probeRes.statusCode, 200);
    assert.equal(sensorFetchCount, 1);
    const probeBody = probeRes.body as {
      uptime_pct: number | null;
      prtg_uptime: PrtgHostUptimeInfo;
    };
    assert.equal(probeBody.uptime_pct, 99.98);
    assert.equal(probeBody.prtg_uptime.status, "ok");
    assert.equal(probeBody.prtg_uptime.sensor_id, 18189);

    // Refresh bypasses cache and re-fetches PRTG sensor.
    await handleListWebsites(repo, undefined, {
      refresh: true,
      now: () => t0 + 20_000,
      prtgUptimeProvider: prtgService,
      publicDnsLookup: async () => ({ address: "93.184.216.34", family: 4 }),
      internalDnsLookup: async () => ({ address: "10.252.244.26", family: 4 }),
      fetchFn: async () => ({ status: 200, headers: { get: () => null } }),
    });
    assert.equal(sensorFetchCount, 2);
  });

  it("keeps PRTG drawer DOM IDs aligned between index.ts and app.js", () => {
    const testDir = dirname(fileURLToPath(import.meta.url));
    const indexTs = readFileSync(resolve(testDir, "../src/web/index.ts"), "utf8");
    const appJs = readFileSync(resolve(testDir, "../src/web/app.js"), "utf8");

    for (const id of [
      "probe-drawer-prtg-status",
      "probe-drawer-uptime",
      "probe-drawer-prtg-downtime",
      "probe-drawer-prtg-response",
      "probe-drawer-prtg-sensor",
      "probe-drawer-prtg-group",
      "probe-drawer-prtg-lastcheck",
      "probe-drawer-dns-status",
    ]) {
      assert.ok(indexTs.includes(`id="${id}"`), `index.ts missing id="${id}"`);
      assert.ok(appJs.includes(`"${id}"`), `app.js missing selector "${id}"`);
    }
  });
});
