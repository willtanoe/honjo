import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { beforeEach, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  getConfiguredProbeDelayMs,
  handleGetWebsiteProbes,
  handleListWebsites,
  isLocalPlaceholderDomain,
  isPrivateIp,
  isValidHostname,
  probeWebsiteVisibility,
  resetVisibilityCache,
  runInternalOriginProbeCycle,
  runWebsiteProbeCycle,
} from "../src/api/admin/websites.ts";
import { InMemoryAgentRepository } from "../src/db/repository.ts";

describe("Website DNS & HTTP visibility probe", () => {
  beforeEach(() => {
    resetVisibilityCache();
  });

  it("classifies local placeholder domains and private IPs accurately", () => {
    assert.equal(isLocalPlaceholderDomain("localhost"), true);
    assert.equal(isLocalPlaceholderDomain("app.localdomain"), true);
    assert.equal(isLocalPlaceholderDomain("dev.local"), true);
    assert.equal(isLocalPlaceholderDomain("example.com"), false);

    assert.equal(isPrivateIp("10.252.244.42"), true);
    assert.equal(isPrivateIp("172.16.0.5"), true);
    assert.equal(isPrivateIp("172.32.0.5"), false);
    assert.equal(isPrivateIp("192.168.1.10"), true);
    assert.equal(isPrivateIp("100.64.0.1"), true);
    assert.equal(isPrivateIp("127.0.0.1"), true);
    assert.equal(isPrivateIp("169.254.169.254"), true);
    assert.equal(isPrivateIp("0.0.0.0"), true);
    assert.equal(isPrivateIp("198.18.0.1"), true);
    assert.equal(isPrivateIp("224.0.0.1"), true);
    assert.equal(isPrivateIp("240.0.0.1"), true);
    assert.equal(isPrivateIp("::1"), true);
    assert.equal(isPrivateIp("::"), true);
    assert.equal(isPrivateIp("fe80::1"), true);
    assert.equal(isPrivateIp("fc00::1"), true);
    assert.equal(isPrivateIp("::ffff:127.0.0.1"), true);
    assert.equal(isPrivateIp("::ffff:169.254.169.254"), true);
    assert.equal(isPrivateIp("::127.0.0.1"), true);
    assert.equal(isPrivateIp("::10.0.0.1"), true);
    assert.equal(isPrivateIp("192.0.2.1"), true);
    assert.equal(isPrivateIp("198.51.100.1"), true);
    assert.equal(isPrivateIp("203.0.113.10"), true);
    assert.equal(isPrivateIp("2001:db8::1"), true);
    assert.equal(isPrivateIp("93.184.216.34"), false);

    assert.equal(isValidHostname("example.com"), true);
    assert.equal(isValidHostname("sub.site-a.example.test"), true);
    assert.equal(isValidHostname("127.0.0.1"), false);
    assert.equal(isValidHostname("169.254.169.254"), false);
    assert.equal(isValidHostname("[::1]"), false);
    assert.equal(isValidHostname("user@example.com"), false);
    assert.equal(isValidHostname("example.com/path"), false);
    assert.equal(isValidHostname("example.com:8080"), false);
    assert.equal(isValidHostname("bad host.com"), false);
  });

  it("classifies public (200), redirect (301), public_auth (403), internal (10.x), unpointed, and error", async () => {
    const mockDns = async (domain: string) => {
      if (domain === "nx.example.test") {
        const err = new Error("getaddrinfo ENOTFOUND") as Error & { code?: string };
        err.code = "ENOTFOUND";
        throw err;
      }
      if (domain === "int.example.test") {
        return { address: "10.20.30.40", family: 4 };
      }
      return { address: "93.184.216.34", family: 4 };
    };
    const mockFetch = async (url: string) => {
      if (url.includes("pub.example.test")) {
        return { status: 200, headers: { get: () => null } };
      }
      if (url.includes("redir.example.test")) {
        return {
          status: 301,
          headers: { get: (name: string) => (name === "location" ? "https://www.example.test/" : null) },
        };
      }
      if (url.includes("auth.example.test")) {
        return { status: 403, headers: { get: () => null } };
      }
      if (url.includes("int.example.test")) {
        return { status: 200, headers: { get: () => null } };
      }
      if (url.includes("err502.example.test")) {
        return { status: 502, headers: { get: () => null } };
      }
      if (url.includes("timeout.example.test")) {
        const err = new Error("timed out");
        err.name = "TimeoutError";
        throw err;
      }
      return { status: 200, headers: { get: () => null } };
    };

    const pub = await probeWebsiteVisibility("pub.example.test", true, {
      dnsLookup: mockDns,
      fetchFn: mockFetch,
    });
    assert.equal(pub.visibility, "public");
    assert.equal(pub.http_status, 200);
    assert.equal(pub.resolved_ip, "93.184.216.34");

    const redir = await probeWebsiteVisibility("redir.example.test", true, {
      dnsLookup: mockDns,
      fetchFn: mockFetch,
    });
    assert.equal(redir.visibility, "public");
    assert.equal(redir.http_status, 301);
    assert.equal(redir.redirect_to, "https://www.example.test/");

    const auth = await probeWebsiteVisibility("auth.example.test", true, {
      dnsLookup: mockDns,
      fetchFn: mockFetch,
    });
    assert.equal(auth.visibility, "public_auth");
    assert.equal(auth.http_status, 403);

    const internal = await probeWebsiteVisibility("int.example.test", true, {
      dnsLookup: mockDns,
      fetchFn: async () => {
        throw new Error("SSRF guard: must not issue HTTP probe for private IP");
      },
    });
    assert.equal(internal.visibility, "internal");
    assert.equal(internal.resolved_ip, "10.20.30.40");
    assert.equal(internal.http_status, null);

    const metadataIp = await probeWebsiteVisibility("meta.example.test", false, {
      dnsLookup: async () => ({ address: "169.254.169.254", family: 4 }),
      fetchFn: async () => {
        throw new Error("SSRF guard: must not probe cloud metadata IP");
      },
    });
    assert.equal(metadataIp.visibility, "internal");
    assert.equal(metadataIp.resolved_ip, "169.254.169.254");
    assert.equal(metadataIp.http_status, null);

    const invalidHost = await probeWebsiteVisibility("user@127.0.0.1:8080/x", false, {
      dnsLookup: async () => {
        throw new Error("must not call DNS for invalid hostname");
      },
      fetchFn: async () => {
        throw new Error("must not call HTTP for invalid hostname");
      },
    });
    assert.equal(invalidHost.visibility, "error");
    assert.match(invalidHost.visibility_reason, /Invalid hostname/i);

    const nx = await probeWebsiteVisibility("nx.example.test", true, {
      dnsLookup: mockDns,
      fetchFn: mockFetch,
    });
    assert.equal(nx.visibility, "unpointed");
    assert.equal(nx.resolved_ip, null);
    assert.match(nx.visibility_reason, /No DNS record/i);

    const local = await probeWebsiteVisibility("localhost.localdomain", false, {
      dnsLookup: async () => {
        throw new Error("should not call DNS for localhost.localdomain");
      },
      fetchFn: mockFetch,
    });
    assert.equal(local.visibility, "unpointed");
    assert.match(local.visibility_reason, /Local placeholder/i);

    const err502 = await probeWebsiteVisibility("err502.example.test", true, {
      dnsLookup: mockDns,
      fetchFn: mockFetch,
    });
    assert.equal(err502.visibility, "public");
    assert.equal(err502.http_status, 502);

    const timedOut = await probeWebsiteVisibility("timeout.example.test", true, {
      dnsLookup: mockDns,
      fetchFn: mockFetch,
    });
    assert.equal(timedOut.visibility, "public");
    assert.equal(timedOut.http_status, null);
    assert.match(timedOut.visibility_reason, /timed out/i);
  });

  it("caches probe results for 10 minutes and bypasses cache on refresh=true", async () => {
    const repo = new InMemoryAgentRepository();
    await repo.recordTelemetry(
      { nodeId: "webhost-1", certFingerprintSha256: "AA:11" },
      {
        schema_version: "1.0.0",
        collected_at: new Date().toISOString(),
        agent_version: "0.2.10",
        os_info: {
          hostname: "webhost-1",
          distro: "AlmaLinux",
          version: "9.4",
          kernel: "5.14.0",
          arch: "x86_64",
          uptime_seconds: 100,
        },
        domains: [
          {
            domain: "cached.example.test",
            docroot: "/home/cached.example.test/public_html",
            web_server: "lsws",
            runtime_version: "lsphp83",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/cached.example.test/vhconf.conf",
          },
        ],
        os_packages: [],
        webroot_deltas: [],
        persistence: { cron_entries: [], systemd_units: [] },
        collector_warnings: [],
      },
    );

    let dnsCalls = 0;
    const opts = {
      dnsLookup: async () => {
        dnsCalls += 1;
        return { address: "93.184.216.34", family: 4 };
      },
      fetchFn: async () => ({ status: 200, headers: { get: () => null } }),
    };

    const first = await handleListWebsites(repo, undefined, opts);
    assert.equal(first.statusCode, 200);
    assert.equal(dnsCalls, 1);

    const second = await handleListWebsites(repo, undefined, opts);
    assert.equal(second.statusCode, 200);
    assert.equal(dnsCalls, 1);

    const refreshed = await handleListWebsites(repo, undefined, { ...opts, refresh: true });
    assert.equal(refreshed.statusCode, 200);
    assert.equal(dnsCalls, 2);
  });

  it("never filters admin/operator by allowedDomains and isolates per-domain probe failures", async () => {
    const repo = new InMemoryAgentRepository();
    await repo.recordTelemetry(
      { nodeId: "webhost-1", certFingerprintSha256: "AA:11" },
      {
        schema_version: "1.0.0",
        collected_at: new Date().toISOString(),
        agent_version: "0.2.12",
        os_info: {
          hostname: "webhost-1",
          distro: "AlmaLinux",
          version: "9.4",
          kernel: "5.14.0",
          arch: "x86_64",
          uptime_seconds: 100,
        },
        domains: [
          {
            domain: "good.example.test",
            docroot: "/home/good.example.test/public_html",
            web_server: "lsws",
            runtime_version: "lsphp83",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/good.example.test/vhconf.conf",
          },
          {
            domain: "boom.example.test",
            docroot: "/home/boom.example.test/public_html",
            web_server: "lsws",
            runtime_version: "lsphp82",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/boom.example.test/vhconf.conf",
          },
        ],
        os_packages: [],
        webroot_deltas: [],
        persistence: { cron_entries: [], systemd_units: [] },
        collector_warnings: [],
      },
    );

    const adminIdentity = {
      adminId: "admin-1",
      userId: "admin-1",
      username: "admin",
      role: "admin" as const,
      allAccess: false,
      allowedNodeIds: [],
      allowedDomains: [],
      authMethod: "session" as const,
    };

    const res = await handleListWebsites(repo, adminIdentity, {
      dnsLookup: async (domain) => {
        if (domain === "boom.example.test") {
          throw new Error("unexpected DNS crash");
        }
        return { address: "93.184.216.34", family: 4 };
      },
      fetchFn: async () => ({ status: 200, headers: { get: () => null } }),
    });

    assert.equal(res.statusCode, 200);
    const body = res.body as {
      websites: { domain: string; visibility: string }[];
    };
    assert.equal(body.websites.length, 2);
    const good = body.websites.find((w) => w.domain === "good.example.test");
    const boom = body.websites.find((w) => w.domain === "boom.example.test");
    assert.equal(good?.visibility, "public");
    assert.equal(boom?.visibility, "unpointed");
  });

  it("filters scoped operator by allowedDomains in handleListWebsites", async () => {
    const repo = new InMemoryAgentRepository();
    await repo.recordTelemetry(
      { nodeId: "webhost-op", certFingerprintSha256: "BB:22" },
      {
        schema_version: "1.0.0",
        collected_at: new Date().toISOString(),
        agent_version: "0.2.12",
        os_info: {
          hostname: "webhost-op",
          distro: "AlmaLinux",
          version: "9.4",
          kernel: "5.14.0",
          arch: "x86_64",
          uptime_seconds: 100,
        },
        domains: [
          {
            domain: "allowed.example.test",
            docroot: "/home/allowed.example.test/public_html",
            web_server: "lsws",
            runtime_version: "lsphp83",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/allowed.example.test/vhconf.conf",
          },
          {
            domain: "secret.example.test",
            docroot: "/home/secret.example.test/public_html",
            web_server: "lsws",
            runtime_version: "lsphp83",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/secret.example.test/vhconf.conf",
          },
        ],
        os_packages: [],
        webroot_deltas: [],
        persistence: { cron_entries: [], systemd_units: [] },
        collector_warnings: [],
      },
    );

    const opRes = await handleListWebsites(
      repo,
      {
        adminId: "op-1",
        userId: "op-1",
        username: "op-1",
        role: "operator",
        allAccess: false,
        allowedNodeIds: [],
        allowedDomains: ["allowed.example.test"],
        authMethod: "session",
      },
      {
        dnsLookup: async () => ({ address: "93.184.216.34", family: 4 }),
        fetchFn: async () => ({ status: 200, headers: { get: () => null } }),
      },
    );
    assert.equal(opRes.statusCode, 200);
    const body = opRes.body as { websites: { domain: string }[] };
    assert.deepEqual(
      body.websites.map((w) => w.domain),
      ["allowed.example.test"],
    );
  });

  it("classifies split-horizon DNS as public and internal-only DNS as internal", async () => {
    const split = await probeWebsiteVisibility("portal.example.test", true, {
      refresh: true,
      publicDnsLookup: async () => ({ address: "93.184.216.34", family: 4 }),
      internalDnsLookup: async () => ({ address: "10.252.244.10", family: 4 }),
      fetchFn: async () => ({ status: 200, headers: { get: () => null } }),
    });
    assert.equal(split.visibility, "public");
    assert.equal(split.public_ip, "93.184.216.34");
    assert.equal(split.internal_ip, "10.252.244.10");
    assert.equal(split.resolved_ip, "93.184.216.34");

    const internalOnly = await probeWebsiteVisibility("intranet.example.test", false, {
      refresh: true,
      publicDnsLookup: async () => {
        const err = new Error("ENOTFOUND") as Error & { code?: string };
        err.code = "ENOTFOUND";
        throw err;
      },
      internalDnsLookup: async () => ({ address: "10.252.244.20", family: 4 }),
      fetchFn: async () => {
        throw new Error("should not HTTP probe internal-only domain");
      },
    });
    assert.equal(internalOnly.visibility, "internal");
    assert.equal(internalOnly.public_ip, null);
    assert.equal(internalOnly.internal_ip, "10.252.244.20");
    assert.equal(internalOnly.http_status, null);
  });

  it("records timestamped uptime history and allows content role to read probes", async () => {
    const repo = new InMemoryAgentRepository();
    await repo.recordTelemetry(
      { nodeId: "webhost-probe", certFingerprintSha256: "AA:99" },
      {
        schema_version: "1.0.0",
        collected_at: new Date().toISOString(),
        agent_version: "0.2.15",
        os_info: {
          hostname: "webhost-probe",
          distro: "AlmaLinux",
          version: "9.4",
          kernel: "5.14.0",
          arch: "x86_64",
          uptime_seconds: 100,
        },
        domains: [
          {
            domain: "uptime.example.test",
            docroot: "/home/uptime.example.test/public_html",
            web_server: "lsws",
            runtime_version: "lsphp83",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/uptime.example.test/vhconf.conf",
          },
        ],
        os_packages: [],
        webroot_deltas: [],
        persistence: { cron_entries: [], systemd_units: [] },
        collector_warnings: [],
      },
    );

    const t1 = Date.parse("2026-12-22T01:00:00.000Z");
    const t2 = Date.parse("2026-12-22T01:01:00.000Z");
    await runWebsiteProbeCycle(repo, {
      now: () => t1,
      publicDnsLookup: async () => ({ address: "93.184.216.34", family: 4 }),
      internalDnsLookup: async () => ({ address: "10.252.244.30", family: 4 }),
      fetchFn: async () => ({ status: 200, headers: { get: () => null } }),
    });
    await runWebsiteProbeCycle(repo, {
      now: () => t2,
      publicDnsLookup: async () => ({ address: "93.184.216.34", family: 4 }),
      internalDnsLookup: async () => ({ address: "10.252.244.30", family: 4 }),
      fetchFn: async () => ({ status: 502, headers: { get: () => null } }),
    });

    const contentIdentity = {
      adminId: "content-1",
      userId: "content-1",
      username: "content-1",
      role: "content" as const,
      allAccess: true,
      allowedNodeIds: [],
      allowedDomains: [],
      authMethod: "session" as const,
    };

    const probeRes = await handleGetWebsiteProbes(repo, "uptime.example.test", contentIdentity);
    assert.equal(probeRes.statusCode, 200);
    const body = probeRes.body as {
      domain: string;
      docroot: string;
      dns_status: string;
      public_ip: string | null;
      internal_ip: string | null;
      uptime_source: string;
      logs?: unknown;
      last_checked_at?: unknown;
      status_since?: unknown;
      last_down_at?: unknown;
    };
    assert.equal(body.domain, "uptime.example.test");
    assert.equal(body.docroot, "/home/uptime.example.test/public_html");
    assert.equal(body.dns_status, "public");
    assert.equal(body.public_ip, "93.184.216.34");
    assert.equal(body.internal_ip, "10.252.244.30");
    assert.equal(body.uptime_source, "origin");
    assert.equal(body.logs, undefined);
    assert.equal(body.last_checked_at, "2026-12-22T01:01:00.000Z");
  });

  it("treats NXDOMAIN and external DNS timeout as unpointed/fallback instead of error", async () => {
    const extTimeoutBoth = await probeWebsiteVisibility("timeout-dns.example.test", true, {
      refresh: true,
      allowInternalProbe: true,
      publicDnsLookup: async () => {
        const err = new Error("queryA ETIMEOUT") as Error & { code?: string };
        err.code = "ETIMEOUT";
        throw err;
      },
      internalDnsLookup: async () => {
        const err = new Error("getaddrinfo ENOTFOUND") as Error & { code?: string };
        err.code = "ENOTFOUND";
        throw err;
      },
      fetchFn: async () => {
        throw new Error("should not HTTP probe unpointed domain");
      },
    });
    assert.equal(extTimeoutBoth.visibility, "unpointed");
    assert.equal(extTimeoutBoth.http_status, null);

    const extTimeoutFallbackInternal = await probeWebsiteVisibility("campus.example.test", true, {
      refresh: true,
      allowInternalProbe: true,
      publicDnsLookup: async () => {
        const err = new Error("DoH unreachable") as Error & { code?: string };
        err.code = "ETIMEOUT";
        throw err;
      },
      internalDnsLookup: async () => ({ address: "10.252.244.50", family: 4 }),
      fetchFn: async () => ({ status: 200, headers: { get: () => null } }),
    });
    assert.equal(extTimeoutFallbackInternal.visibility, "internal");
    assert.equal(extTimeoutFallbackInternal.internal_ip, "10.252.244.50");
    assert.equal(extTimeoutFallbackInternal.http_status, 200);
  });

  it("probes RFC1918 internal domains in cycle, blocks metadata IPs, and skips unpointed", async () => {
    const repo = new InMemoryAgentRepository();
    await repo.recordTelemetry(
      { nodeId: "webhost-int", certFingerprintSha256: "AA:55" },
      {
        schema_version: "1.0.0",
        collected_at: new Date().toISOString(),
        agent_version: "0.2.15",
        os_info: {
          hostname: "webhost-int",
          distro: "AlmaLinux",
          version: "9.4",
          kernel: "5.14.0",
          arch: "x86_64",
          uptime_seconds: 100,
        },
        domains: [
          {
            domain: "intranet-live.example.test",
            docroot: "/home/intranet-live.example.test/public_html",
            web_server: "lsws",
            runtime_version: "lsphp83",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/intranet-live.example.test/vhconf.conf",
          },
          {
            domain: "dead-alias.example.test",
            docroot: "/home/dead-alias.example.test/public_html",
            web_server: "lsws",
            runtime_version: "lsphp83",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/dead-alias.example.test/vhconf.conf",
          },
        ],
        os_packages: [],
        webroot_deltas: [],
        persistence: { cron_entries: [], systemd_units: [] },
        collector_warnings: [],
      },
    );

    const summary = await runWebsiteProbeCycle(repo, {
      delayMs: 0,
      publicDnsLookup: async () => {
        const err = new Error("NXDOMAIN") as Error & { code?: string };
        err.code = "NXDOMAIN";
        throw err;
      },
      internalDnsLookup: async (domain) => {
        if (domain === "intranet-live.example.test") {
          return { address: "10.252.244.77", family: 4 };
        }
        const err = new Error("ENOTFOUND") as Error & { code?: string };
        err.code = "ENOTFOUND";
        throw err;
      },
      fetchFn: async () => ({ status: 200, headers: { get: () => null } }),
    });

    assert.equal(summary.probed, 2);
    assert.equal(summary.recorded, 1);

    const statsMap = await repo.getWebsiteProbeStatsMap();
    assert.equal(statsMap.get("intranet-live.example.test")?.isUp, true);
    assert.equal(statsMap.get("intranet-live.example.test")?.lastStatusCode, 200);
    assert.equal(statsMap.get("dead-alias.example.test"), undefined);

    const metaBlocked = await probeWebsiteVisibility("meta-guard.example.test", false, {
      refresh: true,
      allowInternalProbe: true,
      publicDnsLookup: async () => {
        const err = new Error("NXDOMAIN") as Error & { code?: string };
        err.code = "NXDOMAIN";
        throw err;
      },
      internalDnsLookup: async () => ({ address: "169.254.169.254", family: 4 }),
      fetchFn: async () => {
        throw new Error("SSRF guard: must never probe metadata IP even when allowInternalProbe=true");
      },
    });
    assert.equal(metaBlocked.visibility, "internal");
    assert.equal(metaBlocked.http_status, null);
  });

  it("uses HEAD by default with browser headers, falls back to GET on 405, and reads HONJO_SITE_PROBE_DELAY_MS", async () => {
    const calls: Array<{ method: string | undefined; headers: Record<string, string> | undefined }> = [];
    const res = await probeWebsiteVisibility("single-head.example.test", true, {
      refresh: true,
      publicDnsLookup: async () => ({ address: "104.21.10.20", family: 4 }),
      internalDnsLookup: async () => ({ address: "104.21.10.20", family: 4 }),
      fetchFn: async (_url, init) => {
        calls.push({
          method: init.method,
          headers: init.headers as Record<string, string> | undefined,
        });
        return { status: 200, headers: { get: () => null } };
      },
    });
    assert.equal(calls.length, 1);
    assert.equal(calls[0]?.method, "HEAD");
    assert.match(calls[0]?.headers?.["User-Agent"] ?? "", /Chrome\/131/);
    assert.equal(res.visibility, "public");
    assert.equal(res.http_status, 200);
    assert.equal(typeof res.latency_ms, "number");

    const fallbackMethods: Array<string | undefined> = [];
    const fallbackRes = await probeWebsiteVisibility("head-405.example.test", true, {
      refresh: true,
      publicDnsLookup: async () => ({ address: "104.21.10.21", family: 4 }),
      internalDnsLookup: async () => ({ address: "104.21.10.21", family: 4 }),
      fetchFn: async (_url, init) => {
        fallbackMethods.push(init.method);
        if (init.method === "HEAD") {
          return { status: 405, headers: { get: () => null } };
        }
        return { status: 200, headers: { get: () => null } };
      },
    });
    assert.deepEqual(fallbackMethods, ["HEAD", "GET"]);
    assert.equal(fallbackRes.visibility, "public");
    assert.equal(fallbackRes.http_status, 200);

    assert.equal(getConfiguredProbeDelayMs(""), 10_000);
    assert.equal(getConfiguredProbeDelayMs("0"), 0);
    assert.equal(getConfiguredProbeDelayMs("15000"), 15_000);
    assert.equal(getConfiguredProbeDelayMs("60000"), 60_000);
    assert.equal(getConfiguredProbeDelayMs("60001"), 10_000);
    assert.equal(getConfiguredProbeDelayMs("invalid"), 10_000);
  });

  it("returns 200 with full domain list when DNS cache is cold and WebsiteProbeStats fails", async () => {
    const repo = new InMemoryAgentRepository();
    await repo.recordTelemetry(
      { nodeId: "webhost-cold", certFingerprintSha256: "CC:33" },
      {
        schema_version: "1.0.0",
        collected_at: new Date().toISOString(),
        agent_version: "0.2.15",
        os_info: {
          hostname: "webhost-cold",
          distro: "AlmaLinux",
          version: "9.4",
          kernel: "5.14.0",
          arch: "x86_64",
          uptime_seconds: 100,
        },
        domains: [
          {
            domain: "cold-a.example.test",
            docroot: "/home/cold-a.example.test/public_html",
            web_server: "lsws",
            runtime_version: "lsphp83",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/cold-a.example.test/vhconf.conf",
          },
          {
            domain: "cold-b.example.test",
            docroot: "/home/cold-b.example.test/public_html",
            web_server: "lsws",
            runtime_version: "lsphp82",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/cold-b.example.test/vhconf.conf",
          },
        ],
        os_packages: [],
        webroot_deltas: [],
        persistence: { cron_entries: [], systemd_units: [] },
        collector_warnings: [],
      },
    );

    const origStatsFn = repo.getWebsiteProbeStatsMap.bind(repo);
    repo.getWebsiteProbeStatsMap = async () => {
      throw new Error('relation "website_probe_stats" does not exist');
    };
    try {
      const res = await handleListWebsites(repo, undefined, {});
      assert.equal(res.statusCode, 200);
      const body = res.body as {
        summary: { total: number };
        websites: Array<{ domain: string; visibility: string }>;
      };
      assert.equal(body.summary.total, 2);
      assert.deepEqual(
        body.websites.map((w) => w.domain),
        ["cold-a.example.test", "cold-b.example.test"],
      );
      assert.equal(body.websites[0]?.visibility, "unpointed");
    } finally {
      repo.getWebsiteProbeStatsMap = origStatsFn;
    }
  });

  it("keeps Overview and Website DOM IDs aligned and uses apiCall with finally cleanup", () => {
    const testDir = dirname(fileURLToPath(import.meta.url));
    const indexTs = readFileSync(resolve(testDir, "../src/web/index.ts"), "utf8");
    const appJs = readFileSync(resolve(testDir, "../src/web/app.js"), "utf8");

    for (const id of [
      "view-overview",
      "overview-kpi-grid",
      "overview-attention-list",
      "overview-attention-count",
      "overview-fleet-list",
      "overview-fleet-count",
      "overview-updated-at",
      "view-website",
      "website-tbody",
      "website-probe-drawer",
      "probe-drawer-docroot",
      "probe-drawer-public-ip",
      "probe-drawer-internal-ip",
    ]) {
      assert.ok(indexTs.includes(`id="${id}"`), `index.ts missing id="${id}"`);
      assert.ok(appJs.includes(`"${id}"`), `app.js missing selector "${id}"`);
    }

    assert.equal(/\bawait\s+api\s*\(/.test(appJs), false, "app.js must use apiCall(), not api()");
    assert.ok(appJs.includes('viewEl.classList.remove("is-loading")'));
  });

  it("ignores legacy HTTP 520 probe errors when PRTG reports host Up and removes errBadge", async () => {
    const repo = new InMemoryAgentRepository();
    await repo.recordTelemetry(
      { nodeId: "webhost-dns", certFingerprintSha256: "DD:44" },
      {
        schema_version: "1.0.0",
        collected_at: new Date().toISOString(),
        agent_version: "0.2.15",
        os_info: {
          hostname: "webhost-dns",
          distro: "AlmaLinux",
          version: "9.4",
          kernel: "5.14.0",
          arch: "x86_64",
          uptime_seconds: 100,
        },
        domains: [
          {
            domain: "down-pub.example.test",
            docroot: "/home/down-pub.example.test/public_html",
            web_server: "lsws",
            runtime_version: "lsphp83",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/down-pub.example.test/vhconf.conf",
          },
        ],
        os_packages: [],
        webroot_deltas: [],
        persistence: { cron_entries: [], systemd_units: [] },
        collector_warnings: [],
      },
    );

    const res = await handleListWebsites(repo, undefined, {
      publicDnsLookup: async () => ({ address: "93.184.216.34", family: 4 }),
      internalDnsLookup: async () => ({ address: "10.252.244.10", family: 4 }),
      fetchFn: async () => ({ status: 520, headers: { get: () => null } }),
      prtgUptimeProvider: {
        isConfigured: true,
        async getHostUptimeMap() {
          return new Map([
            [
              "webhost-dns",
              {
                source: "prtg" as const,
                configured: true,
                status: "ok" as const,
                mapped: true,
                prtg_host: "WEBHOST-DNS",
                sensor_id: 1001,
                sensor_name: "System Uptime",
                sensor_status: "Up",
                uptime_pct: 99.98,
                uptime_raw: "99.98%",
                downtime_pct: 0.02,
                downtime_raw: "0.02%",
                uptime_duration: "45 d 2 h",
                match_method: "catalog_name",
                fetched_at: new Date().toISOString(),
                error: null,
              },
            ],
          ]);
        },
      },
    });
    assert.equal(res.statusCode, 200);
    const body = res.body as {
      summary: { public: number; error: number; internal: number };
      websites: Array<{ visibility: string; http_error: boolean }>;
    };
    assert.equal(body.summary.public, 1);
    assert.equal(body.summary.error, 0);
    assert.equal(body.summary.internal, 0);
    assert.equal(body.websites[0]?.visibility, "public");
    assert.equal(body.websites[0]?.http_error, false);

    const testDir = dirname(fileURLToPath(import.meta.url));
    const indexTs = readFileSync(resolve(testDir, "../src/web/index.ts"), "utf8");
    const appJs = readFileSync(resolve(testDir, "../src/web/app.js"), "utf8");
    assert.equal(appJs.includes("errBadge.textContent"), false);
    assert.equal(indexTs.includes("DNS &amp; HTTP Probe"), false);
    assert.equal(indexTs.includes("Recent HTTP Checks"), false);
    assert.equal(appJs.includes("DNS & HTTP Probe"), false);
    assert.equal(appJs.includes("probe-drawer-history-tbody"), false);
  });

  it("probes non-PRTG domains via internal_ip only and skips unpointed without counting as Error", async () => {
    const repo = new InMemoryAgentRepository();
    await repo.recordTelemetry(
      { nodeId: "webhost-hybrid", certFingerprintSha256: "EE:88" },
      {
        schema_version: "1.0.0",
        collected_at: new Date().toISOString(),
        agent_version: "0.2.15",
        os_info: {
          hostname: "webhost-hybrid",
          distro: "AlmaLinux",
          version: "9.4",
          kernel: "5.14.0",
          arch: "x86_64",
          uptime_seconds: 100,
        },
        domains: [
          {
            domain: "origin-site.example.test",
            docroot: "/home/origin-site.example.test/public_html",
            web_server: "lsws",
            runtime_version: "lsphp83",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/origin-site.example.test/vhconf.conf",
          },
          {
            domain: "unpointed-site.example.test",
            docroot: "/home/unpointed-site.example.test/public_html",
            web_server: "lsws",
            runtime_version: "lsphp83",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/unpointed-site.example.test/vhconf.conf",
          },
        ],
        os_packages: [],
        webroot_deltas: [],
        persistence: { cron_entries: [], systemd_units: [] },
        collector_warnings: [],
      },
    );

    // Seed DNS stats for origin-site (public + internal IP), none for unpointed-site
    await repo.recordWebsiteProbe({
      domain: "origin-site.example.test",
      isUp: true,
      statusCode: 200,
      latencyMs: 12,
      errorMessage: null,
      publicIp: "104.21.10.20",
      internalIp: "10.252.244.55",
    });

    const probedUrls: string[] = [];
    const summary = await runInternalOriginProbeCycle(repo, {
      delayMs: 0,
      fetchFn: async (url) => {
        probedUrls.push(url);
        return { status: 301, headers: { get: () => "https://origin-site.example.test/" } };
      },
    });
    assert.equal(summary.checked, 1);
    assert.equal(summary.recorded, 1);
    assert.equal(probedUrls.length, 3);
    assert.equal(probedUrls[0], "https://origin-site.example.test/");
    assert.equal(probedUrls[1], "https://origin-site.example.test/");
    assert.equal(probedUrls[2], "https://origin-site.example.test/");

    const listRes = await handleListWebsites(repo, undefined, {});
    const body = listRes.body as {
      summary: { error: number };
      websites: Array<{ domain: string; uptime_source: string; http_error: boolean }>;
    };
    const originEntry = body.websites.find((w) => w.domain === "origin-site.example.test");
    const unpointedEntry = body.websites.find((w) => w.domain === "unpointed-site.example.test");
    assert.equal(body.summary.error, 0);
    assert.equal(originEntry?.uptime_source, "origin");
    assert.equal(originEntry?.http_error, false);
    assert.equal(unpointedEntry?.uptime_source, "unpointed");
    assert.equal(unpointedEntry?.http_error, false);
  });

  it("resolves cold-table non-PRTG domains via Dual-DNS and runs Origin Check for internal and public_auth", async () => {
    const repo = new InMemoryAgentRepository();
    await repo.recordTelemetry(
      { nodeId: "webhost-cold-dns", certFingerprintSha256: "FF:11" },
      {
        schema_version: "1.0.0",
        collected_at: new Date().toISOString(),
        agent_version: "0.2.15",
        os_info: {
          hostname: "webhost-cold-dns",
          distro: "AlmaLinux",
          version: "9.4",
          kernel: "5.14.0",
          arch: "x86_64",
          uptime_seconds: 100,
        },
        domains: [
          {
            domain: "docmm.example.test",
            docroot: "/home/docmm.example.test/public_html",
            web_server: "lsws",
            runtime_version: "lsphp83",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/docmm.example.test/vhconf.conf",
          },
          {
            domain: "sso-app.example.test",
            docroot: "/home/sso-app.example.test/public_html",
            web_server: "lsws",
            runtime_version: "lsphp83",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/sso-app.example.test/vhconf.conf",
          },
          {
            domain: "ghost.example.test",
            docroot: "/home/ghost.example.test/public_html",
            web_server: "lsws",
            runtime_version: "lsphp83",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/ghost.example.test/vhconf.conf",
          },
        ],
        os_packages: [],
        webroot_deltas: [],
        persistence: { cron_entries: [], systemd_units: [] },
        collector_warnings: [],
      },
    );

    const summary = await runInternalOriginProbeCycle(repo, {
      delayMs: 0,
      publicDnsLookup: async (domain) => {
        if (domain === "sso-app.example.test") {
          return { address: "104.21.10.30", family: 4 };
        }
        const err = new Error("ETIMEOUT") as Error & { code?: string };
        err.code = "ETIMEOUT";
        throw err;
      },
      internalDnsLookup: async (domain) => {
        if (domain === "docmm.example.test") {
          return { address: "10.252.253.22", family: 4 };
        }
        if (domain === "sso-app.example.test") {
          return { address: "10.252.253.23", family: 4 };
        }
        const err = new Error("ENOTFOUND") as Error & { code?: string };
        err.code = "ENOTFOUND";
        throw err;
      },
      fetchFn: async (url) => {
        if (url.includes("sso-app.example.test")) {
          return { status: 403, headers: { get: () => null } };
        }
        return { status: 200, headers: { get: () => null } };
      },
    });
    assert.equal(summary.checked, 2);
    assert.equal(summary.recorded, 2);

    const listRes = await handleListWebsites(repo, undefined, {});
    const body = listRes.body as {
      websites: Array<{
        domain: string;
        visibility: string;
        internal_ip: string | null;
        public_ip: string | null;
        uptime_source: string;
        http_error: boolean;
      }>;
    };
    const docmm = body.websites.find((w) => w.domain === "docmm.example.test");
    const ssoApp = body.websites.find((w) => w.domain === "sso-app.example.test");
    const ghost = body.websites.find((w) => w.domain === "ghost.example.test");

    assert.equal(docmm?.visibility, "internal");
    assert.equal(docmm?.internal_ip, "10.252.253.22");
    assert.equal(docmm?.uptime_source, "origin");
    assert.equal(docmm?.http_error, false);

    assert.equal(ssoApp?.visibility, "public_auth");
    assert.equal(ssoApp?.public_ip, "104.21.10.30");
    assert.equal(ssoApp?.internal_ip, "10.252.253.23");
    assert.equal(ssoApp?.uptime_source, "origin");
    assert.equal(ssoApp?.http_error, false);

    assert.equal(ghost?.visibility, "unpointed");
    assert.equal(ghost?.uptime_source, "unpointed");
    assert.equal(ghost?.http_error, false);
  });

  it("filters localhost.localdomain out of handleListWebsites and parses PRTG lastcheck ISO timestamp", async () => {
    const repo = new InMemoryAgentRepository();
    await repo.recordTelemetry(
      { nodeId: "webhost-filter", certFingerprintSha256: "AA:BB" },
      {
        schema_version: "1.0.0",
        collected_at: new Date().toISOString(),
        agent_version: "0.2.15",
        os_info: {
          hostname: "webhost-filter",
          distro: "AlmaLinux",
          version: "9.4",
          kernel: "5.14.0",
          arch: "x86_64",
          uptime_seconds: 100,
        },
        domains: [
          {
            domain: "localhost.localdomain",
            docroot: "/var/www/html",
            web_server: "lsws",
            runtime_version: "lsphp83",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/localhost/vhconf.conf",
          },
          {
            domain: "localhost",
            docroot: "/var/www/html",
            web_server: "lsws",
            runtime_version: "lsphp83",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/localhost/vhconf.conf",
          },
          {
            domain: "real.example.test",
            docroot: "/home/real.example.test/public_html",
            web_server: "lsws",
            runtime_version: "lsphp83",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/real.example.test/vhconf.conf",
          },
        ],
        os_packages: [],
        webroot_deltas: [],
        persistence: { cron_entries: [], systemd_units: [] },
        collector_warnings: [],
      },
    );

    const listRes = await handleListWebsites(repo, undefined, {});
    const body = listRes.body as {
      summary: { total: number; unpointed: number };
      websites: Array<{ domain: string }>;
    };
    assert.equal(body.summary.total, 1);
    assert.equal(body.summary.unpointed, 1);
    assert.deepEqual(body.websites.map((w) => w.domain), ["real.example.test"]);
  });

  it("probes public domains strictly via DoH public_ip, treats edge 403 as Up, and keeps persisted public_ip on DoH failure", async () => {
    const repo = new InMemoryAgentRepository();
    await repo.recordTelemetry(
      { nodeId: "webhost-pub", certFingerprintSha256: "e".repeat(64) },
      {
        schema_version: "1.0.0",
        agent_version: "0.2.15",
        collected_at: "2026-12-22T06:00:00.000Z",
        os_info: {
          hostname: "webhost-pub.internal",
          distro: "Ubuntu",
          version: "22.04",
          kernel: "5.15.0",
          arch: "x86_64",
          uptime_seconds: 1000,
        },
        domains: [
          {
            domain: "edge.telkomuniversity.ac.id",
            docroot: "/home/edge/public_html",
            web_server: "lsws",
            runtime_version: "lsphp82",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/edge/vhconf.conf",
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
        domain: "edge.telkomuniversity.ac.id",
        isUp: true,
        statusCode: 200,
        latencyMs: 50,
        errorMessage: null,
        publicIp: "104.26.10.20",
        internalIp: "10.252.253.22",
      },
      new Date("2026-12-22T07:50:00.000Z"),
    );

    const seenUrls: string[] = [];
    const res = await runInternalOriginProbeCycle(repo, {
      delayMs: 0,
      now: () => Date.parse("2026-12-22T07:55:00.000Z"),
      publicDnsLookup: async () => {
        throw new Error("DoH temporary outage");
      },
      internalDnsLookup: async () => ({ address: "10.252.253.22", family: 4 }),
      fetchFn: async (url) => {
        seenUrls.push(url);
        return { status: 403, headers: { get: () => null } };
      },
    });
    assert.equal(res.checked, 1);
    assert.equal(res.recorded, 1);
    assert.deepEqual(seenUrls, ["https://edge.telkomuniversity.ac.id/"]);

    const stats = (await repo.getWebsiteProbeStatsMap()).get("edge.telkomuniversity.ac.id");
    assert.equal(stats?.publicIp, "104.26.10.20");
    assert.equal(stats?.isUp, true);
    assert.equal(stats?.lastStatusCode, 403);
  });
});
