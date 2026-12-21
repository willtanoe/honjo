import assert from "node:assert/strict";
import { beforeEach, describe, it } from "node:test";
import {
  handleListWebsites,
  isLocalPlaceholderDomain,
  isPrivateIp,
  isValidHostname,
  probeWebsiteVisibility,
  resetVisibilityCache,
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
    assert.equal(err502.visibility, "error");
    assert.equal(err502.http_status, 502);

    const timedOut = await probeWebsiteVisibility("timeout.example.test", true, {
      dnsLookup: mockDns,
      fetchFn: mockFetch,
    });
    assert.equal(timedOut.visibility, "error");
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
    assert.equal(boom?.visibility, "error");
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
});
