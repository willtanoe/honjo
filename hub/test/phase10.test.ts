import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { Agent as HttpAgent, request as httpRequest, type RequestOptions, type Server as HttpServer } from "node:http";
import type { Server as HttpsServer } from "node:https";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { duplexPair } from "node:stream";
import { connect as tlsConnect, type ConnectionOptions } from "node:tls";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { buildServicesCsv } from "../src/engine/itop/exporter.ts";
import {
  applyHealthHeartbeatAlerts,
  createAdminServer,
  createAgentMtlsServer,
  Ed25519BundleSigner,
  evaluateNodeHealthStatus,
  generateEd25519KeyPairPem,
  InMemoryAgentRepository,
  resolveHealthThresholds,
  validateHeartbeat,
  type HealthHeartbeatPayload,
  type LlmProviderClient,
} from "../src/index.ts";

const TEST_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(TEST_DIR, "../..");
const GEN_CERTS_SCRIPT = resolve(REPO_ROOT, "scripts/gen-dev-certs.sh");
const ADMIN_TOKEN = "honjo-phase10-admin-secret-token";
const NODE_IDENTITY = { nodeId: "webhost-01", certFingerprintSha256: "AA:BB:CC" };

interface HttpCallResult {
  readonly statusCode: number;
  readonly text: string;
  readonly json: Record<string, unknown>;
}

function callPlainHttpServer(
  server: HttpServer,
  method: string,
  path: string,
  options?: { readonly token?: string; readonly body?: unknown },
): Promise<HttpCallResult> {
  return new Promise((resolvePromise, rejectPromise) => {
    const [clientStream, serverStream] = duplexPair();
    server.emit("connection", serverStream);
    const rawBody = options?.body !== undefined ? JSON.stringify(options.body) : "";
    const headers: Record<string, string | number> = {};
    if (options?.token) {
      headers["authorization"] = `Bearer ${options.token}`;
    }
    if (options?.body !== undefined) {
      headers["content-type"] = "application/json";
      headers["content-length"] = Buffer.byteLength(rawBody, "utf8");
    }
    const customAgent = new HttpAgent({ keepAlive: false });
    customAgent.createConnection = () =>
      clientStream as unknown as ReturnType<HttpAgent["createConnection"]>;
    const req = httpRequest({ hostname: "localhost", method, path, headers, agent: customAgent }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (chunk: Buffer) => chunks.push(chunk));
      res.on("end", () => {
        const text = Buffer.concat(chunks).toString("utf8");
        let json: Record<string, unknown> = {};
        try {
          json = JSON.parse(text) as Record<string, unknown>;
        } catch {
          json = {};
        }
        resolvePromise({ statusCode: res.statusCode ?? 0, text, json });
      });
    });
    req.on("error", rejectPromise);
    req.end(rawBody);
  });
}

function callMtlsAgentServer(
  server: HttpsServer,
  method: string,
  path: string,
  tls: { readonly ca: string; readonly cert: string; readonly key: string },
  body?: unknown,
): Promise<HttpCallResult> {
  return new Promise((resolvePromise, rejectPromise) => {
    const [clientStream, serverStream] = duplexPair();
    server.emit("connection", serverStream);
    const rawBody = body !== undefined ? JSON.stringify(body) : "";
    const headers: Record<string, string | number> = {};
    if (body !== undefined) {
      headers["content-type"] = "application/json";
      headers["content-length"] = Buffer.byteLength(rawBody, "utf8");
    }
    const tlsOpts: ConnectionOptions = {
      socket: clientStream,
      servername: "localhost",
      ca: tls.ca,
      cert: tls.cert,
      key: tls.key,
      rejectUnauthorized: true,
    };
    const customAgent = new HttpAgent({ keepAlive: false });
    let settled = false;
    let responseStatus: number | null = null;
    const chunks: Buffer[] = [];
    let tlsSocket: ReturnType<typeof tlsConnect> | null = null;
    const cleanup = (): void => {
      tlsSocket?.destroy();
      clientStream.destroy();
      serverStream.destroy();
      customAgent.destroy();
    };
    const finishSuccess = (): void => {
      if (settled) {
        return;
      }
      settled = true;
      const text = Buffer.concat(chunks).toString("utf8");
      let json: Record<string, unknown> = {};
      try {
        json = JSON.parse(text) as Record<string, unknown>;
      } catch {
        json = {};
      }
      resolvePromise({ statusCode: responseStatus ?? 0, text, json });
      cleanup();
    };
    const finishError = (err: Error): void => {
      if (settled) {
        return;
      }
      if (responseStatus !== null) {
        finishSuccess();
        return;
      }
      settled = true;
      rejectPromise(err);
      cleanup();
    };
    const settleOnClose = (source: string): void => {
      if (settled) {
        return;
      }
      if (responseStatus !== null) {
        finishSuccess();
      } else {
        finishError(new Error(`mTLS ${source} closed before response`));
      }
    };
    clientStream.once("error", finishError);
    clientStream.once("close", () => settleOnClose("clientStream"));
    serverStream.once("error", finishError);
    serverStream.once("close", () => settleOnClose("serverStream"));
    customAgent.createConnection = () => {
      const sock = tlsConnect(tlsOpts);
      tlsSocket = sock;
      sock.once("error", finishError);
      sock.once("close", () => settleOnClose("tlsSocket"));
      return sock;
    };
    const reqOpts: RequestOptions = { hostname: "localhost", method, path, headers, agent: customAgent };
    const req = httpRequest(reqOpts, (res) => {
      responseStatus = res.statusCode ?? 0;
      res.on("data", (chunk: Buffer) => chunks.push(chunk));
      res.on("end", finishSuccess);
      res.on("aborted", finishSuccess);
      res.on("close", finishSuccess);
      res.on("error", finishError);
    });
    req.on("error", finishError);
    req.once("close", () => settleOnClose("request"));
    req.end(rawBody);
  });
}

function buildHealthPayload(overrides?: Partial<HealthHeartbeatPayload>): HealthHeartbeatPayload {
  return {
    schema_version: "1.0.0",
    node_id: "webhost-01",
    agent_version: "0.3.0",
    timestamp: "2026-12-18T11:00:00Z",
    uptime_secs: 7200,
    load_avg: { m1: 0.4, m5: 0.35, m15: 0.3 },
    cpu_usage_pct: 22.5,
    ram_total_mb: 16384,
    ram_available_mb: 8192,
    ram_used_pct: 50,
    swap_total_mb: 2048,
    swap_used_mb: 0,
    disk_total_gb: 960,
    disk_used_gb: 412,
    disk_used_pct: 42.9,
    inode_total: 1_000_000,
    inode_used: 200_000,
    inode_used_pct: 20,
    service_states: [
      { name: "lsws", state: "active" },
      { name: "lsphp83", state: "active" },
    ],
    ...overrides,
  };
}

function dummyLlm(): LlmProviderClient {
  return {
    async triageTelemetry() {
      throw new Error("unused");
    },
    async runScopedChatTurn() {
      throw new Error("unused");
    },
  };
}

describe("Phase 8: heartbeat schema and strict validation", () => {
  it("accepts valid heartbeat payloads and rejects extra properties / invalid enums", () => {
    const valid = buildHealthPayload();
    const ok = validateHeartbeat(valid);
    assert.equal(ok.ok, true);
    if (ok.ok) {
      assert.equal(ok.data.node_id, "webhost-01");
    }
    assert.equal(validateHeartbeat({ ...valid, unexpected: true }).ok, false);
    assert.equal(
      validateHeartbeat({
        ...valid,
        service_states: [{ name: "nginx", state: "running" }],
      }).ok,
      false,
    );
    assert.equal(validateHeartbeat({ ...valid, disk_used_pct: 120 }).ok, false);
    assert.equal(
      validateHeartbeat({ ...valid, triggers: ["disk_high", "inode_high"] }).ok,
      true,
    );
  });
});

describe("Phase 8: hub heartbeat persistence, evaluator, and endpoints", () => {
  it("upserts NodeHealthState without inserting TelemetrySnapshot rows and dedupes alerts", async () => {
    const repo = new InMemoryAgentRepository();
    const payload = buildHealthPayload();
    const t1 = new Date("2026-12-18T11:00:00Z");
    const t2 = new Date("2026-12-18T11:00:30Z");

    const first = await repo.recordHealthHeartbeat(NODE_IDENTITY, payload, t1);
    const second = await repo.recordHealthHeartbeat(NODE_IDENTITY, payload, t2);
    assert.equal(first.nodeId, "webhost-01");
    assert.equal(second.lastHeartbeatAt.toISOString(), t2.toISOString());
    assert.equal(repo.telemetrySnapshots.length, 0, "heartbeat must not append telemetry snapshots");
    assert.equal(repo.nodeHealthStates.size, 1);

    const thresholds = resolveHealthThresholds();
    const degradedPayload = buildHealthPayload({
      inode_used_pct: 91,
      service_states: [
        { name: "lsws", state: "active" },
        { name: "mysql", state: "inactive", detail: "not running" },
      ],
    });
    await applyHealthHeartbeatAlerts(repo, "webhost-01", degradedPayload, thresholds, t1);
    await applyHealthHeartbeatAlerts(repo, "webhost-01", degradedPayload, thresholds, t2);
    let open = await repo.listHealthAlerts({ status: "open" });
    assert.equal(open.filter((a) => a.kind === "inode_high").length, 1, "dedupe open alert");
    assert.equal(open.filter((a) => a.kind === "service_down").length, 1);
    assert.equal(open.filter((a) => a.nodeId === "webhost-01" && a.alertKey === "service_down:mysql").length, 1);

    const status = await evaluateNodeHealthStatus(repo, "webhost-01", t2, thresholds);
    assert.equal(status.status, "degraded");

    // Recovery below hysteresis threshold resolves alerts.
    const recovered = buildHealthPayload({
      inode_used_pct: 79,
      service_states: [
        { name: "lsws", state: "active" },
        { name: "mysql", state: "active" },
      ],
    });
    await applyHealthHeartbeatAlerts(repo, "webhost-01", recovered, thresholds, new Date(t2.getTime() + 60_000));
    open = await repo.listHealthAlerts({ status: "open" });
    assert.equal(open.filter((a) => a.nodeId === "webhost-01").length, 0);
    const online = await evaluateNodeHealthStatus(repo, "webhost-01", new Date(t2.getTime() + 60_000), thresholds);
    assert.equal(online.status, "online");
  });

  it("marks stale nodes offline and keeps HealthAlert isolated from Finding/Job ACC", async () => {
    const repo = new InMemoryAgentRepository();
    const now = new Date("2026-12-18T12:00:00Z");
    const stale = new Date(now.getTime() - 600_000);
    await repo.recordHealthHeartbeat(NODE_IDENTITY, buildHealthPayload(), stale);
    const thresholds = resolveHealthThresholds();
    const result = await evaluateNodeHealthStatus(repo, "webhost-01", now, thresholds);
    assert.equal(result.status, "offline");
    const open = await repo.listHealthAlerts({ status: "open" });
    assert.ok(open.some((a) => a.kind === "node_offline" && a.severity === "critical"));
    assert.equal(repo.jobs.size, 0, "HealthAlert must never create ACC jobs");
    assert.equal(repo.findings.size, 0, "HealthAlert must never create findings");
  });

  it("rejects heartbeat node_id mismatch and accepts valid mTLS health heartbeats with minimal response", async () => {
    let certDir = "";
    try {
      certDir = mkdtempSync(join(tmpdir(), "honjo-p10-certs-"));
      execFileSync(GEN_CERTS_SCRIPT, [certDir, "node-01"], { stdio: "ignore" });
      const caCert = readFileSync(join(certDir, "ca.crt"), "utf8");
      const hubCert = readFileSync(join(certDir, "hub.crt"), "utf8");
      const hubKey = readFileSync(join(certDir, "hub.key"), "utf8");
      const nodeCert = readFileSync(join(certDir, "node-01.crt"), "utf8");
      const nodeKey = readFileSync(join(certDir, "node-01.key"), "utf8");
      const repo = new InMemoryAgentRepository();
      const server = createAgentMtlsServer({
        caCertPem: caCert,
        serverCertPem: hubCert,
        serverKeyPem: hubKey,
        repository: repo,
      });
      const tls = { ca: caCert, cert: nodeCert, key: nodeKey };
      const mismatch = await callMtlsAgentServer(
        server,
        "POST",
        "/api/agent/heartbeat",
        tls,
        buildHealthPayload({ node_id: "webhost-99" }),
      );
      assert.equal(mismatch.statusCode, 403);
      assert.equal(mismatch.json["error"], "node_id_mismatch");

      const ok = await callMtlsAgentServer(
        server,
        "POST",
        "/api/agent/heartbeat",
        tls,
        buildHealthPayload({ node_id: "node-01" }),
      );
      assert.equal(ok.statusCode, 200);
      assert.equal(ok.json["ok"], true);
      assert.equal(ok.json["status"], "online");
      assert.equal(typeof ok.json["server_time"], "string");
      assert.equal(ok.json["command"], undefined);
      assert.equal(ok.json["instruction"], undefined);
      assert.equal(repo.telemetrySnapshots.length, 0);
      assert.ok(repo.nodeHealthStates.has("node-01"));
      server.close();
    } finally {
      if (certDir) {
        rmSync(certDir, { recursive: true, force: true });
      }
    }
  });

  it("returns complete service_states without truncation and renders a searchable Services drawer", async () => {
    const { publicKeyPem, privateKeyPem } = generateEd25519KeyPairPem();
    const repo = new InMemoryAgentRepository();
    const manyServices = [
      { name: "lsws", state: "active" as const },
      { name: "lsphp83", state: "active" as const },
      { name: "lsphp74", state: "active" as const },
      { name: "mariadb", state: "active" as const },
      { name: "redis", state: "active" as const },
      { name: "cron", state: "active" as const },
      { name: "sshd", state: "active" as const },
      { name: "postfix", state: "active" as const },
      { name: "dovecot", state: "inactive" as const, detail: "no running process observed" },
      { name: "fail2ban", state: "failed" as const, detail: "supervisor reported failure" },
      { name: "pure-ftpd", state: "unknown" as const },
      { name: "custom-daemon", state: "active" as const },
    ];
    await repo.recordHealthHeartbeat(
      NODE_IDENTITY,
      buildHealthPayload({ service_states: manyServices }),
      new Date(),
    );
    const server = createAdminServer({
      adminToken: ADMIN_TOKEN,
      repository: repo,
      signer: new Ed25519BundleSigner(privateKeyPem, publicKeyPem),
      llmClient: dummyLlm(),
    });
    try {
      const health = await callPlainHttpServer(server, "GET", "/api/admin/health", {
        token: ADMIN_TOKEN,
      });
      assert.equal(health.statusCode, 200);
      const webhosts = health.json["webhosts"] as {
        health: { service_states: { name: string; state: string }[] };
      }[];
      const states = webhosts[0]?.health.service_states ?? [];
      assert.equal(states.length, manyServices.length, "all service states must be returned");
      assert.ok(states.some((s) => s.name === "custom-daemon"));

      const html = await callPlainHttpServer(server, "GET", "/");
      assert.match(html.text, /id="health-services-drawer"/);
      assert.match(html.text, /id="services-drawer-list"/);
      assert.match(html.text, /id="services-filter-input"/);
      assert.match(html.text, /id="services-filter-all"/);
      assert.match(html.text, /id="services-filter-down"/);
      assert.match(html.text, /id="services-filter-active"/);
      assert.match(html.text, /id="services-filter-unknown"/);
      assert.match(html.text, /id="btn-services-close"/);
      assert.match(html.text, /id="btn-services-inspect"/);
      assert.match(html.text, /Inspect in Chat/);

      const js = await callPlainHttpServer(server, "GET", "/app.js");
      assert.match(js.text, /SERVICE_STATE_PRIORITY = \{ failed: 0, inactive: 1, unknown: 2, active: 3 \}/);
      assert.match(js.text, /Details/);
      assert.match(js.text, /services-drawer-list/);
      assert.match(js.text, /services-filter-input/);
      assert.match(js.text, /data-services-filter/);
      assert.match(js.text, /renderServicesDrawer/);
      assert.match(js.text, /No services match the current filter or search\./);
      assert.match(js.text, /for \(const svc of filtered\)/);
      assert.equal(/filtered\.slice\(/.test(js.text), false);
      assert.equal(/servicesDrawer[\s\S]{0,200}\.slice\(/.test(js.text), false);
    } finally {
      server.close();
    }
  });

  it("serves authenticated admin health endpoints and requires admin auth", async () => {
    const { publicKeyPem, privateKeyPem } = generateEd25519KeyPairPem();
    const repo = new InMemoryAgentRepository();
    await repo.recordHealthHeartbeat(NODE_IDENTITY, buildHealthPayload(), new Date());
    const server = createAdminServer({
      adminToken: ADMIN_TOKEN,
      repository: repo,
      signer: new Ed25519BundleSigner(privateKeyPem, publicKeyPem),
      llmClient: dummyLlm(),
    });
    try {
      const unauth = await callPlainHttpServer(server, "GET", "/api/admin/health");
      assert.equal(unauth.statusCode, 401);

      const health = await callPlainHttpServer(server, "GET", "/api/admin/health", {
        token: ADMIN_TOKEN,
      });
      assert.equal(health.statusCode, 200);
      const summary = health.json["summary"] as Record<string, number>;
      assert.equal(summary["online"], 1);
      assert.equal(summary["degraded"], 0);
      assert.equal(summary["offline"], 0);
      const webhosts = health.json["webhosts"] as { node_id: string; health: Record<string, unknown> }[];
      assert.equal(webhosts[0]?.node_id, "webhost-01");
      assert.equal((webhosts[0]?.health as Record<string, unknown>)["disk_used_pct"], 42.9);

      const alerts = await callPlainHttpServer(server, "GET", "/api/admin/health/alerts?status=all", {
        token: ADMIN_TOKEN,
      });
      assert.equal(alerts.statusCode, 200);
      assert.ok(Array.isArray(alerts.json["alerts"]));

      const html = await callPlainHttpServer(server, "GET", "/");
      assert.match(html.text, /id="tab-health"/);
      assert.match(html.text, /id="view-health"/);
      assert.match(html.text, /Webhosts Health|health-table-body/);
      assert.match(html.text, /id="tab-inbox"/);
      assert.match(html.text, /id="tab-chat"/);
      assert.match(html.text, /id="tab-laptri"/);
      assert.match(html.text, /id="tab-assets"/);

      const js = await callPlainHttpServer(server, "GET", "/app.js");
      assert.match(js.text, /\/api\/admin\/health/);
      assert.match(js.text, /setInterval/);
      assert.match(js.text, /document\.hidden/);
    } finally {
      server.close();
    }
  });

  it("auto-resolves open service_down alerts when service is no longer reported", async () => {
    const repo = new InMemoryAgentRepository();
    const now = new Date("2026-12-20T00:00:00Z");
    await repo.upsertHealthAlert(
      {
        nodeId: "webhost-01",
        alertKey: "service_down:postfix",
        kind: "service_down",
        severity: "critical",
        summary: "postfix is down",
        detail: "inactive",
      },
      now,
    );
    await repo.upsertHealthAlert(
      {
        nodeId: "webhost-01",
        alertKey: "service_down:nginx",
        kind: "service_down",
        severity: "critical",
        summary: "nginx is down",
        detail: "inactive",
      },
      now,
    );

    await repo.recordHealthHeartbeat(
      { nodeId: "webhost-01", certFingerprintSha256: "AA:BB" },
      buildHealthPayload({
        node_id: "webhost-01",
        service_states: [{ name: "nginx", state: "inactive" }],
      }),
      new Date(now.getTime() + 30_000),
    );

    const open = await repo.listHealthAlerts({ status: "open" });
    const resolved = await repo.listHealthAlerts({ status: "resolved" });
    assert.deepEqual(
      open.map((a) => a.alertKey),
      ["service_down:nginx"],
    );
    assert.deepEqual(
      resolved.map((a) => a.alertKey),
      ["service_down:postfix"],
    );
  });

  it("tracks snmpd in heartbeat alerts and exports snmpd in iTop services.csv", async () => {
    const repo = new InMemoryAgentRepository();
    const thresholds = resolveHealthThresholds();
    const t1 = new Date("2026-12-22T02:00:00Z");

    const downPayload = buildHealthPayload({
      service_states: [
        { name: "lsws", state: "active" },
        { name: "snmpd", state: "inactive", detail: "not running" },
      ],
    });
    await repo.recordHealthHeartbeat(NODE_IDENTITY, downPayload, t1);
    await applyHealthHeartbeatAlerts(repo, "webhost-01", downPayload, thresholds, t1);
    const open = await repo.listHealthAlerts({ status: "open" });
    assert.ok(open.some((a) => a.alertKey === "service_down:snmpd"));

    await repo.recordTelemetry(NODE_IDENTITY, {
      schema_version: "1.0.0",
      collected_at: t1.toISOString(),
      agent_version: "0.2.13",
      os_info: {
        hostname: "webhost-01",
        distro: "AlmaLinux",
        version: "9.4",
        kernel: "5.14.0",
        arch: "x86_64",
        uptime_seconds: 100,
      },
      domains: [],
      os_packages: [],
      webroot_deltas: [],
      persistence: { cron_entries: [], systemd_units: [] },
      collector_warnings: [],
      active_services: ["lsws", "snmpd"],
    });
    const assets = await repo.listAssetNodes();
    const csv = buildServicesCsv(assets);
    assert.match(csv, /webhost-01:snmpd,webhost-01,,snmpd,production/);
  });
});
