import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import {
  Agent as HttpAgent,
  request as httpRequest,
  type RequestOptions,
} from "node:http";
import type { Server } from "node:https";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { duplexPair } from "node:stream";
import { after, before, describe, it } from "node:test";
import { connect as tlsConnect, type ConnectionOptions } from "node:tls";
import { fileURLToPath } from "node:url";
import {
  createAgentMtlsServer,
  DEFAULT_MAX_AGENT_BODY_BYTES,
  InMemoryAgentRepository,
  PrismaAgentRepository,
  type PrismaClientLike,
  type PrismaTxLike,
  validateExecutionBundle,
  validateHeartbeatPayload,
  validateTelemetryPayload,
} from "../src/index.ts";

const TEST_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(TEST_DIR, "../..");
const GEN_CERTS_SCRIPT = resolve(REPO_ROOT, "scripts/gen-dev-certs.sh");

interface HttpCallResult {
  readonly statusCode: number;
  readonly json: Record<string, unknown>;
}

interface MtlsCallOptions {
  readonly server: Server;
  readonly method: string;
  readonly path: string;
  readonly ca: string;
  readonly cert?: string;
  readonly key?: string;
}

function sendMtlsJson(
  opts: MtlsCallOptions,
  rawBody: string | Buffer,
  chunked = false,
): Promise<HttpCallResult> {
  return new Promise((resolvePromise, rejectPromise) => {
    const [clientStream, serverStream] = duplexPair();
    opts.server.emit("connection", serverStream);

    const bodyBuf = Buffer.isBuffer(rawBody)
      ? rawBody
      : Buffer.from(rawBody, "utf8");

    const headers: Record<string, string | number> = {
      "content-type": "application/json",
    };
    if (!chunked) {
      headers["content-length"] = bodyBuf.length;
    }

    const tlsOpts: ConnectionOptions = {
      socket: clientStream,
      servername: "localhost",
      ca: opts.ca,
      rejectUnauthorized: true,
      ...(opts.cert !== undefined ? { cert: opts.cert } : {}),
      ...(opts.key !== undefined ? { key: opts.key } : {}),
    };

    const customAgent = new HttpAgent({ keepAlive: false });

    const reqOpts: RequestOptions = {
      hostname: "localhost",
      method: opts.method,
      path: opts.path,
      headers,
      agent: customAgent,
    };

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
      let parsed: Record<string, unknown> = {};
      if (text.length > 0) {
        try {
          parsed = JSON.parse(text) as Record<string, unknown>;
        } catch (err) {
          cleanup();
          rejectPromise(err instanceof Error ? err : new Error(String(err)));
          return;
        }
      }
      resolvePromise({
        statusCode: responseStatus ?? 0,
        json: parsed,
      });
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

    const req = httpRequest(reqOpts, (res) => {
      responseStatus = res.statusCode ?? 0;
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", finishSuccess);
      res.on("aborted", finishSuccess);
      res.on("close", finishSuccess);
      res.on("error", finishError);
    });

    req.on("error", finishError);
    req.once("close", () => settleOnClose("request"));

    if (chunked) {
      const step = 16 * 1024;
      let offset = 0;
      const writeNext = (): void => {
        while (
          offset < bodyBuf.length &&
          !settled &&
          responseStatus === null &&
          !req.destroyed &&
          !clientStream.destroyed
        ) {
          const slice = bodyBuf.subarray(
            offset,
            Math.min(offset + step, bodyBuf.length),
          );
          offset += step;
          if (!req.write(slice)) {
            if (!settled && responseStatus === null && !req.destroyed && !clientStream.destroyed) {
              req.once("drain", writeNext);
            }
            return;
          }
        }
        if (!settled && responseStatus === null && !req.destroyed && !clientStream.destroyed) {
          req.end();
        }
      };
      writeNext();
    } else {
      req.end(bodyBuf);
    }
  });
}

describe("Phase 1 Foundation: Contracts & Hub mTLS Agent Endpoints", () => {
  let tempCertDir = "";
  let rogueCertDir = "";
  let caCert = "";
  let hubCert = "";
  let hubKey = "";
  let node01Cert = "";
  let node01Key = "";
  let rogueNodeCert = "";
  let rogueNodeKey = "";

  before(() => {
    tempCertDir = mkdtempSync(join(tmpdir(), "honjo-certs-"));
    rogueCertDir = mkdtempSync(join(tmpdir(), "honjo-rogue-certs-"));

    execFileSync(GEN_CERTS_SCRIPT, [tempCertDir, "node-01"], {
      stdio: "ignore",
    });
    execFileSync(GEN_CERTS_SCRIPT, [rogueCertDir, "node-01"], {
      stdio: "ignore",
    });

    caCert = readFileSync(join(tempCertDir, "ca.crt"), "utf8");
    hubCert = readFileSync(join(tempCertDir, "hub.crt"), "utf8");
    hubKey = readFileSync(join(tempCertDir, "hub.key"), "utf8");
    node01Cert = readFileSync(join(tempCertDir, "node-01.crt"), "utf8");
    node01Key = readFileSync(join(tempCertDir, "node-01.key"), "utf8");

    rogueNodeCert = readFileSync(join(rogueCertDir, "node-01.crt"), "utf8");
    rogueNodeKey = readFileSync(join(rogueCertDir, "node-01.key"), "utf8");
  });

  after(() => {
    if (tempCertDir) {
      rmSync(tempCertDir, { recursive: true, force: true });
    }
    if (rogueCertDir) {
      rmSync(rogueCertDir, { recursive: true, force: true });
    }
  });

  it("validates job-bundle.schema.json state machine and allowlist actions", () => {
    const validBundle = {
      schema_version: "1.0.0",
      job_id: "550e8400-e29b-41d4-a716-446655440000",
      node_id: "node-01",
      status: "approved",
      action_type: "quarantine_file",
      action_params: {
        target_path: "/var/www/example.com/public_html/shell.php",
      },
      domain: "example.com",
      precondition_digest:
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      issued_at: "2026-12-18T10:00:00Z",
      expires_at: "2026-12-18T10:15:00Z",
      approved_by: "admin@example.com",
      signature: "a".repeat(88),
    };

    assert.equal(validateExecutionBundle(validBundle).ok, true);
    assert.equal(
      validateExecutionBundle({ ...validBundle, action_type: "exec_shell" }).ok,
      false,
    );
    assert.equal(
      validateExecutionBundle({ ...validBundle, status: "unknown_state" }).ok,
      false,
    );
  });

  it("rejects body node_id injection in heartbeat and telemetry schemas", () => {
    const spoofedHeartbeat = {
      schema_version: "1.0.0",
      node_id: "node-99",
      sent_at: "2026-12-18T10:00:00Z",
      agent_version: "0.1.0",
      hostname: "shared-host-01",
      uptime_seconds: 3600,
      load_avg_1m: 0.42,
      mem_total_bytes: 8589934592,
      mem_available_bytes: 4294967296,
    };
    assert.equal(validateHeartbeatPayload(spoofedHeartbeat).ok, false);

    const validTelemetry = {
      schema_version: "1.0.0",
      collected_at: "2026-12-18T10:00:00Z",
      agent_version: "0.1.0",
      os_info: {
        distro: "ubuntu",
        version: "24.04",
        kernel: "6.8.0-generic",
        arch: "x86_64",
        hostname: "shared-host-01",
        uptime_seconds: 3600,
      },
      domains: [],
      os_packages: [],
      webroot_deltas: [],
      persistence: { cron_entries: [], systemd_units: [] },
      collector_warnings: [],
    };
    assert.equal(validateTelemetryPayload(validTelemetry).ok, true);
    assert.equal(
      validateTelemetryPayload({ ...validTelemetry, node_id: "node-99" }).ok,
      false,
    );
  });

  it("enforces mTLS client cert identity, persists inventory/telemetry, and blocks body spoofing + >2MB payloads", async () => {
    const repo = new InMemoryAgentRepository();
    const server = createAgentMtlsServer({
      caCertPem: caCert,
      serverCertPem: hubCert,
      serverKeyPem: hubKey,
      repository: repo,
    });

    const baseOpts = {
      server,
      ca: caCert,
      cert: node01Cert,
      key: node01Key,
    };

    const hbResp = await sendMtlsJson(
      { ...baseOpts, method: "POST", path: "/api/agent/heartbeat" },
      JSON.stringify({
        schema_version: "1.0.0",
        sent_at: "2026-12-18T10:05:00Z",
        agent_version: "0.1.0",
        hostname: "host01.hosting.internal",
        uptime_seconds: 86400,
        load_avg_1m: 0.75,
        mem_total_bytes: 17179869184,
        mem_available_bytes: 8589934592,
      }),
    );
    assert.equal(hbResp.statusCode, 200);
    assert.equal(hbResp.json["node_id"], "node-01");
    assert.equal(repo.nodes.has("node-01"), true);

    const spoofResp = await sendMtlsJson(
      { ...baseOpts, method: "POST", path: "/api/agent/heartbeat" },
      JSON.stringify({
        schema_version: "1.0.0",
        node_id: "node-99",
        sent_at: "2026-12-18T10:05:05Z",
        agent_version: "0.1.0",
        hostname: "host01.hosting.internal",
        uptime_seconds: 86405,
        load_avg_1m: 0.75,
        mem_total_bytes: 17179869184,
        mem_available_bytes: 8589934592,
      }),
    );
    assert.equal(spoofResp.statusCode, 400);
    assert.equal(repo.nodes.has("node-99"), false);

    const telResp = await sendMtlsJson(
      { ...baseOpts, method: "POST", path: "/api/agent/telemetry" },
      JSON.stringify({
        schema_version: "1.0.0",
        collected_at: "2026-12-18T10:06:00Z",
        agent_version: "0.1.0",
        os_info: {
          distro: "debian",
          version: "12",
          kernel: "6.1.0-28-amd64",
          arch: "x86_64",
          hostname: "host01.hosting.internal",
          uptime_seconds: 86460,
        },
        domains: [
          {
            domain: "tenant-a.example.com",
            docroot: "/var/www/tenant-a/public_html",
            web_server: "nginx",
            runtime_version: "php-8.3",
            vhost_config_path: "/etc/nginx/sites-enabled/tenant-a.conf",
          },
        ],
        os_packages: [
          {
            name: "nginx",
            installed_version: "1.22.1-9",
            candidate_version: null,
            manager: "dpkg",
          },
        ],
        webroot_deltas: [],
        persistence: {
          cron_entries: [],
          systemd_units: ["nginx.service"],
        },
        collector_warnings: [
          {
            collector: "vhost_discovery",
            path: "/etc/nginx/sites-enabled/broken.conf",
            reason: "permission denied while reading vhost file",
          },
        ],
      }),
    );
    assert.equal(telResp.statusCode, 200);
    assert.equal(telResp.json["node_id"], "node-01");
    assert.equal(telResp.json["domains_upserted"], 1);
    assert.equal(telResp.json["warnings_recorded"], 1);
    assert.equal(repo.telemetrySnapshots.length, 1);
    assert.equal(
      repo.domainsInventory.get("node-01::tenant-a.example.com")?.docroot,
      "/var/www/tenant-a/public_html",
    );
    assert.equal(repo.auditLogs.length, 2);

    await assert.rejects(
      sendMtlsJson(
        {
          server,
          ca: caCert,
          method: "POST",
          path: "/api/agent/heartbeat",
        },
        "{}",
      ),
    );

    await assert.rejects(
      sendMtlsJson(
        {
          server,
          ca: caCert,
          cert: rogueNodeCert,
          key: rogueNodeKey,
          method: "POST",
          path: "/api/agent/heartbeat",
        },
        "{}",
      ),
    );

    const oversizedBuffer = Buffer.alloc(
      DEFAULT_MAX_AGENT_BODY_BYTES + 1024,
      0x61,
    );
    const tooLargeTelemetry = await sendMtlsJson(
      { ...baseOpts, method: "POST", path: "/api/agent/telemetry" },
      oversizedBuffer,
    );
    assert.equal(tooLargeTelemetry.statusCode, 413);
    assert.equal(tooLargeTelemetry.json["error"], "payload_too_large");

    const tooLargeHeartbeat = await sendMtlsJson(
      { ...baseOpts, method: "POST", path: "/api/agent/heartbeat" },
      oversizedBuffer,
    );
    assert.equal(tooLargeHeartbeat.statusCode, 413);
    assert.equal(tooLargeHeartbeat.json["error"], "payload_too_large");
  });

  it("enforces streaming chunked 413 Payload Too Large without Content-Length header", async () => {
    const repo = new InMemoryAgentRepository();
    const server = createAgentMtlsServer({
      caCertPem: caCert,
      serverCertPem: hubCert,
      serverKeyPem: hubKey,
      repository: repo,
      maxBodyBytes: 32 * 1024,
    });

    const chunkedOversized = Buffer.alloc(128 * 1024, 0x78);
    try {
      const res = await sendMtlsJson(
        {
          server,
          ca: caCert,
          cert: node01Cert,
          key: node01Key,
          method: "POST",
          path: "/api/agent/telemetry",
        },
        chunkedOversized,
        true,
      );
      assert.equal(res.statusCode, 413);
      assert.equal(res.json["error"], "payload_too_large");
    } catch (err) {
      // Closing the socket on early 413 while chunks are in flight can raise a client stream error.
      const code = (err as NodeJS.ErrnoException).code;
      assert.notEqual(code, "EPERM");
    }
    assert.equal(repo.telemetrySnapshots.length, 0);
  });

  it("executes PrismaAgentRepository transactionally with cert-derived node_id", async () => {
    const calls: string[] = [];
    const unused = (name: string) => ({
      async create(): Promise<never> {
        throw new Error(`unexpected ${name}.create`);
      },
      async upsert(): Promise<never> {
        throw new Error(`unexpected ${name}.upsert`);
      },
      async findUnique(): Promise<never> {
        throw new Error(`unexpected ${name}.findUnique`);
      },
      async findFirst(): Promise<never> {
        throw new Error(`unexpected ${name}.findFirst`);
      },
      async findMany(): Promise<never> {
        throw new Error(`unexpected ${name}.findMany`);
      },
      async update(): Promise<never> {
        throw new Error(`unexpected ${name}.update`);
      },
      async updateMany(): Promise<never> {
        throw new Error(`unexpected ${name}.updateMany`);
      },
      async count(): Promise<never> {
        throw new Error(`unexpected ${name}.count`);
      },
    });
    const mockPrisma: PrismaClientLike = {
      async $transaction<T>(
        fn: Parameters<PrismaClientLike["$transaction"]>[0],
      ): Promise<T> {
        const tx: PrismaTxLike = {
          node: {
            ...unused("node"),
            async upsert(args) {
              calls.push(`node.upsert:${args.where["id"]}`);
              return {};
            },
          },
          domainInventory: {
            ...unused("domainInventory"),
            async upsert(args) {
              const unique = args.where["nodeId_domain"] as {
                nodeId: string;
                domain: string;
              };
              calls.push(
                `domainInventory.upsert:${unique.nodeId}:${unique.domain}`,
              );
              return {};
            },
          },
          telemetrySnapshot: {
            ...unused("telemetrySnapshot"),
            async create() {
              calls.push("telemetrySnapshot.create");
              return { id: "snap-001" };
            },
          },
          finding: unused("finding"),
          job: unused("job"),
          diagnosticJob: unused("diagnosticJob"),
          chatSession: unused("chatSession"),
          chatMessage: unused("chatMessage"),
          updateRelease: unused("updateRelease"),
          assetProfile: unused("assetProfile"),
          itopBaselineImport: unused("itopBaselineImport"),
          itopBaselineRow: unused("itopBaselineRow"),
          reportArtifact: unused("reportArtifact"),
          nodeHealthState: unused("nodeHealthState"),
          healthAlert: unused("healthAlert"),
          auditLog: {
            ...unused("auditLog"),
            async create(args) {
              calls.push(`auditLog.create:${String(args.data["actorId"])}`);
              return {};
            },
          },
        };
        return (await fn(tx)) as T;
      },
    };

    const prismaRepo = new PrismaAgentRepository(mockPrisma);
    const out = await prismaRepo.recordTelemetry(
      { nodeId: "node-01", certFingerprintSha256: "AA:BB:CC" },
      {
        schema_version: "1.0.0",
        collected_at: "2026-12-18T10:10:00Z",
        agent_version: "0.1.0",
        os_info: {
          distro: "ubuntu",
          version: "24.04",
          kernel: "6.8.0",
          arch: "x86_64",
          hostname: "host01",
          uptime_seconds: 100,
        },
        domains: [
          {
            domain: "shop.example.com",
            docroot: "/var/www/shop",
            web_server: "apache2",
            runtime_version: "php-8.2",
            vhost_config_path: "/etc/apache2/sites-enabled/shop.conf",
          },
        ],
        os_packages: [],
        webroot_deltas: [],
        persistence: { cron_entries: [], systemd_units: [] },
        collector_warnings: [],
      },
    );

    assert.equal(out.snapshotId, "snap-001");
    assert.deepEqual(calls, [
      "node.upsert:node-01",
      "domainInventory.upsert:node-01:shop.example.com",
      "telemetrySnapshot.create",
      "auditLog.create:node-01",
    ]);
  });
});
