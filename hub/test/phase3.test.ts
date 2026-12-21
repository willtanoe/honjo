import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, sign } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import {
  Agent as HttpAgent,
  request as httpRequest,
  type RequestOptions,
  type Server as HttpServer,
} from "node:http";
import type { Server as HttpsServer } from "node:https";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { duplexPair } from "node:stream";
import { after, before, describe, it } from "node:test";
import { connect as tlsConnect, type ConnectionOptions } from "node:tls";
import { fileURLToPath } from "node:url";
import {
  computePreconditionDigestForPlan,
  createAdminServer,
  createAgentMtlsServer,
  Ed25519BundleSigner,
  type ExecutionBundle,
  type ExecutionResult,
  generateEd25519KeyPairPem,
  InMemoryAgentRepository,
  type LlmProviderClient,
  type LlmTriageOutput,
  type ScopedChatLlmOutput,
  type SelfUpdateManifest,
  type TelemetryPayload,
  validateExecutionResult,
  validateSelfUpdateManifest,
  verifySignedExecutionBundle,
  verifySignedSelfUpdateManifest,
} from "../src/index.ts";

const TEST_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(TEST_DIR, "../..");
const GEN_CERTS_SCRIPT = resolve(REPO_ROOT, "scripts/gen-dev-certs.sh");
const ADMIN_TOKEN = "honjo-phase3-admin-secret-token";
const FILE_CONTENT = "<?php eval($_POST['x']); ?>";
const FILE_DIGEST = createHash("sha256").update(FILE_CONTENT, "utf8").digest("hex");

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

    const rawBody =
      options?.body !== undefined ? JSON.stringify(options.body) : "";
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

    const req = httpRequest(
      { hostname: "localhost", method, path, headers, agent: customAgent },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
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
      },
    );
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

    const reqOpts: RequestOptions = {
      hostname: "localhost",
      method,
      path,
      headers,
      agent: customAgent,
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
    req.end(rawBody);
  });
}

function buildTelemetry(): TelemetryPayload {
  return {
    schema_version: "1.0.0",
    collected_at: "2026-12-18T11:00:00Z",
    agent_version: "0.2.0",
    os_info: {
      distro: "ubuntu",
      version: "24.04",
      kernel: "6.8.0",
      arch: "x86_64",
      hostname: "shared-01",
      uptime_seconds: 7200,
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
        installed_version: "1.24.0-1",
        candidate_version: "1.24.0-2",
        manager: "dpkg",
      },
    ],
    webroot_deltas: [
      {
        domain: "tenant-a.example.com",
        path: "/var/www/tenant-a/public_html/wp-content/uploads/shell.php",
        change_type: "created",
        sha256: FILE_DIGEST,
        size_bytes: FILE_CONTENT.length,
        modified_at: "2026-12-18T10:59:30Z",
      },
    ],
    persistence: { cron_entries: [], systemd_units: ["nginx.service"] },
    collector_warnings: [],
    service_config_digests: [
      { service_name: "nginx", digest: "b".repeat(64) },
    ],
  };
}

function buildHeartbeat(agentVersion: string): Record<string, unknown> {
  return {
    schema_version: "1.0.0",
    sent_at: "2026-12-18T11:05:00Z",
    agent_version: agentVersion,
    hostname: "shared-01",
    uptime_seconds: 7200,
    load_avg_1m: 0.2,
    mem_total_bytes: 8_589_934_592,
    mem_available_bytes: 4_294_967_296,
  };
}

function stubLlm(): LlmProviderClient {
  return {
    async triageTelemetry(): Promise<LlmTriageOutput> {
      return {
        schema_version: "1.0.0",
        summary: "PHP dropper uploaded under uploads",
        severity: "critical",
        confidence: 0.96,
        requires_acc: true,
        compatibility_verdict: "PASSED",
        compatibility_notes: "Quarantine is reversible via vault.",
        evidence: [
          {
            source: "webroot_deltas",
            path: "/var/www/tenant-a/public_html/wp-content/uploads/shell.php",
            snippet: "<?php eval($_POST['x']); ?>",
          },
        ],
        proposed_plan: {
          action_type: "quarantine_file",
          domain: "tenant-a.example.com",
          action_params: {
            target_path:
              "/var/www/tenant-a/public_html/wp-content/uploads/shell.php",
            package_names: null,
            service_name: null,
            vault_job_id: null,
          },
          // Untrusted LLM value; Hub must replace it with a telemetry-derived digest.
          precondition_digest: "f".repeat(64),
          rationale: "Move untrusted PHP to vault",
        },
      };
    },
    async runScopedChatTurn(): Promise<ScopedChatLlmOutput> {
      throw new Error("unused");
    },
  };
}

describe("Phase 3: Execution Dispatch, Precondition Digest & Signed Self-Update", () => {
  let certDir = "";
  let caCert = "";
  let hubCert = "";
  let hubKey = "";
  let nodeCert = "";
  let nodeKey = "";

  before(() => {
    certDir = mkdtempSync(join(tmpdir(), "honjo-p3-certs-"));
    execFileSync(GEN_CERTS_SCRIPT, [certDir, "node-01"], { stdio: "ignore" });
    caCert = readFileSync(join(certDir, "ca.crt"), "utf8");
    hubCert = readFileSync(join(certDir, "hub.crt"), "utf8");
    hubKey = readFileSync(join(certDir, "hub.key"), "utf8");
    nodeCert = readFileSync(join(certDir, "node-01.crt"), "utf8");
    nodeKey = readFileSync(join(certDir, "node-01.key"), "utf8");
  });

  after(() => {
    if (certDir) {
      rmSync(certDir, { recursive: true, force: true });
    }
  });

  it("dispatches signed bundles with telemetry-derived digest and validates execution results", async () => {
    const repo = new InMemoryAgentRepository();
    const { publicKeyPem, privateKeyPem } = generateEd25519KeyPairPem();
    const signer = new Ed25519BundleSigner(privateKeyPem, publicKeyPem);

    const agentServer = createAgentMtlsServer({
      caCertPem: caCert,
      serverCertPem: hubCert,
      serverKeyPem: hubKey,
      repository: repo,
      signer,
    });
    const adminServer = createAdminServer({
      adminToken: ADMIN_TOKEN,
      repository: repo,
      signer,
      llmClient: stubLlm(),
    });
    const tls = { ca: caCert, cert: nodeCert, key: nodeKey };

    const telemetry = buildTelemetry();
    assert.equal(
      (await callMtlsAgentServer(agentServer, "POST", "/api/agent/telemetry", tls, telemetry))
        .statusCode,
      200,
    );
    assert.equal(
      (
        await callMtlsAgentServer(
          agentServer,
          "POST",
          "/api/agent/heartbeat",
          tls,
          buildHeartbeat("0.2.0"),
        )
      ).statusCode,
      200,
    );

    const triage = await callPlainHttpServer(adminServer, "POST", "/api/admin/triage", {
      token: ADMIN_TOKEN,
      body: { node_id: "node-01" },
    });
    assert.equal(triage.statusCode, 200);
    const pending = triage.json["pending_acc_job"] as Record<string, unknown>;
    const jobId = String(pending["id"]);

    const expectedDigest = computePreconditionDigestForPlan(
      "quarantine_file",
      "tenant-a.example.com",
      {
        target_path:
          "/var/www/tenant-a/public_html/wp-content/uploads/shell.php",
      },
      {
        ...telemetry,
        webroot_deltas: telemetry.webroot_deltas,
      },
    );
    assert.equal(expectedDigest.ok, true);
    const digest = expectedDigest.ok ? expectedDigest.digest : "";
    assert.equal(pending["precondition_digest"], digest);
    assert.notEqual(digest, "f".repeat(64));

    const approve = await callPlainHttpServer(
      adminServer,
      "POST",
      `/api/admin/acc/jobs/${jobId}/approve`,
      { token: ADMIN_TOKEN, body: { confirm: true, ttl_seconds: 600 } },
    );
    assert.equal(approve.statusCode, 200);
    const signedBundle = approve.json["signed_bundle"] as ExecutionBundle;
    assert.equal(verifySignedExecutionBundle(signedBundle, publicKeyPem), true);

    const polled = await callMtlsAgentServer(agentServer, "GET", "/api/agent/jobs/next", tls);
    assert.equal(polled.statusCode, 200);
    const dispatched = polled.json["job"] as ExecutionBundle;
    assert.equal(dispatched.job_id, jobId);
    assert.equal(dispatched.status, "approved");
    assert.equal(dispatched.precondition_digest, digest);
    assert.equal(verifySignedExecutionBundle(dispatched, publicKeyPem), true);
    assert.equal(repo.jobs.get(jobId)?.status, "running");

    const validResult: ExecutionResult = {
      schema_version: "1.0.0",
      job_id: jobId,
      status: "verified",
      action_type: "quarantine_file",
      completed_at: "2026-12-18T11:06:00Z",
      detail: "quarantined to vault",
      precondition_digest_observed: digest,
      rollback_performed: false,
      post_check: {
        http_status: null,
        service_active: null,
        detail: "vault payload sha256 verified",
      },
    };
    assert.equal(validateExecutionResult(validResult).ok, true);

    const badResult = await callMtlsAgentServer(
      agentServer,
      "POST",
      `/api/agent/jobs/${jobId}/result`,
      tls,
      { ...validResult, precondition_digest_observed: "0".repeat(64) },
    );
    assert.equal(badResult.statusCode, 409);
    assert.equal(badResult.json["error"], "precondition_digest_mismatch");
    assert.equal(repo.jobs.get(jobId)?.status, "running");

    const submitted = await callMtlsAgentServer(
      agentServer,
      "POST",
      `/api/agent/jobs/${jobId}/result`,
      tls,
      validResult,
    );
    assert.equal(submitted.statusCode, 200);
    assert.equal(submitted.json["execution_status"], "verified");
    const updated = repo.jobs.get(jobId);
    assert.equal(updated?.status, "verified");
    assert.equal(updated?.executionResult?.status, "verified");
    assert.ok(repo.auditLogs.some((a) => a.action === "agent.execution.result"));

    const invalidBody = await callMtlsAgentServer(
      agentServer,
      "POST",
      `/api/agent/jobs/${jobId}/result`,
      tls,
      { ...validResult, status: "ok" },
    );
    assert.equal(invalidBody.statusCode, 400);
  });

  it("derives reload_svc precondition digest from telemetry service config digests", async () => {
    const repo = new InMemoryAgentRepository();
    const { publicKeyPem, privateKeyPem } = generateEd25519KeyPairPem();
    const signer = new Ed25519BundleSigner(privateKeyPem, publicKeyPem);
    const agentServer = createAgentMtlsServer({
      caCertPem: caCert,
      serverCertPem: hubCert,
      serverKeyPem: hubKey,
      repository: repo,
    });
    const reloadLlm: LlmProviderClient = {
      async triageTelemetry(): Promise<LlmTriageOutput> {
        return {
          schema_version: "1.0.0",
          summary: "Tenant vhost config changed; reload nginx",
          severity: "high",
          confidence: 0.9,
          requires_acc: true,
          compatibility_verdict: "RESTART_REQUIRED",
          compatibility_notes: "Reload only; config digest pinned.",
          evidence: [
            {
              source: "vhost_config",
              path: "/etc/nginx/sites-enabled/tenant-a.conf",
              snippet: "server_name tenant-a.example.com;",
            },
          ],
          proposed_plan: {
            action_type: "reload_svc",
            domain: "tenant-a.example.com",
            action_params: {
              target_path: null,
              package_names: null,
              service_name: "nginx",
              vault_job_id: null,
            },
            precondition_digest: "e".repeat(64),
            rationale: "Apply tenant config change",
          },
        };
      },
      async runScopedChatTurn(): Promise<ScopedChatLlmOutput> {
        throw new Error("unused");
      },
    };
    const adminServer = createAdminServer({
      adminToken: ADMIN_TOKEN,
      repository: repo,
      signer,
      llmClient: reloadLlm,
    });
    const tls = { ca: caCert, cert: nodeCert, key: nodeKey };
    const telemetry = buildTelemetry();
    assert.equal(
      (await callMtlsAgentServer(agentServer, "POST", "/api/agent/telemetry", tls, telemetry))
        .statusCode,
      200,
    );
    assert.equal(
      (
        await callMtlsAgentServer(
          agentServer,
          "POST",
          "/api/agent/heartbeat",
          tls,
          buildHeartbeat("0.2.0"),
        )
      ).statusCode,
      200,
    );

    const triage = await callPlainHttpServer(adminServer, "POST", "/api/admin/triage", {
      token: ADMIN_TOKEN,
      body: { node_id: "node-01" },
    });
    assert.equal(triage.statusCode, 200);
    const pending = triage.json["pending_acc_job"] as Record<string, unknown>;
    assert.equal(pending["action_type"], "reload_svc");

    const expected = computePreconditionDigestForPlan(
      "reload_svc",
      "tenant-a.example.com",
      { service_name: "nginx" },
      telemetry,
    );
    assert.equal(expected.ok, true);
    assert.equal(pending["precondition_digest"], expected.ok ? expected.digest : "");
    assert.notEqual(pending["precondition_digest"], "e".repeat(64));
  });

  it("marks expired approved jobs aborted_drift instead of dispatching", async () => {
    const repo = new InMemoryAgentRepository();
    const { publicKeyPem, privateKeyPem } = generateEd25519KeyPairPem();
    const signer = new Ed25519BundleSigner(privateKeyPem, publicKeyPem);
    const agentServer = createAgentMtlsServer({
      caCertPem: caCert,
      serverCertPem: hubCert,
      serverKeyPem: hubKey,
      repository: repo,
    });
    const tls = { ca: caCert, cert: nodeCert, key: nodeKey };
    await callMtlsAgentServer(
      agentServer,
      "POST",
      "/api/agent/heartbeat",
      tls,
      buildHeartbeat("0.2.0"),
    );

    const { job } = await repo.createPendingAccJob({
      nodeId: "node-01",
      domain: "tenant-a.example.com",
      source: "llm_triage",
      summary: "expired test",
      severity: "high",
      confidence: 0.9,
      compatibilityVerdict: "PASSED",
      compatibilityNotes: "n/a",
      evidence: [],
      actionType: "quarantine_file",
      actionParams: {
        target_path: "/var/www/tenant-a/public_html/x.php",
      },
      preconditionDigest: "a".repeat(64),
    });
    const signed = signer.signApprovedAccJob(job, "ops-admin", { ttlSeconds: 60 });
    await repo.approveAccJob(job.id, {
      approvedBy: "ops-admin",
      issuedAt: new Date(signed.issued_at),
      expiresAt: new Date(signed.expires_at),
      preconditionDigest: signed.precondition_digest,
      signature: signed.signature,
    });
    const stored = repo.jobs.get(job.id);
    assert.ok(stored);
    repo.jobs.set(job.id, { ...stored, expiresAt: new Date(Date.now() - 1000) });

    const polled = await callMtlsAgentServer(agentServer, "GET", "/api/agent/jobs/next", tls);
    assert.equal(polled.statusCode, 200);
    assert.equal(polled.json["job"], null);
    assert.equal(repo.jobs.get(job.id)?.status, "aborted_drift");
  });

  it("rolls out signed self-update manifests only to canary nodes", async () => {
    const repo = new InMemoryAgentRepository();
    const { publicKeyPem, privateKeyPem } = generateEd25519KeyPairPem();
    const signer = new Ed25519BundleSigner(privateKeyPem, publicKeyPem);
    const agentServer = createAgentMtlsServer({
      caCertPem: caCert,
      serverCertPem: hubCert,
      serverKeyPem: hubKey,
      repository: repo,
      signer,
    });
    const adminServer = createAdminServer({
      adminToken: ADMIN_TOKEN,
      repository: repo,
      signer,
      llmClient: stubLlm(),
      releases: {
        releasesDir: ".",
        releasePubkey: publicKeyPem,
      },
    });
    const tls = { ca: caCert, cert: nodeCert, key: nodeKey };
    const artifact = Buffer.from("honjo-agent-0.3.0-binary");
    const artifactSha = createHash("sha256").update(artifact).digest("hex");
    const serviceSha = createHash("sha256").update("[Unit]\nDescription=Honjo Agent\n").digest("hex");
    const manifestBytes = Buffer.from(
      JSON.stringify({
        version: "0.3.0",
        sha256: artifactSha,
        service_file: "honjo-agent.service",
        service_sha256: serviceSha,
      }) + "\n",
    );
    const sigBytes = Buffer.from(`${sign(null, manifestBytes, privateKeyPem).toString("base64")}\n`);

    const missingSig = await callPlainHttpServer(
      adminServer,
      "POST",
      "/api/admin/updates/releases",
      {
        token: ADMIN_TOKEN,
        body: {
          version: "0.3.0",
          artifact_base64: artifact.toString("base64"),
          canary_node_ids: ["node-01"],
        },
      },
    );
    assert.equal(missingSig.statusCode, 400);

    const publish = await callPlainHttpServer(
      adminServer,
      "POST",
      "/api/admin/updates/releases",
      {
        token: ADMIN_TOKEN,
        body: {
          version: "0.3.0",
          artifact_base64: artifact.toString("base64"),
          manifest_base64: manifestBytes.toString("base64"),
          signature_base64: sigBytes.toString("base64"),
          canary_node_ids: ["node-01"],
        },
      },
    );
    assert.equal(publish.statusCode, 201);
    const release = publish.json["release"] as Record<string, unknown>;
    assert.equal(release["sha256"], artifactSha);
    assert.equal(release["version"], "0.3.0");

    const hb1 = await callMtlsAgentServer(
      agentServer,
      "POST",
      "/api/agent/heartbeat",
      tls,
      buildHeartbeat("0.2.0"),
    );
    assert.equal(hb1.statusCode, 200);
    const manifest = hb1.json["self_update"] as SelfUpdateManifest;
    assert.equal(validateSelfUpdateManifest(manifest).ok, true);
    assert.equal(verifySignedSelfUpdateManifest(manifest, publicKeyPem), true);
    assert.equal(manifest.node_id, "node-01");
    assert.equal(manifest.version, "0.3.0");
    assert.equal(manifest.sha256, artifactSha);
    assert.equal(
      verifySignedSelfUpdateManifest(
        { ...manifest, sha256: "0".repeat(64) },
        publicKeyPem,
      ),
      false,
    );

    const download = await callMtlsAgentServer(
      agentServer,
      "GET",
      "/api/agent/updates/0.3.0/download",
      tls,
    );
    assert.equal(download.statusCode, 200);
    assert.equal(download.text, artifact.toString("utf8"));
    const missing = await callMtlsAgentServer(
      agentServer,
      "GET",
      "/api/agent/updates/0.9.9/download",
      tls,
    );
    assert.equal(missing.statusCode, 404);

    const hb2 = await callMtlsAgentServer(
      agentServer,
      "POST",
      "/api/agent/heartbeat",
      tls,
      buildHeartbeat("0.3.0"),
    );
    assert.equal(hb2.statusCode, 200);
    assert.equal(hb2.json["self_update"], null);

    const nonCanaryArtifact = Buffer.from("other");
    const nonCanarySha = createHash("sha256").update(nonCanaryArtifact).digest("hex");
    const nonCanaryManifest = Buffer.from(
      JSON.stringify({
        version: "0.4.0",
        sha256: nonCanarySha,
        service_file: "honjo-agent.service",
        service_sha256: serviceSha,
      }) + "\n",
    );
    const nonCanarySig = Buffer.from(
      `${sign(null, nonCanaryManifest, privateKeyPem).toString("base64")}\n`,
    );

    const nonCanary = await callPlainHttpServer(
      adminServer,
      "POST",
      "/api/admin/updates/releases",
      {
        token: ADMIN_TOKEN,
        body: {
          version: "0.4.0",
          artifact_base64: nonCanaryArtifact.toString("base64"),
          manifest_base64: nonCanaryManifest.toString("base64"),
          signature_base64: nonCanarySig.toString("base64"),
          canary_node_ids: ["node-02"],
        },
      },
    );
    assert.equal(nonCanary.statusCode, 201);
    const hb3 = await callMtlsAgentServer(
      agentServer,
      "POST",
      "/api/agent/heartbeat",
      tls,
      buildHeartbeat("0.3.0"),
    );
    assert.equal(hb3.json["self_update"], null);
    const deniedDownload = await callMtlsAgentServer(
      agentServer,
      "GET",
      "/api/agent/updates/0.4.0/download",
      tls,
    );
    assert.equal(deniedDownload.statusCode, 404);

    const unauth = await callPlainHttpServer(adminServer, "POST", "/api/admin/updates/releases", {
      body: {
        version: "1.0.0",
        artifact_base64: artifact.toString("base64"),
        canary_node_ids: ["node-01"],
      },
    });
    assert.equal(unauth.statusCode, 401);
  });
});
