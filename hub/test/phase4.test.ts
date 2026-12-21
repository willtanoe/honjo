import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  Ed25519BundleSigner,
  generateEd25519KeyPairPem,
  type DiagnosticResult,
  type DiagnosticTask,
  type ExecutionResult,
  PrismaAgentRepository,
  type PrismaClientLike,
  type PrismaDelegate,
  type PrismaTxLike,
  type TelemetryPayload,
  verifySignedExecutionBundle,
} from "../src/index.ts";

type Row = Record<string, unknown>;

interface FakePrismaState {
  readonly tables: Record<string, Row[]>;
}

function matchesWhere(row: Row, where: Record<string, unknown> | undefined): boolean {
  if (!where) {
    return true;
  }
  for (const [key, expected] of Object.entries(where)) {
    if (key === "nodeId_domain" && expected && typeof expected === "object") {
      const composite = expected as { nodeId?: unknown; domain?: unknown };
      if (row["nodeId"] !== composite.nodeId || row["domain"] !== composite.domain) {
        return false;
      }
      continue;
    }
    const actual = row[key];
    if (expected && typeof expected === "object" && !(expected instanceof Date)) {
      const filter = expected as { gt?: Date; gte?: Date; lte?: Date; equals?: unknown };
      if (filter.gt instanceof Date) {
        if (!(actual instanceof Date) || actual.getTime() <= filter.gt.getTime()) {
          return false;
        }
        continue;
      }
      if (filter.gte instanceof Date) {
        if (!(actual instanceof Date) || actual.getTime() < filter.gte.getTime()) {
          return false;
        }
        continue;
      }
      if (filter.lte instanceof Date) {
        if (!(actual instanceof Date) || actual.getTime() > filter.lte.getTime()) {
          return false;
        }
        continue;
      }
      if ("equals" in filter) {
        if (actual !== filter.equals) {
          return false;
        }
        continue;
      }
      if (Array.isArray((filter as { in?: unknown }).in)) {
        if (!(filter as { in: unknown[] }).in.includes(actual)) {
          return false;
        }
        continue;
      }
    }
    if (actual instanceof Date && expected instanceof Date) {
      if (actual.getTime() !== expected.getTime()) {
        return false;
      }
      continue;
    }
    if (actual !== expected) {
      return false;
    }
  }
  return true;
}

function sortRows(rows: Row[], orderBy: Record<string, unknown> | undefined): Row[] {
  if (!orderBy) {
    return rows;
  }
  const [field, direction] = Object.entries(orderBy)[0] ?? [];
  if (!field) {
    return rows;
  }
  const multiplier = direction === "desc" ? -1 : 1;
  return [...rows].sort((a, b) => {
    const av = a[field];
    const bv = b[field];
    const an = av instanceof Date ? av.getTime() : av;
    const bn = bv instanceof Date ? bv.getTime() : bv;
    if (an === bn) {
      return 0;
    }
    if (typeof an === "number" && typeof bn === "number") {
      return (an - bn) * multiplier;
    }
    return String(an) < String(bn) ? -1 * multiplier : 1 * multiplier;
  });
}

function makeDelegate(tables: Record<string, Row[]>, tableName: string): PrismaDelegate {
  const rows = () => tables[tableName] as Row[];
  return {
    async create(args) {
      const row = { ...args.data } as Row;
      rows().push(row);
      return row;
    },
    async upsert(args) {
      const existing = rows().find((row) => matchesWhere(row, args.where));
      if (existing) {
        Object.assign(existing, args.update);
        return existing;
      }
      const created = { ...args.create } as Row;
      rows().push(created);
      return created;
    },
    async findUnique(args) {
      const row = rows().find((candidate) => matchesWhere(candidate, args.where)) ?? null;
      if (!row) {
        return null;
      }
      if (tableName === "chatSession" && args.include?.["messages"]) {
        const include = args.include["messages"] as { orderBy?: Record<string, unknown> };
        const messages = (tables["chatMessage"] ?? [])
          .filter((message) => message["sessionId"] === row["id"])
          .map((message) => ({ ...message }));
        return { ...row, messages: sortRows(messages, include.orderBy) };
      }
      return { ...row };
    },
    async findFirst(args) {
      const matches = sortRows(
        rows().filter((row) => matchesWhere(row, args?.where)),
        args?.orderBy,
      );
      return matches[0] ? { ...matches[0] } : null;
    },
    async findMany(args) {
      return sortRows(
        rows().filter((row) => matchesWhere(row, args?.where)),
        args?.orderBy,
      ).map((row) => ({ ...row }));
    },
    async update(args) {
      const existing = rows().find((row) => matchesWhere(row, args.where));
      if (!existing) {
        throw new Error(`update: row not found in ${tableName}`);
      }
      Object.assign(existing, args.data);
      return { ...existing };
    },
    async updateMany(args) {
      let count = 0;
      for (const row of rows()) {
        if (matchesWhere(row, args.where)) {
          Object.assign(row, args.data);
          count += 1;
        }
      }
      return { count };
    },
    async count(args) {
      return rows().filter((row) => matchesWhere(row, args?.where)).length;
    },
  };
}

function fakePrisma(): { readonly client: PrismaClientLike; readonly state: FakePrismaState } {
  const tables: Record<string, Row[]> = {
    node: [],
    domainInventory: [],
    telemetrySnapshot: [],
    finding: [],
    job: [],
    diagnosticJob: [],
    chatSession: [],
    chatMessage: [],
    updateRelease: [],
    assetProfile: [],
    itopBaselineImport: [],
    itopBaselineRow: [],
    reportArtifact: [],
    nodeHealthState: [],
    healthAlert: [],
    auditLog: [],
  };
  const tx: PrismaTxLike = {
    node: makeDelegate(tables, "node"),
    domainInventory: makeDelegate(tables, "domainInventory"),
    telemetrySnapshot: makeDelegate(tables, "telemetrySnapshot"),
    finding: makeDelegate(tables, "finding"),
    job: makeDelegate(tables, "job"),
    diagnosticJob: makeDelegate(tables, "diagnosticJob"),
    chatSession: makeDelegate(tables, "chatSession"),
    chatMessage: makeDelegate(tables, "chatMessage"),
    updateRelease: makeDelegate(tables, "updateRelease"),
    assetProfile: makeDelegate(tables, "assetProfile"),
    itopBaselineImport: makeDelegate(tables, "itopBaselineImport"),
    itopBaselineRow: makeDelegate(tables, "itopBaselineRow"),
    reportArtifact: makeDelegate(tables, "reportArtifact"),
    nodeHealthState: makeDelegate(tables, "nodeHealthState"),
    healthAlert: makeDelegate(tables, "healthAlert"),
    auditLog: makeDelegate(tables, "auditLog"),
  };
  return {
    client: {
      async $transaction<T>(fn: (inner: PrismaTxLike) => Promise<T>): Promise<T> {
        return fn(tx);
      },
    },
    state: { tables },
  };
}

const IDENTITY = { nodeId: "node-01", certFingerprintSha256: "AA:BB:CC" };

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
        path: "/var/www/tenant-a/public_html/uploads/shell.php",
        change_type: "created",
        sha256: "a".repeat(64),
        size_bytes: 20,
        modified_at: "2026-12-18T10:59:30Z",
      },
    ],
    persistence: { cron_entries: [], systemd_units: ["nginx.service"] },
    collector_warnings: [],
    service_config_digests: [{ service_name: "nginx", digest: "b".repeat(64) }],
    hardware_info: {
      brand: "Dell Inc.",
      model: "PowerEdge R640",
      serial_number: "ABC1234",
      cpu_cores: 8,
      ram_total_mb: 16384,
      ip_addresses: ["10.0.2.15"],
    },
    active_services: ["php-fpm", "mariadb"],
  };
}

function buildDiagnosticTask(): DiagnosticTask {
  return {
    schema_version: "1.0.0",
    job_id: "diag-001",
    job_kind: "diagnostic",
    domain: "tenant-a.example.com",
    scoped_docroot: "/var/www/tenant-a/public_html",
    vhost_config_path: "/etc/nginx/sites-enabled/tenant-a.conf",
    tool: "read_file_snippet",
    args: { path: "/var/www/tenant-a/public_html/uploads/shell.php", start_line: 1, end_line: 5 },
    issued_at: "2026-12-18T11:00:00Z",
    expires_at: "2026-12-18T11:15:00Z",
  };
}

describe("Phase 4: PrismaAgentRepository persistence", () => {
  it("persists telemetry, ACC jobs, execution dispatch/result, and audit logs", async () => {
    const { client } = fakePrisma();
    const repo = new PrismaAgentRepository(client);

    await repo.recordTelemetry(IDENTITY, buildTelemetry(), new Date("2026-12-18T11:00:00Z"));
    const domain = await repo.findDomainScope("tenant-a.example.com");
    assert.equal(domain?.nodeId, "node-01");
    assert.equal(domain?.docroot, "/var/www/tenant-a/public_html");

    const snapshot = await repo.getLatestTelemetrySnapshot("node-01");
    assert.equal(snapshot?.serviceConfigDigestsJson.length, 1);
    assert.equal(snapshot?.webrootDeltasJson.length, 1);

    const summary = await repo.getFleetSummary(new Date("2026-12-18T11:01:00Z"));
    assert.deepEqual(summary, { totalNodes: 1, onlineNodes: 1, pendingAccCount: 0 });

    const findingOnly = await repo.recordFindingOnly(
      {
        nodeId: "node-01",
        domain: "tenant-a.example.com",
        source: "deterministic",
        summary: "suspicious delta",
        severity: "medium",
        confidence: 0.7,
        compatibilityVerdict: "PASSED",
        compatibilityNotes: "n/a",
        evidence: [{ source: "webroot", path: "/x", snippet: "<?php" }],
      },
      new Date("2026-12-18T11:01:00Z"),
    );
    assert.equal(findingOnly.nodeId, "node-01");

    const created = await repo.createPendingAccJob(
      {
        nodeId: "node-01",
        domain: "tenant-a.example.com",
        source: "llm_triage",
        summary: "quarantine shell",
        severity: "critical",
        confidence: 0.95,
        compatibilityVerdict: "PASSED",
        compatibilityNotes: "reversible",
        evidence: [{ source: "webroot", path: "/shell.php", snippet: "<?php" }],
        actionType: "quarantine_file",
        actionParams: {
          target_path: "/var/www/tenant-a/public_html/uploads/shell.php",
        },
        preconditionDigest: "c".repeat(64),
        ttlSeconds: 600,
      },
      new Date("2026-12-18T11:02:00Z"),
    );
    assert.equal(created.job.status, "pending_acc");
    assert.equal(created.job.accDecision, "pending");
    assert.equal(created.job.findingId, created.finding.id);

    const pendingList = await repo.listAccJobs({ status: "pending_acc", severity: "critical" });
    assert.equal(pendingList.length, 1);
    assert.equal((await repo.listAccJobs({ status: "approved" })).length, 0);
    assert.equal((await repo.getAccJob(created.job.id))?.id, created.job.id);

    const { publicKeyPem, privateKeyPem } = generateEd25519KeyPairPem();
    const signer = new Ed25519BundleSigner(privateKeyPem, publicKeyPem);
    const signed = signer.signApprovedAccJob(created.job, "ops-admin", {
      now: new Date("2026-12-18T11:03:00Z"),
      ttlSeconds: 600,
    });
    const approved = await repo.approveAccJob(created.job.id, {
      approvedBy: "ops-admin",
      issuedAt: new Date(signed.issued_at),
      expiresAt: new Date(signed.expires_at),
      preconditionDigest: signed.precondition_digest,
      signature: signed.signature,
    });
    assert.equal(approved.status, "approved");
    assert.equal(approved.accDecision, "approved");

    const bundle = await repo.claimNextApprovedExecutionJob(
      IDENTITY,
      new Date("2026-12-18T11:04:00Z"),
    );
    assert.ok(bundle);
    assert.equal(bundle.job_id, created.job.id);
    assert.equal(bundle.action_type, "quarantine_file");
    assert.equal(verifySignedExecutionBundle(bundle, publicKeyPem), true);
    assert.equal((await repo.getAccJob(created.job.id))?.status, "running");
    assert.equal(
      await repo.claimNextApprovedExecutionJob(IDENTITY, new Date("2026-12-18T11:04:00Z")),
      null,
    );

    const result: ExecutionResult = {
      schema_version: "1.0.0",
      job_id: created.job.id,
      status: "verified",
      action_type: "quarantine_file",
      completed_at: "2026-12-18T11:05:00Z",
      detail: "quarantined",
      precondition_digest_observed: signed.precondition_digest,
      rollback_performed: false,
      post_check: { http_status: null, service_active: null, detail: "vault ok" },
    };
    const completed = await repo.completeExecutionJob(IDENTITY, created.job.id, result);
    assert.equal(completed?.status, "verified");
    assert.equal(completed?.executionResult?.status, "verified");
    assert.equal(
      await repo.completeExecutionJob(
        { nodeId: "node-02", certFingerprintSha256: "ZZ" },
        created.job.id,
        result,
      ),
      null,
    );

    const rejectedJob = await repo.createPendingAccJob(
      {
        nodeId: "node-01",
        domain: null,
        source: "llm_triage",
        summary: "reject me",
        severity: "low",
        confidence: 0.5,
        compatibilityVerdict: "PASSED",
        compatibilityNotes: "n/a",
        evidence: [],
        actionType: "reload_svc",
        actionParams: { service_name: "nginx" },
        preconditionDigest: "d".repeat(64),
      },
      new Date("2026-12-18T11:03:00Z"),
    );
    const rejected = await repo.rejectAccJob(rejectedJob.job.id, {
      rejectedBy: "ops-admin",
      reason: "false positive",
      now: new Date("2026-12-18T11:04:00Z"),
    });
    assert.equal(rejected.status, "rejected");
    assert.equal(rejected.rejectedReason, "false positive");

    const expiredJob = await repo.createPendingAccJob(
      {
        nodeId: "node-01",
        domain: null,
        source: "llm_triage",
        summary: "expires",
        severity: "medium",
        confidence: 0.8,
        compatibilityVerdict: "PASSED",
        compatibilityNotes: "n/a",
        evidence: [],
        actionType: "reload_svc",
        actionParams: { service_name: "nginx" },
        preconditionDigest: "e".repeat(64),
      },
      new Date("2026-12-18T11:05:00Z"),
    );
    const expiredSigned = signer.signApprovedAccJob(expiredJob.job, "ops-admin", {
      now: new Date("2026-12-18T11:06:00Z"),
      ttlSeconds: 60,
    });
    await repo.approveAccJob(expiredJob.job.id, {
      approvedBy: "ops-admin",
      issuedAt: new Date(expiredSigned.issued_at),
      expiresAt: new Date(Date.parse(expiredSigned.expires_at) - 120_000),
      preconditionDigest: expiredSigned.precondition_digest,
      signature: expiredSigned.signature,
    });
    assert.equal(
      await repo.claimNextApprovedExecutionJob(IDENTITY, new Date("2026-12-18T11:06:00Z")),
      null,
    );
    assert.equal((await repo.getAccJob(expiredJob.job.id))?.status, "aborted_drift");

    const audit = await repo.appendAuditLog(
      {
        actorType: "admin",
        actorId: "ops-admin",
        action: "manual.note",
        nodeId: "node-01",
        metadataJson: { note: "ok" },
      },
      new Date("2026-12-18T11:06:00Z"),
    );
    assert.equal(audit.action, "manual.note");
  });

  it("persists asset profiles and exported timestamps", async () => {
    const { client } = fakePrisma();
    const repo = new PrismaAgentRepository(client);
    const now = new Date("2026-12-18T11:00:00Z");
    await repo.recordHeartbeat(
      IDENTITY,
      {
        schema_version: "1.0.0",
        sent_at: "2026-12-18T11:00:00Z",
        agent_version: "0.3.0",
        hostname: "shared-01",
        uptime_seconds: 7200,
        load_avg_1m: 0.1,
        mem_total_bytes: 1_000,
        mem_available_bytes: 500,
      },
      now,
    );
    await repo.recordTelemetry(IDENTITY, buildTelemetry(), now);

    const saved = await repo.upsertAssetProfile(
      "node-01",
      {
        assetName: "web-01",
        codename: "WEB01",
        organization: "Acme",
        location: "DC1",
        environment: "production",
        serialOverride: "OVR-1",
        notes: "primary",
      },
      now,
    );
    assert.equal(saved.assetName, "web-01");
    const patched = await repo.upsertAssetProfile("node-01", { notes: "updated" }, now);
    assert.equal(patched.notes, "updated");
    assert.equal(patched.assetName, "web-01");

    const assets = await repo.listAssetNodes();
    assert.equal(assets.length, 1);
    assert.equal(assets[0]?.profile?.assetName, "web-01");
    assert.equal(assets[0]?.latestTelemetry?.hardwareInfoJson?.brand, "Dell Inc.");
    assert.deepEqual(assets[0]?.latestTelemetry?.activeServicesJson, [
      "php-fpm",
      "mariadb",
    ]);

    await repo.markAssetProfilesExported(["node-01", "node-01"], now);
    const exported = await repo.getAssetProfile("node-01");
    assert.equal(exported?.lastExportedAt?.getTime(), now.getTime());
  });

  it("persists iTop baseline imports and rows", async () => {
    const { client } = fakePrisma();
    const repo = new PrismaAgentRepository(client);
    const now = new Date("2026-12-18T11:00:00Z");
    const saved = await repo.saveItopBaselineImport(
      {
        assetType: "servers",
        filename: "itop-old.csv",
        headers: ["name", "serialnumber", "managementip", "extra_note"],
        rows: [
          {
            reconciliationKey: "sn:abc1234",
            serialNumber: "ABC1234",
            hostname: "web-01",
            managementIp: "10.0.2.15",
            rawRowJson: {
              name: "web-01",
              serialnumber: "ABC1234",
              managementip: "10.0.2.15",
              extra_note: "owned-by-other-team",
            },
          },
        ],
        uploadedBy: "ops-admin",
      },
      now,
    );
    assert.equal(saved.rowCount, 1);
    assert.deepEqual(saved.headersJson, ["name", "serialnumber", "managementip", "extra_note"]);

    const snapshot = await repo.getLatestItopBaseline("servers");
    assert.equal(snapshot?.import.id, saved.id);
    assert.equal(snapshot?.rows.length, 1);
    assert.equal(snapshot?.rows[0]?.rawRowJson["extra_note"], "owned-by-other-team");
    assert.equal(await repo.getLatestItopBaseline("domains"), null);
  });

  it("persists diagnostic jobs, scoped chat sessions, and update canary releases", async () => {
    const { client } = fakePrisma();
    const repo = new PrismaAgentRepository(client);
    await repo.recordHeartbeat(
      IDENTITY,
      {
        schema_version: "1.0.0",
        sent_at: "2026-12-18T11:00:00Z",
        agent_version: "0.2.0",
        hostname: "shared-01",
        uptime_seconds: 7200,
        load_avg_1m: 0.1,
        mem_total_bytes: 1_000,
        mem_available_bytes: 500,
      },
      new Date("2026-12-18T11:00:00Z"),
    );

    const session = await repo.createChatSession(
      {
        domain: "tenant-a.example.com",
        nodeId: "node-01",
        scopedDocroot: "/var/www/tenant-a/public_html",
        vhostConfigPath: "/etc/nginx/sites-enabled/tenant-a.conf",
        createdBy: "ops-admin",
      },
      new Date("2026-12-18T11:00:00Z"),
    );
    await repo.appendChatMessage(
      { sessionId: session.id, role: "user", content: "inspect shell" },
      new Date("2026-12-18T11:00:01Z"),
    );

    const task = buildDiagnosticTask();
    await repo.enqueueDiagnosticJob("node-01", task, session.id, new Date("2026-12-18T11:00:02Z"));
    assert.equal((await repo.getDiagnosticJob(task.job_id))?.status, "queued");
    assert.equal(
      await repo.claimNextDiagnosticJob(
        { nodeId: "node-02", certFingerprintSha256: "ZZ" },
        new Date("2026-12-18T11:00:03Z"),
      ),
      null,
    );
    const claimed = await repo.claimNextDiagnosticJob(
      IDENTITY,
      new Date("2026-12-18T11:00:03Z"),
    );
    assert.deepEqual(claimed, {
      ...task,
      issued_at: "2026-12-18T11:00:00.000Z",
      expires_at: "2026-12-18T11:15:00.000Z",
    });
    assert.equal((await repo.getDiagnosticJob(task.job_id))?.status, "dispatched");
    assert.equal(
      await repo.claimNextDiagnosticJob(IDENTITY, new Date("2026-12-18T11:00:04Z")),
      null,
    );

    const diagResult: DiagnosticResult = {
      schema_version: "1.0.0",
      completed_at: "2026-12-18T11:00:05Z",
      status: "ok",
      tool: "read_file_snippet",
      output: "line1",
      truncated: false,
    };
    const completed = await repo.completeDiagnosticJob(
      IDENTITY,
      task.job_id,
      diagResult,
      new Date("2026-12-18T11:00:05Z"),
    );
    assert.equal(completed?.status, "completed");
    const fetchedSession = await repo.getChatSession(session.id);
    assert.equal(fetchedSession?.messages.length, 2);
    assert.equal(fetchedSession?.messages[1]?.role, "tool_result");

    const artifactV1 = Buffer.from("agent-0.3.0");
    const publishedV1 = await repo.publishUpdateRelease(
      { version: "0.3.0", artifact: artifactV1, canaryNodeIds: ["node-01", "node-01"] },
      new Date("2026-12-18T11:01:00Z"),
    );
    assert.equal(publishedV1.canaryNodeIds.length, 1);
    await repo.publishUpdateRelease(
      { version: "0.4.0", artifact: Buffer.from("agent-0.4.0"), canaryNodeIds: ["node-02"] },
      new Date("2026-12-18T11:02:00Z"),
    );
    const releases = await repo.listUpdateReleases();
    assert.deepEqual(
      releases.map((r) => r.version),
      ["0.4.0", "0.3.0"],
    );

    const canary = await repo.getCanaryUpdateRelease(
      "node-01",
      new Date("2026-12-18T11:03:00Z"),
    );
    assert.equal(canary?.version, "0.3.0");
    const artifact = await repo.getUpdateArtifact(IDENTITY, "0.3.0");
    assert.equal(artifact?.toString("utf8"), "agent-0.3.0");
    assert.equal(await repo.getUpdateArtifact(IDENTITY, "0.4.0"), null);
    assert.equal(await repo.getUpdateArtifact({ ...IDENTITY, nodeId: "node-02" }, "0.3.0"), null);
  });
});
