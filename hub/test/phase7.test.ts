import assert from "node:assert/strict";
import { mkdtempSync, existsSync, readFileSync, rmSync } from "node:fs";
import { Agent as HttpAgent, request as httpRequest, type Server as HttpServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { duplexPair } from "node:stream";
import { inflateRawSync } from "node:zlib";
import { describe, it } from "node:test";
import {
  aggregateLaptri,
  buildLaptriXlsx,
  createAdminServer,
  createLlmNarrativeDrafter,
  Ed25519BundleSigner,
  generateEd25519KeyPairPem,
  generateLaptriXlsx,
  InMemoryAgentRepository,
  LAPTRI_SHEET_NAMES,
  LAPTRI_XLSX_MIME,
  sanitizeExcelText,
  validateLaptriNarrative,
  type AccJobRecord,
  type LaptriNarrative,
  type LlmProviderClient,
  type TelemetryPayload,
} from "../src/index.ts";

const ADMIN_TOKEN = "honjo-phase7-admin-secret-token";
const IDENTITY = { nodeId: "node-01", certFingerprintSha256: "FP" };

interface CallResult {
  readonly statusCode: number;
  readonly text: string;
  readonly bytes: Buffer;
  readonly headers: Record<string, string | string[] | undefined>;
}

function callAdmin(
  server: HttpServer,
  method: string,
  path: string,
  options?: { readonly token?: string; readonly body?: unknown },
): Promise<CallResult> {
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
    const req = httpRequest(
      { hostname: "localhost", method, path, headers, agent: customAgent },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () => {
          const bytes = Buffer.concat(chunks);
          resolvePromise({
            statusCode: res.statusCode ?? 0,
            text: bytes.toString("utf8"),
            bytes,
            headers: res.headers as Record<string, string | string[] | undefined>,
          });
        });
      },
    );
    req.on("error", rejectPromise);
    if (rawBody.length > 0) {
      req.write(rawBody);
    }
    req.end();
  });
}

function readZipEntries(zip: Buffer): Map<string, Buffer> {
  const entries = new Map<string, Buffer>();
  let offset = 0;
  while (offset + 30 <= zip.length && zip.readUInt32LE(offset) === 0x04034b50) {
    const method = zip.readUInt16LE(offset + 8);
    const compressedSize = zip.readUInt32LE(offset + 18);
    const nameLength = zip.readUInt16LE(offset + 26);
    const extraLength = zip.readUInt16LE(offset + 28);
    const name = zip.subarray(offset + 30, offset + 30 + nameLength).toString("utf8");
    const dataStart = offset + 30 + nameLength + extraLength;
    const raw = zip.subarray(dataStart, dataStart + compressedSize);
    entries.set(name, method === 8 ? inflateRawSync(raw) : Buffer.from(raw));
    offset = dataStart + compressedSize;
  }
  return entries;
}

function xmlUnescape(value: string): string {
  return value
    .replaceAll("&apos;", "'")
    .replaceAll("&quot;", '"')
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&amp;", "&");
}

function buildTelemetry(assetName: string): TelemetryPayload {
  void assetName;
  return {
    schema_version: "1.0.0",
    collected_at: "2026-01-01T00:00:00Z",
    agent_version: "0.3.0",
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
    os_packages: [],
    webroot_deltas: [],
    persistence: { cron_entries: [], systemd_units: [] },
    collector_warnings: [],
    service_config_digests: [],
    hardware_info: {
      brand: "Dell Inc.",
      model: "R640",
      serial_number: "ABC123",
      cpu_cores: 8,
      ram_total_mb: 16384,
      ip_addresses: ["10.0.0.1"],
    },
    active_services: ["nginx", "php-fpm"],
  };
}

async function seedRepository(): Promise<{ repo: InMemoryAgentRepository; now: Date }> {
  const repo = new InMemoryAgentRepository();
  const seedTime = new Date("2026-01-01T00:00:00Z");
  await repo.recordTelemetry(IDENTITY, buildTelemetry("=CMD()"), seedTime);
  await repo.upsertAssetProfile(
    "node-01",
    {
      assetName: "=CMD()",
      codename: "+WEB01",
      organization: "Acme",
      location: "DC1",
      environment: "production",
    },
    seedTime,
  );
  return { repo, now: new Date("2026-12-31T12:00:00Z") };
}

function sampleJob(overrides: Partial<AccJobRecord>): AccJobRecord {
  return {
    id: "job-default",
    nodeId: "node-01",
    findingId: null,
    domain: "tenant-a.example.com",
    summary: "Suspicious file action",
    severity: "high",
    compatibilityVerdict: "PASSED",
    compatibilityNotes: "ok",
    evidence: [],
    status: "verified",
    accDecision: "approved",
    actionType: "quarantine_file",
    actionParams: { target_path: "/var/www/tenant-a/public_html/x.php" },
    preconditionDigest: "a".repeat(64),
    issuedAt: new Date("2026-11-01T00:00:00Z"),
    expiresAt: new Date("2026-11-01T00:15:00Z"),
    approvedBy: "ops-admin",
    rejectedBy: null,
    rejectedReason: null,
    signature: "sig",
    executionResult: {
      schema_version: "1.0.0",
      job_id: "job-default",
      status: "verified",
      action_type: "quarantine_file",
      completed_at: "2026-11-01T00:05:00Z",
      detail: "quarantined",
      precondition_digest_observed: "a".repeat(64),
      rollback_performed: false,
      post_check: { http_status: 200, service_active: true, detail: "ok" },
    },
    createdAt: new Date("2026-11-01T00:00:00Z"),
    updatedAt: new Date("2026-11-01T00:05:00Z"),
    ...overrides,
  };
}

describe("Phase 7: Laptri schema, aggregator, drafter, and xlsx builder", () => {
  it("validates strict laptri narrative schema", () => {
    const valid: LaptriNarrative = {
      executive_summary: "Laporan triwulan menunjukkan operasional stabil.",
      key_highlights: ["Total nodes 1"],
      anomaly_flags: [],
      recommendations: ["Review DRIFT rows"],
    };
    assert.equal(validateLaptriNarrative(valid).ok, true);
    assert.equal(
      validateLaptriNarrative({ ...valid, unexpected: true }).ok,
      false,
    );
    assert.equal(
      validateLaptriNarrative({
        executive_summary: "short",
        key_highlights: [],
        anomaly_flags: [],
        recommendations: [],
      }).ok,
      false,
    );
  });

  it("filters findings, jobs, and audit logs by report period", async () => {
    const { repo } = await seedRepository();
    await repo.createPendingAccJob(
      {
        nodeId: "node-01",
        domain: "tenant-a.example.com",
        source: "llm_triage",
        summary: "In-period finding",
        severity: "high",
        confidence: 0.9,
        compatibilityVerdict: "PASSED",
        compatibilityNotes: "ok",
        evidence: [],
        actionType: "quarantine_file",
        actionParams: { target_path: "/var/www/tenant-a/public_html/a.php" },
        preconditionDigest: "b".repeat(64),
      },
      new Date("2026-11-10T10:00:00Z"),
    );
    await repo.recordFindingOnly(
      {
        nodeId: "node-01",
        domain: "tenant-a.example.com",
        source: "deterministic",
        summary: "Out-of-period finding",
        severity: "low",
        confidence: 0.4,
        compatibilityVerdict: "PASSED",
        compatibilityNotes: "ok",
        evidence: [],
      },
      new Date("2026-08-01T10:00:00Z"),
    );
    const inPeriodJob = sampleJob({
      id: "job-in",
      createdAt: new Date("2026-11-15T10:00:00Z"),
      updatedAt: new Date("2026-11-15T10:05:00Z"),
    });
    const outPeriodJob = sampleJob({
      id: "job-out",
      createdAt: new Date("2026-07-01T10:00:00Z"),
      updatedAt: new Date("2026-07-01T10:05:00Z"),
    });
    repo.jobs.set(inPeriodJob.id, inPeriodJob);
    repo.jobs.set(outPeriodJob.id, outPeriodJob);
    await repo.appendAuditLog(
      {
        actorType: "admin",
        actorId: "ops-admin",
        action: "test.in_period",
        metadataJson: {},
      },
      new Date("2026-12-01T00:00:00Z"),
    );
    await repo.appendAuditLog(
      {
        actorType: "admin",
        actorId: "ops-admin",
        action: "test.out_period",
        metadataJson: {},
      },
      new Date("2026-06-01T00:00:00Z"),
    );

    const aggregate = await aggregateLaptri(
      repo,
      {
        periodStart: new Date("2026-10-01T00:00:00.000Z"),
        periodEnd: new Date("2026-12-31T23:59:59.999Z"),
      },
      new Date("2026-12-31T23:59:59.999Z"),
    );
    assert.equal(aggregate.fleet.total_nodes, 1);
    assert.equal(aggregate.fleet.domains_inventory, 1);
    assert.equal(aggregate.fleet.asset_profiles, 1);
    assert.equal(aggregate.fleet.findings_in_period, 1, "only the in-period finding-only record");
    assert.equal(aggregate.fleet.jobs_in_period, 2, "created pending job + manually seeded in-period job");
    assert.equal(aggregate.jobs_by_status["verified"], 1);
    assert.equal(aggregate.jobs_by_status["pending_acc"], 1);
    assert.ok(!aggregate.incidents.some((item) => item.id === "job-out"));
    assert.equal(aggregate.audit_logs.filter((log) => log.action === "test.in_period").length, 1);
    assert.equal(aggregate.audit_logs.filter((log) => log.action === "test.out_period").length, 0);
  });

  it("sanitizes formula-prefixed Excel text cells", () => {
    assert.equal(sanitizeExcelText("=SUM(A1:A2)"), "'=SUM(A1:A2)");
    assert.equal(sanitizeExcelText("+cmd"), "'+cmd");
    assert.equal(sanitizeExcelText("-2+3"), "'-2+3");
    assert.equal(sanitizeExcelText("@SUM"), "'@SUM");
    assert.equal(sanitizeExcelText("normal"), "normal");
  });

  it("builds a valid 3-sheet xlsx with bold frozen header, widths, and formula sanitization", async () => {
    const { repo, now } = await seedRepository();
    const aggregate = await aggregateLaptri(
      repo,
      {
        periodStart: new Date("2026-10-01T00:00:00.000Z"),
        periodEnd: new Date("2026-12-31T23:59:59.999Z"),
      },
      now,
    );
    const narrative: LaptriNarrative = {
      executive_summary: "Laporan triwulan Q4 2026 untuk satu node operasional.",
      key_highlights: ["=SUM(A1:A2) highlight"],
      anomaly_flags: ["No anomaly flags in period."],
      recommendations: ["+review baseline drift"],
    };
    const xlsx = buildLaptriXlsx(aggregate, narrative, "=Laptri Q4");
    assert.equal(xlsx.subarray(0, 2).toString("latin1"), "PK");

    const entries = readZipEntries(xlsx);
    for (const required of [
      "[Content_Types].xml",
      "_rels/.rels",
      "xl/workbook.xml",
      "xl/_rels/workbook.xml.rels",
      "xl/styles.xml",
      "xl/worksheets/sheet1.xml",
      "xl/worksheets/sheet2.xml",
      "xl/worksheets/sheet3.xml",
    ]) {
      assert.ok(entries.has(required), `missing entry ${required}`);
    }
    const workbookXml = xmlUnescape(entries.get("xl/workbook.xml")?.toString("utf8") ?? "");
    for (const sheetName of LAPTRI_SHEET_NAMES) {
      assert.ok(workbookXml.includes(sheetName), `missing sheet ${sheetName}`);
    }
    const stylesXml = entries.get("xl/styles.xml")?.toString("utf8") ?? "";
    assert.ok(stylesXml.includes("<b/>"));

    const sheet1 = entries.get("xl/worksheets/sheet1.xml")?.toString("utf8") ?? "";
    assert.ok(sheet1.includes('<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>'));
    assert.ok(sheet1.includes("<cols>"));
    assert.ok(sheet1.includes('s="1"'));
    const decoded1 = xmlUnescape(sheet1);
    assert.ok(decoded1.includes("Report"));
    assert.ok(decoded1.includes("'=SUM(A1:A2) highlight"));
    assert.ok(decoded1.includes("'+review baseline drift"));
    assert.ok(!decoded1.includes(">=SUM"));

    const sheet2 = entries.get("xl/worksheets/sheet2.xml")?.toString("utf8") ?? "";
    const decoded2 = xmlUnescape(sheet2);
    assert.ok(decoded2.includes("Node ID"));
    assert.ok(decoded2.includes("Global PHP"));
    assert.ok(decoded2.includes("Sites"));
    assert.ok(decoded2.includes("'=CMD()"));
    assert.ok(decoded2.includes("'+WEB01"));

    const sheet3 = entries.get("xl/worksheets/sheet3.xml")?.toString("utf8") ?? "";
    assert.ok(xmlUnescape(sheet3).includes("Record ID"));
    assert.ok(xmlUnescape(sheet3).includes("Execution Status"));

    for (const xml of [sheet1, sheet2, sheet3]) {
      assert.ok(!xml.includes("<f>"), "formula tags must never be emitted");
    }
  });

  it("drafts narrative through LLM caller using only aggregate facts", async () => {
    const { repo, now } = await seedRepository();
    const aggregate = await aggregateLaptri(
      repo,
      {
        periodStart: new Date("2026-10-01T00:00:00.000Z"),
        periodEnd: new Date("2026-12-31T23:59:59.999Z"),
      },
      now,
    );
    let capturedFacts: Record<string, unknown> | null = null;
    const drafter = createLlmNarrativeDrafter(async ({ facts }) => {
      capturedFacts = facts;
      return {
        executive_summary: "Narasi eksekutif Laptri Q4 2026 berdasarkan fakta agregasi.",
        key_highlights: ["Total nodes 1"],
        anomaly_flags: [],
        recommendations: ["Review iTop baseline"],
      };
    });
    const narrative = await drafter.draft({ aggregate, title: "Laptri Q4 2026" });
    assert.ok(capturedFacts);
    assert.equal((capturedFacts as { fleet: { total_nodes: number } }).fleet.total_nodes, 1);
    assert.equal(JSON.stringify(capturedFacts).includes("evidence"), false);
    assert.equal(narrative.key_highlights.length, 1);
  });

  it("generates and stores a report artifact end to end", async () => {
    const dir = mkdtempSync(join(tmpdir(), "honjo-phase7-"));
    const previous = process.env["HONJO_REPORT_STORAGE_DIR"];
    process.env["HONJO_REPORT_STORAGE_DIR"] = dir;
    try {
      const { repo, now } = await seedRepository();
      const generated = await generateLaptriXlsx(
        repo,
        {
          periodStart: "2026-10-01",
          periodEnd: "2026-12-31",
          title: "Laptri Q4 2026",
          actor: "ops-admin",
        },
        undefined,
        now,
      );
      assert.equal(generated.artifact.mimeType, LAPTRI_XLSX_MIME);
      assert.ok(existsSync(generated.artifact.storagePath));
      assert.equal(readFileSync(generated.artifact.storagePath).subarray(0, 2).toString("latin1"), "PK");
      assert.deepEqual(generated.sheets, LAPTRI_SHEET_NAMES);
      assert.equal(await repo.getChatSession("missing"), null);
    } finally {
      if (previous === undefined) {
        delete process.env["HONJO_REPORT_STORAGE_DIR"];
      } else {
        process.env["HONJO_REPORT_STORAGE_DIR"] = previous;
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("Phase 7: chat Laptri tool, attachment, and download endpoint", () => {
  it("creates a general chat session, runs generate_laptri_xlsx read-only, and serves download", async () => {
    const dir = mkdtempSync(join(tmpdir(), "honjo-phase7-api-"));
    const previous = process.env["HONJO_REPORT_STORAGE_DIR"];
    process.env["HONJO_REPORT_STORAGE_DIR"] = dir;
    try {
      const { repo } = await seedRepository();
      let draftedFacts: Record<string, unknown> | null = null;
      const llm: LlmProviderClient = {
        async triageTelemetry() {
          throw new Error("unused");
        },
        async runScopedChatTurn(input) {
          assert.equal(input.domain, null);
          return {
            reply: "Laptri Q4 2026 sedang dibuat.",
            diagnostic_calls: [
              { tool: "read_file_snippet", args: { path: "/etc/passwd" } },
            ],
            proposed_plan: null,
            report_calls: [
              { period_start: "2026-10-01", period_end: "2026-12-31", title: "Laptri Q4 2026" },
            ],
          };
        },
        async draftLaptriNarrative(input) {
          draftedFacts = input.facts;
          return {
            executive_summary: "Laporan triwulan Q4 2026 menunjukkan total nodes 1.",
            key_highlights: ["Total nodes 1"],
            anomaly_flags: [],
            recommendations: ["Review baseline"],
          };
        },
      };
      const { publicKeyPem, privateKeyPem } = generateEd25519KeyPairPem();
      const server = createAdminServer({
        adminToken: ADMIN_TOKEN,
        repository: repo,
        signer: new Ed25519BundleSigner(privateKeyPem, publicKeyPem),
        llmClient: llm,
      });

      const sessionResp = await callAdmin(server, "POST", "/api/admin/chat/sessions", {
        token: ADMIN_TOKEN,
        body: {},
      });
      assert.equal(sessionResp.statusCode, 201);
      const session = JSON.parse(sessionResp.text) as {
        session: { id: string; mode: string; domain: string | null };
      };
      assert.equal(session.session.mode, "general");
      assert.equal(session.session.domain, null);

      const turn = await callAdmin(
        server,
        "POST",
        `/api/admin/chat/sessions/${session.session.id}/messages`,
        { token: ADMIN_TOKEN, body: { message: "buatkan laptri Q4 2026" } },
      );
      assert.equal(turn.statusCode, 200);
      const turnJson = JSON.parse(turn.text) as {
        reply: string;
        report_artifacts: { id: string; filename: string; sheets: string[]; byte_size: number }[];
        rejected_diagnostics: string[];
        session: { messages: { report_artifact: { id: string; filename: string } | null }[] };
      };
      assert.equal(turnJson.report_artifacts.length, 1);
      const artifact = turnJson.report_artifacts[0]!;
      assert.equal(artifact.sheets.length, 3);
      assert.ok(artifact.filename.endsWith(".xlsx"));
      assert.ok(turnJson.rejected_diagnostics.some((r) => r.includes("no locked domain scope")));
      assert.equal(repo.jobs.size, 0, "generate_laptri_xlsx must not enqueue any agent job");
      assert.ok(draftedFacts);
      assert.ok(turnJson.session.messages.some((m) => m.report_artifact?.id === artifact.id));
      assert.ok(repo.auditLogs.some((log) => log.action === "report.laptri_generated"));
      const stored = await repo.getReportArtifact(artifact.id);
      assert.ok(stored && existsSync(stored.storagePath));

      const unauth = await callAdmin(
        server,
        "GET",
        `/api/admin/reports/${artifact.id}/download`,
      );
      assert.equal(unauth.statusCode, 401);

      const missing = await callAdmin(
        server,
        "GET",
        "/api/admin/reports/nonexistent/download",
        { token: ADMIN_TOKEN },
      );
      assert.equal(missing.statusCode, 404);

      const download = await callAdmin(
        server,
        "GET",
        `/api/admin/reports/${artifact.id}/download`,
        { token: ADMIN_TOKEN },
      );
      assert.equal(download.statusCode, 200);
      assert.equal(String(download.headers["content-type"]), LAPTRI_XLSX_MIME);
      assert.match(String(download.headers["content-disposition"]), /attachment; filename="laptri-/);
      assert.equal(download.bytes.subarray(0, 2).toString("latin1"), "PK");
      assert.ok(repo.auditLogs.some((log) => log.action === "report.downloaded"));

      const listUnauth = await callAdmin(server, "GET", "/api/admin/reports");
      assert.equal(listUnauth.statusCode, 401);

      const list = await callAdmin(server, "GET", "/api/admin/reports", {
        token: ADMIN_TOKEN,
      });
      assert.equal(list.statusCode, 200);
      const listJson = JSON.parse(list.text) as {
        reports: { id: string; title: string; filename: string; byte_size: number }[];
      };
      assert.ok(listJson.reports.some((r) => r.id === artifact.id && r.filename === artifact.filename));

      const html = await callAdmin(server, "GET", "/");
      assert.match(html.text, /id="tab-laptri"/);
      assert.match(html.text, /id="view-laptri"/);
      assert.match(html.text, /Generated Reports/);
      const js = await callAdmin(server, "GET", "/app.js");
      assert.match(js.text, /msg\.report_artifact/);
      assert.match(js.text, /Download \.xlsx/);
      assert.match(js.text, /\/api\/admin\/reports\//);
      const css = await callAdmin(server, "GET", "/styles.css");
      assert.match(css.text, /\.report-attachment/);
    } finally {
      if (previous === undefined) {
        delete process.env["HONJO_REPORT_STORAGE_DIR"];
      } else {
        process.env["HONJO_REPORT_STORAGE_DIR"] = previous;
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
