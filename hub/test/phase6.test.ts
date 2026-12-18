import assert from "node:assert/strict";
import { Agent as HttpAgent, request as httpRequest, type Server as HttpServer } from "node:http";
import { duplexPair } from "node:stream";
import { describe, it } from "node:test";
import {
  buildSmartMergedCsv,
  computeAutofillPatches,
  createAdminServer,
  CsvParseError,
  Ed25519BundleSigner,
  generateEd25519KeyPairPem,
  InMemoryAgentRepository,
  isGenericSerial,
  MAX_ITOP_BASELINE_BYTES,
  parseCsvStrict,
  reconcileAssets,
  type ItopBaselineRowInput,
  type LlmProviderClient,
  type TelemetryPayload,
} from "../src/index.ts";

const ADMIN_TOKEN = "honjo-phase6-admin-secret-token";
const HEADERS = [
  "name",
  "codename",
  "org_id->name",
  "location_id->name",
  "environment",
  "serialnumber",
  "managementip",
  "brand_id->name",
  "model_id->name",
  "osfamily_id->name",
  "cpu",
  "ram",
  "asset_owner",
];

interface CallResult {
  readonly statusCode: number;
  readonly text: string;
  readonly headers: Record<string, string | string[] | undefined>;
}

function callAdmin(
  server: HttpServer,
  method: string,
  path: string,
  options?: {
    readonly token?: string;
    readonly body?: unknown;
    readonly rawBody?: string;
    readonly contentType?: string;
  },
): Promise<CallResult> {
  return new Promise((resolvePromise, rejectPromise) => {
    const [clientStream, serverStream] = duplexPair();
    server.emit("connection", serverStream);
    const headers: Record<string, string | number> = {};
    if (options?.token) {
      headers["authorization"] = `Bearer ${options.token}`;
    }
    let rawBody = "";
    if (options?.rawBody !== undefined) {
      rawBody = options.rawBody;
      headers["content-type"] = options.contentType ?? "text/csv";
    } else if (options?.body !== undefined) {
      rawBody = JSON.stringify(options.body);
      headers["content-type"] = "application/json";
    }
    if (rawBody.length > 0) {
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
        res.on("end", () =>
          resolvePromise({
            statusCode: res.statusCode ?? 0,
            text: Buffer.concat(chunks).toString("utf8"),
            headers: res.headers as Record<string, string | string[] | undefined>,
          }),
        );
      },
    );
    req.on("error", rejectPromise);
    if (rawBody.length > 0) {
      req.write(rawBody);
    }
    req.end();
  });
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

interface NodeOptions {
  readonly nodeId: string;
  readonly hostname: string;
  readonly assetName: string | null;
  readonly serial: string | null;
  readonly ip: string;
  readonly cpu: number;
  readonly ramMb: number;
  readonly codename?: string | null;
  readonly organization?: string | null;
  readonly location?: string | null;
  readonly environment?: string | null;
}

function buildTelemetry(options: NodeOptions): TelemetryPayload {
  return {
    schema_version: "1.0.0",
    collected_at: "2026-12-18T11:00:00Z",
    agent_version: "0.3.0",
    os_info: {
      distro: "ubuntu",
      version: "24.04",
      kernel: "6.8.0",
      arch: "x86_64",
      hostname: options.hostname,
      uptime_seconds: 7200,
    },
    domains: [],
    os_packages: [],
    webroot_deltas: [],
    persistence: { cron_entries: [], systemd_units: [] },
    collector_warnings: [],
    service_config_digests: [],
    hardware_info: {
      brand: "Dell Inc.",
      model: "R640",
      serial_number: options.serial,
      cpu_cores: options.cpu,
      ram_total_mb: options.ramMb,
      ip_addresses: [options.ip],
    },
    active_services: [],
  };
}

async function seedNode(
  repo: InMemoryAgentRepository,
  options: NodeOptions,
): Promise<void> {
  await repo.recordTelemetry(
    { nodeId: options.nodeId, certFingerprintSha256: `FP-${options.nodeId}` },
    buildTelemetry(options),
    new Date("2026-12-18T11:00:00Z"),
  );
  const patch = {
    ...(options.assetName !== null ? { assetName: options.assetName } : {}),
    ...(options.codename !== undefined ? { codename: options.codename } : {}),
    ...(options.organization !== undefined ? { organization: options.organization } : {}),
    ...(options.location !== undefined ? { location: options.location } : {}),
    ...(options.environment !== undefined ? { environment: options.environment } : {}),
  };
  if (Object.keys(patch).length > 0) {
    await repo.upsertAssetProfile(options.nodeId, patch, new Date("2026-12-18T11:00:00Z"));
  }
}

function baselineRow(
  raw: Record<string, string>,
  overrides?: Partial<ItopBaselineRowInput>,
): ItopBaselineRowInput {
  const serialNumber = overrides?.serialNumber ?? raw["serialnumber"] ?? null;
  const hostname =
    overrides?.hostname ??
    (raw["name"] && raw["name"].trim().length > 0 ? raw["name"] : null);
  const managementIp = overrides?.managementIp ?? raw["managementip"] ?? null;
  const reconciliationKey =
    overrides?.reconciliationKey ??
    (serialNumber && !isGenericSerial(serialNumber)
      ? `sn:${serialNumber.toLowerCase()}`
      : hostname
        ? `host:${hostname.toLowerCase()}`
        : managementIp
          ? `ip:${managementIp}`
          : `row:${Math.random()}`);
  return {
    reconciliationKey,
    serialNumber,
    hostname,
    managementIp,
    rawRowJson: raw,
    ...overrides,
  };
}

function valueRow(overrides: Partial<Record<(typeof HEADERS)[number], string>> = {}): Record<string, string> {
  return {
    name: "",
    codename: "",
    "org_id->name": "",
    "location_id->name": "",
    environment: "",
    serialnumber: "",
    managementip: "",
    "brand_id->name": "",
    "model_id->name": "",
    "osfamily_id->name": "",
    cpu: "",
    ram: "",
    asset_owner: "",
    ...overrides,
  };
}

async function buildReconciledFixture(): Promise<{
  readonly repo: InMemoryAgentRepository;
  readonly baselineId: string;
}> {
  const repo = new InMemoryAgentRepository();
  await seedNode(repo, {
    nodeId: "node-a",
    hostname: "shared-01",
    assetName: "web-01",
    serial: "ABC123",
    ip: "10.0.0.1",
    cpu: 8,
    ramMb: 16384,
    codename: "CODE1",
    organization: "Acme",
    location: "DC1",
    environment: "production",
  });
  await seedNode(repo, {
    nodeId: "node-b",
    hostname: "shared-02",
    assetName: "Web-Two",
    serial: "To be filled by O.E.M.",
    ip: "10.0.0.2",
    cpu: 8,
    ramMb: 16384,
    codename: "MANUAL",
    organization: "Acme",
    location: "DC2",
    environment: "production",
  });
  await seedNode(repo, {
    nodeId: "node-c",
    hostname: "shared-03",
    assetName: "web-three",
    serial: "CCC333",
    ip: "10.0.0.3",
    cpu: 8,
    ramMb: 16384,
    codename: null,
    organization: null,
    location: null,
    environment: null,
  });
  await seedNode(repo, {
    nodeId: "node-d",
    hostname: "shared-04",
    assetName: "web-four",
    serial: "DDD444",
    ip: "10.0.0.4",
    cpu: 4,
    ramMb: 8192,
    codename: null,
    organization: null,
    location: null,
    environment: null,
  });

  const rows: ItopBaselineRowInput[] = [
    baselineRow(
      valueRow({
        name: "web-01",
        codename: "CODE1",
        "org_id->name": "Acme",
        "location_id->name": "DC1",
        environment: "production",
        serialnumber: "ABC123",
        managementip: "10.0.0.1",
        "brand_id->name": "Dell Inc.",
        "model_id->name": "R640",
        "osfamily_id->name": "ubuntu",
        cpu: "8",
        ram: "16384 MB",
        asset_owner: "Ops, Team\nNight Shift",
      }),
    ),
    baselineRow(
      valueRow({
        name: "WEB-TWO",
        codename: "OLD",
        "org_id->name": "Acme",
        "location_id->name": "DC1",
        environment: "production",
        serialnumber: "To be filled by O.E.M.",
        managementip: "10.0.0.2",
        "brand_id->name": "OldBrand",
        "model_id->name": "R640",
        "osfamily_id->name": "ubuntu",
        cpu: "4",
        ram: "8192 MB",
        asset_owner: "=HYPERLINK(\"http://x\",\"click\")",
      }),
    ),
    baselineRow(
      valueRow({
        name: "",
        codename: "CODE3",
        "org_id->name": "Acme",
        "location_id->name": "DC3",
        environment: "production",
        serialnumber: "",
        managementip: "10.0.0.3",
        "brand_id->name": "Dell Inc.",
        "model_id->name": "R640",
        "osfamily_id->name": "ubuntu",
        cpu: "8",
        ram: "16384 MB",
        asset_owner: "owned-by-network",
      }),
      { hostname: null },
    ),
    baselineRow(
      valueRow({
        name: "ghost-server",
        serialnumber: "ZZZ999",
        managementip: "10.9.9.9",
        asset_owner: "orphan-data",
      }),
    ),
  ];

  const saved = await repo.saveItopBaselineImport(
    {
      assetType: "servers",
      filename: "itop-servers-old.csv",
      headers: HEADERS,
      rows,
      uploadedBy: "ops-admin",
    },
    new Date("2026-12-18T11:00:00Z"),
  );
  return { repo, baselineId: saved.id };
}

describe("Phase 6: strict CSV parser", () => {
  it("handles UTF-8 BOM, quoted commas, quotes, and newlines", () => {
    const csv =
      "\uFEFFname,note,extra\r\n" +
      '"web,01","line1\nline2 ""quoted""",plain\r\n';
    const parsed = parseCsvStrict(csv);
    assert.deepEqual(parsed.headers, ["name", "note", "extra"]);
    assert.deepEqual(parsed.rows, [["web,01", 'line1\nline2 "quoted"', "plain"]]);
    assert.deepEqual(parseCsvStrict(Buffer.from(csv, "utf8")).rows, parsed.rows);
  });

  it("rejects malformed CSV and oversized input", () => {
    assert.throws(() => parseCsvStrict('name\n"unterminated'), CsvParseError);
    assert.throws(() => parseCsvStrict("a,a\n1,2\n"), CsvParseError);
    assert.throws(() => parseCsvStrict("a,b\n1\n"), CsvParseError);
    const huge = `a\n${"x".repeat(MAX_ITOP_BASELINE_BYTES)}`;
    assert.throws(() => parseCsvStrict(huge), CsvParseError);
  });
});

describe("Phase 6: reconciliation and auto-fill", () => {
  it("matches by serial, hostname fallback, and IP fallback with all four statuses", async () => {
    const { repo } = await buildReconciledFixture();
    const assets = await repo.listAssetNodes();
    const baseline = await repo.getLatestItopBaseline("servers");
    assert.ok(baseline);

    const result = reconcileAssets("servers", assets, baseline);
    assert.deepEqual(result.summary, { synced: 1, drift: 2, new: 1, orphan: 1 });

    const synced = result.items.find((item) => item.status === "SYNCED");
    assert.equal(synced?.node_id, "node-a");
    assert.equal(synced?.diffs.length, 0);

    const hostnameFallback = result.items.find(
      (item) => item.status === "DRIFT" && item.node_id === "node-b",
    );
    assert.ok(hostnameFallback);
    assert.ok(
      hostnameFallback.diffs.some(
        (diff) => diff.field === "cpu" && diff.baseline_value === "4" && diff.live_value === "8",
      ),
    );
    assert.ok(
      hostnameFallback.diffs.some((diff) => diff.field === "serialnumber"),
      "generic OEM serial must not match and must surface as drift",
    );

    const ipFallback = result.items.find(
      (item) => item.status === "DRIFT" && item.node_id === "node-c",
    );
    assert.ok(ipFallback, "IP fallback must match node-c");

    const orphan = result.items.find((item) => item.status === "ORPHAN");
    assert.equal(orphan?.baseline_row?.["serialnumber"], "ZZZ999");

    const newItem = result.items.find((item) => item.status === "NEW");
    assert.equal(newItem?.node_id, "node-d");
  });

  it("auto-fills only empty metadata and never overwrites manual values", async () => {
    const { repo } = await buildReconciledFixture();
    const assets = await repo.listAssetNodes();
    const baseline = await repo.getLatestItopBaseline("servers");
    assert.ok(baseline);
    const result = reconcileAssets("servers", assets, baseline);
    const patches = computeAutofillPatches("servers", result);

    const nodeC = patches.find((patch) => patch.node_id === "node-c");
    assert.ok(nodeC);
    assert.deepEqual([...nodeC.fields].sort(), [
      "codename",
      "environment",
      "location",
      "organization",
    ]);
    assert.equal(nodeC.patch.codename, "CODE3");

    const nodeB = patches.find((patch) => patch.node_id === "node-b");
    assert.equal(nodeB?.patch.codename, undefined, "manual codename must not be overwritten");

    for (const patch of patches) {
      await repo.upsertAssetProfile(patch.node_id, patch.patch, new Date("2026-12-18T11:00:00Z"));
    }
    const updatedC = await repo.getAssetProfile("node-c");
    assert.equal(updatedC?.codename, "CODE3");
    assert.equal(updatedC?.organization, "Acme");
    assert.equal(updatedC?.location, "DC3");
    const updatedB = await repo.getAssetProfile("node-b");
    assert.equal(updatedB?.codename, "MANUAL");
  });
});

describe("Phase 6: smart merged exporter", () => {
  it("preserves extra iTop columns, updates technical columns, and honors delta/full modes", async () => {
    const { repo } = await buildReconciledFixture();
    const assets = await repo.listAssetNodes();
    const baseline = await repo.getLatestItopBaseline("servers");
    assert.ok(baseline);
    const result = reconcileAssets("servers", assets, baseline);

    const full = buildSmartMergedCsv("servers", baseline, result, "full");
    const fullLines = full.split("\r\n").filter((line) => line.length > 0);
    assert.equal(fullLines[0], HEADERS.join(","));
    assert.equal(fullLines.length, 6, "header + 4 baseline rows + 1 NEW row");

    const driftLine = fullLines.find((line) => line.includes("WEB-TWO"));
    assert.ok(driftLine);
    assert.match(driftLine, /,8,16384 MB,/);
    assert.ok(!driftLine.includes(",4,8192 MB,"));
    assert.match(driftLine, /"'=HYPERLINK\(""http:\/\/x"",""click""\)"/);

    const syncedLine = fullLines.find((line) => line.includes("web-01"));
    assert.ok(syncedLine);
    assert.ok(syncedLine.includes('"Ops, Team\nNight Shift"'));

    assert.ok(fullLines.some((line) => line.includes("ghost-server")), "full keeps orphans");
    assert.ok(fullLines.some((line) => line.includes("web-four")), "full includes NEW assets");

    const delta = buildSmartMergedCsv("servers", baseline, result, "delta");
    const deltaLines = delta.split("\r\n").filter((line) => line.length > 0);
    assert.equal(deltaLines.length, 4, "header + 2 DRIFT + 1 NEW");
    assert.ok(!deltaLines.some((line) => line.includes("web-01")));
    assert.ok(!deltaLines.some((line) => line.includes("ghost-server")));
    assert.ok(deltaLines.some((line) => line.includes("WEB-TWO")));
    assert.ok(deltaLines.some((line) => line.includes("web-four")));
  });
});

describe("Phase 6: admin baseline API", () => {
  it("uploads CSV, returns diff, auto-fills, and exports merged delta/full", async () => {
    const repo = new InMemoryAgentRepository();
    await seedNode(repo, {
      nodeId: "node-api",
      hostname: "shared-api",
      assetName: null,
      serial: "SER-API",
      ip: "10.1.0.5",
      cpu: 8,
      ramMb: 16384,
      codename: null,
      organization: null,
      location: null,
      environment: null,
    });
    const { publicKeyPem, privateKeyPem } = generateEd25519KeyPairPem();
    const server = createAdminServer({
      adminToken: ADMIN_TOKEN,
      repository: repo,
      signer: new Ed25519BundleSigner(privateKeyPem, publicKeyPem),
      llmClient: dummyLlm(),
    });

    const csv =
      "name,codename,org_id->name,location_id->name,environment,serialnumber,managementip,cpu,ram,asset_owner\r\n" +
      'old-web,OLD,WrongOrg,OLD-DC,staging,SER-API,10.1.0.5,4,8192 MB,"legacy, owner"\r\n';
    const upload = await callAdmin(
      server,
      "POST",
      "/api/admin/itop/baseline?type=servers&filename=old-itop.csv",
      { token: ADMIN_TOKEN, rawBody: csv, contentType: "text/csv" },
    );
    assert.equal(upload.statusCode, 201);
    const uploadJson = JSON.parse(upload.text) as {
      import: { filename: string; row_count: number; headers: string[] };
    };
    assert.equal(uploadJson.import.filename, "old-itop.csv");
    assert.equal(uploadJson.import.row_count, 1);
    assert.deepEqual(uploadJson.import.headers, [
      "name",
      "codename",
      "org_id->name",
      "location_id->name",
      "environment",
      "serialnumber",
      "managementip",
      "cpu",
      "ram",
      "asset_owner",
    ]);

    const diff = await callAdmin(server, "GET", "/api/admin/itop/diff?type=servers", {
      token: ADMIN_TOKEN,
    });
    assert.equal(diff.statusCode, 200);
    const diffJson = JSON.parse(diff.text) as {
      summary: { synced: number; drift: number; new: number; orphan: number };
      items: { status: string; node_id: string; diffs: { field: string }[] }[];
    };
    assert.equal(diffJson.summary.drift, 1);
    assert.equal(diffJson.items[0]?.node_id, "node-api");
    assert.ok(diffJson.items[0]?.diffs.some((item) => item.field === "cpu"));

    const autofill = await callAdmin(
      server,
      "POST",
      "/api/admin/itop/baseline/autofill?type=servers",
      { token: ADMIN_TOKEN, body: {} },
    );
    assert.equal(autofill.statusCode, 200);
    const autofillJson = JSON.parse(autofill.text) as { updated_count: number };
    assert.equal(autofillJson.updated_count, 1);
    const profile = await repo.getAssetProfile("node-api");
    assert.equal(profile?.assetName, "old-web");
    assert.equal(profile?.codename, "OLD");
    assert.equal(profile?.organization, "WrongOrg");

    const full = await callAdmin(
      server,
      "GET",
      "/api/admin/itop/export?type=servers&mode=full",
      { token: ADMIN_TOKEN },
    );
    assert.equal(full.statusCode, 200);
    assert.match(String(full.headers["content-type"]), /text\/csv/);
    assert.match(full.text, /old-web,OLD,WrongOrg,OLD-DC,staging,SER-API,10\.1\.0\.5,8,16384 MB,"legacy, owner"/);

    const delta = await callAdmin(
      server,
      "GET",
      "/api/admin/itop/export?type=servers&mode=delta",
      { token: ADMIN_TOKEN },
    );
    assert.equal(delta.statusCode, 200);
    assert.ok(!delta.text.includes("new,,"), "no NEW row when baseline covers the only asset");
    assert.match(delta.text, /old-web/);

    const invalidMode = await callAdmin(
      server,
      "GET",
      "/api/admin/itop/export?type=servers&mode=partial",
      { token: ADMIN_TOKEN },
    );
    assert.equal(invalidMode.statusCode, 400);

    const fallback = await callAdmin(
      server,
      "GET",
      "/api/admin/itop/export?type=domains&mode=delta",
      { token: ADMIN_TOKEN },
    );
    assert.equal(fallback.statusCode, 200);
    assert.match(fallback.text, /^name,server_name,org_id->name,docroot,web_server,runtime_version,vhost_config_path,status\r\n/);

    const jsonUpload = await callAdmin(
      server,
      "POST",
      "/api/admin/itop/baseline?type=servers",
      {
        token: ADMIN_TOKEN,
        body: {
          filename: "old-itop-json.csv",
          csv: "name,serialnumber,managementip\r\nold-web,SER-API,10.1.0.5\r\n",
        },
      },
    );
    assert.equal(jsonUpload.statusCode, 201);

    assert.ok(repo.auditLogs.some((entry) => entry.action === "itop.baseline_uploaded"));
    assert.ok(repo.auditLogs.some((entry) => entry.action === "itop.autofill_applied"));
    assert.ok(
      repo.auditLogs.some(
        (entry) =>
          entry.action === "itop.csv_exported" &&
          entry.metadataJson["mode"] === "delta" &&
          entry.metadataJson["baseline_used"] === true,
      ),
    );

    const html = await callAdmin(server, "GET", "/");
    assert.match(html.text, /iTop Baseline &amp; Sync Status/);
    assert.match(html.text, /id="baseline-file"/);
    assert.match(html.text, /Export Delta CSV \(New \+ Drift\)/);
    const js = await callAdmin(server, "GET", "/app.js");
    assert.match(js.text, /\/api\/admin\/itop\/diff\?type=/);
    assert.match(js.text, /mode=/);
  });
});
