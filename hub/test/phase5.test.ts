import assert from "node:assert/strict";
import { Agent as HttpAgent, request as httpRequest, type Server as HttpServer } from "node:http";
import { duplexPair } from "node:stream";
import { describe, it } from "node:test";
import {
  buildItopCsv,
  createAdminServer,
  Ed25519BundleSigner,
  escapeCsvCell,
  generateEd25519KeyPairPem,
  guardCsvCell,
  InMemoryAgentRepository,
  serializeCsv,
  validateTelemetryPayload,
  type LlmProviderClient,
  type TelemetryPayload,
} from "../src/index.ts";

const ADMIN_TOKEN = "honjo-phase5-admin-secret-token";
const IDENTITY = { nodeId: "node-01", certFingerprintSha256: "AA:BB:CC" };

function callAdmin(
  server: HttpServer,
  method: string,
  path: string,
  options?: { readonly token?: string; readonly body?: unknown },
): Promise<{ readonly statusCode: number; readonly text: string; readonly headers: Record<string, string | string[] | undefined> }> {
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

function buildTelemetry(): TelemetryPayload {
  return {
    schema_version: "1.0.0",
    collected_at: "2026-12-18T11:00:00Z",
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
    persistence: { cron_entries: [], systemd_units: ["nginx.service"] },
    collector_warnings: [],
    service_config_digests: [],
    hardware_info: {
      brand: "Dell Inc.",
      model: "PowerEdge R640",
      serial_number: "ABC1234",
      cpu_cores: 8,
      ram_total_mb: 16384,
      ip_addresses: ["10.0.2.15"],
    },
    active_services: ["nginx", "php-fpm", "mariadb"],
  };
}

function buildHeartbeat(): Record<string, unknown> {
  return {
    schema_version: "1.0.0",
    sent_at: "2026-12-18T11:00:00Z",
    agent_version: "0.3.0",
    hostname: "shared-01",
    uptime_seconds: 7200,
    load_avg_1m: 0.1,
    mem_total_bytes: 16_000_000,
    mem_available_bytes: 8_000_000,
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

describe("Phase 5: iTop CSV escaping and export", () => {
  it("escapes RFC 4180 delimiters and neutralizes formula prefixes", () => {
    assert.equal(escapeCsvCell("plain"), "plain");
    assert.equal(escapeCsvCell('a,b'), '"a,b"');
    assert.equal(escapeCsvCell('a"b'), '"a""b"');
    assert.equal(escapeCsvCell("line1\nline2"), '"line1\nline2"');
    assert.equal(escapeCsvCell("line1\r\nline2"), '"line1\r\nline2"');
    assert.equal(guardCsvCell("=SUM(A1:A2)"), "'=SUM(A1:A2)");
    assert.equal(guardCsvCell("+cmd|' /C calc'!A0"), "'+cmd|' /C calc'!A0");
    assert.equal(guardCsvCell("-2+3"), "'-2+3");
    assert.equal(guardCsvCell("@SUM(1)"), "'@SUM(1)");
    assert.equal(escapeCsvCell("=1,2"), '"\'=1,2"');

    const csv = serializeCsv(
      ["name", "note"],
      [
        ["ok", "plain"],
        ["formula", "=HYPERLINK(\"http://x\",\"click\")"],
      ],
    );
    assert.equal(
      csv,
      'name,note\r\nok,plain\r\nformula,"\'=HYPERLINK(""http://x"",""click"")"\r\n',
    );
  });

  it("builds servers, services, and domains CSVs from telemetry and profile", async () => {
    const repo = new InMemoryAgentRepository();
    const now = new Date("2026-12-18T11:00:00Z");
    await repo.recordTelemetry(IDENTITY, buildTelemetry(), now);
    await repo.upsertAssetProfile(
      "node-01",
      {
        assetName: "web-01,primary",
        codename: "=WEB01",
        organization: "Acme, Inc.",
        location: "DC1",
        environment: "production",
        notes: "+notes",
      },
      now,
    );
    const assets = await repo.listAssetNodes();
    assert.equal(assets.length, 1);

    const servers = buildItopCsv("servers", assets);
    const serversLines = servers.split("\r\n").filter((line) => line.length > 0);
    assert.equal(
      serversLines[0],
      "name,codename,org_id->name,brand_id->name,model_id->name,serialnumber,osfamily_id->name,cpu,ram,managementip,location_id->name,status,environment,notes,php_runtimes,domain_count",
    );
    assert.match(
      serversLines[1] ?? "",
      /^"web-01,primary",'=WEB01,"Acme, Inc\.",Dell Inc\.,PowerEdge R640,ABC1234,ubuntu,8,16384 MB,10\.0\.2\.15,DC1,production,production,'\+notes,,1$/,
    );

    const services = buildItopCsv("services", assets);
    const serviceLines = services.split("\r\n").filter((line) => line.length > 0);
    assert.equal(serviceLines[0], "name,server_name,org_id->name,service_type,status");
    assert.equal(serviceLines.length, 4);
    assert.match(serviceLines[1] ?? "", /^"web-01,primary:nginx",/);

    const domains = buildItopCsv("domains", assets);
    const domainLines = domains.split("\r\n").filter((line) => line.length > 0);
    assert.equal(
      domainLines[0],
      "name,server_name,org_id->name,docroot,web_server,runtime_version,vhost_config_path,status",
    );
    assert.equal(
      domainLines[1],
      'tenant-a.example.com,"web-01,primary","Acme, Inc.",/var/www/tenant-a/public_html,nginx,php-8.3,/etc/nginx/sites-enabled/tenant-a.conf,production',
    );
  });

  it("exports host-global php_runtimes and per-webhost domain_count, keeping domains as 1:N rows", async () => {
    const repo = new InMemoryAgentRepository();
    const base = buildTelemetry();
    const now = new Date("2026-12-18T11:00:00Z");
    const multiSite: TelemetryPayload = {
      ...base,
      domains: [
        ...base.domains,
        {
          domain: "tenant-b.example.com",
          docroot: "/var/www/tenant-b/public_html",
          web_server: "lsws",
          runtime_version: "lsphp83",
          vhost_config_path: "/usr/local/lsws/conf/vhosts/tenant-b.conf",
        },
      ],
      hardware_info: {
        ...(base.hardware_info ?? {
          brand: null,
          model: null,
          serial_number: null,
          cpu_cores: null,
          ram_total_mb: null,
          ip_addresses: [],
        }),
        php_runtimes: ["lsphp83", "lsphp74"],
      },
    };
    await repo.recordTelemetry(IDENTITY, multiSite, now);
    const assets = await repo.listAssetNodes();

    const servers = buildItopCsv("servers", assets);
    const serverLines = servers.split("\r\n").filter((line) => line.length > 0);
    assert.ok(serverLines[0]?.endsWith("php_runtimes,domain_count"));
    assert.match(serverLines[1] ?? "", /,lsphp83; lsphp74,2$/);

    const domains = buildItopCsv("domains", assets);
    const domainLines = domains.split("\r\n").filter((line) => line.length > 0);
    assert.equal(domainLines.length, 3, "header + 2 domain rows");
  });

  it("validates optional hardware_info and active_services with backward compatibility", () => {
    const withHardware = validateTelemetryPayload(buildTelemetry());
    assert.equal(withHardware.ok, true);

    const legacy = buildTelemetry();
    const legacyRecord = { ...legacy } as Record<string, unknown>;
    delete legacyRecord["hardware_info"];
    delete legacyRecord["active_services"];
    assert.equal(validateTelemetryPayload(legacyRecord).ok, true);

    const badHardware = buildTelemetry();
    const badRecord = {
      ...badHardware,
      hardware_info: { ...(badHardware.hardware_info ?? {}), unexpected: true },
    };
    assert.equal(validateTelemetryPayload(badRecord).ok, false);

    const withPhp = buildTelemetry();
    const phpRecord = {
      ...withPhp,
      hardware_info: {
        ...(withPhp.hardware_info ?? {}),
        php_runtimes: ["lsphp83", "lsphp74"],
      },
    };
    const phpValid = validateTelemetryPayload(phpRecord);
    assert.equal(phpValid.ok, true);
    assert.deepEqual(
      phpValid.ok ? phpValid.data.hardware_info?.php_runtimes : null,
      ["lsphp83", "lsphp74"],
    );
    const nullPhp = {
      ...withPhp,
      hardware_info: { ...(withPhp.hardware_info ?? {}), php_runtimes: null },
    };
    assert.equal(validateTelemetryPayload(nullPhp).ok, true);
  });
});

describe("Phase 5: Admin iTop API", () => {
  it("lists assets, saves static metadata once, exports CSV, and audits the export", async () => {
    const repo = new InMemoryAgentRepository();
    const { publicKeyPem, privateKeyPem } = generateEd25519KeyPairPem();
    const signer = new Ed25519BundleSigner(privateKeyPem, publicKeyPem);
    const now = new Date("2026-12-18T11:00:00Z");
    await repo.recordTelemetry(IDENTITY, buildTelemetry(), now);

    const server = createAdminServer({
      adminToken: ADMIN_TOKEN,
      repository: repo,
      signer,
      llmClient: dummyLlm(),
    });

    const unauthorized = await callAdmin(server, "GET", "/api/admin/itop/assets");
    assert.equal(unauthorized.statusCode, 401);

    const agentRoute = await callAdmin(server, "GET", "/api/agent/poll", {
      token: ADMIN_TOKEN,
    });
    assert.equal(agentRoute.statusCode, 404);

    const list = await callAdmin(server, "GET", "/api/admin/itop/assets", {
      token: ADMIN_TOKEN,
    });
    assert.equal(list.statusCode, 200);
    const listJson = JSON.parse(list.text) as {
      assets: {
        node_id: string;
        hardware: { brand: string };
        active_services: string[];
        php_runtimes: string[];
        domain_count: number;
      }[];
    };
    assert.equal(listJson.assets[0]?.domain_count, 1);
    assert.deepEqual(listJson.assets[0]?.php_runtimes, []);
    assert.equal(listJson.assets.length, 1);
    assert.equal(listJson.assets[0]?.node_id, "node-01");
    assert.equal(listJson.assets[0]?.hardware.brand, "Dell Inc.");
    assert.deepEqual(listJson.assets[0]?.active_services, ["nginx", "php-fpm", "mariadb"]);

    const patch = await callAdmin(server, "PATCH", "/api/admin/itop/assets/node-01", {
      token: ADMIN_TOKEN,
      body: {
        asset_name: "web-01",
        codename: "WEB01",
        organization: "Acme",
        location: "DC1",
        environment: "production",
        serial_override: "OVR-123",
        notes: "=formula note",
      },
    });
    assert.equal(patch.statusCode, 200);
    const patched = JSON.parse(patch.text) as {
      asset: { profile: { asset_name: string; serial_override: string } };
    };
    assert.equal(patched.asset.profile.asset_name, "web-01");
    assert.equal(patched.asset.profile.serial_override, "OVR-123");

    const missing = await callAdmin(server, "PATCH", "/api/admin/itop/assets/node-404", {
      token: ADMIN_TOKEN,
      body: { asset_name: "x" },
    });
    assert.equal(missing.statusCode, 404);

    const invalid = await callAdmin(server, "PATCH", "/api/admin/itop/assets/node-01", {
      token: ADMIN_TOKEN,
      body: { asset_name: 123 },
    });
    assert.equal(invalid.statusCode, 400);

    const invalidExport = await callAdmin(
      server,
      "GET",
      "/api/admin/itop/export?type=network",
      { token: ADMIN_TOKEN },
    );
    assert.equal(invalidExport.statusCode, 400);

    for (const type of ["servers", "services", "domains"]) {
      const exported = await callAdmin(
        server,
        "GET",
        `/api/admin/itop/export?type=${type}`,
        { token: ADMIN_TOKEN },
      );
      assert.equal(exported.statusCode, 200);
      assert.match(String(exported.headers["content-type"] ?? ""), /text\/csv/);
      assert.match(
        String(exported.headers["content-disposition"] ?? ""),
        new RegExp(`honjo-itop-${type}`),
      );
      assert.ok(exported.text.endsWith("\r\n"));
    }

    const serversExport = await callAdmin(
      server,
      "GET",
      "/api/admin/itop/export?type=servers",
      { token: ADMIN_TOKEN },
    );
    assert.match(serversExport.text, /web-01,WEB01,Acme,Dell Inc\.,PowerEdge R640,OVR-123/);
    assert.match(serversExport.text, /'=formula note/);

    const profile = await repo.getAssetProfile("node-01");
    assert.ok(profile?.lastExportedAt instanceof Date);
    assert.ok(
      repo.auditLogs.some(
        (entry) =>
          entry.action === "itop.csv_exported" &&
          entry.actorId === "ops-admin" &&
          entry.metadataJson["type"] === "domains",
      ),
    );
    assert.ok(
      repo.auditLogs.some((entry) => entry.action === "itop.asset_profile_updated"),
    );
  });

  it("renders the Assets (iTop Export) console view", async () => {
    const { publicKeyPem, privateKeyPem } = generateEd25519KeyPairPem();
    const server = createAdminServer({
      adminToken: ADMIN_TOKEN,
      repository: new InMemoryAgentRepository(),
      signer: new Ed25519BundleSigner(privateKeyPem, publicKeyPem),
      llmClient: dummyLlm(),
    });
    const html = await callAdmin(server, "GET", "/");
    assert.equal(html.statusCode, 200);
    assert.match(html.text, /Assets \(iTop Export\)/);
    assert.match(html.text, /id="btn-export-menu"/);
    assert.match(html.text, /id="export-dropdown"/);
    assert.match(html.text, />Servers</);
    assert.match(html.text, />Services</);
    assert.match(html.text, />Domains</);
    assert.match(html.text, /WEBHOST/);
    assert.match(html.text, /BRAND \/ MODEL/);
    assert.match(html.text, /SPECS/);
    assert.match(html.text, /STACK &amp; PHP/);
    assert.match(html.text, /SITES/);
    assert.match(html.text, /ACTIONS/);
    assert.match(html.text, /id="hosted-sites-list"/);
    assert.match(html.text, /id="hosted-sites-filter"/);
    assert.match(html.text, /id="drawer-php-note"/);
    assert.match(html.text, /System &amp; Global PHP/);
    assert.match(html.text, /Hosted Sites/);
    assert.match(html.text, /id="chat-node-select"/);
    assert.match(html.text, /All sites \(webhost-wide\)/);
    assert.match(html.text, /id="asset-edit-form"/);

    const js = await callAdmin(server, "GET", "/app.js");
    assert.equal(js.statusCode, 200);
    assert.match(js.text, /\/api\/admin\/itop\/assets/);
    assert.match(js.text, /\/api\/admin\/itop\/export\$\{query\}/);
    assert.match(js.text, /mode=/);
    assert.match(js.text, /hosted-sites-list/);
    assert.match(js.text, /node_id: nodeId/);
    assert.match(js.text, /PHP runtime applies globally to all/);
  });
});
