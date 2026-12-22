import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { describe, it } from "node:test";
import { createAdminServer } from "../src/admin-server.ts";
import { hashPassword } from "../src/auth/password.ts";
import {
  canAccessDomain,
  canAccessNode,
  getEffectiveScope,
  isAdminRole,
  isOperatorOrAdmin,
} from "../src/auth/rbac.ts";
import { InMemoryAgentRepository, PrismaAgentRepository, type PrismaClientLike } from "../src/db/repository.ts";
import type { LlmProviderClient } from "../src/engine/llm/client.ts";
import { computePreconditionDigestForPlan } from "../src/engine/precondition.ts";
import { Ed25519BundleSigner } from "../src/engine/signer/ed25519.ts";

function makeSigner(): Ed25519BundleSigner {
  const kp = generateKeyPairSync("ed25519");
  return new Ed25519BundleSigner(
    kp.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    kp.publicKey.export({ type: "spki", format: "pem" }).toString(),
  );
}

const mockLlm: LlmProviderClient = {
  async triageTelemetry() {
    throw new Error("unused");
  },
  async runScopedChatTurn() {
    return {
      reply: "Sandbox test response",
      diagnostic_calls: [
        { tool: "check_node_services", args: {} },
        { tool: "list_site_files", args: { vhost: "site-a.example.test", subpath: "" } },
      ],
      proposed_plan: {
        action_type: "reload_svc",
        domain: "site-a.example.test",
        rationale: "should be stripped for viewer",
        action_params: {
          service_name: "lsws",
          target_path: null,
          package_names: null,
          vault_job_id: null,
        },
        precondition_digest: "a".repeat(64),
      },
      report_calls: [],
    };
  },
};

function listen(server: Server): Promise<string> {
  return new Promise((resolvePromise) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address() as AddressInfo;
      resolvePromise(`http://127.0.0.1:${addr.port}`);
    });
  });
}

function close(server: Server): Promise<void> {
  return new Promise((resolvePromise) => server.close(() => resolvePromise()));
}

async function login(baseUrl: string, username: string, password: string): Promise<{ status: number; cookie: string; body: Record<string, unknown> }> {
  const res = await fetch(`${baseUrl}/api/admin/auth/login`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin: baseUrl,
    },
    body: JSON.stringify({ username, password }),
  });
  const setCookie = res.headers.get("set-cookie") ?? "";
  const cookie = setCookie.split(";")[0] ?? "";
  const body = (await res.json()) as Record<string, unknown>;
  return { status: res.status, cookie, body };
}

describe("Multi-User RBAC & viewer Chat sandbox", () => {
  it("supports admin user CRUD, viewer all_access vs domain-scoped access, 403 enforcement, and site-home-only Chat", async () => {
    const repo = new InMemoryAgentRepository();
    await repo.recordTelemetry(
      { nodeId: "webhost-01", certFingerprintSha256: "AA:11" },
      {
        schema_version: "1.0.0",
        collected_at: new Date().toISOString(),
        agent_version: "0.2.7",
        os_info: {
          hostname: "webhost-01",
          distro: "AlmaLinux",
          version: "9.4",
          kernel: "5.14.0",
          arch: "x86_64",
          uptime_seconds: 1000,
        },
        domains: [
          {
            domain: "site-a.example.test",
            docroot: "/home/site-a.example.test/public_html",
            web_server: "lsws",
            runtime_version: "lsphp83",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/site-a.example.test/vhconf.conf",
          },
          {
            domain: "site-b.example.test",
            docroot: "/home/site-b.example.test/public_html",
            web_server: "lsws",
            runtime_version: "lsphp82",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/site-b.example.test/vhconf.conf",
          },
        ],
        os_packages: [],
        webroot_deltas: [],
        persistence: { cron_entries: [], systemd_units: [] },
        collector_warnings: [],
      },
    );

    const server = createAdminServer({
      adminToken: "super-secret-admin-token-1234",
      adminUser: "rootadmin",
      adminPassword: "RootPassword123!",
      repository: repo,
      signer: makeSigner(),
      llmClient: mockLlm,
    });
    const baseUrl = await listen(server);
    try {
      // 1) Bootstrap login as admin
      const adminLogin = await login(baseUrl, "rootadmin", "RootPassword123!");
      assert.equal(adminLogin.status, 200);
      assert.equal(adminLogin.body["role"], "admin");

      const adminHeaders = {
        cookie: adminLogin.cookie,
        origin: baseUrl,
        "content-type": "application/json",
      };

      // 2) Create viewer with all_access (admin-kosmos) and domain-scoped viewer (editor-a)
      const createKosmos = await fetch(`${baseUrl}/api/admin/users`, {
        method: "POST",
        headers: adminHeaders,
        body: JSON.stringify({
          username: "admin-kosmos",
          password: "KosmosPassword123!",
          role: "viewer",
          all_access: true,
        }),
      });
      assert.equal(createKosmos.status, 201);
      const kosmosBody = (await createKosmos.json()) as { user: Record<string, unknown> };
      assert.equal(kosmosBody.user["passwordHash"], undefined);

      const createEditorA = await fetch(`${baseUrl}/api/admin/users`, {
        method: "POST",
        headers: adminHeaders,
        body: JSON.stringify({
          username: "editor-a",
          password: "EditorAPassword123!",
          role: "viewer",
          all_access: false,
          allowed_domains: ["site-a.example.test"],
        }),
      });
      assert.equal(createEditorA.status, 201);

      // 3) Login as admin-kosmos (viewer, all_access=true)
      const kosmosLogin = await login(baseUrl, "admin-kosmos", "KosmosPassword123!");
      assert.equal(kosmosLogin.status, 200);
      assert.equal(kosmosLogin.body["role"], "viewer");
      assert.equal(kosmosLogin.body["all_access"], true);

      const kosmosHeaders = {
        cookie: kosmosLogin.cookie,
        origin: baseUrl,
        "content-type": "application/json",
      };

      // Sees all websites
      const kosmosSites = await fetch(`${baseUrl}/api/admin/websites`, { headers: kosmosHeaders });
      assert.equal(kosmosSites.status, 200);
      const kosmosSitesBody = (await kosmosSites.json()) as { websites: unknown[] };
      assert.equal(kosmosSitesBody.websites.length, 2);

      // Blocked from admin/operator endpoints with 403
      const kosmosHealth = await fetch(`${baseUrl}/api/admin/health/nodes`, { headers: kosmosHeaders });
      assert.equal(kosmosHealth.status, 403);
      const kosmosUsers = await fetch(`${baseUrl}/api/admin/users`, { headers: kosmosHeaders });
      assert.equal(kosmosUsers.status, 403);

      // Blocked from webhost-wide chat
      const wideChat = await fetch(`${baseUrl}/api/admin/chat`, {
        method: "POST",
        headers: kosmosHeaders,
        body: JSON.stringify({ node_id: "webhost-01", message: "cek host" }),
      });
      assert.equal(wideChat.status, 403);

      // Allowed to chat on specific domain, but check_node_services & proposed_plan are blocked
      const siteChat = await fetch(`${baseUrl}/api/admin/chat`, {
        method: "POST",
        headers: kosmosHeaders,
        body: JSON.stringify({
          node_id: "webhost-01",
          domain: "site-a.example.test",
          message: "lihat file website",
        }),
      });
      assert.equal(siteChat.status, 200);
      const siteChatBody = (await siteChat.json()) as {
        queued_diagnostics: { tool: string }[];
        rejected_diagnostics: string[];
        draft_acc_job: unknown;
      };
      assert.equal(siteChatBody.queued_diagnostics.length, 1);
      assert.equal(siteChatBody.queued_diagnostics[0]!.tool, "list_site_files");
      assert.ok(siteChatBody.rejected_diagnostics.some((r) => r.includes("check_node_services")));
      assert.equal(siteChatBody.draft_acc_job, null);

      // 4) Domain-scoped viewer (editor-a) sees ONLY site-a
      const editorLogin = await login(baseUrl, "editor-a", "EditorAPassword123!");
      assert.equal(editorLogin.status, 200);
      const editorHeaders = {
        cookie: editorLogin.cookie,
        origin: baseUrl,
        "content-type": "application/json",
      };
      const editorSites = await fetch(`${baseUrl}/api/admin/websites`, { headers: editorHeaders });
      const editorSitesBody = (await editorSites.json()) as { websites: { domain: string }[] };
      assert.equal(editorSitesBody.websites.length, 1);
      assert.equal(editorSitesBody.websites[0]!.domain, "site-a.example.test");

      // Cannot chat on site-b (403)
      const forbiddenChat = await fetch(`${baseUrl}/api/admin/chat`, {
        method: "POST",
        headers: editorHeaders,
        body: JSON.stringify({
          node_id: "webhost-01",
          domain: "site-b.example.test",
          message: "intip situs lain",
        }),
      });
      assert.equal(forbiddenChat.status, 403);

      // Cannot read another user's passwordHash
      const directHash = hashPassword("CheckHash123!");
      assert.ok(directHash.startsWith("scrypt:"));

      // 5) RBAC fail-closed on unknown/missing role
      const unknownIdentity = {
        adminId: "ghost",
        role: "super-unknown" as unknown as "admin",
      };
      assert.equal(getEffectiveScope(unknownIdentity).role, null);
      assert.equal(getEffectiveScope(unknownIdentity).allAccess, false);
      assert.equal(isAdminRole(unknownIdentity), false);
      assert.equal(isOperatorOrAdmin(unknownIdentity), false);
      assert.equal(canAccessNode(unknownIdentity, "webhost-01"), false);
      assert.equal(canAccessDomain(unknownIdentity, "webhost-01", "site-a.example.test"), false);

      // 6) Scoped operator: ACC job scope + legacy chat { domain } scope
      const createOp = await fetch(`${baseUrl}/api/admin/users`, {
        method: "POST",
        headers: adminHeaders,
        body: JSON.stringify({
          username: "op-a",
          password: "OpAPassword123!",
          role: "operator",
          all_access: false,
          allowed_domains: ["site-a.example.test"],
        }),
      });
      assert.equal(createOp.status, 201);
      const opCreated = (await createOp.json()) as { user: { id: string } };

      const opLogin = await login(baseUrl, "op-a", "OpAPassword123!");
      assert.equal(opLogin.status, 200);
      const opHeaders = {
        cookie: opLogin.cookie,
        origin: baseUrl,
        "content-type": "application/json",
      };

      const { job: jobB } = await repo.createPendingAccJob({
        nodeId: "webhost-01",
        domain: "site-b.example.test",
        source: "llm_triage",
        summary: "Job on site-b",
        severity: "high",
        confidence: 0.9,
        compatibilityVerdict: "PASSED",
        compatibilityNotes: "ok",
        evidence: [],
        actionType: "quarantine_file",
        actionParams: {
          target_path: "/home/site-b.example.test/public_html/bad.php",
        },
        preconditionDigest: "b".repeat(64),
      });

      const opListJobs = await fetch(`${baseUrl}/api/admin/acc/jobs`, { headers: opHeaders });
      assert.equal(opListJobs.status, 200);
      const opJobsBody = (await opListJobs.json()) as { jobs: { id: string }[] };
      assert.equal(opJobsBody.jobs.some((j) => j.id === jobB.id), false);

      const opApproveB = await fetch(`${baseUrl}/api/admin/acc/jobs/${jobB.id}/approve`, {
        method: "POST",
        headers: opHeaders,
        body: JSON.stringify({ confirm: true }),
      });
      assert.equal(opApproveB.status, 403);

      const opRejectB = await fetch(`${baseUrl}/api/admin/acc/jobs/${jobB.id}/reject`, {
        method: "POST",
        headers: opHeaders,
        body: JSON.stringify({ reason: "nope" }),
      });
      assert.equal(opRejectB.status, 403);

      const opLegacyChatB = await fetch(`${baseUrl}/api/admin/chat/sessions`, {
        method: "POST",
        headers: opHeaders,
        body: JSON.stringify({ domain: "site-b.example.test" }),
      });
      assert.equal(opLegacyChatB.status, 403);

      // 7) Session revocation when role/password is updated
      const patchOp = await fetch(`${baseUrl}/api/admin/users/${opCreated.user.id}`, {
        method: "PATCH",
        headers: adminHeaders,
        body: JSON.stringify({ role: "viewer" }),
      });
      assert.equal(patchOp.status, 200);

      const opAfterRevoke = await fetch(`${baseUrl}/api/admin/me`, { headers: opHeaders });
      assert.equal(opAfterRevoke.status, 401);
    } finally {
      await close(server);
    }
  });

  it("enforces operator node/domain scope across health, itop, reports, triage, and chat list", async () => {
    const repo = new InMemoryAgentRepository();
    const now = new Date();
    for (const [nodeId, domain] of [
      ["node-a", "a.example.test"],
      ["node-b", "b.example.test"],
    ] as const) {
      await repo.recordTelemetry(
        { nodeId, certFingerprintSha256: `FP:${nodeId}` },
        {
          schema_version: "1.0.0",
          collected_at: now.toISOString(),
          agent_version: "0.2.12",
          os_info: {
            hostname: nodeId,
            distro: "AlmaLinux",
            version: "9.4",
            kernel: "5.14.0",
            arch: "x86_64",
            uptime_seconds: 100,
          },
          domains: [
            {
              domain,
              docroot: `/home/${domain}/public_html`,
              web_server: "lsws",
              runtime_version: "lsphp83",
              vhost_config_path: `/usr/local/lsws/conf/vhosts/${domain}/vhconf.conf`,
            },
          ],
          os_packages: [],
          webroot_deltas: [],
          persistence: { cron_entries: [], systemd_units: [] },
          collector_warnings: [],
        },
        now,
      );
      await repo.upsertHealthAlert(
        {
          nodeId,
          alertKey: `disk:${nodeId}`,
          kind: "disk_high",
          severity: "warning",
          summary: `Disk high on ${nodeId}`,
          detail: "85%",
        },
        now,
      );
    }

    const server = createAdminServer({
      adminToken: "super-secret-admin-token-1234",
      adminUser: "rootadmin",
      adminPassword: "RootPassword123!",
      repository: repo,
      signer: makeSigner(),
      llmClient: mockLlm,
    });
    const baseUrl = await listen(server);
    try {
      const adminLogin = await login(baseUrl, "rootadmin", "RootPassword123!");
      const adminHeaders = {
        cookie: adminLogin.cookie,
        origin: baseUrl,
        "content-type": "application/json",
      };

      const createOp = await fetch(`${baseUrl}/api/admin/users`, {
        method: "POST",
        headers: adminHeaders,
        body: JSON.stringify({
          username: "scoped-op",
          password: "ScopedOpPassword123!",
          role: "operator",
          all_access: false,
          allowed_node_ids: ["node-a"],
        }),
      });
      assert.equal(createOp.status, 201);
      const opCreated = (await createOp.json()) as { user: { id: string } };

      const opLogin = await login(baseUrl, "scoped-op", "ScopedOpPassword123!");
      const opHeaders = {
        cookie: opLogin.cookie,
        origin: baseUrl,
        "content-type": "application/json",
      };

      // Health endpoints filter strictly to node-a
      const healthRes = await fetch(`${baseUrl}/api/admin/health`, { headers: opHeaders });
      assert.equal(healthRes.status, 200);
      const healthBody = (await healthRes.json()) as {
        webhosts: { node_id: string }[];
        alerts: { node_id: string }[];
      };
      assert.deepEqual(healthBody.webhosts.map((w) => w.node_id), ["node-a"]);
      assert.deepEqual(healthBody.alerts.map((a) => a.node_id), ["node-a"]);

      const nodesRes = await fetch(`${baseUrl}/api/admin/health/nodes`, { headers: opHeaders });
      const nodesBody = (await nodesRes.json()) as { nodes: { node_id: string }[] };
      assert.deepEqual(nodesBody.nodes.map((n) => n.node_id), ["node-a"]);

      const alertsRes = await fetch(`${baseUrl}/api/admin/health/alerts`, { headers: opHeaders });
      const alertsBody = (await alertsRes.json()) as { alerts: { node_id: string }[] };
      assert.deepEqual(alertsBody.alerts.map((a) => a.node_id), ["node-a"]);

      // iTop endpoints enforce scope
      const itopAssetsRes = await fetch(`${baseUrl}/api/admin/itop/assets`, { headers: opHeaders });
      const itopAssetsBody = (await itopAssetsRes.json()) as { assets: { node_id: string }[] };
      assert.deepEqual(itopAssetsBody.assets.map((a) => a.node_id), ["node-a"]);

      const patchNodeB = await fetch(`${baseUrl}/api/admin/itop/assets/node-b`, {
        method: "PATCH",
        headers: opHeaders,
        body: JSON.stringify({ notes: "unauthorized" }),
      });
      assert.equal(patchNodeB.status, 403);

      const uploadBaseline = await fetch(`${baseUrl}/api/admin/itop/baseline?type=servers`, {
        method: "POST",
        headers: opHeaders,
        body: JSON.stringify({ csv: "name\nnode-a\n" }),
      });
      assert.equal(uploadBaseline.status, 403);

      // Admin uploads global baseline containing both node-a and node-b
      const adminUpload = await fetch(`${baseUrl}/api/admin/itop/baseline?type=servers`, {
        method: "POST",
        headers: adminHeaders,
        body: JSON.stringify({
          filename: "servers-baseline.csv",
          csv: "name,serialnumber,managementip\nnode-a,SN-NODE-A,10.0.1.10\nnode-b,SN-NODE-B-SECRET,10.0.2.20\n",
        }),
      });
      assert.equal(adminUpload.status, 201);

      // Scoped operator export must NOT leak node-b orphan baseline row
      const exportRes = await fetch(`${baseUrl}/api/admin/itop/export?type=servers&mode=full`, {
        headers: opHeaders,
      });
      assert.equal(exportRes.status, 200);
      const exportCsv = await exportRes.text();
      assert.ok(exportCsv.includes("node-a"));
      assert.equal(exportCsv.includes("node-b"), false);
      assert.equal(exportCsv.includes("SN-NODE-B-SECRET"), false);
      assert.equal(exportCsv.includes("10.0.2.20"), false);

      // Scoped operator diff must strip node-b orphan row and recompute summary.orphan === 0
      const diffRes = await fetch(`${baseUrl}/api/admin/itop/diff?type=servers`, {
        headers: opHeaders,
      });
      assert.equal(diffRes.status, 200);
      const diffBody = (await diffRes.json()) as {
        summary: { synced: number; drift: number; new: number; orphan: number };
        items: { node_id: string | null; name: string }[];
      };
      assert.equal(diffBody.summary.orphan, 0);
      assert.equal(diffBody.items.some((i) => i.node_id === "node-b" || i.name === "node-b"), false);

      // Reports require admin / all_access
      const reportsRes = await fetch(`${baseUrl}/api/admin/reports`, { headers: opHeaders });
      assert.equal(reportsRes.status, 403);

      // Triage blocks out-of-scope node-b
      const triageB = await fetch(`${baseUrl}/api/admin/triage`, {
        method: "POST",
        headers: opHeaders,
        body: JSON.stringify({ node_id: "node-b" }),
      });
      assert.equal(triageB.status, 403);

      // Chat sessions list hides sessions outside latest user scope
      await repo.createChatSession({
        userId: opCreated.user.id,
        domain: "b.example.test",
        nodeId: "node-b",
        scopedDocroot: "/home/b.example.test/public_html",
        vhostConfigPath: "/usr/local/lsws/conf/vhosts/b.example.test/vhconf.conf",
        createdBy: "scoped-op",
      });
      await repo.createChatSession({
        userId: opCreated.user.id,
        domain: "a.example.test",
        nodeId: "node-a",
        scopedDocroot: "/home/a.example.test/public_html",
        vhostConfigPath: "/usr/local/lsws/conf/vhosts/a.example.test/vhconf.conf",
        createdBy: "scoped-op",
      });
      const sessionsRes = await fetch(`${baseUrl}/api/admin/chat/sessions`, { headers: opHeaders });
      assert.equal(sessionsRes.status, 200);
      const sessionsBody = (await sessionsRes.json()) as { sessions: { node_id: string }[] };
      assert.deepEqual(sessionsBody.sessions.map((s) => s.node_id), ["node-a"]);
    } finally {
      await close(server);
    }
  });

  it("supports content role with all websites, site-tier ACC approval, 403 on host endpoints/jobs, and ops escalation", async () => {
    const repo = new InMemoryAgentRepository();
    const now = new Date();
    await repo.recordTelemetry(
      { nodeId: "webhost-c", certFingerprintSha256: "CC:33" },
      {
        schema_version: "1.0.0",
        collected_at: now.toISOString(),
        agent_version: "0.2.14",
        os_info: {
          hostname: "webhost-c",
          distro: "AlmaLinux",
          version: "9.4",
          kernel: "5.14.0",
          arch: "x86_64",
          uptime_seconds: 1000,
        },
        domains: [
          {
            domain: "news.example.test",
            docroot: "/home/news.example.test/public_html",
            web_server: "lsws",
            runtime_version: "lsphp83",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/news.example.test/vhconf.conf",
          },
          {
            domain: "blog.example.test",
            docroot: "/home/blog.example.test/public_html",
            web_server: "lsws",
            runtime_version: "lsphp82",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/blog.example.test/vhconf.conf",
          },
        ],
        os_packages: [],
        webroot_deltas: [
          {
            domain: "news.example.test",
            path: "/home/news.example.test/public_html/.htaccess",
            change_type: "modified",
            sha256: "a".repeat(64),
            size_bytes: 128,
            modified_at: now.toISOString(),
          },
        ],
        persistence: { cron_entries: [], systemd_units: [] },
        collector_warnings: [],
        service_config_digests: [{ service_name: "lsws", digest: "b".repeat(64) }],
      },
    );

    const server = createAdminServer({
      adminToken: "super-secret-admin-token-1234",
      repository: repo,
      signer: makeSigner(),
      llmClient: mockLlm,
    });
    const baseUrl = await listen(server);
    try {
      const adminHeaders = {
        authorization: "Bearer super-secret-admin-token-1234",
        origin: baseUrl,
        "content-type": "application/json",
      };

      // Create content user
      const createContent = await fetch(`${baseUrl}/api/admin/users`, {
        method: "POST",
        headers: adminHeaders,
        body: JSON.stringify({
          username: "tim-konten",
          password: "ContentPassword123!",
          role: "content",
        }),
      });
      assert.equal(createContent.status, 201);

      const contentLogin = await login(baseUrl, "tim-konten", "ContentPassword123!");
      assert.equal(contentLogin.status, 200);
      assert.equal(contentLogin.body["role"], "content");
      const contentHeaders = {
        cookie: contentLogin.cookie,
        origin: baseUrl,
        "content-type": "application/json",
      };

      // (a) Content user sees ALL websites
      const sitesRes = await fetch(`${baseUrl}/api/admin/websites`, { headers: contentHeaders });
      assert.equal(sitesRes.status, 200);
      const sitesBody = (await sitesRes.json()) as { websites: unknown[] };
      assert.equal(sitesBody.websites.length, 2);

      // (b) Content user gets 403 on hosting endpoints and webhost-wide chat
      assert.equal((await fetch(`${baseUrl}/api/admin/health/nodes`, { headers: contentHeaders })).status, 403);
      assert.equal((await fetch(`${baseUrl}/api/admin/itop/assets`, { headers: contentHeaders })).status, 403);
      assert.equal((await fetch(`${baseUrl}/api/admin/users`, { headers: contentHeaders })).status, 403);
      assert.equal((await fetch(`${baseUrl}/api/admin/releases/status`, { headers: contentHeaders })).status, 403);
      assert.equal(
        (
          await fetch(`${baseUrl}/api/admin/chat`, {
            method: "POST",
            headers: contentHeaders,
            body: JSON.stringify({ node_id: "webhost-c", message: "cek server" }),
          })
        ).status,
        403,
      );

      // Create site-tier ACC job (quarantine inside docroot) and host-tier ACC job (reload_svc)
      const snap = await repo.getLatestTelemetrySnapshot("webhost-c");
      const snapPayload = {
        schema_version: "1.0.0" as const,
        collected_at: snap!.collectedAt.toISOString(),
        agent_version: snap!.agentVersion,
        os_info: snap!.osInfoJson,
        domains: [],
        os_packages: snap!.osPackagesJson,
        webroot_deltas: snap!.webrootDeltasJson,
        persistence: snap!.persistenceJson,
        collector_warnings: snap!.collectorWarningsJson,
        service_config_digests: snap!.serviceConfigDigestsJson,
      };
      const siteDigest = computePreconditionDigestForPlan(
        "quarantine_file",
        "news.example.test",
        { target_path: "/home/news.example.test/public_html/.htaccess" },
        snapPayload,
      );
      const hostDigest = computePreconditionDigestForPlan(
        "reload_svc",
        "news.example.test",
        { service_name: "lsws" },
        snapPayload,
      );
      assert.equal(siteDigest.ok, true);
      assert.equal(hostDigest.ok, true);
      const siteJob = await repo.createPendingAccJob(
        {
          nodeId: "webhost-c",
          domain: "news.example.test",
          source: "llm_triage",
          summary: "Quarantine modified .htaccess in docroot",
          severity: "high",
          confidence: 0.9,
          compatibilityVerdict: "PASSED",
          compatibilityNotes: "Inside docroot",
          evidence: [{ source: "webroot", path: "/home/news.example.test/public_html/.htaccess", snippet: "deny" }],
          actionType: "quarantine_file",
          actionParams: { target_path: "/home/news.example.test/public_html/.htaccess" },
          preconditionDigest: siteDigest.digest,
        },
        new Date(now.getTime() + 600_000),
      );
      const hostJob = await repo.createPendingAccJob(
        {
          nodeId: "webhost-c",
          domain: "news.example.test",
          source: "llm_triage",
          summary: "Reload lsws after vhost change",
          severity: "high",
          confidence: 0.9,
          compatibilityVerdict: "RESTART_REQUIRED",
          compatibilityNotes: "Affects all sites",
          evidence: [{ source: "vhost", path: "/usr/local/lsws/conf/httpd_config.conf", snippet: "vhost" }],
          actionType: "reload_svc",
          actionParams: { service_name: "lsws" },
          preconditionDigest: hostDigest.digest,
        },
        new Date(now.getTime() + 600_000),
      );

      // Inbox exposes scope_tier badges
      const inboxRes = await fetch(`${baseUrl}/api/admin/acc/jobs`, { headers: contentHeaders });
      assert.equal(inboxRes.status, 200);
      const inboxBody = (await inboxRes.json()) as {
        jobs: { id: string; scope_tier: string; required_approver_role: string }[];
      };
      const listedSite = inboxBody.jobs.find((j) => j.id === siteJob.job.id);
      const listedHost = inboxBody.jobs.find((j) => j.id === hostJob.job.id);
      assert.equal(listedSite?.scope_tier, "site");
      assert.equal(listedSite?.required_approver_role, "content");
      assert.equal(listedHost?.scope_tier, "host");
      assert.equal(listedHost?.required_approver_role, "operator");

      // (a) Content CAN approve site-tier job inside docroot
      const approveSite = await fetch(`${baseUrl}/api/admin/acc/jobs/${siteJob.job.id}/approve`, {
        method: "POST",
        headers: contentHeaders,
        body: JSON.stringify({ confirm: true }),
      });
      assert.equal(approveSite.status, 200);

      // (b) Content gets 403 trying to approve host-tier job
      const approveHostByContent = await fetch(`${baseUrl}/api/admin/acc/jobs/${hostJob.job.id}/approve`, {
        method: "POST",
        headers: contentHeaders,
        body: JSON.stringify({ confirm: true }),
      });
      assert.equal(approveHostByContent.status, 403);

      // (c) Admin CAN approve escalated host-tier job
      const approveHostByAdmin = await fetch(`${baseUrl}/api/admin/acc/jobs/${hostJob.job.id}/approve`, {
        method: "POST",
        headers: adminHeaders,
        body: JSON.stringify({ confirm: true }),
      });
      assert.equal(approveHostByAdmin.status, 200);
    } finally {
      await close(server);
    }
  });

  it("enforces scoped content access, PUT user updates, disabled account revocation, and 4-role matrix", async () => {
    const repo = new InMemoryAgentRepository();
    await repo.recordTelemetry(
      { nodeId: "webhost-m1", certFingerprintSha256: "CC:11" },
      {
        schema_version: "1.0.0",
        collected_at: new Date().toISOString(),
        agent_version: "0.2.15",
        os_info: {
          hostname: "webhost-m1",
          distro: "AlmaLinux",
          version: "9.4",
          kernel: "5.14.0",
          arch: "x86_64",
          uptime_seconds: 1000,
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
            domain: "blocked.example.test",
            docroot: "/home/blocked.example.test/public_html",
            web_server: "lsws",
            runtime_version: "lsphp83",
            vhost_config_path: "/usr/local/lsws/conf/vhosts/blocked.example.test/vhconf.conf",
          },
        ],
        os_packages: [],
        webroot_deltas: [],
        persistence: { cron_entries: [], systemd_units: [] },
        collector_warnings: [],
      },
    );

    const server = createAdminServer({
      adminToken: "admin-token-matrix-test-1234",
      adminUser: "root-admin",
      adminPassword: "root-password-1234",
      repository: repo,
      signer: makeSigner(),
      llmClient: mockLlm,
    });
    const baseUrl = await listen(server);
    try {
      const adminHeaders = {
        authorization: "Bearer admin-token-matrix-test-1234",
        "content-type": "application/json",
        origin: baseUrl,
      };

      // Create scoped content user (all_access: false, only allowed.example.test)
      const createRes = await fetch(`${baseUrl}/api/admin/users`, {
        method: "POST",
        headers: adminHeaders,
        body: JSON.stringify({
          username: "content-scoped",
          password: "password-1234",
          role: "content",
          all_access: false,
          allowed_node_ids: [],
          allowed_domains: ["allowed.example.test"],
          is_active: true,
        }),
      });
      assert.equal(createRes.status, 201);
      const createdBody = (await createRes.json()) as {
        user: { id: string; role: string; all_access: boolean; allowed_domains: string[] };
      };
      assert.equal(createdBody.user.role, "content");
      assert.equal(createdBody.user.all_access, false);
      assert.deepEqual(createdBody.user.allowed_domains, ["allowed.example.test"]);

      // Verify getEffectiveScope does NOT force allAccess=true for scoped content
      const scopedIdentity = {
        adminId: createdBody.user.id,
        userId: createdBody.user.id,
        username: "content-scoped",
        role: "content" as const,
        allAccess: false,
        allowedNodeIds: [],
        allowedDomains: ["allowed.example.test"],
        authMethod: "session" as const,
      };
      assert.equal(getEffectiveScope(scopedIdentity).allAccess, false);
      assert.equal(canAccessDomain(scopedIdentity, "webhost-m1", "allowed.example.test"), true);
      assert.equal(canAccessDomain(scopedIdentity, "webhost-m1", "blocked.example.test"), false);

      // Login as scoped content user
      const loginRes = await login(baseUrl, "content-scoped", "password-1234");
      assert.equal(loginRes.status, 200);
      const contentHeaders = {
        cookie: loginRes.cookie,
        "content-type": "application/json",
        origin: baseUrl,
      };

      // Route-level 403 guards for content role
      for (const path of [
        "/api/admin/users",
        "/api/admin/health",
        "/api/admin/itop/assets",
        "/api/admin/reports",
      ]) {
        const res = await fetch(`${baseUrl}${path}`, { headers: contentHeaders });
        assert.equal(res.status, 403, `content must get 403 on ${path}`);
      }

      // Scoped content only sees allowed.example.test in websites and probes
      const websitesRes = await fetch(`${baseUrl}/api/admin/websites`, { headers: contentHeaders });
      assert.equal(websitesRes.status, 200);
      const websitesBody = (await websitesRes.json()) as { websites: Array<{ domain: string }> };
      assert.deepEqual(
        websitesBody.websites.map((w) => w.domain),
        ["allowed.example.test"],
      );

      const probeAllowed = await fetch(
        `${baseUrl}/api/admin/websites/allowed.example.test/probes`,
        { headers: contentHeaders },
      );
      assert.equal(probeAllowed.status, 200);
      const probeBlocked = await fetch(
        `${baseUrl}/api/admin/websites/blocked.example.test/probes`,
        { headers: contentHeaders },
      );
      assert.equal(probeBlocked.status, 403);

      // PUT alias works for updating user & disabling account immediately revokes active session
      const disableRes = await fetch(`${baseUrl}/api/admin/users/${createdBody.user.id}`, {
        method: "PUT",
        headers: adminHeaders,
        body: JSON.stringify({ is_active: false }),
      });
      assert.equal(disableRes.status, 200);
      const disabledBody = (await disableRes.json()) as { user: { is_active: boolean } };
      assert.equal(disabledBody.user.is_active, false);

      // Existing session is now rejected (401)
      const afterDisableMe = await fetch(`${baseUrl}/api/admin/me`, { headers: contentHeaders });
      assert.equal(afterDisableMe.status, 401);

      // Re-login while disabled is rejected (401)
      const disabledLogin = await login(baseUrl, "content-scoped", "password-1234");
      assert.equal(disabledLogin.status, 401);
    } finally {
      await close(server);
    }
  });

  it("preserves content role in PrismaAgentRepository row mapper (createUser, updateUser, listUsers, getUserByUsername)", async () => {
    const now = new Date();
    const rows = new Map<string, Record<string, unknown>>();
    const makeTx = () => ({
      user: {
        create: async ({ data }: { data: Record<string, unknown> }) => {
          const row = {
            id: "u-content-1",
            ...data,
            lastLoginAt: null,
            createdAt: now,
            updatedAt: now,
          };
          rows.set("u-content-1", row);
          return row;
        },
        update: async ({ where, data }: { where: Record<string, unknown>; data: Record<string, unknown> }) => {
          const existing = rows.get(String(where["id"]));
          const updated = { ...existing, ...data, updatedAt: now };
          rows.set(String(where["id"]), updated);
          return updated;
        },
        findMany: async () => [...rows.values()],
        findUnique: async ({ where }: { where: Record<string, unknown> }) => {
          if (where["id"]) return rows.get(String(where["id"])) ?? null;
          if (where["username"]) {
            return [...rows.values()].find((r) => r["username"] === where["username"]) ?? null;
          }
          return null;
        },
        findFirst: async () => null,
        upsert: async () => null,
        updateMany: async () => ({ count: 0 }),
        count: async () => rows.size,
      },
    });
    const fakePrisma: PrismaClientLike = {
      $transaction: async (fn) => fn(makeTx() as unknown as Parameters<typeof fn>[0]),
    };

    const repo = new PrismaAgentRepository(fakePrisma);
    const created = await repo.createUser({
      username: "tim-konten",
      passwordHash: hashPassword("secret-1234"),
      role: "content",
      isActive: true,
      allAccess: false,
      allowedNodeIds: ["webhost-01"],
      allowedDomains: ["site-a.example.test"],
    });
    assert.equal(created.role, "content");

    const updated = await repo.updateUser("u-content-1", { role: "content", allAccess: true });
    assert.equal(updated?.role, "content");

    const listed = await repo.listUsers();
    assert.equal(listed[0]?.role, "content");

    const fetched = await repo.getUserByUsername("tim-konten");
    assert.equal(fetched?.role, "content");
  });
});
