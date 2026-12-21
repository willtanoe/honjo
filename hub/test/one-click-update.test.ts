import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { createAdminServer } from "../src/admin-server.ts";
import { handleAgentNextUpdate } from "../src/api/agent/updates.ts";
import { InMemoryAgentRepository } from "../src/db/repository.ts";
import type { LlmProviderClient } from "../src/engine/llm/client.ts";
import { Ed25519BundleSigner } from "../src/engine/signer/ed25519.ts";
import {
  AGENT_BINARY_NAME,
  AGENT_SERVICE_NAME,
  MANIFEST_JSON_NAME,
  MANIFEST_SIG_NAME,
  SHA256SUMS_NAME,
  syncReleaseFromGitHub,
} from "../src/release-sync.ts";

function makeSigner(): { signer: Ed25519BundleSigner; rawPubB64: string; privKey: ReturnType<typeof generateKeyPairSync>["privateKey"] } {
  const kp = generateKeyPairSync("ed25519");
  const spki = kp.publicKey.export({ type: "spki", format: "der" });
  return {
    signer: new Ed25519BundleSigner(
      kp.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
      kp.publicKey.export({ type: "spki", format: "pem" }).toString(),
    ),
    rawPubB64: spki.subarray(spki.length - 32).toString("base64"),
    privKey: kp.privateKey,
  };
}

function sha256(buf: Buffer): string {
  return createHash("sha256").update(buf).digest("hex");
}

const unusedLlm: LlmProviderClient = {
  async triageTelemetry() {
    throw new Error("unused");
  },
  async runScopedChatTurn() {
    throw new Error("unused");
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

describe("One-Click Agent Update rollout", () => {
  it("rejects 400 without confirm:true and 503 when releaseSigner is missing", async () => {
    const job = makeSigner();
    const repo = new InMemoryAgentRepository();
    const releasesDir = mkdtempSync(join(tmpdir(), "honjo-rollout-nosigner-"));
    const server = createAdminServer({
      adminToken: "super-secret-admin-token-1234",
      repository: repo,
      signer: job.signer,
      llmClient: unusedLlm,
      releases: {
        releasesDir,
        latestVersionFn: async () => "0.2.3",
      },
    });
    const baseUrl = await listen(server);
    try {
      const statusRes = await fetch(`${baseUrl}/api/admin/releases/status`, {
        headers: { authorization: "Bearer super-secret-admin-token-1234" },
      });
      assert.equal(statusRes.status, 200);
      const statusBody = (await statusRes.json()) as Record<string, unknown>;
      assert.equal(statusBody["can_sign_updates"], false);
      // Passive status endpoint must never call GitHub API (stays local-only).
      assert.equal(statusBody["latest_version"], null);

      const noConfirm = await fetch(`${baseUrl}/api/admin/updates/rollout`, {
        method: "POST",
        headers: {
          authorization: "Bearer super-secret-admin-token-1234",
          "content-type": "application/json",
        },
        body: JSON.stringify({ node_ids: ["webhost-01"] }),
      });
      assert.equal(noConfirm.status, 400);

      const noSigner = await fetch(`${baseUrl}/api/admin/updates/rollout`, {
        method: "POST",
        headers: {
          authorization: "Bearer super-secret-admin-token-1234",
          "content-type": "application/json",
        },
        body: JSON.stringify({ node_ids: ["webhost-01"], confirm: true }),
      });
      assert.equal(noSigner.status, 503);
      const body = (await noSigner.json()) as { error: string };
      assert.equal(body.error, "release_signer_not_configured");
    } finally {
      await close(server);
      rmSync(releasesDir, { recursive: true, force: true });
    }
  });

  it("auto-syncs from GitHub, schedules node, exposes pending_update, and serves signed manifest", async () => {
    const job = makeSigner();
    const rel = makeSigner();
    const repo = new InMemoryAgentRepository();
    const releasesDir = mkdtempSync(join(tmpdir(), "honjo-rollout-sync-"));

    await repo.recordHealthHeartbeat(
      { nodeId: "webhost-01", certFingerprintSha256: "AA:BB" },
      {
        schema_version: "1.0.0",
        node_id: "webhost-01",
        agent_version: "0.2.1",
        timestamp: new Date().toISOString(),
        uptime_secs: 3600,
        load_avg: { m1: 0.1, m5: 0.1, m15: 0.1 },
        cpu_usage_pct: 5,
        ram_total_mb: 2048,
        ram_available_mb: 1536,
        ram_used_pct: 25,
        swap_total_mb: 0,
        swap_used_mb: 0,
        disk_total_gb: 50,
        disk_used_gb: 10,
        disk_used_pct: 20,
        inode_total: 10000,
        inode_used: 500,
        inode_used_pct: 5,
        service_states: [],
        triggers: [],
      },
    );

    const binBytes = Buffer.from("fake-agent-v0.2.3");
    const svcBytes = Buffer.from("[Unit]\nDescription=Honjo Agent\n");
    const manifestBytes = Buffer.from(
      JSON.stringify({
        version: "0.2.3",
        target: "x86_64-unknown-linux-musl",
        filename: AGENT_BINARY_NAME,
        sha256: sha256(binBytes),
        service_file: AGENT_SERVICE_NAME,
        service_sha256: sha256(svcBytes),
      }) + "\n",
    );
    const sigBytes = Buffer.from(`${sign(null, manifestBytes, rel.privKey).toString("base64")}\n`);
    const sumsBytes = Buffer.from(
      [
        `${sha256(binBytes)}  ${AGENT_BINARY_NAME}`,
        `${sha256(svcBytes)}  ${AGENT_SERVICE_NAME}`,
        `${sha256(manifestBytes)}  ${MANIFEST_JSON_NAME}`,
        `${sha256(sigBytes)}  ${MANIFEST_SIG_NAME}`,
      ].join("\n") + "\n",
    );
    const assets = new Map<string, Buffer>([
      [AGENT_BINARY_NAME, binBytes],
      [AGENT_SERVICE_NAME, svcBytes],
      [MANIFEST_JSON_NAME, manifestBytes],
      [MANIFEST_SIG_NAME, sigBytes],
      [SHA256SUMS_NAME, sumsBytes],
    ]);
    const fakeFetch = (async (url: string | URL | Request) => {
      const u = String(url);
      if (u.endsWith("/releases/latest")) {
        return new Response(
          JSON.stringify({
            tag_name: "v0.2.3",
            assets: [...assets.keys()].map((name) => ({
              name,
              url: `https://example.test/${name}`,
              browser_download_url: `https://example.test/${name}`,
            })),
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      const data = assets.get(u.split("/").pop() ?? "");
      return data ? new Response(new Uint8Array(data), { status: 200 }) : new Response("no", { status: 404 });
    }) as typeof fetch;

    const server = createAdminServer({
      adminToken: "super-secret-admin-token-1234",
      repository: repo,
      signer: job.signer,
      releaseSigner: rel.signer,
      llmClient: unusedLlm,
      releases: {
        releasesDir,
        releasePubkey: rel.rawPubB64,
        latestVersionFn: async () => "0.2.3",
        syncFn: (opts) => syncReleaseFromGitHub({ ...opts, fetchImpl: fakeFetch }),
      },
    });
    const baseUrl = await listen(server);
    try {
      const rolloutRes = await fetch(`${baseUrl}/api/admin/updates/rollout`, {
        method: "POST",
        headers: {
          authorization: "Bearer super-secret-admin-token-1234",
          "content-type": "application/json",
        },
        body: JSON.stringify({ node_ids: ["webhost-01"], confirm: true, auto_sync: true }),
      });
      assert.equal(rolloutRes.status, 200);
      const rollout = (await rolloutRes.json()) as { status: string; version: string; synced: boolean; sha256: string };
      assert.equal(rollout.status, "queued");
      assert.equal(rollout.version, "0.2.3");
      assert.equal(rollout.synced, true);
      assert.equal(rollout.sha256, sha256(binBytes));

      const healthRes = await fetch(`${baseUrl}/api/admin/health/nodes`, {
        headers: { authorization: "Bearer super-secret-admin-token-1234" },
      });
      assert.equal(healthRes.status, 200);
      const healthBody = (await healthRes.json()) as {
        nodes: { node_id: string; agent_version: string; pending_update: { target_version: string; status: string } | null }[];
      };
      const node = healthBody.nodes.find((n) => n.node_id === "webhost-01");
      assert.ok(node);
      assert.equal(node.agent_version, "0.2.1");
      assert.deepEqual(node.pending_update, { target_version: "0.2.3", status: "queued" });

      const nextUpdate = await handleAgentNextUpdate(
        { nodeId: "webhost-01", certFingerprintSha256: "AA:BB" },
        repo,
        rel.signer,
      );
      assert.equal(nextUpdate.statusCode, 200);
      const manifest = nextUpdate.body["manifest"] as { version: string; node_id: string; signature: string };
      assert.equal(manifest.version, "0.2.3");
      assert.equal(manifest.node_id, "webhost-01");
      assert.ok(typeof manifest.signature === "string" && manifest.signature.length > 0);

      // Guard against passing a raw object to apiCall() (would serialize as "[object Object]").
      const appJs = readFileSync(new URL("../src/web/app.js", import.meta.url), "utf8");
      assert.match(
        appJs,
        /apiCall\("\/api\/admin\/updates\/rollout",\s*\{\s*method:\s*"POST",\s*body:\s*JSON\.stringify\(/,
      );

      // On-demand check when node already runs latest version returns up_to_date ("This is latest").
      await repo.recordHealthHeartbeat(
        { nodeId: "webhost-01", certFingerprintSha256: "AA:BB" },
        {
          schema_version: "1.0.0",
          node_id: "webhost-01",
          agent_version: "0.2.3",
          timestamp: new Date().toISOString(),
          uptime_secs: 3600,
          load_avg: { m1: 0.1, m5: 0.1, m15: 0.1 },
          cpu_usage_pct: 5,
          ram_total_mb: 2048,
          ram_available_mb: 1536,
          ram_used_pct: 25,
          swap_total_mb: 0,
          swap_used_mb: 0,
          disk_total_gb: 50,
          disk_used_gb: 10,
          disk_used_pct: 20,
          inode_total: 10000,
          inode_used: 500,
          inode_used_pct: 5,
          service_states: [],
          triggers: [],
        },
      );
      const upToDateRes = await fetch(`${baseUrl}/api/admin/updates/rollout`, {
        method: "POST",
        headers: {
          authorization: "Bearer super-secret-admin-token-1234",
          "content-type": "application/json",
        },
        body: JSON.stringify({ node_ids: ["webhost-01"], confirm: true, auto_sync: true }),
      });
      assert.equal(upToDateRes.status, 200);
      const upToDateBody = (await upToDateRes.json()) as {
        status: string;
        message: string;
        queued_count: number;
      };
      assert.equal(upToDateBody.status, "up_to_date");
      assert.equal(upToDateBody.message, "This is latest");
      assert.equal(upToDateBody.queued_count, 0);
    } finally {
      await close(server);
      rmSync(releasesDir, { recursive: true, force: true });
    }
  });

  it("auto-closes stale queued updates when heartbeat reports newer or equal version and blocks downgrade", async () => {
    const job = makeSigner();
    const rel = makeSigner();
    const repo = new InMemoryAgentRepository();
    const releasesDir = mkdtempSync(join(tmpdir(), "honjo-rollout-stale-"));

    const makeHeartbeat = (agentVersion: string) => ({
      schema_version: "1.0.0" as const,
      node_id: "webhost-02",
      agent_version: agentVersion,
      timestamp: new Date().toISOString(),
      uptime_secs: 3600,
      load_avg: { m1: 0.1, m5: 0.1, m15: 0.1 },
      cpu_usage_pct: 5,
      ram_total_mb: 2048,
      ram_available_mb: 1536,
      ram_used_pct: 25,
      swap_total_mb: 0,
      swap_used_mb: 0,
      disk_total_gb: 50,
      disk_used_gb: 10,
      disk_used_pct: 20,
      inode_total: 10000,
      inode_used: 500,
      inode_used_pct: 5,
      service_states: [],
      triggers: [],
    });

    await repo.recordHealthHeartbeat(
      { nodeId: "webhost-02", certFingerprintSha256: "CC:DD" },
      makeHeartbeat("0.2.3"),
    );
    await repo.publishUpdateRelease({
      version: "0.2.4",
      artifact: Buffer.from("fake-agent-v0.2.4"),
      canaryNodeIds: ["webhost-02"],
    });

    const server = createAdminServer({
      adminToken: "super-secret-admin-token-1234",
      repository: repo,
      signer: job.signer,
      releaseSigner: rel.signer,
      llmClient: unusedLlm,
      releases: {
        releasesDir,
        releasePubkey: rel.rawPubB64,
        latestVersionFn: async () => "0.2.5",
      },
    });
    const baseUrl = await listen(server);
    try {
      // Before upgrade: 0.2.4 is pending for node running 0.2.3.
      const beforeRes = await fetch(`${baseUrl}/api/admin/health/nodes`, {
        headers: { authorization: "Bearer super-secret-admin-token-1234" },
      });
      assert.equal(beforeRes.status, 200);
      const beforeBody = (await beforeRes.json()) as {
        nodes: { node_id: string; agent_version: string; pending_update: { target_version: string; status: string } | null }[];
      };
      const beforeNode = beforeBody.nodes.find((n) => n.node_id === "webhost-02");
      assert.ok(beforeNode);
      assert.deepEqual(beforeNode.pending_update, { target_version: "0.2.4", status: "queued" });

      // Heartbeat reports newer version 0.2.5 -> stale 0.2.4 queue must auto-close.
      await repo.recordHealthHeartbeat(
        { nodeId: "webhost-02", certFingerprintSha256: "CC:DD" },
        makeHeartbeat("0.2.5"),
      );

      const afterRes = await fetch(`${baseUrl}/api/admin/health/nodes`, {
        headers: { authorization: "Bearer super-secret-admin-token-1234" },
      });
      assert.equal(afterRes.status, 200);
      const afterBody = (await afterRes.json()) as {
        nodes: { node_id: string; agent_version: string; pending_update: { target_version: string; status: string } | null }[];
      };
      const afterNode = afterBody.nodes.find((n) => n.node_id === "webhost-02");
      assert.ok(afterNode);
      assert.equal(afterNode.agent_version, "0.2.5");
      assert.equal(afterNode.pending_update, null);

      const releasesAfter = await repo.listUpdateReleases();
      const rel024 = releasesAfter.find((r) => r.version === "0.2.4");
      assert.ok(rel024);
      assert.equal(rel024.canaryNodeIds.includes("webhost-02"), false);

      // Even if a downgrade release (0.2.4) is re-targeted directly, /api/agent/updates/next must not serve it and must prune it.
      await repo.publishUpdateRelease({
        version: "0.2.4",
        artifact: Buffer.from("fake-agent-v0.2.4"),
        canaryNodeIds: ["webhost-02"],
      });
      const nextUpdate = await handleAgentNextUpdate(
        { nodeId: "webhost-02", certFingerprintSha256: "CC:DD" },
        repo,
        rel.signer,
      );
      assert.equal(nextUpdate.statusCode, 200);
      assert.equal(nextUpdate.body["manifest"], null);

      const afterPrune = (await repo.listUpdateReleases()).find((r) => r.version === "0.2.4");
      assert.ok(afterPrune);
      assert.equal(afterPrune.canaryNodeIds.includes("webhost-02"), false);

      const healthAfterPrune = await fetch(`${baseUrl}/api/admin/health/nodes`, {
        headers: { authorization: "Bearer super-secret-admin-token-1234" },
      });
      const healthAfterPruneBody = (await healthAfterPrune.json()) as {
        nodes: { node_id: string; pending_update: { target_version: string; status: string } | null }[];
      };
      const prunedNode = healthAfterPruneBody.nodes.find((n) => n.node_id === "webhost-02");
      assert.ok(prunedNode);
      assert.equal(prunedNode.pending_update, null);
    } finally {
      await close(server);
      rmSync(releasesDir, { recursive: true, force: true });
    }
  });

  it("tracks multi-stage update progress from queued (15%) to completed (100%)", async () => {
    const {
      clearUpdateProgressForTests,
      getActiveUpdateProgress,
      recordUpdateCompletedIfReached,
      recordUpdateDownloading,
      recordUpdateQueued,
      recordUpdateRestarting,
    } = await import("../src/engine/updates/progress.ts");
    const { handleAgentUpdateStatus } = await import("../src/api/agent/updates.ts");

    clearUpdateProgressForTests();
    const baseMs = 1_700_000_000_000;

    recordUpdateQueued("webhost-prog", "0.2.9", baseMs);
    let p = getActiveUpdateProgress("webhost-prog", baseMs);
    assert.equal(p?.stage, "queued");
    assert.equal(p?.progress_pct, 15);

    recordUpdateDownloading("webhost-prog", "0.2.9", baseMs + 1000);
    p = getActiveUpdateProgress("webhost-prog", baseMs + 1000);
    assert.equal(p?.stage, "downloading");
    assert.equal(p?.progress_pct, 45);

    const statusRes = handleAgentUpdateStatus(
      { nodeId: "webhost-prog", certFingerprintSha256: "AA:BB" },
      "0.2.9",
      { stage: "verifying", progress_pct: 65, stage_label: "Verifying checksum" },
      new Date(baseMs + 2000),
    );
    assert.equal(statusRes.statusCode, 200);
    p = getActiveUpdateProgress("webhost-prog", baseMs + 2000);
    assert.equal(p?.stage, "verifying");
    assert.equal(p?.progress_pct, 65);

    recordUpdateRestarting("webhost-prog", "0.2.9", baseMs + 3000);
    p = getActiveUpdateProgress("webhost-prog", baseMs + 3000);
    assert.equal(p?.stage, "restarting");
    assert.equal(p?.progress_pct, 80);

    recordUpdateCompletedIfReached("webhost-prog", "0.2.9", baseMs + 4000);
    p = getActiveUpdateProgress("webhost-prog", baseMs + 5000);
    assert.equal(p?.stage, "completed");
    assert.equal(p?.progress_pct, 100);

    // Cleared automatically after 15s display window.
    assert.equal(getActiveUpdateProgress("webhost-prog", baseMs + 25_000), null);
  });
});
