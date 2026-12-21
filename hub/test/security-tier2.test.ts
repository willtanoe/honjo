import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { createAdminServer } from "../src/admin-server.ts";
import { InMemoryAgentRepository } from "../src/db/repository.ts";
import type { LlmProviderClient } from "../src/engine/llm/client.ts";
import { readReportFile } from "../src/engine/reports/artifact-store.ts";
import { sanitizeExcelText } from "../src/engine/reports/xlsx-builder.ts";
import { Ed25519BundleSigner } from "../src/engine/signer/ed25519.ts";

function makeSigner(): Ed25519BundleSigner {
  const kp = generateKeyPairSync("ed25519");
  return new Ed25519BundleSigner(
    kp.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    kp.publicKey.export({ type: "spki", format: "pem" }).toString(),
  );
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

describe("Tier-2 security hardening regressions", () => {
  it("Item 3a: rejects login with non-JSON Content-Type (415) and cross-origin CSRF (403)", async () => {
    const server = createAdminServer({
      adminToken: "super-secret-admin-token-1234",
      adminUser: "admin",
      adminPassword: "correct-password-123",
      repository: new InMemoryAgentRepository(),
      signer: makeSigner(),
      llmClient: unusedLlm,
    });
    const baseUrl = await listen(server);
    try {
      const plainRes = await fetch(`${baseUrl}/api/admin/auth/login`, {
        method: "POST",
        headers: {
          "content-type": "text/plain",
          origin: baseUrl,
        },
        body: JSON.stringify({ username: "admin", password: "correct-password-123" }),
      });
      assert.equal(plainRes.status, 415);

      const csrfRes = await fetch(`${baseUrl}/api/admin/auth/login`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://evil.example.com",
        },
        body: JSON.stringify({ username: "admin", password: "correct-password-123" }),
      });
      assert.equal(csrfRes.status, 403);

      const okRes = await fetch(`${baseUrl}/api/admin/auth/login`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: baseUrl,
        },
        body: JSON.stringify({ username: "admin", password: "correct-password-123" }),
      });
      assert.equal(okRes.status, 200);
    } finally {
      await close(server);
    }
  });

  it("Item 3b: readReportFile rejects symlinks and allows regular files inside storage root", async () => {
    const root = mkdtempSync(join(tmpdir(), "honjo-tier2-reports-"));
    const outside = mkdtempSync(join(tmpdir(), "honjo-tier2-outside-"));
    const prevEnv = process.env["HONJO_REPORT_STORAGE_DIR"];
    process.env["HONJO_REPORT_STORAGE_DIR"] = root;
    try {
      const goodFile = join(root, "report.xlsx");
      writeFileSync(goodFile, "ok-bytes");
      const content = await readReportFile(goodFile);
      assert.equal(content.toString("utf8"), "ok-bytes");

      const secretFile = join(outside, "secret.txt");
      writeFileSync(secretFile, "secret");
      const linkPath = join(root, "escape.xlsx");
      symlinkSync(secretFile, linkPath);
      await assert.rejects(readReportFile(linkPath), /symlinks rejected/);
    } finally {
      if (prevEnv === undefined) {
        delete process.env["HONJO_REPORT_STORAGE_DIR"];
      } else {
        process.env["HONJO_REPORT_STORAGE_DIR"] = prevEnv;
      }
      rmSync(root, { recursive: true, force: true });
      rmSync(outside, { recursive: true, force: true });
    }
  });

  it("Item 3c: sanitizeExcelText prefixes formula triggers including control and leading-space variants", () => {
    assert.equal(sanitizeExcelText("=1+1"), "'=1+1");
    assert.equal(sanitizeExcelText("+cmd"), "'+cmd");
    assert.equal(sanitizeExcelText("-2+3"), "'-2+3");
    assert.equal(sanitizeExcelText("@SUM(A1)"), "'@SUM(A1)");
    assert.equal(sanitizeExcelText("\t=1+1"), "'\t=1+1");
    assert.equal(sanitizeExcelText("\r=1+1"), "'\r=1+1");
    assert.equal(sanitizeExcelText("\n=1+1"), "'\n=1+1");
    assert.equal(sanitizeExcelText("  =1+1"), "'  =1+1");
    assert.equal(sanitizeExcelText("normal text"), "normal text");
  });
});
