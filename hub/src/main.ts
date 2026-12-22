import { createPublicKey } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import type { Server } from "node:http";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { PrismaClient } from "@prisma/client";
import { createAdminServer } from "./admin-server.ts";
import { hasAdminUserInDb } from "./api/admin/auth.ts";
import { runWebsiteProbeCycle } from "./api/admin/websites.ts";
import { PrismaAgentRepository, type PrismaClientLike } from "./db/repository.ts";
import { validatePublicUrl } from "./engine/enrollment/service.ts";
import { DirectHttpLlmClient, type LlmProviderClient } from "./engine/llm/client.ts";
import { WatsonxLlmClient } from "./engine/llm/watsonx.ts";
import { Ed25519BundleSigner } from "./engine/signer/ed25519.ts";
import { createAgentMtlsServer } from "./server.ts";

const MODULE_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(MODULE_DIR, "../..");

function requireEnv(name: string, fallbackName?: string): string {
  const value = (process.env[name] ?? (fallbackName ? process.env[fallbackName] : undefined))?.trim();
  if (!value) {
    const hint = fallbackName ? `${name} (or ${fallbackName})` : name;
    throw new Error(`Missing required environment variable: ${hint}`);
  }
  return value;
}

function parsePort(name: string, defaultPort: number): number {
  const raw = process.env[name]?.trim();
  if (!raw) {
    return defaultPort;
  }
  const port = Number.parseInt(raw, 10);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid port in ${name}: ${raw}`);
  }
  return port;
}

function parseBindAddress(
  hostEnv: string,
  portEnv: string,
  legacyEnv: string | undefined,
  defaultHost: string,
  defaultPort: number,
): { readonly host: string; readonly port: number } {
  const explicitHost = process.env[hostEnv]?.trim();
  const explicitPort = process.env[portEnv]?.trim();
  if (explicitHost || explicitPort) {
    return {
      host: explicitHost || defaultHost,
      port: parsePort(portEnv, defaultPort),
    };
  }
  const legacy = legacyEnv ? process.env[legacyEnv]?.trim() : undefined;
  if (legacy) {
    const idx = legacy.lastIndexOf(":");
    if (idx > 0) {
      const host = legacy.slice(0, idx).replace(/^\[|\]$/g, "");
      const port = Number.parseInt(legacy.slice(idx + 1), 10);
      if (Number.isInteger(port) && port >= 1 && port <= 65535) {
        return { host, port };
      }
    }
  }
  return { host: defaultHost, port: defaultPort };
}

function normalizePemEnv(raw: string): string {
  return raw.replace(/\\n/g, "\n").trim();
}

function loadPemFromEnvOrFile(pemEnv: string, fileEnv?: string): string {
  const rawPem = process.env[pemEnv]?.trim();
  if (rawPem) {
    return normalizePemEnv(rawPem);
  }
  if (fileEnv) {
    const filePath = process.env[fileEnv]?.trim();
    if (filePath) {
      return readFileSync(filePath, "utf8").trim();
    }
  }
  const hint = fileEnv ? `${pemEnv} (or ${fileEnv})` : pemEnv;
  throw new Error(`Missing required Ed25519 key material: ${hint}`);
}

function loadJobSigner(): Ed25519BundleSigner {
  const privateKeyPem = loadPemFromEnvOrFile(
    "HONJO_JOB_SIGNING_PRIVATE_KEY_PEM",
    "HONJO_JOB_SIGNING_PRIVATE_KEY_FILE",
  );
  const rawPublic = process.env["HONJO_JOB_SIGNING_PUBLIC_KEY_PEM"]?.trim();
  const publicKeyPem = rawPublic
    ? normalizePemEnv(rawPublic)
    : createPublicKey(privateKeyPem)
        .export({ type: "spki", format: "pem" })
        .toString();
  return new Ed25519BundleSigner(privateKeyPem, publicKeyPem);
}

function loadOptionalReleaseSigner(): Ed25519BundleSigner | undefined {
  const rawPem = process.env["HONJO_RELEASE_SIGNING_PRIVATE_KEY_PEM"]?.trim();
  const filePath = process.env["HONJO_RELEASE_SIGNING_PRIVATE_KEY_FILE"]?.trim();
  if (!rawPem && !filePath) {
    return undefined;
  }
  const privateKeyPem = rawPem
    ? normalizePemEnv(rawPem)
    : readFileSync(filePath!, "utf8").trim();
  const rawPublic = process.env["HONJO_RELEASE_SIGNING_PUBLIC_KEY_PEM"]?.trim();
  const publicKeyPem = rawPublic
    ? normalizePemEnv(rawPublic)
    : createPublicKey(privateKeyPem)
        .export({ type: "spki", format: "pem" })
        .toString();
  return new Ed25519BundleSigner(privateKeyPem, publicKeyPem);
}

function createOptionalLlmClient(): {
  readonly client: LlmProviderClient;
  readonly provider: string;
} {
  const openAiKey = process.env["HONJO_LLM_API_KEY"]?.trim();
  if (openAiKey) {
    return { client: DirectHttpLlmClient.fromEnv(), provider: "openai-compatible" };
  }
  const ibmApiKey = process.env["IBM_API_KEY"]?.trim();
  if (ibmApiKey) {
    return { client: WatsonxLlmClient.fromEnv(), provider: "ibm-watsonx" };
  }
  return {
    provider: "disabled",
    client: {
      async triageTelemetry() {
        throw new Error("No LLM provider configured (set HONJO_LLM_API_KEY or IBM_API_KEY + IBM_PROJECT_ID)");
      },
      async runScopedChatTurn() {
        throw new Error("No LLM provider configured (set HONJO_LLM_API_KEY or IBM_API_KEY + IBM_PROJECT_ID)");
      },
    },
  };
}

const SHUTDOWN_FORCE_CLOSE_MS = 3000;

function closeServer(server: Server): Promise<void> {
  return new Promise((resolvePromise) => {
    let settled = false;
    const finish = (): void => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(forceTimer);
      resolvePromise();
    };
    const forceTimer = setTimeout(() => {
      server.closeAllConnections?.();
      finish();
    }, SHUTDOWN_FORCE_CLOSE_MS);
    forceTimer.unref();

    server.close(() => finish());
    server.closeIdleConnections?.();
  });
}

function listenServer(server: Server, port: number, host: string): Promise<void> {
  return new Promise((resolvePromise, rejectPromise) => {
    const onError = (err: Error): void => {
      server.off("listening", onListening);
      rejectPromise(err);
    };
    const onListening = (): void => {
      server.off("error", onError);
      resolvePromise();
    };
    server.once("error", onError);
    server.once("listening", onListening);
    server.listen(port, host);
  });
}

async function main(): Promise<void> {
  requireEnv("DATABASE_URL");
  const adminToken = process.env["HONJO_ADMIN_TOKEN"]?.trim() ?? "";
  if (adminToken.length > 0 && adminToken.length < 16) {
    throw new Error("HONJO_ADMIN_TOKEN must be at least 16 characters");
  }

  const caCertPath = requireEnv("HONJO_AGENT_CA_CERT_PATH", "HONJO_CA_CERT");
  const hubCertPath = requireEnv("HONJO_HUB_TLS_CERT_PATH", "HONJO_HUB_CERT");
  const hubKeyPath = requireEnv("HONJO_HUB_TLS_KEY_PATH", "HONJO_HUB_KEY");
  const caCertPem = readFileSync(caCertPath, "utf8");
  const serverCertPem = readFileSync(hubCertPath, "utf8");
  const serverKeyPem = readFileSync(hubKeyPath, "utf8");

  const caKeyPath = process.env["HONJO_CA_KEY"]?.trim();
  const caKeyPem = caKeyPath ? readFileSync(caKeyPath, "utf8") : undefined;

  const agentBind = parseBindAddress(
    "HONJO_AGENT_HOST",
    "HONJO_AGENT_PORT",
    "HONJO_AGENT_MTLS_BIND_ADDRESS",
    "0.0.0.0",
    8443,
  );
  const adminBind = parseBindAddress(
    "HONJO_ADMIN_HOST",
    "HONJO_ADMIN_PORT",
    "HONJO_ADMIN_BIND_ADDRESS",
    "127.0.0.1",
    8080,
  );

  const publicUrl = validatePublicUrl(
    process.env["HONJO_PUBLIC_URL"]?.trim() ||
      `http://${adminBind.host}:${adminBind.port}`,
    "HONJO_PUBLIC_URL",
  );
  const agentPublicUrl = validatePublicUrl(
    process.env["HONJO_AGENT_PUBLIC_URL"]?.trim() ||
      `https://localhost:${agentBind.port}`,
    "HONJO_AGENT_PUBLIC_URL",
  );
  const releasesDir = resolve(
    process.env["HONJO_RELEASES_DIR"]?.trim() || "./storage/releases",
  );
  const fallbackServiceFile = resolve(REPO_ROOT, "deploy/honjo-agent.service");

  const jobSigner = loadJobSigner();
  const releaseSigner = loadOptionalReleaseSigner();
  const { client: llmClient, provider: llmProvider } = createOptionalLlmClient();

  const prisma = new PrismaClient();
  await prisma.$connect();
  const repository = new PrismaAgentRepository(prisma as unknown as PrismaClientLike);

  const hasDbAdmin = await hasAdminUserInDb(repository);
  if (!hasDbAdmin && adminToken.length < 16) {
    throw new Error(
      "Missing required HONJO_ADMIN_TOKEN (minimum 16 characters) because no admin user exists in the database yet.",
    );
  }
  if (hasDbAdmin) {
    console.log("DB admin user detected; env HONJO_ADMIN_TOKEN / HONJO_ADMIN_PASSWORD fallback is disabled.");
  }

  const agentServer = createAgentMtlsServer({
    caCertPem,
    serverCertPem,
    serverKeyPem,
    repository,
    ...(releaseSigner ? { signer: releaseSigner } : {}),
  });

  const adminUser = process.env["HONJO_ADMIN_USER"]?.trim();
  const adminPassword = process.env["HONJO_ADMIN_PASSWORD"];
  const githubRepo = process.env["HONJO_GITHUB_REPO"]?.trim();
  const githubToken = process.env["HONJO_GITHUB_TOKEN"]?.trim();
  const releasePubkey = process.env["HONJO_RELEASE_PUBKEY"]?.trim();
  const releaseSourceRaw = (process.env["HONJO_RELEASE_SOURCE"]?.trim() || "github").toLowerCase();
  if (releaseSourceRaw !== "github" && releaseSourceRaw !== "hub") {
    throw new Error(`Invalid HONJO_RELEASE_SOURCE '${releaseSourceRaw}' (expected 'github' or 'hub')`);
  }
  const releaseSource = releaseSourceRaw;
  const releaseTag = process.env["HONJO_AGENT_RELEASE_TAG"]?.trim();
  const rawAllowUnsigned = (process.env["HONJO_ALLOW_UNSIGNED_RELEASES"] ?? "").trim().toLowerCase();
  const envAllowUnsigned = rawAllowUnsigned === "true" || rawAllowUnsigned === "1";
  if (process.env["NODE_ENV"] === "production" && envAllowUnsigned) {
    throw new Error("HONJO_ALLOW_UNSIGNED_RELEASES is forbidden when NODE_ENV=production");
  }
  const allowUnsignedReleases = false;
  const adminServer = createAdminServer({
    ...(adminToken.length >= 16 ? { adminToken } : {}),
    ...(adminUser ? { adminUser } : {}),
    ...(adminPassword !== undefined && adminPassword.length > 0 ? { adminPassword } : {}),
    repository,
    signer: jobSigner,
    ...(releaseSigner ? { releaseSigner } : {}),
    llmClient,
    enrollment: {
      publicUrl,
      agentPublicUrl,
      caCertPem,
      ...(caKeyPem ? { caKeyPem } : {}),
      releasesDir,
      ...(existsSync(fallbackServiceFile) ? { fallbackServicePath: fallbackServiceFile } : {}),
      releaseSource,
      ...(githubRepo ? { githubRepo } : {}),
      ...(releaseTag ? { releaseTag } : {}),
      ...(releasePubkey ? { releasePubkey } : {}),
    },
    releases: {
      releasesDir,
      ...(githubRepo ? { repo: githubRepo } : {}),
      ...(githubToken ? { githubToken } : {}),
      ...(releasePubkey ? { releasePubkey } : {}),
      ...(allowUnsignedReleases ? { allowUnsigned: true } : {}),
    },
  });

  await Promise.all([
    listenServer(agentServer, agentBind.port, agentBind.host),
    listenServer(adminServer, adminBind.port, adminBind.host),
  ]);

  console.log(`[honjo-hub] Agent mTLS server listening on https://${agentBind.host}:${agentBind.port}`);
  console.log(`[honjo-hub] Admin & enrollment server listening on http://${adminBind.host}:${adminBind.port}`);
  console.log(`[honjo-hub] Public URL: ${publicUrl} | Agent URL: ${agentPublicUrl}`);
  console.log(`[honjo-hub] Releases dir: ${releasesDir} | LLM provider: ${llmProvider}`);
  if (!caKeyPem) {
    console.warn("[honjo-hub] HONJO_CA_KEY is not set; POST /enroll/:token/exchange will return 503 until configured.");
  }
  if (!releaseSigner) {
    console.warn("[honjo-hub] HONJO_RELEASE_SIGNING_PRIVATE_KEY_* is not set; agent canary self-update manifests are disabled (fail-closed).");
  }

  const rawProbeInterval = Number.parseInt(
    process.env["HONJO_SITE_PROBE_INTERVAL_SECS"]?.trim() ?? "60",
    10,
  );
  const probeIntervalSecs = Number.isFinite(rawProbeInterval) && rawProbeInterval >= 10
    ? rawProbeInterval
    : 60;
  const legacyProbeEnabled =
    (process.env["HONJO_ENABLE_LEGACY_HTTP_PROBE"] ?? "").trim().toLowerCase() === "true";
  let probeTimer: NodeJS.Timeout | null = null;
  let probeInitialTimer: NodeJS.Timeout | null = null;
  let probeInFlight = false;
  if (process.env["NODE_ENV"] !== "test" && legacyProbeEnabled) {
    const runScheduledProbe = (): void => {
      if (probeInFlight) return;
      probeInFlight = true;
      void runWebsiteProbeCycle(repository)
        .catch((err) => {
          console.warn(
            "[honjo-hub] website probe cycle error:",
            err instanceof Error ? err.message : err,
          );
        })
        .finally(() => {
          probeInFlight = false;
        });
    };
    probeInitialTimer = setTimeout(runScheduledProbe, 3000);
    probeInitialTimer.unref();
    probeTimer = setInterval(runScheduledProbe, probeIntervalSecs * 1000);
    probeTimer.unref();
    console.log(`[honjo-hub] Legacy website HTTP probe scheduler enabled (interval=${probeIntervalSecs}s)`);
  }

  let shuttingDown = false;
  const shutdown = async (signal: string): Promise<void> => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    if (probeInitialTimer) {
      clearTimeout(probeInitialTimer);
      probeInitialTimer = null;
    }
    if (probeTimer) {
      clearInterval(probeTimer);
      probeTimer = null;
    }
    console.log(`[honjo-hub] received ${signal}, shutting down...`);
    await Promise.all([closeServer(agentServer), closeServer(adminServer)]);
    await prisma.$disconnect();
    process.exit(0);
  };

  process.once("SIGINT", () => void shutdown("SIGINT"));
  process.once("SIGTERM", () => void shutdown("SIGTERM"));
}

main().catch((err) => {
  console.error("[honjo-hub] fatal startup error:", err instanceof Error ? err.message : err);
  process.exit(1);
});
