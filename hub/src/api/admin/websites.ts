import { lookup as dnsLookupDefault } from "node:dns/promises";
import { canAccessDomain, getEffectiveScope } from "../../auth/rbac.ts";
import type { HubRepository } from "../../db/repository.ts";
import type { VerifiedAdminIdentity } from "../../security/admin-auth.ts";
import type { AdminHttpResponse } from "./acc.ts";

export type WebsiteVisibility = "public" | "public_auth" | "internal" | "unpointed" | "error";

export interface WebsiteVisibilityProbe {
  readonly visibility: WebsiteVisibility;
  readonly resolved_ip: string | null;
  readonly http_status: number | null;
  readonly redirect_to: string | null;
  readonly visibility_reason: string;
  readonly probed_at: string;
}

export interface WebsiteInventoryEntry extends WebsiteVisibilityProbe {
  readonly node_id: string;
  readonly agent_version: string | null;
  readonly domain: string;
  readonly is_live: boolean | null;
  readonly live_reason: string | null;
  readonly php_runtime: string | null;
  readonly php_source: string | null;
  readonly docroot: string;
  readonly web_server: string;
  readonly ssl_enabled: boolean;
  readonly cert_file: string | null;
}

export type DnsLookupFn = (domain: string) => Promise<{ address: string; family: number }>;
export type ProbeFetchFn = (
  url: string,
  init: RequestInit,
) => Promise<{ status: number; headers: { get(name: string): string | null } }>;

export interface ListWebsitesOptions {
  readonly refresh?: boolean;
  readonly dnsLookup?: DnsLookupFn;
  readonly fetchFn?: ProbeFetchFn;
  readonly now?: () => number;
  readonly concurrency?: number;
}

const VISIBILITY_CACHE_TTL_MS = 10 * 60 * 1000;
const DEFAULT_PROBE_CONCURRENCY = 8;
const PROBE_TIMEOUT_MS = 4000;

const visibilityCache = new Map<
  string,
  { readonly expiresAt: number; readonly value: WebsiteVisibilityProbe }
>();

export function resetVisibilityCache(): void {
  visibilityCache.clear();
}

export function isLocalPlaceholderDomain(domain: string): boolean {
  const lower = domain.trim().toLowerCase().replace(/\.$/, "");
  return (
    lower === "localhost" ||
    lower.endsWith(".localdomain") ||
    lower.endsWith(".local")
  );
}

export function isPrivateIp(ip: string): boolean {
  const clean = ip.trim().toLowerCase();
  // IPv4-mapped IPv6 (e.g., ::ffff:10.0.0.1)
  const v4 = clean.startsWith("::ffff:") ? clean.slice(7) : clean;
  const parts = v4.split(".");
  if (parts.length === 4 && parts.every((p) => /^\d+$/.test(p))) {
    const [a, b, c, d] = parts.map((p) => Number(p));
    if ([a, b, c, d].some((n) => n === undefined || n < 0 || n > 255)) {
      return false;
    }
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 127) return true; // 127.0.0.0/8
    if (a === 172 && b !== undefined && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 100 && b !== undefined && b >= 64 && b <= 127) return true; // 100.64.0.0/10
    return false;
  }
  if (clean === "::1" || clean.startsWith("fc") || clean.startsWith("fd") || clean.startsWith("fe80:")) {
    return true;
  }
  return false;
}

function defaultDnsLookup(domain: string): Promise<{ address: string; family: number }> {
  return dnsLookupDefault(domain, { verbatim: true });
}

function defaultFetch(
  url: string,
  init: RequestInit,
): Promise<{ status: number; headers: { get(name: string): string | null } }> {
  return fetch(url, init);
}

async function runHttpProbeOnce(
  url: string,
  fetchFn: ProbeFetchFn,
): Promise<{ status: number; redirectTo: string | null }> {
  const headRes = await fetchFn(url, {
    method: "HEAD",
    redirect: "manual",
    signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
  });
  let res = headRes;
  if (headRes.status === 405) {
    res = await fetchFn(url, {
      method: "GET",
      redirect: "manual",
      signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
    });
  }
  const location = res.headers.get("location");
  const isRedirect = res.status === 301 || res.status === 302 || res.status === 303 || res.status === 307 || res.status === 308;
  return {
    status: res.status,
    redirectTo: isRedirect && location ? location : null,
  };
}

function describeFetchError(err: unknown): string {
  if (err instanceof Error) {
    if (err.name === "TimeoutError" || err.name === "AbortError") {
      return "HTTP probe timed out (4s)";
    }
    return err.message || "HTTP probe failed";
  }
  return "HTTP probe failed";
}

export async function probeWebsiteVisibility(
  domain: string,
  sslEnabled: boolean,
  options?: Pick<ListWebsitesOptions, "refresh" | "dnsLookup" | "fetchFn" | "now">,
): Promise<WebsiteVisibilityProbe> {
  const key = domain.trim().toLowerCase();
  const nowMs = (options?.now ?? Date.now)();
  if (!options?.refresh) {
    const cached = visibilityCache.get(key);
    if (cached && cached.expiresAt > nowMs) {
      return cached.value;
    }
  }

  const probedAt = new Date(nowMs).toISOString();
  const save = (value: WebsiteVisibilityProbe): WebsiteVisibilityProbe => {
    visibilityCache.set(key, { expiresAt: nowMs + VISIBILITY_CACHE_TTL_MS, value });
    return value;
  };

  if (isLocalPlaceholderDomain(key)) {
    return save({
      visibility: "unpointed",
      resolved_ip: null,
      http_status: null,
      redirect_to: null,
      visibility_reason: "Local placeholder domain",
      probed_at: probedAt,
    });
  }

  const dnsLookup = options?.dnsLookup ?? defaultDnsLookup;
  let resolvedIp: string;
  try {
    const record = await dnsLookup(key);
    resolvedIp = record.address;
  } catch (err) {
    const code = (err as { code?: string } | null)?.code;
    if (code === "ENOTFOUND" || code === "ENODATA" || code === "NXDOMAIN") {
      return save({
        visibility: "unpointed",
        resolved_ip: null,
        http_status: null,
        redirect_to: null,
        visibility_reason: "No DNS record (unpointed)",
        probed_at: probedAt,
      });
    }
    return save({
      visibility: "error",
      resolved_ip: null,
      http_status: null,
      redirect_to: null,
      visibility_reason: err instanceof Error ? `DNS lookup failed: ${err.message}` : "DNS lookup failed",
      probed_at: probedAt,
    });
  }

  const privateIp = isPrivateIp(resolvedIp);
  const fetchFn = options?.fetchFn ?? defaultFetch;
  const schemes = sslEnabled ? (["https", "http"] as const) : (["http"] as const);

  let probeResult: { status: number; redirectTo: string | null } | null = null;
  let lastError: unknown = null;
  for (const scheme of schemes) {
    try {
      probeResult = await runHttpProbeOnce(`${scheme}://${key}`, fetchFn);
      break;
    } catch (err) {
      lastError = err;
    }
  }

  if (privateIp) {
    return save({
      visibility: "internal",
      resolved_ip: resolvedIp,
      http_status: probeResult?.status ?? null,
      redirect_to: probeResult?.redirectTo ?? null,
      visibility_reason: probeResult
        ? `Private IP ${resolvedIp} (HTTP ${probeResult.status})`
        : `Private IP ${resolvedIp} (not reachable from Hub)`,
      probed_at: probedAt,
    });
  }

  if (!probeResult) {
    return save({
      visibility: "error",
      resolved_ip: resolvedIp,
      http_status: null,
      redirect_to: null,
      visibility_reason: describeFetchError(lastError),
      probed_at: probedAt,
    });
  }

  const { status, redirectTo } = probeResult;
  if (status === 401 || status === 403) {
    return save({
      visibility: "public_auth",
      resolved_ip: resolvedIp,
      http_status: status,
      redirect_to: redirectTo,
      visibility_reason: `HTTP ${status} (authentication/access restricted)`,
      probed_at: probedAt,
    });
  }
  if (status >= 500) {
    return save({
      visibility: "error",
      resolved_ip: resolvedIp,
      http_status: status,
      redirect_to: redirectTo,
      visibility_reason: `HTTP ${status} server error`,
      probed_at: probedAt,
    });
  }
  if (status >= 200 && status <= 399) {
    return save({
      visibility: "public",
      resolved_ip: resolvedIp,
      http_status: status,
      redirect_to: redirectTo,
      visibility_reason: redirectTo ? `HTTP ${status} -> ${redirectTo}` : `HTTP ${status}`,
      probed_at: probedAt,
    });
  }

  return save({
    visibility: "public",
    resolved_ip: resolvedIp,
    http_status: status,
    redirect_to: redirectTo,
    visibility_reason: `HTTP ${status}`,
    probed_at: probedAt,
  });
}

async function mapWithConcurrency<T, R>(
  items: readonly T[],
  limit: number,
  fn: (item: T) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let cursor = 0;
  const workerCount = Math.max(1, Math.min(limit, items.length));
  const workers = Array.from({ length: workerCount }, async () => {
    while (cursor < items.length) {
      const idx = cursor;
      cursor += 1;
      results[idx] = await fn(items[idx]!);
    }
  });
  await Promise.all(workers);
  return results;
}

export async function handleListWebsites(
  repository: HubRepository,
  identity?: VerifiedAdminIdentity,
  options?: ListWebsitesOptions,
): Promise<AdminHttpResponse> {
  const assets = await repository.listAssetNodes();
  const baseEntries: Omit<WebsiteInventoryEntry, keyof WebsiteVisibilityProbe>[] = [];
  const webhostCounts = new Map<string, number>();
  const phpSet = new Set<string>();

  const effectiveScope = identity ? getEffectiveScope(identity) : null;
  const restrictByScope = Boolean(
    effectiveScope && effectiveScope.role === "viewer" && !effectiveScope.allAccess,
  );

  for (const asset of assets) {
    const nodeId = asset.node.id;
    const agentVersion = asset.node.agentVersion || null;
    let visibleCount = 0;

    for (const d of asset.domains) {
      if (restrictByScope && identity && !canAccessDomain(identity, nodeId, d.domain)) {
        continue;
      }
      visibleCount += 1;
      const ext = d as unknown as {
        isLive?: boolean | null;
        is_live?: boolean | null;
        liveReason?: string | null;
        live_reason?: string | null;
        phpRuntime?: string | null;
        php_runtime?: string | null;
        phpSource?: string | null;
        php_source?: string | null;
        sslEnabled?: boolean | null;
        ssl_enabled?: boolean | null;
        certFile?: string | null;
        cert_file?: string | null;
      };
      const phpRuntime = ext.phpRuntime ?? ext.php_runtime ?? d.runtimeVersion ?? null;
      if (phpRuntime) {
        phpSet.add(phpRuntime);
      }
      const rawIsLive = ext.isLive ?? ext.is_live ?? null;
      const liveReason = ext.liveReason ?? ext.live_reason ?? null;
      const rawSsl = ext.sslEnabled ?? ext.ssl_enabled ?? null;
      const certFile = ext.certFile ?? ext.cert_file ?? null;
      const sslEnabled =
        typeof rawSsl === "boolean"
          ? rawSsl
          : Boolean(certFile) ||
            (typeof liveReason === "string" && liveReason.toLowerCase().includes("ssl"));
      const expandedDocroot = d.docroot
        .replace(/\$VH_NAME/g, d.domain)
        .replace(/\$VH_ROOT/g, `/home/${d.domain}`)
        .replace(/\$SERVER_ROOT/g, "/usr/local/lsws");
      baseEntries.push({
        node_id: nodeId,
        agent_version: agentVersion,
        domain: d.domain,
        is_live: typeof rawIsLive === "boolean" ? rawIsLive : null,
        live_reason: liveReason,
        php_runtime: phpRuntime,
        php_source: ext.phpSource ?? ext.php_source ?? null,
        docroot: expandedDocroot,
        web_server: d.webServer,
        ssl_enabled: sslEnabled,
        cert_file: certFile,
      });
    }
    if (visibleCount > 0) {
      webhostCounts.set(nodeId, visibleCount);
    }
  }

  baseEntries.sort(
    (a, b) => a.node_id.localeCompare(b.node_id) || a.domain.localeCompare(b.domain),
  );

  const concurrency = options?.concurrency ?? DEFAULT_PROBE_CONCURRENCY;
  const fallbackProbedAt = new Date((options?.now ?? Date.now)()).toISOString();
  const probes = await mapWithConcurrency(baseEntries, concurrency, async (entry) => {
    try {
      return await probeWebsiteVisibility(entry.domain, entry.ssl_enabled, options);
    } catch (err) {
      return {
        visibility: "error" as const,
        resolved_ip: null,
        http_status: null,
        redirect_to: null,
        visibility_reason:
          err instanceof Error && err.message
            ? `Probe failed: ${err.message}`
            : "Probe failed",
        probed_at: fallbackProbedAt,
      };
    }
  });
  const websites: WebsiteInventoryEntry[] = baseEntries.map((entry, idx) => ({
    ...entry,
    ...probes[idx]!,
  }));

  const liveCount = websites.filter((w) => w.is_live === true).length;
  const inactiveCount = websites.filter((w) => w.is_live === false).length;
  const publicCount = websites.filter((w) => w.visibility === "public").length;
  const publicAuthCount = websites.filter((w) => w.visibility === "public_auth").length;
  const internalCount = websites.filter((w) => w.visibility === "internal").length;
  const unpointedCount = websites.filter((w) => w.visibility === "unpointed").length;
  const errorCount = websites.filter((w) => w.visibility === "error").length;

  const webhosts = [...webhostCounts.entries()]
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([node_id, site_count]) => ({ node_id, site_count }));
  const phpRuntimes = [...phpSet].sort();

  return {
    statusCode: 200,
    body: {
      summary: {
        total: websites.length,
        live: liveCount,
        inactive: inactiveCount,
        public: publicCount + publicAuthCount,
        public_auth: publicAuthCount,
        internal: internalCount,
        unpointed: unpointedCount,
        error: errorCount,
      },
      webhosts,
      php_runtimes: phpRuntimes,
      websites,
    },
  };
}
