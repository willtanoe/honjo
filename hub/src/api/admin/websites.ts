import { lookup, resolve4, resolve6 } from "node:dns/promises";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { isIP } from "node:net";
import { canAccessDomain, getEffectiveScope } from "../../auth/rbac.ts";
import type {
  AssetNodeRecord,
  HubRepository,
  WebsiteProbeStatsRecord,
} from "../../db/repository.ts";
import {
  getDefaultPrtgDomainService,
  makeUnconfiguredDomainUptime,
  type PrtgDomainUptimeInfo,
  type PrtgDomainUptimeProvider,
} from "../../engine/prtg/domain-service.ts";
import {
  getDefaultPrtgUptimeService,
  makeUnconfiguredPrtgUptime,
  type PrtgHostCandidate,
  type PrtgHostUptimeInfo,
  type PrtgUptimeProvider,
} from "../../engine/prtg/service.ts";
import type { VerifiedAdminIdentity } from "../../security/admin-auth.ts";
import type { AdminHttpResponse } from "./acc.ts";

export type WebsiteVisibility = "public" | "public_auth" | "internal" | "unpointed" | "error";

export interface WebsiteVisibilityProbe {
  readonly visibility: WebsiteVisibility;
  readonly resolved_ip: string | null;
  readonly public_ip: string | null;
  readonly internal_ip: string | null;
  readonly http_status: number | null;
  readonly latency_ms: number | null;
  readonly redirect_to: string | null;
  readonly visibility_reason: string;
  readonly probed_at: string;
}

export interface WebsiteAppStackInfo {
  readonly framework: string;
  readonly framework_version: string | null;
  readonly webserver: string;
  readonly php_version: string | null;
}

export interface WebsiteUptimeSummary {
  readonly uptime_pct: number | null;
  readonly total_checks: number;
  readonly ok_checks: number;
  readonly is_up: boolean | null;
  readonly last_status_code: number | null;
  readonly last_latency_ms: number | null;
  readonly last_checked_at: string | null;
  readonly status_since: string | null;
  readonly last_down_at: string | null;
  readonly last_down_reason: string | null;
}

export interface WebsiteInventoryEntry extends WebsiteVisibilityProbe, WebsiteUptimeSummary {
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
  readonly stack: WebsiteAppStackInfo | null;
  readonly http_error: boolean;
  readonly uptime_source: "prtg" | "prtg-domain" | "origin" | "unpointed";
  readonly probe_uptime_pct: number | null;
  readonly prtg_uptime: PrtgHostUptimeInfo;
  readonly prtg_domain: PrtgDomainUptimeInfo;
}

export type DnsLookupFn = (domain: string) => Promise<{ address: string; family: number }>;
export type ProbeFetchFn = (
  url: string,
  init: RequestInit,
) => Promise<{ status: number; headers: { get(name: string): string | null } }>;

export interface ListWebsitesOptions {
  readonly refresh?: boolean;
  readonly dnsLookup?: DnsLookupFn;
  readonly publicDnsLookup?: DnsLookupFn;
  readonly internalDnsLookup?: DnsLookupFn;
  readonly fetchFn?: ProbeFetchFn;
  readonly now?: () => number;
  readonly concurrency?: number;
  readonly delayMs?: number;
  readonly allowInternalProbe?: boolean;
  readonly prtgUptimeProvider?: PrtgUptimeProvider;
  readonly prtgDomainUptimeProvider?: PrtgDomainUptimeProvider;
}

const VISIBILITY_CACHE_TTL_MS = 10 * 60 * 1000;
const MAX_VISIBILITY_CACHE_SIZE = 10_000;
const DEFAULT_PROBE_CONCURRENCY = 1;
const DEFAULT_PROBE_DELAY_MS = 10_000;
const PROBE_TIMEOUT_MS = 8000;
const PROBE_RETRY_DELAY_MS = 500;
const DOH_TIMEOUT_MS = 3000;

function isTransientProbeError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const name = typeof (err as { name?: unknown }).name === "string" ? (err as { name: string }).name : "";
  const code = typeof (err as { code?: unknown }).code === "string" ? (err as { code: string }).code : "";
  const message =
    typeof (err as { message?: unknown }).message === "string" ? (err as { message: string }).message : "";
  if (name === "TimeoutError" || name === "AbortError") return true;
  if (code === "ECONNRESET" || code === "ETIMEDOUT" || code === "UND_ERR_CONNECT_TIMEOUT") {
    return true;
  }
  return /timeout|timed out|ECONNRESET|ETIMEDOUT/i.test(message);
}

function getConfiguredProbeConcurrency(): number {
  const raw = Number.parseInt(process.env["HONJO_SITE_PROBE_CONCURRENCY"] ?? "", 10);
  if (Number.isFinite(raw) && raw >= 1 && raw <= 16) {
    return raw;
  }
  return DEFAULT_PROBE_CONCURRENCY;
}

export function getConfiguredProbeDelayMs(rawEnv?: string): number {
  const raw = Number.parseInt(rawEnv ?? process.env["HONJO_SITE_PROBE_DELAY_MS"] ?? "", 10);
  if (Number.isFinite(raw) && raw >= 0 && raw <= 60_000) {
    return raw;
  }
  return DEFAULT_PROBE_DELAY_MS;
}

const DEFAULT_PUBLIC_DOH_URLS = [
  "https://cloudflare-dns.com/dns-query",
  "https://dns.google/resolve",
] as const;

export function parsePublicDohUrls(raw?: string): string[] {
  const source = (raw ?? process.env["HONJO_PUBLIC_DOH_URL"] ?? "").trim();
  if (!source) {
    return [...DEFAULT_PUBLIC_DOH_URLS];
  }
  const parsed = source
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.startsWith("https://"));
  return parsed.length > 0 ? parsed : [...DEFAULT_PUBLIC_DOH_URLS];
}

const visibilityCache = new Map<
  string,
  { readonly expiresAt: number; readonly value: WebsiteVisibilityProbe }
>();

function pruneVisibilityCache(nowMs: number): void {
  if (visibilityCache.size < MAX_VISIBILITY_CACHE_SIZE) {
    return;
  }
  for (const [k, v] of visibilityCache) {
    if (v.expiresAt <= nowMs) {
      visibilityCache.delete(k);
    }
  }
  while (visibilityCache.size >= MAX_VISIBILITY_CACHE_SIZE) {
    const oldestKey = visibilityCache.keys().next().value;
    if (oldestKey === undefined) break;
    visibilityCache.delete(oldestKey);
  }
}

export function resetVisibilityCache(): void {
  visibilityCache.clear();
}

const RFC1123_HOSTNAME_RE =
  /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,63}|xn--[a-zA-Z0-9-]{2,59})$/;

export function isValidHostname(domain: string): boolean {
  const clean = domain.trim();
  if (clean.length === 0 || clean.length > 253) {
    return false;
  }
  if (isIP(clean) !== 0) {
    return false;
  }
  return RFC1123_HOSTNAME_RE.test(clean);
}

export function isLocalPlaceholderDomain(domain: string): boolean {
  const lower = domain.trim().toLowerCase().replace(/\.$/, "");
  return (
    lower === "localhost" ||
    lower.endsWith(".localdomain") ||
    lower.endsWith(".local")
  );
}

function isPrivateIpv4(ip: string): boolean {
  const parts = ip.split(".");
  if (parts.length !== 4 || !parts.every((p) => /^\d+$/.test(p))) {
    return true;
  }
  const nums = parts.map((p) => Number(p));
  const [a, b, c, d] = nums;
  if ([a, b, c, d].some((n) => n === undefined || n < 0 || n > 255)) {
    return true;
  }
  if (a === 0) return true; // 0.0.0.0/8 (unspecified / "this host")
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b !== undefined && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local / cloud metadata)
  if (a === 172 && b !== undefined && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 (TEST-NET-1)
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && b !== undefined && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (benchmarking)
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 (TEST-NET-2)
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 (TEST-NET-3)
  if (a !== undefined && a >= 224 && a <= 239) return true; // 224.0.0.0/4 (multicast)
  if (a !== undefined && a >= 240) return true; // 240.0.0.0/4 (reserved/broadcast)
  return false;
}

function expandIpv6(ip: string): number[] | null {
  const withoutZone = ip.split("%")[0] ?? ip;
  const halves = withoutZone.split("::");
  if (halves.length > 2) {
    return null;
  }
  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const tokens = side.split(":");
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i]!;
      if (tok.includes(".")) {
        if (i !== tokens.length - 1) return null;
        const octets = tok.split(".");
        if (octets.length !== 4 || !octets.every((o) => /^\d+$/.test(o))) return null;
        const [a, b, c, d] = octets.map((o) => Number(o));
        if ([a, b, c, d].some((n) => n === undefined || n < 0 || n > 255)) return null;
        out.push((a! << 8) | b!, (c! << 8) | d!);
      } else {
        if (!/^[0-9a-f]{1,4}$/i.test(tok)) return null;
        out.push(Number.parseInt(tok, 16));
      }
    }
    return out;
  };
  const left = parseSide(halves[0] ?? "");
  if (!left) return null;
  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }
  const right = parseSide(halves[1] ?? "");
  if (!right) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 0) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

export function isPrivateIp(ip: string): boolean {
  const clean = ip.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (clean.length === 0) {
    return true;
  }
  const ipVersion = isIP(clean);
  if (ipVersion === 4) {
    return isPrivateIpv4(clean);
  }
  if (ipVersion !== 6) {
    // Unknown/unparseable IP literal: fail closed.
    return true;
  }
  const groups = expandIpv6(clean);
  if (!groups) {
    return true;
  }
  const [g0, g1, g2, g3, g4, g5, g6, g7] = groups as [
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
  ];
  const allZeroPrefix = g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0;
  // ::/96 (unspecified, loopback, and IPv4-compatible IPv6 such as ::127.0.0.1 / ::10.0.0.1)
  if (allZeroPrefix && g5 === 0) {
    if (g6 === 0 && (g7 === 0 || g7 === 1)) {
      return true;
    }
    const a = (g6 >> 8) & 0xff;
    const b = g6 & 0xff;
    const c = (g7 >> 8) & 0xff;
    const d = g7 & 0xff;
    return isPrivateIpv4(`${a}.${b}.${c}.${d}`);
  }
  // ::ffff:0:0/96 (IPv4-mapped IPv6)
  if (allZeroPrefix && g5 === 0xffff) {
    const a = (g6 >> 8) & 0xff;
    const b = g6 & 0xff;
    const c = (g7 >> 8) & 0xff;
    const d = g7 & 0xff;
    return isPrivateIpv4(`${a}.${b}.${c}.${d}`);
  }
  // 2001:db8::/32 (documentation)
  if (g0 === 0x2001 && g1 === 0x0db8) {
    return true;
  }
  // fc00::/7 (unique local addresses)
  if ((g0 & 0xfe00) === 0xfc00) {
    return true;
  }
  // fe80::/10 (link-local)
  if ((g0 & 0xffc0) === 0xfe80) {
    return true;
  }
  // ff00::/8 (multicast)
  if ((g0 & 0xff00) === 0xff00) {
    return true;
  }
  return false;
}

function isRfc1918Ipv4(ip: string): boolean {
  const parts = ip.split(".");
  if (parts.length !== 4 || !parts.every((p) => /^\d+$/.test(p))) {
    return false;
  }
  const [a, b] = parts.map((p) => Number(p));
  if (a === 10) return true;
  if (a === 172 && b !== undefined && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  return false;
}

function isAllowedInternalProbeIp(ip: string): boolean {
  const clean = ip.trim().toLowerCase().replace(/^\[|\]$/g, "");
  return isIP(clean) === 4 && isRfc1918Ipv4(clean);
}

async function resolveViaSystemDns(
  domain: string,
): Promise<Array<{ address: string; family: number }>> {
  const [lookupResult, v4Result, v6Result] = await Promise.allSettled([
    lookup(domain, { all: true }),
    resolve4(domain),
    resolve6(domain),
  ]);
  const seen = new Set<string>();
  const records: Array<{ address: string; family: number }> = [];
  const push = (address: string, family: number): void => {
    if (!seen.has(address) && isIP(address) !== 0) {
      seen.add(address);
      records.push({ address, family });
    }
  };
  if (lookupResult.status === "fulfilled") {
    for (const r of lookupResult.value) {
      push(r.address, r.family);
    }
  }
  if (v4Result.status === "fulfilled") {
    for (const addr of v4Result.value) {
      push(addr, 4);
    }
  }
  if (v6Result.status === "fulfilled") {
    for (const addr of v6Result.value) {
      push(addr, 6);
    }
  }
  if (records.length > 0) {
    return records;
  }
  if (lookupResult.status === "rejected") {
    throw lookupResult.reason;
  }
  if (v4Result.status === "rejected") {
    throw v4Result.reason;
  }
  if (v6Result.status === "rejected") {
    throw v6Result.reason;
  }
  const err = new Error(`No DNS records found for ${domain}`) as Error & { code?: string };
  err.code = "ENOTFOUND";
  throw err;
}

async function queryDohEndpoint(
  baseUrl: string,
  domain: string,
  depth: number = 0,
  visited: Set<string> = new Set(),
): Promise<Array<{ address: string; family: number }>> {
  const clean = domain.trim().toLowerCase().replace(/\.+$/, "");
  if (depth > 5 || visited.has(clean)) {
    return [];
  }
  visited.add(clean);
  const sep = baseUrl.includes("?") ? "&" : "?";
  const url = `${baseUrl}${sep}name=${encodeURIComponent(clean)}&type=A`;
  const res = await fetch(url, {
    method: "GET",
    headers: { Accept: "application/dns-json" },
    signal: AbortSignal.timeout(DOH_TIMEOUT_MS),
  });
  if (!res.ok) {
    throw new Error(`DoH HTTP ${res.status}`);
  }
  const payload = (await res.json()) as {
    Status?: number;
    Answer?: Array<{ type?: number; data?: string }>;
  };
  if (payload.Status === 3) {
    const err = new Error(`NXDOMAIN for ${clean}`) as Error & { code?: string };
    err.code = "NXDOMAIN";
    throw err;
  }
  const records: Array<{ address: string; family: number }> = [];
  const cnames: string[] = [];
  for (const ans of payload.Answer ?? []) {
    if (typeof ans.data !== "string") continue;
    const val = ans.data.trim().replace(/\.+$/, "");
    if (ans.type === 1 && isIP(val) === 4) {
      records.push({ address: val, family: 4 });
    } else if (ans.type === 28 && isIP(val) === 6) {
      records.push({ address: val, family: 6 });
    } else if (ans.type === 5 && isValidHostname(val)) {
      cnames.push(val);
    }
  }
  if (records.length > 0) {
    return records;
  }
  for (const cname of cnames) {
    const followed = await queryDohEndpoint(baseUrl, cname, depth + 1, visited);
    if (followed.length > 0) {
      return followed;
    }
  }
  return records;
}

async function resolveViaPublicDns(
  domain: string,
): Promise<Array<{ address: string; family: number }>> {
  const endpoints = parsePublicDohUrls();
  let lastErr: unknown = null;
  for (const endpoint of endpoints) {
    try {
      const records = await queryDohEndpoint(endpoint, domain);
      return records;
    } catch (err) {
      const code = (err as { code?: string } | null)?.code;
      if (code === "NXDOMAIN") {
        throw err;
      }
      lastErr = err;
    }
  }
  if (lastErr) {
    throw lastErr;
  }
  return [];
}

async function resolveSingleSource(
  domain: string,
  lookupFn: DnsLookupFn | undefined,
  fallback: (d: string) => Promise<Array<{ address: string; family: number }>>,
): Promise<Array<{ address: string; family: number }>> {
  if (lookupFn) {
    const single = await lookupFn(domain);
    return [single];
  }
  return fallback(domain);
}

interface DualDnsResult {
  readonly publicRecords: Array<{ address: string; family: number }>;
  readonly internalRecords: Array<{ address: string; family: number }>;
  readonly publicError: unknown;
  readonly internalError: unknown;
}

async function resolveDualDns(
  domain: string,
  options?: Pick<ListWebsitesOptions, "dnsLookup" | "publicDnsLookup" | "internalDnsLookup">,
): Promise<DualDnsResult> {
  if (options?.dnsLookup && !options.publicDnsLookup && !options.internalDnsLookup) {
    const [singleSettled] = await Promise.allSettled([options.dnsLookup(domain)]);
    if (singleSettled.status === "fulfilled") {
      return {
        publicRecords: [singleSettled.value],
        internalRecords: [singleSettled.value],
        publicError: null,
        internalError: null,
      };
    }
    return {
      publicRecords: [],
      internalRecords: [],
      publicError: singleSettled.reason,
      internalError: singleSettled.reason,
    };
  }

  const [pubSettled, intSettled] = await Promise.allSettled([
    resolveSingleSource(domain, options?.publicDnsLookup, resolveViaPublicDns),
    resolveSingleSource(domain, options?.internalDnsLookup, resolveViaSystemDns),
  ]);

  return {
    publicRecords: pubSettled.status === "fulfilled" ? pubSettled.value : [],
    internalRecords: intSettled.status === "fulfilled" ? intSettled.value : [],
    publicError: pubSettled.status === "rejected" ? pubSettled.reason : null,
    internalError: intSettled.status === "rejected" ? intSettled.reason : null,
  };
}

function isNotFoundDnsError(err: unknown): boolean {
  const code = (err as { code?: string } | null)?.code;
  return code === "ENOTFOUND" || code === "ENODATA" || code === "NXDOMAIN" || code === "SERVFAIL";
}

const PROBE_USER_AGENT =
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const PROBE_ACCEPT_HEADER = "text/html,application/xhtml+xml,*/*;q=0.8";

function resolveSameDomainRedirect(
  domain: string,
  location: string,
): { readonly scheme: "http" | "https"; readonly path: string } | null {
  try {
    const parsed = new URL(location, `https://${domain}/`);
    if (parsed.hostname.toLowerCase() !== domain.toLowerCase()) {
      return null;
    }
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return null;
    }
    const path = `${parsed.pathname || "/"}${parsed.search}`;
    return {
      scheme: parsed.protocol === "http:" ? "http" : "https",
      path: path.startsWith("/") ? path : `/${path}`,
    };
  } catch {
    return null;
  }
}

const ORIGIN_PROBE_TIMEOUT_MS = 4000;

function pinnedHttpProbeOnce(
  scheme: "http" | "https",
  domain: string,
  pinnedIp: string,
  family: number,
  path: string = "/",
  opts?: {
    readonly rejectUnauthorized?: boolean;
    readonly timeoutMs?: number;
    readonly method?: "HEAD" | "GET";
  },
): Promise<{ status: number; redirectTo: string | null }> {
  const method = opts?.method ?? "HEAD";
  return new Promise((resolvePromise, rejectPromise) => {
    const reqFn = scheme === "https" ? httpsRequest : httpRequest;
    const port = scheme === "https" ? 443 : 80;
    const timeoutMs = opts?.timeoutMs ?? PROBE_TIMEOUT_MS;
    const req = reqFn(
      {
        host: pinnedIp,
        port,
        path,
        method,
        family: family === 6 ? 6 : 4,
        headers: {
          Host: domain,
          "User-Agent": PROBE_USER_AGENT,
          Accept: PROBE_ACCEPT_HEADER,
        },
        ...(scheme === "https"
          ? {
              servername: domain,
              ...(opts?.rejectUnauthorized === false ? { rejectUnauthorized: false } : {}),
            }
          : {}),
        timeout: timeoutMs,
      },
      (res) => {
        const status = res.statusCode ?? 0;
        const rawLoc = res.headers["location"];
        const location = typeof rawLoc === "string" ? rawLoc : null;
        const isRedirect =
          status === 301 ||
          status === 302 ||
          status === 303 ||
          status === 307 ||
          status === 308;
        // Abort body transfer immediately after reading status & headers.
        res.destroy();
        resolvePromise({
          status,
          redirectTo: isRedirect && location ? location : null,
        });
      },
    );
    req.on("timeout", () => {
      const err = new Error("HTTP probe timed out (5s)");
      err.name = "TimeoutError";
      req.destroy(err);
    });
    req.on("error", rejectPromise);
    req.end();
  });
}

async function runHttpProbeOnce(
  scheme: "http" | "https",
  domain: string,
  pinnedIp: string,
  family: number,
  fetchFn?: ProbeFetchFn,
  path: string = "/",
  opts?: {
    readonly rejectUnauthorized?: boolean;
    readonly timeoutMs?: number;
    readonly method?: "HEAD" | "GET";
  },
): Promise<{ status: number; redirectTo: string | null }> {
  const method = opts?.method ?? "HEAD";
  if (!fetchFn) {
    const first = await pinnedHttpProbeOnce(scheme, domain, pinnedIp, family, path, {
      ...opts,
      method,
    });
    if (method === "HEAD" && first.status === 405) {
      return pinnedHttpProbeOnce(scheme, domain, pinnedIp, family, path, {
        ...opts,
        method: "GET",
      });
    }
    return first;
  }
  const url = `${scheme}://${domain}${path}`;
  const runFetch = async (
    reqMethod: "HEAD" | "GET",
  ): Promise<{ status: number; redirectTo: string | null }> => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), opts?.timeoutMs ?? PROBE_TIMEOUT_MS);
    let res: { status: number; headers: { get(name: string): string | null } };
    try {
      res = await fetchFn(url, {
        method: reqMethod,
        redirect: "manual",
        headers: {
          "User-Agent": PROBE_USER_AGENT,
          Accept: PROBE_ACCEPT_HEADER,
        },
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
      controller.abort();
    }
    const location = res.headers.get("location");
    const isRedirect =
      res.status === 301 ||
      res.status === 302 ||
      res.status === 303 ||
      res.status === 307 ||
      res.status === 308;
    return {
      status: res.status,
      redirectTo: isRedirect && location ? location : null,
    };
  };
  const first = await runFetch(method);
  if (method === "HEAD" && first.status === 405) {
    return runFetch("GET");
  }
  return first;
}

function describeFetchError(err: unknown): string {
  if (err instanceof Error) {
    if (err.name === "TimeoutError" || err.name === "AbortError") {
      return "HTTP probe timed out (5s)";
    }
    return err.message || "HTTP probe failed";
  }
  return "HTTP probe failed";
}

function isHttpStatusUp(status: number | null): boolean {
  if (status === null) return false;
  return (status >= 200 && status <= 399) || status === 401 || status === 403;
}

export async function probeWebsiteVisibility(
  domain: string,
  sslEnabled: boolean,
  options?: Pick<
    ListWebsitesOptions,
    | "refresh"
    | "dnsLookup"
    | "publicDnsLookup"
    | "internalDnsLookup"
    | "fetchFn"
    | "now"
    | "allowInternalProbe"
  >,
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
    pruneVisibilityCache(nowMs);
    visibilityCache.set(key, { expiresAt: nowMs + VISIBILITY_CACHE_TTL_MS, value });
    return value;
  };

  if (isLocalPlaceholderDomain(key)) {
    return save({
      visibility: "unpointed",
      resolved_ip: null,
      public_ip: null,
      internal_ip: null,
      http_status: null,
      latency_ms: null,
      redirect_to: null,
      visibility_reason: "Local placeholder domain",
      probed_at: probedAt,
    });
  }

  if (!isValidHostname(key)) {
    return save({
      visibility: "error",
      resolved_ip: null,
      public_ip: null,
      internal_ip: null,
      http_status: null,
      latency_ms: null,
      redirect_to: null,
      visibility_reason: "Invalid hostname (rejected before DNS lookup)",
      probed_at: probedAt,
    });
  }

  const dual = await resolveDualDns(key, options);
  // Public IP from DoH (or system DNS fallback when DoH is unreachable in isolated networks).
  const publicIpRecord =
    dual.publicRecords.find((r) => !isPrivateIp(r.address)) ??
    dual.internalRecords.find((r) => !isPrivateIp(r.address)) ??
    null;
  const internalIpRecord =
    dual.internalRecords.find((r) => isPrivateIp(r.address)) ??
    dual.publicRecords.find((r) => isPrivateIp(r.address)) ??
    null;
  const publicIp = publicIpRecord?.address ?? null;
  const internalIp = internalIpRecord?.address ?? null;

  // Never classify NXDOMAIN/ENOTFOUND/NODATA or DNS timeout (DoH/port-53 blocked) as error.
  if (!publicIpRecord && !internalIpRecord) {
    return save({
      visibility: "unpointed",
      resolved_ip: null,
      public_ip: null,
      internal_ip: null,
      http_status: null,
      latency_ms: null,
      redirect_to: null,
      visibility_reason: "No DNS record (unpointed)",
      probed_at: probedAt,
    });
  }

  const isInternalOnly = !publicIpRecord && Boolean(internalIpRecord);
  // Always probe public domains via public_ip (with TLS SNI & Host header); use internal_ip
  // strictly for internal-only domains that have no public DNS record.
  const target = (publicIpRecord ?? internalIpRecord)!;
  const resolvedIp = target.address;

  // SSRF guard: never probe loopback/link-local/cloud-metadata IPs; only probe RFC1918
  // internal hostnames when explicitly enabled for registered agent vhost domains.
  if (isInternalOnly && (!options?.allowInternalProbe || !isAllowedInternalProbeIp(resolvedIp))) {
    return save({
      visibility: "internal",
      resolved_ip: resolvedIp,
      public_ip: null,
      internal_ip: internalIp,
      http_status: null,
      latency_ms: null,
      redirect_to: null,
      visibility_reason: `Internal-only DNS (${resolvedIp})`,
      probed_at: probedAt,
    });
  }

  const schemes = sslEnabled ? (["https", "http"] as const) : (["http"] as const);

  let probeResult: { status: number; redirectTo: string | null } | null = null;
  let lastError: unknown = null;
  let latencyMs: number | null = null;
  for (const scheme of schemes) {
    const startMs = Date.now();
    try {
      probeResult = await runHttpProbeOnce(
        scheme,
        key,
        target.address,
        target.family,
        options?.fetchFn,
      );
      latencyMs = Math.max(0, Date.now() - startMs);
      break;
    } catch (err) {
      lastError = err;
    }
  }

  if (!probeResult) {
    // Keep pure DNS visibility classification independent from HTTP probe errors.
    return save({
      visibility: isInternalOnly ? "internal" : "public",
      resolved_ip: resolvedIp,
      public_ip: publicIp,
      internal_ip: internalIp,
      http_status: null,
      latency_ms: null,
      redirect_to: null,
      visibility_reason: describeFetchError(lastError),
      probed_at: probedAt,
    });
  }

  const { status, redirectTo } = probeResult;
  if (status >= 500) {
    // Keep pure DNS visibility classification independent from HTTP 5xx uptime errors.
    return save({
      visibility: isInternalOnly ? "internal" : "public",
      resolved_ip: resolvedIp,
      public_ip: publicIp,
      internal_ip: internalIp,
      http_status: status,
      latency_ms: latencyMs,
      redirect_to: redirectTo,
      visibility_reason: `HTTP ${status} server error`,
      probed_at: probedAt,
    });
  }
  if (isInternalOnly) {
    return save({
      visibility: "internal",
      resolved_ip: resolvedIp,
      public_ip: null,
      internal_ip: internalIp,
      http_status: status,
      latency_ms: latencyMs,
      redirect_to: redirectTo,
      visibility_reason: redirectTo
        ? `Internal HTTP ${status} -> ${redirectTo}`
        : `Internal HTTP ${status}`,
      probed_at: probedAt,
    });
  }
  if (status === 401 || status === 403) {
    return save({
      visibility: "public_auth",
      resolved_ip: resolvedIp,
      public_ip: publicIp,
      internal_ip: internalIp,
      http_status: status,
      latency_ms: latencyMs,
      redirect_to: redirectTo,
      visibility_reason: `HTTP ${status} (authentication/access restricted)`,
      probed_at: probedAt,
    });
  }
  if (status >= 200 && status <= 399) {
    return save({
      visibility: "public",
      resolved_ip: resolvedIp,
      public_ip: publicIp,
      internal_ip: internalIp,
      http_status: status,
      latency_ms: latencyMs,
      redirect_to: redirectTo,
      visibility_reason: redirectTo ? `HTTP ${status} -> ${redirectTo}` : `HTTP ${status}`,
      probed_at: probedAt,
    });
  }

  return save({
    visibility: "public",
    resolved_ip: resolvedIp,
    public_ip: publicIp,
    internal_ip: internalIp,
    http_status: status,
    latency_ms: latencyMs,
    redirect_to: redirectTo,
    visibility_reason: `HTTP ${status}`,
    probed_at: probedAt,
  });
}

async function mapWithConcurrency<T, R>(
  items: readonly T[],
  limit: number,
  fn: (item: T) => Promise<R>,
  delayMs: number = 0,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let cursor = 0;
  const workerCount = Math.max(1, Math.min(limit, items.length));
  const workers = Array.from({ length: workerCount }, async () => {
    while (cursor < items.length) {
      const idx = cursor;
      cursor += 1;
      results[idx] = await fn(items[idx]!);
      if (delayMs > 0 && cursor < items.length) {
        await new Promise((resolve) => setTimeout(resolve, delayMs));
      }
    }
  });
  await Promise.all(workers);
  return results;
}

function toIsoSafe(value: Date | string | null | undefined): string | null {
  if (!value) return null;
  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? null : value.toISOString();
  }
  if (typeof value === "string") {
    const parsed = new Date(value);
    return Number.isNaN(parsed.getTime()) ? null : parsed.toISOString();
  }
  return null;
}

function mapStatsToSummary(stats?: WebsiteProbeStatsRecord | null): WebsiteUptimeSummary {
  if (!stats || !Number.isFinite(stats.totalChecks) || stats.totalChecks <= 0) {
    return {
      uptime_pct: null,
      total_checks: 0,
      ok_checks: 0,
      is_up: null,
      last_status_code: null,
      last_latency_ms: null,
      last_checked_at: null,
      status_since: null,
      last_down_at: null,
      last_down_reason: null,
    };
  }
  const uptimePct = Math.round((stats.okChecks / stats.totalChecks) * 1000) / 10;
  return {
    uptime_pct: uptimePct,
    total_checks: stats.totalChecks,
    ok_checks: stats.okChecks,
    is_up: stats.isUp,
    last_status_code: stats.lastStatusCode,
    last_latency_ms: stats.lastLatencyMs,
    last_checked_at: toIsoSafe(stats.lastCheckedAt),
    status_since: toIsoSafe(stats.statusSince),
    last_down_at: toIsoSafe(stats.lastDownAt),
    last_down_reason: stats.lastDownReason,
  };
}

let backgroundRefreshRunning = false;

function scheduleBackgroundWebsiteRefresh(
  entries: ReadonlyArray<{ readonly domain: string; readonly ssl_enabled: boolean }>,
  options?: ListWebsitesOptions,
): void {
  if (backgroundRefreshRunning || entries.length === 0) {
    return;
  }
  backgroundRefreshRunning = true;
  const concurrency = options?.concurrency ?? getConfiguredProbeConcurrency();
  const delayMs = options?.delayMs ?? getConfiguredProbeDelayMs();
  void mapWithConcurrency(
    entries,
    concurrency,
    async (entry) => {
      try {
        await probeWebsiteVisibility(entry.domain, entry.ssl_enabled, {
          ...options,
          allowInternalProbe: options?.allowInternalProbe ?? true,
          refresh: true,
        });
      } catch {
        // Never allow background DNS/HTTP probe errors to surface as unhandled rejections.
      }
    },
    delayMs,
  ).finally(() => {
    backgroundRefreshRunning = false;
  });
}

function buildProbeFromCacheOrStats(
  domain: string,
  stats: WebsiteProbeStatsRecord | null,
  nowMs: number,
): { readonly probe: WebsiteVisibilityProbe; readonly fromCache: boolean } {
  const key = domain.trim().toLowerCase();
  const cached = visibilityCache.get(key);
  if (cached && cached.expiresAt > nowMs) {
    return { probe: cached.value, fromCache: true };
  }
  const fallbackProbedAt = new Date(nowMs).toISOString();
  if (stats && (stats.publicIp || stats.internalIp)) {
    const isUp = stats.isUp;
    // Always preserve pure DNS classification; HTTP failures are reported via uptime/http_error.
    const visibility: WebsiteVisibility = stats.publicIp
      ? stats.lastStatusCode === 401 || stats.lastStatusCode === 403
        ? "public_auth"
        : "public"
      : "internal";
    return {
      fromCache: false,
      probe: {
        visibility,
        resolved_ip: stats.publicIp ?? stats.internalIp ?? null,
        public_ip: stats.publicIp ?? null,
        internal_ip: stats.internalIp ?? null,
        http_status: stats.lastStatusCode ?? null,
        latency_ms: stats.lastLatencyMs ?? null,
        redirect_to: null,
        visibility_reason:
          isUp === false
            ? stats.lastDownReason || "Last probe failed"
            : stats.publicIp
              ? stats.lastStatusCode
                ? `HTTP ${stats.lastStatusCode}`
                : "Public DNS (cached)"
              : `Internal-only DNS (${stats.internalIp})`,
        probed_at: toIsoSafe(stats.lastCheckedAt) ?? fallbackProbedAt,
      },
    };
  }
  return {
    fromCache: false,
    probe: {
      visibility: "unpointed",
      resolved_ip: null,
      public_ip: null,
      internal_ip: null,
      http_status: null,
      latency_ms: null,
      redirect_to: null,
      visibility_reason: "Pending DNS check",
      probed_at: fallbackProbedAt,
    },
  };
}

export async function runInternalOriginProbeCycle(
  repository: HubRepository,
  options?: {
    readonly fetchFn?: ProbeFetchFn;
    readonly publicDnsLookup?: DnsLookupFn;
    readonly internalDnsLookup?: DnsLookupFn;
    readonly now?: () => number;
    readonly concurrency?: number;
    readonly delayMs?: number;
    readonly retryDelayMs?: number;
    readonly prtgDomainUptimeProvider?: PrtgDomainUptimeProvider;
  },
): Promise<{ readonly checked: number; readonly recorded: number }> {
  const assets = await repository.listAssetNodes();
  const domainKeys: string[] = [];
  const seen = new Set<string>();
  for (const asset of assets) {
    for (const d of asset.domains) {
      const key = d.domain.trim().toLowerCase();
      if (!key || seen.has(key)) continue;
      seen.add(key);
      domainKeys.push(key);
    }
  }
  if (domainKeys.length === 0) {
    return { checked: 0, recorded: 0 };
  }

  const prtgDomainProvider = options?.prtgDomainUptimeProvider ?? getDefaultPrtgDomainService();
  const [statsMap, prtgDomainMap] = await Promise.all([
    repository.getWebsiteProbeStatsMap
      ? repository.getWebsiteProbeStatsMap(domainKeys).catch(() => new Map<string, WebsiteProbeStatsRecord>())
      : Promise.resolve(new Map<string, WebsiteProbeStatsRecord>()),
    prtgDomainProvider
      .getDomainUptimeMap(domainKeys, { ...(options?.now ? { now: options.now } : {}) })
      .catch(() => new Map<string, PrtgDomainUptimeInfo>()),
  ]);

  const nowMs = (options?.now ?? Date.now)();
  const checkedAt = new Date(nowMs);
  const concurrency = options?.concurrency ?? getConfiguredProbeConcurrency();
  const delayMs = options?.delayMs ?? getConfiguredProbeDelayMs();

  // Resolve Dual-DNS (DoH + System DNS) for any domain missing persisted IPs so classification
  // survives restarts and never falls back to false "Unpointed".
  const resolvedIps = new Map<string, { publicIp: string | null; internalIp: string | null }>();
  const missingDnsDomains = domainKeys.filter((domain) => {
    if (isLocalPlaceholderDomain(domain) || !isValidHostname(domain)) return false;
    const stats = statsMap.get(domain);
    return !stats?.publicIp && !stats?.internalIp;
  });
  if (missingDnsDomains.length > 0 && (process.env["NODE_ENV"] !== "test" || options?.publicDnsLookup || options?.internalDnsLookup)) {
    await mapWithConcurrency(
      missingDnsDomains,
      concurrency,
      async (domain) => {
        try {
          const dual = await resolveDualDns(domain, {
            ...(options?.publicDnsLookup ? { publicDnsLookup: options.publicDnsLookup } : {}),
            ...(options?.internalDnsLookup ? { internalDnsLookup: options.internalDnsLookup } : {}),
          });
          const publicIpRecord =
            dual.publicRecords.find((r) => !isPrivateIp(r.address)) ??
            dual.internalRecords.find((r) => !isPrivateIp(r.address)) ??
            null;
          const internalIpRecord =
            dual.internalRecords.find((r) => isPrivateIp(r.address)) ??
            dual.publicRecords.find((r) => isPrivateIp(r.address)) ??
            null;
          const publicIp = publicIpRecord?.address ?? null;
          const internalIp = internalIpRecord?.address ?? null;
          if (publicIp || internalIp) {
            resolvedIps.set(domain, { publicIp, internalIp });
          }
        } catch {
          // Keep domain unpointed if both DoH and System DNS fail.
        }
      },
      delayMs,
    );
  }

  // For public domains (with a verified DoH public_ip or persisted public_ip), ALWAYS probe the
  // public edge IP over HTTPS (servername=domain, Host=domain, port 443, timeout 5000ms) and NEVER
  // fall back to split-horizon internal_ip. Use internal_ip ONLY for truly internal-only domains.
  const targets: Array<{
    domain: string;
    targetIp: string;
    isPublicTarget: boolean;
    internalIp: string | null;
    publicIp: string | null;
    prtg: PrtgDomainUptimeInfo | null;
  }> = [];
  for (const domain of domainKeys) {
    if (isLocalPlaceholderDomain(domain) || !isValidHostname(domain)) continue;
    const stats = statsMap.get(domain);
    const fresh = resolvedIps.get(domain);
    const persistedPublicIp =
      stats?.publicIp && !isPrivateIp(stats.publicIp) ? stats.publicIp : null;
    const publicIp = fresh?.publicIp ?? persistedPublicIp;
    const internalIp = fresh?.internalIp ?? stats?.internalIp ?? null;
    const pd = prtgDomainMap.get(domain) ?? null;

    if (publicIp && !isPrivateIp(publicIp)) {
      targets.push({
        domain,
        targetIp: publicIp,
        isPublicTarget: true,
        internalIp,
        publicIp,
        prtg: pd?.monitored ? pd : null,
      });
    } else if (internalIp && isAllowedInternalProbeIp(internalIp)) {
      targets.push({
        domain,
        targetIp: internalIp,
        isPublicTarget: false,
        internalIp,
        publicIp: null,
        prtg: pd?.monitored ? pd : null,
      });
    }
  }
  if (targets.length === 0) {
    return { checked: 0, recorded: 0 };
  }

  let recorded = 0;

  await mapWithConcurrency(
    targets,
    concurrency,
    async (target) => {
      const startMs = Date.now();
      let isUp = false;
      let statusCode: number | null = null;
      let latencyMs: number | null = null;
      let errorMessage: string | null = null;
      try {
        let res: { status: number; redirectTo: string | null };
        const probeOpts = target.isPublicTarget
          ? { timeoutMs: PROBE_TIMEOUT_MS }
          : { rejectUnauthorized: false, timeoutMs: ORIGIN_PROBE_TIMEOUT_MS };

        if (target.isPublicTarget) {
          // Public domains: strictly probe public_ip via HTTPS (port 443, SNI=domain, Host=domain, 8s timeout).
          // Perform 1x automatic retry after 500ms on transient network/timeout errors.
          const retryDelayMs = options?.retryDelayMs ?? PROBE_RETRY_DELAY_MS;
          const attemptPublic = () =>
            runHttpProbeOnce(
              "https",
              target.domain,
              target.targetIp,
              isIP(target.targetIp) === 6 ? 6 : 4,
              options?.fetchFn,
              "/",
              probeOpts,
            );
          try {
            res = await attemptPublic();
          } catch (firstErr) {
            if (!isTransientProbeError(firstErr)) {
              throw firstErr;
            }
            if (retryDelayMs > 0) {
              await new Promise((resolvePromise) => setTimeout(resolvePromise, retryDelayMs));
            }
            res = await attemptPublic();
          }
        } else {
          // Internal-only domains: try HTTPS with TLS tolerance, then fall back to HTTP port 80.
          try {
            res = await runHttpProbeOnce(
              "https",
              target.domain,
              target.targetIp,
              4,
              options?.fetchFn,
              "/",
              probeOpts,
            );
          } catch {
            res = await runHttpProbeOnce(
              "http",
              target.domain,
              target.targetIp,
              4,
              options?.fetchFn,
              "/",
              probeOpts,
            );
          }
        }

        // Follow at most 2x same-domain redirects strictly pinned to the same targetIp
        // (never re-resolving via split-horizon System DNS).
        for (let hop = 0; hop < 2 && res.redirectTo; hop++) {
          const next = resolveSameDomainRedirect(target.domain, res.redirectTo);
          if (!next) break;
          try {
            res = await runHttpProbeOnce(
              target.isPublicTarget ? "https" : next.scheme,
              target.domain,
              target.targetIp,
              isIP(target.targetIp) === 6 ? 6 : 4,
              options?.fetchFn,
              next.path,
              probeOpts,
            );
          } catch {
            break;
          }
        }
        latencyMs = Math.max(0, Date.now() - startMs);
        statusCode = res.status;
        // 200-399, 401, and 403 (including Cloudflare/WAF edge 403) count as Up.
        isUp =
          (res.status >= 200 && res.status < 400) ||
          res.status === 401 ||
          res.status === 403;
        errorMessage = isUp ? null : `HTTP ${res.status}`;
      } catch (err) {
        isUp = false;
        errorMessage = describeFetchError(err);
      }

      // When a domain is monitored in PRTG PROBE_DC, PRTG stays authoritative for Up/Warning/Down
      // status & uptime %, while latencyMs uses the normalized HTTPS Origin Check measurement.
      const finalIsUp = target.prtg
        ? target.prtg.state !== "down" && target.prtg.state !== "warning"
        : isUp;
      const finalErrorMessage = target.prtg
        ? target.prtg.state === "warning"
          ? "prtg:warning"
          : target.prtg.state === "down"
            ? "prtg:down"
            : null
        : errorMessage;
      const finalLatencyMs = latencyMs ?? target.prtg?.response_ms ?? null;

      if (repository.recordWebsiteProbe) {
        await repository.recordWebsiteProbe(
          {
            domain: target.domain,
            isUp: finalIsUp,
            statusCode,
            latencyMs: finalLatencyMs,
            errorMessage: finalErrorMessage,
            publicIp: target.publicIp,
            internalIp: target.internalIp,
          },
          checkedAt,
        );
        recorded += 1;
      }
    },
    delayMs,
  );

  return { checked: targets.length, recorded };
}

export async function runWebsiteProbeCycle(
  repository: HubRepository,
  options?: Omit<ListWebsitesOptions, "refresh">,
): Promise<{ readonly probed: number; readonly recorded: number }> {
  const assets = await repository.listAssetNodes();
  const seen = new Map<string, { domain: string; sslEnabled: boolean }>();
  for (const asset of assets) {
    for (const d of asset.domains) {
      const key = d.domain.trim().toLowerCase();
      if (!key || seen.has(key)) continue;
      const ext = d as unknown as {
        sslEnabled?: boolean | null;
        ssl_enabled?: boolean | null;
        certFile?: string | null;
        cert_file?: string | null;
      };
      const sslEnabled =
        typeof (ext.sslEnabled ?? ext.ssl_enabled) === "boolean"
          ? Boolean(ext.sslEnabled ?? ext.ssl_enabled)
          : Boolean(ext.certFile ?? ext.cert_file);
      seen.set(key, { domain: key, sslEnabled });
    }
  }
  const targets = [...seen.values()];
  if (targets.length === 0) {
    return { probed: 0, recorded: 0 };
  }

  let recorded = 0;
  const nowMs = (options?.now ?? Date.now)();
  const checkedAt = new Date(nowMs);
  const concurrency = options?.concurrency ?? getConfiguredProbeConcurrency();
  const delayMs = options?.delayMs ?? getConfiguredProbeDelayMs();
  await mapWithConcurrency(
    targets,
    concurrency,
    async (target) => {
      try {
        const probe = await probeWebsiteVisibility(target.domain, target.sslEnabled, {
          ...options,
          allowInternalProbe: options?.allowInternalProbe ?? true,
          refresh: true,
        });
        const hasTargetIp = Boolean(probe.public_ip || probe.internal_ip);
        if (repository.recordWebsiteProbe && probe.visibility !== "unpointed" && hasTargetIp) {
          const isUp = isHttpStatusUp(probe.http_status);
          await repository.recordWebsiteProbe(
            {
              domain: target.domain,
              isUp,
              statusCode: probe.http_status,
              latencyMs: probe.latency_ms,
              errorMessage: isUp ? null : probe.visibility_reason,
              publicIp: probe.public_ip,
              internalIp: probe.internal_ip,
            },
            checkedAt,
          );
          recorded += 1;
        }
      } catch {
        // Isolate per-domain failures so one unreachable site does not stop the cycle.
      }
    },
    delayMs,
  );
  return { probed: targets.length, recorded };
}

function buildPrtgHostCandidate(asset: AssetNodeRecord): PrtgHostCandidate {
  const ips = asset.latestTelemetry?.hardwareInfoJson?.ip_addresses ?? [];
  return {
    nodeId: asset.node.id,
    hostname: asset.node.hostname,
    assetName: asset.profile?.assetName ?? null,
    codename: asset.profile?.codename ?? null,
    ipAddresses: ips,
  };
}

export async function handleGetWebsiteProbes(
  repository: HubRepository,
  rawDomain: string,
  identity?: VerifiedAdminIdentity,
  options?: {
    readonly refresh?: boolean;
    readonly now?: () => number;
    readonly prtgUptimeProvider?: PrtgUptimeProvider;
    readonly prtgDomainUptimeProvider?: PrtgDomainUptimeProvider;
  },
): Promise<AdminHttpResponse> {
  const domain = rawDomain.trim().toLowerCase();
  if (!domain || !isValidHostname(domain)) {
    return { statusCode: 400, body: { error: "invalid_domain" } };
  }

  const assets = await repository.listAssetNodes();
  let matchedAsset: AssetNodeRecord | null = null;
  let matchedDocroot = "";
  for (const asset of assets) {
    const found = asset.domains.find((d) => d.domain.trim().toLowerCase() === domain);
    if (found) {
      matchedAsset = asset;
      matchedDocroot = (typeof found.docroot === "string" ? found.docroot : "")
        .replace(/\$VH_NAME/g, found.domain)
        .replace(/\$VH_ROOT/g, `/home/${found.domain}`)
        .replace(/\$SERVER_ROOT/g, "/usr/local/lsws");
      break;
    }
  }
  if (!matchedAsset) {
    return { statusCode: 404, body: { error: "website_not_found" } };
  }
  const matchedNodeId = matchedAsset.node.id;

  const effectiveScope = identity ? getEffectiveScope(identity) : null;
  if (
    effectiveScope &&
    effectiveScope.role !== "admin" &&
    !effectiveScope.allAccess &&
    identity &&
    !canAccessDomain(identity, matchedNodeId, domain)
  ) {
    return { statusCode: 403, body: { error: "forbidden" } };
  }

  const prtgDomainProvider = options?.prtgDomainUptimeProvider ?? getDefaultPrtgDomainService();
  const prtgProvider = options?.prtgUptimeProvider ?? null;
  const [statsMap, prtgDomainMap, prtgMap] = await Promise.all([
    repository.getWebsiteProbeStatsMap
      ? repository.getWebsiteProbeStatsMap([domain]).catch(() => new Map<string, WebsiteProbeStatsRecord>())
      : Promise.resolve(new Map<string, WebsiteProbeStatsRecord>()),
    prtgDomainProvider
      .getDomainUptimeMap([domain], {
        ...(options?.refresh !== undefined ? { refresh: options.refresh } : {}),
        ...(options?.now ? { now: options.now } : {}),
      })
      .catch(() => new Map<string, PrtgDomainUptimeInfo>()),
    prtgProvider
      ? prtgProvider
          .getHostUptimeMap([buildPrtgHostCandidate(matchedAsset)], {
            ...(options?.refresh !== undefined ? { refresh: options.refresh } : {}),
            ...(options?.now ? { now: options.now } : {}),
          })
          .catch(() => new Map<string, PrtgHostUptimeInfo>())
      : Promise.resolve(new Map<string, PrtgHostUptimeInfo>()),
  ]);
  const stats = statsMap.get(domain) ?? null;
  const summary = mapStatsToSummary(stats);
  const prtgDomain = prtgDomainMap.get(domain) ?? makeUnconfiguredDomainUptime();
  const prtgUptime = prtgMap.get(matchedNodeId) ?? makeUnconfiguredPrtgUptime();
  const dnsStatus: WebsiteVisibility = stats?.publicIp
    ? stats.lastStatusCode === 401 || stats.lastStatusCode === 403
      ? "public_auth"
      : "public"
    : stats?.internalIp
      ? "internal"
      : "unpointed";
  const isOriginEligible =
    !prtgDomain.monitored &&
    dnsStatus !== "unpointed" &&
    Boolean(stats?.internalIp && isAllowedInternalProbeIp(stats.internalIp));
  const uptimeSource: WebsiteInventoryEntry["uptime_source"] = prtgDomain.monitored
    ? "prtg-domain"
    : isOriginEligible
      ? "origin"
      : dnsStatus === "unpointed"
        ? "unpointed"
        : "prtg-domain";

  return {
    statusCode: 200,
    body: {
      domain,
      node_id: matchedNodeId,
      docroot: matchedDocroot,
      dns_status: dnsStatus,
      public_ip: stats?.publicIp ?? null,
      internal_ip: stats?.internalIp ?? null,
      uptime_pct: prtgDomain.monitored
        ? prtgDomain.uptime_pct
        : isOriginEligible
          ? summary.uptime_pct
          : prtgUptime.uptime_pct,
      uptime_source: uptimeSource,
      total_checks: summary.total_checks,
      ok_checks: summary.ok_checks,
      is_up: summary.is_up,
      last_status_code: summary.last_status_code,
      last_latency_ms: summary.last_latency_ms,
      last_checked_at: prtgDomain.monitored
        ? (prtgDomain.last_check_iso ?? prtgDomain.fetched_at)
        : summary.last_checked_at,
      prtg_domain: prtgDomain,
      prtg_uptime: prtgUptime,
    },
  };
}

export async function handleListWebsites(
  repository: HubRepository,
  identity?: VerifiedAdminIdentity,
  options?: ListWebsitesOptions,
): Promise<AdminHttpResponse> {
  const assets = await repository.listAssetNodes();
  const baseEntries: Omit<
    WebsiteInventoryEntry,
    | keyof WebsiteVisibilityProbe
    | keyof WebsiteUptimeSummary
    | "http_error"
    | "uptime_source"
    | "probe_uptime_pct"
    | "prtg_uptime"
    | "prtg_domain"
  >[] = [];
  const webhostCounts = new Map<string, number>();
  const hostCandidates: PrtgHostCandidate[] = [];
  const phpSet = new Set<string>();

  const effectiveScope = identity ? getEffectiveScope(identity) : null;
  const restrictByScope = Boolean(
    effectiveScope && effectiveScope.role !== "admin" && !effectiveScope.allAccess,
  );

  for (const asset of assets) {
    const nodeId = asset.node.id;
    const agentVersion = asset.node.agentVersion || null;
    let visibleCount = 0;

    for (const d of asset.domains) {
      if (isLocalPlaceholderDomain(d.domain)) {
        continue;
      }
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
        appStack?: {
          readonly framework?: string;
          readonly framework_version?: string | null;
          readonly webserver?: string;
          readonly php_version?: string | null;
        } | null;
        app_stack?: {
          readonly framework?: string;
          readonly framework_version?: string | null;
          readonly webserver?: string;
          readonly php_version?: string | null;
        } | null;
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
      const rawDocroot = typeof d.docroot === "string" ? d.docroot : "";
      const expandedDocroot = rawDocroot
        .replace(/\$VH_NAME/g, d.domain)
        .replace(/\$VH_ROOT/g, `/home/${d.domain}`)
        .replace(/\$SERVER_ROOT/g, "/usr/local/lsws");
      type RawStack = {
        readonly framework?: string;
        readonly framework_version?: string | null;
        readonly webserver?: string;
        readonly php_version?: string | null;
      };
      let rawStack: RawStack | null = null;
      try {
        const candidateStack = ext.appStack ?? ext.app_stack ?? null;
        if (typeof candidateStack === "string") {
          const parsed = JSON.parse(candidateStack) as unknown;
          rawStack = parsed && typeof parsed === "object" ? (parsed as RawStack) : null;
        } else if (candidateStack && typeof candidateStack === "object") {
          rawStack = candidateStack;
        }
      } catch {
        rawStack = null;
      }
      const fallbackWebserver =
        d.webServer === "lsws"
          ? "openlitespeed"
          : d.webServer === "apache2"
            ? "apache"
            : d.webServer || "unknown";
      const stack: WebsiteAppStackInfo = rawStack && typeof rawStack.framework === "string"
        ? {
            framework: rawStack.framework,
            framework_version:
              typeof rawStack.framework_version === "string" ? rawStack.framework_version : null,
            webserver:
              typeof rawStack.webserver === "string" ? rawStack.webserver : fallbackWebserver,
            php_version:
              typeof rawStack.php_version === "string" ? rawStack.php_version : null,
          }
        : {
            framework: "unknown",
            framework_version: null,
            webserver: fallbackWebserver,
            php_version: null,
          };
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
        stack,
      });
    }
    if (visibleCount > 0) {
      webhostCounts.set(nodeId, visibleCount);
      hostCandidates.push(buildPrtgHostCandidate(asset));
    }
  }

  baseEntries.sort(
    (a, b) => a.node_id.localeCompare(b.node_id) || a.domain.localeCompare(b.domain),
  );

  const nowMs = (options?.now ?? Date.now)();
  const concurrency = options?.concurrency ?? getConfiguredProbeConcurrency();
  const fallbackProbedAt = new Date(nowMs).toISOString();
  const domainKeys = baseEntries.map((e) => e.domain.trim().toLowerCase());
  const prtgDomainProvider = options?.prtgDomainUptimeProvider ?? getDefaultPrtgDomainService();
  const prtgProvider = options?.prtgUptimeProvider ?? null;
  const [statsMap, prtgDomainMap, prtgMap] = await Promise.all([
    repository.getWebsiteProbeStatsMap
      ? repository.getWebsiteProbeStatsMap(domainKeys).catch(
          // Fail-soft when WebsiteProbeStats table is empty or not migrated yet.
          () => new Map<string, WebsiteProbeStatsRecord>(),
        )
      : Promise.resolve(new Map<string, WebsiteProbeStatsRecord>()),
    prtgDomainProvider
      .getDomainUptimeMap(domainKeys, {
        ...(options?.refresh !== undefined ? { refresh: options.refresh } : {}),
        ...(options?.now ? { now: options.now } : {}),
      })
      .catch(() => new Map<string, PrtgDomainUptimeInfo>()),
    prtgProvider
      ? prtgProvider
          .getHostUptimeMap(hostCandidates, {
            ...(options?.refresh !== undefined ? { refresh: options.refresh } : {}),
            ...(options?.now ? { now: options.now } : {}),
          })
          .catch(() => new Map<string, PrtgHostUptimeInfo>())
      : Promise.resolve(new Map<string, PrtgHostUptimeInfo>()),
  ]);

  const hasCustomProbeHooks = Boolean(
    options?.dnsLookup ||
      options?.publicDnsLookup ||
      options?.internalDnsLookup ||
      options?.fetchFn,
  );
  const runLiveInline = Boolean(options?.refresh) || hasCustomProbeHooks;

  let probes: WebsiteVisibilityProbe[];
  if (runLiveInline) {
    probes = await mapWithConcurrency(baseEntries, concurrency, async (entry) => {
      try {
        return await probeWebsiteVisibility(entry.domain, entry.ssl_enabled, {
          ...options,
          allowInternalProbe: options?.allowInternalProbe ?? true,
        });
      } catch (err) {
        return {
          visibility: "error" as const,
          resolved_ip: null,
          public_ip: null,
          internal_ip: null,
          http_status: null,
          latency_ms: null,
          redirect_to: null,
          visibility_reason:
            err instanceof Error && err.message
              ? `Probe failed: ${err.message}`
              : "Probe failed",
          probed_at: fallbackProbedAt,
        };
      }
    });
  } else {
    probes = baseEntries.map((entry) => {
      const stats = statsMap.get(entry.domain.trim().toLowerCase()) ?? null;
      return buildProbeFromCacheOrStats(entry.domain, stats, nowMs).probe;
    });
  }
  const websites: WebsiteInventoryEntry[] = baseEntries.map((entry, idx) => {
    const probe = probes[idx]!;
    const stats = statsMap.get(entry.domain.trim().toLowerCase()) ?? null;
    const summary = mapStatsToSummary(stats);
    const prtgDomain =
      prtgDomainMap.get(entry.domain.trim().toLowerCase()) ?? makeUnconfiguredDomainUptime();
    const prtgUptime = prtgMap.get(entry.node_id) ?? makeUnconfiguredPrtgUptime();
    const resolvedPublicIp = probe.public_ip ?? stats?.publicIp ?? null;
    const resolvedInternalIp = probe.internal_ip ?? stats?.internalIp ?? null;
    const isUnpointed = probe.visibility === "unpointed" && !resolvedPublicIp && !resolvedInternalIp;
    const isOriginEligible =
      !prtgDomain.monitored &&
      !isUnpointed &&
      Boolean(resolvedInternalIp && isAllowedInternalProbeIp(resolvedInternalIp));
    const isPrtgDomainError =
      prtgDomain.state === "down" || prtgDomain.state === "warning";
    const isOriginError =
      isOriginEligible && summary.total_checks > 0 && summary.is_up === false;
    const isLegacyHostDown =
      !prtgDomain.monitored &&
      !isOriginEligible &&
      prtgProvider !== null &&
      (prtgUptime.status === "error" ||
        (prtgUptime.status === "ok" &&
          typeof prtgUptime.sensor_status === "string" &&
          /\bdown\b/i.test(prtgUptime.sensor_status)));
    // Error count: PRTG domain down/warning OR non-PRTG internal-origin down. Never unpointed or Cloudflare 520.
    const httpError = prtgDomain.monitored
      ? isPrtgDomainError
      : isUnpointed
        ? false
        : isOriginError || isLegacyHostDown;
    const uptimeSource: WebsiteInventoryEntry["uptime_source"] = prtgDomain.monitored
      ? "prtg-domain"
      : prtgProvider && !prtgDomain.configured
        ? "prtg"
        : isOriginEligible
          ? "origin"
          : isUnpointed
            ? "unpointed"
            : "prtg-domain";
    return {
      ...entry,
      ...probe,
      public_ip: resolvedPublicIp,
      internal_ip: resolvedInternalIp,
      ...summary,
      uptime_pct: prtgDomain.monitored
        ? prtgDomain.uptime_pct
        : prtgProvider && !prtgDomain.configured
          ? prtgUptime.uptime_pct
          : isOriginEligible
            ? summary.uptime_pct
            : prtgUptime.uptime_pct,
      probe_uptime_pct: summary.uptime_pct,
      uptime_source: uptimeSource,
      prtg_domain: prtgDomain,
      prtg_uptime: prtgUptime,
      http_error: httpError,
    };
  });

  const liveCount = websites.filter((w) => w.is_live === true).length;
  const inactiveCount = websites.filter((w) => w.is_live === false).length;
  const publicCount = websites.filter((w) => w.visibility === "public").length;
  const publicAuthCount = websites.filter((w) => w.visibility === "public_auth").length;
  const internalCount = websites.filter((w) => w.visibility === "internal").length;
  const unpointedCount = websites.filter((w) => w.visibility === "unpointed").length;
  const errorCount = websites.filter((w) => w.http_error).length;

  let mappedHosts = 0;
  let unmappedHosts = 0;
  for (const candidate of hostCandidates) {
    const info = prtgMap.get(candidate.nodeId);
    if (info?.mapped) {
      mappedHosts += 1;
    } else {
      unmappedHosts += 1;
    }
  }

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
      prtg: {
        configured: prtgDomainProvider.isConfigured || Boolean(prtgProvider?.isConfigured),
        mapped_hosts: mappedHosts,
        unmapped_hosts: unmappedHosts,
        total_hosts: hostCandidates.length,
      },
      webhosts,
      php_runtimes: phpRuntimes,
      websites,
    },
  };
}
