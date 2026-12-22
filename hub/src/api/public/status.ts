import { isIP } from "node:net";
import type {
  HubRepository,
  WebsiteProbeLogRecord,
  WebsiteProbeStatsRecord,
} from "../../db/repository.ts";

export type PublicMonitorStatus = "operational" | "degraded" | "down";
export type PublicHeartbeatState = "up" | "warning" | "down";

export interface PublicHeartbeatPoint {
  readonly timestamp: string;
  readonly status: PublicHeartbeatState;
  readonly latency_ms: number | null;
  readonly error_label: string | null;
}

export interface PublicWebsiteStatus {
  readonly domain: string;
  readonly visibility: "public" | "public_auth";
  readonly status: PublicMonitorStatus;
  readonly uptime_pct: number | null;
  readonly latest_latency_ms: number | null;
  readonly min_latency_ms: number | null;
  readonly avg_latency_ms: number | null;
  readonly last_checked_at: string | null;
  readonly source: "prtg" | "origin";
  readonly error_label: string | null;
  readonly heartbeats: readonly PublicHeartbeatPoint[];
}

export interface PublicStatusResponse {
  readonly overall_status: "operational" | "degraded" | "outage";
  readonly overall_label: string;
  readonly generated_at: string;
  readonly refresh_interval_seconds: number;
  readonly summary: {
    readonly total: number;
    readonly operational: number;
    readonly degraded: number;
    readonly down: number;
    readonly avg_uptime_pct: number | null;
  };
  readonly websites: readonly PublicWebsiteStatus[];
}

const MAX_HEARTBEAT_POINTS = 48;
const PUBLIC_STATUS_REFRESH_SECONDS = 60;

const STATUS_SORT_ORDER: Record<PublicMonitorStatus, number> = {
  down: 0,
  degraded: 1,
  operational: 2,
};

function isPrivateIp(address: string): boolean {
  const family = isIP(address);
  if (family === 4) {
    const parts = address.split(".").map((n) => Number.parseInt(n, 10));
    const a = parts[0] ?? 0;
    const b = parts[1] ?? 0;
    if (a === 10) return true;
    if (a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }
  if (family === 6) {
    const lower = address.toLowerCase();
    return (
      lower === "::1" ||
      lower.startsWith("fc") ||
      lower.startsWith("fd") ||
      lower.startsWith("fe80:")
    );
  }
  return true;
}

function isLocalPlaceholderDomain(raw: string): boolean {
  const domain = raw.trim().toLowerCase().replace(/\.$/, "");
  if (!domain) return true;
  if (domain === "localhost" || domain === "localhost.localdomain") return true;
  if (domain.endsWith(".localdomain") || domain.endsWith(".local")) return true;
  if (isIP(domain) !== 0) return true;
  return false;
}

function inferHeartbeatState(log: WebsiteProbeLogRecord): PublicHeartbeatState {
  if (log.isUp) return "up";
  if (log.errorMessage === "prtg:warning") return "warning";
  return "down";
}

function sanitizePublicErrorLabel(
  status: PublicHeartbeatState | PublicMonitorStatus,
  statusCode: number | null,
  rawMessage: string | null,
): string | null {
  if (status === "up" || status === "operational") return null;
  if (status === "warning" || status === "degraded" || rawMessage === "prtg:warning") {
    return "Warning";
  }
  const msg = (rawMessage ?? "").trim();
  if (/timeout|timed\s*out|etimedout|abort/i.test(msg)) {
    return "Timeout";
  }
  if ((statusCode !== null && statusCode >= 500) || /\bHTTP\s+5\d\d\b/i.test(msg)) {
    return "HTTP 5xx";
  }
  return "Connection Error";
}

function inferWebsiteStatus(
  stats: WebsiteProbeStatsRecord,
  latestBeat: PublicHeartbeatPoint | null,
): PublicMonitorStatus {
  if (latestBeat) {
    if (latestBeat.status === "down") return "down";
    if (latestBeat.status === "warning") return "degraded";
    return "operational";
  }
  if (stats.isUp === false) {
    return stats.lastDownReason === "prtg:warning" ? "degraded" : "down";
  }
  return "operational";
}

function computeLatencyStats(
  heartbeats: readonly PublicHeartbeatPoint[],
  fallbackLatest: number | null,
): {
  readonly latest_latency_ms: number | null;
  readonly min_latency_ms: number | null;
  readonly avg_latency_ms: number | null;
} {
  const values = heartbeats
    .map((b) => b.latency_ms)
    .filter((v): v is number => typeof v === "number" && Number.isFinite(v) && v >= 0);
  if (values.length === 0) {
    const latest =
      typeof fallbackLatest === "number" && Number.isFinite(fallbackLatest) && fallbackLatest >= 0
        ? Math.round(fallbackLatest)
        : null;
    return {
      latest_latency_ms: latest,
      min_latency_ms: latest,
      avg_latency_ms: latest,
    };
  }
  let min = values[0]!;
  let sum = 0;
  for (const v of values) {
    if (v < min) min = v;
    sum += v;
  }
  const latest = values[values.length - 1]!;
  return {
    latest_latency_ms: Math.round(latest),
    min_latency_ms: Math.round(min),
    avg_latency_ms: Math.round(sum / values.length),
  };
}

function roundPct(value: number): number {
  return Math.round(value * 100) / 100;
}

function inferSource(
  stats: WebsiteProbeStatsRecord,
  logs: readonly WebsiteProbeLogRecord[],
): "prtg" | "origin" {
  const hasPrtgMarker = logs.some(
    (l) => l.errorMessage === "prtg:warning" || l.errorMessage === "prtg:down",
  );
  if (hasPrtgMarker) return "prtg";
  if (stats.lastStatusCode === null && stats.lastLatencyMs !== null) return "prtg";
  return "origin";
}

function parseExcludedDomains(raw: string | undefined): readonly string[] {
  if (!raw || raw.trim().length === 0) {
    return [];
  }
  return raw
    .split(",")
    .map((entry) => entry.trim().toLowerCase().replace(/\.$/, ""))
    .filter((entry) => entry.length > 0);
}

function isExcludedDomain(domain: string, patterns: readonly string[]): boolean {
  if (patterns.length === 0) return false;
  for (const pattern of patterns) {
    if (pattern.startsWith("*.")) {
      const suffix = pattern.slice(1); // includes leading dot, e.g. ".staging.telkomuniversity.ac.id"
      if (suffix.length > 1 && domain.endsWith(suffix) && domain.length > suffix.length) {
        return true;
      }
    } else if (domain === pattern) {
      return true;
    }
  }
  return false;
}

export async function handleGetPublicStatus(
  repository: HubRepository,
  options?: { readonly now?: Date; readonly excludeDomains?: string },
): Promise<{
  readonly statusCode: number;
  readonly body: Record<string, unknown>;
  readonly headers: Record<string, string>;
}> {
  const now = options?.now ?? new Date();
  const excludedPatterns = parseExcludedDomains(
    options?.excludeDomains ?? process.env["HONJO_STATUS_EXCLUDE_DOMAINS"],
  );
  const [assetNodes, statsMap] = await Promise.all([
    repository.listAssetNodes(),
    repository.getWebsiteProbeStatsMap
      ? repository.getWebsiteProbeStatsMap()
      : Promise.resolve(new Map<string, WebsiteProbeStatsRecord>()),
  ]);

  const publicSiteCandidates: Array<{ domain: string; stats: WebsiteProbeStatsRecord }> = [];
  const seenDomains = new Set<string>();

  for (const asset of assetNodes) {
    for (const d of asset.domains) {
      const domain = d.domain.trim().toLowerCase().replace(/\.$/, "");
      if (!domain || isLocalPlaceholderDomain(domain) || seenDomains.has(domain)) continue;
      if (isExcludedDomain(domain, excludedPatterns)) continue;
      const stats = statsMap.get(domain);
      // Public status page strictly exposes only domains with a verified public IP.
      // Internal-only, unpointed, localhost, and webhost metadata are never returned.
      if (!stats || !stats.publicIp || isPrivateIp(stats.publicIp)) continue;
      seenDomains.add(domain);
      publicSiteCandidates.push({ domain, stats });
    }
  }

  const websites: PublicWebsiteStatus[] = await Promise.all(
    publicSiteCandidates.map(async ({ domain, stats }) => {
      const rawLogs = repository.listWebsiteProbeLogs
        ? await repository.listWebsiteProbeLogs(domain, MAX_HEARTBEAT_POINTS)
        : [];
      const sortedLogs = [...rawLogs]
        .sort((a, b) => a.checkedAt.getTime() - b.checkedAt.getTime())
        .slice(-MAX_HEARTBEAT_POINTS);

      const heartbeats: PublicHeartbeatPoint[] = sortedLogs.map((log) => {
        const beatStatus = inferHeartbeatState(log);
        return {
          timestamp: log.checkedAt.toISOString(),
          status: beatStatus,
          latency_ms:
            beatStatus === "down"
              ? null
              : typeof log.latencyMs === "number" &&
                  Number.isFinite(log.latencyMs) &&
                  log.latencyMs >= 0
                ? Math.round(log.latencyMs)
                : null,
          error_label: sanitizePublicErrorLabel(beatStatus, log.statusCode, log.errorMessage),
        };
      });

      const latestBeat = heartbeats.length > 0 ? heartbeats[heartbeats.length - 1]! : null;
      const latency = computeLatencyStats(
        heartbeats,
        latestBeat?.status === "down" ? null : stats.lastLatencyMs,
      );
      const visibility: "public" | "public_auth" =
        stats.lastStatusCode === 401 || stats.lastStatusCode === 403 ? "public_auth" : "public";
      const status = inferWebsiteStatus(stats, latestBeat);
      const errorLabel =
        latestBeat?.error_label ??
        sanitizePublicErrorLabel(status, stats.lastStatusCode, stats.lastDownReason);
      const uptimePct =
        stats.totalChecks > 0
          ? roundPct((stats.okChecks / stats.totalChecks) * 100)
          : heartbeats.length > 0
            ? roundPct(
                (heartbeats.filter((b) => b.status === "up").length / heartbeats.length) * 100,
              )
            : null;

      return {
        domain,
        visibility,
        status,
        uptime_pct: uptimePct,
        latest_latency_ms: status === "down" ? null : latency.latest_latency_ms,
        min_latency_ms: latency.min_latency_ms,
        avg_latency_ms: latency.avg_latency_ms,
        last_checked_at: latestBeat?.timestamp ?? stats.lastCheckedAt?.toISOString() ?? null,
        source: inferSource(stats, sortedLogs),
        error_label: errorLabel,
        heartbeats,
      };
    }),
  );

  // Sort strictly: Down -> Degraded -> Operational, then alphabetical A-Z.
  websites.sort(
    (a, b) => STATUS_SORT_ORDER[a.status] - STATUS_SORT_ORDER[b.status] || a.domain.localeCompare(b.domain),
  );

  const operational = websites.filter((w) => w.status === "operational").length;
  const degraded = websites.filter((w) => w.status === "degraded").length;
  const down = websites.filter((w) => w.status === "down").length;

  const total = websites.length;
  const overallStatus: PublicStatusResponse["overall_status"] =
    down === 0 && degraded === 0
      ? "operational"
      : down > 0 && down * 2 >= total
        ? "outage"
        : "degraded";
  const overallLabel =
    overallStatus === "outage"
      ? "Major Outage"
      : overallStatus === "degraded"
        ? "Partial Service Degradation"
        : "All Websites Operational";

  const allUptimes = websites
    .map((w) => w.uptime_pct)
    .filter((v): v is number => typeof v === "number" && Number.isFinite(v));
  const avgUptimePct =
    allUptimes.length > 0
      ? roundPct(allUptimes.reduce((acc, v) => acc + v, 0) / allUptimes.length)
      : null;

  const payload: PublicStatusResponse = {
    overall_status: overallStatus,
    overall_label: overallLabel,
    generated_at: now.toISOString(),
    refresh_interval_seconds: PUBLIC_STATUS_REFRESH_SECONDS,
    summary: {
      total: websites.length,
      operational,
      degraded,
      down,
      avg_uptime_pct: avgUptimePct,
    },
    websites,
  };

  return {
    statusCode: 200,
    body: payload as unknown as Record<string, unknown>,
    headers: {
      "cache-control": "public, max-age=15",
    },
  };
}
