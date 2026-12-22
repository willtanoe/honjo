import { isIP } from "node:net";
import type {
  HubRepository,
  NodeHealthStatus,
  WebsiteProbeLogRecord,
  WebsiteProbeStatsRecord,
} from "../../db/repository.ts";

export type PublicMonitorStatus = "operational" | "degraded" | "down";
export type PublicHeartbeatState = "up" | "warning" | "down";

export interface PublicHeartbeatPoint {
  readonly t: string;
  readonly state: PublicHeartbeatState;
  readonly latency_ms: number | null;
}

export interface PublicLatencyStats {
  readonly latest_latency_ms: number | null;
  readonly min_latency_ms: number | null;
  readonly avg_latency_ms: number | null;
}

export interface PublicWebhostStatus extends PublicLatencyStats {
  readonly id: string;
  readonly name: string;
  readonly status: PublicMonitorStatus;
  readonly uptime_pct: number | null;
  readonly site_count: number;
  readonly heartbeats: readonly PublicHeartbeatPoint[];
}

export interface PublicWebsiteStatus extends PublicLatencyStats {
  readonly domain: string;
  readonly webhost: string;
  readonly visibility: "public" | "public_auth";
  readonly status: PublicMonitorStatus;
  readonly uptime_pct: number | null;
  readonly last_checked_at: string | null;
  readonly source: "prtg" | "origin";
  readonly heartbeats: readonly PublicHeartbeatPoint[];
}

export interface PublicStatusResponse {
  readonly overall_status: "operational" | "degraded" | "outage";
  readonly overall_label: string;
  readonly generated_at: string;
  readonly refresh_interval_seconds: number;
  readonly summary: {
    readonly total_webhosts: number;
    readonly operational_webhosts: number;
    readonly degraded_webhosts: number;
    readonly down_webhosts: number;
    readonly total_websites: number;
    readonly operational_websites: number;
    readonly degraded_websites: number;
    readonly down_websites: number;
    readonly avg_uptime_pct: number | null;
  };
  readonly webhosts: readonly PublicWebhostStatus[];
  readonly websites: readonly PublicWebsiteStatus[];
}

const MAX_HEARTBEAT_POINTS = 48;
const PUBLIC_STATUS_REFRESH_SECONDS = 60;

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

function mapNodeHealthToPublicStatus(status: NodeHealthStatus | undefined): PublicMonitorStatus {
  if (status === "offline") return "down";
  if (status === "degraded") return "degraded";
  return "operational";
}

function inferHeartbeatState(log: WebsiteProbeLogRecord): PublicHeartbeatState {
  if (log.isUp) return "up";
  if (log.errorMessage === "prtg:warning") return "warning";
  return "down";
}

function inferWebsiteStatus(
  stats: WebsiteProbeStatsRecord,
  latestBeat: PublicHeartbeatPoint | null,
): PublicMonitorStatus {
  if (latestBeat) {
    if (latestBeat.state === "down") return "down";
    if (latestBeat.state === "warning") return "degraded";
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
): PublicLatencyStats {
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

function worstHeartbeatState(
  a: PublicHeartbeatState,
  b: PublicHeartbeatState,
): PublicHeartbeatState {
  if (a === "down" || b === "down") return "down";
  if (a === "warning" || b === "warning") return "warning";
  return "up";
}

function aggregateWebhostHeartbeats(
  websites: readonly PublicWebsiteStatus[],
  fallbackStatus: PublicMonitorStatus,
  fallbackTimestamp: string | null,
): readonly PublicHeartbeatPoint[] {
  const bucketMap = new Map<
    string,
    { state: PublicHeartbeatState; latencySum: number; latencyCount: number; ts: number }
  >();

  for (const site of websites) {
    for (const beat of site.heartbeats) {
      const parsed = Date.parse(beat.t);
      const bucketTs = Number.isFinite(parsed)
        ? Math.floor(parsed / 60_000) * 60_000
        : 0;
      const bucketKey = bucketTs > 0 ? new Date(bucketTs).toISOString() : beat.t;
      const existing = bucketMap.get(bucketKey);
      const hasLatency =
        typeof beat.latency_ms === "number" &&
        Number.isFinite(beat.latency_ms) &&
        beat.latency_ms >= 0;
      if (existing) {
        existing.state = worstHeartbeatState(existing.state, beat.state);
        if (hasLatency) {
          existing.latencySum += beat.latency_ms!;
          existing.latencyCount += 1;
        }
      } else {
        bucketMap.set(bucketKey, {
          state: beat.state,
          latencySum: hasLatency ? beat.latency_ms! : 0,
          latencyCount: hasLatency ? 1 : 0,
          ts: bucketTs,
        });
      }
    }
  }

  if (bucketMap.size > 0) {
    return [...bucketMap.entries()]
      .sort((a, b) => a[1].ts - b[1].ts || a[0].localeCompare(b[0]))
      .slice(-MAX_HEARTBEAT_POINTS)
      .map(([t, agg]) => ({
        t,
        state: agg.state,
        latency_ms:
          agg.latencyCount > 0 ? Math.round(agg.latencySum / agg.latencyCount) : null,
      }));
  }

  if (fallbackTimestamp) {
    return [
      {
        t: fallbackTimestamp,
        state:
          fallbackStatus === "down"
            ? "down"
            : fallbackStatus === "degraded"
              ? "warning"
              : "up",
        latency_ms: null,
      },
    ];
  }
  return [];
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

export async function handleGetPublicStatus(
  repository: HubRepository,
  options?: { readonly now?: Date },
): Promise<{
  readonly statusCode: number;
  readonly body: Record<string, unknown>;
  readonly headers: Record<string, string>;
}> {
  const now = options?.now ?? new Date();
  const [assetNodes, healthStates, statsMap] = await Promise.all([
    repository.listAssetNodes(),
    repository.listNodeHealthStates(),
    repository.getWebsiteProbeStatsMap
      ? repository.getWebsiteProbeStatsMap()
      : Promise.resolve(new Map<string, WebsiteProbeStatsRecord>()),
  ]);

  const healthByNode = new Map(healthStates.map((h) => [h.nodeId, h]));

  const publicSiteCandidates: Array<{ domain: string; nodeId: string; stats: WebsiteProbeStatsRecord }> = [];
  const seenDomains = new Set<string>();

  for (const asset of assetNodes) {
    const nodeId = asset.node.id;
    for (const d of asset.domains) {
      const domain = d.domain.trim().toLowerCase().replace(/\.$/, "");
      if (!domain || isLocalPlaceholderDomain(domain) || seenDomains.has(domain)) continue;
      const stats = statsMap.get(domain);
      // Public status page strictly exposes only domains with a verified public IP.
      // Internal-only and unpointed domains are never listed.
      if (!stats || !stats.publicIp || isPrivateIp(stats.publicIp)) continue;
      seenDomains.add(domain);
      publicSiteCandidates.push({ domain, nodeId, stats });
    }
  }

  publicSiteCandidates.sort((a, b) => a.domain.localeCompare(b.domain));

  const websites: PublicWebsiteStatus[] = await Promise.all(
    publicSiteCandidates.map(async ({ domain, nodeId, stats }) => {
      const rawLogs = repository.listWebsiteProbeLogs
        ? await repository.listWebsiteProbeLogs(domain, MAX_HEARTBEAT_POINTS)
        : [];
      const sortedLogs = [...rawLogs]
        .sort((a, b) => a.checkedAt.getTime() - b.checkedAt.getTime())
        .slice(-MAX_HEARTBEAT_POINTS);

      const heartbeats: PublicHeartbeatPoint[] = sortedLogs.map((log) => ({
        t: log.checkedAt.toISOString(),
        state: inferHeartbeatState(log),
        latency_ms:
          typeof log.latencyMs === "number" && Number.isFinite(log.latencyMs) && log.latencyMs >= 0
            ? Math.round(log.latencyMs)
            : null,
      }));

      const latestBeat = heartbeats.length > 0 ? heartbeats[heartbeats.length - 1]! : null;
      const latency = computeLatencyStats(heartbeats, stats.lastLatencyMs);
      const visibility: "public" | "public_auth" =
        stats.lastStatusCode === 401 || stats.lastStatusCode === 403 ? "public_auth" : "public";
      const status = inferWebsiteStatus(stats, latestBeat);
      const uptimePct =
        stats.totalChecks > 0
          ? roundPct((stats.okChecks / stats.totalChecks) * 100)
          : heartbeats.length > 0
            ? roundPct(
                (heartbeats.filter((b) => b.state === "up").length / heartbeats.length) * 100,
              )
            : null;

      return {
        domain,
        webhost: nodeId,
        visibility,
        status,
        uptime_pct: uptimePct,
        latest_latency_ms: latency.latest_latency_ms,
        min_latency_ms: latency.min_latency_ms,
        avg_latency_ms: latency.avg_latency_ms,
        last_checked_at: latestBeat?.t ?? stats.lastCheckedAt?.toISOString() ?? null,
        source: inferSource(stats, sortedLogs),
        heartbeats,
      };
    }),
  );

  const sitesByHost = new Map<string, PublicWebsiteStatus[]>();
  for (const site of websites) {
    const list = sitesByHost.get(site.webhost) ?? [];
    list.push(site);
    sitesByHost.set(site.webhost, list);
  }

  const nodeIds = new Set<string>();
  for (const asset of assetNodes) nodeIds.add(asset.node.id);
  for (const h of healthStates) nodeIds.add(h.nodeId);

  const webhosts: PublicWebhostStatus[] = [...nodeIds]
    .sort((a, b) => a.localeCompare(b))
    .map((nodeId) => {
      const health = healthByNode.get(nodeId);
      const hostSites = sitesByHost.get(nodeId) ?? [];
      const baseStatus = mapNodeHealthToPublicStatus(health?.status);
      const fallbackTs = health?.lastHeartbeatAt?.toISOString() ?? null;
      const heartbeats = aggregateWebhostHeartbeats(hostSites, baseStatus, fallbackTs);
      const latency = computeLatencyStats(heartbeats, null);

      let uptimePct: number | null = null;
      const siteUptimes = hostSites
        .map((s) => s.uptime_pct)
        .filter((v): v is number => typeof v === "number" && Number.isFinite(v));
      if (siteUptimes.length > 0) {
        uptimePct = roundPct(siteUptimes.reduce((acc, v) => acc + v, 0) / siteUptimes.length);
      } else if (heartbeats.length > 0) {
        uptimePct = roundPct(
          (heartbeats.filter((b) => b.state === "up").length / heartbeats.length) * 100,
        );
      }

      return {
        id: nodeId,
        name: nodeId,
        status: baseStatus,
        uptime_pct: uptimePct,
        latest_latency_ms: latency.latest_latency_ms,
        min_latency_ms: latency.min_latency_ms,
        avg_latency_ms: latency.avg_latency_ms,
        site_count: hostSites.length,
        heartbeats,
      };
    });

  const operationalWebhosts = webhosts.filter((w) => w.status === "operational").length;
  const degradedWebhosts = webhosts.filter((w) => w.status === "degraded").length;
  const downWebhosts = webhosts.filter((w) => w.status === "down").length;
  const operationalWebsites = websites.filter((w) => w.status === "operational").length;
  const degradedWebsites = websites.filter((w) => w.status === "degraded").length;
  const downWebsites = websites.filter((w) => w.status === "down").length;

  const overallStatus: PublicStatusResponse["overall_status"] =
    downWebhosts > 0 || downWebsites > 0
      ? "outage"
      : degradedWebhosts > 0 || degradedWebsites > 0
        ? "degraded"
        : "operational";
  const overallLabel =
    overallStatus === "outage"
      ? "Major Service Outage"
      : overallStatus === "degraded"
        ? "Partial Service Degradation"
        : "All Systems Operational";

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
      total_webhosts: webhosts.length,
      operational_webhosts: operationalWebhosts,
      degraded_webhosts: degradedWebhosts,
      down_webhosts: downWebhosts,
      total_websites: websites.length,
      operational_websites: operationalWebsites,
      degraded_websites: degradedWebsites,
      down_websites: downWebsites,
      avg_uptime_pct: avgUptimePct,
    },
    webhosts,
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
