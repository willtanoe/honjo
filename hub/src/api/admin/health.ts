import { canAccessNode, getEffectiveScope } from "../../auth/rbac.ts";
import { getActiveUpdateProgress } from "../../engine/updates/progress.ts";
import {
  compareSemver,
  type HealthAlertRecord,
  type HubRepository,
  type NodeHealthStateRecord,
} from "../../db/repository.ts";
import {
  resolveHealthThresholds,
  syncStaleNodeOfflineAlerts,
} from "../../engine/health/evaluator.ts";
import type { VerifiedAdminIdentity } from "../../security/admin-auth.ts";

export interface AdminHttpResponse {
  readonly statusCode: number;
  readonly body: Record<string, unknown>;
  readonly rawBody?: string | Buffer;
  readonly contentType?: string;
  readonly headers?: Readonly<Record<string, string | string[]>>;
}

export function computeCertDaysRemaining(
  certExpiresAt: Date | null | undefined,
  now: Date = new Date(),
): number | null {
  if (!certExpiresAt) {
    return null;
  }
  const diffMs = certExpiresAt.getTime() - now.getTime();
  return Math.ceil(diffMs / 86_400_000);
}

function serializeHealthState(
  state: NodeHealthStateRecord | null,
  now: Date = new Date(),
): Record<string, unknown> | null {
  if (!state) {
    return null;
  }
  const certExpiresAt = state.certExpiresAt ?? null;
  return {
    node_id: state.nodeId,
    status: state.status,
    last_heartbeat_at: state.lastHeartbeatAt.toISOString(),
    uptime_secs: state.uptimeSecs !== null ? Number(state.uptimeSecs) : null,
    load_avg: {
      m1: state.load1m,
      m5: state.load5m,
      m15: state.load15m,
    },
    cpu_usage_pct: state.cpuUsagePct,
    ram_total_mb: state.ramTotalMb,
    ram_available_mb: state.ramAvailableMb,
    ram_used_pct: state.ramUsedPct,
    swap_total_mb: state.swapTotalMb,
    swap_used_mb: state.swapUsedMb,
    disk_total_gb: state.diskTotalGb,
    disk_used_gb: state.diskUsedGb,
    disk_used_pct: state.diskUsedPct,
    inode_total: state.inodeTotal !== null ? Number(state.inodeTotal) : null,
    inode_used: state.inodeUsed !== null ? Number(state.inodeUsed) : null,
    inode_used_pct: state.inodeUsedPct,
    service_states: state.serviceStatesJson,
    triggers: state.lastTriggersJson,
    cert_expires_at: certExpiresAt ? certExpiresAt.toISOString() : null,
    cert_days_remaining: computeCertDaysRemaining(certExpiresAt, now),
    updated_at: state.updatedAt.toISOString(),
  };
}

export function serializeHealthAlert(alert: HealthAlertRecord): Record<string, unknown> {
  return {
    id: alert.id,
    node_id: alert.nodeId,
    alert_key: alert.alertKey,
    kind: alert.kind,
    severity: alert.severity,
    status: alert.status,
    summary: alert.summary,
    detail: alert.detail,
    first_seen_at: alert.firstSeenAt.toISOString(),
    last_seen_at: alert.lastSeenAt.toISOString(),
    resolved_at: alert.resolvedAt ? alert.resolvedAt.toISOString() : null,
  };
}

export async function handleGetHealth(
  repository: HubRepository,
  now: Date = new Date(),
  identity?: VerifiedAdminIdentity,
): Promise<AdminHttpResponse> {
  const thresholds = resolveHealthThresholds();
  await syncStaleNodeOfflineAlerts(repository, now, thresholds);

  const [allStates, allOpenAlerts, allAssets, releases] = await Promise.all([
    repository.listNodeHealthStates(),
    repository.listHealthAlerts({ status: "open" }),
    repository.listAssetNodes(),
    repository.listUpdateReleases().catch(() => []),
  ]);
  const scope = identity ? getEffectiveScope(identity) : null;
  const restrictByScope = Boolean(
    scope && scope.role !== "admin" && !scope.allAccess,
  );
  const assets =
    restrictByScope && identity
      ? allAssets.filter((asset) => canAccessNode(identity, asset.node.id))
      : allAssets;
  const states =
    restrictByScope && identity
      ? allStates.filter((state) => canAccessNode(identity, state.nodeId))
      : allStates;
  const openAlerts =
    restrictByScope && identity
      ? allOpenAlerts.filter((alert) => canAccessNode(identity, alert.nodeId))
      : allOpenAlerts;
  const stateByNode = new Map(states.map((state) => [state.nodeId, state]));

  const webhosts = assets.map((asset) => {
    const state = stateByNode.get(asset.node.id) ?? null;
    const hardware = asset.latestTelemetry?.hardwareInfoJson ?? null;
    const nodeAlerts = openAlerts.filter((alert) => alert.nodeId === asset.node.id);
    const stale =
      !state ||
      now.getTime() - state.lastHeartbeatAt.getTime() >
        thresholds.offlineThresholdSecs * 1000;
    const derivedStatus = stale ? "offline" : state?.status ?? "offline";
    const certExpiresAt = state?.certExpiresAt ?? null;
    const agentVersion = asset.node.agentVersion || null;
    const pendingRelease = releases.find(
      (r) =>
        r.canaryNodeIds.includes(asset.node.id) &&
        (!agentVersion || compareSemver(r.version, agentVersion) > 0),
    );
    const trackedProgress = getActiveUpdateProgress(asset.node.id, now.getTime());
    const activeUpdate =
      trackedProgress ??
      (pendingRelease
        ? {
            target_version: pendingRelease.version,
            stage: "queued" as const,
            progress_pct: 15,
            stage_label: "Waiting for heartbeat",
            error_message: null,
            updated_at: now.toISOString(),
          }
        : null);
    const domains = asset.domains.map((d) => {
      const ext = d as unknown as {
        isLive?: boolean | null;
        liveReason?: string | null;
        phpRuntime?: string | null;
      };
      return {
        domain: d.domain,
        docroot: d.docroot,
        web_server: d.webServer,
        runtime_version: d.runtimeVersion,
        is_live: ext.isLive ?? null,
        live_reason: ext.liveReason ?? null,
        php_runtime: ext.phpRuntime ?? d.runtimeVersion ?? null,
      };
    });
    const knownLive = domains.filter((d) => typeof d.is_live === "boolean");
    const sitesLive =
      knownLive.length > 0 ? knownLive.filter((d) => d.is_live === true).length : domains.length;
    return {
      node_id: asset.node.id,
      hostname: asset.node.hostname,
      agent_version: agentVersion,
      pending_update: pendingRelease
        ? { target_version: pendingRelease.version, status: "queued" }
        : null,
      active_update: activeUpdate,
      status: derivedStatus,
      site_count: domains.length,
      sites_total: domains.length,
      sites_live: sitesLive,
      domains,
      php_runtimes: hardware?.php_runtimes ?? [],
      cert_expires_at: certExpiresAt ? certExpiresAt.toISOString() : null,
      cert_days_remaining: computeCertDaysRemaining(certExpiresAt, now),
      health: serializeHealthState(state, now),
      open_alerts: nodeAlerts.map(serializeHealthAlert),
    };
  });

  const online = webhosts.filter((w) => w.status === "online").length;
  const degraded = webhosts.filter((w) => w.status === "degraded").length;
  const offline = webhosts.filter((w) => w.status === "offline").length;

  return {
    statusCode: 200,
    body: {
      summary: {
        online,
        degraded,
        offline,
        open_alerts: openAlerts.length,
      },
      thresholds: {
        offline_threshold_secs: thresholds.offlineThresholdSecs,
        disk_warn_pct: thresholds.diskWarnPct,
        disk_crit_pct: thresholds.diskCritPct,
        disk_recover_pct: thresholds.diskRecoverPct,
        inode_warn_pct: thresholds.inodeWarnPct,
        inode_crit_pct: thresholds.inodeCritPct,
        inode_recover_pct: thresholds.inodeRecoverPct,
      },
      server_time: now.toISOString(),
      webhosts,
      alerts: openAlerts.map(serializeHealthAlert),
      asset_count: assets.length,
      known_states: states.length,
    },
  };
}

export async function handleGetHealthNodes(
  repository: HubRepository,
  now: Date = new Date(),
  identity?: VerifiedAdminIdentity,
): Promise<AdminHttpResponse> {
  const health = await handleGetHealth(repository, now, identity);
  return {
    statusCode: health.statusCode,
    body: {
      nodes: health.body["webhosts"] ?? [],
      server_time: health.body["server_time"],
    },
  };
}

export async function handleListHealthAlerts(
  repository: HubRepository,
  statusParam: string | null,
  identity?: VerifiedAdminIdentity,
): Promise<AdminHttpResponse> {
  const status =
    statusParam === "resolved" || statusParam === "all" || statusParam === "open"
      ? statusParam
      : "open";
  const allAlerts = await repository.listHealthAlerts({ status });
  const scope = identity ? getEffectiveScope(identity) : null;
  const restrictByScope = Boolean(
    scope && scope.role !== "admin" && !scope.allAccess,
  );
  const alerts =
    restrictByScope && identity
      ? allAlerts.filter((alert) => canAccessNode(identity, alert.nodeId))
      : allAlerts;
  return {
    statusCode: 200,
    body: { alerts: alerts.map(serializeHealthAlert) },
  };
}
