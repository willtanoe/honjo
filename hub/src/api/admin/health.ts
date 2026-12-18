import type {
  HealthAlertRecord,
  HubRepository,
  NodeHealthStateRecord,
} from "../../db/repository.ts";
import {
  resolveHealthThresholds,
  syncStaleNodeOfflineAlerts,
} from "../../engine/health/evaluator.ts";

export interface AdminHttpResponse {
  readonly statusCode: number;
  readonly body: Record<string, unknown>;
  readonly rawBody?: string | Buffer;
  readonly contentType?: string;
  readonly headers?: Readonly<Record<string, string | string[]>>;
}

function serializeHealthState(state: NodeHealthStateRecord | null): Record<string, unknown> | null {
  if (!state) {
    return null;
  }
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
): Promise<AdminHttpResponse> {
  const thresholds = resolveHealthThresholds();
  await syncStaleNodeOfflineAlerts(repository, now, thresholds);

  const [states, openAlerts, assets] = await Promise.all([
    repository.listNodeHealthStates(),
    repository.listHealthAlerts({ status: "open" }),
    repository.listAssetNodes(),
  ]);
  const assetByNode = new Map(assets.map((asset) => [asset.node.id, asset]));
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
    return {
      node_id: asset.node.id,
      hostname: asset.node.hostname,
      status: derivedStatus,
      site_count: asset.domains.length,
      php_runtimes: hardware?.php_runtimes ?? [],
      health: serializeHealthState(state),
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

export async function handleListHealthAlerts(
  repository: HubRepository,
  statusParam: string | null,
): Promise<AdminHttpResponse> {
  const status =
    statusParam === "resolved" || statusParam === "all" || statusParam === "open"
      ? statusParam
      : "open";
  const alerts = await repository.listHealthAlerts({ status });
  return {
    statusCode: 200,
    body: { alerts: alerts.map(serializeHealthAlert) },
  };
}
