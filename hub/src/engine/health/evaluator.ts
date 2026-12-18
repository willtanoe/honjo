// Operational health evaluator for Phase 8 Tier-1/Tier-2 heartbeats.
// HealthAlert rows are deliberately separate from Finding/Job and never enter ACC & Sign.

import type {
  HealthAlertKind,
  HealthAlertRecord,
  HealthAlertSeverity,
  HubRepository,
  NodeHealthStateRecord,
  NodeHealthStatus,
} from "../../db/repository.ts";
import type { HealthHeartbeatPayload, HealthServiceStateItem } from "../../contracts/types.ts";

export const DEFAULT_OFFLINE_THRESHOLD_SECS = 180;
export const HEALTH_DISK_WARN_PCT = 85;
export const HEALTH_DISK_CRIT_PCT = 95;
export const HEALTH_DISK_RECOVER_PCT = 80;
export const HEALTH_INODE_WARN_PCT = 85;
export const HEALTH_INODE_CRIT_PCT = 95;
export const HEALTH_INODE_RECOVER_PCT = 80;

export interface HealthThresholds {
  readonly offlineThresholdSecs: number;
  readonly diskWarnPct: number;
  readonly diskCritPct: number;
  readonly diskRecoverPct: number;
  readonly inodeWarnPct: number;
  readonly inodeCritPct: number;
  readonly inodeRecoverPct: number;
}

export function resolveHealthThresholds(
  env: Readonly<Record<string, string | undefined>> = process.env,
): HealthThresholds {
  const parsePositive = (raw: string | undefined, fallback: number): number => {
    if (!raw) {
      return fallback;
    }
    const parsed = Number(raw);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
  };
  return {
    offlineThresholdSecs: parsePositive(
      env["HONJO_OFFLINE_THRESHOLD_SECS"],
      DEFAULT_OFFLINE_THRESHOLD_SECS,
    ),
    diskWarnPct: HEALTH_DISK_WARN_PCT,
    diskCritPct: HEALTH_DISK_CRIT_PCT,
    diskRecoverPct: HEALTH_DISK_RECOVER_PCT,
    inodeWarnPct: HEALTH_INODE_WARN_PCT,
    inodeCritPct: HEALTH_INODE_CRIT_PCT,
    inodeRecoverPct: HEALTH_INODE_RECOVER_PCT,
  };
}

function alertKeyFor(kind: HealthAlertKind, subject?: string): string {
  return subject ? `${kind}:${subject}` : kind;
}

function serviceSummary(name: string, state: "inactive" | "failed"): string {
  return `Service ${name} is ${state} on this webhost`;
}

export async function applyHealthHeartbeatAlerts(
  repository: HubRepository,
  nodeId: string,
  payload: HealthHeartbeatPayload,
  thresholds: HealthThresholds,
  now: Date = new Date(),
): Promise<readonly HealthAlertRecord[]> {
  const openAlerts = await repository.listHealthAlerts({ status: "open" });
  const nodeAlerts = openAlerts.filter((alert) => alert.nodeId === nodeId);
  const changed: HealthAlertRecord[] = [];

  const upsertAndTrack = async (
    kind: HealthAlertKind,
    subject: string | undefined,
    severity: HealthAlertSeverity,
    summary: string,
    detail: string,
  ): Promise<void> => {
    changed.push(
      await repository.upsertHealthAlert(
        {
          nodeId,
          alertKey: alertKeyFor(kind, subject),
          kind,
          severity,
          summary,
          detail,
        },
        now,
      ),
    );
  };

  const resolveIfOpen = async (alertKey: string): Promise<void> => {
    const resolved = await repository.resolveHealthAlert(nodeId, alertKey, now);
    if (resolved) {
      changed.push(resolved);
    }
  };

  // Service down alerts: active/inactive/failed/unknown from heartbeat service_states.
  const activeServiceKeys = new Set<string>();
  for (const svc of payload.service_states) {
    if (svc.state === "inactive" || svc.state === "failed") {
      const key = alertKeyFor("service_down", svc.name);
      activeServiceKeys.add(key);
      await upsertAndTrack(
        "service_down",
        svc.name,
        "warning",
        serviceSummary(svc.name, svc.state),
        svc.detail ??
          `Global service ${svc.name} reported ${svc.state} on this webhost (affects all hosted sites).`,
      );
    } else if (svc.state === "active") {
      await resolveIfOpen(alertKeyFor("service_down", svc.name));
    }
  }
  for (const existing of nodeAlerts) {
    if (
      existing.kind === "service_down" &&
      existing.alertKey.startsWith("service_down:") &&
      !activeServiceKeys.has(existing.alertKey)
    ) {
      const resolved = await repository.resolveHealthAlert(nodeId, existing.alertKey, now);
      if (resolved) {
        changed.push(resolved);
      }
    }
  }

  // Disk/inode thresholds with hysteresis: warn >=85, crit >=95, resolve <80.
  const diskKey = alertKeyFor("disk_high");
  const diskPct = payload.disk_used_pct;
  if (diskPct !== null && diskPct !== undefined) {
    if (diskPct >= thresholds.diskCritPct) {
      await upsertAndTrack(
        "disk_high",
        undefined,
        "critical",
        `Root disk usage critical (${diskPct.toFixed(1)}%)`,
        `Disk usage ${diskPct.toFixed(1)}% >= ${thresholds.diskCritPct}% on this webhost.`,
      );
    } else if (diskPct >= thresholds.diskWarnPct) {
      await upsertAndTrack(
        "disk_high",
        undefined,
        "warning",
        `Root disk usage high (${diskPct.toFixed(1)}%)`,
        `Disk usage ${diskPct.toFixed(1)}% >= ${thresholds.diskWarnPct}% on this webhost.`,
      );
    } else if (diskPct < thresholds.diskRecoverPct) {
      await resolveIfOpen(diskKey);
    }
  }

  const inodeKey = alertKeyFor("inode_high");
  const inodePct = payload.inode_used_pct;
  if (inodePct !== null && inodePct !== undefined) {
    if (inodePct >= thresholds.inodeCritPct) {
      await upsertAndTrack(
        "inode_high",
        undefined,
        "critical",
        `Root inode usage critical (${inodePct.toFixed(1)}%)`,
        `Inode usage ${inodePct.toFixed(1)}% >= ${thresholds.inodeCritPct}% on this webhost.`,
      );
    } else if (inodePct >= thresholds.inodeWarnPct) {
      await upsertAndTrack(
        "inode_high",
        undefined,
        "warning",
        `Root inode usage high (${inodePct.toFixed(1)}%)`,
        `Inode usage ${inodePct.toFixed(1)}% >= ${thresholds.inodeWarnPct}% on this webhost.`,
      );
    } else if (inodePct < thresholds.inodeRecoverPct) {
      await resolveIfOpen(inodeKey);
    }
  }

  // Reboot trigger (uptime reset) is recorded as an info alert and can be resolved manually/next cycle.
  if (payload.triggers?.includes("reboot_detected")) {
    await upsertAndTrack(
      "reboot_detected",
      undefined,
      "info",
      "Webhost reboot detected",
      `Agent observed uptime reset to ${payload.uptime_secs ?? "unknown"}s.`,
    );
  }

  // node_offline alert is cleared when a fresh heartbeat arrives.
  await resolveIfOpen(alertKeyFor("node_offline"));

  return changed;
}

export async function evaluateNodeHealthStatus(
  repository: HubRepository,
  nodeId: string,
  now: Date = new Date(),
  thresholds: HealthThresholds = resolveHealthThresholds(),
): Promise<{ readonly status: NodeHealthStatus; readonly state: NodeHealthStateRecord | null }> {
  const state = await repository.getNodeHealthState(nodeId);
  const openAlerts = await repository.listHealthAlerts({ status: "open" });
  const hasOpenAlert = openAlerts.some(
    (alert) =>
      alert.nodeId === nodeId && (alert.severity === "critical" || alert.severity === "warning"),
  );
  const stale =
    !state ||
    now.getTime() - state.lastHeartbeatAt.getTime() > thresholds.offlineThresholdSecs * 1000;
  const status: NodeHealthStatus = stale ? "offline" : hasOpenAlert ? "degraded" : "online";
  const updated = state ? await repository.setNodeHealthStatus(nodeId, status, now) : null;
  if (stale) {
    await repository.upsertHealthAlert(
      {
        nodeId,
        alertKey: alertKeyFor("node_offline"),
        kind: "node_offline",
        severity: "critical",
        summary: `Webhost ${nodeId} is offline`,
        detail: state
          ? `No heartbeat since ${state.lastHeartbeatAt.toISOString()} (threshold ${thresholds.offlineThresholdSecs}s).`
          : `No health heartbeat has ever been received (threshold ${thresholds.offlineThresholdSecs}s).`,
      },
      now,
    );
  }
  return { status, state: updated };
}

export async function syncStaleNodeOfflineAlerts(
  repository: HubRepository,
  now: Date = new Date(),
  thresholds: HealthThresholds = resolveHealthThresholds(),
): Promise<void> {
  const [states, assets, openAlerts] = await Promise.all([
    repository.listNodeHealthStates(),
    repository.listAssetNodes(),
    repository.listHealthAlerts({ status: "open" }),
  ]);
  const stateByNode = new Map(states.map((state) => [state.nodeId, state]));
  for (const asset of assets) {
    const state = stateByNode.get(asset.node.id) ?? null;
    const lastHeartbeat = state?.lastHeartbeatAt ?? asset.node.lastSeenAt;
    const stale =
      now.getTime() - lastHeartbeat.getTime() > thresholds.offlineThresholdSecs * 1000;
    if (stale) {
      if (state) {
        await repository.setNodeHealthStatus(asset.node.id, "offline", now);
      }
      await repository.upsertHealthAlert(
        {
          nodeId: asset.node.id,
          alertKey: alertKeyFor("node_offline"),
          kind: "node_offline",
          severity: "critical",
          summary: `Webhost ${asset.node.id} is offline`,
          detail: state
            ? `No heartbeat since ${state.lastHeartbeatAt.toISOString()} (threshold ${thresholds.offlineThresholdSecs}s).`
            : `No health heartbeat has ever been received (threshold ${thresholds.offlineThresholdSecs}s).`,
        },
        now,
      );
    } else {
      await repository.resolveHealthAlert(asset.node.id, alertKeyFor("node_offline"), now);
      if (state && state.status === "offline") {
        const hasAlert = openAlerts.some(
          (alert) =>
            alert.nodeId === asset.node.id &&
            alert.kind !== "node_offline" &&
            (alert.severity === "critical" || alert.severity === "warning"),
        );
        await repository.setNodeHealthStatus(
          asset.node.id,
          hasAlert ? "degraded" : "online",
          now,
        );
      }
    }
  }
}

export function serializeServiceState(svc: HealthServiceStateItem): Record<string, unknown> {
  return {
    name: svc.name,
    state: svc.state,
    ...(svc.detail !== undefined ? { detail: svc.detail } : {}),
  };
}
