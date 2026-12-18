// Deterministic report aggregation. Every number in a Laptri report originates here;
// the LLM drafter only turns these facts into prose and never invents figures.

import type {
  AccJobRecord,
  AssetNodeRecord,
  AuditLogRecord,
  FindingRecord,
  HubRepository,
} from "../../db/repository.ts";
import { reconcileAssets } from "../itop/reconcile.ts";

export interface ReportPeriod {
  readonly periodStart: Date;
  readonly periodEnd: Date;
}

export interface AssetReportRow {
  readonly node_id: string;
  readonly asset_name: string;
  readonly codename: string;
  readonly brand: string;
  readonly model: string;
  readonly serial_number: string;
  readonly cpu: string;
  readonly ram: string;
  readonly ip: string;
  readonly os: string;
  readonly services_count: number;
  readonly php_runtimes: string;
  readonly domains_count: number;
  readonly sync_status: "SYNCED" | "DRIFT" | "NEW" | "ORPHAN" | "NO_BASELINE";
}

export interface IncidentReportRow {
  readonly id: string;
  readonly node_id: string;
  readonly domain: string;
  readonly severity: string;
  readonly summary: string;
  readonly action_type: string;
  readonly status: string;
  readonly approved_by: string;
  readonly execution_status: string;
  readonly rollback_performed: boolean;
  readonly created_at: string;
}

export interface ItopSyncSummary {
  readonly synced: number;
  readonly drift: number;
  readonly new: number;
  readonly orphan: number;
}

export interface LaptriAggregate {
  readonly period_start: string;
  readonly period_end: string;
  readonly generated_at: string;
  readonly fleet: {
    readonly total_nodes: number;
    readonly online_nodes: number;
    readonly domains_inventory: number;
    readonly asset_profiles: number;
    readonly findings_in_period: number;
    readonly jobs_in_period: number;
    readonly audit_logs_in_period: number;
  };
  readonly itop_sync: {
    readonly servers: ItopSyncSummary | null;
    readonly services: ItopSyncSummary | null;
    readonly domains: ItopSyncSummary | null;
  };
  readonly findings_by_severity: Readonly<Record<string, number>>;
  readonly jobs_by_status: Readonly<Record<string, number>>;
  readonly audit_actions: Readonly<Record<string, number>>;
  readonly assets: readonly AssetReportRow[];
  readonly incidents: readonly IncidentReportRow[];
  readonly findings: readonly FindingRecord[];
  readonly jobs: readonly AccJobRecord[];
  readonly audit_logs: readonly AuditLogRecord[];
}

export function resolveReportPeriod(
  periodStartInput: string,
  periodEndInput: string,
): ReportPeriod {
  const start = new Date(
    /^\d{4}-\d{2}-\d{2}$/.test(periodStartInput)
      ? `${periodStartInput}T00:00:00.000Z`
      : periodStartInput,
  );
  const end = new Date(
    /^\d{4}-\d{2}-\d{2}$/.test(periodEndInput)
      ? `${periodEndInput}T23:59:59.999Z`
      : periodEndInput,
  );
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) {
    throw new Error("period_start and period_end must be valid dates");
  }
  if (start.getTime() > end.getTime()) {
    throw new Error("period_start must be before or equal to period_end");
  }
  return { periodStart: start, periodEnd: end };
}

function countBy<T>(
  items: readonly T[],
  key: keyof T,
): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const item of items) {
    const value = item[key];
    const label = typeof value === "string" && value.length > 0 ? value : "unknown";
    counts[label] = (counts[label] ?? 0) + 1;
  }
  return counts;
}

function assetRow(
  asset: AssetNodeRecord,
  syncStatus: AssetReportRow["sync_status"],
): AssetReportRow {
  const hardware = asset.latestTelemetry?.hardwareInfoJson;
  const cores = hardware?.cpu_cores;
  const ram = hardware?.ram_total_mb;
  const serial =
    asset.profile?.serialOverride?.trim() ||
    hardware?.serial_number?.trim() ||
    "";
  return {
    node_id: asset.node.id,
    asset_name: asset.profile?.assetName?.trim() || asset.node.hostname || asset.node.id,
    codename: asset.profile?.codename ?? "",
    brand: hardware?.brand ?? "",
    model: hardware?.model ?? "",
    serial_number: serial,
    cpu: cores === null || cores === undefined ? "" : `${cores}`,
    ram: ram === null || ram === undefined ? "" : `${ram} MB`,
    ip: hardware?.ip_addresses[0] ?? "",
    os: asset.node.osDistro ?? "",
    services_count: asset.latestTelemetry?.activeServicesJson.length ?? 0,
    php_runtimes: (hardware?.php_runtimes ?? []).join(", "),
    domains_count: asset.domains.length,
    sync_status: syncStatus,
  };
}

function incidentFromJob(job: AccJobRecord): IncidentReportRow {
  return {
    id: job.id,
    node_id: job.nodeId,
    domain: job.domain ?? "",
    severity: job.severity,
    summary: job.summary,
    action_type: job.actionType,
    status: job.status,
    approved_by: job.approvedBy ?? "",
    execution_status: job.executionResult?.status ?? "",
    rollback_performed: job.executionResult?.rollback_performed ?? false,
    created_at: job.createdAt.toISOString(),
  };
}

function incidentFromFinding(finding: FindingRecord): IncidentReportRow {
  return {
    id: finding.id,
    node_id: finding.nodeId,
    domain: finding.domain ?? "",
    severity: finding.severity,
    summary: finding.summary,
    action_type: "",
    status: "finding",
    approved_by: "",
    execution_status: "",
    rollback_performed: false,
    created_at: finding.createdAt.toISOString(),
  };
}

export async function aggregateLaptri(
  repository: HubRepository,
  period: ReportPeriod,
  now: Date = new Date(),
): Promise<LaptriAggregate> {
  const [assets, fleet, findings, jobs, auditLogs, serversBaseline, servicesBaseline, domainsBaseline] =
    await Promise.all([
      repository.listAssetNodes(),
      repository.getFleetSummary(period.periodEnd),
      repository.listFindings({ from: period.periodStart, to: period.periodEnd }),
      repository.listAllJobs({ from: period.periodStart, to: period.periodEnd }),
      repository.listAuditLogs({ from: period.periodStart, to: period.periodEnd }),
      repository.getLatestItopBaseline("servers"),
      repository.getLatestItopBaseline("services"),
      repository.getLatestItopBaseline("domains"),
    ]);

  const serversDiff = serversBaseline
    ? reconcileAssets("servers", assets, serversBaseline)
    : null;
  const servicesDiff = servicesBaseline
    ? reconcileAssets("services", assets, servicesBaseline)
    : null;
  const domainsDiff = domainsBaseline
    ? reconcileAssets("domains", assets, domainsBaseline)
    : null;

  const serverStatusByNode = new Map<string, AssetReportRow["sync_status"]>();
  for (const item of serversDiff?.items ?? []) {
    if (item.node_id) {
      const existing = serverStatusByNode.get(item.node_id);
      if (existing === undefined || item.status === "DRIFT") {
        serverStatusByNode.set(item.node_id, item.status);
      }
    }
  }

  const assetsRows: AssetReportRow[] = assets.map((asset) =>
    assetRow(asset, serverStatusByNode.get(asset.node.id) ?? "NO_BASELINE"),
  );

  const incidents: IncidentReportRow[] = [
    ...findings.map(incidentFromFinding),
    ...jobs.map(incidentFromJob),
  ].sort((a, b) => a.created_at.localeCompare(b.created_at) || a.id.localeCompare(b.id));

  const domainsInventory = assets.reduce((sum, asset) => sum + asset.domains.length, 0);
  const assetProfiles = assets.filter((asset) => asset.profile !== null).length;

  return {
    period_start: period.periodStart.toISOString(),
    period_end: period.periodEnd.toISOString(),
    generated_at: now.toISOString(),
    fleet: {
      total_nodes: fleet.totalNodes,
      online_nodes: fleet.onlineNodes,
      domains_inventory: domainsInventory,
      asset_profiles: assetProfiles,
      findings_in_period: findings.length,
      jobs_in_period: jobs.length,
      audit_logs_in_period: auditLogs.length,
    },
    itop_sync: {
      servers: serversDiff?.summary ?? null,
      services: servicesDiff?.summary ?? null,
      domains: domainsDiff?.summary ?? null,
    },
    findings_by_severity: countBy(findings, "severity"),
    jobs_by_status: countBy(jobs, "status"),
    audit_actions: countBy(auditLogs, "action"),
    assets: assetsRows,
    incidents,
    findings,
    jobs,
    audit_logs: auditLogs,
  };
}
