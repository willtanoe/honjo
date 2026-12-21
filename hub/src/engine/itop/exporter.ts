import type {
  AssetNodeRecord,
  ItopBaselineSnapshot,
} from "../../db/repository.ts";
import { serializeCsv } from "./csv.ts";
import type {
  ReconciliationResult,
  ReconciledItem,
} from "./reconcile.ts";

export type ItopExportType = "servers" | "services" | "domains";

const SERVERS_HEADERS = [
  "name",
  "codename",
  "org_id->name",
  "brand_id->name",
  "model_id->name",
  "serialnumber",
  "osfamily_id->name",
  "cpu",
  "ram",
  "managementip",
  "location_id->name",
  "status",
  "environment",
  "notes",
  "php_runtimes",
  "domain_count",
] as const;

const SERVICES_HEADERS = [
  "name",
  "server_name",
  "org_id->name",
  "service_type",
  "status",
] as const;

const DOMAINS_HEADERS = [
  "name",
  "server_name",
  "org_id->name",
  "docroot",
  "web_server",
  "runtime_version",
  "vhost_config_path",
  "status",
] as const;

function assetName(asset: AssetNodeRecord): string {
  return (
    asset.profile?.assetName?.trim() ||
    asset.node.hostname ||
    asset.node.id
  );
}

function serialNumber(asset: AssetNodeRecord): string {
  return (
    asset.profile?.serialOverride?.trim() ||
    asset.latestTelemetry?.hardwareInfoJson?.serial_number ||
    ""
  );
}

function cpuLabel(asset: AssetNodeRecord): string {
  const cores = asset.latestTelemetry?.hardwareInfoJson?.cpu_cores;
  return cores === null || cores === undefined ? "" : `${cores}`;
}

function ramLabel(asset: AssetNodeRecord): string {
  const mb = asset.latestTelemetry?.hardwareInfoJson?.ram_total_mb;
  return mb === null || mb === undefined ? "" : `${mb} MB`;
}

function managementIp(asset: AssetNodeRecord): string {
  return asset.latestTelemetry?.hardwareInfoJson?.ip_addresses[0] ?? "";
}

function osFamily(asset: AssetNodeRecord): string {
  return asset.node.osDistro ?? "";
}

function organization(asset: AssetNodeRecord): string {
  return asset.profile?.organization ?? "";
}

function status(asset: AssetNodeRecord): string {
  return asset.profile?.environment ?? "production";
}

export function buildServersCsv(assets: readonly AssetNodeRecord[]): string {
  const rows = assets.map((asset) => {
    const hardware = asset.latestTelemetry?.hardwareInfoJson;
    return [
      assetName(asset),
      asset.profile?.codename ?? "",
      organization(asset),
      hardware?.brand ?? "",
      hardware?.model ?? "",
      serialNumber(asset),
      osFamily(asset),
      cpuLabel(asset),
      ramLabel(asset),
      managementIp(asset),
      asset.profile?.location ?? "",
      status(asset),
      asset.profile?.environment ?? "",
      asset.profile?.notes ?? "",
      (hardware?.php_runtimes ?? []).join("; "),
      String(asset.domains.length),
    ] as const;
  });
  return serializeCsv(SERVERS_HEADERS, rows);
}

export function buildServicesCsv(assets: readonly AssetNodeRecord[]): string {
  const rows: (readonly (string | number | null)[])[] = [];
  for (const asset of assets) {
    const services = asset.latestTelemetry?.activeServicesJson ?? [];
    for (const service of services) {
      rows.push([
        `${assetName(asset)}:${service}`,
        assetName(asset),
        organization(asset),
        service,
        status(asset),
      ]);
    }
  }
  return serializeCsv(SERVICES_HEADERS, rows);
}

export function buildDomainsCsv(assets: readonly AssetNodeRecord[]): string {
  const rows: (readonly (string | number | null)[])[] = [];
  for (const asset of assets) {
    for (const domain of asset.domains) {
      rows.push([
        domain.domain,
        assetName(asset),
        organization(asset),
        domain.docroot,
        domain.webServer,
        domain.runtimeVersion ?? "",
        domain.vhostConfigPath,
        status(asset),
      ]);
    }
  }
  return serializeCsv(DOMAINS_HEADERS, rows);
}

export function buildItopCsv(
  type: ItopExportType,
  assets: readonly AssetNodeRecord[],
): string {
  switch (type) {
    case "servers":
      return buildServersCsv(assets);
    case "services":
      return buildServicesCsv(assets);
    case "domains":
      return buildDomainsCsv(assets);
  }
}

export function isItopExportType(value: string): value is ItopExportType {
  return value === "servers" || value === "services" || value === "domains";
}

export type ItopExportMode = "full" | "delta";

// Columns Honjo owns for each iTop asset type. Everything else in the baseline header set
// belongs to another team and is preserved byte-for-byte from the uploaded baseline row.
const TECHNICAL_HEADERS: Record<ItopExportType, ReadonlySet<string>> = {
  servers: new Set([
    "brand_id->name",
    "model_id->name",
    "serialnumber",
    "osfamily_id->name",
    "cpu",
    "ram",
    "managementip",
    "php_runtimes",
    "domain_count",
  ]),
  services: new Set(["name", "service_type"]),
  domains: new Set([
    "name",
    "docroot",
    "web_server",
    "runtime_version",
    "vhost_config_path",
  ]),
};

function mergedRow(
  headers: readonly string[],
  item: ReconciledItem,
  type: ItopExportType,
): (string | null)[] {
  const technical = TECHNICAL_HEADERS[type];
  const baseline = item.baseline_row;
  const live = item.live_raw;
  return headers.map((header) => {
    if (item.status === "NEW") {
      return live?.[header] ?? "";
    }
    if (technical.has(header) && live && (live[header] ?? "") !== "") {
      return live[header] ?? "";
    }
    return baseline?.[header] ?? live?.[header] ?? "";
  });
}

export function buildSmartMergedCsv(
  type: ItopExportType,
  baseline: ItopBaselineSnapshot,
  reconciliation: ReconciliationResult,
  mode: ItopExportMode,
): string {
  const headers = baseline.import.headersJson;
  const rows: (string | null)[][] = [];
  for (const item of reconciliation.items) {
    if (mode === "delta" && item.status !== "NEW" && item.status !== "DRIFT") {
      continue;
    }
    rows.push(mergedRow(headers, item, type));
  }
  return serializeCsv(headers, rows);
}

export function serializeAssetForApi(
  asset: AssetNodeRecord,
  health?: {
    readonly diskTotalGb: number | null;
    readonly diskUsedGb: number | null;
    readonly ramTotalMb?: number | null;
    readonly serviceStates?: readonly { readonly name: string; readonly state: string }[];
  } | null,
): Record<string, unknown> {
  const rawHw = asset.latestTelemetry?.hardwareInfoJson ?? null;
  const mergedHw =
    rawHw || health?.diskTotalGb != null || health?.diskUsedGb != null || health?.ramTotalMb != null
      ? {
          brand: rawHw?.brand ?? null,
          model: rawHw?.model ?? null,
          serial_number: rawHw?.serial_number ?? null,
          cpu_cores: rawHw?.cpu_cores ?? null,
          ram_total_mb: rawHw?.ram_total_mb ?? health?.ramTotalMb ?? null,
          ip_addresses: rawHw?.ip_addresses ?? [],
          ...(rawHw?.php_runtimes ? { php_runtimes: rawHw.php_runtimes } : {}),
          disk_total_gb: rawHw?.disk_total_gb ?? health?.diskTotalGb ?? null,
          disk_used_gb: rawHw?.disk_used_gb ?? health?.diskUsedGb ?? null,
        }
      : null;
  const serializedDomains = asset.domains.map((domain) => {
    const ext = domain as unknown as {
      isLive?: boolean | null;
      liveReason?: string | null;
      phpRuntime?: string | null;
    };
    return {
      domain: domain.domain,
      docroot: domain.docroot,
      web_server: domain.webServer,
      runtime_version: domain.runtimeVersion,
      vhost_config_path: domain.vhostConfigPath,
      is_live: ext.isLive ?? null,
      live_reason: ext.liveReason ?? null,
      php_runtime: ext.phpRuntime ?? domain.runtimeVersion ?? null,
    };
  });
  const sitesTotal = serializedDomains.length;
  const knownLiveFlags = serializedDomains.filter((d) => typeof d.is_live === "boolean");
  const sitesLive =
    knownLiveFlags.length > 0
      ? knownLiveFlags.filter((d) => d.is_live === true).length
      : sitesTotal;
  const phpSiteCounts: Record<string, number> = {};
  for (const d of serializedDomains) {
    const rt = typeof d.php_runtime === "string" ? d.php_runtime.trim() : "";
    if (!rt) continue;
    phpSiteCounts[rt] = (phpSiteCounts[rt] ?? 0) + 1;
  }
  const telemetryServices = asset.latestTelemetry?.activeServicesJson ?? [];
  const mergedServices =
    telemetryServices.length > 0
      ? telemetryServices
      : (health?.serviceStates ?? [])
          .filter((s) => s.state === "active")
          .map((s) => s.name);
  return {
    node_id: asset.node.id,
    hostname: asset.node.hostname,
    agent_version: asset.node.agentVersion,
    last_seen_at: asset.node.lastSeenAt.toISOString(),
    hardware: mergedHw,
    php_runtimes: rawHw?.php_runtimes ?? [],
    php_site_counts: phpSiteCounts,
    domain_count: sitesTotal,
    sites_total: sitesTotal,
    sites_live: sitesLive,
    active_services: mergedServices,
    domains: serializedDomains,
    profile: asset.profile
      ? {
          asset_name: asset.profile.assetName,
          codename: asset.profile.codename,
          organization: asset.profile.organization,
          location: asset.profile.location,
          environment: asset.profile.environment,
          serial_override: asset.profile.serialOverride,
          notes: asset.profile.notes,
          last_exported_at: asset.profile.lastExportedAt
            ? asset.profile.lastExportedAt.toISOString()
            : null,
          updated_at: asset.profile.updatedAt.toISOString(),
        }
      : null,
  };
}
