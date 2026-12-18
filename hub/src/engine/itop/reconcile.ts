import type {
  AssetNodeRecord,
  AssetProfilePatch,
  ItopBaselineRowRecord,
  ItopBaselineSnapshot,
} from "../../db/repository.ts";
import type { ItopExportType } from "./exporter.ts";

export type ReconciliationStatus = "SYNCED" | "DRIFT" | "NEW" | "ORPHAN";

export interface FieldDiff {
  readonly field: string;
  readonly baseline_value: string;
  readonly live_value: string;
}

export interface ReconciledItem {
  readonly status: ReconciliationStatus;
  readonly node_id: string | null;
  readonly name: string;
  readonly serial_number: string | null;
  readonly hostname: string | null;
  readonly management_ip: string | null;
  readonly diffs: readonly FieldDiff[];
  readonly baseline_row: Record<string, string> | null;
  readonly live_raw: Record<string, string> | null;
  readonly service_name: string | null;
  readonly domain_name: string | null;
  readonly node: AssetNodeRecord | null;
}

export interface ReconciliationResult {
  readonly items: readonly ReconciledItem[];
  readonly summary: {
    readonly synced: number;
    readonly drift: number;
    readonly new: number;
    readonly orphan: number;
  };
}

export interface AutofillPatch {
  readonly node_id: string;
  readonly patch: AssetProfilePatch;
  readonly fields: readonly string[];
}

const GENERIC_SERIALS = new Set([
  "",
  "to be filled by o.e.m.",
  "to be filled by o.e.m",
  "to be filled by oem",
  "default string",
  "default",
  "none",
  "n/a",
  "na",
  "unknown",
  "not specified",
  "not available",
  "system serial number",
  "system serial",
  "chassis serial number",
  "base board serial number",
  "oem",
  "0",
  "00000000",
  "123456789",
  "xxxxxxxx",
]);

export function isGenericSerial(value: string | null | undefined): boolean {
  if (!value) {
    return true;
  }
  const normalized = value.trim().toLowerCase();
  if (GENERIC_SERIALS.has(normalized)) {
    return true;
  }
  if (/^[0\s-]+$/.test(normalized)) {
    return true;
  }
  if (/^x+$/.test(normalized)) {
    return true;
  }
  return false;
}

function normalizeSerial(value: string | null | undefined): string | null {
  if (!value || isGenericSerial(value)) {
    return null;
  }
  return value.trim().toLowerCase();
}

function normalizeHost(value: string | null | undefined): string {
  return (value ?? "").trim().toLowerCase();
}

function normalizeIp(value: string | null | undefined): string {
  return (value ?? "").trim().toLowerCase();
}

function firstNonEmpty(values: readonly (string | null | undefined)[]): string | null {
  for (const value of values) {
    const trimmed = (value ?? "").trim();
    if (trimmed.length > 0) {
      return trimmed;
    }
  }
  return null;
}

interface LiveItem {
  readonly id: string;
  readonly node: AssetNodeRecord;
  readonly serials: readonly string[];
  readonly hostnames: readonly string[];
  readonly ips: readonly string[];
  readonly raw: Record<string, string>;
  readonly serviceName: string | null;
  readonly domainName: string | null;
}

export function assetDisplayName(asset: AssetNodeRecord): string {
  return asset.profile?.assetName?.trim() || asset.node.hostname || asset.node.id;
}

export function assetSerial(asset: AssetNodeRecord): string {
  const override = asset.profile?.serialOverride?.trim();
  if (override && !isGenericSerial(override)) {
    return override;
  }
  const hardwareSerial = asset.latestTelemetry?.hardwareInfoJson?.serial_number?.trim();
  if (hardwareSerial && !isGenericSerial(hardwareSerial)) {
    return hardwareSerial;
  }
  return "";
}

export function liveServerRaw(asset: AssetNodeRecord): Record<string, string> {
  const hardware = asset.latestTelemetry?.hardwareInfoJson;
  const cpu = hardware?.cpu_cores;
  const ram = hardware?.ram_total_mb;
  return {
    name: assetDisplayName(asset),
    codename: asset.profile?.codename ?? "",
    "org_id->name": asset.profile?.organization ?? "",
    "brand_id->name": hardware?.brand ?? "",
    "model_id->name": hardware?.model ?? "",
    serialnumber: assetSerial(asset),
    "osfamily_id->name": asset.node.osDistro ?? "",
    cpu: cpu === null || cpu === undefined ? "" : `${cpu}`,
    ram: ram === null || ram === undefined ? "" : `${ram} MB`,
    managementip: hardware?.ip_addresses[0] ?? "",
    "location_id->name": asset.profile?.location ?? "",
    status: asset.profile?.environment ?? "production",
    environment: asset.profile?.environment ?? "",
    notes: asset.profile?.notes ?? "",
    php_runtimes: (hardware?.php_runtimes ?? []).join("; "),
    domain_count: String(asset.domains.length),
  };
}

export function liveServiceRaw(asset: AssetNodeRecord, service: string): Record<string, string> {
  return {
    name: `${assetDisplayName(asset)}:${service}`,
    server_name: assetDisplayName(asset),
    "org_id->name": asset.profile?.organization ?? "",
    service_type: service,
    status: asset.profile?.environment ?? "production",
  };
}

export function liveDomainRaw(
  asset: AssetNodeRecord,
  domain: AssetNodeRecord["domains"][number],
): Record<string, string> {
  return {
    name: domain.domain,
    server_name: assetDisplayName(asset),
    "org_id->name": asset.profile?.organization ?? "",
    docroot: domain.docroot,
    web_server: domain.webServer,
    runtime_version: domain.runtimeVersion ?? "",
    vhost_config_path: domain.vhostConfigPath,
    status: asset.profile?.environment ?? "production",
  };
}

function buildLiveItems(
  type: ItopExportType,
  assets: readonly AssetNodeRecord[],
): LiveItem[] {
  const items: LiveItem[] = [];
  for (const asset of assets) {
    const serials = [
      normalizeSerial(asset.profile?.serialOverride),
      normalizeSerial(asset.latestTelemetry?.hardwareInfoJson?.serial_number),
    ].filter((value): value is string => value !== null);
    const ips = (asset.latestTelemetry?.hardwareInfoJson?.ip_addresses ?? [])
      .map((ip) => normalizeIp(ip))
      .filter((ip) => ip.length > 0);
    const baseHosts = [
      normalizeHost(assetDisplayName(asset)),
      normalizeHost(asset.node.hostname),
      normalizeHost(asset.node.id),
      normalizeHost(asset.profile?.codename),
    ].filter((value) => value.length > 0);

    if (type === "servers") {
      items.push({
        id: `server:${asset.node.id}`,
        node: asset,
        serials,
        hostnames: baseHosts,
        ips,
        raw: liveServerRaw(asset),
        serviceName: null,
        domainName: null,
      });
      continue;
    }

    if (type === "services") {
      for (const service of asset.latestTelemetry?.activeServicesJson ?? []) {
        items.push({
          id: `service:${asset.node.id}:${service}`,
          node: asset,
          serials,
          hostnames: [
            ...baseHosts,
            normalizeHost(`${assetDisplayName(asset)}:${service}`),
            normalizeHost(service),
          ].filter((value) => value.length > 0),
          ips,
          raw: liveServiceRaw(asset, service),
          serviceName: service,
          domainName: null,
        });
      }
      continue;
    }

    for (const domain of asset.domains) {
      items.push({
        id: `domain:${asset.node.id}:${domain.domain}`,
        node: asset,
        serials,
        hostnames: [...baseHosts, normalizeHost(domain.domain)].filter(
          (value) => value.length > 0,
        ),
        ips,
        raw: liveDomainRaw(asset, domain),
        serviceName: null,
        domainName: domain.domain,
      });
    }
  }
  return items;
}

function baselineRowHostnames(row: ItopBaselineRowRecord): string[] {
  const raw = row.rawRowJson;
  return [
    row.hostname,
    raw["hostname"],
    raw["server_name"],
    raw["asset_name"],
    raw["name"],
    raw["codename"],
  ]
    .map((value) => normalizeHost(value))
    .filter((value) => value.length > 0);
}

function baselineRowSerials(row: ItopBaselineRowRecord): string[] {
  const raw = row.rawRowJson;
  return [
    row.serialNumber,
    raw["serialnumber"],
    raw["serial_number"],
    raw["serial"],
  ]
    .map((value) => normalizeSerial(value))
    .filter((value): value is string => value !== null);
}

function baselineRowIps(row: ItopBaselineRowRecord): string[] {
  const raw = row.rawRowJson;
  return [row.managementIp, raw["managementip"], raw["management_ip"], raw["ip"]]
    .map((value) => normalizeIp(value))
    .filter((value) => value.length > 0);
}

function findLiveMatch(
  row: ItopBaselineRowRecord,
  liveItems: readonly LiveItem[],
  used: Set<number>,
): number {
  const serials = new Set(baselineRowSerials(row));
  if (serials.size > 0) {
    for (let i = 0; i < liveItems.length; i += 1) {
      if (used.has(i)) {
        continue;
      }
      const item = liveItems[i] as LiveItem;
      if (item.serials.some((serial) => serials.has(serial))) {
        return i;
      }
    }
  }

  const hostnames = new Set(baselineRowHostnames(row));
  if (hostnames.size > 0) {
    for (let i = 0; i < liveItems.length; i += 1) {
      if (used.has(i)) {
        continue;
      }
      const item = liveItems[i] as LiveItem;
      if (item.hostnames.some((host) => hostnames.has(host))) {
        return i;
      }
    }
  }

  const ips = new Set(baselineRowIps(row));
  if (ips.size > 0) {
    for (let i = 0; i < liveItems.length; i += 1) {
      if (used.has(i)) {
        continue;
      }
      const item = liveItems[i] as LiveItem;
      if (item.ips.some((ip) => ips.has(ip))) {
        return i;
      }
    }
  }

  return -1;
}

function normalizeComparable(field: string, value: string): string {
  const trimmed = value.trim();
  const lowerField = field.toLowerCase();
  if (lowerField === "cpu") {
    const match = /^(\d+)(?:\s*(?:cores?|vcpu))?$/i.exec(trimmed);
    return match?.[1] ?? trimmed;
  }
  if (lowerField === "ram") {
    const match = /^(\d+(?:\.\d+)?)\s*(gb|mb)?$/i.exec(trimmed);
    if (match?.[1]) {
      const amount = Number.parseFloat(match[1]);
      const unit = (match[2] ?? "mb").toLowerCase();
      const mb = unit === "gb" ? amount * 1024 : amount;
      return String(Math.round(mb));
    }
    return trimmed;
  }
  return trimmed;
}

function computeDiffs(
  headers: readonly string[],
  baselineRow: Record<string, string>,
  liveRaw: Record<string, string>,
): FieldDiff[] {
  const diffs: FieldDiff[] = [];
  for (const header of headers) {
    if (!(header in liveRaw)) {
      continue;
    }
    const baselineValue = baselineRow[header] ?? "";
    const liveValue = liveRaw[header] ?? "";
    if (
      normalizeComparable(header, baselineValue) !==
      normalizeComparable(header, liveValue)
    ) {
      diffs.push({
        field: header,
        baseline_value: baselineValue,
        live_value: liveValue,
      });
    }
  }
  return diffs;
}

function itemName(
  type: ItopExportType,
  liveRaw: Record<string, string> | null,
  baselineRow: Record<string, string> | null,
): string {
  const raw = liveRaw ?? baselineRow ?? {};
  if (type === "servers") {
    return firstNonEmpty([raw["name"], raw["hostname"], raw["asset_name"]]) ?? "";
  }
  return firstNonEmpty([raw["name"], raw["server_name"], raw["hostname"]]) ?? "";
}

export function reconcileAssets(
  type: ItopExportType,
  assets: readonly AssetNodeRecord[],
  baseline: ItopBaselineSnapshot,
): ReconciliationResult {
  const liveItems = buildLiveItems(type, assets);
  const used = new Set<number>();
  const items: ReconciledItem[] = [];
  const headers = baseline.import.headersJson;

  for (const row of baseline.rows) {
    const matchIndex = findLiveMatch(row, liveItems, used);
    if (matchIndex === -1) {
      items.push({
        status: "ORPHAN",
        node_id: null,
        name: itemName(type, null, row.rawRowJson),
        serial_number: firstNonEmpty([
          row.serialNumber,
          row.rawRowJson["serialnumber"],
          row.rawRowJson["serial_number"],
        ]),
        hostname: firstNonEmpty([
          row.hostname,
          row.rawRowJson["server_name"],
          row.rawRowJson["hostname"],
          row.rawRowJson["name"],
        ]),
        management_ip: firstNonEmpty([
          row.managementIp,
          row.rawRowJson["managementip"],
        ]),
        diffs: [],
        baseline_row: row.rawRowJson,
        live_raw: null,
        service_name: null,
        domain_name: null,
        node: null,
      });
      continue;
    }

    used.add(matchIndex);
    const live = liveItems[matchIndex] as LiveItem;
    const diffs = computeDiffs(headers, row.rawRowJson, live.raw);
    items.push({
      status: diffs.length === 0 ? "SYNCED" : "DRIFT",
      node_id: live.node.node.id,
      name: itemName(type, live.raw, row.rawRowJson),
      serial_number: firstNonEmpty([
        live.raw["serialnumber"],
        row.serialNumber,
        row.rawRowJson["serialnumber"],
      ]),
      hostname: firstNonEmpty([
        live.raw["name"],
        live.raw["server_name"],
        row.hostname,
        row.rawRowJson["server_name"],
      ]),
      management_ip: firstNonEmpty([
        live.raw["managementip"],
        row.managementIp,
        row.rawRowJson["managementip"],
      ]),
      diffs,
      baseline_row: row.rawRowJson,
      live_raw: live.raw,
      service_name: live.serviceName,
      domain_name: live.domainName,
      node: live.node,
    });
  }

  for (let i = 0; i < liveItems.length; i += 1) {
    if (used.has(i)) {
      continue;
    }
    const live = liveItems[i] as LiveItem;
    items.push({
      status: "NEW",
      node_id: live.node.node.id,
      name: itemName(type, live.raw, null),
      serial_number: firstNonEmpty([live.raw["serialnumber"]]),
      hostname: firstNonEmpty([live.raw["name"], live.raw["server_name"]]),
      management_ip: firstNonEmpty([live.raw["managementip"]]),
      diffs: [],
      baseline_row: null,
      live_raw: live.raw,
      service_name: live.serviceName,
      domain_name: live.domainName,
      node: live.node,
    });
  }

  const summary = {
    synced: items.filter((item) => item.status === "SYNCED").length,
    drift: items.filter((item) => item.status === "DRIFT").length,
    new: items.filter((item) => item.status === "NEW").length,
    orphan: items.filter((item) => item.status === "ORPHAN").length,
  };

  return { items, summary };
}

function metadataFromBaseline(
  type: ItopExportType,
  row: Record<string, string>,
): Partial<AssetProfilePatch> {
  const assetNameSource =
    type === "servers"
      ? firstNonEmpty([row["name"], row["asset_name"]])
      : firstNonEmpty([row["asset_name"]]);
  const patch: {
    assetName?: string;
    codename?: string;
    organization?: string;
    location?: string;
    environment?: string;
  } = {};
  if (assetNameSource) {
    patch.assetName = assetNameSource;
  }
  const codename = firstNonEmpty([row["codename"]]);
  if (codename) {
    patch.codename = codename;
  }
  const organization = firstNonEmpty([row["org_id->name"], row["organization"]]);
  if (organization) {
    patch.organization = organization;
  }
  const location = firstNonEmpty([row["location_id->name"], row["location"]]);
  if (location) {
    patch.location = location;
  }
  const environment = firstNonEmpty([row["environment"]]);
  if (environment) {
    patch.environment = environment;
  }
  return patch;
}

export function computeAutofillPatches(
  type: ItopExportType,
  result: ReconciliationResult,
): AutofillPatch[] {
  const byNode = new Map<string, { patch: Record<string, string>; fields: string[] }>();

  for (const item of result.items) {
    if (!item.node || !item.baseline_row) {
      continue;
    }
    if (item.status !== "SYNCED" && item.status !== "DRIFT") {
      continue;
    }
    const profile = item.node.profile;
    const candidate = metadataFromBaseline(type, item.baseline_row);
    const entry =
      byNode.get(item.node.node.id) ?? { patch: {}, fields: [] };
    const current: Record<string, string | null | undefined> = {
      assetName: profile?.assetName,
      codename: profile?.codename,
      organization: profile?.organization,
      location: profile?.location,
      environment: profile?.environment,
    };
    for (const key of [
      "assetName",
      "codename",
      "organization",
      "location",
      "environment",
    ] as const) {
      const baselineValue = candidate[key];
      if (!baselineValue) {
        continue;
      }
      const existing = (current[key] ?? "").trim();
      if (existing.length > 0) {
        continue;
      }
      if (entry.patch[key] === undefined) {
        entry.patch[key] = baselineValue;
        entry.fields.push(key);
      }
    }
    byNode.set(item.node.node.id, entry);
  }

  const patches: AutofillPatch[] = [];
  for (const [nodeId, entry] of byNode) {
    if (entry.fields.length === 0) {
      continue;
    }
    patches.push({
      node_id: nodeId,
      patch: entry.patch as AssetProfilePatch,
      fields: entry.fields,
    });
  }
  return patches;
}
