// Host-to-PRTG uptime resolver & TTL cache.
// Matches each Honjo webhost (node_id, hostname, AssetProfile name/codename, IP addresses)
// to its corresponding PRTG host/uptime sensor so all websites on that webhost inherit the
// authoritative host uptime from PRTG without redundant per-domain PRTG requests.

import { createHash } from "node:crypto";
import {
  extractCoreHostToken,
  normalizePrtgHostToken,
  PRTG_HOST_CATALOG,
  type PrtgCatalogEntry,
} from "./catalog.ts";
import {
  PrtgApiClient,
  sanitizePrtgError,
  type PrtgDeviceRow,
  type PrtgSensorDetails,
  type PrtgSensorRow,
} from "./client.ts";

export type PrtgUptimeStatus = "ok" | "unmapped" | "unconfigured" | "error";

export type PrtgMatchMethod =
  | "override"
  | "catalog_name"
  | "catalog_alias"
  | "catalog_ip"
  | "catalog_device"
  | "prtg_ip"
  | "prtg_name";

export interface PrtgHostUptimeInfo {
  readonly configured: boolean;
  readonly mapped: boolean;
  readonly status: PrtgUptimeStatus;
  readonly prtg_host: string | null;
  readonly sensor_id: number | null;
  readonly sensor_name: string | null;
  readonly sensor_status: string | null;
  readonly uptime_pct: number | null;
  readonly uptime_raw: string | null;
  readonly downtime_pct: number | null;
  readonly downtime_raw: string | null;
  readonly uptime_duration: string | null;
  readonly match_method: PrtgMatchMethod | null;
  readonly fetched_at: string | null;
  readonly error: string | null;
}

export interface PrtgHostCandidate {
  readonly nodeId: string;
  readonly hostname?: string | null;
  readonly assetName?: string | null;
  readonly codename?: string | null;
  readonly ipAddresses?: readonly string[];
}

export interface PrtgHostOverride {
  readonly sensorId: number;
  readonly prtgHost?: string | null;
}

export interface PrtgClientLike {
  getSensorDetails(sensorId: number): Promise<PrtgSensorDetails>;
  listDevices(): Promise<PrtgDeviceRow[]>;
  listDeviceSensors(deviceId: number): Promise<PrtgSensorRow[]>;
}

export interface PrtgUptimeProvider {
  readonly isConfigured: boolean;
  getHostUptimeMap(
    hosts: readonly PrtgHostCandidate[],
    options?: { readonly refresh?: boolean; readonly now?: () => number },
  ): Promise<Map<string, PrtgHostUptimeInfo>>;
}

const DEFAULT_CACHE_TTL_MS = 5 * 60 * 1000;
const MIN_CACHE_TTL_MS = 10_000;
const MAX_CACHE_TTL_MS = 60 * 60 * 1000;

export function makeUnconfiguredPrtgUptime(): PrtgHostUptimeInfo {
  return {
    configured: false,
    mapped: false,
    status: "unconfigured",
    prtg_host: null,
    sensor_id: null,
    sensor_name: null,
    sensor_status: null,
    uptime_pct: null,
    uptime_raw: null,
    downtime_pct: null,
    downtime_raw: null,
    uptime_duration: null,
    match_method: null,
    fetched_at: null,
    error: null,
  };
}

export function makeUnmappedPrtgUptime(fetchedAt: string): PrtgHostUptimeInfo {
  return {
    configured: true,
    mapped: false,
    status: "unmapped",
    prtg_host: null,
    sensor_id: null,
    sensor_name: null,
    sensor_status: null,
    uptime_pct: null,
    uptime_raw: null,
    downtime_pct: null,
    downtime_raw: null,
    uptime_duration: null,
    match_method: null,
    fetched_at: fetchedAt,
    error: null,
  };
}

export function parsePrtgHostMapEnv(
  raw?: string | null,
): Map<string, PrtgHostOverride> {
  const map = new Map<string, PrtgHostOverride>();
  const trimmed = (raw ?? "").trim();
  if (!trimmed) {
    return map;
  }
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return map;
    }
    for (const [key, val] of Object.entries(parsed as Record<string, unknown>)) {
      const normKey = normalizePrtgHostToken(key);
      if (!normKey) continue;
      if (typeof val === "number" && Number.isInteger(val) && val > 0) {
        map.set(normKey, { sensorId: val });
      } else if (typeof val === "string" && /^\d+$/.test(val.trim())) {
        const num = Number.parseInt(val.trim(), 10);
        if (num > 0) map.set(normKey, { sensorId: num });
      } else if (val && typeof val === "object" && !Array.isArray(val)) {
        const rec = val as Record<string, unknown>;
        const sid = Number(rec["sensor_id"] ?? rec["sensorId"]);
        if (Number.isInteger(sid) && sid > 0) {
          const prtgHost =
            typeof rec["prtg_host"] === "string"
              ? rec["prtg_host"].trim()
              : typeof rec["prtgHost"] === "string"
                ? rec["prtgHost"].trim()
                : null;
          map.set(normKey, { sensorId: sid, prtgHost });
        }
      }
    }
  } catch {
    // Fail-soft on malformed JSON env override so Hub startup/requests never crash.
  }
  return map;
}

function collectCandidateNames(host: PrtgHostCandidate): {
  readonly normalized: string[];
  readonly cores: string[];
  readonly ips: Set<string>;
} {
  const rawNames = [host.nodeId, host.hostname, host.assetName, host.codename].filter(
    (v): v is string => typeof v === "string" && v.trim().length > 0,
  );
  const normSet = new Set<string>();
  const coreSet = new Set<string>();
  for (const raw of rawNames) {
    const norm = normalizePrtgHostToken(raw);
    if (norm) normSet.add(norm);
    const core = extractCoreHostToken(raw);
    if (core && core.length >= 3) coreSet.add(core);
  }
  const ips = new Set<string>();
  for (const ip of host.ipAddresses ?? []) {
    const clean = ip.trim();
    if (clean) ips.add(clean);
  }
  return {
    normalized: [...normSet],
    cores: [...coreSet],
    ips,
  };
}

export interface MatchedPrtgTarget {
  readonly sensorId: number | null;
  readonly deviceId: number | null;
  readonly prtgHost: string;
  readonly matchMethod: PrtgMatchMethod;
}

export function matchHostInCatalog(
  host: PrtgHostCandidate,
  overrides: ReadonlyMap<string, PrtgHostOverride>,
  catalog: readonly PrtgCatalogEntry[] = PRTG_HOST_CATALOG,
): MatchedPrtgTarget | null {
  const { normalized, cores, ips } = collectCandidateNames(host);

  // 1. Explicit operator overrides (HONJO_PRTG_HOST_MAP)
  for (const token of normalized) {
    const ov = overrides.get(token);
    if (ov) {
      return {
        sensorId: ov.sensorId,
        deviceId: null,
        prtgHost: ov.prtgHost || host.hostname || host.nodeId,
        matchMethod: "override",
      };
    }
  }
  for (const core of cores) {
    const ov = overrides.get(core);
    if (ov) {
      return {
        sensorId: ov.sensorId,
        deviceId: null,
        prtgHost: ov.prtgHost || host.hostname || host.nodeId,
        matchMethod: "override",
      };
    }
  }

  // 2. Built-in catalog exact key/name match
  for (const entry of catalog) {
    const entryKeys = [
      normalizePrtgHostToken(entry.key),
      normalizePrtgHostToken(entry.name),
    ].filter(Boolean);
    if (normalized.some((t) => entryKeys.includes(t))) {
      return {
        sensorId: entry.uptimeSensorId,
        deviceId: entry.deviceId,
        prtgHost: entry.name,
        matchMethod: entry.uptimeSensorId ? "catalog_name" : "catalog_device",
      };
    }
  }

  // 3. Built-in catalog alias & core token match
  for (const entry of catalog) {
    const aliasTokens = entry.aliases.map(normalizePrtgHostToken).filter(Boolean);
    const entryCore = extractCoreHostToken(entry.key);
    const aliasMatch = normalized.some((t) => aliasTokens.includes(t));
    const coreMatch =
      entryCore.length >= 3 &&
      (cores.includes(entryCore) || normalized.includes(entryCore));
    if (aliasMatch || coreMatch) {
      return {
        sensorId: entry.uptimeSensorId,
        deviceId: entry.deviceId,
        prtgHost: entry.name,
        matchMethod: entry.uptimeSensorId ? "catalog_alias" : "catalog_device",
      };
    }
  }

  // 4. Built-in catalog IP match
  if (ips.size > 0) {
    for (const entry of catalog) {
      if (entry.ips.some((ip) => ips.has(ip))) {
        return {
          sensorId: entry.uptimeSensorId,
          deviceId: entry.deviceId,
          prtgHost: entry.name,
          matchMethod: entry.uptimeSensorId ? "catalog_ip" : "catalog_device",
        };
      }
    }
  }

  return null;
}

export function matchHostInPrtgDevices(
  host: PrtgHostCandidate,
  devices: readonly PrtgDeviceRow[],
): MatchedPrtgTarget | null {
  const { normalized, cores, ips } = collectCandidateNames(host);

  // 1. Match by host IP address reported in telemetry hardware_info.ip_addresses
  if (ips.size > 0) {
    const byIp = devices.find((d) => d.host && ips.has(d.host.trim()));
    if (byIp) {
      return {
        sensorId: null,
        deviceId: byIp.objid,
        prtgHost: byIp.device || byIp.host,
        matchMethod: "prtg_ip",
      };
    }
  }

  // 2. Match by normalized device name / host string
  for (const dev of devices) {
    const devNorm = normalizePrtgHostToken(dev.device);
    const hostNorm = normalizePrtgHostToken(dev.host);
    if (
      (devNorm && normalized.includes(devNorm)) ||
      (hostNorm && normalized.includes(hostNorm))
    ) {
      return {
        sensorId: null,
        deviceId: dev.objid,
        prtgHost: dev.device || dev.host,
        matchMethod: "prtg_name",
      };
    }
  }

  // 3. Match by core token (e.g. "fit" <-> "Webhost-FIT") when >= 3 chars
  for (const dev of devices) {
    const devCore = extractCoreHostToken(dev.device);
    if (devCore.length >= 3 && cores.includes(devCore)) {
      return {
        sensorId: null,
        deviceId: dev.objid,
        prtgHost: dev.device || dev.host,
        matchMethod: "prtg_name",
      };
    }
  }

  return null;
}

export function selectPreferredUptimeSensor(
  sensors: readonly PrtgSensorRow[],
): PrtgSensorRow | null {
  if (sensors.length === 0) return null;
  const snmpUptime = sensors.find(
    (s) =>
      /snmp.*uptime/i.test(s.type) ||
      /snmp.*uptime/i.test(s.sensor) ||
      /system\s*uptime/i.test(s.sensor),
  );
  if (snmpUptime) return snmpUptime;

  const anyUptime = sensors.find(
    (s) => /\buptime\b/i.test(s.sensor) || /\buptime\b/i.test(s.type),
  );
  if (anyUptime) return anyUptime;

  const ping = sensors.find(
    (s) => /^ping$/i.test(s.type) || /^ping\b/i.test(s.sensor),
  );
  return ping ?? null;
}

export class PrtgUptimeService implements PrtgUptimeProvider {
  private readonly client: PrtgClientLike | null;
  private readonly overrides: ReadonlyMap<string, PrtgHostOverride>;
  private readonly catalog: readonly PrtgCatalogEntry[];
  private readonly cacheTtlMs: number;
  private readonly hostCache = new Map<
    string,
    { readonly expiresAt: number; readonly value: PrtgHostUptimeInfo }
  >();
  private deviceListCache: {
    readonly expiresAt: number;
    readonly devices: readonly PrtgDeviceRow[];
  } | null = null;

  public constructor(opts: {
    readonly client: PrtgClientLike | null;
    readonly overrides?: ReadonlyMap<string, PrtgHostOverride>;
    readonly catalog?: readonly PrtgCatalogEntry[];
    readonly cacheTtlMs?: number;
  }) {
    this.client = opts.client;
    this.overrides = opts.overrides ?? new Map();
    this.catalog = opts.catalog ?? PRTG_HOST_CATALOG;
    const ttl = opts.cacheTtlMs ?? DEFAULT_CACHE_TTL_MS;
    this.cacheTtlMs = Math.max(MIN_CACHE_TTL_MS, Math.min(MAX_CACHE_TTL_MS, ttl));
  }

  public get isConfigured(): boolean {
    return this.client !== null;
  }

  public resetCache(): void {
    this.hostCache.clear();
    this.deviceListCache = null;
  }

  private async getPrtgDevices(nowMs: number, refresh: boolean): Promise<readonly PrtgDeviceRow[]> {
    if (!this.client) return [];
    if (!refresh && this.deviceListCache && this.deviceListCache.expiresAt > nowMs) {
      return this.deviceListCache.devices;
    }
    try {
      const devices = await this.client.listDevices();
      this.deviceListCache = {
        expiresAt: nowMs + this.cacheTtlMs,
        devices,
      };
      return devices;
    } catch {
      return this.deviceListCache?.devices ?? [];
    }
  }

  private async resolveSingleHost(
    host: PrtgHostCandidate,
    nowMs: number,
    refresh: boolean,
  ): Promise<PrtgHostUptimeInfo> {
    if (!this.client) {
      return makeUnconfiguredPrtgUptime();
    }
    const fetchedAt = new Date(nowMs).toISOString();
    let target = matchHostInCatalog(host, this.overrides, this.catalog);

    if (!target) {
      const devices = await this.getPrtgDevices(nowMs, refresh);
      target = matchHostInPrtgDevices(host, devices);
    }

    if (!target) {
      return makeUnmappedPrtgUptime(fetchedAt);
    }

    let sensorId = target.sensorId;
    let sensorNameHint: string | null = null;

    if (!sensorId && target.deviceId) {
      try {
        const sensors = await this.client.listDeviceSensors(target.deviceId);
        const preferred = selectPreferredUptimeSensor(sensors);
        if (preferred) {
          sensorId = preferred.objid;
          sensorNameHint = preferred.sensor || null;
        }
      } catch (err) {
        return {
          configured: true,
          mapped: true,
          status: "error",
          prtg_host: target.prtgHost,
          sensor_id: null,
          sensor_name: null,
          sensor_status: null,
          uptime_pct: null,
          uptime_raw: null,
          downtime_pct: null,
          downtime_raw: null,
          uptime_duration: null,
          match_method: target.matchMethod,
          fetched_at: fetchedAt,
          error: sanitizePrtgError(err),
        };
      }
    }

    if (!sensorId) {
      return makeUnmappedPrtgUptime(fetchedAt);
    }

    try {
      const details = await this.client.getSensorDetails(sensorId);
      const prtgHost = details.parentDeviceName || target.prtgHost;
      if (details.uptimePct === null) {
        return {
          configured: true,
          mapped: true,
          status: "error",
          prtg_host: prtgHost,
          sensor_id: sensorId,
          sensor_name: details.name ?? sensorNameHint,
          sensor_status: details.statusText,
          uptime_pct: null,
          uptime_raw: details.uptimeRaw,
          downtime_pct: details.downtimePct,
          downtime_raw: details.downtimeRaw,
          uptime_duration: details.lastValue,
          match_method: target.matchMethod,
          fetched_at: fetchedAt,
          error: "PRTG sensor did not report a numeric uptime percentage",
        };
      }
      return {
        configured: true,
        mapped: true,
        status: "ok",
        prtg_host: prtgHost,
        sensor_id: sensorId,
        sensor_name: details.name ?? sensorNameHint,
        sensor_status: details.statusText,
        uptime_pct: details.uptimePct,
        uptime_raw: details.uptimeRaw,
        downtime_pct: details.downtimePct,
        downtime_raw: details.downtimeRaw,
        uptime_duration: details.lastValue,
        match_method: target.matchMethod,
        fetched_at: fetchedAt,
        error: null,
      };
    } catch (err) {
      return {
        configured: true,
        mapped: true,
        status: "error",
        prtg_host: target.prtgHost,
        sensor_id: sensorId,
        sensor_name: sensorNameHint,
        sensor_status: null,
        uptime_pct: null,
        uptime_raw: null,
        downtime_pct: null,
        downtime_raw: null,
        uptime_duration: null,
        match_method: target.matchMethod,
        fetched_at: fetchedAt,
        error: sanitizePrtgError(err),
      };
    }
  }

  public async getHostUptimeMap(
    hosts: readonly PrtgHostCandidate[],
    options?: { readonly refresh?: boolean; readonly now?: () => number },
  ): Promise<Map<string, PrtgHostUptimeInfo>> {
    const result = new Map<string, PrtgHostUptimeInfo>();
    const uniqueHosts = new Map<string, PrtgHostCandidate>();
    for (const h of hosts) {
      if (!uniqueHosts.has(h.nodeId)) {
        uniqueHosts.set(h.nodeId, h);
      }
    }

    if (!this.client) {
      for (const nodeId of uniqueHosts.keys()) {
        result.set(nodeId, makeUnconfiguredPrtgUptime());
      }
      return result;
    }

    const nowMs = (options?.now ?? Date.now)();
    const refresh = Boolean(options?.refresh);
    const toFetch: PrtgHostCandidate[] = [];

    for (const [nodeId, candidate] of uniqueHosts) {
      if (!refresh) {
        const cached = this.hostCache.get(nodeId);
        if (cached && cached.expiresAt > nowMs) {
          result.set(nodeId, cached.value);
          continue;
        }
      }
      toFetch.push(candidate);
    }

    if (toFetch.length > 0) {
      const settled = await Promise.all(
        toFetch.map(async (candidate) => ({
          nodeId: candidate.nodeId,
          info: await this.resolveSingleHost(candidate, nowMs, refresh),
        })),
      );
      for (const item of settled) {
        this.hostCache.set(item.nodeId, {
          expiresAt: nowMs + this.cacheTtlMs,
          value: item.info,
        });
        result.set(item.nodeId, item.info);
      }
    }

    return result;
  }
}

let cachedEnvService: { readonly signature: string; readonly service: PrtgUptimeService } | null = null;

export function getDefaultPrtgUptimeService(): PrtgUptimeService {
  const baseUrl = (process.env["HONJO_PRTG_BASE_URL"] ?? process.env["PRTG_BASE_URL"] ?? "").trim();
  const username = (process.env["HONJO_PRTG_USERNAME"] ?? process.env["PRTG_USERNAME"] ?? "").trim();
  const passhash = (process.env["HONJO_PRTG_PASSHASH"] ?? process.env["PRTG_PASSHASH"] ?? "").trim();
  const tlsInsecureRaw = (process.env["HONJO_PRTG_TLS_INSECURE"] ?? "").trim().toLowerCase();
  const tlsInsecure = tlsInsecureRaw === "true" || tlsInsecureRaw === "1";
  const cacheTtlRaw = Number.parseInt(process.env["HONJO_PRTG_CACHE_TTL_MS"] ?? "", 10);
  const cacheTtlMs = Number.isFinite(cacheTtlRaw) ? cacheTtlRaw : DEFAULT_CACHE_TTL_MS;
  const hostMapRaw = (process.env["HONJO_PRTG_HOST_MAP"] ?? "").trim();

  const passhashHash = passhash
    ? createHash("sha256").update(passhash).digest("hex")
    : "";
  const signature = `${baseUrl}|${username}|${passhashHash}|${tlsInsecure}|${cacheTtlMs}|${hostMapRaw}`;
  if (cachedEnvService && cachedEnvService.signature === signature) {
    return cachedEnvService.service;
  }

  let client: PrtgApiClient | null = null;
  if (baseUrl && username && passhash) {
    try {
      client = new PrtgApiClient({
        baseUrl,
        username,
        passhash,
        tlsInsecure,
      });
    } catch {
      client = null;
    }
  }

  const service = new PrtgUptimeService({
    client,
    overrides: parsePrtgHostMapEnv(hostMapRaw),
    cacheTtlMs,
  });
  cachedEnvService = { signature, service };
  return service;
}

export function resetDefaultPrtgUptimeService(): void {
  cachedEnvService?.service.resetCache();
  cachedEnvService = null;
}
