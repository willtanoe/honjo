// Per-domain PRTG sensor resolver for PROBE_DC.
// Joins devices + HTTP sensors via `${group}::${device}` and normalizes target URLs to hostnames.
// Never falls back to parent webhost SNMP System Uptime sensors.

import {
  parsePrtgPercentage,
  parsePrtgResponseMs,
  PrtgApiClient,
  sanitizePrtgError,
  type PrtgDeviceRow,
  type PrtgProbeSensorRow,
} from "./client.ts";

export type PrtgDomainState =
  | "up"
  | "warning"
  | "down"
  | "paused"
  | "unmonitored"
  | "unconfigured"
  | "error";

export interface PrtgDomainUptimeInfo {
  readonly source: "prtg-domain";
  readonly configured: boolean;
  readonly monitored: boolean;
  readonly state: PrtgDomainState;
  readonly status_text: string | null;
  readonly status_raw: number | null;
  readonly sensor_id: number | null;
  readonly sensor_name: string | null;
  readonly sensor_type: string | null;
  readonly group: string | null;
  readonly device: string | null;
  readonly uptime_pct: number | null;
  readonly uptime_raw: string | null;
  readonly downtime_pct: number | null;
  readonly downtime_raw: string | null;
  readonly response_ms: number | null;
  readonly lastvalue_raw: string | null;
  readonly last_check: string | null;
  readonly last_check_iso: string | null;
  readonly fetched_at: string | null;
  readonly error: string | null;
}

export interface PrtgProbeClientLike {
  listProbeDevices(probe?: string): Promise<PrtgDeviceRow[]>;
  listProbeSensors(probe?: string): Promise<PrtgProbeSensorRow[]>;
}

export interface PrtgDomainUptimeProvider {
  readonly isConfigured: boolean;
  getDomainUptimeMap(
    domains: readonly string[],
    options?: { readonly refresh?: boolean; readonly now?: () => number },
  ): Promise<Map<string, PrtgDomainUptimeInfo>>;
}

const DEFAULT_PROBE_NAME = "PROBE_DC";
const DEFAULT_DOMAIN_CACHE_TTL_MS = 60_000;

export function stripPrtgHtml(raw: unknown): string {
  if (typeof raw !== "string") return "";
  return raw
    .replace(/<[^>]*>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/\s+/g, " ")
    .trim();
}

export function parsePrtgLastCheckIso(raw: unknown): string | null {
  const cleaned = stripPrtgHtml(raw);
  if (!cleaned) return null;
  // PRTG netmon.telkomuniversity.ac.id reports timestamps in Asia/Jakarta (GMT+7).
  const dmy = /^(\d{1,2})\/(\d{1,2})\/(\d{4})\s+(\d{1,2})[.:](\d{2})[.:](\d{2})/.exec(cleaned);
  if (dmy) {
    const [, dd, mm, yyyy, hh, min, ss] = dmy;
    const pad2 = (v: string | undefined): string => String(v ?? "0").padStart(2, "0");
    const isoJakarta = `${yyyy}-${pad2(mm)}-${pad2(dd)}T${pad2(hh)}:${pad2(min)}:${pad2(ss)}+07:00`;
    const d = new Date(isoJakarta);
    return Number.isNaN(d.getTime()) ? null : d.toISOString();
  }
  const iso = new Date(cleaned);
  return Number.isNaN(iso.getTime()) ? null : iso.toISOString();
}

export function normalizeDomainTarget(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  let value = raw.trim().toLowerCase();
  if (!value) return null;
  value = value.replace(/^https?:\/\//i, "");
  value = value.split(/[/?#]/, 1)[0] ?? "";
  value = value.replace(/:\d+$/, "");
  value = value.replace(/\.+$/, "").trim();
  if (!value || !value.includes(".") || /\s/.test(value)) {
    return null;
  }
  return value;
}

export function isPrtgHttpSensorType(type: string): boolean {
  const lower = type.trim().toLowerCase();
  return lower === "http transaction" || lower === "http" || lower === "http advanced";
}

function sensorTypePriority(type: string): number {
  const lower = type.trim().toLowerCase();
  if (lower === "http transaction") return 3;
  if (lower === "http advanced") return 2;
  if (lower === "http") return 1;
  return 0;
}

export function mapPrtgDomainState(
  statusRaw: number | null,
  statusText: string | null,
): "up" | "warning" | "down" | "paused" {
  if (statusRaw === 7 || statusRaw === 8 || statusRaw === 9 || statusRaw === 11 || statusRaw === 12) {
    return "paused";
  }
  if (statusRaw === 5 || statusRaw === 13 || statusRaw === 14) {
    return "down";
  }
  if (statusRaw === 4) {
    return "warning";
  }
  if (statusRaw === 3) {
    return "up";
  }
  const lower = (statusText ?? "").trim().toLowerCase();
  if (lower.includes("paused")) return "paused";
  if (lower.includes("down") || lower.includes("unusual")) return "down";
  if (lower.includes("warn")) return "warning";
  return "up";
}

export function makeUnconfiguredDomainUptime(): PrtgDomainUptimeInfo {
  return {
    source: "prtg-domain",
    configured: false,
    monitored: false,
    state: "unconfigured",
    status_text: null,
    status_raw: null,
    sensor_id: null,
    sensor_name: null,
    sensor_type: null,
    group: null,
    device: null,
    uptime_pct: null,
    uptime_raw: null,
    downtime_pct: null,
    downtime_raw: null,
    response_ms: null,
    lastvalue_raw: null,
    last_check: null,
    last_check_iso: null,
    fetched_at: null,
    error: null,
  };
}

export function makeUnmonitoredDomainUptime(fetchedAt: string): PrtgDomainUptimeInfo {
  return {
    source: "prtg-domain",
    configured: true,
    monitored: false,
    state: "unmonitored",
    status_text: null,
    status_raw: null,
    sensor_id: null,
    sensor_name: null,
    sensor_type: null,
    group: null,
    device: null,
    uptime_pct: null,
    uptime_raw: null,
    downtime_pct: null,
    downtime_raw: null,
    response_ms: null,
    lastvalue_raw: null,
    last_check: null,
    last_check_iso: null,
    fetched_at: fetchedAt,
    error: null,
  };
}

function shouldReplaceCandidate(
  existing: PrtgDomainUptimeInfo,
  candidate: PrtgDomainUptimeInfo,
): boolean {
  // 1) Non-paused beats paused
  const existingPaused = existing.status_raw === 7 || existing.state === "paused";
  const candidatePaused = candidate.status_raw === 7 || candidate.state === "paused";
  if (existingPaused !== candidatePaused) {
    return existingPaused && !candidatePaused;
  }
  // 2) HTTP Transaction > HTTP Advanced > HTTP
  const existingTypeScore = sensorTypePriority(existing.sensor_type ?? "");
  const candidateTypeScore = sensorTypePriority(candidate.sensor_type ?? "");
  if (existingTypeScore !== candidateTypeScore) {
    return candidateTypeScore > existingTypeScore;
  }
  // 3) Highest objid wins
  return (candidate.sensor_id ?? 0) > (existing.sensor_id ?? 0);
}

export function buildDomainSensorIndex(
  devices: readonly PrtgDeviceRow[],
  sensors: readonly PrtgProbeSensorRow[],
  fetchedAt: string,
): Map<string, PrtgDomainUptimeInfo> {
  const deviceHostByKey = new Map<string, string>();
  for (const dev of devices) {
    const normalizedHost = normalizeDomainTarget(dev.host);
    if (!normalizedHost) continue;
    const key = `${dev.group.trim().toLowerCase()}::${dev.device.trim().toLowerCase()}`;
    deviceHostByKey.set(key, normalizedHost);
  }

  const index = new Map<string, PrtgDomainUptimeInfo>();
  for (const sensor of sensors) {
    if (!isPrtgHttpSensorType(sensor.type)) {
      continue;
    }
    const relKey = `${sensor.group.trim().toLowerCase()}::${sensor.device.trim().toLowerCase()}`;
    const domain = deviceHostByKey.get(relKey) ?? normalizeDomainTarget(sensor.host);
    if (!domain) {
      continue;
    }
    const state = mapPrtgDomainState(sensor.status_raw, sensor.status);
    const candidate: PrtgDomainUptimeInfo = {
      source: "prtg-domain",
      configured: true,
      monitored: true,
      state,
      status_text: sensor.status || null,
      status_raw: sensor.status_raw,
      sensor_id: sensor.objid,
      sensor_name: sensor.sensor || null,
      sensor_type: sensor.type || null,
      group: sensor.group || null,
      device: sensor.device || null,
      uptime_pct: parsePrtgPercentage(sensor.uptime),
      uptime_raw: sensor.uptime || null,
      downtime_pct: parsePrtgPercentage(sensor.downtime),
      downtime_raw: sensor.downtime || null,
      response_ms: parsePrtgResponseMs(sensor.lastvalue),
      lastvalue_raw: sensor.lastvalue || null,
      last_check: stripPrtgHtml(sensor.lastcheck) || null,
      last_check_iso: parsePrtgLastCheckIso(sensor.lastcheck),
      fetched_at: fetchedAt,
      error: null,
    };
    const existing = index.get(domain);
    if (!existing || shouldReplaceCandidate(existing, candidate)) {
      index.set(domain, candidate);
    }
  }
  return index;
}

export class PrtgDomainUptimeService implements PrtgDomainUptimeProvider {
  public readonly isConfigured: boolean;
  private readonly client: PrtgProbeClientLike | null;
  private readonly probeName: string;
  private readonly cacheTtlMs: number;
  private cachedIndex: Map<string, PrtgDomainUptimeInfo> | null = null;
  private cacheExpiresAt = 0;
  private inFlight: Promise<Map<string, PrtgDomainUptimeInfo>> | null = null;

  public constructor(opts?: {
    readonly client?: PrtgProbeClientLike | null;
    readonly probeName?: string;
    readonly cacheTtlMs?: number;
  }) {
    this.client = opts?.client ?? null;
    this.isConfigured = Boolean(this.client);
    this.probeName = (opts?.probeName ?? DEFAULT_PROBE_NAME).trim() || DEFAULT_PROBE_NAME;
    this.cacheTtlMs = Math.max(5_000, opts?.cacheTtlMs ?? DEFAULT_DOMAIN_CACHE_TTL_MS);
  }

  private async loadIndex(nowMs: number, refresh: boolean): Promise<Map<string, PrtgDomainUptimeInfo>> {
    if (!this.client) {
      return new Map();
    }
    if (!refresh && this.cachedIndex && this.cacheExpiresAt > nowMs) {
      return this.cachedIndex;
    }
    if (this.inFlight) {
      return this.inFlight;
    }
    const fetchedAt = new Date(nowMs).toISOString();
    this.inFlight = (async () => {
      try {
        const [devices, sensors] = await Promise.all([
          this.client!.listProbeDevices(this.probeName),
          this.client!.listProbeSensors(this.probeName),
        ]);
        const idx = buildDomainSensorIndex(devices, sensors, fetchedAt);
        this.cachedIndex = idx;
        this.cacheExpiresAt = nowMs + this.cacheTtlMs;
        return idx;
      } finally {
        this.inFlight = null;
      }
    })();
    return this.inFlight;
  }

  public async getDomainUptimeMap(
    domains: readonly string[],
    options?: { readonly refresh?: boolean; readonly now?: () => number },
  ): Promise<Map<string, PrtgDomainUptimeInfo>> {
    const out = new Map<string, PrtgDomainUptimeInfo>();
    if (!this.client) {
      for (const raw of domains) {
        out.set(raw.trim().toLowerCase(), makeUnconfiguredDomainUptime());
      }
      return out;
    }
    const nowMs = (options?.now ?? Date.now)();
    const fetchedAt = new Date(nowMs).toISOString();
    try {
      const idx = await this.loadIndex(nowMs, Boolean(options?.refresh));
      for (const raw of domains) {
        const key = raw.trim().toLowerCase();
        const found = idx.get(key);
        out.set(key, found ?? makeUnmonitoredDomainUptime(fetchedAt));
      }
    } catch (err) {
      const msg = sanitizePrtgError(err);
      for (const raw of domains) {
        const key = raw.trim().toLowerCase();
        out.set(key, {
          ...makeUnmonitoredDomainUptime(fetchedAt),
          state: "error",
          error: msg,
        });
      }
    }
    return out;
  }
}

let cachedDefaultService: PrtgDomainUptimeService | null = null;
let cachedEnvSignature = "";

export function getDefaultPrtgDomainService(): PrtgDomainUptimeService {
  const baseUrl = (process.env["HONJO_PRTG_BASE_URL"] ?? process.env["PRTG_BASE_URL"] ?? "").trim();
  const username = (process.env["HONJO_PRTG_USERNAME"] ?? process.env["PRTG_USERNAME"] ?? "").trim();
  const passhash = (process.env["HONJO_PRTG_PASSHASH"] ?? process.env["PRTG_PASSHASH"] ?? "").trim();
  const tlsInsecureRaw = (process.env["HONJO_PRTG_TLS_INSECURE"] ?? "").trim().toLowerCase();
  const tlsInsecure = tlsInsecureRaw === "true" || tlsInsecureRaw === "1";
  const probeName = (process.env["HONJO_PRTG_PROBE"] ?? DEFAULT_PROBE_NAME).trim() || DEFAULT_PROBE_NAME;
  const cacheTtlRaw = Number.parseInt(process.env["HONJO_PRTG_DOMAIN_CACHE_TTL_MS"] ?? "", 10);
  const cacheTtlMs = Number.isFinite(cacheTtlRaw) ? cacheTtlRaw : DEFAULT_DOMAIN_CACHE_TTL_MS;

  const sig = `${baseUrl}|${username}|${passhash}|${tlsInsecure}|${probeName}|${cacheTtlMs}`;
  if (cachedDefaultService && cachedEnvSignature === sig) {
    return cachedDefaultService;
  }
  cachedEnvSignature = sig;
  if (!baseUrl || !username || !passhash) {
    cachedDefaultService = new PrtgDomainUptimeService({ client: null, probeName, cacheTtlMs });
    return cachedDefaultService;
  }
  try {
    const client = new PrtgApiClient({
      baseUrl,
      username,
      passhash,
      tlsInsecure,
    });
    cachedDefaultService = new PrtgDomainUptimeService({ client, probeName, cacheTtlMs });
  } catch {
    cachedDefaultService = new PrtgDomainUptimeService({ client: null, probeName, cacheTtlMs });
  }
  return cachedDefaultService;
}
