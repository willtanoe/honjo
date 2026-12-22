// Async PRTG Network Monitor REST API client (reference: prtg-excel-automation/src/prtg_client.py).
// Uses Node built-in http/https with per-client TLS agent so self-signed PRTG certs never weaken global TLS.

import { request as httpRequest } from "node:http";
import { Agent as HttpsAgent, request as httpsRequest } from "node:https";

const RETRYABLE_STATUS_CODES = new Set([429, 500, 502, 503, 504]);
const DEFAULT_TIMEOUT_MS = 15_000;
const DEFAULT_MAX_RETRIES = 3;
const DEFAULT_MAX_CONCURRENCY = 5;
const MAX_PRTG_BODY_BYTES = 8 * 1024 * 1024;

export interface PrtgClientConfig {
  readonly baseUrl: string;
  readonly username: string;
  readonly passhash: string;
  readonly tlsInsecure?: boolean;
  readonly timeoutMs?: number;
  readonly maxRetries?: number;
  readonly retryBaseDelayMs?: number;
  readonly maxConcurrency?: number;
  readonly requestFn?: PrtgHttpGetFn;
}

export interface PrtgHttpResponse {
  readonly statusCode: number;
  readonly statusMessage?: string;
  readonly body: string;
}

export type PrtgHttpGetFn = (
  url: string,
  opts: { readonly timeoutMs: number; readonly tlsInsecure: boolean },
) => Promise<PrtgHttpResponse>;

export interface PrtgSensorDetails {
  readonly sensorId: number;
  readonly name: string | null;
  readonly parentDeviceName: string | null;
  readonly statusText: string | null;
  readonly uptimeRaw: string | null;
  readonly uptimePct: number | null;
  readonly downtimeRaw: string | null;
  readonly downtimePct: number | null;
  readonly lastValue: string | null;
  readonly uptimeTime: string | null;
  readonly downtimeTime: string | null;
}

export interface PrtgDeviceRow {
  readonly objid: number;
  readonly device: string;
  readonly host: string;
  readonly group: string;
}

export interface PrtgProbeSensorRow {
  readonly objid: number;
  readonly sensor: string;
  readonly type: string;
  readonly status: string;
  readonly status_raw: number | null;
  readonly uptime: string;
  readonly downtime: string;
  readonly lastvalue: string;
  readonly group: string;
  readonly device: string;
  readonly host: string;
  readonly lastcheck: string;
}

export function parsePrtgResponseMs(raw: unknown): number | null {
  if (typeof raw === "number") {
    return Number.isFinite(raw) && raw >= 0 ? Math.round(raw) : null;
  }
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed === "-") return null;
  const match = /^([\d.,]+)\s*(msec|ms|sec|s)?/i.exec(trimmed);
  if (!match?.[1]) return null;
  let numStr = match[1];
  const unit = (match[2] ?? "ms").toLowerCase();
  // PRTG European formatting: "5.677 msec" (dot = thousands) vs "5,67 sec" (comma = decimal)
  if (numStr.includes(",") && numStr.includes(".")) {
    numStr = numStr.replace(/\./g, "").replace(",", ".");
  } else if (numStr.includes(",")) {
    numStr = numStr.replace(",", ".");
  } else if (numStr.includes(".")) {
    if (unit === "msec" || unit === "ms") {
      // Single dot with 3 trailing digits in msec context is a thousands separator (e.g. "5.677 msec").
      if (/^\d{1,3}(\.\d{3})+$/.test(numStr)) {
        numStr = numStr.replace(/\./g, "");
      }
    }
  }
  const value = Number.parseFloat(numStr);
  if (!Number.isFinite(value) || value < 0) return null;
  if (unit === "sec" || unit === "s") {
    return Math.round(value * 1000);
  }
  return Math.round(value);
}

export interface PrtgSensorRow {
  readonly objid: number;
  readonly sensor: string;
  readonly type: string;
  readonly status: string;
  readonly uptime: string;
  readonly downtime: string;
  readonly lastvalue: string;
}

export function sanitizePrtgError(input: unknown): string {
  const raw = input instanceof Error ? input.message : String(input ?? "PRTG request failed");
  return raw.replace(/(password|passhash|apitoken)=[^&\s'"\)]+/gi, "$1=***REDACTED***");
}

export function parsePrtgPercentage(raw: unknown): number | null {
  if (typeof raw === "number") {
    if (!Number.isFinite(raw)) return null;
    return Math.round(Math.max(0, Math.min(100, raw)) * 100) / 100;
  }
  if (typeof raw !== "string") {
    return null;
  }
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const match = /(\d+(?:[.,]\d+)?)/.exec(trimmed);
  if (!match?.[1]) return null;
  const parsed = Number.parseFloat(match[1].replace(",", "."));
  if (!Number.isFinite(parsed)) return null;
  return Math.round(Math.max(0, Math.min(100, parsed)) * 100) / 100;
}

function defaultHttpGet(
  urlStr: string,
  opts: { readonly timeoutMs: number; readonly tlsInsecure: boolean },
): Promise<PrtgHttpResponse> {
  return new Promise((resolvePromise, rejectPromise) => {
    const parsed = new URL(urlStr);
    const isHttps = parsed.protocol === "https:";
    const reqFn = isHttps ? httpsRequest : httpRequest;
    const agent = isHttps
      ? new HttpsAgent({ rejectUnauthorized: !opts.tlsInsecure })
      : undefined;

    const req = reqFn(
      parsed,
      {
        method: "GET",
        timeout: opts.timeoutMs,
        headers: {
          Accept: "application/json",
        },
        ...(agent ? { agent } : {}),
      },
      (res) => {
        const chunks: Buffer[] = [];
        let total = 0;
        let settled = false;
        res.on("data", (chunk: Buffer) => {
          total += chunk.length;
          if (total > MAX_PRTG_BODY_BYTES) {
            if (!settled) {
              settled = true;
              res.destroy();
              rejectPromise(new Error("PRTG response exceeded maximum allowed size"));
            }
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          if (settled) return;
          settled = true;
          resolvePromise({
            statusCode: res.statusCode ?? 0,
            ...(res.statusMessage ? { statusMessage: res.statusMessage } : {}),
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
        res.on("error", (err) => {
          if (settled) return;
          settled = true;
          rejectPromise(err);
        });
      },
    );

    req.on("timeout", () => {
      const err = new Error(`PRTG request timed out after ${opts.timeoutMs}ms`);
      err.name = "TimeoutError";
      req.destroy(err);
    });
    req.on("error", rejectPromise);
    req.end();
  });
}

class AsyncSemaphore {
  private active = 0;
  private readonly queue: Array<() => void> = [];
  private readonly limit: number;

  public constructor(limit: number) {
    this.limit = Math.max(1, limit);
  }

  public async run<T>(fn: () => Promise<T>): Promise<T> {
    if (this.active >= this.limit) {
      await new Promise<void>((resolve) => {
        this.queue.push(resolve);
      });
    }
    this.active += 1;
    try {
      return await fn();
    } finally {
      this.active -= 1;
      const next = this.queue.shift();
      if (next) next();
    }
  }
}

function asTrimmedString(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

export class PrtgApiClient {
  public readonly baseUrl: string;
  private readonly username: string;
  private readonly passhash: string;
  private readonly tlsInsecure: boolean;
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  private readonly retryBaseDelayMs: number;
  private readonly semaphore: AsyncSemaphore;
  private readonly requestFn: PrtgHttpGetFn;

  public constructor(config: PrtgClientConfig) {
    const cleanBase = config.baseUrl.trim().replace(/\/+$/, "");
    let parsed: URL;
    try {
      parsed = new URL(cleanBase);
    } catch {
      throw new Error("Invalid PRTG_BASE_URL");
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error("PRTG_BASE_URL must use http:// or https://");
    }
    this.baseUrl = cleanBase;
    this.username = config.username.trim();
    this.passhash = config.passhash.trim();
    this.tlsInsecure = Boolean(config.tlsInsecure);
    this.timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.maxRetries = Math.max(1, config.maxRetries ?? DEFAULT_MAX_RETRIES);
    this.retryBaseDelayMs = config.retryBaseDelayMs ?? 1000;
    this.semaphore = new AsyncSemaphore(config.maxConcurrency ?? DEFAULT_MAX_CONCURRENCY);
    this.requestFn = config.requestFn ?? defaultHttpGet;
  }

  private buildUrl(endpointPath: string, params: Record<string, string | number>): string {
    const url = new URL(`${this.baseUrl}${endpointPath}`);
    for (const [k, v] of Object.entries(params)) {
      url.searchParams.set(k, String(v));
    }
    if (this.username) {
      url.searchParams.set("username", this.username);
    }
    if (this.passhash) {
      if (/^\d+$/.test(this.passhash)) {
        url.searchParams.set("passhash", this.passhash);
      } else {
        url.searchParams.set("password", this.passhash);
      }
    }
    return url.toString();
  }

  private async getJson(
    endpointPath: string,
    params: Record<string, string | number>,
  ): Promise<Record<string, unknown>> {
    const url = this.buildUrl(endpointPath, params);
    let lastError: unknown = null;

    for (let attempt = 1; attempt <= this.maxRetries; attempt += 1) {
      try {
        const res = await this.semaphore.run(() =>
          this.requestFn(url, {
            timeoutMs: this.timeoutMs,
            tlsInsecure: this.tlsInsecure,
          }),
        );
        if (RETRYABLE_STATUS_CODES.has(res.statusCode)) {
          if (attempt < this.maxRetries) {
            const delay = this.retryBaseDelayMs * 2 ** (attempt - 1);
            if (delay > 0) {
              await new Promise((r) => setTimeout(r, delay));
            }
            continue;
          }
          throw new Error(
            `PRTG HTTP ${res.statusCode}${res.statusMessage ? ` (${res.statusMessage})` : ""} on ${endpointPath}`,
          );
        }
        if (res.statusCode < 200 || res.statusCode >= 300) {
          throw new Error(
            `PRTG HTTP ${res.statusCode}${res.statusMessage ? ` (${res.statusMessage})` : ""} on ${endpointPath}`,
          );
        }
        const parsed = JSON.parse(res.body) as unknown;
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          throw new Error(`PRTG returned non-object JSON on ${endpointPath}`);
        }
        return parsed as Record<string, unknown>;
      } catch (err) {
        lastError = err;
        const msg = sanitizePrtgError(err);
        const isHttpNonRetryable = /^PRTG HTTP (400|401|403|404)\b/.test(msg);
        if (!isHttpNonRetryable && attempt < this.maxRetries) {
          const delay = this.retryBaseDelayMs * 2 ** (attempt - 1);
          if (delay > 0) {
            await new Promise((r) => setTimeout(r, delay));
          }
          continue;
        }
        throw new Error(msg);
      }
    }

    throw new Error(sanitizePrtgError(lastError));
  }

  public async getSensorDetails(sensorId: number): Promise<PrtgSensorDetails> {
    const payload = await this.getJson("/api/getsensordetails.json", { id: sensorId });
    const rawData = payload["sensordata"];
    const sdata =
      rawData && typeof rawData === "object" && !Array.isArray(rawData)
        ? (rawData as Record<string, unknown>)
        : {};

    const uptimeRaw = asTrimmedString(sdata["uptime"]);
    const downtimeRaw = asTrimmedString(sdata["downtime"]);

    return {
      sensorId,
      name: asTrimmedString(sdata["name"]),
      parentDeviceName: asTrimmedString(sdata["parentdevicename"]),
      statusText: asTrimmedString(sdata["statustext"]),
      uptimeRaw,
      uptimePct: parsePrtgPercentage(uptimeRaw),
      downtimeRaw,
      downtimePct: parsePrtgPercentage(downtimeRaw),
      lastValue: asTrimmedString(sdata["lastvalue"]),
      uptimeTime: asTrimmedString(sdata["uptimetime"]),
      downtimeTime: asTrimmedString(sdata["downtimetime"]),
    };
  }

  public async listDevices(): Promise<PrtgDeviceRow[]> {
    const payload = await this.getJson("/api/table.json", {
      content: "devices",
      columns: "objid,device,host,group",
      count: 2000,
    });
    const rawList = payload["devices"];
    if (!Array.isArray(rawList)) {
      return [];
    }
    const out: PrtgDeviceRow[] = [];
    for (const item of rawList) {
      if (!item || typeof item !== "object") continue;
      const rec = item as Record<string, unknown>;
      const objid = Number(rec["objid"]);
      const device = typeof rec["device"] === "string" ? rec["device"].trim() : "";
      const host = typeof rec["host"] === "string" ? rec["host"].trim() : "";
      const group = typeof rec["group"] === "string" ? rec["group"].trim() : "";
      if (Number.isInteger(objid) && objid > 0 && (device || host)) {
        out.push({ objid, device, host, group });
      }
    }
    return out;
  }

  public async listProbeDevices(probe: string = "PROBE_DC"): Promise<PrtgDeviceRow[]> {
    const payload = await this.getJson("/api/table.json", {
      content: "devices",
      filter_probe: probe,
      columns: "objid,device,host,group,probe",
      count: 5000,
    });
    const rawList = payload["devices"];
    if (!Array.isArray(rawList)) {
      return [];
    }
    const out: PrtgDeviceRow[] = [];
    for (const item of rawList) {
      if (!item || typeof item !== "object") continue;
      const rec = item as Record<string, unknown>;
      const objid = Number(rec["objid"]);
      const device = typeof rec["device"] === "string" ? rec["device"].trim() : "";
      const host = typeof rec["host"] === "string" ? rec["host"].trim() : "";
      const group = typeof rec["group"] === "string" ? rec["group"].trim() : "";
      if (Number.isInteger(objid) && objid > 0 && (device || host)) {
        out.push({ objid, device, host, group });
      }
    }
    return out;
  }

  public async listProbeSensors(probe: string = "PROBE_DC"): Promise<PrtgProbeSensorRow[]> {
    const payload = await this.getJson("/api/table.json", {
      content: "sensors",
      filter_probe: probe,
      columns: "objid,sensor,type,status,status_raw,uptime,downtime,lastvalue,group,device,host,lastcheck",
      count: 5000,
    });
    const rawList = payload["sensors"];
    if (!Array.isArray(rawList)) {
      return [];
    }
    const out: PrtgProbeSensorRow[] = [];
    for (const item of rawList) {
      if (!item || typeof item !== "object") continue;
      const rec = item as Record<string, unknown>;
      const objid = Number(rec["objid"]);
      if (!Number.isInteger(objid) || objid <= 0) continue;
      const rawStatusNum = rec["status_raw"];
      const statusRaw =
        rawStatusNum !== undefined && rawStatusNum !== null && Number.isFinite(Number(rawStatusNum))
          ? Number(rawStatusNum)
          : null;
      out.push({
        objid,
        sensor: typeof rec["sensor"] === "string" ? rec["sensor"].trim() : "",
        type: typeof rec["type"] === "string" ? rec["type"].trim() : "",
        status: typeof rec["status"] === "string" ? rec["status"].trim() : "",
        status_raw: statusRaw,
        uptime: typeof rec["uptime"] === "string" ? rec["uptime"].trim() : "",
        downtime: typeof rec["downtime"] === "string" ? rec["downtime"].trim() : "",
        lastvalue: typeof rec["lastvalue"] === "string" ? rec["lastvalue"].trim() : "",
        group: typeof rec["group"] === "string" ? rec["group"].trim() : "",
        device: typeof rec["device"] === "string" ? rec["device"].trim() : "",
        host: typeof rec["host"] === "string" ? rec["host"].trim() : "",
        lastcheck: typeof rec["lastcheck"] === "string" ? rec["lastcheck"].trim() : "",
      });
    }
    return out;
  }

  public async listDeviceSensors(deviceId: number): Promise<PrtgSensorRow[]> {
    const payload = await this.getJson("/api/table.json", {
      content: "sensors",
      id: deviceId,
      columns: "objid,sensor,type,status,uptime,downtime,lastvalue",
      count: 200,
    });
    const rawList = payload["sensors"];
    if (!Array.isArray(rawList)) {
      return [];
    }
    const out: PrtgSensorRow[] = [];
    for (const item of rawList) {
      if (!item || typeof item !== "object") continue;
      const rec = item as Record<string, unknown>;
      const objid = Number(rec["objid"]);
      if (!Number.isInteger(objid) || objid <= 0) continue;
      out.push({
        objid,
        sensor: typeof rec["sensor"] === "string" ? rec["sensor"].trim() : "",
        type: typeof rec["type"] === "string" ? rec["type"].trim() : "",
        status: typeof rec["status"] === "string" ? rec["status"].trim() : "",
        uptime: typeof rec["uptime"] === "string" ? rec["uptime"].trim() : "",
        downtime: typeof rec["downtime"] === "string" ? rec["downtime"].trim() : "",
        lastvalue: typeof rec["lastvalue"] === "string" ? rec["lastvalue"].trim() : "",
      });
    }
    return out;
  }
}
