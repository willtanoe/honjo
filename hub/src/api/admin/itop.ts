import { canAccessNode, forbiddenResponse, getEffectiveScope } from "../../auth/rbac.ts";
import type {
  AssetProfilePatch,
  HubRepository,
  ItopBaselineImportRecord,
  ItopBaselineRowInput,
} from "../../db/repository.ts";
import {
  buildItopCsv,
  buildSmartMergedCsv,
  isItopExportType,
  serializeAssetForApi,
  type ItopExportMode,
  type ItopExportType,
} from "../../engine/itop/exporter.ts";
import {
  CsvParseError,
  MAX_ITOP_BASELINE_BYTES,
  parseCsvStrict,
} from "../../engine/itop/parser.ts";
import {
  computeAutofillPatches,
  isGenericSerial,
  reconcileAssets,
  type ReconciledItem,
} from "../../engine/itop/reconcile.ts";
import type { VerifiedAdminIdentity } from "../../security/admin-auth.ts";
import type { AdminHttpResponse } from "./acc.ts";

const PATCH_FIELDS = [
  "asset_name",
  "codename",
  "organization",
  "location",
  "environment",
  "serial_override",
  "notes",
] as const;

const MAX_FIELD_LENGTH = 256;

function parseAssetPatch(
  input: unknown,
): { readonly ok: true; readonly patch: AssetProfilePatch } | { readonly ok: false; readonly error: string } {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return { ok: false, error: "request body must be a JSON object" };
  }
  const record = input as Record<string, unknown>;
  const patch: Record<string, string | null> = {};
  for (const field of PATCH_FIELDS) {
    if (!(field in record)) {
      continue;
    }
    const value = record[field];
    if (value !== null && typeof value !== "string") {
      return { ok: false, error: `${field} must be a string or null` };
    }
    if (typeof value === "string" && value.length > MAX_FIELD_LENGTH) {
      return { ok: false, error: `${field} exceeds ${MAX_FIELD_LENGTH} characters` };
    }
    patch[field] = value === null ? null : value.trim();
  }
  return {
    ok: true,
    patch: {
      ...(patch["asset_name"] !== undefined ? { assetName: patch["asset_name"] } : {}),
      ...(patch["codename"] !== undefined ? { codename: patch["codename"] } : {}),
      ...(patch["organization"] !== undefined
        ? { organization: patch["organization"] }
        : {}),
      ...(patch["location"] !== undefined ? { location: patch["location"] } : {}),
      ...(patch["environment"] !== undefined ? { environment: patch["environment"] } : {}),
      ...(patch["serial_override"] !== undefined
        ? { serialOverride: patch["serial_override"] }
        : {}),
      ...(patch["notes"] !== undefined ? { notes: patch["notes"] } : {}),
    },
  };
}

export async function handleListItopAssets(
  repository: HubRepository,
  identity?: VerifiedAdminIdentity,
): Promise<AdminHttpResponse> {
  const allAssets = await repository.listAssetNodes();
  const scope = identity ? getEffectiveScope(identity) : null;
  const restrictByScope = Boolean(
    scope && scope.role !== "admin" && !scope.allAccess,
  );
  const assets =
    restrictByScope && identity
      ? allAssets.filter((asset) => canAccessNode(identity, asset.node.id))
      : allAssets;
  const healthByNode = new Map<
    string,
    {
      diskTotalGb: number | null;
      diskUsedGb: number | null;
      ramTotalMb: number | null;
      serviceStates: readonly { readonly name: string; readonly state: string }[];
    }
  >();
  if (repository.listNodeHealthStates) {
    const states = await repository.listNodeHealthStates();
    for (const s of states) {
      healthByNode.set(s.nodeId, {
        diskTotalGb: s.diskTotalGb,
        diskUsedGb: s.diskUsedGb,
        ramTotalMb: s.ramTotalMb ?? null,
        serviceStates: Array.isArray(s.serviceStatesJson) ? s.serviceStatesJson : [],
      });
    }
  }
  return {
    statusCode: 200,
    body: {
      assets: assets.map((asset) =>
        serializeAssetForApi(asset, healthByNode.get(asset.node.id) ?? null),
      ),
    },
  };
}

export async function handlePatchItopAsset(
  admin: VerifiedAdminIdentity,
  nodeId: string,
  parsedBody: unknown,
  repository: HubRepository,
): Promise<AdminHttpResponse> {
  if (!canAccessNode(admin, nodeId)) {
    return forbiddenResponse(`Node '${nodeId}' is outside your access scope.`);
  }
  const parsed = parseAssetPatch(parsedBody);
  if (!parsed.ok) {
    return { statusCode: 400, body: { error: "invalid_asset_profile", message: parsed.error } };
  }
  try {
    await repository.upsertAssetProfile(nodeId, parsed.patch);
  } catch {
    return { statusCode: 404, body: { error: "node_not_found" } };
  }
  const asset = await repository.getAssetNode(nodeId);
  if (!asset) {
    return { statusCode: 404, body: { error: "node_not_found" } };
  }
  await repository.appendAuditLog({
    actorType: "admin",
    actorId: admin.adminId,
    action: "itop.asset_profile_updated",
    nodeId,
    metadataJson: {
      node_id: nodeId,
      fields: Object.keys(parsed.patch),
    },
  });
  return {
    statusCode: 200,
    body: {
      asset: serializeAssetForApi(asset),
      updated_by: admin.adminId,
    },
  };
}

function serializeBaselineImport(record: ItopBaselineImportRecord): Record<string, unknown> {
  return {
    id: record.id,
    asset_type: record.assetType,
    filename: record.filename,
    headers: record.headersJson,
    row_count: record.rowCount,
    uploaded_by: record.uploadedBy,
    created_at: record.createdAt.toISOString(),
  };
}

function serializeReconciledItem(item: ReconciledItem): Record<string, unknown> {
  return {
    status: item.status,
    node_id: item.node_id,
    name: item.name,
    serial_number: item.serial_number,
    hostname: item.hostname,
    management_ip: item.management_ip,
    diffs: item.diffs,
    baseline_row: item.baseline_row,
    live_row: item.live_raw,
    service_name: item.service_name,
    domain_name: item.domain_name,
  };
}

function pickField(
  row: Record<string, string>,
  candidates: readonly string[],
): string | null {
  const entries = Object.entries(row);
  for (const candidate of candidates) {
    const wanted = candidate.toLowerCase();
    for (const [key, value] of entries) {
      if (key.trim().toLowerCase() === wanted) {
        const trimmed = value.trim();
        if (trimmed.length > 0) {
          return trimmed;
        }
      }
    }
  }
  return null;
}

function buildBaselineRowInput(
  headers: readonly string[],
  cells: readonly string[],
  rowIndex: number,
): ItopBaselineRowInput {
  const raw: Record<string, string> = {};
  headers.forEach((header, idx) => {
    raw[header] = cells[idx] ?? "";
  });
  const serialNumber = pickField(raw, [
    "serialnumber",
    "serial_number",
    "serial number",
    "serial",
  ]);
  const hostname = pickField(raw, [
    "server_name",
    "hostname",
    "asset_name",
    "name",
  ]);
  const managementIp = pickField(raw, [
    "managementip",
    "management_ip",
    "management ip",
    "ip_address",
  ]);
  let reconciliationKey: string;
  if (serialNumber && !isGenericSerial(serialNumber)) {
    reconciliationKey = `sn:${serialNumber.trim().toLowerCase()}`;
  } else if (hostname) {
    reconciliationKey = `host:${hostname.trim().toLowerCase()}`;
  } else if (managementIp) {
    reconciliationKey = `ip:${managementIp.trim().toLowerCase()}`;
  } else {
    reconciliationKey = `row:${rowIndex + 1}`;
  }
  return {
    rowIndex,
    reconciliationKey,
    serialNumber,
    hostname,
    managementIp,
    rawRowJson: raw,
  };
}

function extractUploadBody(
  parsedBody: unknown,
  fallbackFilename: string,
): { readonly ok: true; readonly filename: string; readonly content: string } | {
  readonly ok: false;
  readonly statusCode: number;
  readonly error: string;
  readonly message: string;
} {
  let filename = fallbackFilename;
  let content: string | null = null;
  if (typeof parsedBody === "string") {
    content = parsedBody;
  } else if (parsedBody && typeof parsedBody === "object" && !Array.isArray(parsedBody)) {
    const record = parsedBody as Record<string, unknown>;
    if (typeof record["filename"] === "string" && record["filename"].trim().length > 0) {
      filename = record["filename"].trim().slice(0, 255);
    }
    const raw = record["csv"] ?? record["content"];
    if (typeof raw === "string") {
      content = raw;
    }
  }
  if (content === null) {
    return {
      ok: false,
      statusCode: 400,
      error: "invalid_baseline_upload",
      message: "Provide CSV text as text/csv or JSON { filename, csv }",
    };
  }
  if (Buffer.byteLength(content, "utf8") > MAX_ITOP_BASELINE_BYTES) {
    return {
      ok: false,
      statusCode: 413,
      error: "baseline_too_large",
      message: `CSV exceeds maximum size of ${MAX_ITOP_BASELINE_BYTES} bytes`,
    };
  }
  return { ok: true, filename, content };
}

export async function handleUploadItopBaseline(
  admin: VerifiedAdminIdentity,
  rawType: string | null,
  rawFilename: string | null,
  parsedBody: unknown,
  repository: HubRepository,
  now: Date = new Date(),
): Promise<AdminHttpResponse> {
  const scope = getEffectiveScope(admin);
  if (scope.role !== "admin" && !scope.allAccess) {
    return forbiddenResponse("Only admin or all-access operators may upload global iTop baselines.");
  }
  const type = rawType ?? "";
  if (!isItopExportType(type)) {
    return {
      statusCode: 400,
      body: { error: "invalid_export_type", allowed: ["servers", "services", "domains"] },
    };
  }
  const fallbackFilename =
    rawFilename && rawFilename.trim().length > 0
      ? rawFilename.trim().slice(0, 255)
      : `itop-${type}-baseline.csv`;
  const extracted = extractUploadBody(parsedBody, fallbackFilename);
  if (!extracted.ok) {
    return {
      statusCode: extracted.statusCode,
      body: { error: extracted.error, message: extracted.message },
    };
  }
  let parsed;
  try {
    parsed = parseCsvStrict(extracted.content);
  } catch (err) {
    if (err instanceof CsvParseError) {
      return {
        statusCode: 400,
        body: { error: "invalid_csv", message: err.message },
      };
    }
    throw err;
  }
  const rows = parsed.rows.map((cells, idx) =>
    buildBaselineRowInput(parsed.headers, cells, idx),
  );
  const saved = await repository.saveItopBaselineImport(
    {
      assetType: type,
      filename: extracted.filename,
      headers: parsed.headers,
      rows,
      uploadedBy: admin.adminId,
    },
    now,
  );
  await repository.appendAuditLog(
    {
      actorType: "admin",
      actorId: admin.adminId,
      action: "itop.baseline_uploaded",
      metadataJson: {
        asset_type: type,
        filename: saved.filename,
        row_count: saved.rowCount,
        import_id: saved.id,
      },
    },
    now,
  );
  return {
    statusCode: 201,
    body: { import: serializeBaselineImport(saved) },
  };
}

function summarizeReconciledItems(items: readonly ReconciledItem[]) {
  let synced = 0;
  let drift = 0;
  let newCount = 0;
  let orphan = 0;
  for (const item of items) {
    if (item.status === "SYNCED") synced += 1;
    else if (item.status === "DRIFT") drift += 1;
    else if (item.status === "NEW") newCount += 1;
    else if (item.status === "ORPHAN") orphan += 1;
  }
  return { synced, drift, new: newCount, orphan };
}

export async function handleItopDiff(
  rawType: string | null,
  repository: HubRepository,
  identity?: VerifiedAdminIdentity,
): Promise<AdminHttpResponse> {
  const type = rawType ?? "";
  if (!isItopExportType(type)) {
    return {
      statusCode: 400,
      body: { error: "invalid_export_type", allowed: ["servers", "services", "domains"] },
    };
  }
  const [allAssets, baseline] = await Promise.all([
    repository.listAssetNodes(),
    repository.getLatestItopBaseline(type),
  ]);
  const scope = identity ? getEffectiveScope(identity) : null;
  const restrictByScope = Boolean(
    scope && scope.role !== "admin" && !scope.allAccess,
  );
  const assets =
    restrictByScope && identity
      ? allAssets.filter((asset) => canAccessNode(identity, asset.node.id))
      : allAssets;
  if (!baseline) {
    const emptyBaseline = {
      import: {
        id: "",
        assetType: type,
        filename: "",
        headersJson: [],
        rowCount: 0,
        uploadedBy: "",
        createdAt: new Date(0),
      },
      rows: [],
    };
    const result = reconcileAssets(type, assets, emptyBaseline);
    const items =
      restrictByScope && identity
        ? result.items.filter(
            (item) =>
              item.status !== "ORPHAN" &&
              item.node_id !== null &&
              canAccessNode(identity, item.node_id),
          )
        : result.items;
    return {
      statusCode: 200,
      body: {
        asset_type: type,
        baseline: null,
        summary: restrictByScope ? summarizeReconciledItems(items) : result.summary,
        items: items.map(serializeReconciledItem),
      },
    };
  }
  const result = reconcileAssets(type, assets, baseline);
  const items =
    restrictByScope && identity
      ? result.items.filter(
          (item) =>
            item.status !== "ORPHAN" &&
            item.node_id !== null &&
            canAccessNode(identity, item.node_id),
        )
      : result.items;
  return {
    statusCode: 200,
    body: {
      asset_type: type,
      baseline: serializeBaselineImport(baseline.import),
      summary: restrictByScope ? summarizeReconciledItems(items) : result.summary,
      items: items.map(serializeReconciledItem),
    },
  };
}

const ALL_EXPORT_TYPES: readonly ItopExportType[] = ["servers", "services", "domains"];

export async function handleItopAutofill(
  admin: VerifiedAdminIdentity,
  rawType: string | null,
  parsedBody: unknown,
  repository: HubRepository,
  now: Date = new Date(),
): Promise<AdminHttpResponse> {
  let requestedType = rawType;
  if (!requestedType && parsedBody && typeof parsedBody === "object" && !Array.isArray(parsedBody)) {
    const value = (parsedBody as Record<string, unknown>)["type"];
    if (typeof value === "string") {
      requestedType = value;
    }
  }
  let types: ItopExportType[];
  if (requestedType && requestedType.trim().length > 0) {
    if (!isItopExportType(requestedType)) {
      return {
        statusCode: 400,
        body: { error: "invalid_export_type", allowed: ["servers", "services", "domains"] },
      };
    }
    types = [requestedType];
  } else {
    types = [...ALL_EXPORT_TYPES];
  }

  const allAssets = await repository.listAssetNodes();
  const scope = getEffectiveScope(admin);
  const restrictByScope = scope.role !== "admin" && !scope.allAccess;
  const assets = restrictByScope
    ? allAssets.filter((asset) => canAccessNode(admin, asset.node.id))
    : allAssets;
  const updated: { readonly node_id: string; readonly fields: readonly string[] }[] = [];
  for (const type of types) {
    const baseline = await repository.getLatestItopBaseline(type);
    if (!baseline) {
      continue;
    }
    const result = reconcileAssets(type, assets, baseline);
    const patches = computeAutofillPatches(type, result);
    for (const patch of patches) {
      if (!canAccessNode(admin, patch.node_id)) {
        continue;
      }
      await repository.upsertAssetProfile(patch.node_id, patch.patch, now);
      updated.push({ node_id: patch.node_id, fields: patch.fields });
    }
  }
  await repository.appendAuditLog(
    {
      actorType: "admin",
      actorId: admin.adminId,
      action: "itop.autofill_applied",
      metadataJson: {
        types,
        updated_count: updated.length,
      },
    },
    now,
  );
  return {
    statusCode: 200,
    body: { updated_count: updated.length, updated },
  };
}

export async function handleItopExport(
  admin: VerifiedAdminIdentity,
  rawType: string | null,
  rawMode: string | null,
  repository: HubRepository,
  now: Date = new Date(),
): Promise<AdminHttpResponse> {
  const type = rawType ?? "";
  if (!isItopExportType(type)) {
    return {
      statusCode: 400,
      body: { error: "invalid_export_type", allowed: ["servers", "services", "domains"] },
    };
  }
  const mode: ItopExportMode =
    rawMode === null || rawMode.trim().length === 0 ? "full" : (rawMode.trim() as ItopExportMode);
  if (mode !== "full" && mode !== "delta") {
    return {
      statusCode: 400,
      body: { error: "invalid_export_mode", allowed: ["full", "delta"] },
    };
  }
  const allAssets = await repository.listAssetNodes();
  const scope = getEffectiveScope(admin);
  const restrictByScope = scope.role !== "admin" && !scope.allAccess;
  const assets = restrictByScope
    ? allAssets.filter((asset) => canAccessNode(admin, asset.node.id))
    : allAssets;
  const baseline = await repository.getLatestItopBaseline(type);
  let csv: string;
  let baselineUsed = false;
  let baselineImportId: string | null = null;
  if (baseline) {
    const rawReconciliation = reconcileAssets(type, assets, baseline);
    const scopedItems = restrictByScope
      ? rawReconciliation.items.filter(
          (item) =>
            item.status !== "ORPHAN" &&
            item.node_id !== null &&
            canAccessNode(admin, item.node_id),
        )
      : rawReconciliation.items;
    const reconciliation = restrictByScope
      ? { items: scopedItems, summary: summarizeReconciledItems(scopedItems) }
      : rawReconciliation;
    csv = buildSmartMergedCsv(type, baseline, reconciliation, mode);
    baselineUsed = true;
    baselineImportId = baseline.import.id;
  } else {
    csv = buildItopCsv(type, assets);
  }
  const nodeIds = assets.map((asset) => asset.node.id);
  await repository.markAssetProfilesExported(nodeIds, now);
  await repository.appendAuditLog(
    {
      actorType: "admin",
      actorId: admin.adminId,
      action: "itop.csv_exported",
      metadataJson: {
        type,
        mode,
        baseline_used: baselineUsed,
        baseline_import_id: baselineImportId,
        node_count: nodeIds.length,
        row_bytes: Buffer.byteLength(csv, "utf8"),
      },
    },
    now,
  );
  const filename = `honjo-itop-${type}-${now.toISOString().slice(0, 10)}.csv`;
  return {
    statusCode: 200,
    body: {},
    rawBody: csv,
    contentType: "text/csv; charset=utf-8",
    headers: {
      "content-disposition": `attachment; filename="${filename}"`,
    },
  };
}
