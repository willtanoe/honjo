import { createHash } from "node:crypto";
import type {
  AllowlistedServiceName,
  ExecutionAction,
  ExecutionActionParams,
  OsPackageItem,
  ServiceConfigDigest,
  TelemetryPayload,
} from "../contracts/types.ts";
import { stableStringify } from "./canonical-json.ts";

// Hub and Agent MUST derive the same digest from target state.
// Payload: canonical JSON of { action_type, domain, params, state }.
export interface PreconditionDigestInput {
  readonly actionType: ExecutionAction;
  readonly domain: string | null;
  readonly params: ExecutionActionParams;
  readonly state: Record<string, unknown>;
}

// Action-specific normalized params so digest JSON matches the Agent's params_json exactly.
function normalizedParamsForDigest(
  actionType: ExecutionAction,
  params: ExecutionActionParams,
): Record<string, unknown> {
  switch (actionType) {
    case "quarantine_file":
      return { target_path: params.target_path };
    case "patch_pkg":
      return { package_names: params.package_names ?? [] };
    case "reload_svc":
      return { service_name: params.service_name };
    case "restore_vault":
      return { vault_job_id: params.vault_job_id };
  }
}

export function computePreconditionDigest(input: PreconditionDigestInput): string {
  const canonical = stableStringify({
    action_type: input.actionType,
    domain: input.domain,
    params: normalizedParamsForDigest(input.actionType, input.params),
    state: input.state,
  });
  return createHash("sha256").update(canonical, "utf8").digest("hex");
}

export function quarantinePreconditionState(
  telemetry: Pick<TelemetryPayload, "webroot_deltas">,
  targetPath: string,
): { readonly file_sha256: string } | null {
  for (const delta of telemetry.webroot_deltas) {
    if (delta.path === targetPath) {
      return { file_sha256: delta.sha256.toLowerCase() };
    }
  }
  return null;
}

export function patchPkgPreconditionState(
  packages: readonly OsPackageItem[],
  packageNames: readonly string[],
): { readonly packages: readonly { readonly name: string; readonly installed_version: string }[] } | null {
  const resolved: { readonly name: string; readonly installed_version: string }[] = [];
  for (const name of [...packageNames].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) {
    const found = packages.find((p) => p.name === name);
    if (!found) {
      return null;
    }
    resolved.push({
      name: found.name,
      installed_version: found.installed_version,
    });
  }
  return { packages: resolved };
}

export function reloadSvcPreconditionState(
  digests: readonly ServiceConfigDigest[] | undefined,
  serviceName: AllowlistedServiceName,
): { readonly service_digest: string } | null {
  if (!digests) {
    return null;
  }
  const found = digests.find((d) => d.service_name === serviceName);
  if (!found) {
    return null;
  }
  return { service_digest: found.digest.toLowerCase() };
}

export function restoreVaultPreconditionState(
  vaultJobId: string,
): { readonly vault_job_id: string } {
  return { vault_job_id: vaultJobId };
}

export type PreconditionDigestOutcome =
  | { readonly ok: true; readonly digest: string }
  | { readonly ok: false; readonly reason: string };

// Derives the digest from observed node state, never from the untrusted LLM proposal.
export function computePreconditionDigestForPlan(
  actionType: ExecutionAction,
  domain: string | null,
  params: ExecutionActionParams,
  telemetry: TelemetryPayload,
): PreconditionDigestOutcome {
  switch (actionType) {
    case "quarantine_file": {
      if (!params.target_path) {
        return { ok: false, reason: "quarantine_file missing target_path" };
      }
      const state = quarantinePreconditionState(
        { webroot_deltas: telemetry.webroot_deltas },
        params.target_path,
      );
      if (!state) {
        return {
          ok: false,
          reason: `no observed webroot digest for target_path '${params.target_path}'`,
        };
      }
      return { ok: true, digest: computePreconditionDigest({ actionType, domain, params, state }) };
    }
    case "patch_pkg": {
      if (!params.package_names || params.package_names.length === 0) {
        return { ok: false, reason: "patch_pkg missing package_names" };
      }
      const state = patchPkgPreconditionState(
        telemetry.os_packages,
        params.package_names,
      );
      if (!state) {
        return {
          ok: false,
          reason: "package_names contain packages absent from telemetry inventory",
        };
      }
      return { ok: true, digest: computePreconditionDigest({ actionType, domain, params, state }) };
    }
    case "reload_svc": {
      if (!params.service_name) {
        return { ok: false, reason: "reload_svc missing service_name" };
      }
      const state = reloadSvcPreconditionState(
        telemetry.service_config_digests,
        params.service_name,
      );
      if (!state) {
        return {
          ok: false,
          reason: `no observed config digest for service '${params.service_name}'`,
        };
      }
      return { ok: true, digest: computePreconditionDigest({ actionType, domain, params, state }) };
    }
    case "restore_vault": {
      if (!params.vault_job_id) {
        return { ok: false, reason: "restore_vault missing vault_job_id" };
      }
      const state = restoreVaultPreconditionState(params.vault_job_id);
      return { ok: true, digest: computePreconditionDigest({ actionType, domain, params, state }) };
    }
  }
}
