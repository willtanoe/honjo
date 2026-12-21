import { posix } from "node:path";
import type {
  AllowlistedServiceName,
  DiagnosticToolArgs,
  DraftProposedPlan,
  ExecutionAction,
  ExecutionActionParams,
  ReadOnlyToolName,
} from "../../contracts/types.ts";

export const ALLOWED_EXECUTION_ACTIONS: readonly ExecutionAction[] = [
  "quarantine_file",
  "patch_pkg",
  "reload_svc",
  "restore_vault",
];

export const ALLOWED_SERVICES: readonly AllowlistedServiceName[] = [
  "nginx",
  "lsws",
  "apache2",
  "php-fpm",
];

export const ALLOWED_READ_ONLY_TOOLS: readonly ReadOnlyToolName[] = [
  "http_probe",
  "read_file_snippet",
  "list_recent_modified",
  "check_persistence",
  "tail_error_log",
  "inspect_site_config",
  "tail_site_logs",
  "check_node_services",
  "list_site_files",
  "read_site_file",
  "search_site_files",
];

export const FORBIDDEN_PATH_PREFIXES = [
  "/etc/shadow",
  "/boot",
  "/usr/bin",
  "/var/lib/agent-vault",
  "/etc/hosting-agent",
] as const;

const SHA256_HEX_REGEX = /^[a-f0-9]{64}$/i;
const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const PKG_NAME_REGEX = /^[a-z0-9][a-z0-9+._-]{0,127}$/i;
const LINUX_USER_REGEX = /^[a-z_][a-z0-9_-]{0,31}$/;

export interface VaultJobScope {
  readonly nodeId: string;
  readonly domain: string | null;
}

export interface PolicyEvaluationContext {
  readonly domainDocroots: ReadonlyMap<string, string>;
  readonly nodeId?: string;
  readonly siteCount?: number;
  readonly validatedDryRunPackages?: ReadonlySet<string>;
  readonly vaultJobNodes?: ReadonlyMap<string, VaultJobScope>;
}

export interface PolicyBlastRadius {
  readonly scope: "node-wide" | "site";
  readonly affectedSiteCount: number;
}

export type PolicyDecision =
  | {
      readonly allowed: true;
      readonly actionType: ExecutionAction;
      readonly normalizedParams: ExecutionActionParams;
      readonly normalizedDigest: string;
      readonly blastRadius?: PolicyBlastRadius;
    }
  | {
      readonly allowed: false;
      readonly reason: string;
    };

export interface DomainDiagnosticScope {
  readonly domain: string;
  readonly docroot: string;
  readonly vhostConfigPath: string;
}

// Reject raw `.` / `..` segments before normalization so traversal attempts never resolve silently.
export function normalizeStrictPosixPath(rawPath: string): string | null {
  if (
    rawPath.length === 0 ||
    rawPath.length > 4096 ||
    rawPath.includes("\0") ||
    rawPath.includes("\\") ||
    !rawPath.startsWith("/")
  ) {
    return null;
  }

  const segments = rawPath.split("/");
  for (const seg of segments) {
    if (seg === "." || seg === "..") {
      return null;
    }
  }

  const normalized = posix.normalize(rawPath);
  if (!normalized.startsWith("/")) {
    return null;
  }
  return normalized.length > 1 && normalized.endsWith("/")
    ? normalized.slice(0, -1)
    : normalized;
}

export function touchesForbiddenPrefix(normalizedPath: string): boolean {
  for (const prefix of FORBIDDEN_PATH_PREFIXES) {
    if (
      normalizedPath === prefix ||
      normalizedPath.startsWith(`${prefix}/`)
    ) {
      return true;
    }
  }
  return false;
}

export function isPathWithinRoot(
  normalizedTarget: string,
  normalizedRoot: string,
): boolean {
  if (normalizedRoot === "/") {
    return false;
  }
  return (
    normalizedTarget === normalizedRoot ||
    normalizedTarget.startsWith(`${normalizedRoot}/`)
  );
}

export function evaluateProposedPlan(
  plan: DraftProposedPlan,
  ctx: PolicyEvaluationContext,
): PolicyDecision {
  if (
    !ALLOWED_EXECUTION_ACTIONS.includes(plan.action_type)
  ) {
    return {
      allowed: false,
      reason: `action_type '${String(plan.action_type)}' is outside ExecutionAction allowlist`,
    };
  }

  if (!SHA256_HEX_REGEX.test(plan.precondition_digest)) {
    return {
      allowed: false,
      reason: "precondition_digest must be a 64-character hex SHA-256 digest",
    };
  }
  const normalizedDigest = plan.precondition_digest.toLowerCase();

  switch (plan.action_type) {
    case "quarantine_file": {
      const rawTarget = plan.action_params.target_path;
      if (typeof rawTarget !== "string") {
        return {
          allowed: false,
          reason: "quarantine_file requires target_path",
        };
      }
      const targetPath = normalizeStrictPosixPath(rawTarget);
      if (!targetPath) {
        return {
          allowed: false,
          reason: "target_path failed strict POSIX path validation",
        };
      }
      if (touchesForbiddenPrefix(targetPath)) {
        return {
          allowed: false,
          reason: `target_path '${targetPath}' touches a forbidden system prefix`,
        };
      }
      if (!plan.domain) {
        return {
          allowed: false,
          reason: "quarantine_file requires an investigated domain scope",
        };
      }
      const rawDocroot = ctx.domainDocroots.get(plan.domain.toLowerCase());
      if (!rawDocroot) {
        return {
          allowed: false,
          reason: `domain '${plan.domain}' does not exist in node domains_inventory`,
        };
      }
      const docroot = normalizeStrictPosixPath(rawDocroot);
      if (!docroot || touchesForbiddenPrefix(docroot)) {
        return {
          allowed: false,
          reason: "domain docroot is invalid or touches a forbidden prefix",
        };
      }
      if (targetPath === docroot || !isPathWithinRoot(targetPath, docroot)) {
        return {
          allowed: false,
          reason: `target_path '${targetPath}' is outside domain docroot '${docroot}'`,
        };
      }
      return {
        allowed: true,
        actionType: "quarantine_file",
        normalizedParams: { target_path: targetPath },
        normalizedDigest,
      };
    }

    case "patch_pkg": {
      const pkgs = plan.action_params.package_names;
      if (!Array.isArray(pkgs) || pkgs.length === 0 || pkgs.length > 200) {
        return {
          allowed: false,
          reason: "patch_pkg requires 1..=200 package_names",
        };
      }
      if (!ctx.validatedDryRunPackages) {
        return {
          allowed: false,
          reason: "patch_pkg requires validatedDryRunPackages from telemetry dry-run",
        };
      }
      for (const pkg of pkgs) {
        if (typeof pkg !== "string" || !PKG_NAME_REGEX.test(pkg)) {
          return {
            allowed: false,
            reason: `invalid package name '${String(pkg)}'`,
          };
        }
        if (!ctx.validatedDryRunPackages.has(pkg)) {
          return {
            allowed: false,
            reason: `package '${pkg}' was not pre-validated in dry-run telemetry`,
          };
        }
      }
      const affectedSiteCount =
        typeof ctx.siteCount === "number" && ctx.siteCount >= 0
          ? ctx.siteCount
          : ctx.domainDocroots.size;
      return {
        allowed: true,
        actionType: "patch_pkg",
        normalizedParams: { package_names: [...pkgs] },
        normalizedDigest,
        blastRadius: {
          scope: "node-wide",
          affectedSiteCount,
        },
      };
    }

    case "reload_svc": {
      const svc = plan.action_params.service_name;
      if (
        typeof svc !== "string" ||
        !ALLOWED_SERVICES.includes(svc as AllowlistedServiceName)
      ) {
        return {
          allowed: false,
          reason: `service_name '${String(svc)}' is outside allowlisted web/runtime services`,
        };
      }
      if (plan.domain !== null && plan.domain !== undefined && plan.domain.length > 0) {
        if (!ctx.domainDocroots.has(plan.domain.toLowerCase())) {
          return {
            allowed: false,
            reason: `domain '${plan.domain}' does not exist in node domains_inventory`,
          };
        }
      }
      const affectedSiteCount =
        typeof ctx.siteCount === "number" && ctx.siteCount >= 0
          ? ctx.siteCount
          : ctx.domainDocroots.size;
      return {
        allowed: true,
        actionType: "reload_svc",
        normalizedParams: { service_name: svc as AllowlistedServiceName },
        normalizedDigest,
        blastRadius: {
          scope: "node-wide",
          affectedSiteCount,
        },
      };
    }

    case "restore_vault": {
      const vaultJobId = plan.action_params.vault_job_id;
      if (typeof vaultJobId !== "string" || !UUID_REGEX.test(vaultJobId)) {
        return {
          allowed: false,
          reason: "restore_vault requires a valid UUID vault_job_id",
        };
      }
      if (plan.domain !== null && plan.domain !== undefined && plan.domain.length > 0) {
        if (!ctx.domainDocroots.has(plan.domain.toLowerCase())) {
          return {
            allowed: false,
            reason: `domain '${plan.domain}' does not exist in node domains_inventory`,
          };
        }
      }
      if (ctx.nodeId) {
        const vaultMeta = ctx.vaultJobNodes?.get(vaultJobId);
        if (!vaultMeta || vaultMeta.nodeId !== ctx.nodeId) {
          return {
            allowed: false,
            reason: `vault_job_id '${vaultJobId}' does not belong to target node '${ctx.nodeId}'`,
          };
        }
        const vaultDomain = vaultMeta.domain ? vaultMeta.domain.toLowerCase() : null;
        const planDomain =
          plan.domain && plan.domain.length > 0 ? plan.domain.toLowerCase() : null;
        if (vaultDomain !== planDomain) {
          return {
            allowed: false,
            reason: `vault_job_id '${vaultJobId}' domain '${vaultMeta.domain ?? "(host)"}' does not match target domain '${plan.domain ?? "(host)"}'`,
          };
        }
      }
      const hasDomain = Boolean(plan.domain && plan.domain.length > 0);
      const affectedSiteCount = hasDomain
        ? 1
        : typeof ctx.siteCount === "number" && ctx.siteCount >= 0
          ? ctx.siteCount
          : ctx.domainDocroots.size;
      return {
        allowed: true,
        actionType: "restore_vault",
        normalizedParams: { vault_job_id: vaultJobId },
        normalizedDigest,
        blastRadius: {
          scope: hasDomain ? "site" : "node-wide",
          affectedSiteCount,
        },
      };
    }
  }
}

export function validateScopedDiagnosticCall(
  tool: ReadOnlyToolName,
  args: DiagnosticToolArgs,
  scope: DomainDiagnosticScope,
): { readonly ok: true; readonly normalizedArgs: DiagnosticToolArgs } | { readonly ok: false; readonly reason: string } {
  if (!ALLOWED_READ_ONLY_TOOLS.includes(tool)) {
    return { ok: false, reason: `tool '${String(tool)}' is not in ReadOnlyTool allowlist` };
  }

  const docroot = normalizeStrictPosixPath(scope.docroot);
  const vhostPath = normalizeStrictPosixPath(scope.vhostConfigPath);
  if (!docroot || !vhostPath) {
    return { ok: false, reason: "invalid domain inventory docroot or vhostConfigPath" };
  }

  switch (tool) {
    case "http_probe": {
      if (typeof args.url !== "string" || args.url.length === 0) {
        return { ok: false, reason: "http_probe requires url" };
      }
      let parsed: URL;
      try {
        parsed = new URL(args.url);
      } catch {
        return { ok: false, reason: "http_probe url is malformed" };
      }
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return { ok: false, reason: "http_probe allows only http or https schemes" };
      }
      if (parsed.hostname.toLowerCase() !== scope.domain.toLowerCase()) {
        return {
          ok: false,
          reason: `http_probe hostname '${parsed.hostname}' must match scoped domain '${scope.domain}'`,
        };
      }
      return {
        ok: true,
        normalizedArgs: {
          url: parsed.toString(),
          user_agent: args.user_agent ?? "Honjo-Diagnostics/0.2",
        },
      };
    }

    case "read_file_snippet": {
      if (typeof args.path !== "string") {
        return { ok: false, reason: "read_file_snippet requires path" };
      }
      const normPath = normalizeStrictPosixPath(args.path);
      if (!normPath || touchesForbiddenPrefix(normPath)) {
        return {
          ok: false,
          reason: "read_file_snippet path is invalid or touches a forbidden prefix",
        };
      }
      const inDocroot = isPathWithinRoot(normPath, docroot);
      const isScopedVhost = normPath === vhostPath;
      if (!inDocroot && !isScopedVhost) {
        return {
          ok: false,
          reason: `read_file_snippet path '${normPath}' is outside scoped docroot/vhost`,
        };
      }
      const startLine = args.start_line ?? 1;
      const endLine = args.end_line ?? Math.min(startLine + 99, 200);
      if (
        !Number.isInteger(startLine) ||
        !Number.isInteger(endLine) ||
        startLine < 1 ||
        endLine < startLine ||
        endLine - startLine + 1 > 200
      ) {
        return {
          ok: false,
          reason: "read_file_snippet line window must satisfy 1 <= start_line <= end_line and span <= 200 lines",
        };
      }
      return {
        ok: true,
        normalizedArgs: {
          path: normPath,
          start_line: startLine,
          end_line: endLine,
        },
      };
    }

    case "list_recent_modified": {
      const targetDocroot = normalizeStrictPosixPath(args.docroot ?? docroot);
      if (
        !targetDocroot ||
        touchesForbiddenPrefix(targetDocroot) ||
        !isPathWithinRoot(targetDocroot, docroot)
      ) {
        return {
          ok: false,
          reason: "list_recent_modified docroot must remain within scoped domain docroot",
        };
      }
      const hours = args.hours ?? 24;
      if (!Number.isInteger(hours) || hours < 1 || hours > 720) {
        return { ok: false, reason: "list_recent_modified hours must be 1..=720" };
      }
      return {
        ok: true,
        normalizedArgs: { docroot: targetDocroot, hours },
      };
    }

    case "check_persistence": {
      if (typeof args.user !== "string" || !LINUX_USER_REGEX.test(args.user)) {
        return { ok: false, reason: "check_persistence requires a valid POSIX username" };
      }
      return {
        ok: true,
        normalizedArgs: { user: args.user },
      };
    }

    case "tail_error_log": {
      const vhost = args.vhost ?? scope.domain;
      if (vhost.toLowerCase() !== scope.domain.toLowerCase()) {
        return {
          ok: false,
          reason: `tail_error_log vhost '${vhost}' must match scoped domain '${scope.domain}'`,
        };
      }
      const lines = args.lines ?? 50;
      if (!Number.isInteger(lines) || lines < 1 || lines > 100) {
        return { ok: false, reason: "tail_error_log lines must be 1..=100" };
      }
      return {
        ok: true,
        normalizedArgs: { vhost: scope.domain, lines },
      };
    }

    case "inspect_site_config": {
      const vhost = args.vhost ?? scope.domain;
      if (!isValidHostnameToken(vhost) || vhost.toLowerCase() !== scope.domain.toLowerCase()) {
        return {
          ok: false,
          reason: `inspect_site_config vhost '${vhost}' must be a valid hostname matching '${scope.domain}'`,
        };
      }
      return {
        ok: true,
        normalizedArgs: { vhost: scope.domain },
      };
    }

    case "tail_site_logs": {
      const vhost = args.vhost ?? scope.domain;
      if (!isValidHostnameToken(vhost) || vhost.toLowerCase() !== scope.domain.toLowerCase()) {
        return {
          ok: false,
          reason: `tail_site_logs vhost '${vhost}' must be a valid hostname matching '${scope.domain}'`,
        };
      }
      const lines = args.lines ?? 50;
      if (!Number.isInteger(lines) || lines < 1 || lines > 100) {
        return { ok: false, reason: "tail_site_logs lines must be 1..=100" };
      }
      return {
        ok: true,
        normalizedArgs: { vhost: scope.domain, lines },
      };
    }

    case "check_node_services": {
      return {
        ok: true,
        normalizedArgs: {},
      };
    }

    case "list_site_files": {
      const subpath = typeof args.subpath === "string" ? args.subpath.trim() : "";
      if (!isSafeRelativeSubpath(subpath)) {
        return { ok: false, reason: "list_site_files subpath must be a safe relative path" };
      }
      const maxDepth = args.max_depth ?? 2;
      if (!Number.isInteger(maxDepth) || maxDepth < 1 || maxDepth > 3) {
        return { ok: false, reason: "list_site_files max_depth must be 1..=3" };
      }
      return {
        ok: true,
        normalizedArgs: { vhost: scope.domain, subpath, max_depth: maxDepth },
      };
    }

    case "read_site_file": {
      const rel = typeof args.relative_path === "string" ? args.relative_path.trim() : "";
      if (rel.length === 0 || !isSafeRelativeSubpath(rel)) {
        return { ok: false, reason: "read_site_file requires a safe relative_path" };
      }
      const startLine = args.start_line ?? 1;
      const maxLines = args.max_lines ?? 120;
      if (!Number.isInteger(startLine) || startLine < 1 || startLine > 100_000) {
        return { ok: false, reason: "read_site_file start_line must be >= 1" };
      }
      if (!Number.isInteger(maxLines) || maxLines < 1 || maxLines > 200) {
        return { ok: false, reason: "read_site_file max_lines must be 1..=200" };
      }
      return {
        ok: true,
        normalizedArgs: {
          vhost: scope.domain,
          relative_path: rel,
          start_line: startLine,
          max_lines: maxLines,
        },
      };
    }

    case "search_site_files": {
      const query = typeof args.query === "string" ? args.query : "";
      if (query.trim().length === 0 || query.length > 200) {
        return { ok: false, reason: "search_site_files query must be 1..=200 chars" };
      }
      const subpath = typeof args.subpath === "string" ? args.subpath.trim() : "";
      if (!isSafeRelativeSubpath(subpath)) {
        return { ok: false, reason: "search_site_files subpath must be a safe relative path" };
      }
      return {
        ok: true,
        normalizedArgs: { vhost: scope.domain, query, subpath },
      };
    }
  }
}

function isSafeRelativeSubpath(value: string): boolean {
  if (value.length === 0) {
    return true;
  }
  if (
    value.length > 1024 ||
    value.startsWith("/") ||
    value.includes("\0") ||
    value.includes("\\")
  ) {
    return false;
  }
  return value.split("/").every((seg) => seg !== ".." && seg !== ".");
}

function isValidHostnameToken(value: string): boolean {
  return (
    value.length > 0 &&
    value.length <= 253 &&
    !value.includes("..") &&
    !value.includes("/") &&
    !value.includes("\\") &&
    /^[a-zA-Z0-9.-]+$/.test(value)
  );
}
