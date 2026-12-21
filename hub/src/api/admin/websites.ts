import { canAccessDomain } from "../../auth/rbac.ts";
import type { HubRepository } from "../../db/repository.ts";
import type { VerifiedAdminIdentity } from "../../security/admin-auth.ts";
import type { AdminHttpResponse } from "./acc.ts";

export interface WebsiteInventoryEntry {
  readonly node_id: string;
  readonly agent_version: string | null;
  readonly domain: string;
  readonly is_live: boolean | null;
  readonly live_reason: string | null;
  readonly php_runtime: string | null;
  readonly php_source: string | null;
  readonly docroot: string;
  readonly web_server: string;
  readonly ssl_enabled: boolean;
  readonly cert_file: string | null;
}

export async function handleListWebsites(
  repository: HubRepository,
  identity?: VerifiedAdminIdentity,
): Promise<AdminHttpResponse> {
  const assets = await repository.listAssetNodes();
  const websites: WebsiteInventoryEntry[] = [];
  const webhostCounts = new Map<string, number>();
  const phpSet = new Set<string>();

  for (const asset of assets) {
    const nodeId = asset.node.id;
    const agentVersion = asset.node.agentVersion || null;
    let visibleCount = 0;

    for (const d of asset.domains) {
      if (identity && !canAccessDomain(identity, nodeId, d.domain)) {
        continue;
      }
      visibleCount += 1;
      const ext = d as unknown as {
        isLive?: boolean | null;
        is_live?: boolean | null;
        liveReason?: string | null;
        live_reason?: string | null;
        phpRuntime?: string | null;
        php_runtime?: string | null;
        phpSource?: string | null;
        php_source?: string | null;
        sslEnabled?: boolean | null;
        ssl_enabled?: boolean | null;
        certFile?: string | null;
        cert_file?: string | null;
      };
      const phpRuntime = ext.phpRuntime ?? ext.php_runtime ?? d.runtimeVersion ?? null;
      if (phpRuntime) {
        phpSet.add(phpRuntime);
      }
      const rawIsLive = ext.isLive ?? ext.is_live ?? null;
      const liveReason = ext.liveReason ?? ext.live_reason ?? null;
      const rawSsl = ext.sslEnabled ?? ext.ssl_enabled ?? null;
      const certFile = ext.certFile ?? ext.cert_file ?? null;
      const sslEnabled =
        typeof rawSsl === "boolean"
          ? rawSsl
          : Boolean(certFile) ||
            (typeof liveReason === "string" && liveReason.toLowerCase().includes("ssl"));
      const expandedDocroot = d.docroot
        .replace(/\$VH_NAME/g, d.domain)
        .replace(/\$VH_ROOT/g, `/home/${d.domain}`)
        .replace(/\$SERVER_ROOT/g, "/usr/local/lsws");
      websites.push({
        node_id: nodeId,
        agent_version: agentVersion,
        domain: d.domain,
        is_live: typeof rawIsLive === "boolean" ? rawIsLive : null,
        live_reason: liveReason,
        php_runtime: phpRuntime,
        php_source: ext.phpSource ?? ext.php_source ?? null,
        docroot: expandedDocroot,
        web_server: d.webServer,
        ssl_enabled: sslEnabled,
        cert_file: certFile,
      });
    }
    if (visibleCount > 0) {
      webhostCounts.set(nodeId, visibleCount);
    }
  }

  websites.sort(
    (a, b) => a.node_id.localeCompare(b.node_id) || a.domain.localeCompare(b.domain),
  );

  const liveCount = websites.filter((w) => w.is_live === true).length;
  const inactiveCount = websites.filter((w) => w.is_live === false).length;
  const webhosts = [...webhostCounts.entries()]
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([node_id, site_count]) => ({ node_id, site_count }));
  const phpRuntimes = [...phpSet].sort();

  return {
    statusCode: 200,
    body: {
      summary: {
        total: websites.length,
        live: liveCount,
        inactive: inactiveCount,
      },
      webhosts,
      php_runtimes: phpRuntimes,
      websites,
    },
  };
}
