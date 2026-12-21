import type { HubRepository } from "../../db/repository.ts";
import {
  type fetchLatestReleaseVersion,
  getReleaseMirrorStatus,
  syncReleaseFromGitHub,
} from "../../release-sync.ts";
import type { VerifiedAdminIdentity } from "../../security/admin-auth.ts";
import type { AdminHttpResponse } from "./acc.ts";

export interface ReleasesApiOptions {
  readonly releasesDir: string;
  readonly repo?: string;
  readonly githubToken?: string;
  readonly releasePubkey?: string;
  readonly allowUnsigned?: boolean;
  readonly canSignUpdates?: boolean;
  readonly syncFn?: typeof syncReleaseFromGitHub;
  readonly latestVersionFn?: typeof fetchLatestReleaseVersion;
}

export async function handleGetReleaseMirrorStatus(
  options: ReleasesApiOptions,
  canSignUpdates?: boolean,
): Promise<AdminHttpResponse> {
  // Strictly local mirror status — never perform passive GitHub API calls on Health page load.
  const status = getReleaseMirrorStatus(options.releasesDir, options.repo);
  return {
    statusCode: 200,
    body: {
      ...status,
      mirrored_version: status.version,
      latest_version: status.version,
      can_sign_updates: canSignUpdates ?? options.canSignUpdates ?? false,
    },
  };
}

export async function handleSyncReleaseMirror(
  admin: VerifiedAdminIdentity,
  parsedBody: unknown,
  repository: HubRepository,
  options: ReleasesApiOptions,
): Promise<AdminHttpResponse> {
  const body =
    parsedBody && typeof parsedBody === "object"
      ? (parsedBody as Record<string, unknown>)
      : {};
  const tag = typeof body["tag"] === "string" && body["tag"].trim().length > 0
    ? body["tag"].trim()
    : undefined;

  try {
    if (options.allowUnsigned && process.env["NODE_ENV"] === "production") {
      throw new Error("allowUnsigned releases are forbidden when NODE_ENV=production");
    }
    const syncImpl = options.syncFn ?? syncReleaseFromGitHub;
    const result = await syncImpl({
      releasesDir: options.releasesDir,
      ...(options.repo ? { repo: options.repo } : {}),
      ...(tag ? { tag } : {}),
      ...(options.githubToken ? { githubToken: options.githubToken } : {}),
      ...(options.releasePubkey ? { releasePubkey: options.releasePubkey } : {}),
      ...(options.allowUnsigned !== undefined && process.env["NODE_ENV"] !== "production"
        ? { allowUnsigned: options.allowUnsigned }
        : {}),
    });

    await repository.appendAuditLog({
      actorType: "admin",
      actorId: admin.adminId,
      action: "admin.releases.synced",
      metadataJson: {
        version: result.version,
        sha256: result.sha256,
        files: [...result.files],
      },
    });

    return {
      statusCode: 200,
      body: {
        ready: true,
        ...result,
      },
    };
  } catch (err) {
    return {
      statusCode: 502,
      body: {
        error: "release_sync_failed",
        message: err instanceof Error ? err.message : "Failed to sync release from GitHub",
      },
    };
  }
}
