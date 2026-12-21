import { forbiddenResponse, getEffectiveScope } from "../../auth/rbac.ts";
import type {
  HubRepository,
  ReportArtifactRecord,
} from "../../db/repository.ts";
import { readReportFile } from "../../engine/reports/artifact-store.ts";
import type { VerifiedAdminIdentity } from "../../security/admin-auth.ts";
import type { AdminHttpResponse } from "./acc.ts";

export function serializeReportArtifact(
  artifact: ReportArtifactRecord,
): Record<string, unknown> {
  const sheets = Array.isArray(artifact.summaryJson["sheets"])
    ? (artifact.summaryJson["sheets"] as unknown[]).filter(
        (s): s is string => typeof s === "string",
      )
    : [];
  return {
    id: artifact.id,
    report_type: artifact.reportType,
    title: artifact.title,
    period_start: artifact.periodStart.toISOString(),
    period_end: artifact.periodEnd.toISOString(),
    filename: artifact.filename,
    mime_type: artifact.mimeType,
    byte_size: artifact.byteSize,
    sheets,
    created_at: artifact.createdAt.toISOString(),
    download_url: `/api/admin/reports/${encodeURIComponent(artifact.id)}/download`,
  };
}

function safeDownloadFilename(filename: string): string {
  const cleaned = filename.replace(/["\\\r\n]/g, "_").trim();
  return cleaned.length > 0 ? cleaned : "report.xlsx";
}

export async function handleListReports(
  repository: HubRepository,
  admin?: VerifiedAdminIdentity,
): Promise<AdminHttpResponse> {
  if (admin) {
    const scope = getEffectiveScope(admin);
    if (scope.role !== "admin" && !scope.allAccess) {
      return forbiddenResponse("Fleet-wide Laptri reports require admin or all-access permissions.");
    }
  }
  const artifacts = await repository.listReportArtifacts();
  return {
    statusCode: 200,
    body: { reports: artifacts.map(serializeReportArtifact) },
  };
}

export async function handleDownloadReport(
  admin: VerifiedAdminIdentity,
  reportId: string,
  repository: HubRepository,
  now: Date = new Date(),
): Promise<AdminHttpResponse> {
  const scope = getEffectiveScope(admin);
  if (scope.role !== "admin" && !scope.allAccess) {
    return forbiddenResponse("Fleet-wide Laptri reports require admin or all-access permissions.");
  }
  const artifact = await repository.getReportArtifact(reportId);
  if (!artifact) {
    return { statusCode: 404, body: { error: "report_not_found" } };
  }
  let bytes: Buffer;
  try {
    bytes = await readReportFile(artifact.storagePath);
  } catch {
    return { statusCode: 404, body: { error: "report_file_missing" } };
  }
  await repository.appendAuditLog(
    {
      actorType: "admin",
      actorId: admin.adminId,
      action: "report.downloaded",
      metadataJson: {
        report_id: artifact.id,
        report_type: artifact.reportType,
        filename: artifact.filename,
        byte_size: artifact.byteSize,
      },
    },
    now,
  );
  return {
    statusCode: 200,
    body: {},
    rawBody: bytes,
    contentType: artifact.mimeType,
    headers: {
      "content-disposition": `attachment; filename="${safeDownloadFilename(artifact.filename)}"`,
    },
  };
}
