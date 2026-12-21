import type { EnrollmentTokenRecord, HubRepository } from "../../db/repository.ts";
import {
  DEFAULT_ENROLLMENT_TTL_MINUTES,
  generateEnrollmentToken,
  isValidNodeId,
  MAX_ENROLLMENT_TTL_MINUTES,
  normalizeMonitoredServices,
} from "../../engine/enrollment/service.ts";
import type { VerifiedAdminIdentity } from "../../security/admin-auth.ts";
import type { AdminHttpResponse } from "./acc.ts";

export function serializeEnrollmentToken(
  record: EnrollmentTokenRecord,
  now: Date = new Date(),
): Record<string, unknown> {
  const status = record.usedAt
    ? "used"
    : record.expiresAt.getTime() <= now.getTime()
      ? "expired"
      : "active";
  return {
    id: record.id,
    node_id: record.nodeId,
    monitored_services: record.monitoredServices,
    created_by: record.createdBy,
    expires_at: record.expiresAt.toISOString(),
    used_at: record.usedAt ? record.usedAt.toISOString() : null,
    used_from_ip: record.usedFromIp,
    created_at: record.createdAt.toISOString(),
    status,
  };
}

export async function handleCreateEnrollment(
  admin: VerifiedAdminIdentity,
  parsedBody: unknown,
  repository: HubRepository,
  publicUrl: string,
): Promise<AdminHttpResponse> {
  if (!repository.createEnrollmentToken) {
    return {
      statusCode: 501,
      body: { error: "enrollment_not_supported" },
    };
  }
  const body =
    parsedBody && typeof parsedBody === "object"
      ? (parsedBody as Record<string, unknown>)
      : {};
  const nodeId = typeof body["node_id"] === "string" ? body["node_id"].trim() : "";
  if (!isValidNodeId(nodeId)) {
    return {
      statusCode: 400,
      body: {
        error: "invalid_node_id",
        message: "node_id must match ^[a-zA-Z0-9._-]{1,64}$",
      },
    };
  }

  let ttlMinutes = DEFAULT_ENROLLMENT_TTL_MINUTES;
  if (body["ttl_minutes"] !== undefined) {
    const parsedTtl = Number(body["ttl_minutes"]);
    if (
      !Number.isInteger(parsedTtl) ||
      parsedTtl < 1 ||
      parsedTtl > MAX_ENROLLMENT_TTL_MINUTES
    ) {
      return {
        statusCode: 400,
        body: {
          error: "invalid_ttl_minutes",
          message: `ttl_minutes must be an integer between 1 and ${MAX_ENROLLMENT_TTL_MINUTES}`,
        },
      };
    }
    ttlMinutes = parsedTtl;
  }

  let monitoredServices: string;
  try {
    monitoredServices = normalizeMonitoredServices(body["monitored_services"]);
  } catch (err) {
    return {
      statusCode: 400,
      body: {
        error: "invalid_monitored_services",
        message: err instanceof Error ? err.message : "Invalid monitored_services",
      },
    };
  }

  const now = new Date();
  const expiresAt = new Date(now.getTime() + ttlMinutes * 60_000);
  const { rawToken, tokenHash } = generateEnrollmentToken();

  const record = await repository.createEnrollmentToken(
    {
      nodeId,
      tokenHash,
      monitoredServices,
      createdBy: admin.adminId,
      expiresAt,
    },
    now,
  );

  await repository.appendAuditLog(
    {
      actorType: "admin",
      actorId: admin.adminId,
      action: "admin.enrollment.created",
      metadataJson: {
        enrollment_id: record.id,
        node_id: nodeId,
        monitored_services: monitoredServices,
        expires_at: expiresAt.toISOString(),
      },
    },
    now,
  );

  const normalizedPublic = publicUrl.replace(/\/+$/, "");
  const scriptUrl = `${normalizedPublic}/enroll/${rawToken}/install.sh`;
  const command = `curl -fsSL '${scriptUrl}' | sudo bash`;

  return {
    statusCode: 201,
    body: {
      enrollment_id: record.id,
      node_id: nodeId,
      monitored_services: monitoredServices,
      expires_at: expiresAt.toISOString(),
      script_url: scriptUrl,
      command,
    },
  };
}

export async function handleListEnrollments(
  repository: HubRepository,
): Promise<AdminHttpResponse> {
  if (!repository.listEnrollmentTokens) {
    return { statusCode: 200, body: { enrollments: [] } };
  }
  const now = new Date();
  const rows = await repository.listEnrollmentTokens(50);
  return {
    statusCode: 200,
    body: {
      enrollments: rows.map((row) => serializeEnrollmentToken(row, now)),
    },
  };
}
