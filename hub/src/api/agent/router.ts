import type { AgentRepository } from "../../db/repository.ts";
import type { Ed25519BundleSigner } from "../../engine/signer/ed25519.ts";
import type { VerifiedAgentIdentity } from "../../security/mtls.ts";
import { type AgentHttpResponse, handleAgentHeartbeat } from "./heartbeat.ts";
import { handleAgentJobResult, handleAgentNextJob } from "./jobs.ts";
import { handleAgentTelemetry } from "./telemetry.ts";
import {
  AGENT_NEXT_UPDATE_PATH,
  handleAgentNextUpdate,
  handleAgentUpdateDownload,
  handleAgentUpdateStatus,
  isKnownAgentUpdateRoute,
  matchAgentUpdateDownloadPath,
  matchAgentUpdateStatusPath,
} from "./updates.ts";

export const AGENT_HEARTBEAT_PATH = "/api/agent/heartbeat";
export const AGENT_TELEMETRY_PATH = "/api/agent/telemetry";
export const AGENT_NEXT_JOB_PATH = "/api/agent/jobs/next";

const JOB_RESULT_PATH_REGEX =
  /^\/api\/agent\/jobs\/([0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})\/result$/i;

export function matchAgentJobResultPath(pathname: string): string | null {
  const match = JOB_RESULT_PATH_REGEX.exec(pathname);
  return match?.[1] ?? null;
}

export function isKnownAgentRoute(pathname: string): boolean {
  return (
    pathname === AGENT_HEARTBEAT_PATH ||
    pathname === AGENT_TELEMETRY_PATH ||
    pathname === AGENT_NEXT_JOB_PATH ||
    matchAgentJobResultPath(pathname) !== null ||
    isKnownAgentUpdateRoute(pathname)
  );
}

export async function routeAgentRequest(
  method: string | undefined,
  pathname: string,
  identity: VerifiedAgentIdentity,
  parsedBody: unknown,
  repository: AgentRepository,
  signer?: Ed25519BundleSigner,
): Promise<AgentHttpResponse> {
  if (pathname === AGENT_NEXT_UPDATE_PATH) {
    if (method !== "GET") {
      return { statusCode: 405, body: { error: "method_not_allowed" } };
    }
    return handleAgentNextUpdate(identity, repository, signer);
  }

  const updateVersion = matchAgentUpdateDownloadPath(pathname);
  if (updateVersion !== null) {
    if (method !== "GET") {
      return { statusCode: 405, body: { error: "method_not_allowed" } };
    }
    const download = await handleAgentUpdateDownload(
      identity,
      updateVersion,
      repository,
    );
    if (!download.artifact) {
      return { statusCode: 404, body: { error: "update_not_found" } };
    }
    return {
      statusCode: 200,
      body: {
        __binary: download.artifact.toString("base64"),
        __contentType: "application/octet-stream",
      },
    };
  }

  const statusVersion = matchAgentUpdateStatusPath(pathname);
  if (statusVersion !== null) {
    if (method !== "POST") {
      return { statusCode: 405, body: { error: "method_not_allowed" } };
    }
    return handleAgentUpdateStatus(identity, statusVersion, parsedBody);
  }

  if (pathname === AGENT_NEXT_JOB_PATH) {
    if (method !== "GET") {
      return { statusCode: 405, body: { error: "method_not_allowed" } };
    }
    return handleAgentNextJob(identity, repository);
  }

  const resultJobId = matchAgentJobResultPath(pathname);
  if (resultJobId !== null) {
    if (method !== "POST") {
      return { statusCode: 405, body: { error: "method_not_allowed" } };
    }
    return handleAgentJobResult(identity, resultJobId, parsedBody, repository);
  }

  if (
    pathname !== AGENT_HEARTBEAT_PATH &&
    pathname !== AGENT_TELEMETRY_PATH
  ) {
    return {
      statusCode: 404,
      body: { error: "not_found" },
    };
  }

  if (method !== "POST") {
    return {
      statusCode: 405,
      body: { error: "method_not_allowed" },
    };
  }

  if (pathname === AGENT_HEARTBEAT_PATH) {
    return handleAgentHeartbeat(identity, parsedBody, repository, signer);
  }

  return handleAgentTelemetry(identity, parsedBody, repository);
}
