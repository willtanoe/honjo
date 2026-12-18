import {
  validateDiagnosticResult,
  validateExecutionResult,
} from "../../contracts/validator.ts";
import type { AgentRepository } from "../../db/repository.ts";
import type { VerifiedAgentIdentity } from "../../security/mtls.ts";
import type { AgentHttpResponse } from "./heartbeat.ts";

// Dispatches queued read-only DiagnosticTasks, then an approved signed ExecutionBundle.
export async function handleAgentNextJob(
  identity: VerifiedAgentIdentity,
  repository: AgentRepository,
): Promise<AgentHttpResponse> {
  const nextTask = repository.claimNextDiagnosticJob
    ? await repository.claimNextDiagnosticJob(identity)
    : null;
  if (nextTask) {
    return {
      statusCode: 200,
      body: {
        node_id: identity.nodeId,
        job: nextTask,
      },
    };
  }

  if (repository.claimNextApprovedExecutionJob) {
    const bundle = await repository.claimNextApprovedExecutionJob(identity);
    if (bundle) {
      return {
        statusCode: 200,
        body: {
          node_id: identity.nodeId,
          job: { ...bundle },
        },
      };
    }
  }

  return {
    statusCode: 200,
    body: { node_id: identity.nodeId, job: null },
  };
}

function isExecutionResultPayload(raw: unknown): boolean {
  if (typeof raw !== "object" || raw === null) {
    return false;
  }
  const obj = raw as Record<string, unknown>;
  return (
    typeof obj["action_type"] === "string" &&
    typeof obj["job_id"] === "string" &&
    typeof obj["status"] === "string" &&
    obj["status"] !== "ok" &&
    obj["status"] !== "denied_policy" &&
    obj["status"] !== "error"
  );
}

export async function handleAgentJobResult(
  identity: VerifiedAgentIdentity,
  jobId: string,
  rawJsonBody: unknown,
  repository: AgentRepository,
): Promise<AgentHttpResponse> {
  if (isExecutionResultPayload(rawJsonBody)) {
    const executionValidation = validateExecutionResult(rawJsonBody);
    if (!executionValidation.ok) {
      return {
        statusCode: 400,
        body: {
          error: "invalid_execution_result",
          details: executionValidation.errors,
        },
      };
    }
    if (executionValidation.data.job_id !== jobId) {
      return { statusCode: 400, body: { error: "job_id_mismatch" } };
    }
    if (!repository.completeExecutionJob) {
      return { statusCode: 404, body: { error: "execution_job_not_found" } };
    }
    if (repository.getAccJob) {
      const existing = await repository.getAccJob(jobId);
      if (!existing || existing.nodeId !== identity.nodeId) {
        return { statusCode: 404, body: { error: "execution_job_not_found" } };
      }
      if (existing.status !== "running") {
        return {
          statusCode: 409,
          body: { error: "job_not_running", current_status: existing.status },
        };
      }
      if (existing.actionType !== executionValidation.data.action_type) {
        return { statusCode: 400, body: { error: "action_type_mismatch" } };
      }
      if (
        executionValidation.data.status === "verified" &&
        executionValidation.data.precondition_digest_observed.toLowerCase() !==
          existing.preconditionDigest.toLowerCase()
      ) {
        return {
          statusCode: 409,
          body: { error: "precondition_digest_mismatch" },
        };
      }
    }
    const updated = await repository.completeExecutionJob(
      identity,
      jobId,
      executionValidation.data,
    );
    if (!updated) {
      return { statusCode: 404, body: { error: "execution_job_not_found" } };
    }
    return {
      statusCode: 200,
      body: {
        status: "ok",
        node_id: identity.nodeId,
        job_id: updated.id,
        execution_status: updated.status,
      },
    };
  }

  const validation = validateDiagnosticResult(rawJsonBody);
  if (!validation.ok) {
    return {
      statusCode: 400,
      body: {
        error: "invalid_diagnostic_result",
        details: validation.errors,
      },
    };
  }

  if (!repository.completeDiagnosticJob) {
    return {
      statusCode: 404,
      body: { error: "diagnostic_job_not_found" },
    };
  }

  const completed = await repository.completeDiagnosticJob(
    identity,
    jobId,
    validation.data,
  );
  if (!completed) {
    return {
      statusCode: 404,
      body: { error: "diagnostic_job_not_found" },
    };
  }

  return {
    statusCode: 200,
    body: {
      status: "ok",
      node_id: identity.nodeId,
      job_id: completed.id,
      diagnostic_status: completed.status,
    },
  };
}
