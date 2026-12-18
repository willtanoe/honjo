import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type {
  DiagnosticResult,
  DiagnosticTask,
  ExecutionBundle,
  ExecutionResult,
  HealthHeartbeatPayload,
  HeartbeatPayload,
  LlmTriageOutput,
  LaptriNarrative,
  SelfUpdateManifest,
  TelemetryPayload,
} from "./types.ts";

interface JsonSchemaNode {
  readonly $ref?: string;
  readonly $defs?: Readonly<Record<string, JsonSchemaNode>>;
  readonly type?: string | readonly string[];
  readonly const?: unknown;
  readonly enum?: readonly unknown[];
  readonly required?: readonly string[];
  readonly additionalProperties?: boolean;
  readonly properties?: Readonly<Record<string, JsonSchemaNode>>;
  readonly items?: JsonSchemaNode;
  readonly minItems?: number;
  readonly maxItems?: number;
  readonly minLength?: number;
  readonly maxLength?: number;
  readonly minimum?: number;
  readonly maximum?: number;
  readonly pattern?: string;
  readonly format?: string;
}

export type ValidationResult<T> =
  | { readonly ok: true; readonly data: T }
  | { readonly ok: false; readonly errors: readonly string[] };

const MODULE_DIR = dirname(fileURLToPath(import.meta.url));
const CONTRACTS_DIR = resolve(MODULE_DIR, "../../../contracts/json-schema");

export const TELEMETRY_RAW_SCHEMA = JSON.parse(
  readFileSync(resolve(CONTRACTS_DIR, "telemetry.schema.json"), "utf8"),
) as JsonSchemaNode;

export const HEARTBEAT_RAW_SCHEMA = JSON.parse(
  readFileSync(resolve(CONTRACTS_DIR, "heartbeat.schema.json"), "utf8"),
) as JsonSchemaNode;

export const JOB_BUNDLE_RAW_SCHEMA = JSON.parse(
  readFileSync(resolve(CONTRACTS_DIR, "job-bundle.schema.json"), "utf8"),
) as JsonSchemaNode;

export const LLM_TRIAGE_RAW_SCHEMA = JSON.parse(
  readFileSync(resolve(CONTRACTS_DIR, "llm-triage.schema.json"), "utf8"),
) as JsonSchemaNode;

export const SELF_UPDATE_RAW_SCHEMA = JSON.parse(
  readFileSync(resolve(CONTRACTS_DIR, "self-update.schema.json"), "utf8"),
) as JsonSchemaNode;

export const LAPTRI_NARRATIVE_RAW_SCHEMA = JSON.parse(
  readFileSync(resolve(CONTRACTS_DIR, "laptri-narrative.schema.json"), "utf8"),
) as JsonSchemaNode;

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

const RFC3339_REGEX =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;

function resolveRef(root: JsonSchemaNode, ref: string): JsonSchemaNode {
  const prefix = "#/$defs/";
  if (!ref.startsWith(prefix)) {
    throw new Error(`Unsupported JSON Schema $ref: ${ref}`);
  }
  const defName = ref.slice(prefix.length);
  const target = root.$defs?.[defName];
  if (!target) {
    throw new Error(`Missing JSON Schema $defs entry: ${defName}`);
  }
  return target;
}

function matchesPrimitiveType(value: unknown, expected: string): boolean {
  switch (expected) {
    case "null":
      return value === null;
    case "boolean":
      return typeof value === "boolean";
    case "string":
      return typeof value === "string";
    case "number":
      return typeof value === "number" && Number.isFinite(value);
    case "integer":
      return typeof value === "number" && Number.isInteger(value);
    case "array":
      return Array.isArray(value);
    case "object":
      return typeof value === "object" && value !== null && !Array.isArray(value);
    default:
      return false;
  }
}

function validateNode(
  root: JsonSchemaNode,
  schema: JsonSchemaNode,
  value: unknown,
  path: string,
  errors: string[],
): void {
  const active = schema.$ref ? resolveRef(root, schema.$ref) : schema;

  if (active.type !== undefined) {
    const allowedTypes = Array.isArray(active.type)
      ? active.type
      : [active.type];
    const matched = allowedTypes.some((t) => matchesPrimitiveType(value, t));
    if (!matched) {
      errors.push(`${path}: expected type ${allowedTypes.join("|")}`);
      return;
    }
  }

  if (active.const !== undefined && value !== active.const) {
    errors.push(`${path}: must equal ${JSON.stringify(active.const)}`);
  }

  if (active.enum !== undefined && !active.enum.includes(value)) {
    errors.push(`${path}: value not in allowed enum`);
  }

  if (typeof value === "string") {
    if (active.minLength !== undefined && value.length < active.minLength) {
      errors.push(`${path}: length < ${active.minLength}`);
    }
    if (active.maxLength !== undefined && value.length > active.maxLength) {
      errors.push(`${path}: length > ${active.maxLength}`);
    }
    if (active.pattern !== undefined) {
      const regex = new RegExp(active.pattern);
      if (!regex.test(value)) {
        errors.push(`${path}: does not match required pattern`);
      }
    }
    if (active.format === "uuid" && !UUID_REGEX.test(value)) {
      errors.push(`${path}: invalid uuid format`);
    }
    if (active.format === "date-time") {
      if (!RFC3339_REGEX.test(value) || Number.isNaN(Date.parse(value))) {
        errors.push(`${path}: invalid RFC3339 date-time format`);
      }
    }
  } else if (typeof value === "number") {
    if (active.minimum !== undefined && value < active.minimum) {
      errors.push(`${path}: value < ${active.minimum}`);
    }
    if (active.maximum !== undefined && value > active.maximum) {
      errors.push(`${path}: value > ${active.maximum}`);
    }
  } else if (Array.isArray(value)) {
    if (active.minItems !== undefined && value.length < active.minItems) {
      errors.push(`${path}: array length < ${active.minItems}`);
    }
    if (active.maxItems !== undefined && value.length > active.maxItems) {
      errors.push(`${path}: array length > ${active.maxItems}`);
    }
    if (active.items !== undefined) {
      for (let i = 0; i < value.length; i += 1) {
        validateNode(root, active.items, value[i], `${path}[${i}]`, errors);
        if (errors.length >= 25) {
          return;
        }
      }
    }
  } else if (typeof value === "object" && value !== null) {
    const record = value as Record<string, unknown>;
    const props = active.properties ?? {};

    if (active.required) {
      for (const reqKey of active.required) {
        if (!Object.prototype.hasOwnProperty.call(record, reqKey)) {
          errors.push(`${path}.${reqKey}: required property missing`);
        }
      }
    }

    if (active.additionalProperties === false) {
      for (const key of Object.keys(record)) {
        if (!Object.prototype.hasOwnProperty.call(props, key)) {
          errors.push(`${path}.${key}: unexpected property is not allowed`);
        }
      }
    }

    for (const [key, propSchema] of Object.entries(props)) {
      if (Object.prototype.hasOwnProperty.call(record, key)) {
        validateNode(root, propSchema, record[key], `${path}.${key}`, errors);
        if (errors.length >= 25) {
          return;
        }
      }
    }
  }
}

export function validateHeartbeat(
  input: unknown,
): ValidationResult<HealthHeartbeatPayload> {
  const errors: string[] = [];
  validateNode(HEARTBEAT_RAW_SCHEMA, HEARTBEAT_RAW_SCHEMA, input, "$", errors);
  if (errors.length > 0) {
    return { ok: false, errors };
  }
  return { ok: true, data: input as HealthHeartbeatPayload };
}

export function validateHeartbeatPayload(
  input: unknown,
): ValidationResult<HeartbeatPayload> {
  const schema = resolveRef(TELEMETRY_RAW_SCHEMA, "#/$defs/HeartbeatPayload");
  const errors: string[] = [];
  validateNode(TELEMETRY_RAW_SCHEMA, schema, input, "$", errors);
  if (errors.length > 0) {
    return { ok: false, errors };
  }
  return { ok: true, data: input as HeartbeatPayload };
}

export function validateTelemetryPayload(
  input: unknown,
): ValidationResult<TelemetryPayload> {
  const errors: string[] = [];
  validateNode(TELEMETRY_RAW_SCHEMA, TELEMETRY_RAW_SCHEMA, input, "$", errors);
  if (errors.length > 0) {
    return { ok: false, errors };
  }
  return { ok: true, data: input as TelemetryPayload };
}

export function validateExecutionBundle(
  input: unknown,
): ValidationResult<ExecutionBundle> {
  const errors: string[] = [];
  validateNode(JOB_BUNDLE_RAW_SCHEMA, JOB_BUNDLE_RAW_SCHEMA, input, "$", errors);
  if (errors.length > 0) {
    return { ok: false, errors };
  }
  return { ok: true, data: input as ExecutionBundle };
}

export function validateDiagnosticTask(
  input: unknown,
): ValidationResult<DiagnosticTask> {
  const schema = resolveRef(JOB_BUNDLE_RAW_SCHEMA, "#/$defs/DiagnosticTask");
  const errors: string[] = [];
  validateNode(JOB_BUNDLE_RAW_SCHEMA, schema, input, "$", errors);
  if (errors.length > 0) {
    return { ok: false, errors };
  }
  return { ok: true, data: input as DiagnosticTask };
}

export function validateDiagnosticResult(
  input: unknown,
): ValidationResult<DiagnosticResult> {
  const schema = resolveRef(JOB_BUNDLE_RAW_SCHEMA, "#/$defs/DiagnosticResult");
  const errors: string[] = [];
  validateNode(JOB_BUNDLE_RAW_SCHEMA, schema, input, "$", errors);
  if (errors.length > 0) {
    return { ok: false, errors };
  }
  return { ok: true, data: input as DiagnosticResult };
}

export function validateLlmTriageOutput(
  input: unknown,
): ValidationResult<LlmTriageOutput> {
  const errors: string[] = [];
  validateNode(LLM_TRIAGE_RAW_SCHEMA, LLM_TRIAGE_RAW_SCHEMA, input, "$", errors);
  if (errors.length > 0) {
    return { ok: false, errors };
  }
  return { ok: true, data: input as LlmTriageOutput };
}

export function validateExecutionResult(
  input: unknown,
): ValidationResult<ExecutionResult> {
  const schema = resolveRef(JOB_BUNDLE_RAW_SCHEMA, "#/$defs/ExecutionResult");
  const errors: string[] = [];
  validateNode(JOB_BUNDLE_RAW_SCHEMA, schema, input, "$", errors);
  if (errors.length > 0) {
    return { ok: false, errors };
  }
  return { ok: true, data: input as ExecutionResult };
}

export function validateSelfUpdateManifest(
  input: unknown,
): ValidationResult<SelfUpdateManifest> {
  const errors: string[] = [];
  validateNode(SELF_UPDATE_RAW_SCHEMA, SELF_UPDATE_RAW_SCHEMA, input, "$", errors);
  if (errors.length > 0) {
    return { ok: false, errors };
  }
  return { ok: true, data: input as SelfUpdateManifest };
}

export function validateLaptriNarrative(
  input: unknown,
): ValidationResult<LaptriNarrative> {
  const errors: string[] = [];
  validateNode(LAPTRI_NARRATIVE_RAW_SCHEMA, LAPTRI_NARRATIVE_RAW_SCHEMA, input, "$", errors);
  if (errors.length > 0) {
    return { ok: false, errors };
  }
  return { ok: true, data: input as LaptriNarrative };
}
