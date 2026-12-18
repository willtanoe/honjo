// Turns deterministic aggregate facts into an executive narrative via Direct LLM API
// Structured Output. The prompt contains only aggregate numbers/facts, and output is
// validated against contracts/json-schema/laptri-narrative.schema.json.

import type { LaptriNarrative } from "../../contracts/types.ts";
import { validateLaptriNarrative } from "../../contracts/validator.ts";
import type { LaptriAggregate } from "./aggregator.ts";

export interface LaptriDrafterInput {
  readonly aggregate: LaptriAggregate;
  readonly title: string;
}

export interface LaptriNarrativeDrafter {
  draft(input: LaptriDrafterInput): Promise<LaptriNarrative>;
}

export type NarrativeLlmCaller = (input: {
  readonly facts: Record<string, unknown>;
}) => Promise<unknown>;

const MAX_FACTS_CHARS = 12_000;

export function buildFactsForNarrative(aggregate: LaptriAggregate): Record<string, unknown> {
  return {
    period_start: aggregate.period_start,
    period_end: aggregate.period_end,
    fleet: aggregate.fleet,
    itop_sync: aggregate.itop_sync,
    findings_by_severity: aggregate.findings_by_severity,
    jobs_by_status: aggregate.jobs_by_status,
    audit_actions: aggregate.audit_actions,
    assets: aggregate.assets.map((asset) => ({
      node_id: asset.node_id,
      asset_name: asset.asset_name,
      serial_number: asset.serial_number,
      ip: asset.ip,
      os: asset.os,
      brand: asset.brand,
      model: asset.model,
      sync_status: asset.sync_status,
      services_count: asset.services_count,
      domains_count: asset.domains_count,
    })),
    incidents: aggregate.incidents.map((incident) => ({
      id: incident.id,
      node_id: incident.node_id,
      severity: incident.severity,
      status: incident.status,
      action_type: incident.action_type,
      execution_status: incident.execution_status,
      rollback_performed: incident.rollback_performed,
    })),
  };
}

function deterministicNarrative(aggregate: LaptriAggregate, title: string): LaptriNarrative {
  const fleet = aggregate.fleet;
  const servers = aggregate.itop_sync.servers;
  const highlights = [
    `Total nodes: ${fleet.total_nodes} (${fleet.online_nodes} online), domains inventory: ${fleet.domains_inventory}, asset profiles: ${fleet.asset_profiles}.`,
    `Findings in period: ${fleet.findings_in_period}; ACC jobs in period: ${fleet.jobs_in_period}; audit logs in period: ${fleet.audit_logs_in_period}.`,
  ];
  if (servers) {
    highlights.push(
      `iTop server sync: SYNCED=${servers.synced}, DRIFT=${servers.drift}, NEW=${servers.new}, ORPHAN=${servers.orphan}.`,
    );
  }
  const anomalyFlags: string[] = [];
  for (const [severity, count] of Object.entries(aggregate.findings_by_severity)) {
    if (severity === "critical" || severity === "high") {
      anomalyFlags.push(`${count} ${severity} finding(s) recorded in period.`);
    }
  }
  if (servers && servers.drift > 0) {
    anomalyFlags.push(`${servers.drift} server(s) drifted from iTop baseline.`);
  }
  if (servers && servers.orphan > 0) {
    anomalyFlags.push(`${servers.orphan} iTop baseline server(s) not present in Honjo.`);
  }
  const rollbacks = aggregate.jobs.filter(
    (job) => job.executionResult?.rollback_performed === true,
  ).length;
  if (rollbacks > 0) {
    anomalyFlags.push(`${rollbacks} ACC job(s) required rollback in period.`);
  }
  const recommendations = [
    "Review DRIFT and ORPHAN rows before the next iTop baseline import.",
    "Keep pending ACC jobs reviewed within their TTL window.",
  ];
  return {
    executive_summary: `${title} for ${aggregate.period_start.slice(0, 10)} to ${aggregate.period_end.slice(0, 10)}: ${highlights.join(" ")}`,
    key_highlights: highlights,
    anomaly_flags: anomalyFlags,
    recommendations,
  };
}

export function createLlmNarrativeDrafter(caller: NarrativeLlmCaller): LaptriNarrativeDrafter {
  return {
    async draft(input: LaptriDrafterInput): Promise<LaptriNarrative> {
      const facts = buildFactsForNarrative(input.aggregate);
      const serialized = JSON.stringify(facts);
      if (serialized.length > MAX_FACTS_CHARS) {
        throw new Error(
          `Aggregate facts exceed narrative prompt budget (${serialized.length} > ${MAX_FACTS_CHARS})`,
        );
      }
      const raw = await caller({ facts });
      const validated = validateLaptriNarrative(raw);
      if (!validated.ok) {
        throw new Error(
          `LLM narrative violated laptri-narrative.schema.json: ${validated.errors.join("; ")}`,
        );
      }
      return validated.data;
    },
  };
}

export function createDeterministicNarrativeDrafter(): LaptriNarrativeDrafter {
  return {
    async draft(input: LaptriDrafterInput): Promise<LaptriNarrative> {
      return deterministicNarrative(input.aggregate, input.title);
    },
  };
}
