// End-to-end Laptri generation: deterministic aggregate -> narrative draft -> XLSX -> artifact row.
// Read-only with respect to hosting servers: never enqueues any agent diagnostic or execution job.

import type { LaptriNarrative } from "../../contracts/types.ts";
import type {
  HubRepository,
  ReportArtifactRecord,
} from "../../db/repository.ts";
import { storeReportFile } from "./artifact-store.ts";
import {
  aggregateLaptri,
  resolveReportPeriod,
  type LaptriAggregate,
} from "./aggregator.ts";
import {
  createDeterministicNarrativeDrafter,
  type LaptriNarrativeDrafter,
} from "./drafter.ts";
import {
  buildLaptriFilename,
  buildLaptriXlsx,
  LAPTRI_SHEET_NAMES,
  LAPTRI_XLSX_MIME,
} from "./xlsx-builder.ts";

export interface GenerateLaptriInput {
  readonly periodStart: string;
  readonly periodEnd: string;
  readonly title?: string;
  readonly chatSessionId?: string | null;
  readonly chatMessageId?: string | null;
  readonly actor: string;
}

export interface GeneratedLaptri {
  readonly artifact: ReportArtifactRecord;
  readonly aggregate: LaptriAggregate;
  readonly narrative: LaptriNarrative;
  readonly sheets: readonly string[];
}

export async function generateLaptriXlsx(
  repository: HubRepository,
  input: GenerateLaptriInput,
  drafter: LaptriNarrativeDrafter = createDeterministicNarrativeDrafter(),
  now: Date = new Date(),
): Promise<GeneratedLaptri> {
  const period = resolveReportPeriod(input.periodStart, input.periodEnd);
  const title = (input.title ?? "").trim() || `Laporan Triwulanan Honjo ${input.periodStart} s/d ${input.periodEnd}`;
  const aggregate = await aggregateLaptri(repository, period, now);
  const narrative = await drafter.draft({ aggregate, title });
  const xlsx = buildLaptriXlsx(aggregate, narrative, title);
  const filename = buildLaptriFilename(input.periodStart, input.periodEnd);
  const storagePath = await storeReportFile(filename, xlsx);

  const artifact = await repository.createReportArtifact(
    {
      chatSessionId: input.chatSessionId ?? null,
      chatMessageId: input.chatMessageId ?? null,
      reportType: "laptri",
      title,
      periodStart: period.periodStart,
      periodEnd: period.periodEnd,
      filename,
      mimeType: LAPTRI_XLSX_MIME,
      byteSize: xlsx.length,
      storagePath,
      summaryJson: {
        fleet: aggregate.fleet,
        itop_sync: aggregate.itop_sync,
        findings_by_severity: aggregate.findings_by_severity,
        jobs_by_status: aggregate.jobs_by_status,
        sheets: [...LAPTRI_SHEET_NAMES],
      },
    },
    now,
  );

  await repository.appendAuditLog(
    {
      actorType: "admin",
      actorId: input.actor,
      action: "report.laptri_generated",
      metadataJson: {
        report_id: artifact.id,
        filename,
        period_start: aggregate.period_start,
        period_end: aggregate.period_end,
        byte_size: artifact.byteSize,
        sheets: [...LAPTRI_SHEET_NAMES],
        chat_session_id: input.chatSessionId ?? null,
      },
    },
    now,
  );

  return { artifact, aggregate, narrative, sheets: LAPTRI_SHEET_NAMES };
}
