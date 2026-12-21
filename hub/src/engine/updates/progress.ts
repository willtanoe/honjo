export type UpdateStage =
  | "queued"
  | "downloading"
  | "verifying"
  | "restarting"
  | "completed"
  | "failed";

export interface ActiveUpdateProgress {
  readonly target_version: string;
  readonly stage: UpdateStage;
  readonly progress_pct: number;
  readonly stage_label: string;
  readonly error_message: string | null;
  readonly updated_at: string;
}

const COMPLETED_DISPLAY_TTL_MS = 15_000;
const FAILED_DISPLAY_TTL_MS = 60_000;
const MAX_PROGRESS_ENTRIES = 5_000;

interface InternalEntry {
  targetVersion: string;
  stage: UpdateStage;
  progressPct: number;
  stageLabel: string;
  errorMessage: string | null;
  updatedAtMs: number;
}

const progressByNode = new Map<string, InternalEntry>();

function pruneProgressCache(nowMs: number): void {
  if (progressByNode.size < MAX_PROGRESS_ENTRIES) {
    return;
  }
  for (const [key, entry] of progressByNode) {
    if (entry.stage === "completed" && nowMs - entry.updatedAtMs > COMPLETED_DISPLAY_TTL_MS) {
      progressByNode.delete(key);
    } else if (entry.stage === "failed" && nowMs - entry.updatedAtMs > FAILED_DISPLAY_TTL_MS) {
      progressByNode.delete(key);
    }
  }
  while (progressByNode.size >= MAX_PROGRESS_ENTRIES) {
    const oldestKey = progressByNode.keys().next().value;
    if (oldestKey === undefined) break;
    progressByNode.delete(oldestKey);
  }
}

function compareVersions(a: string, b: string): number {
  const pa = a.replace(/^v/, "").split(".").map((n) => Number.parseInt(n, 10));
  const pb = b.replace(/^v/, "").split(".").map((n) => Number.parseInt(n, 10));
  for (let i = 0; i < 3; i += 1) {
    const av = Number.isFinite(pa[i]) ? pa[i]! : 0;
    const bv = Number.isFinite(pb[i]) ? pb[i]! : 0;
    if (av !== bv) {
      return av < bv ? -1 : 1;
    }
  }
  return 0;
}

export function recordUpdateQueued(
  nodeId: string,
  targetVersion: string,
  nowMs: number = Date.now(),
): void {
  pruneProgressCache(nowMs);
  progressByNode.set(nodeId, {
    targetVersion: targetVersion.replace(/^v/, ""),
    stage: "queued",
    progressPct: 15,
    stageLabel: "Waiting for heartbeat",
    errorMessage: null,
    updatedAtMs: nowMs,
  });
}

export function recordUpdateDownloading(
  nodeId: string,
  targetVersion: string,
  nowMs: number = Date.now(),
): void {
  const clean = targetVersion.replace(/^v/, "");
  const cur = progressByNode.get(nodeId);
  if (cur && cur.targetVersion === clean && cur.progressPct > 45 && cur.stage !== "failed") {
    return;
  }
  progressByNode.set(nodeId, {
    targetVersion: clean,
    stage: "downloading",
    progressPct: 45,
    stageLabel: "Downloading release",
    errorMessage: null,
    updatedAtMs: nowMs,
  });
}

export function recordUpdateRestarting(
  nodeId: string,
  targetVersion: string,
  nowMs: number = Date.now(),
): void {
  const clean = targetVersion.replace(/^v/, "");
  progressByNode.set(nodeId, {
    targetVersion: clean,
    stage: "restarting",
    progressPct: 80,
    stageLabel: "Verifying & restarting",
    errorMessage: null,
    updatedAtMs: nowMs,
  });
}

export function recordUpdateStatus(
  nodeId: string,
  targetVersion: string,
  stage: UpdateStage,
  opts?: {
    readonly progressPct?: number;
    readonly stageLabel?: string;
    readonly errorMessage?: string | null;
    readonly nowMs?: number;
  },
): ActiveUpdateProgress {
  const clean = targetVersion.replace(/^v/, "");
  const defaultPct: Record<UpdateStage, number> = {
    queued: 15,
    downloading: 45,
    verifying: 65,
    restarting: 80,
    completed: 100,
    failed: 100,
  };
  const defaultLabel: Record<UpdateStage, string> = {
    queued: "Waiting for heartbeat",
    downloading: "Downloading release",
    verifying: "Verifying checksum & signature",
    restarting: "Verifying & restarting",
    completed: `Updated to v${clean}`,
    failed: opts?.errorMessage || "Update failed",
  };
  const pct =
    typeof opts?.progressPct === "number" && Number.isFinite(opts.progressPct)
      ? Math.max(0, Math.min(100, Math.round(opts.progressPct)))
      : defaultPct[stage];
  const nowMs = opts?.nowMs ?? Date.now();
  const entry: InternalEntry = {
    targetVersion: clean,
    stage,
    progressPct: pct,
    stageLabel: opts?.stageLabel?.trim() || defaultLabel[stage],
    errorMessage: stage === "failed" ? (opts?.errorMessage ?? "Update failed") : null,
    updatedAtMs: nowMs,
  };
  progressByNode.set(nodeId, entry);
  if (progressByNode.size > MAX_PROGRESS_ENTRIES) {
    pruneProgressCache(nowMs);
  }
  return {
    target_version: entry.targetVersion,
    stage: entry.stage,
    progress_pct: entry.progressPct,
    stage_label: entry.stageLabel,
    error_message: entry.errorMessage,
    updated_at: new Date(entry.updatedAtMs).toISOString(),
  };
}

export function recordUpdateCompletedIfReached(
  nodeId: string,
  reportedVersion: string,
  nowMs: number = Date.now(),
): void {
  const cur = progressByNode.get(nodeId);
  if (!cur || cur.stage === "completed" || cur.stage === "failed") {
    return;
  }
  const clean = reportedVersion.replace(/^v/, "");
  if (compareVersions(clean, cur.targetVersion) >= 0) {
    progressByNode.set(nodeId, {
      ...cur,
      stage: "completed",
      progressPct: 100,
      stageLabel: `Updated to v${clean}`,
      errorMessage: null,
      updatedAtMs: nowMs,
    });
  }
}

export function getActiveUpdateProgress(
  nodeId: string,
  nowMs: number = Date.now(),
): ActiveUpdateProgress | null {
  const cur = progressByNode.get(nodeId);
  if (!cur) {
    return null;
  }
  if (cur.stage === "completed" && nowMs - cur.updatedAtMs > COMPLETED_DISPLAY_TTL_MS) {
    progressByNode.delete(nodeId);
    return null;
  }
  if (cur.stage === "failed" && nowMs - cur.updatedAtMs > FAILED_DISPLAY_TTL_MS) {
    progressByNode.delete(nodeId);
    return null;
  }
  return {
    target_version: cur.targetVersion,
    stage: cur.stage,
    progress_pct: cur.progressPct,
    stage_label: cur.stageLabel,
    error_message: cur.errorMessage,
    updated_at: new Date(cur.updatedAtMs).toISOString(),
  };
}

export function clearUpdateProgressForTests(): void {
  progressByNode.clear();
}
