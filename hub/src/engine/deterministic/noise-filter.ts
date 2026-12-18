import type {
  TelemetryPayload,
  TriageSeverity,
  WebrootDeltaItem,
} from "../../contracts/types.ts";

export interface DeterministicSignal {
  readonly ruleId: string;
  readonly severity: TriageSeverity;
  readonly domain: string | null;
  readonly targetPath: string;
  readonly sha256: string | null;
  readonly summary: string;
}

export interface DeterministicFilterOutput {
  readonly filteredTelemetry: TelemetryPayload;
  readonly signals: readonly DeterministicSignal[];
  readonly droppedNoiseCount: number;
  readonly shouldInvokeLlm: boolean;
}

const BENIGN_PATH_PATTERNS: readonly RegExp[] = [
  /\/wp-content\/cache\//i,
  /\/storage\/framework\/(cache|sessions|views)\//i,
  /\/var\/cache\//i,
  /\/tmp\/sess_[a-z0-9]+$/i,
  /\.log(\.\d+)?(\.gz)?$/i,
  /\/node_modules\/\.cache\//i,
];

const BENIGN_CRON_PATTERNS: readonly RegExp[] = [
  /\bcertbot\s+renew\b/i,
  /\blogrotate\b/i,
  /\bapt(-get)?\s+(update|autoclean)\b/i,
  /\bfstrim\b/i,
];

const EXECUTABLE_IN_WRITABLE_DIR =
  /\/(uploads?|files|media|cache|tmp|temp|avatars?)\/.*\.(php\d?|phtml|phar|cgi|pl|py|sh)$/i;

const SUSPICIOUS_CRON_COMMAND =
  /\b(curl|wget|nc|ncat|socat)\b|\bbase64\s+-d\b|\/(tmp|dev\/shm|var\/tmp)\//i;

function isBenignDelta(delta: WebrootDeltaItem): boolean {
  if (EXECUTABLE_IN_WRITABLE_DIR.test(delta.path)) {
    return false;
  }
  return BENIGN_PATH_PATTERNS.some((re) => re.test(delta.path));
}

function isBenignCron(entry: string): boolean {
  if (SUSPICIOUS_CRON_COMMAND.test(entry)) {
    return false;
  }
  return BENIGN_CRON_PATTERNS.some((re) => re.test(entry));
}

export function runDeterministicPreFilter(
  telemetry: TelemetryPayload,
): DeterministicFilterOutput {
  let droppedNoiseCount = 0;
  const signals: DeterministicSignal[] = [];

  const keptDeltas: WebrootDeltaItem[] = [];
  for (const delta of telemetry.webroot_deltas) {
    if (isBenignDelta(delta)) {
      droppedNoiseCount += 1;
      continue;
    }
    keptDeltas.push(delta);

    if (EXECUTABLE_IN_WRITABLE_DIR.test(delta.path)) {
      signals.push({
        ruleId: "DET_WRITABLE_DIR_SCRIPT",
        severity: "critical",
        domain: delta.domain,
        targetPath: delta.path,
        sha256: delta.sha256.toLowerCase(),
        summary: `Executable script detected in writable directory (${delta.path})`,
      });
    }
  }

  const keptCronEntries: string[] = [];
  for (const cron of telemetry.persistence.cron_entries) {
    if (isBenignCron(cron)) {
      droppedNoiseCount += 1;
      continue;
    }
    keptCronEntries.push(cron);

    if (SUSPICIOUS_CRON_COMMAND.test(cron)) {
      signals.push({
        ruleId: "DET_SUSPICIOUS_CRON",
        severity: "high",
        domain: null,
        targetPath: "/etc/crontab",
        sha256: null,
        summary: "Suspicious persistence command pattern in cron schedule",
      });
    }
  }

  const upgradablePackages = telemetry.os_packages.filter(
    (pkg) =>
      pkg.candidate_version !== null &&
      pkg.candidate_version !== pkg.installed_version,
  );

  for (const pkg of upgradablePackages) {
    signals.push({
      ruleId: "DET_PKG_UPDATE_AVAILABLE",
      severity: "medium",
      domain: null,
      targetPath: pkg.name,
      sha256: null,
      summary: `Package ${pkg.name} has candidate update ${pkg.installed_version} -> ${pkg.candidate_version}`,
    });
  }

  const filteredTelemetry: TelemetryPayload = {
    ...telemetry,
    os_packages: upgradablePackages,
    webroot_deltas: keptDeltas,
    persistence: {
      cron_entries: keptCronEntries,
      systemd_units: telemetry.persistence.systemd_units,
    },
  };

  const shouldInvokeLlm =
    signals.length > 0 ||
    keptDeltas.length > 0 ||
    keptCronEntries.length > 0;

  return {
    filteredTelemetry,
    signals,
    droppedNoiseCount,
    shouldInvokeLlm,
  };
}
