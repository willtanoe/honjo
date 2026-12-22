import { createHash, randomUUID } from "node:crypto";
import { createRequire } from "node:module";
import type {
  CollectorWarning,
  CompatibilityVerdict,
  DiagnosticResult,
  DiagnosticTask,
  DomainInventoryItem,
  EvidenceItem,
  ExecutionAction,
  ExecutionActionParams,
  ExecutionBundle,
  ExecutionResult,
  HardwareInfo,
  HealthHeartbeatPayload,
  HeartbeatPayload,
  JobStatus,
  OsInfo,
  OsPackageItem,
  PersistenceSnapshot,
  SelfUpdateManifest,
  ServiceConfigDigest,
  TelemetryPayload,
  TriageSeverity,
  WebrootDeltaItem,
} from "../contracts/types.ts";
import type { Ed25519BundleSigner } from "../engine/signer/ed25519.ts";
import type { VerifiedAgentIdentity } from "../security/mtls.ts";

export interface NodeRecord {
  readonly id: string;
  readonly hostname: string;
  readonly agentVersion: string;
  readonly osDistro: string | null;
  readonly osVersion: string | null;
  readonly kernelVersion: string | null;
  readonly arch: string | null;
  readonly uptimeSeconds: bigint | null;
  readonly loadAvg1m: number | null;
  readonly memTotalBytes: bigint | null;
  readonly memAvailableBytes: bigint | null;
  readonly certFingerprintSha256: string;
  readonly lastSeenAt: Date;
}

export interface DomainInventoryRecord {
  readonly id: string;
  readonly nodeId: string;
  readonly domain: string;
  readonly docroot: string;
  readonly webServer: string;
  readonly runtimeVersion: string | null;
  readonly vhostConfigPath: string;
  readonly isLive?: boolean | null;
  readonly liveReason?: string | null;
  readonly phpRuntime?: string | null;
  readonly phpSource?: string | null;
  readonly sslEnabled?: boolean | null;
  readonly certFile?: string | null;
  readonly appStack?: Record<string, unknown> | null;
  readonly updatedAt: Date;
}

export interface TelemetrySnapshotRecord {
  readonly id: string;
  readonly nodeId: string;
  readonly agentVersion: string;
  readonly collectedAt: Date;
  readonly osInfoJson: OsInfo;
  readonly osPackagesJson: readonly OsPackageItem[];
  readonly webrootDeltasJson: readonly WebrootDeltaItem[];
  readonly persistenceJson: PersistenceSnapshot;
  readonly collectorWarningsJson: readonly CollectorWarning[];
  readonly serviceConfigDigestsJson: readonly ServiceConfigDigest[];
  readonly hardwareInfoJson: HardwareInfo | null;
  readonly activeServicesJson: readonly string[];
  readonly receivedAt: Date;
}

export interface AssetProfileRecord {
  readonly nodeId: string;
  readonly assetName: string | null;
  readonly codename: string | null;
  readonly organization: string | null;
  readonly location: string | null;
  readonly environment: string | null;
  readonly serialOverride: string | null;
  readonly notes: string | null;
  readonly lastExportedAt: Date | null;
  readonly updatedAt: Date;
}

export interface AssetProfilePatch {
  readonly assetName?: string | null;
  readonly codename?: string | null;
  readonly organization?: string | null;
  readonly location?: string | null;
  readonly environment?: string | null;
  readonly serialOverride?: string | null;
  readonly notes?: string | null;
}

export interface AssetNodeRecord {
  readonly node: NodeRecord;
  readonly latestTelemetry: TelemetrySnapshotRecord | null;
  readonly domains: readonly DomainInventoryRecord[];
  readonly profile: AssetProfileRecord | null;
}

export interface ItopBaselineImportRecord {
  readonly id: string;
  readonly assetType: "servers" | "services" | "domains";
  readonly filename: string;
  readonly headersJson: readonly string[];
  readonly rowCount: number;
  readonly uploadedBy: string;
  readonly createdAt: Date;
}

export interface ItopBaselineRowRecord {
  readonly id: string;
  readonly importId: string;
  readonly rowIndex: number;
  readonly reconciliationKey: string;
  readonly serialNumber: string | null;
  readonly hostname: string | null;
  readonly managementIp: string | null;
  readonly rawRowJson: Record<string, string>;
}

export interface ItopBaselineRowInput {
  readonly rowIndex?: number;
  readonly reconciliationKey: string;
  readonly serialNumber: string | null;
  readonly hostname: string | null;
  readonly managementIp: string | null;
  readonly rawRowJson: Record<string, string>;
}

export interface ItopBaselineSnapshot {
  readonly import: ItopBaselineImportRecord;
  readonly rows: readonly ItopBaselineRowRecord[];
}

export interface FindingRecord {
  readonly id: string;
  readonly nodeId: string;
  readonly domain: string | null;
  readonly source: "deterministic" | "llm_triage";
  readonly severity: TriageSeverity;
  readonly confidence: number;
  readonly summary: string;
  readonly compatibilityVerdict: CompatibilityVerdict;
  readonly compatibilityNotes: string;
  readonly evidence: readonly EvidenceItem[];
  readonly createdAt: Date;
}

export interface AccJobRecord {
  readonly id: string;
  readonly nodeId: string;
  readonly findingId: string | null;
  readonly domain: string | null;
  readonly summary: string;
  readonly severity: TriageSeverity;
  readonly compatibilityVerdict: CompatibilityVerdict;
  readonly compatibilityNotes: string;
  readonly evidence: readonly EvidenceItem[];
  readonly status: JobStatus;
  readonly accDecision: "pending" | "approved" | "rejected";
  readonly actionType: ExecutionAction;
  readonly actionParams: ExecutionActionParams;
  readonly preconditionDigest: string;
  readonly issuedAt: Date | null;
  readonly expiresAt: Date;
  readonly approvedBy: string | null;
  readonly rejectedBy: string | null;
  readonly rejectedReason: string | null;
  readonly signature: string | null;
  readonly executionResult: ExecutionResult | null;
  readonly createdAt: Date;
  readonly updatedAt: Date;
}

export interface UpdateReleaseRecord {
  readonly version: string;
  readonly sha256: string;
  readonly artifact: Buffer;
  readonly artifactSizeBytes: number;
  readonly canaryNodeIds: readonly string[];
  readonly publishedAt: Date;
}

export interface DiagnosticJobRecord {
  readonly id: string;
  readonly nodeId: string;
  readonly chatSessionId: string | null;
  readonly task: DiagnosticTask;
  readonly status: "queued" | "dispatched" | "completed" | "failed";
  readonly result: DiagnosticResult | null;
  readonly createdAt: Date;
  readonly completedAt: Date | null;
}

export interface ReportArtifactRecord {
  readonly id: string;
  readonly chatSessionId: string | null;
  readonly chatMessageId: string | null;
  readonly reportType: string;
  readonly title: string;
  readonly periodStart: Date;
  readonly periodEnd: Date;
  readonly filename: string;
  readonly mimeType: string;
  readonly byteSize: number;
  readonly storagePath: string;
  readonly summaryJson: Record<string, unknown>;
  readonly createdAt: Date;
}

export interface ChatMessageRecord {
  readonly id: string;
  readonly sessionId: string;
  readonly role: "user" | "assistant" | "tool_result";
  readonly content: string;
  readonly toolCalls: readonly DiagnosticTask[] | null;
  readonly reportArtifactId: string | null;
  readonly reportArtifact?: ReportArtifactRecord | null;
  readonly createdAt: Date;
}

export interface UserRecord {
  readonly id: string;
  readonly username: string;
  readonly passwordHash: string;
  readonly role: "admin" | "operator" | "content" | "viewer";
  readonly isActive: boolean;
  readonly allAccess: boolean;
  readonly allowedNodeIds: readonly string[];
  readonly allowedDomains: readonly string[];
  readonly lastLoginAt: Date | null;
  readonly createdAt: Date;
  readonly updatedAt: Date;
}

export interface ChatSessionRecord {
  readonly id: string;
  readonly userId?: string | null;
  readonly domain: string;
  readonly nodeId: string;
  readonly scopedDocroot: string;
  readonly vhostConfigPath: string;
  readonly createdBy: string;
  readonly createdAt: Date;
  readonly messages: readonly ChatMessageRecord[];
}

export interface AuditLogRecord {
  readonly id: string;
  readonly actorType: "agent" | "admin" | "system";
  readonly actorId: string;
  readonly action: string;
  readonly nodeId: string | null;
  readonly jobId: string | null;
  readonly metadataJson: Record<string, unknown>;
  readonly createdAt: Date;
}

export type NodeHealthStatus = "online" | "degraded" | "offline";

export interface HealthServiceStateRecord {
  readonly name: string;
  readonly state: "active" | "inactive" | "failed" | "unknown";
  readonly detail?: string;
}

export interface NodeHealthStateRecord {
  readonly nodeId: string;
  readonly status: NodeHealthStatus;
  readonly lastHeartbeatAt: Date;
  readonly uptimeSecs: bigint | null;
  readonly load1m: number | null;
  readonly load5m: number | null;
  readonly load15m: number | null;
  readonly cpuUsagePct: number | null;
  readonly ramTotalMb: number | null;
  readonly ramAvailableMb: number | null;
  readonly ramUsedPct: number | null;
  readonly swapTotalMb: number | null;
  readonly swapUsedMb: number | null;
  readonly diskTotalGb: number | null;
  readonly diskUsedGb: number | null;
  readonly diskUsedPct: number | null;
  readonly inodeTotal: bigint | null;
  readonly inodeUsed: bigint | null;
  readonly inodeUsedPct: number | null;
  readonly serviceStatesJson: readonly HealthServiceStateRecord[];
  readonly lastTriggersJson: readonly string[];
  readonly certExpiresAt?: Date | null;
  readonly updatedAt: Date;
}

export type HealthAlertKind =
  | "service_down"
  | "disk_high"
  | "inode_high"
  | "node_offline"
  | "reboot_detected";

export type HealthAlertSeverity = "critical" | "warning" | "info";

export interface HealthAlertRecord {
  readonly id: string;
  readonly nodeId: string;
  readonly alertKey: string;
  readonly kind: HealthAlertKind;
  readonly severity: HealthAlertSeverity;
  readonly status: "open" | "resolved";
  readonly summary: string;
  readonly detail: string;
  readonly firstSeenAt: Date;
  readonly lastSeenAt: Date;
  readonly resolvedAt: Date | null;
}

export class AccJobStateConflictError extends Error {
  public readonly jobId: string;
  public readonly currentStatus: string;

  public constructor(jobId: string, currentStatus: string, message?: string) {
    super(message ?? `Job ${jobId} is not awaiting ACC approval (status=${currentStatus})`);
    this.name = "AccJobStateConflictError";
    this.jobId = jobId;
    this.currentStatus = currentStatus;
  }
}

export class AccJobExpiredError extends Error {
  public readonly jobId: string;
  public readonly expiresAt: Date;

  public constructor(jobId: string, expiresAt: Date) {
    super(`Job ${jobId} expired at ${expiresAt.toISOString()}`);
    this.name = "AccJobExpiredError";
    this.jobId = jobId;
    this.expiresAt = expiresAt;
  }
}

export interface AgentRepository {
  recordHeartbeat(
    identity: VerifiedAgentIdentity,
    payload: HeartbeatPayload,
    now?: Date,
  ): Promise<{ readonly recordedAt: string }>;

  recordTelemetry(
    identity: VerifiedAgentIdentity,
    payload: TelemetryPayload,
    now?: Date,
  ): Promise<{
    readonly snapshotId: string;
    readonly domainsUpserted: number;
    readonly warningsCount: number;
  }>;

  claimNextDiagnosticJob?(
    identity: VerifiedAgentIdentity,
    now?: Date,
  ): Promise<DiagnosticTask | null>;
  hasPendingDiagnosticJobs?(nodeId: string): Promise<boolean>;

  completeDiagnosticJob?(
    identity: VerifiedAgentIdentity,
    jobId: string,
    result: DiagnosticResult,
    now?: Date,
  ): Promise<DiagnosticJobRecord | null>;

  claimNextApprovedExecutionJob?(
    identity: VerifiedAgentIdentity,
    now?: Date,
  ): Promise<ExecutionBundle | null>;

  completeExecutionJob?(
    identity: VerifiedAgentIdentity,
    jobId: string,
    result: ExecutionResult,
    now?: Date,
  ): Promise<AccJobRecord | null>;

  getCanaryUpdateRelease?(
    nodeId: string,
    now?: Date,
  ): Promise<UpdateReleaseRecord | null>;

  getUpdateArtifact?(
    identity: VerifiedAgentIdentity,
    version: string,
  ): Promise<Buffer | null>;

  getAccJob?(jobId: string): Promise<AccJobRecord | null>;
  recordHealthHeartbeat(
    identity: VerifiedAgentIdentity,
    payload: HealthHeartbeatPayload,
    now?: Date,
  ): Promise<NodeHealthStateRecord>;
  setNodeHealthStatus(
    nodeId: string,
    status: NodeHealthStatus,
    now?: Date,
  ): Promise<NodeHealthStateRecord | null>;
  upsertNodeHealthState(
    nodeId: string,
    state: {
      readonly status: NodeHealthStatus;
      readonly lastHeartbeatAt: Date;
      readonly uptimeSecs: bigint | null;
      readonly load1m: number | null;
      readonly load5m: number | null;
      readonly load15m: number | null;
      readonly cpuUsagePct: number | null;
      readonly ramTotalMb: number | null;
      readonly ramAvailableMb: number | null;
      readonly ramUsedPct: number | null;
      readonly swapTotalMb: number | null;
      readonly swapUsedMb: number | null;
      readonly diskTotalGb: number | null;
      readonly diskUsedGb: number | null;
      readonly diskUsedPct: number | null;
      readonly inodeTotal: bigint | null;
      readonly inodeUsed: bigint | null;
      readonly inodeUsedPct: number | null;
      readonly serviceStatesJson: readonly HealthServiceStateRecord[];
      readonly lastTriggersJson: readonly string[];
    },
    now?: Date,
  ): Promise<NodeHealthStateRecord>;
  listNodeHealthStates(): Promise<readonly NodeHealthStateRecord[]>;
  getNodeHealthState(nodeId: string): Promise<NodeHealthStateRecord | null>;
  upsertHealthAlert(
    input: {
      readonly nodeId: string;
      readonly alertKey: string;
      readonly kind: HealthAlertKind;
      readonly severity: HealthAlertSeverity;
      readonly summary: string;
      readonly detail: string;
    },
    now?: Date,
  ): Promise<HealthAlertRecord>;
  resolveHealthAlert(nodeId: string, alertKey: string, now?: Date): Promise<HealthAlertRecord | null>;
  listHealthAlerts(filter?: {
    readonly status?: "open" | "resolved" | "all";
  }): Promise<readonly HealthAlertRecord[]>;
}

export interface CreateDraftJobInput {
  readonly nodeId: string;
  readonly domain: string | null;
  readonly source: "deterministic" | "llm_triage";
  readonly summary: string;
  readonly severity: TriageSeverity;
  readonly confidence: number;
  readonly compatibilityVerdict: CompatibilityVerdict;
  readonly compatibilityNotes: string;
  readonly evidence: readonly EvidenceItem[];
  readonly actionType: ExecutionAction;
  readonly actionParams: ExecutionActionParams;
  readonly preconditionDigest: string;
  readonly ttlSeconds?: number;
}

export interface EnrollmentTokenRecord {
  readonly id: string;
  readonly nodeId: string;
  readonly tokenHash: string;
  readonly monitoredServices: string | null;
  readonly createdBy: string;
  readonly expiresAt: Date;
  readonly usedAt: Date | null;
  readonly usedFromIp: string | null;
  readonly createdAt: Date;
}

export interface WebsiteProbeStatsRecord {
  readonly domain: string;
  readonly totalChecks: number;
  readonly okChecks: number;
  readonly consecutiveFailures: number;
  readonly isUp: boolean | null;
  readonly lastStatusCode: number | null;
  readonly lastLatencyMs: number | null;
  readonly lastCheckedAt: Date | null;
  readonly statusSince: Date | null;
  readonly lastUpAt: Date | null;
  readonly lastDownAt: Date | null;
  readonly lastDownReason: string | null;
  readonly publicIp: string | null;
  readonly internalIp: string | null;
  readonly updatedAt: Date;
}

export interface WebsiteProbeLogRecord {
  readonly id: string;
  readonly domain: string;
  readonly checkedAt: Date;
  readonly isUp: boolean;
  readonly statusCode: number | null;
  readonly latencyMs: number | null;
  readonly errorMessage: string | null;
}

export interface WebsiteProbeRecordInput {
  readonly domain: string;
  readonly isUp: boolean;
  readonly statusCode: number | null;
  readonly latencyMs: number | null;
  readonly errorMessage: string | null;
  readonly publicIp: string | null;
  readonly internalIp: string | null;
}

export interface CreateEnrollmentTokenInput {
  readonly nodeId: string;
  readonly tokenHash: string;
  readonly monitoredServices: string | null;
  readonly createdBy: string;
  readonly expiresAt: Date;
}

export interface HubRepository extends AgentRepository {
  createEnrollmentToken?(
    input: CreateEnrollmentTokenInput,
    now?: Date,
  ): Promise<EnrollmentTokenRecord>;
  getEnrollmentTokenByHash?(
    tokenHash: string,
  ): Promise<EnrollmentTokenRecord | null>;
  consumeEnrollmentToken?(
    tokenHash: string,
    usedFromIp: string,
    now?: Date,
  ): Promise<EnrollmentTokenRecord | null>;
  listEnrollmentTokens?(
    limit?: number,
  ): Promise<readonly EnrollmentTokenRecord[]>;
  findDomainScope(domain: string): Promise<DomainInventoryRecord | null>;
  getLatestTelemetrySnapshot(
    nodeId: string,
  ): Promise<TelemetrySnapshotRecord | null>;
  getFleetSummary(now?: Date): Promise<{
    readonly totalNodes: number;
    readonly onlineNodes: number;
    readonly pendingAccCount: number;
  }>;
  recordFindingOnly(
    input: Omit<
      CreateDraftJobInput,
      "actionType" | "actionParams" | "preconditionDigest" | "ttlSeconds"
    >,
    now?: Date,
  ): Promise<FindingRecord>;
  createPendingAccJob(
    input: CreateDraftJobInput,
    now?: Date,
  ): Promise<{ readonly finding: FindingRecord; readonly job: AccJobRecord }>;
  listAccJobs(filter?: {
    readonly status?: string;
    readonly severity?: string;
  }): Promise<readonly AccJobRecord[]>;
  getAccJob(jobId: string): Promise<AccJobRecord | null>;
  approveAccJob(
    jobId: string,
    signed: {
      readonly approvedBy: string;
      readonly issuedAt: Date;
      readonly expiresAt: Date;
      readonly preconditionDigest: string;
      readonly signature: string;
    },
  ): Promise<AccJobRecord>;
  rejectAccJob(
    jobId: string,
    decision: {
      readonly rejectedBy: string;
      readonly reason: string;
      readonly now?: Date;
    },
  ): Promise<AccJobRecord>;
  enqueueDiagnosticJob(
    nodeId: string,
    task: DiagnosticTask,
    chatSessionId?: string | null,
    now?: Date,
  ): Promise<DiagnosticJobRecord>;
  getDiagnosticJob(jobId: string): Promise<DiagnosticJobRecord | null>;
  hasPendingDiagnosticJobs?(nodeId: string): Promise<boolean>;
  createChatSession(
    input: {
      readonly userId?: string | null;
      readonly domain: string | null;
      readonly nodeId: string | null;
      readonly scopedDocroot: string | null;
      readonly vhostConfigPath: string | null;
      readonly createdBy: string;
    },
    now?: Date,
  ): Promise<ChatSessionRecord>;
  getChatSession(sessionId: string): Promise<ChatSessionRecord | null>;
  listChatSessions?(limit?: number): Promise<readonly ChatSessionRecord[]>;
  deleteChatSession?(sessionId: string): Promise<boolean>;
  listUsers?(): Promise<readonly UserRecord[]>;
  getUserById?(id: string): Promise<UserRecord | null>;
  getUserByUsername?(username: string): Promise<UserRecord | null>;
  createUser?(input: {
    readonly username: string;
    readonly passwordHash: string;
    readonly role: "admin" | "operator" | "content" | "viewer";
    readonly isActive: boolean;
    readonly allAccess: boolean;
    readonly allowedNodeIds: readonly string[];
    readonly allowedDomains: readonly string[];
  }): Promise<UserRecord>;
  updateUser?(
    id: string,
    patch: {
      readonly role?: "admin" | "operator" | "content" | "viewer";
      readonly isActive?: boolean;
      readonly allAccess?: boolean;
      readonly allowedNodeIds?: readonly string[];
      readonly allowedDomains?: readonly string[];
      readonly passwordHash?: string;
      readonly lastLoginAt?: Date | null;
    },
  ): Promise<UserRecord | null>;
  deleteUser?(id: string): Promise<boolean>;
  recordWebsiteProbe?(
    input: WebsiteProbeRecordInput,
    now?: Date,
  ): Promise<WebsiteProbeStatsRecord>;
  getWebsiteProbeStatsMap?(
    domains?: readonly string[],
  ): Promise<Map<string, WebsiteProbeStatsRecord>>;
  listWebsiteProbeLogs?(
    domain: string,
    limit?: number,
  ): Promise<readonly WebsiteProbeLogRecord[]>;
  appendChatMessage(
    input: {
      readonly sessionId: string;
      readonly role: "user" | "assistant" | "tool_result";
      readonly content: string;
      readonly toolCalls?: readonly DiagnosticTask[] | null;
      readonly reportArtifactId?: string | null;
    },
    now?: Date,
  ): Promise<ChatMessageRecord>;
  createReportArtifact(
    input: {
      readonly chatSessionId?: string | null;
      readonly chatMessageId?: string | null;
      readonly reportType: string;
      readonly title: string;
      readonly periodStart: Date;
      readonly periodEnd: Date;
      readonly filename: string;
      readonly mimeType: string;
      readonly byteSize: number;
      readonly storagePath: string;
      readonly summaryJson: Record<string, unknown>;
    },
    now?: Date,
  ): Promise<ReportArtifactRecord>;
  getReportArtifact(reportId: string): Promise<ReportArtifactRecord | null>;
  listReportArtifacts(): Promise<readonly ReportArtifactRecord[]>;
  listFindings(filter?: {
    readonly from?: Date;
    readonly to?: Date;
  }): Promise<readonly FindingRecord[]>;
  listAllJobs(filter?: {
    readonly from?: Date;
    readonly to?: Date;
  }): Promise<readonly AccJobRecord[]>;
  listAuditLogs(filter?: {
    readonly from?: Date;
    readonly to?: Date;
  }): Promise<readonly AuditLogRecord[]>;
  appendAuditLog(
    input: {
      readonly actorType: "agent" | "admin" | "system";
      readonly actorId: string;
      readonly action: string;
      readonly nodeId?: string | null;
      readonly jobId?: string | null;
      readonly metadataJson: Record<string, unknown>;
    },
    now?: Date,
  ): Promise<AuditLogRecord>;
  publishUpdateRelease(
    input: {
      readonly version: string;
      readonly artifact: Buffer;
      readonly canaryNodeIds: readonly string[];
    },
    now?: Date,
  ): Promise<UpdateReleaseRecord>;
  listUpdateReleases(): Promise<readonly UpdateReleaseRecord[]>;
  listAssetNodes(): Promise<readonly AssetNodeRecord[]>;
  getAssetNode(nodeId: string): Promise<AssetNodeRecord | null>;
  getAssetProfile(nodeId: string): Promise<AssetProfileRecord | null>;
  upsertAssetProfile(
    nodeId: string,
    patch: AssetProfilePatch,
    now?: Date,
  ): Promise<AssetProfileRecord>;
  markAssetProfilesExported(
    nodeIds: readonly string[],
    now?: Date,
  ): Promise<void>;
  saveItopBaselineImport(
    input: {
      readonly assetType: "servers" | "services" | "domains";
      readonly filename: string;
      readonly headers: readonly string[];
      readonly rows: readonly ItopBaselineRowInput[];
      readonly uploadedBy: string;
    },
    now?: Date,
  ): Promise<ItopBaselineImportRecord>;
  getLatestItopBaseline(
    assetType: "servers" | "services" | "domains",
  ): Promise<ItopBaselineSnapshot | null>;
}

// Minimal PrismaClient shape so repository transactions stay typed without a live database in tests.
export interface PrismaClientLike {
  $transaction<T>(fn: (tx: PrismaTxLike) => Promise<T>): Promise<T>;
}

export interface PrismaDelegate {
  create(args: { data: Record<string, unknown> }): Promise<unknown>;
  upsert(args: {
    where: Record<string, unknown>;
    create: Record<string, unknown>;
    update: Record<string, unknown>;
  }): Promise<unknown>;
  findUnique(args: {
    where: Record<string, unknown>;
    include?: Record<string, unknown>;
  }): Promise<unknown | null>;
  findFirst(args: {
    where?: Record<string, unknown>;
    orderBy?: Record<string, unknown>;
  }): Promise<unknown | null>;
  findMany(args?: {
    where?: Record<string, unknown>;
    orderBy?: Record<string, unknown>;
    take?: number;
    include?: Record<string, unknown>;
  }): Promise<unknown[]>;
  update(args: {
    where: Record<string, unknown>;
    data: Record<string, unknown>;
  }): Promise<unknown>;
  updateMany(args: {
    where: Record<string, unknown>;
    data: Record<string, unknown>;
  }): Promise<{ count: number }>;
  delete?(args: { where: Record<string, unknown> }): Promise<unknown>;
  deleteMany?(args: { where?: Record<string, unknown> }): Promise<{ count: number }>;
  count(args?: { where?: Record<string, unknown> }): Promise<number>;
}

export interface PrismaTxLike {
  node: PrismaDelegate;
  domainInventory: PrismaDelegate;
  telemetrySnapshot: PrismaDelegate;
  finding: PrismaDelegate;
  job: PrismaDelegate;
  diagnosticJob: PrismaDelegate;
  chatSession: PrismaDelegate;
  chatMessage: PrismaDelegate;
  updateRelease: PrismaDelegate;
  assetProfile: PrismaDelegate;
  itopBaselineImport: PrismaDelegate;
  itopBaselineRow: PrismaDelegate;
  reportArtifact: PrismaDelegate;
  nodeHealthState: PrismaDelegate;
  healthAlert: PrismaDelegate;
  enrollmentToken?: PrismaDelegate;
  user?: PrismaDelegate;
  websiteProbeStats?: PrismaDelegate;
  websiteProbeLog?: PrismaDelegate;
  auditLog: PrismaDelegate;
}

interface PrismaNodeRow {
  readonly id: string;
  readonly agentVersion?: string;
  readonly lastSeenAt?: Date;
}

interface PrismaFullNodeRow {
  readonly id: string;
  readonly hostname: string;
  readonly agentVersion: string;
  readonly osDistro: string | null;
  readonly osVersion: string | null;
  readonly kernelVersion: string | null;
  readonly arch: string | null;
  readonly uptimeSeconds: bigint | number | null;
  readonly loadAvg1m: number | null;
  readonly memTotalBytes: bigint | number | null;
  readonly memAvailableBytes: bigint | number | null;
  readonly certFingerprintSha256: string;
  readonly lastSeenAt: Date;
}

interface PrismaAssetProfileRow {
  readonly nodeId: string;
  readonly assetName: string | null;
  readonly codename: string | null;
  readonly organization: string | null;
  readonly location: string | null;
  readonly environment: string | null;
  readonly serialOverride: string | null;
  readonly notes: string | null;
  readonly lastExportedAt: Date | null;
  readonly updatedAt: Date;
}

interface PrismaItopBaselineImportRow {
  readonly id: string;
  readonly assetType: string;
  readonly filename: string;
  readonly headersJson: unknown;
  readonly rowCount: number;
  readonly uploadedBy: string;
  readonly createdAt: Date;
}

interface PrismaItopBaselineRow {
  readonly id: string;
  readonly importId: string;
  readonly rowIndex: number;
  readonly reconciliationKey: string;
  readonly serialNumber: string | null;
  readonly hostname: string | null;
  readonly managementIp: string | null;
  readonly rawRowJson: unknown;
}

interface PrismaDomainRow {
  readonly id: string;
  readonly nodeId: string;
  readonly domain: string;
  readonly docroot: string;
  readonly webServer: string;
  readonly runtimeVersion: string | null;
  readonly vhostConfigPath: string;
  readonly updatedAt: Date;
}

interface PrismaTelemetryRow {
  readonly id: string;
  readonly nodeId: string;
  readonly agentVersion: string;
  readonly collectedAt: Date;
  readonly osInfoJson: unknown;
  readonly osPackagesJson: unknown;
  readonly webrootDeltasJson: unknown;
  readonly persistenceJson: unknown;
  readonly collectorWarningsJson: unknown;
  readonly serviceConfigDigestsJson: unknown;
  readonly hardwareInfoJson: unknown;
  readonly activeServicesJson: unknown;
  readonly receivedAt: Date;
}

interface PrismaFindingRow {
  readonly id: string;
  readonly nodeId: string;
  readonly domain: string | null;
  readonly source: string;
  readonly severity: string;
  readonly confidence: number;
  readonly summary: string;
  readonly compatibilityVerdict: string;
  readonly compatibilityNotes: string;
  readonly evidenceJson: unknown;
  readonly createdAt: Date;
}

interface PrismaJobRow {
  readonly id: string;
  readonly nodeId: string;
  readonly findingId: string | null;
  readonly domain: string | null;
  readonly summary: string | null;
  readonly severity: string | null;
  readonly compatibilityVerdict: string | null;
  readonly compatibilityNotes: string | null;
  readonly evidenceJson: unknown;
  readonly status: string;
  readonly accDecision: string;
  readonly actionType: string;
  readonly actionParamsJson: unknown;
  readonly preconditionDigest: string | null;
  readonly issuedAt: Date | null;
  readonly expiresAt: Date | null;
  readonly approvedBy: string | null;
  readonly rejectedBy: string | null;
  readonly rejectedReason: string | null;
  readonly signature: string | null;
  readonly executionResultJson: unknown;
  readonly createdAt: Date;
  readonly updatedAt: Date;
}

interface PrismaDiagnosticJobRow {
  readonly id: string;
  readonly nodeId: string;
  readonly chatSessionId: string | null;
  readonly domain: string | null;
  readonly scopedDocroot: string;
  readonly vhostConfigPath: string;
  readonly tool: string;
  readonly argsJson: unknown;
  readonly status: string;
  readonly resultJson: unknown;
  readonly issuedAt: Date;
  readonly expiresAt: Date;
  readonly completedAt: Date | null;
}

interface PrismaChatMessageRow {
  readonly id: string;
  readonly sessionId: string;
  readonly role: string;
  readonly content: string;
  readonly toolCallsJson: unknown;
  readonly reportArtifacts?: readonly unknown[];
  readonly createdAt: Date;
}

interface PrismaChatSessionRow {
  readonly id: string;
  readonly domain: string | null;
  readonly nodeId: string | null;
  readonly scopedDocroot: string | null;
  readonly vhostConfigPath: string | null;
  readonly createdBy: string;
  readonly createdAt: Date;
  readonly messages?: readonly PrismaChatMessageRow[];
}

interface PrismaNodeHealthStateRow {
  readonly nodeId: string;
  readonly status: string;
  readonly lastHeartbeatAt: Date;
  readonly uptimeSecs: bigint | number | null;
  readonly load1m: number | null;
  readonly load5m: number | null;
  readonly load15m: number | null;
  readonly cpuUsagePct: number | null;
  readonly ramTotalMb: number | null;
  readonly ramAvailableMb: number | null;
  readonly ramUsedPct: number | null;
  readonly swapTotalMb: number | null;
  readonly swapUsedMb: number | null;
  readonly diskTotalGb: number | null;
  readonly diskUsedGb: number | null;
  readonly diskUsedPct: number | null;
  readonly inodeTotal: bigint | number | null;
  readonly inodeUsed: bigint | number | null;
  readonly inodeUsedPct: number | null;
  readonly serviceStatesJson: unknown;
  readonly lastTriggersJson: unknown;
  readonly certExpiresAt?: Date | null;
  readonly updatedAt: Date;
}

interface PrismaHealthAlertRow {
  readonly id: string;
  readonly nodeId: string;
  readonly alertKey: string;
  readonly kind: string;
  readonly severity: string;
  readonly status: string;
  readonly summary: string;
  readonly detail: string;
  readonly firstSeenAt: Date;
  readonly lastSeenAt: Date;
  readonly resolvedAt: Date | null;
}

interface PrismaReportArtifactRow {
  readonly id: string;
  readonly chatSessionId: string | null;
  readonly chatMessageId: string | null;
  readonly reportType: string;
  readonly title: string;
  readonly periodStart: Date;
  readonly periodEnd: Date;
  readonly filename: string;
  readonly mimeType: string;
  readonly byteSize: number;
  readonly storagePath: string;
  readonly summaryJson: unknown;
  readonly createdAt: Date;
}

interface PrismaUpdateReleaseRow {
  readonly version: string;
  readonly sha256: string;
  readonly artifact: Uint8Array | Buffer;
  readonly sizeBytes: number;
  readonly canaryNodeIds: unknown;
  readonly publishedAt: Date;
}

interface PrismaAuditRow {
  readonly id: string;
  readonly actorType: string;
  readonly actorId: string;
  readonly action: string;
  readonly nodeId: string | null;
  readonly jobId: string | null;
  readonly metadataJson: unknown;
  readonly createdAt: Date;
}

function mapNodeHealthStateRow(raw: unknown): NodeHealthStateRecord {
  const row = raw as PrismaNodeHealthStateRow;
  const status: NodeHealthStatus =
    row.status === "degraded" || row.status === "offline" ? row.status : "online";
  return {
    nodeId: row.nodeId,
    status,
    lastHeartbeatAt: row.lastHeartbeatAt,
    uptimeSecs: toBigIntOrNull(row.uptimeSecs),
    load1m: row.load1m ?? null,
    load5m: row.load5m ?? null,
    load15m: row.load15m ?? null,
    cpuUsagePct: row.cpuUsagePct ?? null,
    ramTotalMb: row.ramTotalMb ?? null,
    ramAvailableMb: row.ramAvailableMb ?? null,
    ramUsedPct: row.ramUsedPct ?? null,
    swapTotalMb: row.swapTotalMb ?? null,
    swapUsedMb: row.swapUsedMb ?? null,
    diskTotalGb: row.diskTotalGb ?? null,
    diskUsedGb: row.diskUsedGb ?? null,
    diskUsedPct: row.diskUsedPct ?? null,
    inodeTotal: toBigIntOrNull(row.inodeTotal),
    inodeUsed: toBigIntOrNull(row.inodeUsed),
    inodeUsedPct: row.inodeUsedPct ?? null,
    serviceStatesJson: Array.isArray(row.serviceStatesJson)
      ? (row.serviceStatesJson as HealthServiceStateRecord[])
      : [],
    lastTriggersJson: Array.isArray(row.lastTriggersJson)
      ? (row.lastTriggersJson as string[])
      : [],
    certExpiresAt: row.certExpiresAt ?? null,
    updatedAt: row.updatedAt,
  };
}

function mapHealthAlertRow(raw: unknown): HealthAlertRecord {
  const row = raw as PrismaHealthAlertRow;
  const kind: HealthAlertKind =
    row.kind === "service_down" ||
    row.kind === "disk_high" ||
    row.kind === "inode_high" ||
    row.kind === "reboot_detected"
      ? row.kind
      : "node_offline";
  const severity: HealthAlertSeverity =
    row.severity === "critical" || row.severity === "info" ? row.severity : "warning";
  return {
    id: row.id,
    nodeId: row.nodeId,
    alertKey: row.alertKey,
    kind,
    severity,
    status: row.status === "resolved" ? "resolved" : "open",
    summary: row.summary,
    detail: row.detail,
    firstSeenAt: row.firstSeenAt,
    lastSeenAt: row.lastSeenAt,
    resolvedAt: row.resolvedAt ?? null,
  };
}

function mapFindingRow(raw: unknown): FindingRecord {
  const row = raw as PrismaFindingRow;
  return {
    id: row.id,
    nodeId: row.nodeId,
    domain: row.domain ?? null,
    source: row.source as FindingRecord["source"],
    severity: row.severity as TriageSeverity,
    confidence: row.confidence,
    summary: row.summary,
    compatibilityVerdict: row.compatibilityVerdict as CompatibilityVerdict,
    compatibilityNotes: row.compatibilityNotes,
    evidence: Array.isArray(row.evidenceJson)
      ? (row.evidenceJson as EvidenceItem[])
      : [],
    createdAt: row.createdAt,
  };
}

function mapJobRow(raw: unknown): AccJobRecord {
  const row = raw as PrismaJobRow;
  const decision = row.accDecision === "approved" || row.accDecision === "rejected"
    ? row.accDecision
    : "pending";
  return {
    id: row.id,
    nodeId: row.nodeId,
    findingId: row.findingId ?? null,
    domain: row.domain ?? null,
    summary: row.summary ?? "",
    severity: (row.severity ?? "info") as TriageSeverity,
    compatibilityVerdict: (row.compatibilityVerdict ?? "PASSED") as CompatibilityVerdict,
    compatibilityNotes: row.compatibilityNotes ?? "",
    evidence: Array.isArray(row.evidenceJson)
      ? (row.evidenceJson as EvidenceItem[])
      : [],
    status: row.status as JobStatus,
    accDecision: decision,
    actionType: row.actionType as ExecutionAction,
    actionParams: (row.actionParamsJson ?? {}) as ExecutionActionParams,
    preconditionDigest: row.preconditionDigest ?? "",
    issuedAt: row.issuedAt ?? null,
    expiresAt: row.expiresAt ?? row.createdAt,
    approvedBy: row.approvedBy ?? null,
    rejectedBy: row.rejectedBy ?? null,
    rejectedReason: row.rejectedReason ?? null,
    signature: row.signature ?? null,
    executionResult: row.executionResultJson
      ? (row.executionResultJson as ExecutionResult)
      : null,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

function mapDiagnosticTaskRow(raw: unknown): DiagnosticTask {
  const row = raw as PrismaDiagnosticJobRow;
  const args = (row.argsJson ?? { target_path: "", since_seconds: 0, limit: 0 }) as DiagnosticTask["args"];
  return {
    schema_version: "1.0.0",
    job_id: row.id,
    job_kind: "diagnostic",
    domain: row.domain ?? "",
    scoped_docroot: row.scopedDocroot,
    vhost_config_path: row.vhostConfigPath,
    issued_at: row.issuedAt.toISOString(),
    expires_at: row.expiresAt.toISOString(),
    tool: row.tool as DiagnosticTask["tool"],
    args,
  };
}

function mapDiagnosticJobRow(raw: unknown): DiagnosticJobRecord {
  const row = raw as PrismaDiagnosticJobRow;
  const status =
    row.status === "dispatched" ||
    row.status === "completed" ||
    row.status === "failed"
      ? row.status
      : "queued";
  return {
    id: row.id,
    nodeId: row.nodeId,
    chatSessionId: row.chatSessionId ?? null,
    task: mapDiagnosticTaskRow(row),
    status,
    result: row.resultJson ? (row.resultJson as DiagnosticResult) : null,
    createdAt: row.issuedAt,
    completedAt: row.completedAt ?? null,
  };
}

function mapReportArtifactRow(raw: unknown): ReportArtifactRecord {
  const row = raw as PrismaReportArtifactRow;
  return {
    id: row.id,
    chatSessionId: row.chatSessionId ?? null,
    chatMessageId: row.chatMessageId ?? null,
    reportType: row.reportType,
    title: row.title,
    periodStart: row.periodStart,
    periodEnd: row.periodEnd,
    filename: row.filename,
    mimeType: row.mimeType,
    byteSize: row.byteSize,
    storagePath: row.storagePath,
    summaryJson:
      row.summaryJson &&
      typeof row.summaryJson === "object" &&
      !Array.isArray(row.summaryJson)
        ? (row.summaryJson as Record<string, unknown>)
        : {},
    createdAt: row.createdAt,
  };
}

function mapChatMessageRow(raw: unknown): ChatMessageRecord {
  const row = raw as PrismaChatMessageRow;
  const role: ChatMessageRecord["role"] =
    row.role === "assistant" || row.role === "tool_result" ? row.role : "user";
  const artifact =
    Array.isArray(row.reportArtifacts) && row.reportArtifacts.length > 0
      ? mapReportArtifactRow(row.reportArtifacts[0])
      : null;
  return {
    id: row.id,
    sessionId: row.sessionId,
    role,
    content: row.content,
    toolCalls: row.toolCallsJson
      ? (row.toolCallsJson as readonly DiagnosticTask[])
      : null,
    reportArtifactId: artifact?.id ?? null,
    reportArtifact: artifact,
    createdAt: row.createdAt,
  };
}

function mapUserRow(raw: unknown): UserRecord {
  const row = raw as {
    id: string;
    username: string;
    passwordHash: string;
    role: string;
    isActive: boolean;
    allAccess: boolean;
    allowedNodeIdsJson: unknown;
    allowedDomainsJson: unknown;
    lastLoginAt: Date | null;
    createdAt: Date;
    updatedAt: Date;
  };
  const role: UserRecord["role"] =
    row.role === "admin" ||
    row.role === "operator" ||
    row.role === "content" ||
    row.role === "viewer"
      ? row.role
      : "viewer";
  return {
    id: row.id,
    username: row.username,
    passwordHash: row.passwordHash,
    role,
    isActive: row.isActive,
    allAccess: row.allAccess,
    allowedNodeIds: Array.isArray(row.allowedNodeIdsJson)
      ? row.allowedNodeIdsJson.filter((v): v is string => typeof v === "string")
      : [],
    allowedDomains: Array.isArray(row.allowedDomainsJson)
      ? row.allowedDomainsJson.filter((v): v is string => typeof v === "string")
      : [],
    lastLoginAt: row.lastLoginAt ?? null,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

function mapChatSessionRow(raw: unknown): ChatSessionRecord {
  const row = raw as PrismaChatSessionRow & { readonly userId?: string | null };
  return {
    id: row.id,
    userId: row.userId ?? null,
    domain: row.domain ?? "",
    nodeId: row.nodeId ?? "",
    scopedDocroot: row.scopedDocroot ?? "",
    vhostConfigPath: row.vhostConfigPath ?? "",
    createdBy: row.createdBy,
    createdAt: row.createdAt,
    messages: Array.isArray(row.messages) ? row.messages.map(mapChatMessageRow) : [],
  };
}

function mapUpdateReleaseRow(raw: unknown): UpdateReleaseRecord {
  const row = raw as PrismaUpdateReleaseRow;
  return {
    version: row.version,
    sha256: row.sha256,
    artifact: Buffer.from(row.artifact),
    artifactSizeBytes: row.sizeBytes,
    canaryNodeIds: Array.isArray(row.canaryNodeIds)
      ? (row.canaryNodeIds.filter((v): v is string => typeof v === "string"))
      : [],
    publishedAt: row.publishedAt,
  };
}

function mapAuditRow(raw: unknown): AuditLogRecord {
  const row = raw as PrismaAuditRow;
  return {
    id: row.id,
    actorType: row.actorType as AuditLogRecord["actorType"],
    actorId: row.actorId,
    action: row.action,
    nodeId: row.nodeId ?? null,
    jobId: row.jobId ?? null,
    metadataJson:
      row.metadataJson && typeof row.metadataJson === "object" && !Array.isArray(row.metadataJson)
        ? (row.metadataJson as Record<string, unknown>)
        : {},
    createdAt: row.createdAt,
  };
}

function toBigIntOrNull(value: bigint | number | null | undefined): bigint | null {
  if (value === null || value === undefined) {
    return null;
  }
  return typeof value === "bigint" ? value : BigInt(value);
}

function mapNodeRow(raw: unknown): NodeRecord {
  const row = raw as PrismaFullNodeRow;
  return {
    id: row.id,
    hostname: row.hostname,
    agentVersion: row.agentVersion,
    osDistro: row.osDistro ?? null,
    osVersion: row.osVersion ?? null,
    kernelVersion: row.kernelVersion ?? null,
    arch: row.arch ?? null,
    uptimeSeconds: toBigIntOrNull(row.uptimeSeconds),
    loadAvg1m: row.loadAvg1m ?? null,
    memTotalBytes: toBigIntOrNull(row.memTotalBytes),
    memAvailableBytes: toBigIntOrNull(row.memAvailableBytes),
    certFingerprintSha256: row.certFingerprintSha256,
    lastSeenAt: row.lastSeenAt,
  };
}

function mapItopBaselineImportRow(raw: unknown): ItopBaselineImportRecord {
  const row = raw as PrismaItopBaselineImportRow;
  const assetType =
    row.assetType === "services" || row.assetType === "domains"
      ? row.assetType
      : "servers";
  return {
    id: row.id,
    assetType,
    filename: row.filename,
    headersJson: Array.isArray(row.headersJson)
      ? row.headersJson.filter((h): h is string => typeof h === "string")
      : [],
    rowCount: row.rowCount,
    uploadedBy: row.uploadedBy,
    createdAt: row.createdAt,
  };
}

function mapItopBaselineRow(raw: unknown): ItopBaselineRowRecord {
  const row = raw as PrismaItopBaselineRow;
  const rawRow =
    row.rawRowJson && typeof row.rawRowJson === "object" && !Array.isArray(row.rawRowJson)
      ? (row.rawRowJson as Record<string, unknown>)
      : {};
  const normalized: Record<string, string> = {};
  for (const [key, value] of Object.entries(rawRow)) {
    normalized[key] = typeof value === "string" ? value : String(value ?? "");
  }
  return {
    id: row.id,
    importId: row.importId,
    rowIndex: row.rowIndex,
    reconciliationKey: row.reconciliationKey,
    serialNumber: row.serialNumber ?? null,
    hostname: row.hostname ?? null,
    managementIp: row.managementIp ?? null,
    rawRowJson: normalized,
  };
}

function mapAssetProfileRow(raw: unknown): AssetProfileRecord {
  const row = raw as PrismaAssetProfileRow;
  return {
    nodeId: row.nodeId,
    assetName: row.assetName ?? null,
    codename: row.codename ?? null,
    organization: row.organization ?? null,
    location: row.location ?? null,
    environment: row.environment ?? null,
    serialOverride: row.serialOverride ?? null,
    notes: row.notes ?? null,
    lastExportedAt: row.lastExportedAt ?? null,
    updatedAt: row.updatedAt,
  };
}

function mapHardwareInfo(raw: unknown): HardwareInfo | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return null;
  }
  const obj = raw as Record<string, unknown>;
  const keys = [
    "brand",
    "model",
    "serial_number",
    "cpu_cores",
    "ram_total_mb",
    "ip_addresses",
  ];
  if (!keys.some((key) => Object.prototype.hasOwnProperty.call(obj, key))) {
    return null;
  }
  return {
    brand: typeof obj["brand"] === "string" ? obj["brand"] : null,
    model: typeof obj["model"] === "string" ? obj["model"] : null,
    serial_number:
      typeof obj["serial_number"] === "string" ? obj["serial_number"] : null,
    cpu_cores: typeof obj["cpu_cores"] === "number" ? obj["cpu_cores"] : null,
    ram_total_mb:
      typeof obj["ram_total_mb"] === "number" ? obj["ram_total_mb"] : null,
    ip_addresses: Array.isArray(obj["ip_addresses"])
      ? obj["ip_addresses"].filter((ip): ip is string => typeof ip === "string")
      : [],
    ...(Array.isArray(obj["php_runtimes"])
      ? {
          php_runtimes: obj["php_runtimes"].filter(
            (r): r is string => typeof r === "string",
          ),
        }
      : {}),
    ...(typeof obj["disk_total_gb"] === "number"
      ? { disk_total_gb: obj["disk_total_gb"] }
      : {}),
    ...(typeof obj["disk_used_gb"] === "number"
      ? { disk_used_gb: obj["disk_used_gb"] }
      : {}),
  };
}

function mapDomainRow(raw: unknown): DomainInventoryRecord {
  const row = raw as PrismaDomainRow & {
    readonly isLive?: boolean | null;
    readonly liveReason?: string | null;
    readonly phpRuntime?: string | null;
    readonly phpSource?: string | null;
    readonly sslEnabled?: boolean | null;
    readonly certFile?: string | null;
    readonly appStackJson?: Record<string, unknown> | null;
  };
  return {
    id: row.id,
    nodeId: row.nodeId,
    domain: row.domain,
    docroot: row.docroot,
    webServer: row.webServer,
    runtimeVersion: row.runtimeVersion ?? null,
    vhostConfigPath: row.vhostConfigPath,
    isLive: row.isLive ?? null,
    liveReason: row.liveReason ?? null,
    phpRuntime: row.phpRuntime ?? row.runtimeVersion ?? null,
    phpSource: row.phpSource ?? null,
    sslEnabled: row.sslEnabled ?? null,
    certFile: row.certFile ?? null,
    appStack: row.appStackJson ?? null,
    updatedAt: row.updatedAt,
  };
}

function mapTelemetryRow(raw: unknown): TelemetrySnapshotRecord {
  const row = raw as PrismaTelemetryRow;
  return {
    id: row.id,
    nodeId: row.nodeId,
    agentVersion: row.agentVersion,
    collectedAt: row.collectedAt,
    osInfoJson: row.osInfoJson as OsInfo,
    osPackagesJson: Array.isArray(row.osPackagesJson)
      ? (row.osPackagesJson as OsPackageItem[])
      : [],
    webrootDeltasJson: Array.isArray(row.webrootDeltasJson)
      ? (row.webrootDeltasJson as WebrootDeltaItem[])
      : [],
    persistenceJson: row.persistenceJson as PersistenceSnapshot,
    collectorWarningsJson: Array.isArray(row.collectorWarningsJson)
      ? (row.collectorWarningsJson as CollectorWarning[])
      : [],
    serviceConfigDigestsJson: Array.isArray(row.serviceConfigDigestsJson)
      ? (row.serviceConfigDigestsJson as ServiceConfigDigest[])
      : [],
    hardwareInfoJson: mapHardwareInfo(row.hardwareInfoJson),
    activeServicesJson: Array.isArray(row.activeServicesJson)
      ? row.activeServicesJson.filter((s): s is string => typeof s === "string")
      : [],
    receivedAt: row.receivedAt,
  };
}

function buildExecutionBundleFromJobRow(row: PrismaJobRow): ExecutionBundle | null {
  if (
    !row.issuedAt ||
    !row.expiresAt ||
    !row.approvedBy ||
    !row.signature ||
    !row.preconditionDigest ||
    !row.actionType
  ) {
    return null;
  }
  return {
    schema_version: "1.0.0",
    job_id: row.id,
    node_id: row.nodeId,
    status: "approved",
    action_type: row.actionType as ExecutionAction,
    action_params: (row.actionParamsJson ?? {}) as ExecutionActionParams,
    domain: row.domain ?? null,
    precondition_digest: row.preconditionDigest,
    issued_at: row.issuedAt.toISOString(),
    expires_at: row.expiresAt.toISOString(),
    approved_by: row.approvedBy,
    signature: row.signature,
  };
}

function findingCreateData(
  input: Pick<
    CreateDraftJobInput,
    | "nodeId"
    | "domain"
    | "source"
    | "summary"
    | "severity"
    | "confidence"
    | "compatibilityVerdict"
    | "compatibilityNotes"
    | "evidence"
  >,
  id: string,
  now: Date,
): Record<string, unknown> {
  return {
    id,
    nodeId: input.nodeId,
    domain: input.domain,
    source: input.source,
    severity: input.severity,
    confidence: input.confidence,
    summary: input.summary,
    compatibilityVerdict: input.compatibilityVerdict,
    compatibilityNotes: input.compatibilityNotes,
    evidenceJson: input.evidence,
    createdAt: now,
  };
}

function mapEnrollmentTokenRow(raw: unknown): EnrollmentTokenRecord {
  const row = raw as {
    readonly id: string;
    readonly nodeId: string;
    readonly tokenHash: string;
    readonly monitoredServices: string | null;
    readonly createdBy: string;
    readonly expiresAt: Date;
    readonly usedAt: Date | null;
    readonly usedFromIp: string | null;
    readonly createdAt: Date;
  };
  return {
    id: row.id,
    nodeId: row.nodeId,
    tokenHash: row.tokenHash,
    monitoredServices: row.monitoredServices ?? null,
    createdBy: row.createdBy,
    expiresAt: row.expiresAt instanceof Date ? row.expiresAt : new Date(row.expiresAt),
    usedAt: row.usedAt ? (row.usedAt instanceof Date ? row.usedAt : new Date(row.usedAt)) : null,
    usedFromIp: row.usedFromIp ?? null,
    createdAt: row.createdAt instanceof Date ? row.createdAt : new Date(row.createdAt),
  };
}

export class PrismaAgentRepository implements HubRepository {
  private readonly prisma: PrismaClientLike;

  public constructor(prisma: PrismaClientLike) {
    this.prisma = prisma;
  }

  public async recordHeartbeat(
    identity: VerifiedAgentIdentity,
    payload: HeartbeatPayload,
    now: Date = new Date(),
  ): Promise<{ readonly recordedAt: string }> {
    const nodeId = identity.nodeId;

    await this.prisma.$transaction(async (tx) => {
      await tx.node.upsert({
        where: { id: nodeId },
        create: {
          id: nodeId,
          hostname: payload.hostname,
          agentVersion: payload.agent_version,
          uptimeSeconds: BigInt(payload.uptime_seconds),
          loadAvg1m: payload.load_avg_1m,
          memTotalBytes: BigInt(payload.mem_total_bytes),
          memAvailableBytes: BigInt(payload.mem_available_bytes),
          certFingerprintSha256: identity.certFingerprintSha256,
          lastSeenAt: now,
        },
        update: {
          hostname: payload.hostname,
          agentVersion: payload.agent_version,
          uptimeSeconds: BigInt(payload.uptime_seconds),
          loadAvg1m: payload.load_avg_1m,
          memTotalBytes: BigInt(payload.mem_total_bytes),
          memAvailableBytes: BigInt(payload.mem_available_bytes),
          certFingerprintSha256: identity.certFingerprintSha256,
          lastSeenAt: now,
        },
      });

      await tx.auditLog.create({
        data: {
          actorType: "agent",
          actorId: nodeId,
          action: "agent.heartbeat",
          nodeId,
          metadataJson: {
            agent_version: payload.agent_version,
            sent_at: payload.sent_at,
            cert_fingerprint_sha256: identity.certFingerprintSha256,
          },
        },
      });
    });

    return { recordedAt: now.toISOString() };
  }

  public async recordTelemetry(
    identity: VerifiedAgentIdentity,
    payload: TelemetryPayload,
    now: Date = new Date(),
  ): Promise<{
    readonly snapshotId: string;
    readonly domainsUpserted: number;
    readonly warningsCount: number;
  }> {
    const nodeId = identity.nodeId;
    const collectedAt = new Date(payload.collected_at);

    const snapshot = await this.prisma.$transaction(async (tx) => {
      await tx.node.upsert({
        where: { id: nodeId },
        create: {
          id: nodeId,
          hostname: payload.os_info.hostname,
          agentVersion: payload.agent_version,
          osDistro: payload.os_info.distro,
          osVersion: payload.os_info.version,
          kernelVersion: payload.os_info.kernel,
          arch: payload.os_info.arch,
          uptimeSeconds: BigInt(payload.os_info.uptime_seconds),
          certFingerprintSha256: identity.certFingerprintSha256,
          lastSeenAt: now,
        },
        update: {
          hostname: payload.os_info.hostname,
          agentVersion: payload.agent_version,
          osDistro: payload.os_info.distro,
          osVersion: payload.os_info.version,
          kernelVersion: payload.os_info.kernel,
          arch: payload.os_info.arch,
          uptimeSeconds: BigInt(payload.os_info.uptime_seconds),
          certFingerprintSha256: identity.certFingerprintSha256,
          lastSeenAt: now,
        },
      });

      for (const dom of payload.domains) {
        await tx.domainInventory.upsert({
          where: { nodeId_domain: { nodeId, domain: dom.domain } },
          create: {
            nodeId,
            domain: dom.domain,
            docroot: dom.docroot,
            webServer: dom.web_server,
            runtimeVersion: dom.runtime_version,
            vhostConfigPath: dom.vhost_config_path,
            isLive: dom.is_live ?? null,
            liveReason: dom.live_reason ?? null,
            phpRuntime: dom.php_runtime ?? dom.runtime_version ?? null,
            phpSource: dom.php_source ?? null,
            sslEnabled: dom.ssl_enabled ?? null,
            certFile: dom.cert_file ?? null,
            appStackJson: dom.app_stack ? (dom.app_stack as unknown as Record<string, unknown>) : null,
          },
          update: {
            docroot: dom.docroot,
            webServer: dom.web_server,
            runtimeVersion: dom.runtime_version,
            vhostConfigPath: dom.vhost_config_path,
            isLive: dom.is_live ?? null,
            liveReason: dom.live_reason ?? null,
            phpRuntime: dom.php_runtime ?? dom.runtime_version ?? null,
            phpSource: dom.php_source ?? null,
            sslEnabled: dom.ssl_enabled ?? null,
            certFile: dom.cert_file ?? null,
            appStackJson: dom.app_stack ? (dom.app_stack as unknown as Record<string, unknown>) : null,
          },
        });
      }

      const createdSnapshot = (await tx.telemetrySnapshot.create({
        data: {
          nodeId,
          agentVersion: payload.agent_version,
          collectedAt,
          osInfoJson: payload.os_info,
          osPackagesJson: payload.os_packages,
          webrootDeltasJson: payload.webroot_deltas,
          persistenceJson: payload.persistence,
          collectorWarningsJson: payload.collector_warnings,
          serviceConfigDigestsJson: payload.service_config_digests ?? [],
          hardwareInfoJson: payload.hardware_info ?? {},
          activeServicesJson: payload.active_services ?? [],
          receivedAt: now,
        },
      })) as { readonly id: string };

      await tx.auditLog.create({
        data: {
          actorType: "agent",
          actorId: nodeId,
          action: "agent.telemetry",
          nodeId,
          metadataJson: {
            snapshot_id: createdSnapshot.id,
            domains_count: payload.domains.length,
            os_packages_count: payload.os_packages.length,
            warnings_count: payload.collector_warnings.length,
          },
        },
      });

      return createdSnapshot;
    });

    // Prisma create returns an opaque row; only the generated id is needed here.
    const snapshotRow = snapshot as { readonly id: string };
    return {
      snapshotId: snapshotRow.id,
      domainsUpserted: payload.domains.length,
      warningsCount: payload.collector_warnings.length,
    };
  }

  public async recordHealthHeartbeat(
    identity: VerifiedAgentIdentity,
    payload: HealthHeartbeatPayload,
    now: Date = new Date(),
  ): Promise<NodeHealthStateRecord> {
    const nodeId = identity.nodeId;
    const uptime = payload.uptime_secs !== null ? BigInt(Math.max(0, Math.trunc(payload.uptime_secs))) : null;
    const toBytes = (mb: number | null) =>
      mb !== null ? BigInt(Math.max(0, Math.round(mb * 1024 * 1024))) : null;
    const serviceStates = payload.service_states.map((svc) => ({
      name: svc.name,
      state: svc.state,
      ...(svc.detail !== undefined ? { detail: svc.detail } : {}),
    }));
    const row = await this.prisma.$transaction(async (tx) => {
      await tx.node.upsert({
        where: { id: nodeId },
        create: {
          id: nodeId,
          hostname: nodeId,
          agentVersion: payload.agent_version,
          uptimeSeconds: uptime,
          loadAvg1m: payload.load_avg.m1,
          memTotalBytes: toBytes(payload.ram_total_mb),
          memAvailableBytes: toBytes(payload.ram_available_mb),
          certFingerprintSha256: identity.certFingerprintSha256,
          lastSeenAt: now,
        },
        update: {
          agentVersion: payload.agent_version,
          uptimeSeconds: uptime,
          loadAvg1m: payload.load_avg.m1,
          memTotalBytes: toBytes(payload.ram_total_mb),
          memAvailableBytes: toBytes(payload.ram_available_mb),
          certFingerprintSha256: identity.certFingerprintSha256,
          lastSeenAt: now,
        },
      });
      const data = {
        status: "online",
        lastHeartbeatAt: now,
        uptimeSecs: uptime,
        load1m: payload.load_avg.m1,
        load5m: payload.load_avg.m5,
        load15m: payload.load_avg.m15,
        cpuUsagePct: payload.cpu_usage_pct,
        ramTotalMb: payload.ram_total_mb,
        ramAvailableMb: payload.ram_available_mb,
        ramUsedPct: payload.ram_used_pct,
        swapTotalMb: payload.swap_total_mb,
        swapUsedMb: payload.swap_used_mb,
        diskTotalGb: payload.disk_total_gb,
        diskUsedGb: payload.disk_used_gb,
        diskUsedPct: payload.disk_used_pct,
        inodeTotal: payload.inode_total !== null ? BigInt(Math.max(0, Math.trunc(payload.inode_total))) : null,
        inodeUsed: payload.inode_used !== null ? BigInt(Math.max(0, Math.trunc(payload.inode_used))) : null,
        inodeUsedPct: payload.inode_used_pct,
        serviceStatesJson: serviceStates,
        lastTriggersJson: payload.triggers ? [...payload.triggers] : [],
        ...(identity.certExpiresAt ? { certExpiresAt: identity.certExpiresAt } : {}),
        updatedAt: now,
      };
      const upserted = await tx.nodeHealthState.upsert({
        where: { nodeId },
        create: { nodeId, ...data },
        update: data,
      });
      const currentServiceNames = new Set(serviceStates.map((svc) => svc.name));
      const openServiceAlerts = await tx.healthAlert.findMany({
        where: { nodeId, kind: "service_down", status: "open" },
      });
      for (const rawAlert of openServiceAlerts) {
        const alert = rawAlert as { id: string; alertKey: string };
        const svcName = alert.alertKey.startsWith("service_down:")
          ? alert.alertKey.slice("service_down:".length)
          : "";
        if (svcName && !currentServiceNames.has(svcName)) {
          await tx.healthAlert.update({
            where: { id: alert.id },
            data: { status: "resolved", resolvedAt: now, lastSeenAt: now },
          });
        }
      }
      if (SEMVER_VERSION_REGEX.test(payload.agent_version)) {
        const releaseRows = await tx.updateRelease.findMany();
        for (const releaseRow of releaseRows) {
          const release = mapUpdateReleaseRow(releaseRow);
          if (
            release.canaryNodeIds.includes(nodeId) &&
            compareSemver(release.version, payload.agent_version) <= 0
          ) {
            await tx.updateRelease.update({
              where: { version: release.version },
              data: {
                canaryNodeIds: release.canaryNodeIds.filter((id) => id !== nodeId),
              },
            });
          }
        }
      }
      return upserted;
    });
    return mapNodeHealthStateRow(row);
  }

  public async setNodeHealthStatus(
    nodeId: string,
    status: NodeHealthStatus,
    now: Date = new Date(),
  ): Promise<NodeHealthStateRecord | null> {
    const row = await this.prisma.$transaction(async (tx) => {
      const existing = await tx.nodeHealthState.findUnique({ where: { nodeId } });
      if (!existing) {
        return null;
      }
      return tx.nodeHealthState.update({
        where: { nodeId },
        data: { status, updatedAt: now },
      });
    });
    return row ? mapNodeHealthStateRow(row) : null;
  }

  public async findDomainScope(domain: string): Promise<DomainInventoryRecord | null> {
    return this.prisma.$transaction(async (tx) => {
      const row = await tx.domainInventory.findFirst({
        where: { domain: { equals: domain.trim(), mode: "insensitive" } },
        orderBy: { updatedAt: "desc" },
      });
      return row ? mapDomainRow(row) : null;
    });
  }

  public async getLatestTelemetrySnapshot(
    nodeId: string,
  ): Promise<TelemetrySnapshotRecord | null> {
    return this.prisma.$transaction(async (tx) => {
      const row = await tx.telemetrySnapshot.findFirst({
        where: { nodeId },
        orderBy: { receivedAt: "desc" },
      });
      return row ? mapTelemetryRow(row) : null;
    });
  }

  public async getFleetSummary(now: Date = new Date()): Promise<{
    readonly totalNodes: number;
    readonly onlineNodes: number;
    readonly pendingAccCount: number;
  }> {
    return this.prisma.$transaction(async (tx) => {
      const totalNodes = await tx.node.count();
      const onlineNodes = await tx.node.count({
        where: { lastSeenAt: { gte: new Date(now.getTime() - ONLINE_NODE_WINDOW_MS) } },
      });
      const pendingAccCount = await tx.job.count({
        where: { status: "pending_acc", accDecision: "pending" },
      });
      return { totalNodes, onlineNodes, pendingAccCount };
    });
  }

  public async recordFindingOnly(
    input: Omit<
      CreateDraftJobInput,
      "actionType" | "actionParams" | "preconditionDigest" | "ttlSeconds"
    >,
    now: Date = new Date(),
  ): Promise<FindingRecord> {
    const row = await this.prisma.$transaction(async (tx) => {
      const created = await tx.finding.create({
        data: findingCreateData(input, randomUUID(), now),
      });
      const createdFinding = created as PrismaFindingRow;
      await tx.auditLog.create({
        data: {
          actorType: "system",
          actorId: "triage-pipeline",
          action: "finding.recorded",
          nodeId: input.nodeId,
          metadataJson: {
            finding_id: createdFinding.id,
            severity: input.severity,
            source: input.source,
          },
          createdAt: now,
        },
      });
      return created;
    });
    return mapFindingRow(row);
  }

  public async createPendingAccJob(
    input: CreateDraftJobInput,
    now: Date = new Date(),
  ): Promise<{ readonly finding: FindingRecord; readonly job: AccJobRecord }> {
    const findingId = randomUUID();
    const jobId = randomUUID();
    const ttlSeconds =
      typeof input.ttlSeconds === "number" && input.ttlSeconds > 0
        ? input.ttlSeconds
        : DEFAULT_PENDING_ACC_TTL_SECS;
    const expiresAt = new Date(now.getTime() + ttlSeconds * 1000);

    const rows = await this.prisma.$transaction(async (tx) => {
      const finding = await tx.finding.create({
        data: findingCreateData(input, findingId, now),
      });
      const job = await tx.job.create({
        data: {
          id: jobId,
          nodeId: input.nodeId,
          findingId,
          domain: input.domain,
          summary: input.summary,
          severity: input.severity,
          compatibilityVerdict: input.compatibilityVerdict,
          compatibilityNotes: input.compatibilityNotes,
          evidenceJson: input.evidence,
          status: "pending_acc",
          accDecision: "pending",
          actionType: input.actionType,
          actionParamsJson: input.actionParams,
          preconditionDigest: input.preconditionDigest,
          issuedAt: now,
          expiresAt,
          approvedBy: null,
          rejectedBy: null,
          rejectedReason: null,
          signature: null,
          executionResultJson: null,
          createdAt: now,
          updatedAt: now,
        },
      });
      await tx.auditLog.create({
        data: {
          actorType: "system",
          actorId: "triage-pipeline",
          action: "acc.job_created",
          nodeId: input.nodeId,
          jobId,
          metadataJson: {
            finding_id: findingId,
            action_type: input.actionType,
            severity: input.severity,
            precondition_digest: input.preconditionDigest,
          },
          createdAt: now,
        },
      });
      return { finding, job };
    });

    return {
      finding: mapFindingRow(rows.finding),
      job: mapJobRow(rows.job),
    };
  }

  public async listAccJobs(filter?: {
    readonly status?: string;
    readonly severity?: string;
  }): Promise<readonly AccJobRecord[]> {
    const where: Record<string, unknown> = {};
    if (filter?.status && filter.status !== "all") {
      where["status"] = filter.status;
    }
    if (filter?.severity && filter.severity !== "all") {
      where["severity"] = filter.severity;
    }
    return this.prisma.$transaction(async (tx) => {
      const rows = await tx.job.findMany({ where, orderBy: { createdAt: "desc" } });
      return rows.map(mapJobRow);
    });
  }

  public async getAccJob(jobId: string): Promise<AccJobRecord | null> {
    return this.prisma.$transaction(async (tx) => {
      const row = await tx.job.findUnique({ where: { id: jobId } });
      return row ? mapJobRow(row) : null;
    });
  }

  public async approveAccJob(
    jobId: string,
    signed: {
      readonly approvedBy: string;
      readonly issuedAt: Date;
      readonly expiresAt: Date;
      readonly preconditionDigest: string;
      readonly signature: string;
    },
  ): Promise<AccJobRecord> {
    const now = signed.issuedAt;
    const row = await this.prisma.$transaction(async (tx) => {
      const claim = await tx.job.updateMany({
        where: {
          id: jobId,
          status: "pending_acc",
          accDecision: "pending",
          expiresAt: { gt: now },
        },
        data: {
          status: "approved",
          accDecision: "approved",
          preconditionDigest: signed.preconditionDigest,
          issuedAt: signed.issuedAt,
          expiresAt: signed.expiresAt,
          approvedBy: signed.approvedBy,
          signature: signed.signature,
          rejectedBy: null,
          rejectedReason: null,
          updatedAt: signed.issuedAt,
        },
      });
      if (claim.count !== 1) {
        const existingRaw = await tx.job.findUnique({ where: { id: jobId } });
        if (!existingRaw) {
          throw new Error(`Job not found: ${jobId}`);
        }
        const existing = mapJobRow(existingRaw);
        if (existing.status === "pending_acc" && existing.expiresAt.getTime() <= now.getTime()) {
          throw new AccJobExpiredError(jobId, existing.expiresAt);
        }
        throw new AccJobStateConflictError(jobId, existing.status);
      }
      const updated = await tx.job.findUnique({ where: { id: jobId } });
      if (!updated) {
        throw new Error(`Job disappeared after update: ${jobId}`);
      }
      const mapped = mapJobRow(updated);
      await tx.auditLog.create({
        data: {
          actorType: "admin",
          actorId: signed.approvedBy,
          action: "acc.approved",
          nodeId: mapped.nodeId,
          jobId,
          metadataJson: {
            action_type: mapped.actionType,
            precondition_digest: signed.preconditionDigest,
            expires_at: signed.expiresAt.toISOString(),
          },
          createdAt: signed.issuedAt,
        },
      });
      return updated;
    });
    return mapJobRow(row);
  }

  public async rejectAccJob(
    jobId: string,
    decision: {
      readonly rejectedBy: string;
      readonly reason: string;
      readonly now?: Date;
    },
  ): Promise<AccJobRecord> {
    const now = decision.now ?? new Date();
    const row = await this.prisma.$transaction(async (tx) => {
      const claim = await tx.job.updateMany({
        where: {
          id: jobId,
          status: "pending_acc",
          accDecision: "pending",
        },
        data: {
          status: "rejected",
          accDecision: "rejected",
          rejectedBy: decision.rejectedBy,
          rejectedReason: decision.reason,
          updatedAt: now,
        },
      });
      if (claim.count !== 1) {
        const existingRaw = await tx.job.findUnique({ where: { id: jobId } });
        if (!existingRaw) {
          throw new Error(`Job not found: ${jobId}`);
        }
        const existing = mapJobRow(existingRaw);
        throw new AccJobStateConflictError(jobId, existing.status);
      }
      const updated = await tx.job.findUnique({ where: { id: jobId } });
      if (!updated) {
        throw new Error(`Job disappeared after update: ${jobId}`);
      }
      const mapped = mapJobRow(updated);
      await tx.auditLog.create({
        data: {
          actorType: "admin",
          actorId: decision.rejectedBy,
          action: "acc.rejected",
          nodeId: mapped.nodeId,
          jobId,
          metadataJson: { reason: decision.reason },
          createdAt: now,
        },
      });
      return updated;
    });
    return mapJobRow(row);
  }

  public async enqueueDiagnosticJob(
    nodeId: string,
    task: DiagnosticTask,
    chatSessionId: string | null = null,
    now: Date = new Date(),
  ): Promise<DiagnosticJobRecord> {
    const row = await this.prisma.$transaction(async (tx) => {
      const created = await tx.diagnosticJob.create({
        data: {
          id: task.job_id,
          nodeId,
          chatSessionId,
          domain: task.domain,
          scopedDocroot: task.scoped_docroot,
          vhostConfigPath: task.vhost_config_path,
          tool: task.tool,
          argsJson: task.args,
          status: "queued",
          resultJson: null,
          issuedAt: new Date(task.issued_at),
          expiresAt: new Date(task.expires_at),
          completedAt: null,
        },
      });
      await tx.auditLog.create({
        data: {
          actorType: "system",
          actorId: "diagnostic-router",
          action: "diagnostic.job_enqueued",
          nodeId,
          metadataJson: {
            diagnostic_job_id: task.job_id,
            tool: task.tool,
            chat_session_id: chatSessionId,
          },
          createdAt: now,
        },
      });
      return created;
    });
    return mapDiagnosticJobRow(row);
  }

  public async getDiagnosticJob(jobId: string): Promise<DiagnosticJobRecord | null> {
    return this.prisma.$transaction(async (tx) => {
      const row = await tx.diagnosticJob.findUnique({ where: { id: jobId } });
      return row ? mapDiagnosticJobRow(row) : null;
    });
  }

  public async hasPendingDiagnosticJobs(nodeId: string): Promise<boolean> {
    return this.prisma.$transaction(async (tx) => {
      const count = await tx.diagnosticJob.count({
        where: { nodeId, status: "queued" },
      });
      return count > 0;
    });
  }

  public async claimNextDiagnosticJob(
    identity: VerifiedAgentIdentity,
    now: Date = new Date(),
  ): Promise<DiagnosticTask | null> {
    const nodeId = identity.nodeId;
    return this.prisma.$transaction(async (tx) => {
      const rows = await tx.diagnosticJob.findMany({
        where: { nodeId, status: "queued" },
        orderBy: { issuedAt: "asc" },
      });
      for (const raw of rows) {
        const row = raw as PrismaDiagnosticJobRow;
        if (row.expiresAt.getTime() <= now.getTime()) {
          await tx.diagnosticJob.updateMany({
            where: { id: row.id, status: "queued" },
            data: { status: "failed", completedAt: now },
          });
          continue;
        }
        const claimed = await tx.diagnosticJob.updateMany({
          where: { id: row.id, status: "queued" },
          data: { status: "dispatched" },
        });
        if (claimed.count === 1) {
          await tx.auditLog.create({
            data: {
              actorType: "agent",
              actorId: nodeId,
              action: "agent.diagnostic.dispatched",
              nodeId,
              metadataJson: { diagnostic_job_id: row.id, tool: row.tool },
              createdAt: now,
            },
          });
          return mapDiagnosticTaskRow(row);
        }
      }
      return null;
    });
  }

  public async completeDiagnosticJob(
    identity: VerifiedAgentIdentity,
    jobId: string,
    result: DiagnosticResult,
    now: Date = new Date(),
  ): Promise<DiagnosticJobRecord | null> {
    const nodeId = identity.nodeId;
    const row = await this.prisma.$transaction(async (tx) => {
      const existingRaw = await tx.diagnosticJob.findUnique({ where: { id: jobId } });
      if (!existingRaw) {
        return null;
      }
      const existing = mapDiagnosticJobRow(existingRaw) as DiagnosticJobRecord;
      if (existing.nodeId !== nodeId) {
        return null;
      }
      if (existing.status !== "dispatched") {
        return null;
      }
      const updated = await tx.diagnosticJob.update({
        where: { id: jobId },
        data: {
          status: result.status === "ok" ? "completed" : "failed",
          resultJson: result,
          completedAt: now,
        },
      });
      if (existing.chatSessionId) {
        const session = await tx.chatSession.findUnique({
          where: { id: existing.chatSessionId },
        });
        if (session) {
          await tx.chatMessage.create({
            data: {
              id: randomUUID(),
              sessionId: existing.chatSessionId,
              role: "tool_result",
              content: JSON.stringify(result),
              toolCallsJson: null,
              createdAt: now,
            },
          });
        }
      }
      await tx.auditLog.create({
        data: {
          actorType: "agent",
          actorId: nodeId,
          action: "agent.diagnostic.result",
          nodeId,
          metadataJson: {
            diagnostic_job_id: jobId,
            status: result.status,
          },
          createdAt: now,
        },
      });
      return updated;
    });
    return row ? mapDiagnosticJobRow(row) : null;
  }

  public async claimNextApprovedExecutionJob(
    identity: VerifiedAgentIdentity,
    now: Date = new Date(),
  ): Promise<ExecutionBundle | null> {
    const nodeId = identity.nodeId;
    return this.prisma.$transaction(async (tx) => {
      const rows = await tx.job.findMany({
        where: { nodeId, status: "approved", accDecision: "approved" },
        orderBy: { createdAt: "asc" },
      });
      for (const raw of rows) {
        const row = raw as PrismaJobRow;
        if (row.expiresAt && row.expiresAt.getTime() < now.getTime()) {
          await tx.job.updateMany({
            where: { id: row.id, status: "approved" },
            data: { status: "aborted_drift", updatedAt: now },
          });
          await tx.auditLog.create({
            data: {
              actorType: "system",
              actorId: "hub-dispatch",
              action: "execution.expired_before_dispatch",
              nodeId,
              jobId: row.id,
              metadataJson: { expires_at: row.expiresAt.toISOString() },
              createdAt: now,
            },
          });
          continue;
        }
        const bundle = buildExecutionBundleFromJobRow(row);
        if (!bundle) {
          continue;
        }
        const claimed = await tx.job.updateMany({
          where: { id: row.id, status: "approved", accDecision: "approved" },
          data: { status: "running", updatedAt: now },
        });
        if (claimed.count === 1) {
          await tx.auditLog.create({
            data: {
              actorType: "agent",
              actorId: nodeId,
              action: "agent.execution.dispatched",
              nodeId,
              jobId: row.id,
              metadataJson: {
                action_type: bundle.action_type,
                precondition_digest: bundle.precondition_digest,
                expires_at: bundle.expires_at,
              },
              createdAt: now,
            },
          });
          return bundle;
        }
      }
      return null;
    });
  }

  public async completeExecutionJob(
    identity: VerifiedAgentIdentity,
    jobId: string,
    result: ExecutionResult,
    now: Date = new Date(),
  ): Promise<AccJobRecord | null> {
    const nodeId = identity.nodeId;
    const row = await this.prisma.$transaction(async (tx) => {
      const existingRaw = await tx.job.findUnique({ where: { id: jobId } });
      if (!existingRaw) {
        return null;
      }
      const existing = mapJobRow(existingRaw);
      if (existing.nodeId !== nodeId) {
        return null;
      }
      if (existing.status !== "running") {
        return null;
      }
      if (existing.actionType !== result.action_type) {
        return null;
      }
      const updated = await tx.job.update({
        where: { id: jobId },
        data: {
          status: result.status as JobStatus,
          executionResultJson: result,
          updatedAt: now,
        },
      });
      await tx.auditLog.create({
        data: {
          actorType: "agent",
          actorId: nodeId,
          action: "agent.execution.result",
          nodeId,
          jobId,
          metadataJson: {
            status: result.status,
            rollback_performed: result.rollback_performed,
            precondition_digest_observed: result.precondition_digest_observed,
          },
          createdAt: now,
        },
      });
      return updated;
    });
    return row ? mapJobRow(row) : null;
  }

  public async publishUpdateRelease(
    input: {
      readonly version: string;
      readonly artifact: Buffer;
      readonly canaryNodeIds: readonly string[];
    },
    now: Date = new Date(),
  ): Promise<UpdateReleaseRecord> {
    const sha256 = createHash("sha256").update(input.artifact).digest("hex");
    const canaryNodeIds = [...new Set(input.canaryNodeIds)];
    const row = await this.prisma.$transaction(async (tx) => {
      const saved = await tx.updateRelease.upsert({
        where: { version: input.version },
        create: {
          version: input.version,
          sha256,
          artifact: input.artifact,
          sizeBytes: input.artifact.length,
          canaryNodeIds,
          publishedAt: now,
        },
        update: {
          sha256,
          artifact: input.artifact,
          sizeBytes: input.artifact.length,
          canaryNodeIds,
          publishedAt: now,
        },
      });
      await tx.auditLog.create({
        data: {
          actorType: "admin",
          actorId: "update-release",
          action: "update.release_published",
          metadataJson: {
            version: input.version,
            sha256,
            artifact_size_bytes: input.artifact.length,
            canary_node_ids: canaryNodeIds,
          },
          createdAt: now,
        },
      });
      return saved;
    });
    return mapUpdateReleaseRow(row);
  }

  public async listUpdateReleases(): Promise<readonly UpdateReleaseRecord[]> {
    return this.prisma.$transaction(async (tx) => {
      const rows = await tx.updateRelease.findMany();
      return rows.map(mapUpdateReleaseRow).sort((a, b) => compareSemver(b.version, a.version));
    });
  }

  public async getCanaryUpdateRelease(
    nodeId: string,
    _now: Date = new Date(),
  ): Promise<UpdateReleaseRecord | null> {
    return this.prisma.$transaction(async (tx) => {
      const nodeRaw = await tx.node.findUnique({ where: { id: nodeId } });
      if (!nodeRaw) {
        return null;
      }
      const node = nodeRaw as PrismaNodeRow;
      const currentVersion = node.agentVersion ?? "0.0.0";
      const hasValidCurrent = SEMVER_VERSION_REGEX.test(currentVersion);
      const rows = await tx.updateRelease.findMany();
      const releases = rows.map(mapUpdateReleaseRow);
      if (hasValidCurrent) {
        for (const release of releases) {
          if (
            release.canaryNodeIds.includes(nodeId) &&
            compareSemver(release.version, currentVersion) <= 0
          ) {
            await tx.updateRelease.update({
              where: { version: release.version },
              data: {
                canaryNodeIds: release.canaryNodeIds.filter((id) => id !== nodeId),
              },
            });
          }
        }
      }
      const candidates = releases
        .filter(
          (release) =>
            release.canaryNodeIds.includes(nodeId) &&
            (!hasValidCurrent || compareSemver(release.version, currentVersion) > 0),
        )
        .sort((a, b) => compareSemver(b.version, a.version));
      return candidates[0] ?? null;
    });
  }

  public async getUpdateArtifact(
    identity: VerifiedAgentIdentity,
    version: string,
  ): Promise<Buffer | null> {
    return this.prisma.$transaction(async (tx) => {
      const row = await tx.updateRelease.findUnique({ where: { version } });
      if (!row) {
        return null;
      }
      const release = mapUpdateReleaseRow(row);
      if (!release.canaryNodeIds.includes(identity.nodeId)) {
        return null;
      }
      return release.artifact;
    });
  }

  public async createChatSession(
    input: {
      readonly userId?: string | null;
      readonly domain: string | null;
      readonly nodeId: string | null;
      readonly scopedDocroot: string | null;
      readonly vhostConfigPath: string | null;
      readonly createdBy: string;
    },
    now: Date = new Date(),
  ): Promise<ChatSessionRecord> {
    const row = await this.prisma.$transaction(async (tx) => {
      const created = await tx.chatSession.create({
        data: {
          id: randomUUID(),
          ...(input.userId ? { userId: input.userId } : {}),
          domain: input.domain,
          nodeId: input.nodeId,
          scopedDocroot: input.scopedDocroot,
          vhostConfigPath: input.vhostConfigPath,
          createdBy: input.createdBy,
          createdAt: now,
        },
      });
      const createdSession = created as PrismaChatSessionRow;
      await tx.auditLog.create({
        data: {
          actorType: "admin",
          actorId: input.createdBy,
          action: "chat.session_created",
          nodeId: input.nodeId,
          metadataJson: {
            chat_session_id: createdSession.id,
            domain: input.domain,
          },
          createdAt: now,
        },
      });
      return created;
    });
    return { ...mapChatSessionRow(row), messages: [] };
  }

  public async getChatSession(sessionId: string): Promise<ChatSessionRecord | null> {
    return this.prisma.$transaction(async (tx) => {
      const row = await tx.chatSession.findUnique({
        where: { id: sessionId },
        include: {
          messages: {
            orderBy: { createdAt: "asc" },
            include: { reportArtifacts: true },
          },
        },
      });
      return row ? mapChatSessionRow(row) : null;
    });
  }

  public async listChatSessions(limit: number = 50): Promise<readonly ChatSessionRecord[]> {
    const safeLimit = Math.max(1, Math.min(200, Math.trunc(limit)));
    return this.prisma.$transaction(async (tx) => {
      const rows = await tx.chatSession.findMany({
        orderBy: { createdAt: "desc" },
        take: safeLimit,
        include: {
          messages: {
            orderBy: { createdAt: "asc" },
            include: { reportArtifacts: true },
          },
        },
      });
      return rows
        .map(mapChatSessionRow)
        .sort((a, b) => {
          const aTime = (a.messages[a.messages.length - 1]?.createdAt ?? a.createdAt).getTime();
          const bTime = (b.messages[b.messages.length - 1]?.createdAt ?? b.createdAt).getTime();
          return bTime - aTime;
        })
        .slice(0, safeLimit);
    });
  }

  public async deleteChatSession(sessionId: string): Promise<boolean> {
    return this.prisma.$transaction(async (tx) => {
      const existing = await tx.chatSession.findUnique({ where: { id: sessionId } });
      if (!existing) {
        return false;
      }
      if (!tx.chatSession.delete) {
        throw new Error("Prisma chatSession.delete delegate is not available");
      }
      await tx.chatSession.delete({ where: { id: sessionId } });
      return true;
    });
  }

  public async listUsers(): Promise<readonly UserRecord[]> {
    return this.prisma.$transaction(async (tx) => {
      if (!tx.user) {
        return [];
      }
      const rows = await tx.user.findMany({ orderBy: { createdAt: "asc" } });
      return rows.map(mapUserRow);
    });
  }

  public async getUserById(id: string): Promise<UserRecord | null> {
    return this.prisma.$transaction(async (tx) => {
      if (!tx.user) {
        return null;
      }
      const row = await tx.user.findUnique({ where: { id } });
      return row ? mapUserRow(row) : null;
    });
  }

  public async getUserByUsername(username: string): Promise<UserRecord | null> {
    return this.prisma.$transaction(async (tx) => {
      if (!tx.user) {
        return null;
      }
      const row = await tx.user.findUnique({ where: { username } });
      return row ? mapUserRow(row) : null;
    });
  }

  public async createUser(input: {
    readonly username: string;
    readonly passwordHash: string;
    readonly role: "admin" | "operator" | "content" | "viewer";
    readonly isActive: boolean;
    readonly allAccess: boolean;
    readonly allowedNodeIds: readonly string[];
    readonly allowedDomains: readonly string[];
  }): Promise<UserRecord> {
    const now = new Date();
    const row = await this.prisma.$transaction(async (tx) => {
      if (!tx.user) {
        throw new Error("Prisma user delegate is not available");
      }
      return tx.user.create({
        data: {
          id: randomUUID(),
          username: input.username,
          passwordHash: input.passwordHash,
          role: input.role,
          isActive: input.isActive,
          allAccess: input.allAccess,
          allowedNodeIdsJson: [...input.allowedNodeIds],
          allowedDomainsJson: [...input.allowedDomains],
          createdAt: now,
          updatedAt: now,
        },
      });
    });
    return mapUserRow(row);
  }

  public async updateUser(
    id: string,
    patch: {
      readonly role?: "admin" | "operator" | "content" | "viewer";
      readonly isActive?: boolean;
      readonly allAccess?: boolean;
      readonly allowedNodeIds?: readonly string[];
      readonly allowedDomains?: readonly string[];
      readonly passwordHash?: string;
      readonly lastLoginAt?: Date | null;
    },
  ): Promise<UserRecord | null> {
    const now = new Date();
    const row = await this.prisma.$transaction(async (tx) => {
      if (!tx.user) {
        return null;
      }
      const existing = await tx.user.findUnique({ where: { id } });
      if (!existing) {
        return null;
      }
      return tx.user.update({
        where: { id },
        data: {
          ...(patch.role !== undefined ? { role: patch.role } : {}),
          ...(patch.isActive !== undefined ? { isActive: patch.isActive } : {}),
          ...(patch.allAccess !== undefined ? { allAccess: patch.allAccess } : {}),
          ...(patch.allowedNodeIds !== undefined
            ? { allowedNodeIdsJson: [...patch.allowedNodeIds] }
            : {}),
          ...(patch.allowedDomains !== undefined
            ? { allowedDomainsJson: [...patch.allowedDomains] }
            : {}),
          ...(patch.passwordHash !== undefined ? { passwordHash: patch.passwordHash } : {}),
          ...(patch.lastLoginAt !== undefined ? { lastLoginAt: patch.lastLoginAt } : {}),
          updatedAt: now,
        },
      });
    });
    return row ? mapUserRow(row) : null;
  }

  public async deleteUser(id: string): Promise<boolean> {
    return this.prisma.$transaction(async (tx) => {
      if (!tx.user || !tx.user.delete) {
        return false;
      }
      const existing = await tx.user.findUnique({ where: { id } });
      if (!existing) {
        return false;
      }
      await tx.user.delete({ where: { id } });
      return true;
    });
  }

  public async recordWebsiteProbe(
    input: WebsiteProbeRecordInput,
    now: Date = new Date(),
  ): Promise<WebsiteProbeStatsRecord> {
    const domain = input.domain.trim().toLowerCase();
    return this.prisma.$transaction(async (tx) => {
      if (!tx.websiteProbeStats || !tx.websiteProbeLog) {
        throw new Error("Website probe tables are not configured on Prisma client");
      }
      const existingRaw = await tx.websiteProbeStats.findUnique({ where: { domain } });
      const existing = existingRaw ? (existingRaw as WebsiteProbeStatsRecord) : null;
      const statusChanged = !existing || existing.isUp !== input.isUp;
      const nextTotal = (existing?.totalChecks ?? 0) + 1;
      const nextOk = (existing?.okChecks ?? 0) + (input.isUp ? 1 : 0);
      const nextConsecutiveFailures = input.isUp
        ? 0
        : (existing?.consecutiveFailures ?? 0) + 1;
      const statusSince = statusChanged ? now : (existing?.statusSince ?? now);
      const lastUpAt = input.isUp ? now : (existing?.lastUpAt ?? null);
      const lastDownAt = input.isUp ? (existing?.lastDownAt ?? null) : now;
      const lastDownReason = input.isUp
        ? (existing?.lastDownReason ?? null)
        : (input.errorMessage ?? (input.statusCode !== null ? `HTTP ${input.statusCode}` : "Probe failed"));

      const statsRow = (await tx.websiteProbeStats.upsert({
        where: { domain },
        create: {
          domain,
          totalChecks: nextTotal,
          okChecks: nextOk,
          consecutiveFailures: nextConsecutiveFailures,
          isUp: input.isUp,
          lastStatusCode: input.statusCode,
          lastLatencyMs: input.latencyMs,
          lastCheckedAt: now,
          statusSince,
          lastUpAt,
          lastDownAt,
          lastDownReason,
          publicIp: input.publicIp,
          internalIp: input.internalIp,
          updatedAt: now,
        },
        update: {
          totalChecks: nextTotal,
          okChecks: nextOk,
          consecutiveFailures: nextConsecutiveFailures,
          isUp: input.isUp,
          lastStatusCode: input.statusCode,
          lastLatencyMs: input.latencyMs,
          lastCheckedAt: now,
          statusSince,
          lastUpAt,
          lastDownAt,
          lastDownReason,
          publicIp: input.publicIp,
          internalIp: input.internalIp,
          updatedAt: now,
        },
      })) as WebsiteProbeStatsRecord;

      await tx.websiteProbeLog.create({
        data: {
          domain,
          checkedAt: now,
          isUp: input.isUp,
          statusCode: input.statusCode,
          latencyMs: input.latencyMs,
          errorMessage: input.errorMessage,
        },
      });

      if (tx.websiteProbeLog.deleteMany) {
        const cutoff = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);
        await tx.websiteProbeLog.deleteMany({
          where: { domain, checkedAt: { lt: cutoff } },
        });
        const latestRows = (await tx.websiteProbeLog.findMany({
          where: { domain },
          orderBy: { checkedAt: "desc" },
          take: 101,
        })) as Array<{ id: string; checkedAt: Date }>;
        if (latestRows.length > 100) {
          const boundary = latestRows[99]?.checkedAt;
          if (boundary) {
            await tx.websiteProbeLog.deleteMany({
              where: {
                domain,
                id: { notIn: latestRows.slice(0, 100).map((r) => r.id) },
              },
            });
          }
        }
      }

      return statsRow;
    });
  }

  public async getWebsiteProbeStatsMap(
    domains?: readonly string[],
  ): Promise<Map<string, WebsiteProbeStatsRecord>> {
    return this.prisma.$transaction(async (tx) => {
      const map = new Map<string, WebsiteProbeStatsRecord>();
      if (!tx.websiteProbeStats) {
        return map;
      }
      const normalized = domains?.map((d) => d.trim().toLowerCase()).filter(Boolean);
      const rows = (await tx.websiteProbeStats.findMany(
        normalized && normalized.length > 0
          ? { where: { domain: { in: normalized } } }
          : undefined,
      )) as WebsiteProbeStatsRecord[];
      for (const row of rows) {
        map.set(row.domain.toLowerCase(), row);
      }
      return map;
    });
  }

  public async listWebsiteProbeLogs(
    domain: string,
    limit: number = 100,
  ): Promise<readonly WebsiteProbeLogRecord[]> {
    const clean = domain.trim().toLowerCase();
    const take = Math.max(1, Math.min(100, Math.floor(limit)));
    return this.prisma.$transaction(async (tx) => {
      if (!tx.websiteProbeLog) {
        return [];
      }
      const rows = (await tx.websiteProbeLog.findMany({
        where: { domain: clean },
        orderBy: { checkedAt: "desc" },
        take,
      })) as WebsiteProbeLogRecord[];
      return rows;
    });
  }

  public async appendChatMessage(
    input: {
      readonly sessionId: string;
      readonly role: "user" | "assistant" | "tool_result";
      readonly content: string;
      readonly toolCalls?: readonly DiagnosticTask[] | null;
      readonly reportArtifactId?: string | null;
    },
    now: Date = new Date(),
  ): Promise<ChatMessageRecord> {
    const row = await this.prisma.$transaction(async (tx) => {
      const session = await tx.chatSession.findUnique({ where: { id: input.sessionId } });
      if (!session) {
        throw new Error(`Chat session not found: ${input.sessionId}`);
      }
      const created = await tx.chatMessage.create({
        data: {
          id: randomUUID(),
          sessionId: input.sessionId,
          role: input.role,
          content: input.content,
          toolCallsJson: input.toolCalls ?? null,
          createdAt: now,
        },
      });
      if (input.reportArtifactId) {
        const messageRow = created as PrismaChatMessageRow;
        await tx.reportArtifact.update({
          where: { id: input.reportArtifactId },
          data: { chatMessageId: messageRow.id },
        });
      }
      return created;
    });
    const message = mapChatMessageRow(row);
    return { ...message, reportArtifactId: input.reportArtifactId ?? null };
  }

  public async createReportArtifact(
    input: {
      readonly chatSessionId?: string | null;
      readonly chatMessageId?: string | null;
      readonly reportType: string;
      readonly title: string;
      readonly periodStart: Date;
      readonly periodEnd: Date;
      readonly filename: string;
      readonly mimeType: string;
      readonly byteSize: number;
      readonly storagePath: string;
      readonly summaryJson: Record<string, unknown>;
    },
    now: Date = new Date(),
  ): Promise<ReportArtifactRecord> {
    const row = await this.prisma.$transaction(async (tx) => {
      const created = await tx.reportArtifact.create({
        data: {
          id: randomUUID(),
          chatSessionId: input.chatSessionId ?? null,
          chatMessageId: input.chatMessageId ?? null,
          reportType: input.reportType,
          title: input.title,
          periodStart: input.periodStart,
          periodEnd: input.periodEnd,
          filename: input.filename,
          mimeType: input.mimeType,
          byteSize: input.byteSize,
          storagePath: input.storagePath,
          summaryJson: input.summaryJson,
          createdAt: now,
        },
      });
      return created;
    });
    return mapReportArtifactRow(row);
  }

  public async getReportArtifact(reportId: string): Promise<ReportArtifactRecord | null> {
    return this.prisma.$transaction(async (tx) => {
      const row = await tx.reportArtifact.findUnique({ where: { id: reportId } });
      return row ? mapReportArtifactRow(row) : null;
    });
  }

  public async listReportArtifacts(): Promise<readonly ReportArtifactRecord[]> {
    return this.prisma.$transaction(async (tx) => {
      const rows = await tx.reportArtifact.findMany({ orderBy: { createdAt: "desc" } });
      return rows.map(mapReportArtifactRow);
    });
  }

  public async listFindings(filter?: {
    readonly from?: Date;
    readonly to?: Date;
  }): Promise<readonly FindingRecord[]> {
    const where: Record<string, unknown> = {};
    if (filter?.from || filter?.to) {
      where["createdAt"] = {
        ...(filter.from ? { gte: filter.from } : {}),
        ...(filter.to ? { lte: filter.to } : {}),
      };
    }
    return this.prisma.$transaction(async (tx) => {
      const rows = await tx.finding.findMany({ where, orderBy: { createdAt: "asc" } });
      return rows.map(mapFindingRow);
    });
  }

  public async listAllJobs(filter?: {
    readonly from?: Date;
    readonly to?: Date;
  }): Promise<readonly AccJobRecord[]> {
    const where: Record<string, unknown> = {};
    if (filter?.from || filter?.to) {
      where["createdAt"] = {
        ...(filter.from ? { gte: filter.from } : {}),
        ...(filter.to ? { lte: filter.to } : {}),
      };
    }
    return this.prisma.$transaction(async (tx) => {
      const rows = await tx.job.findMany({ where, orderBy: { createdAt: "asc" } });
      return rows.map(mapJobRow);
    });
  }

  public async listAuditLogs(filter?: {
    readonly from?: Date;
    readonly to?: Date;
  }): Promise<readonly AuditLogRecord[]> {
    const where: Record<string, unknown> = {};
    if (filter?.from || filter?.to) {
      where["createdAt"] = {
        ...(filter.from ? { gte: filter.from } : {}),
        ...(filter.to ? { lte: filter.to } : {}),
      };
    }
    return this.prisma.$transaction(async (tx) => {
      const rows = await tx.auditLog.findMany({ where, orderBy: { createdAt: "asc" } });
      return rows.map(mapAuditRow);
    });
  }

  public async appendAuditLog(
    input: {
      readonly actorType: "agent" | "admin" | "system";
      readonly actorId: string;
      readonly action: string;
      readonly nodeId?: string | null;
      readonly jobId?: string | null;
      readonly metadataJson: Record<string, unknown>;
    },
    now: Date = new Date(),
  ): Promise<AuditLogRecord> {
    const row = await this.prisma.$transaction(async (tx) =>
      tx.auditLog.create({
        data: {
          id: randomUUID(),
          actorType: input.actorType,
          actorId: input.actorId,
          action: input.action,
          nodeId: input.nodeId ?? null,
          jobId: input.jobId ?? null,
          metadataJson: input.metadataJson,
          createdAt: now,
        },
      }),
    );
    return mapAuditRow(row);
  }

  public async upsertNodeHealthState(
    nodeId: string,
    state: {
      readonly status: NodeHealthStatus;
      readonly lastHeartbeatAt: Date;
      readonly uptimeSecs: bigint | null;
      readonly load1m: number | null;
      readonly load5m: number | null;
      readonly load15m: number | null;
      readonly cpuUsagePct: number | null;
      readonly ramTotalMb: number | null;
      readonly ramAvailableMb: number | null;
      readonly ramUsedPct: number | null;
      readonly swapTotalMb: number | null;
      readonly swapUsedMb: number | null;
      readonly diskTotalGb: number | null;
      readonly diskUsedGb: number | null;
      readonly diskUsedPct: number | null;
      readonly inodeTotal: bigint | null;
      readonly inodeUsed: bigint | null;
      readonly inodeUsedPct: number | null;
      readonly serviceStatesJson: readonly HealthServiceStateRecord[];
      readonly lastTriggersJson: readonly string[];
      readonly certExpiresAt?: Date | null;
    },
    now: Date = new Date(),
  ): Promise<NodeHealthStateRecord> {
    const row = await this.prisma.$transaction(async (tx) => {
      const data = {
        status: state.status,
        lastHeartbeatAt: state.lastHeartbeatAt,
        uptimeSecs: state.uptimeSecs,
        load1m: state.load1m,
        load5m: state.load5m,
        load15m: state.load15m,
        cpuUsagePct: state.cpuUsagePct,
        ramTotalMb: state.ramTotalMb,
        ramAvailableMb: state.ramAvailableMb,
        ramUsedPct: state.ramUsedPct,
        swapTotalMb: state.swapTotalMb,
        swapUsedMb: state.swapUsedMb,
        diskTotalGb: state.diskTotalGb,
        diskUsedGb: state.diskUsedGb,
        diskUsedPct: state.diskUsedPct,
        inodeTotal: state.inodeTotal,
        inodeUsed: state.inodeUsed,
        inodeUsedPct: state.inodeUsedPct,
        serviceStatesJson: state.serviceStatesJson,
        lastTriggersJson: state.lastTriggersJson,
        ...(state.certExpiresAt !== undefined ? { certExpiresAt: state.certExpiresAt } : {}),
        updatedAt: now,
      };
      return tx.nodeHealthState.upsert({
        where: { nodeId },
        create: { nodeId, ...data },
        update: data,
      });
    });
    return mapNodeHealthStateRow(row);
  }

  public async listNodeHealthStates(): Promise<readonly NodeHealthStateRecord[]> {
    return this.prisma.$transaction(async (tx) => {
      const rows = await tx.nodeHealthState.findMany({ orderBy: { nodeId: "asc" } });
      return rows.map(mapNodeHealthStateRow);
    });
  }

  public async getNodeHealthState(nodeId: string): Promise<NodeHealthStateRecord | null> {
    return this.prisma.$transaction(async (tx) => {
      const row = await tx.nodeHealthState.findUnique({ where: { nodeId } });
      return row ? mapNodeHealthStateRow(row) : null;
    });
  }

  public async upsertHealthAlert(
    input: {
      readonly nodeId: string;
      readonly alertKey: string;
      readonly kind: HealthAlertKind;
      readonly severity: HealthAlertSeverity;
      readonly summary: string;
      readonly detail: string;
    },
    now: Date = new Date(),
  ): Promise<HealthAlertRecord> {
    const row = await this.prisma.$transaction(async (tx) => {
      const existing = await tx.healthAlert.findFirst({
        where: { nodeId: input.nodeId, alertKey: input.alertKey, status: "open" },
      });
      if (existing) {
        return tx.healthAlert.update({
          where: { id: (existing as PrismaHealthAlertRow).id },
          data: {
            severity: input.severity,
            summary: input.summary,
            detail: input.detail,
            lastSeenAt: now,
          },
        });
      }
      return tx.healthAlert.create({
        data: {
          nodeId: input.nodeId,
          alertKey: input.alertKey,
          kind: input.kind,
          severity: input.severity,
          status: "open",
          summary: input.summary,
          detail: input.detail,
          firstSeenAt: now,
          lastSeenAt: now,
          resolvedAt: null,
        },
      });
    });
    return mapHealthAlertRow(row);
  }

  public async resolveHealthAlert(
    nodeId: string,
    alertKey: string,
    now: Date = new Date(),
  ): Promise<HealthAlertRecord | null> {
    const row = await this.prisma.$transaction(async (tx) => {
      const existing = await tx.healthAlert.findFirst({
        where: { nodeId, alertKey, status: "open" },
      });
      if (!existing) {
        return null;
      }
      return tx.healthAlert.update({
        where: { id: (existing as PrismaHealthAlertRow).id },
        data: { status: "resolved", resolvedAt: now, lastSeenAt: now },
      });
    });
    return row ? mapHealthAlertRow(row) : null;
  }

  public async createEnrollmentToken(
    input: CreateEnrollmentTokenInput,
    now: Date = new Date(),
  ): Promise<EnrollmentTokenRecord> {
    return this.prisma.$transaction(async (tx) => {
      if (!tx.enrollmentToken) {
        throw new Error("Prisma client missing enrollmentToken delegate; run prisma generate");
      }
      const row = await tx.enrollmentToken.create({
        data: {
          nodeId: input.nodeId,
          tokenHash: input.tokenHash,
          monitoredServices: input.monitoredServices,
          createdBy: input.createdBy,
          expiresAt: input.expiresAt,
          usedAt: null,
          usedFromIp: null,
          createdAt: now,
        },
      });
      return mapEnrollmentTokenRow(row);
    });
  }

  public async getEnrollmentTokenByHash(
    tokenHash: string,
  ): Promise<EnrollmentTokenRecord | null> {
    return this.prisma.$transaction(async (tx) => {
      if (!tx.enrollmentToken) {
        throw new Error("Prisma client missing enrollmentToken delegate; run prisma generate");
      }
      const row = await tx.enrollmentToken.findUnique({
        where: { tokenHash },
      });
      return row ? mapEnrollmentTokenRow(row) : null;
    });
  }

  public async consumeEnrollmentToken(
    tokenHash: string,
    usedFromIp: string,
    now: Date = new Date(),
  ): Promise<EnrollmentTokenRecord | null> {
    return this.prisma.$transaction(async (tx) => {
      if (!tx.enrollmentToken) {
        throw new Error("Prisma client missing enrollmentToken delegate; run prisma generate");
      }
      const updated = await tx.enrollmentToken.updateMany({
        where: {
          tokenHash,
          usedAt: null,
          expiresAt: { gt: now },
        },
        data: {
          usedAt: now,
          usedFromIp,
        },
      });
      if (updated.count !== 1) {
        return null;
      }
      const row = await tx.enrollmentToken.findUnique({
        where: { tokenHash },
      });
      return row ? mapEnrollmentTokenRow(row) : null;
    });
  }

  public async listEnrollmentTokens(
    limit: number = 50,
  ): Promise<readonly EnrollmentTokenRecord[]> {
    return this.prisma.$transaction(async (tx) => {
      if (!tx.enrollmentToken) {
        throw new Error("Prisma client missing enrollmentToken delegate; run prisma generate");
      }
      const rows = await tx.enrollmentToken.findMany({
        orderBy: { createdAt: "desc" },
        take: limit,
      });
      return rows.map(mapEnrollmentTokenRow);
    });
  }

  public async listHealthAlerts(filter?: {
    readonly status?: "open" | "resolved" | "all";
  }): Promise<readonly HealthAlertRecord[]> {
    const status = filter?.status ?? "open";
    return this.prisma.$transaction(async (tx) => {
      const where = status === "all" ? undefined : { status };
      const rows = await tx.healthAlert.findMany({
        ...(where ? { where } : {}),
        orderBy: { lastSeenAt: "desc" },
      });
      return rows.map(mapHealthAlertRow);
    });
  }

  public async listAssetNodes(): Promise<readonly AssetNodeRecord[]> {
    return this.prisma.$transaction(async (tx) => {
      const nodeRows = await tx.node.findMany({ orderBy: { id: "asc" } });
      const nodes = nodeRows.map(mapNodeRow);
      const results: AssetNodeRecord[] = [];
      for (const node of nodes) {
        results.push(await this.loadAssetNode(tx, node));
      }
      return results;
    });
  }

  public async getAssetNode(nodeId: string): Promise<AssetNodeRecord | null> {
    return this.prisma.$transaction(async (tx) => {
      const nodeRaw = await tx.node.findUnique({ where: { id: nodeId } });
      if (!nodeRaw) {
        return null;
      }
      return this.loadAssetNode(tx, mapNodeRow(nodeRaw));
    });
  }

  private async loadAssetNode(
    tx: PrismaTxLike,
    node: NodeRecord,
  ): Promise<AssetNodeRecord> {
    const snapshotRaw = await tx.telemetrySnapshot.findFirst({
      where: { nodeId: node.id },
      orderBy: { receivedAt: "desc" },
    });
    const domainRows = await tx.domainInventory.findMany({
      where: { nodeId: node.id },
      orderBy: { domain: "asc" },
    });
    const profileRaw = await tx.assetProfile.findUnique({
      where: { nodeId: node.id },
    });
    return {
      node,
      latestTelemetry: snapshotRaw ? mapTelemetryRow(snapshotRaw) : null,
      domains: domainRows.map(mapDomainRow),
      profile: profileRaw ? mapAssetProfileRow(profileRaw) : null,
    };
  }

  public async getAssetProfile(nodeId: string): Promise<AssetProfileRecord | null> {
    return this.prisma.$transaction(async (tx) => {
      const row = await tx.assetProfile.findUnique({ where: { nodeId } });
      return row ? mapAssetProfileRow(row) : null;
    });
  }

  public async upsertAssetProfile(
    nodeId: string,
    patch: AssetProfilePatch,
    now: Date = new Date(),
  ): Promise<AssetProfileRecord> {
    const row = await this.prisma.$transaction(async (tx) => {
      const node = await tx.node.findUnique({ where: { id: nodeId } });
      if (!node) {
        throw new Error(`Node not found: ${nodeId}`);
      }
      const data = assetProfilePatchData(patch);
      const saved = await tx.assetProfile.upsert({
        where: { nodeId },
        create: {
          nodeId,
          ...data,
          updatedAt: now,
        },
        update: {
          ...data,
          updatedAt: now,
        },
      });
      await tx.auditLog.create({
        data: {
          actorType: "admin",
          actorId: "itop-admin",
          action: "itop.asset_profile_updated",
          nodeId,
          metadataJson: { fields: Object.keys(data) },
          createdAt: now,
        },
      });
      return saved;
    });
    return mapAssetProfileRow(row);
  }

  public async markAssetProfilesExported(
    nodeIds: readonly string[],
    now: Date = new Date(),
  ): Promise<void> {
    if (nodeIds.length === 0) {
      return;
    }
    await this.prisma.$transaction(async (tx) => {
      for (const nodeId of new Set(nodeIds)) {
        await tx.assetProfile.upsert({
          where: { nodeId },
          create: { nodeId, updatedAt: now, lastExportedAt: now },
          update: { updatedAt: now, lastExportedAt: now },
        });
      }
    });
  }

  public async saveItopBaselineImport(
    input: {
      readonly assetType: "servers" | "services" | "domains";
      readonly filename: string;
      readonly headers: readonly string[];
      readonly rows: readonly ItopBaselineRowInput[];
      readonly uploadedBy: string;
    },
    now: Date = new Date(),
  ): Promise<ItopBaselineImportRecord> {
    const created = await this.prisma.$transaction(async (tx) => {
      const importRow = await tx.itopBaselineImport.create({
        data: {
          id: randomUUID(),
          assetType: input.assetType,
          filename: input.filename,
          headersJson: [...input.headers],
          rowCount: input.rows.length,
          uploadedBy: input.uploadedBy,
          createdAt: now,
        },
      });
      const importRecord = importRow as PrismaItopBaselineImportRow;
      for (const [index, row] of input.rows.entries()) {
        await tx.itopBaselineRow.create({
          data: {
            id: randomUUID(),
            importId: importRecord.id,
            rowIndex: row.rowIndex ?? index,
            reconciliationKey: row.reconciliationKey,
            serialNumber: row.serialNumber,
            hostname: row.hostname,
            managementIp: row.managementIp,
            rawRowJson: row.rawRowJson,
          },
        });
      }
      return importRow;
    });
    return mapItopBaselineImportRow(created);
  }

  public async getLatestItopBaseline(
    assetType: "servers" | "services" | "domains",
  ): Promise<ItopBaselineSnapshot | null> {
    return this.prisma.$transaction(async (tx) => {
      const importRaw = await tx.itopBaselineImport.findFirst({
        where: { assetType },
        orderBy: { createdAt: "desc" },
      });
      if (!importRaw) {
        return null;
      }
      const importRecord = mapItopBaselineImportRow(importRaw);
      const rowRaws = await tx.itopBaselineRow.findMany({
        where: { importId: importRecord.id },
        orderBy: { rowIndex: "asc" },
      });
      return {
        import: importRecord,
        rows: rowRaws.map(mapItopBaselineRow),
      };
    });
  }
}

function assetProfilePatchData(patch: AssetProfilePatch): Record<string, unknown> {
  const data: Record<string, unknown> = {};
  for (const key of [
    "assetName",
    "codename",
    "organization",
    "location",
    "environment",
    "serialOverride",
    "notes",
  ] as const) {
    if (patch[key] !== undefined) {
      data[key] = patch[key];
    }
  }
  return data;
}

export function createDefaultHubRepository(): HubRepository {
  const databaseUrl = process.env["DATABASE_URL"];
  if (!databaseUrl || databaseUrl.trim().length === 0) {
    throw new Error(
      "DATABASE_URL is required to construct the default Prisma-backed Hub repository",
    );
  }
  // Lazy require keeps tests and in-memory-only tooling from loading a generated Prisma client.
  const requireModule = createRequire(import.meta.url);
  const prismaModule = requireModule("@prisma/client") as {
    PrismaClient: new (options?: unknown) => unknown;
  };
  const client = new prismaModule.PrismaClient();
  return new PrismaAgentRepository(client as PrismaClientLike);
}

const DEFAULT_PENDING_ACC_TTL_SECS = 900;
const ONLINE_NODE_WINDOW_MS = 120_000;

function inTimeRange(
  createdAt: Date,
  filter?: { readonly from?: Date; readonly to?: Date },
): boolean {
  if (filter?.from && createdAt.getTime() < filter.from.getTime()) {
    return false;
  }
  if (filter?.to && createdAt.getTime() > filter.to.getTime()) {
    return false;
  }
  return true;
}

const SEMVER_VERSION_REGEX = /^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;

export function compareSemver(a: string, b: string): number {
  const pa = a.replace(/^v/, "").split(".").map((n) => Number.parseInt(n, 10));
  const pb = b.replace(/^v/, "").split(".").map((n) => Number.parseInt(n, 10));
  for (let i = 0; i < 3; i += 1) {
    const av = Number.isFinite(pa[i]) ? pa[i]! : 0;
    const bv = Number.isFinite(pb[i]) ? pb[i]! : 0;
    const diff = av - bv;
    if (diff !== 0) {
      return diff < 0 ? -1 : 1;
    }
  }
  return 0;
}

export class InMemoryAgentRepository implements HubRepository {
  /** Optional per-node signers used by tests to verify dispatched bundles. */
  public readonly nodeSigners = new Map<string, Ed25519BundleSigner>();
  public readonly nodes = new Map<string, NodeRecord>();
  public readonly domainsInventory = new Map<string, DomainInventoryRecord>();
  public readonly telemetrySnapshots: TelemetrySnapshotRecord[] = [];
  public readonly findings = new Map<string, FindingRecord>();
  public readonly jobs = new Map<string, AccJobRecord>();
  public readonly diagnosticJobs = new Map<string, DiagnosticJobRecord>();
  public readonly chatSessions = new Map<string, ChatSessionRecord>();
  public readonly users = new Map<string, UserRecord>();
  public readonly websiteProbeStats = new Map<string, WebsiteProbeStatsRecord>();
  public readonly websiteProbeLogs = new Map<string, WebsiteProbeLogRecord[]>();
  public readonly auditLogs: AuditLogRecord[] = [];
  public readonly updateReleases = new Map<string, UpdateReleaseRecord>();
  public readonly assetProfiles = new Map<string, AssetProfileRecord>();
  public readonly itopBaselines: ItopBaselineSnapshot[] = [];
  public readonly reportArtifacts = new Map<string, ReportArtifactRecord>();
  public readonly nodeHealthStates = new Map<string, NodeHealthStateRecord>();
  public readonly healthAlerts = new Map<string, HealthAlertRecord>();
  public readonly enrollmentTokens = new Map<string, EnrollmentTokenRecord>();

  public async recordHeartbeat(
    identity: VerifiedAgentIdentity,
    payload: HeartbeatPayload,
    now: Date = new Date(),
  ): Promise<{ readonly recordedAt: string }> {
    const nodeId = identity.nodeId;
    const existing = this.nodes.get(nodeId);

    this.nodes.set(nodeId, {
      id: nodeId,
      hostname: payload.hostname,
      agentVersion: payload.agent_version,
      osDistro: existing?.osDistro ?? null,
      osVersion: existing?.osVersion ?? null,
      kernelVersion: existing?.kernelVersion ?? null,
      arch: existing?.arch ?? null,
      uptimeSeconds: BigInt(payload.uptime_seconds),
      loadAvg1m: payload.load_avg_1m,
      memTotalBytes: BigInt(payload.mem_total_bytes),
      memAvailableBytes: BigInt(payload.mem_available_bytes),
      certFingerprintSha256: identity.certFingerprintSha256,
      lastSeenAt: now,
    });

    await this.appendAuditLog(
      {
        actorType: "agent",
        actorId: nodeId,
        action: "agent.heartbeat",
        nodeId,
        metadataJson: {
          agent_version: payload.agent_version,
          sent_at: payload.sent_at,
          cert_fingerprint_sha256: identity.certFingerprintSha256,
        },
      },
      now,
    );

    return { recordedAt: now.toISOString() };
  }

  public async recordHealthHeartbeat(
    identity: VerifiedAgentIdentity,
    payload: HealthHeartbeatPayload,
    now: Date = new Date(),
  ): Promise<NodeHealthStateRecord> {
    const nodeId = identity.nodeId;
    const existing = this.nodes.get(nodeId);
    this.nodes.set(nodeId, {
      id: nodeId,
      hostname: existing?.hostname ?? nodeId,
      agentVersion: payload.agent_version,
      osDistro: existing?.osDistro ?? null,
      osVersion: existing?.osVersion ?? null,
      kernelVersion: existing?.kernelVersion ?? null,
      arch: existing?.arch ?? null,
      uptimeSeconds:
        payload.uptime_secs !== null ? BigInt(Math.max(0, Math.trunc(payload.uptime_secs))) : null,
      loadAvg1m: payload.load_avg.m1,
      memTotalBytes:
        payload.ram_total_mb !== null
          ? BigInt(Math.max(0, Math.round(payload.ram_total_mb * 1024 * 1024)))
          : null,
      memAvailableBytes:
        payload.ram_available_mb !== null
          ? BigInt(Math.max(0, Math.round(payload.ram_available_mb * 1024 * 1024)))
          : null,
      certFingerprintSha256: identity.certFingerprintSha256,
      lastSeenAt: now,
    });
    const state: NodeHealthStateRecord = {
      nodeId,
      status: "online",
      lastHeartbeatAt: now,
      uptimeSecs:
        payload.uptime_secs !== null ? BigInt(Math.max(0, Math.trunc(payload.uptime_secs))) : null,
      load1m: payload.load_avg.m1,
      load5m: payload.load_avg.m5,
      load15m: payload.load_avg.m15,
      cpuUsagePct: payload.cpu_usage_pct,
      ramTotalMb: payload.ram_total_mb,
      ramAvailableMb: payload.ram_available_mb,
      ramUsedPct: payload.ram_used_pct,
      swapTotalMb: payload.swap_total_mb,
      swapUsedMb: payload.swap_used_mb,
      diskTotalGb: payload.disk_total_gb,
      diskUsedGb: payload.disk_used_gb,
      diskUsedPct: payload.disk_used_pct,
      inodeTotal:
        payload.inode_total !== null ? BigInt(Math.max(0, Math.trunc(payload.inode_total))) : null,
      inodeUsed:
        payload.inode_used !== null ? BigInt(Math.max(0, Math.trunc(payload.inode_used))) : null,
      inodeUsedPct: payload.inode_used_pct,
      serviceStatesJson: payload.service_states.map((svc) => ({
        name: svc.name,
        state: svc.state,
        ...(svc.detail !== undefined ? { detail: svc.detail } : {}),
      })),
      lastTriggersJson: payload.triggers ? [...payload.triggers] : [],
      certExpiresAt:
        identity.certExpiresAt ?? this.nodeHealthStates.get(nodeId)?.certExpiresAt ?? null,
      updatedAt: now,
    };
    this.nodeHealthStates.set(nodeId, state);
    const currentServiceNames = new Set(state.serviceStatesJson.map((svc) => svc.name));
    for (const [id, alert] of this.healthAlerts.entries()) {
      if (
        alert.nodeId === nodeId &&
        alert.kind === "service_down" &&
        alert.status === "open" &&
        alert.alertKey.startsWith("service_down:")
      ) {
        const svcName = alert.alertKey.slice("service_down:".length);
        if (svcName && !currentServiceNames.has(svcName)) {
          this.healthAlerts.set(id, {
            ...alert,
            status: "resolved",
            resolvedAt: now,
            lastSeenAt: now,
          });
        }
      }
    }
    if (SEMVER_VERSION_REGEX.test(payload.agent_version)) {
      for (const [version, release] of this.updateReleases.entries()) {
        if (
          release.canaryNodeIds.includes(nodeId) &&
          compareSemver(release.version, payload.agent_version) <= 0
        ) {
          this.updateReleases.set(version, {
            ...release,
            canaryNodeIds: release.canaryNodeIds.filter((id) => id !== nodeId),
          });
        }
      }
    }
    return state;
  }

  public async setNodeHealthStatus(
    nodeId: string,
    status: NodeHealthStatus,
    now: Date = new Date(),
  ): Promise<NodeHealthStateRecord | null> {
    const existing = this.nodeHealthStates.get(nodeId);
    if (!existing) {
      return null;
    }
    const updated: NodeHealthStateRecord = { ...existing, status, updatedAt: now };
    this.nodeHealthStates.set(nodeId, updated);
    return updated;
  }

  public async recordTelemetry(
    identity: VerifiedAgentIdentity,
    payload: TelemetryPayload,
    now: Date = new Date(),
  ): Promise<{
    readonly snapshotId: string;
    readonly domainsUpserted: number;
    readonly warningsCount: number;
  }> {
    const nodeId = identity.nodeId;
    const existing = this.nodes.get(nodeId);

    this.nodes.set(nodeId, {
      id: nodeId,
      hostname: payload.os_info.hostname,
      agentVersion: payload.agent_version,
      osDistro: payload.os_info.distro,
      osVersion: payload.os_info.version,
      kernelVersion: payload.os_info.kernel,
      arch: payload.os_info.arch,
      uptimeSeconds: BigInt(payload.os_info.uptime_seconds),
      loadAvg1m: existing?.loadAvg1m ?? null,
      memTotalBytes: existing?.memTotalBytes ?? null,
      memAvailableBytes: existing?.memAvailableBytes ?? null,
      certFingerprintSha256: identity.certFingerprintSha256,
      lastSeenAt: now,
    });

    this.upsertDomains(nodeId, payload.domains, now);

    const snapshotId = randomUUID();
    this.telemetrySnapshots.push({
      id: snapshotId,
      nodeId,
      agentVersion: payload.agent_version,
      collectedAt: new Date(payload.collected_at),
      osInfoJson: payload.os_info,
      osPackagesJson: [...payload.os_packages],
      webrootDeltasJson: [...payload.webroot_deltas],
      persistenceJson: {
        cron_entries: [...payload.persistence.cron_entries],
        systemd_units: [...payload.persistence.systemd_units],
      },
      collectorWarningsJson: [...payload.collector_warnings],
      serviceConfigDigestsJson: [...(payload.service_config_digests ?? [])],
      hardwareInfoJson: payload.hardware_info ?? null,
      activeServicesJson: [...(payload.active_services ?? [])],
      receivedAt: now,
    });

    await this.appendAuditLog(
      {
        actorType: "agent",
        actorId: nodeId,
        action: "agent.telemetry",
        nodeId,
        metadataJson: {
          snapshot_id: snapshotId,
          domains_count: payload.domains.length,
          os_packages_count: payload.os_packages.length,
          warnings_count: payload.collector_warnings.length,
        },
      },
      now,
    );

    return {
      snapshotId,
      domainsUpserted: payload.domains.length,
      warningsCount: payload.collector_warnings.length,
    };
  }

  public async findDomainScope(
    domain: string,
  ): Promise<DomainInventoryRecord | null> {
    const normalized = domain.trim().toLowerCase();
    let newest: DomainInventoryRecord | null = null;
    for (const item of this.domainsInventory.values()) {
      if (item.domain.toLowerCase() === normalized) {
        if (!newest || item.updatedAt > newest.updatedAt) {
          newest = item;
        }
      }
    }
    return newest;
  }

  public async getLatestTelemetrySnapshot(
    nodeId: string,
  ): Promise<TelemetrySnapshotRecord | null> {
    for (let i = this.telemetrySnapshots.length - 1; i >= 0; i -= 1) {
      const snap = this.telemetrySnapshots[i];
      if (snap && snap.nodeId === nodeId) {
        return snap;
      }
    }
    return null;
  }

  public async getFleetSummary(now: Date = new Date()): Promise<{
    readonly totalNodes: number;
    readonly onlineNodes: number;
    readonly pendingAccCount: number;
  }> {
    let onlineNodes = 0;
    for (const node of this.nodes.values()) {
      if (now.getTime() - node.lastSeenAt.getTime() <= ONLINE_NODE_WINDOW_MS) {
        onlineNodes += 1;
      }
    }

    let pendingAccCount = 0;
    for (const job of this.jobs.values()) {
      if (job.status === "pending_acc" && job.accDecision === "pending") {
        pendingAccCount += 1;
      }
    }

    return {
      totalNodes: this.nodes.size,
      onlineNodes,
      pendingAccCount,
    };
  }

  public async recordFindingOnly(
    input: Omit<
      CreateDraftJobInput,
      "actionType" | "actionParams" | "preconditionDigest" | "ttlSeconds"
    >,
    now: Date = new Date(),
  ): Promise<FindingRecord> {
    const finding: FindingRecord = {
      id: randomUUID(),
      nodeId: input.nodeId,
      domain: input.domain,
      source: input.source,
      severity: input.severity,
      confidence: input.confidence,
      summary: input.summary,
      compatibilityVerdict: input.compatibilityVerdict,
      compatibilityNotes: input.compatibilityNotes,
      evidence: [...input.evidence],
      createdAt: now,
    };
    this.findings.set(finding.id, finding);
    return finding;
  }

  public async createPendingAccJob(
    input: CreateDraftJobInput,
    now: Date = new Date(),
  ): Promise<{ readonly finding: FindingRecord; readonly job: AccJobRecord }> {
    const finding = await this.recordFindingOnly(input, now);
    const ttlSecs = input.ttlSeconds ?? DEFAULT_PENDING_ACC_TTL_SECS;
    const expiresAt = new Date(now.getTime() + ttlSecs * 1000);

    // Walks discovered -> simulated -> pending_acc once PolicyEngine simulation passes.
    const job: AccJobRecord = {
      id: randomUUID(),
      nodeId: input.nodeId,
      findingId: finding.id,
      domain: input.domain,
      summary: input.summary,
      severity: input.severity,
      compatibilityVerdict: input.compatibilityVerdict,
      compatibilityNotes: input.compatibilityNotes,
      evidence: [...input.evidence],
      status: "pending_acc",
      accDecision: "pending",
      actionType: input.actionType,
      actionParams: { ...input.actionParams },
      preconditionDigest: input.preconditionDigest,
      issuedAt: null,
      expiresAt,
      approvedBy: null,
      rejectedBy: null,
      rejectedReason: null,
      signature: null,
      executionResult: null,
      createdAt: now,
      updatedAt: now,
    };

    this.jobs.set(job.id, job);
    await this.appendAuditLog(
      {
        actorType: "system",
        actorId: input.source,
        action: "job.pending_acc",
        nodeId: input.nodeId,
        jobId: job.id,
        metadataJson: {
          domain: input.domain,
          action_type: input.actionType,
          precondition_digest: input.preconditionDigest,
        },
      },
      now,
    );

    return { finding, job };
  }

  public async listAccJobs(filter?: {
    readonly status?: string;
    readonly severity?: string;
  }): Promise<readonly AccJobRecord[]> {
    const out: AccJobRecord[] = [];
    for (const job of this.jobs.values()) {
      if (
        filter?.status &&
        filter.status !== "all" &&
        job.status !== filter.status
      ) {
        continue;
      }
      if (
        filter?.severity &&
        filter.severity !== "all" &&
        job.severity !== filter.severity
      ) {
        continue;
      }
      out.push(job);
    }
    out.sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime());
    return out;
  }

  public async getAccJob(jobId: string): Promise<AccJobRecord | null> {
    return this.jobs.get(jobId) ?? null;
  }

  public async approveAccJob(
    jobId: string,
    signed: {
      readonly approvedBy: string;
      readonly issuedAt: Date;
      readonly expiresAt: Date;
      readonly preconditionDigest: string;
      readonly signature: string;
    },
  ): Promise<AccJobRecord> {
    const existing = this.jobs.get(jobId);
    if (!existing) {
      throw new Error("Job not found");
    }
    if (existing.status !== "pending_acc" || existing.accDecision !== "pending") {
      throw new AccJobStateConflictError(jobId, existing.status);
    }
    if (existing.expiresAt.getTime() <= signed.issuedAt.getTime()) {
      throw new AccJobExpiredError(jobId, existing.expiresAt);
    }

    const updated: AccJobRecord = {
      ...existing,
      status: "approved",
      accDecision: "approved",
      preconditionDigest: signed.preconditionDigest,
      issuedAt: signed.issuedAt,
      expiresAt: signed.expiresAt,
      approvedBy: signed.approvedBy,
      signature: signed.signature,
      updatedAt: signed.issuedAt,
    };
    this.jobs.set(jobId, updated);

    await this.appendAuditLog(
      {
        actorType: "admin",
        actorId: signed.approvedBy,
        action: "admin.acc.approve",
        nodeId: updated.nodeId,
        jobId,
        metadataJson: {
          action_type: updated.actionType,
          precondition_digest: signed.preconditionDigest,
          expires_at: signed.expiresAt.toISOString(),
        },
      },
      signed.issuedAt,
    );

    return updated;
  }

  public async rejectAccJob(
    jobId: string,
    decision: {
      readonly rejectedBy: string;
      readonly reason: string;
      readonly now?: Date;
    },
  ): Promise<AccJobRecord> {
    const existing = this.jobs.get(jobId);
    if (!existing) {
      throw new Error("Job not found");
    }
    if (existing.status !== "pending_acc" || existing.accDecision !== "pending") {
      throw new AccJobStateConflictError(jobId, existing.status);
    }

    const now = decision.now ?? new Date();
    const updated: AccJobRecord = {
      ...existing,
      status: "failed",
      accDecision: "rejected",
      rejectedBy: decision.rejectedBy,
      rejectedReason: decision.reason,
      updatedAt: now,
    };
    this.jobs.set(jobId, updated);

    await this.appendAuditLog(
      {
        actorType: "admin",
        actorId: decision.rejectedBy,
        action: "admin.acc.reject",
        nodeId: updated.nodeId,
        jobId,
        metadataJson: {
          reason: decision.reason,
        },
      },
      now,
    );

    return updated;
  }

  public async enqueueDiagnosticJob(
    nodeId: string,
    task: DiagnosticTask,
    chatSessionId: string | null = null,
    now: Date = new Date(),
  ): Promise<DiagnosticJobRecord> {
    const rec: DiagnosticJobRecord = {
      id: task.job_id,
      nodeId,
      chatSessionId,
      task,
      status: "queued",
      result: null,
      createdAt: now,
      completedAt: null,
    };
    this.diagnosticJobs.set(rec.id, rec);
    return rec;
  }

  public async getDiagnosticJob(
    jobId: string,
  ): Promise<DiagnosticJobRecord | null> {
    return this.diagnosticJobs.get(jobId) ?? null;
  }

  public async hasPendingDiagnosticJobs(nodeId: string): Promise<boolean> {
    for (const job of this.diagnosticJobs.values()) {
      if (job.nodeId === nodeId && job.status === "queued") {
        return true;
      }
    }
    return false;
  }

  public async claimNextDiagnosticJob(
    identity: VerifiedAgentIdentity,
    now: Date = new Date(),
  ): Promise<DiagnosticTask | null> {
    for (const [id, rec] of this.diagnosticJobs.entries()) {
      if (rec.nodeId !== identity.nodeId || rec.status !== "queued") {
        continue;
      }
      if (Date.parse(rec.task.expires_at) <= now.getTime()) {
        this.diagnosticJobs.set(id, {
          ...rec,
          status: "failed",
          completedAt: now,
        });
        continue;
      }
      const dispatched: DiagnosticJobRecord = {
        ...rec,
        status: "dispatched",
      };
      this.diagnosticJobs.set(id, dispatched);
      return dispatched.task;
    }
    return null;
  }

  public async completeDiagnosticJob(
    identity: VerifiedAgentIdentity,
    jobId: string,
    result: DiagnosticResult,
    now: Date = new Date(),
  ): Promise<DiagnosticJobRecord | null> {
    const rec = this.diagnosticJobs.get(jobId);
    if (!rec || rec.nodeId !== identity.nodeId) {
      return null;
    }
    if (rec.status !== "dispatched" && rec.status !== "queued") {
      return null;
    }

    const updated: DiagnosticJobRecord = {
      ...rec,
      status: result.status === "ok" ? "completed" : "failed",
      result,
      completedAt: now,
    };
    this.diagnosticJobs.set(jobId, updated);

    if (rec.chatSessionId) {
      await this.appendChatMessage(
        {
          sessionId: rec.chatSessionId,
          role: "tool_result",
          content: `[${result.tool}] (${result.status}): ${result.output}`,
        },
        now,
      );
    }

    await this.appendAuditLog(
      {
        actorType: "agent",
        actorId: identity.nodeId,
        action: "agent.diagnostic.result",
        nodeId: identity.nodeId,
        jobId,
        metadataJson: {
          tool: result.tool,
          status: result.status,
          truncated: result.truncated,
        },
      },
      now,
    );

    return updated;
  }

  public async claimNextApprovedExecutionJob(
    identity: VerifiedAgentIdentity,
    now: Date = new Date(),
  ): Promise<ExecutionBundle | null> {
    for (const [id, job] of this.jobs) {
      if (
        job.nodeId !== identity.nodeId ||
        job.status !== "approved" ||
        job.accDecision !== "approved" ||
        !job.issuedAt ||
        !job.approvedBy ||
        !job.signature
      ) {
        continue;
      }

      if (now.getTime() > job.expiresAt.getTime()) {
        const expired: AccJobRecord = {
          ...job,
          status: "aborted_drift",
          updatedAt: now,
        };
        this.jobs.set(id, expired);
        await this.appendAuditLog(
          {
            actorType: "system",
            actorId: "ttl_guard",
            action: "agent.execution.expired_before_dispatch",
            nodeId: job.nodeId,
            jobId: job.id,
            metadataJson: {
              expires_at: job.expiresAt.toISOString(),
            },
          },
          now,
        );
        continue;
      }

      const running: AccJobRecord = {
        ...job,
        status: "running",
        updatedAt: now,
      };
      this.jobs.set(id, running);

      const bundle: ExecutionBundle = {
        schema_version: "1.0.0",
        job_id: running.id,
        node_id: running.nodeId,
        status: "approved",
        action_type: running.actionType,
        action_params: running.actionParams,
        domain: running.domain,
        precondition_digest: running.preconditionDigest.toLowerCase(),
        issued_at: job.issuedAt.toISOString(),
        expires_at: running.expiresAt.toISOString(),
        approved_by: job.approvedBy,
        signature: job.signature,
      };

      await this.appendAuditLog(
        {
          actorType: "agent",
          actorId: identity.nodeId,
          action: "agent.execution.dispatched",
          nodeId: running.nodeId,
          jobId: running.id,
          metadataJson: {
            action_type: running.actionType,
            precondition_digest: bundle.precondition_digest,
            expires_at: bundle.expires_at,
          },
        },
        now,
      );

      return bundle;
    }
    return null;
  }

  public async completeExecutionJob(
    identity: VerifiedAgentIdentity,
    jobId: string,
    result: ExecutionResult,
    now: Date = new Date(),
  ): Promise<AccJobRecord | null> {
    const existing = this.jobs.get(jobId);
    if (!existing || existing.nodeId !== identity.nodeId) {
      return null;
    }
    if (existing.status !== "running") {
      return null;
    }
    if (existing.actionType !== result.action_type) {
      return null;
    }

    const updated: AccJobRecord = {
      ...existing,
      status: result.status,
      executionResult: result,
      updatedAt: now,
    };
    this.jobs.set(jobId, updated);

    await this.appendAuditLog(
      {
        actorType: "agent",
        actorId: identity.nodeId,
        action: "agent.execution.result",
        nodeId: existing.nodeId,
        jobId,
        metadataJson: {
          action_type: result.action_type,
          status: result.status,
          rollback_performed: result.rollback_performed,
          precondition_digest_observed: result.precondition_digest_observed,
        },
      },
      now,
    );

    return updated;
  }

  public async publishUpdateRelease(
    input: {
      readonly version: string;
      readonly artifact: Buffer;
      readonly canaryNodeIds: readonly string[];
    },
    now: Date = new Date(),
  ): Promise<UpdateReleaseRecord> {
    const artifact = Buffer.from(input.artifact);
    const record: UpdateReleaseRecord = {
      version: input.version,
      sha256: createHash("sha256").update(artifact).digest("hex"),
      artifact,
      artifactSizeBytes: artifact.length,
      canaryNodeIds: [...input.canaryNodeIds],
      publishedAt: now,
    };
    this.updateReleases.set(record.version, record);
    return record;
  }

  public async listUpdateReleases(): Promise<readonly UpdateReleaseRecord[]> {
    return [...this.updateReleases.values()].sort((a, b) =>
      compareSemver(b.version, a.version),
    );
  }

  public async getCanaryUpdateRelease(
    nodeId: string,
  ): Promise<UpdateReleaseRecord | null> {
    const node = this.nodes.get(nodeId);
    if (!node) {
      return null;
    }
    const hasValidCurrent = SEMVER_VERSION_REGEX.test(node.agentVersion);
    let best: UpdateReleaseRecord | null = null;
    for (const [version, release] of this.updateReleases.entries()) {
      if (!release.canaryNodeIds.includes(nodeId)) {
        continue;
      }
      if (hasValidCurrent && compareSemver(release.version, node.agentVersion) <= 0) {
        this.updateReleases.set(version, {
          ...release,
          canaryNodeIds: release.canaryNodeIds.filter((id) => id !== nodeId),
        });
        continue;
      }
      if (!best || compareSemver(release.version, best.version) > 0) {
        best = release;
      }
    }
    return best;
  }

  public async getUpdateArtifact(
    identity: VerifiedAgentIdentity,
    version: string,
  ): Promise<Buffer | null> {
    const release = this.updateReleases.get(version);
    if (!release || !release.canaryNodeIds.includes(identity.nodeId)) {
      return null;
    }
    return release.artifact;
  }

  public async createChatSession(
    input: {
      readonly userId?: string | null;
      readonly domain: string | null;
      readonly nodeId: string | null;
      readonly scopedDocroot: string | null;
      readonly vhostConfigPath: string | null;
      readonly createdBy: string;
    },
    now: Date = new Date(),
  ): Promise<ChatSessionRecord> {
    const session: ChatSessionRecord = {
      id: randomUUID(),
      userId: input.userId ?? null,
      domain: input.domain ?? "",
      nodeId: input.nodeId ?? "",
      scopedDocroot: input.scopedDocroot ?? "",
      vhostConfigPath: input.vhostConfigPath ?? "",
      createdBy: input.createdBy,
      createdAt: now,
      messages: [],
    };
    this.chatSessions.set(session.id, session);
    return session;
  }

  public async getChatSession(
    sessionId: string,
  ): Promise<ChatSessionRecord | null> {
    return this.chatSessions.get(sessionId) ?? null;
  }

  public async listChatSessions(
    limit: number = 50,
  ): Promise<readonly ChatSessionRecord[]> {
    const safeLimit = Math.max(1, Math.min(200, Math.trunc(limit)));
    return [...this.chatSessions.values()]
      .sort((a, b) => {
        const aTime = (a.messages[a.messages.length - 1]?.createdAt ?? a.createdAt).getTime();
        const bTime = (b.messages[b.messages.length - 1]?.createdAt ?? b.createdAt).getTime();
        return bTime - aTime;
      })
      .slice(0, safeLimit);
  }

  public async deleteChatSession(sessionId: string): Promise<boolean> {
    return this.chatSessions.delete(sessionId);
  }

  public async listUsers(): Promise<readonly UserRecord[]> {
    return [...this.users.values()].sort(
      (a, b) => a.createdAt.getTime() - b.createdAt.getTime(),
    );
  }

  public async getUserById(id: string): Promise<UserRecord | null> {
    return this.users.get(id) ?? null;
  }

  public async getUserByUsername(username: string): Promise<UserRecord | null> {
    for (const user of this.users.values()) {
      if (user.username === username) {
        return user;
      }
    }
    return null;
  }

  public async createUser(input: {
    readonly username: string;
    readonly passwordHash: string;
    readonly role: "admin" | "operator" | "content" | "viewer";
    readonly isActive: boolean;
    readonly allAccess: boolean;
    readonly allowedNodeIds: readonly string[];
    readonly allowedDomains: readonly string[];
  }): Promise<UserRecord> {
    const now = new Date();
    const rec: UserRecord = {
      id: randomUUID(),
      username: input.username,
      passwordHash: input.passwordHash,
      role: input.role,
      isActive: input.isActive,
      allAccess: input.allAccess,
      allowedNodeIds: [...input.allowedNodeIds],
      allowedDomains: [...input.allowedDomains],
      lastLoginAt: null,
      createdAt: now,
      updatedAt: now,
    };
    this.users.set(rec.id, rec);
    return rec;
  }

  public async updateUser(
    id: string,
    patch: {
      readonly role?: "admin" | "operator" | "content" | "viewer";
      readonly isActive?: boolean;
      readonly allAccess?: boolean;
      readonly allowedNodeIds?: readonly string[];
      readonly allowedDomains?: readonly string[];
      readonly passwordHash?: string;
      readonly lastLoginAt?: Date | null;
    },
  ): Promise<UserRecord | null> {
    const existing = this.users.get(id);
    if (!existing) {
      return null;
    }
    const updated: UserRecord = {
      ...existing,
      ...(patch.role !== undefined ? { role: patch.role } : {}),
      ...(patch.isActive !== undefined ? { isActive: patch.isActive } : {}),
      ...(patch.allAccess !== undefined ? { allAccess: patch.allAccess } : {}),
      ...(patch.allowedNodeIds !== undefined
        ? { allowedNodeIds: [...patch.allowedNodeIds] }
        : {}),
      ...(patch.allowedDomains !== undefined
        ? { allowedDomains: [...patch.allowedDomains] }
        : {}),
      ...(patch.passwordHash !== undefined ? { passwordHash: patch.passwordHash } : {}),
      ...(patch.lastLoginAt !== undefined ? { lastLoginAt: patch.lastLoginAt } : {}),
      updatedAt: new Date(),
    };
    this.users.set(id, updated);
    return updated;
  }

  public async deleteUser(id: string): Promise<boolean> {
    return this.users.delete(id);
  }

  public async recordWebsiteProbe(
    input: WebsiteProbeRecordInput,
    now: Date = new Date(),
  ): Promise<WebsiteProbeStatsRecord> {
    const domain = input.domain.trim().toLowerCase();
    const existing = this.websiteProbeStats.get(domain) ?? null;
    const statusChanged = !existing || existing.isUp !== input.isUp;
    const next: WebsiteProbeStatsRecord = {
      domain,
      totalChecks: (existing?.totalChecks ?? 0) + 1,
      okChecks: (existing?.okChecks ?? 0) + (input.isUp ? 1 : 0),
      consecutiveFailures: input.isUp ? 0 : (existing?.consecutiveFailures ?? 0) + 1,
      isUp: input.isUp,
      lastStatusCode: input.statusCode,
      lastLatencyMs: input.latencyMs,
      lastCheckedAt: now,
      statusSince: statusChanged ? now : (existing?.statusSince ?? now),
      lastUpAt: input.isUp ? now : (existing?.lastUpAt ?? null),
      lastDownAt: input.isUp ? (existing?.lastDownAt ?? null) : now,
      lastDownReason: input.isUp
        ? (existing?.lastDownReason ?? null)
        : (input.errorMessage ?? (input.statusCode !== null ? `HTTP ${input.statusCode}` : "Probe failed")),
      publicIp: input.publicIp,
      internalIp: input.internalIp,
      updatedAt: now,
    };
    this.websiteProbeStats.set(domain, next);

    const logs = this.websiteProbeLogs.get(domain) ?? [];
    logs.unshift({
      id: randomUUID(),
      domain,
      checkedAt: now,
      isUp: input.isUp,
      statusCode: input.statusCode,
      latencyMs: input.latencyMs,
      errorMessage: input.errorMessage,
    });
    const cutoffMs = now.getTime() - 7 * 24 * 60 * 60 * 1000;
    const pruned = logs.filter((entry) => entry.checkedAt.getTime() >= cutoffMs).slice(0, 100);
    this.websiteProbeLogs.set(domain, pruned);
    return next;
  }

  public async getWebsiteProbeStatsMap(
    domains?: readonly string[],
  ): Promise<Map<string, WebsiteProbeStatsRecord>> {
    const out = new Map<string, WebsiteProbeStatsRecord>();
    if (domains && domains.length > 0) {
      for (const d of domains) {
        const key = d.trim().toLowerCase();
        const found = this.websiteProbeStats.get(key);
        if (found) out.set(key, found);
      }
      return out;
    }
    for (const [k, v] of this.websiteProbeStats.entries()) {
      out.set(k, v);
    }
    return out;
  }

  public async listWebsiteProbeLogs(
    domain: string,
    limit: number = 100,
  ): Promise<readonly WebsiteProbeLogRecord[]> {
    const key = domain.trim().toLowerCase();
    const take = Math.max(1, Math.min(100, Math.floor(limit)));
    return (this.websiteProbeLogs.get(key) ?? []).slice(0, take);
  }

  public async appendChatMessage(
    input: {
      readonly sessionId: string;
      readonly role: "user" | "assistant" | "tool_result";
      readonly content: string;
      readonly toolCalls?: readonly DiagnosticTask[] | null;
      readonly reportArtifactId?: string | null;
    },
    now: Date = new Date(),
  ): Promise<ChatMessageRecord> {
    const session = this.chatSessions.get(input.sessionId);
    if (!session) {
      throw new Error("Chat session not found");
    }
    const reportArtifact = input.reportArtifactId
      ? this.reportArtifacts.get(input.reportArtifactId) ?? null
      : null;
    const msg: ChatMessageRecord = {
      id: randomUUID(),
      sessionId: input.sessionId,
      role: input.role,
      content: input.content,
      toolCalls: input.toolCalls ? [...input.toolCalls] : null,
      reportArtifactId: input.reportArtifactId ?? null,
      reportArtifact,
      createdAt: now,
    };
    this.chatSessions.set(session.id, {
      ...session,
      messages: [...session.messages, msg],
    });
    return msg;
  }

  public async createReportArtifact(
    input: {
      readonly chatSessionId?: string | null;
      readonly chatMessageId?: string | null;
      readonly reportType: string;
      readonly title: string;
      readonly periodStart: Date;
      readonly periodEnd: Date;
      readonly filename: string;
      readonly mimeType: string;
      readonly byteSize: number;
      readonly storagePath: string;
      readonly summaryJson: Record<string, unknown>;
    },
    now: Date = new Date(),
  ): Promise<ReportArtifactRecord> {
    const artifact: ReportArtifactRecord = {
      id: randomUUID(),
      chatSessionId: input.chatSessionId ?? null,
      chatMessageId: input.chatMessageId ?? null,
      reportType: input.reportType,
      title: input.title,
      periodStart: input.periodStart,
      periodEnd: input.periodEnd,
      filename: input.filename,
      mimeType: input.mimeType,
      byteSize: input.byteSize,
      storagePath: input.storagePath,
      summaryJson: { ...input.summaryJson },
      createdAt: now,
    };
    this.reportArtifacts.set(artifact.id, artifact);
    return artifact;
  }

  public async getReportArtifact(reportId: string): Promise<ReportArtifactRecord | null> {
    return this.reportArtifacts.get(reportId) ?? null;
  }

  public async listReportArtifacts(): Promise<readonly ReportArtifactRecord[]> {
    return [...this.reportArtifacts.values()].sort(
      (a, b) => b.createdAt.getTime() - a.createdAt.getTime() || a.id.localeCompare(b.id),
    );
  }

  public async listFindings(filter?: {
    readonly from?: Date;
    readonly to?: Date;
  }): Promise<readonly FindingRecord[]> {
    return [...this.findings.values()]
      .filter((item) => inTimeRange(item.createdAt, filter))
      .sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime() || a.id.localeCompare(b.id));
  }

  public async listAllJobs(filter?: {
    readonly from?: Date;
    readonly to?: Date;
  }): Promise<readonly AccJobRecord[]> {
    return [...this.jobs.values()]
      .filter((item) => inTimeRange(item.createdAt, filter))
      .sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime() || a.id.localeCompare(b.id));
  }

  public async listAuditLogs(filter?: {
    readonly from?: Date;
    readonly to?: Date;
  }): Promise<readonly AuditLogRecord[]> {
    return this.auditLogs
      .filter((item) => inTimeRange(item.createdAt, filter))
      .sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime() || a.id.localeCompare(b.id));
  }

  public async appendAuditLog(
    input: {
      readonly actorType: "agent" | "admin" | "system";
      readonly actorId: string;
      readonly action: string;
      readonly nodeId?: string | null;
      readonly jobId?: string | null;
      readonly metadataJson: Record<string, unknown>;
    },
    now: Date = new Date(),
  ): Promise<AuditLogRecord> {
    const entry: AuditLogRecord = {
      id: randomUUID(),
      actorType: input.actorType,
      actorId: input.actorId,
      action: input.action,
      nodeId: input.nodeId ?? null,
      jobId: input.jobId ?? null,
      metadataJson: input.metadataJson,
      createdAt: now,
    };
    this.auditLogs.push(entry);
    return entry;
  }

  public async upsertNodeHealthState(
    nodeId: string,
    state: {
      readonly status: NodeHealthStatus;
      readonly lastHeartbeatAt: Date;
      readonly uptimeSecs: bigint | null;
      readonly load1m: number | null;
      readonly load5m: number | null;
      readonly load15m: number | null;
      readonly cpuUsagePct: number | null;
      readonly ramTotalMb: number | null;
      readonly ramAvailableMb: number | null;
      readonly ramUsedPct: number | null;
      readonly swapTotalMb: number | null;
      readonly swapUsedMb: number | null;
      readonly diskTotalGb: number | null;
      readonly diskUsedGb: number | null;
      readonly diskUsedPct: number | null;
      readonly inodeTotal: bigint | null;
      readonly inodeUsed: bigint | null;
      readonly inodeUsedPct: number | null;
      readonly serviceStatesJson: readonly HealthServiceStateRecord[];
      readonly lastTriggersJson: readonly string[];
      readonly certExpiresAt?: Date | null;
    },
    now: Date = new Date(),
  ): Promise<NodeHealthStateRecord> {
    const record: NodeHealthStateRecord = {
      nodeId,
      ...state,
      certExpiresAt: state.certExpiresAt ?? this.nodeHealthStates.get(nodeId)?.certExpiresAt ?? null,
      serviceStatesJson: [...state.serviceStatesJson],
      lastTriggersJson: [...state.lastTriggersJson],
      updatedAt: now,
    };
    this.nodeHealthStates.set(nodeId, record);
    return record;
  }

  public async listNodeHealthStates(): Promise<readonly NodeHealthStateRecord[]> {
    return [...this.nodeHealthStates.values()].sort((a, b) =>
      a.nodeId.localeCompare(b.nodeId),
    );
  }

  public async getNodeHealthState(nodeId: string): Promise<NodeHealthStateRecord | null> {
    return this.nodeHealthStates.get(nodeId) ?? null;
  }

  public async upsertHealthAlert(
    input: {
      readonly nodeId: string;
      readonly alertKey: string;
      readonly kind: HealthAlertKind;
      readonly severity: HealthAlertSeverity;
      readonly summary: string;
      readonly detail: string;
    },
    now: Date = new Date(),
  ): Promise<HealthAlertRecord> {
    for (const existing of this.healthAlerts.values()) {
      if (
        existing.nodeId === input.nodeId &&
        existing.alertKey === input.alertKey &&
        existing.status === "open"
      ) {
        const updated: HealthAlertRecord = {
          ...existing,
          severity: input.severity,
          summary: input.summary,
          detail: input.detail,
          lastSeenAt: now,
        };
        this.healthAlerts.set(updated.id, updated);
        return updated;
      }
    }
    const alert: HealthAlertRecord = {
      id: randomUUID(),
      nodeId: input.nodeId,
      alertKey: input.alertKey,
      kind: input.kind,
      severity: input.severity,
      status: "open",
      summary: input.summary,
      detail: input.detail,
      firstSeenAt: now,
      lastSeenAt: now,
      resolvedAt: null,
    };
    this.healthAlerts.set(alert.id, alert);
    return alert;
  }

  public async resolveHealthAlert(
    nodeId: string,
    alertKey: string,
    now: Date = new Date(),
  ): Promise<HealthAlertRecord | null> {
    for (const existing of this.healthAlerts.values()) {
      if (
        existing.nodeId === nodeId &&
        existing.alertKey === alertKey &&
        existing.status === "open"
      ) {
        const updated: HealthAlertRecord = {
          ...existing,
          status: "resolved",
          resolvedAt: now,
          lastSeenAt: now,
        };
        this.healthAlerts.set(updated.id, updated);
        return updated;
      }
    }
    return null;
  }

  public async createEnrollmentToken(
    input: CreateEnrollmentTokenInput,
    now: Date = new Date(),
  ): Promise<EnrollmentTokenRecord> {
    const record: EnrollmentTokenRecord = {
      id: randomUUID(),
      nodeId: input.nodeId,
      tokenHash: input.tokenHash,
      monitoredServices: input.monitoredServices,
      createdBy: input.createdBy,
      expiresAt: input.expiresAt,
      usedAt: null,
      usedFromIp: null,
      createdAt: now,
    };
    this.enrollmentTokens.set(record.tokenHash, record);
    return record;
  }

  public async getEnrollmentTokenByHash(
    tokenHash: string,
  ): Promise<EnrollmentTokenRecord | null> {
    return this.enrollmentTokens.get(tokenHash) ?? null;
  }

  public async consumeEnrollmentToken(
    tokenHash: string,
    usedFromIp: string,
    now: Date = new Date(),
  ): Promise<EnrollmentTokenRecord | null> {
    const existing = this.enrollmentTokens.get(tokenHash);
    if (!existing || existing.usedAt !== null || existing.expiresAt.getTime() <= now.getTime()) {
      return null;
    }
    const consumed: EnrollmentTokenRecord = {
      ...existing,
      usedAt: now,
      usedFromIp,
    };
    this.enrollmentTokens.set(tokenHash, consumed);
    return consumed;
  }

  public async listEnrollmentTokens(
    limit: number = 50,
  ): Promise<readonly EnrollmentTokenRecord[]> {
    return [...this.enrollmentTokens.values()]
      .sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime())
      .slice(0, limit);
  }

  public async listHealthAlerts(filter?: {
    readonly status?: "open" | "resolved" | "all";
  }): Promise<readonly HealthAlertRecord[]> {
    const status = filter?.status ?? "open";
    return [...this.healthAlerts.values()]
      .filter((alert) => status === "all" || alert.status === status)
      .sort((a, b) => b.lastSeenAt.getTime() - a.lastSeenAt.getTime());
  }

  public async listAssetNodes(): Promise<readonly AssetNodeRecord[]> {
    const nodeIds = [...this.nodes.keys()].sort();
    const results: AssetNodeRecord[] = [];
    for (const nodeId of nodeIds) {
      const record = await this.getAssetNode(nodeId);
      if (record) {
        results.push(record);
      }
    }
    return results;
  }

  public async getAssetNode(nodeId: string): Promise<AssetNodeRecord | null> {
    const node = this.nodes.get(nodeId);
    if (!node) {
      return null;
    }
    const latestTelemetry =
      [...this.telemetrySnapshots]
        .filter((snapshot) => snapshot.nodeId === nodeId)
        .sort((a, b) => b.receivedAt.getTime() - a.receivedAt.getTime())[0] ?? null;
    const domains = [...this.domainsInventory.values()]
      .filter((domain) => domain.nodeId === nodeId)
      .sort((a, b) => a.domain.localeCompare(b.domain));
    return {
      node,
      latestTelemetry,
      domains,
      profile: this.assetProfiles.get(nodeId) ?? null,
    };
  }

  public async getAssetProfile(nodeId: string): Promise<AssetProfileRecord | null> {
    return this.assetProfiles.get(nodeId) ?? null;
  }

  public async upsertAssetProfile(
    nodeId: string,
    patch: AssetProfilePatch,
    now: Date = new Date(),
  ): Promise<AssetProfileRecord> {
    if (!this.nodes.has(nodeId)) {
      throw new Error(`Node not found: ${nodeId}`);
    }
    const existing = this.assetProfiles.get(nodeId);
    const merged: AssetProfileRecord = {
      nodeId,
      assetName:
        patch.assetName !== undefined ? patch.assetName : (existing?.assetName ?? null),
      codename:
        patch.codename !== undefined ? patch.codename : (existing?.codename ?? null),
      organization:
        patch.organization !== undefined
          ? patch.organization
          : (existing?.organization ?? null),
      location:
        patch.location !== undefined ? patch.location : (existing?.location ?? null),
      environment:
        patch.environment !== undefined
          ? patch.environment
          : (existing?.environment ?? null),
      serialOverride:
        patch.serialOverride !== undefined
          ? patch.serialOverride
          : (existing?.serialOverride ?? null),
      notes: patch.notes !== undefined ? patch.notes : (existing?.notes ?? null),
      lastExportedAt: existing?.lastExportedAt ?? null,
      updatedAt: now,
    };
    this.assetProfiles.set(nodeId, merged);
    await this.appendAuditLog(
      {
        actorType: "admin",
        actorId: "itop-admin",
        action: "itop.asset_profile_updated",
        nodeId,
        metadataJson: { fields: Object.keys(assetProfilePatchData(patch)) },
      },
      now,
    );
    return merged;
  }

  public async markAssetProfilesExported(
    nodeIds: readonly string[],
    now: Date = new Date(),
  ): Promise<void> {
    for (const nodeId of nodeIds) {
      const existing = this.assetProfiles.get(nodeId);
      this.assetProfiles.set(
        nodeId,
        existing
          ? { ...existing, lastExportedAt: now, updatedAt: now }
          : {
              nodeId,
              assetName: null,
              codename: null,
              organization: null,
              location: null,
              environment: null,
              serialOverride: null,
              notes: null,
              lastExportedAt: now,
              updatedAt: now,
            },
      );
    }
  }

  public async saveItopBaselineImport(
    input: {
      readonly assetType: "servers" | "services" | "domains";
      readonly filename: string;
      readonly headers: readonly string[];
      readonly rows: readonly ItopBaselineRowInput[];
      readonly uploadedBy: string;
    },
    now: Date = new Date(),
  ): Promise<ItopBaselineImportRecord> {
    const importId = randomUUID();
    const importRecord: ItopBaselineImportRecord = {
      id: importId,
      assetType: input.assetType,
      filename: input.filename,
      headersJson: [...input.headers],
      rowCount: input.rows.length,
      uploadedBy: input.uploadedBy,
      createdAt: now,
    };
    this.itopBaselines.push({
      import: importRecord,
      rows: input.rows.map((row, index) => ({
        id: randomUUID(),
        importId,
        rowIndex: row.rowIndex ?? index,
        reconciliationKey: row.reconciliationKey,
        serialNumber: row.serialNumber,
        hostname: row.hostname,
        managementIp: row.managementIp,
        rawRowJson: { ...row.rawRowJson },
      })),
    });
    return importRecord;
  }

  public async getLatestItopBaseline(
    assetType: "servers" | "services" | "domains",
  ): Promise<ItopBaselineSnapshot | null> {
    for (let i = this.itopBaselines.length - 1; i >= 0; i -= 1) {
      const snapshot = this.itopBaselines[i];
      if (snapshot && snapshot.import.assetType === assetType) {
        return snapshot;
      }
    }
    return null;
  }

  private upsertDomains(
    nodeId: string,
    domains: readonly DomainInventoryItem[],
    now: Date,
  ): void {
    for (const dom of domains) {
      const compositeKey = `${nodeId}::${dom.domain}`;
      const prev = this.domainsInventory.get(compositeKey);
      this.domainsInventory.set(compositeKey, {
        id: prev?.id ?? randomUUID(),
        nodeId,
        domain: dom.domain,
        docroot: dom.docroot,
        webServer: dom.web_server,
        runtimeVersion: dom.runtime_version,
        vhostConfigPath: dom.vhost_config_path,
        isLive: dom.is_live ?? null,
        liveReason: dom.live_reason ?? null,
        phpRuntime: dom.php_runtime ?? dom.runtime_version ?? null,
        phpSource: dom.php_source ?? null,
        sslEnabled: dom.ssl_enabled ?? null,
        certFile: dom.cert_file ?? null,
        appStack: dom.app_stack ? (dom.app_stack as unknown as Record<string, unknown>) : null,
        updatedAt: now,
      });
    }
  }
}
