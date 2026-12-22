export {
  type AdminServerConfig,
  createAdminServer,
} from "./admin-server.ts";
export * from "./api/agent/index.ts";
export type * from "./contracts/types.ts";
export {
  validateDiagnosticResult,
  validateDiagnosticTask,
  validateExecutionBundle,
  validateExecutionResult,
  validateHeartbeat,
  validateHeartbeatPayload,
  validateLaptriNarrative,
  validateLlmTriageOutput,
  validateSelfUpdateManifest,
  validateTelemetryPayload,
} from "./contracts/validator.ts";
export {
  type AccJobRecord,
  type AgentRepository,
  type AssetNodeRecord,
  type CreateEnrollmentTokenInput,
  type EnrollmentTokenRecord,
  type HealthAlertKind,
  type HealthAlertRecord,
  type HealthAlertSeverity,
  type HealthServiceStateRecord,
  type NodeHealthStateRecord,
  type NodeHealthStatus,
  type ReportArtifactRecord,
  type AssetProfilePatch,
  type AssetProfileRecord,
  compareSemver,
  type ItopBaselineImportRecord,
  type ItopBaselineRowInput,
  type ItopBaselineRowRecord,
  type ItopBaselineSnapshot,
  type HubRepository,
  InMemoryAgentRepository,
  createDefaultHubRepository,
  PrismaAgentRepository,
  type PrismaClientLike,
  type PrismaDelegate,
  type PrismaTxLike,
  type UpdateReleaseRecord,
} from "./db/repository.ts";
export { stableStringify } from "./engine/canonical-json.ts";
export {
  escapeCsvCell,
  guardCsvCell,
  serializeCsv,
} from "./engine/itop/csv.ts";
export {
  buildDomainsCsv,
  buildItopCsv,
  buildServersCsv,
  buildServicesCsv,
  buildSmartMergedCsv,
  isItopExportType,
  type ItopExportMode,
  type ItopExportType,
  serializeAssetForApi,
} from "./engine/itop/exporter.ts";
export {
  handleDownloadReport,
  handleListReports,
  serializeReportArtifact,
} from "./api/admin/reports.ts";
export {
  handleGetHealth,
  handleListHealthAlerts,
  serializeHealthAlert,
} from "./api/admin/health.ts";
export {
  applyHealthHeartbeatAlerts,
  evaluateNodeHealthStatus,
  HEALTH_DISK_CRIT_PCT,
  HEALTH_DISK_RECOVER_PCT,
  HEALTH_DISK_WARN_PCT,
  HEALTH_INODE_CRIT_PCT,
  HEALTH_INODE_RECOVER_PCT,
  HEALTH_INODE_WARN_PCT,
  resolveHealthThresholds,
  syncStaleNodeOfflineAlerts,
  type HealthThresholds,
} from "./engine/health/evaluator.ts";
export {
  CsvParseError,
  MAX_ITOP_BASELINE_BYTES,
  parseCsvStrict,
  type ParsedCsv,
} from "./engine/itop/parser.ts";
export {
  assetDisplayName,
  assetSerial,
  computeAutofillPatches,
  isGenericSerial,
  liveDomainRaw,
  liveServerRaw,
  liveServiceRaw,
  reconcileAssets,
  type AutofillPatch,
  type FieldDiff,
  type ReconciledItem,
  type ReconciliationResult,
  type ReconciliationStatus,
} from "./engine/itop/reconcile.ts";
export {
  aggregateLaptri,
  resolveReportPeriod,
  type AssetReportRow,
  type IncidentReportRow,
  type ItopSyncSummary,
  type LaptriAggregate,
  type ReportPeriod,
} from "./engine/reports/aggregator.ts";
export {
  buildFactsForNarrative,
  createDeterministicNarrativeDrafter,
  createLlmNarrativeDrafter,
  type LaptriDrafterInput,
  type LaptriNarrativeDrafter,
} from "./engine/reports/drafter.ts";
export {
  buildLaptriFilename,
  buildLaptriXlsx,
  LAPTRI_SHEET_NAMES,
  LAPTRI_XLSX_MIME,
  sanitizeExcelText,
} from "./engine/reports/xlsx-builder.ts";
export {
  generateLaptriXlsx,
  type GenerateLaptriInput,
  type GeneratedLaptri,
} from "./engine/reports/service.ts";
export {
  readReportFile,
  reportsStorageRoot,
  storeReportFile,
} from "./engine/reports/artifact-store.ts";
export {
  computePreconditionDigest,
  computePreconditionDigestForPlan,
  type PreconditionDigestInput,
  type PreconditionDigestOutcome,
  patchPkgPreconditionState,
  quarantinePreconditionState,
  reloadSvcPreconditionState,
  restoreVaultPreconditionState,
} from "./engine/precondition.ts";
export {
  type DeterministicFilterOutput,
  type DeterministicSignal,
  runDeterministicPreFilter,
} from "./engine/deterministic/noise-filter.ts";
export {
  DirectHttpLlmClient,
  type LlmClientConfig,
  type LlmProviderClient,
  type ScopedChatLlmOutput,
  type ScopedChatTurnInput,
} from "./engine/llm/client.ts";
export {
  DEFAULT_IBM_API_VERSION,
  DEFAULT_IBM_BASE_URL,
  DEFAULT_IBM_IAM_URL,
  DEFAULT_IBM_MODEL_ID,
  WatsonxLlmClient,
  type WatsonxLlmClientConfig,
} from "./engine/llm/watsonx.ts";
export {
  executeScopedChatTurn,
  MAX_DIAGNOSTIC_CALLS_PER_TURN,
  startGeneralChatSession,
  startScopedChatSession,
  startWebhostChatSession,
} from "./engine/llm/scoped-chat.ts";
export {
  ALLOWED_EXECUTION_ACTIONS,
  ALLOWED_READ_ONLY_TOOLS,
  ALLOWED_SERVICES,
  evaluateProposedPlan,
  FORBIDDEN_PATH_PREFIXES,
  isPathWithinRoot,
  normalizeStrictPosixPath,
  touchesForbiddenPrefix,
  validateScopedDiagnosticCall,
} from "./engine/policy/policy-engine.ts";
export {
  canonicalizeUnsignedBundle,
  canonicalizeUnsignedSelfUpdateManifest,
  DEFAULT_BUNDLE_TTL_SECONDS,
  Ed25519BundleSigner,
  generateEd25519KeyPairPem,
  verifySignedExecutionBundle,
  verifySignedSelfUpdateManifest,
} from "./engine/signer/ed25519.ts";
export {
  runTelemetryTriagePipeline,
  type TriagePipelineOutcome,
} from "./engine/triage-pipeline.ts";
export {
  authenticateAdminRequest,
  type VerifiedAdminIdentity,
} from "./security/admin-auth.ts";
export {
  extractVerifiedAgentIdentity,
  type VerifiedAgentIdentity,
} from "./security/mtls.ts";
export {
  type AgentMtlsServerConfig,
  createAgentMtlsServer,
  DEFAULT_MAX_AGENT_BODY_BYTES,
  HARD_CEILING_AGENT_BODY_BYTES,
} from "./server.ts";
export {
  handleGetPublicStatus,
  type PublicHeartbeatPoint,
  type PublicHeartbeatState,
  type PublicMonitorStatus,
  type PublicStatusResponse,
  type PublicWebhostStatus,
  type PublicWebsiteStatus,
} from "./api/public/status.ts";
export {
  getConsoleAppJs,
  getConsoleStylesCss,
  renderOperationalConsoleHtml,
  renderPublicStatusHtml,
} from "./web/index.ts";
