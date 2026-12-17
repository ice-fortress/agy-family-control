import type {
  ActiveLease,
  AgentRosterMemberTodayUsage,
  AiCreditsSnapshot,
  AnalysisSeverity,
  ArchiveOldConversationsResult,
  BucketBurnRateSummary,
  ConversationsDiskUsageReport,
  DecodedJoinPackage,
  FamilyCovenantPayload,
  GeminiFallbackHint,
  HealthDoctorReport,
  IntegrityStatus,
  LocalConfig,
  LocalQuotaBucketState,
  LocalSessionTelemetrySnapshot,
  LocalSyncHealth,
  LocalizedErrorEntry,
  LsSchemaHealth,
  MemberBucketBudgetView,
  MemberServicePermissions,
  OutboundAuditEntry,
  PendingGrantSummary,
  PluginInstallLiveStatus,
  PolicyViolationAlert,
  PolicyViolationKind,
  QuietHoursConfig,
  QuotaStateSnapshot,
  ReconciliationBucketStatus,
  RuntimeLeaseActionInput,
  SafetyClassifierLogSummary,
  SlotQueueItem,
  SpikeAlertState,
  SwarmTreeBillingSummary,
  SwarmTreeRollupView,
  SwitchSafetyCheckResult,
  SwitchSafetyStatus,
  SwitchTargetMode,
  SyncPulseRequest,
  UnmonitoredUsageAnalysis,
  WorkloadKind,
} from "@agy-family-control/core";
import type { UiLocale } from "./ui/i18n.ts";

export type { UiLocale };

export const APP_VERSION = "0.8.1";
export const APP_RESOURCE_URI = "ui://family-control/app.html";
export const QUOTA_CURRENT_RESOURCE_URI = "family-control://quota/current";
export const MCP_PLUGIN_TOOL_PREFIX = "mcp_agy-family-control_fc_";

/**
 * 5 streamlined v0.5.0 UI tabs (`quota` | `family` | `switch` | `chat` | `privacy`),
 * plus `"guardrails"` kept backward-compatible for legacy MCP tool callers (routed cleanly to `"chat"`).
 */
export type PanelTabId =
  | "quota"
  | "family"
  | "switch"
  | "chat"
  | "privacy"
  | "guardrails";
export type UiThemeOverride = "auto" | "dark" | "light";

/**
 * Strictly local-only multi-account cached quota slot (`${PLUGIN_DATA}/account-profiles.json`).
 * Never transmitted over the network; contains zero OAuth tokens or credentials.
 */
export interface LocalAccountQuotaSlot {
  readonly bucketId: string;
  readonly window: "5h" | "weekly" | "other";
  readonly remainingPpm: number;
  readonly resetAtMs: number | null;
}

export interface LocalAccountProfile {
  readonly profileKey: string;
  readonly displayName: string;
  readonly email: string;
  readonly planTier: string;
  readonly alias: string;
  readonly avatarDataUrl?: string;
  readonly hasCredential?: boolean;
  readonly isFamilyAccount: boolean;
  readonly mode: string;
  readonly needsRelogin: boolean;
  readonly syncedAtMs: number;
  readonly buckets: readonly LocalAccountQuotaSlot[];
}

export interface LocalAccountProfilesStore {
  readonly version: 1;
  readonly activeProfileKey: string | null;
  readonly updatedAtMs: number;
  readonly profiles: readonly LocalAccountProfile[];
}

export interface LocalLifecycleReminderPrefs {
  joinDateIso: string | null;
  paidThroughIso: string | null;
  costShareAmount: number | null;
  currency: string;
}

export interface LocalPolicyPatch {
  locale?: UiLocale;
  zeroCreditBurnEnabled?: boolean;
  longTaskGuardEnabled?: boolean;
  swarmPreflightMinRemainingPpm?: number;
  /** Deprecated legacy flag — auto model downgrade remains permanently disabled. */
  autoDowngradeSwarmModel?: boolean;
  fallbackModel?: string;
  composerHudEnabled?: boolean;
  composerCoexistCompact?: boolean;
  composerLocalStatsEnabled?: boolean;
  sidebarAccountSwitcherEnabled?: boolean;
  votePopupEnabled?: boolean;
  quietHours?: QuietHoursConfig;
  privacyBlurEnabled?: boolean;
  cnyRate?: number;
  themeOverride?: UiThemeOverride;
  lifecyclePrefs?: Partial<LocalLifecycleReminderPrefs>;
}

export interface EnrollFamilyHubInput {
  endpointUrl: string;
  familyId: string;
  familyPasskey: string;
  enrollmentCode: string;
  deviceLabel?: string;
  dashboardUrl?: string;
}

export interface EnrollFamilyHubResult {
  deviceId: string;
  enrolled: boolean;
}

export interface SwitchSafetyReport {
  status: SwitchSafetyStatus;
  safeToSwitch: boolean;
  tier1Ready: boolean;
  lsReachable: boolean;
  storageUnverified: boolean;
  targetMode: SwitchTargetMode;
  activeLocalConversations: number;
  activeChildConversations: number;
  activePresenceLocks: number;
  peerActiveLeases: number;
  blockers: string[];
  recommendedTier: 1 | 2 | 3;
  steps: string[];
}

export interface RequestQuotaOverrideInput {
  selfBoost?: boolean;
  bucketId: string;
  extraPpm: number;
  reason?: string;
}

export interface RequestQuotaOverrideResult {
  requested: boolean;
  grantId?: string;
  message: string;
}

export interface OutboundAuditLogReport {
  entries: OutboundAuditEntry[];
  totalBytes: number;
  auditFilePath: string;
}

export interface SelfEraseResult {
  remoteErased: boolean;
  localVaultCleared: boolean;
  retainedLocalVaultForRetry?: boolean;
}

export type DecryptedGrantItem = PendingGrantSummary & {
  reasonText: string | null;
  decryptedReason: string | null;
};

export interface VoteGrantInput {
  grantId: string;
  vote: "approve" | "reject";
}

export interface VoteGrantResult {
  ok: boolean;
  grantId: string;
  status: string;
  approveCount: number;
  rejectCount: number;
  requiredApprovals: number;
  eligibleVoterCount: number;
}

export interface SlotQueueActionInput {
  op: "reserve" | "release" | "request_grace";
  bucketId: string;
  workloadKind: WorkloadKind;
  durationMinutes?: number;
  targetLeaseId?: string;
  graceSeconds?: number;
}

export interface SlotQueueActionResult {
  ok: boolean;
  queueId?: string;
  slotQueue: SlotQueueItem[];
  serverTimeMs: number;
}

export interface WebHandoffLinkResult {
  url: string;
  dashboardUrl: string | null;
  handoffToken: string;
  expiresAtMs: number;
}

export interface ChatRoomsDecryptedResult {
  rooms: Array<{
    roomId: string;
    roomName: string;
    creatorAccountBlindId: string;
    keyVersion: number;
    isDefaultFamilyRoom: boolean;
    memberAccountBlindIds: string[];
    createdAtMs: number;
    needsRekey?: boolean;
  }>;
  familyMembers: Array<{
    accountBlindId: string;
    nickname: string;
    accessPolicy: "authorized" | "restricted";
  }>;
}

export interface DecryptedChatMessageItem {
  msgId: string;
  roomId: string;
  senderAccountBlindId: string;
  msgKind: "text" | "quota_card" | "grant_ref";
  text: string;
  sentAtMs: number;
}

// ============================================================================
// v0.5.0 Real-Time Family Roster & Local Integrity View Models
// ============================================================================

export interface DecryptedRosterMember {
  accountBlindId: string;
  role: "admin" | "member";
  accessPolicy: "authorized" | "restricted";
  status: string;
  nickname: string;
  /** Strictly first-3-char masked email (`ale***@example.com`), decrypted locally from `e2eeProfileBlob`. */
  emailMasked: string;
  permissions: MemberServicePermissions;
  tags: string[];
  pluginInstalled: boolean;
  activeStatus: PluginInstallLiveStatus;
  lastSeenMs: number | null;
  integrityStatus: IntegrityStatus;
  clientVersion: string | null;
  activeDeviceCount?: number;
  latestClientVersion?: string | null;
  issueOnOtherDevice?: boolean;
  todayUsage: AgentRosterMemberTodayUsage;
  usageWindows?: Array<{bucketId:string; windowResetAtMs:number; usedPpm:number; ceilingPpm:number}>;
  liveWindowUsedPct: number | null;
}

export interface FamilyRosterViewResult {
  readOnlyFamilies?: { familyId:string; members:DecryptedRosterMember[]; unavailable:boolean }[];
  serverTimeMs: number;
  familyId: string | null;
  policyRevision: number;
  enrolled: boolean;
  members: DecryptedRosterMember[];
  reconciliation: ReconciliationBucketStatus[];
  unmonitoredAnalysis: UnmonitoredUsageAnalysis | null;
  recentViolations: PolicyViolationAlert[];
}

export interface LocalIntegrityView {
  version: string;
  status: IntegrityStatus;
  localMatchesManifest: boolean;
  manifestHash: string;
  expectedBuildHash: string | null;
  modifiedFiles: string[];
  missingFiles: string[];
  stateTamperDetected: boolean;
  checkedAtMs: number;
}

/**
 * Strictly typed RuntimeAdapter contract aligned with `@agy-family-control/core` (`FamilyControlRuntime`).
 */
export interface RuntimeAdapter {
  getSnapshot(): Promise<QuotaStateSnapshot>;
  refreshNow(opts?: {
    identityOnly?: boolean;
    dryRunSync?: boolean;
    leaseAction?: RuntimeLeaseActionInput;
  }): Promise<QuotaStateSnapshot>;
  updateLocalPolicy(patch: LocalPolicyPatch): Promise<QuotaStateSnapshot>;
  enrollFamilyHub(input: EnrollFamilyHubInput): Promise<EnrollFamilyHubResult>;
  checkSwitchSafety(opts?: {
    locale?: UiLocale;
    targetMode?: SwitchTargetMode;
    refreshHubLeases?: boolean;
  }): Promise<SwitchSafetyReport>;
  requestQuotaOverride(
    input: RequestQuotaOverrideInput,
  ): Promise<RequestQuotaOverrideResult>;
  readOutboundAuditLog(limit?: number): Promise<OutboundAuditLogReport>;
  selfEraseAndLeaveFamily(opts?: {
    forceLocalOnly?: boolean;
  }): Promise<SelfEraseResult>;
  getLocalSessionTelemetry(): LocalSessionTelemetrySnapshot | null;
  listGrantsDecrypted(): Promise<DecryptedGrantItem[]>;
  voteOnGrant(input: VoteGrantInput): Promise<VoteGrantResult>;
  withdrawGrant(
    grantId: string,
  ): Promise<{ ok: boolean; grantId: string; status: string }>;
  getSlotQueue(): Promise<{ slotQueue: SlotQueueItem[]; serverTimeMs: number }>;
  slotQueueAction(input: SlotQueueActionInput): Promise<SlotQueueActionResult>;
  getSwarmTreeRollups(limit?: number): SwarmTreeBillingSummary[];
  getFamilyRoster(): Promise<FamilyRosterViewResult>;
  listChatRoomsDecrypted(): Promise<ChatRoomsDecryptedResult>;
  createChatRoomEncrypted(input: {
    roomName: string;
    memberAccountBlindIds: string[];
  }): Promise<{ ok: boolean; roomId: string }>;
  listChatMessagesDecrypted(
    roomId: string,
    keyVersion?: number,
    limit?: number,
  ): Promise<DecryptedChatMessageItem[]>;
  sendChatMessageEncrypted(input: {
    roomId: string;
    text: string;
    msgKind?: "text" | "quota_card" | "grant_ref";
    keyVersion?: number;
  }): Promise<{ ok: boolean; msgId: string }>;
  issueWebHandoffLink(): Promise<WebHandoffLinkResult>;
  clearRecoveredTamperState?(): Promise<{
    cleared: boolean;
    stateTamperDetected: boolean;
  }>;
  startIdentityWatcher?(): void;
  reconcileRealtime?(): Promise<void>;
  stopIdentityWatcher?(): void;
  isRealtimeWsConnected?(): boolean;
  close?(): void;
}

// ============================================================================
// Structured View Model delivered to UI (`ui://family-control/app.html`)
// ============================================================================

export type UiPaceBadge = "Ahead" | "On Track" | "Overburn";

export interface UiWeeklyPaceView {
  bucketId: string;
  displayName: string;
  badge: UiPaceBadge;
  rawStatus: "untouched" | "early" | "steady" | "fast" | "surplus";
  remainingPct: number;
  usedPct: number;
  elapsedPct: number;
  paceDeltaPct: number;
  daysUntilReset: number;
  dailyBudgetPct: number;
  projectedDaysLeft: number | null;
  willExhaustEarly: boolean;
}

export interface UiBudgetFloorBarView {
  bucketId: string;
  allocatedPct: number;
  burstMaxPct: number;
  tailBurstMaxPct?: number;
  elasticFreezeFloorPct?: number;
  tailPoolFloorPct?: number;
  tailWindowMinutes?: number;
  tailReleaseActive?: boolean;
  approvedExtraPct: number;
  effectiveCeilingPct: number;
  myUsedOfPoolPct: number;
  utilizationOfCeilingPct: number;
  poolOfficialRemainingPct: number | null;
  elasticFrozen: boolean;
  hardBlockEnabled: boolean;
  windowResetAtMs: number;
}

export interface UiPolicyStateView {
  locale: UiLocale;
  zeroCreditBurnEnabled: boolean;
  longTaskGuardEnabled: boolean;
  swarmPreflightMinRemainingPpm: number;
  autoDowngradeSwarmModel: boolean;
  fallbackModel: string;
  economyAutoActivateBelowPpm: number;
  composerHudEnabled: boolean;
  composerCoexistCompact: boolean;
  composerLocalStatsEnabled: boolean;
  sidebarAccountSwitcherEnabled: boolean;
  votePopupEnabled: boolean;
  quietHours: QuietHoursConfig;
  privacyBlurEnabled: boolean;
  cnyRate: number;
  themeOverride: UiThemeOverride;
}

export interface UiHubStatusView {
  officeTestOrigin?: string;
  enrolled: boolean;
  airGapped: boolean;
  privacyMode: "e2ee_strict" | "pseudonymous_standard";
  endpointOrigin: string | null;
  dashboardOrigin: string | null;
  familyIdMasked: string | null;
  deviceIdMasked: string;
  accountBlindShort: string | null;
  realtimeWsConnected: boolean;
}

export interface UiCacheSavingsView {
  usd: number;
  cny: number;
  cnyRate: number;
  usdText: string;
  cnyText: string;
  combined: string;
  cacheReadTokens: number;
}

export interface UiSafetyCountersView {
  total429Count: number;
  sirFlashLiteCount: number;
  severeInternalRisksAgyCount: number;
  toolSafetyTriggeredCount: number;
  rateLimitedClassifierCount: number;
  lastEventAtMs: number | null;
}

export interface UiSidecarHudStatusView {
  sidecarAlive: boolean;
  sidecarVersion: string | null;
  sidecarHeartbeatMs: number | null;
  hudAttached: boolean;
  activeTargets: number;
  realtimeWsConnected: boolean;
}

export interface UiSoftDiplomacyItem {
  id: string;
  channelScope: "private_first" | "group_neutral";
  title: string;
  body: string;
}

export interface UiAppViewState {
  appVersion: string;
  serverTimeMs: number;
  locale: UiLocale;
  activeTab: PanelTabId;
  snapshot: QuotaStateSnapshot;
  policy: UiPolicyStateView;
  hub: UiHubStatusView;
  weeklyPace: UiWeeklyPaceView[];
  memberBars: UiBudgetFloorBarView[];
  activePeerLeases: ActiveLease[];
  slotQueue: SlotQueueItem[];
  reconciliation: ReconciliationBucketStatus[];
  unmonitoredAnalysis: UnmonitoredUsageAnalysis | null;
  recentViolations: PolicyViolationAlert[];
  localIntegrity: LocalIntegrityView | null;
  pendingGrants: PendingGrantSummary[];
  swarmTreeRollups: SwarmTreeRollupView[];
  cacheSavings: UiCacheSavingsView | null;
  safetyStats: UiSafetyCountersView;
  sidecarHud: UiSidecarHudStatusView;
  syncErrorLocalized: LocalizedErrorEntry | null;
  covenant: FamilyCovenantPayload;
  softDiplomacyTemplates: UiSoftDiplomacyItem[];
  lifecyclePrefs: LocalLifecycleReminderPrefs;
  localTelemetry: LocalSessionTelemetrySnapshot | null;
  accountProfiles: LocalAccountProfilesStore | null;
  switchIntent?: {target: string; from: string | null; startedAtMs: number} | null;
  switchSafety: SwitchSafetyReport;
  auditFileUri?: string | null;
  auditSummary: {
    entryCount: number;
    totalBytes: number;
    zeroPiiVerified: boolean;
    recentEntries: OutboundAuditEntry[];
  };
  dryRunPreview?: {
    generatedAtMs: number;
    byteLength: number;
    endpointPath: string;
    envelope: SyncPulseRequest;
  } | null;
  tokenSaverDirective: string;
}

export type {
  ActiveLease,
  AgentRosterMemberTodayUsage,
  AiCreditsSnapshot,
  AnalysisSeverity,
  ArchiveOldConversationsResult,
  BucketBurnRateSummary,
  ConversationsDiskUsageReport,
  DecodedJoinPackage,
  FamilyCovenantPayload,
  GeminiFallbackHint,
  HealthDoctorReport,
  IntegrityStatus,
  LocalConfig,
  LocalQuotaBucketState,
  LocalSessionTelemetrySnapshot,
  LocalSyncHealth,
  LocalizedErrorEntry,
  LsSchemaHealth,
  MemberBucketBudgetView,
  MemberServicePermissions,
  OutboundAuditEntry,
  PendingGrantSummary,
  PluginInstallLiveStatus,
  PolicyViolationAlert,
  PolicyViolationKind,
  QuietHoursConfig,
  QuotaStateSnapshot,
  ReconciliationBucketStatus,
  RuntimeLeaseActionInput,
  SafetyClassifierLogSummary,
  SlotQueueItem,
  SpikeAlertState,
  SwarmTreeBillingSummary,
  SwarmTreeRollupView,
  SwitchSafetyCheckResult,
  SwitchSafetyStatus,
  SwitchTargetMode,
  SyncPulseRequest,
  UnmonitoredUsageAnalysis,
  WorkloadKind,
};
