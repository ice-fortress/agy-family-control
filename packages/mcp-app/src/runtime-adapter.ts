import { randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import {
  assertZeroForbiddenOutboundData,
  atomicWriteFileSync,
  auditedFetch,
  buildSoftDiplomacyNotice,
  clearRecoveredTamperState as clearRecoveredTamperStateFile,
  computeEffectiveMemberBudget,
  currentMemberBudget,
  computeStateSealMac,
  createDefaultFamilyCovenant,
  createEmptySafetyLogCursorState,
  DEFAULT_USD_TO_CNY_RATE,
  deriveFamilyKeys,
  deriveSubkeysFromMasterKey,
  DeviceEnrollRequestSchema,
  encryptE2eeBlob,
  ensureDirSync,
  estimateCacheSavingsUsd,
  extractConfigSecurityFields,
  extractQuotaStateSecurityFields,
  FamilyControlRuntime,
  formatUsdAndCny,
  generateDeviceEd25519KeyPair,
  getDefaultVaultProvider,
  importEd25519PrivateKeyFromPkcs8,
  LocalConfigSchema,
  localizeErrorCode,
  maskEmailPrefix3,
  parseSafetyClassifierLogs,
  PPM_SCALE,
  QuotaOverrideRequestOutboundSchema,
  QuotaStateSnapshotSchema,
  readLocalSealKeySync,
  readOfficeTestOrigin,
  readLocalSessionTelemetry,
  readLocalTamperStateSync,
  readRecentOutboundAuditEntries,
  recordOutboundAudit,
  removeLocalAccountProfile,
  resolveRuntimeDirectories as resolveCoreRuntimeDirectories,
  signCanonicalRequest,
  SyncPulseRequestSchema,
  verifyPluginIntegrity,
  verifyStateSealMac,
  weeklyPaceSummary,
  withWindowsFsRetrySync,
  type AiCreditsSnapshot,
  type LocalConfig,
  type LocalSessionTelemetrySnapshot,
  type OutboundAuditEntry,
  type QuietHoursConfig,
  type QuotaStateSnapshot,
  type RuntimeLeaseActionInput,
  type SafetyLogCursorState,
  type SlotQueueItem,
  type SwarmTreeBillingSummary,
  type SwitchTargetMode,
  type SyncPulseRequest,
  type VaultProvider,
} from "@agy-family-control/core";
import {
  APP_VERSION,
  type ChatRoomsDecryptedResult,
  type DecryptedChatMessageItem,
  type DecryptedGrantItem,
  type EnrollFamilyHubInput,
  type EnrollFamilyHubResult,
  type FamilyRosterViewResult,
  type LocalAccountProfile,
  type LocalAccountProfilesStore,
  type LocalAccountQuotaSlot,
  type LocalIntegrityView,
  type LocalLifecycleReminderPrefs,
  type LocalPolicyPatch,
  type OutboundAuditLogReport,
  type PanelTabId,
  type RequestQuotaOverrideInput,
  type RequestQuotaOverrideResult,
  type RuntimeAdapter,
  type SelfEraseResult,
  type SlotQueueActionInput,
  type SlotQueueActionResult,
  type SwitchSafetyReport,
  type UiAppViewState,
  type UiBudgetFloorBarView,
  type UiCacheSavingsView,
  type UiHubStatusView,
  type UiLocale,
  type UiPaceBadge,
  type UiPolicyStateView,
  type UiSafetyCountersView,
  type UiSidecarHudStatusView,
  type UiSoftDiplomacyItem,
  type UiThemeOverride,
  type UiWeeklyPaceView,
  type VoteGrantInput,
  type VoteGrantResult,
  type WebHandoffLinkResult,
} from "./types.ts";
import {
  DEFAULT_UI_LOCALE,
  formatBucketLabel,
  formatCountdownShortLocalized,
  normalizeUiLocale,
} from "./ui/i18n.ts";

export interface RuntimeAdapterOptions {
  pluginDataDir?: string;
  pluginRootDir?: string;
  localAppDataDir?: string;
  userHomeDir?: string;
  appDataDir?: string;
  vaultProvider?: VaultProvider;
  fetchImpl?: typeof globalThis.fetch;
  allowLocalhostHttp?: boolean;
  /** Enables persistent Hibernating WS inside long-lived MCP server (`B-10`). Defaults to `true` in `createDefaultRuntimeAdapter`. */
  enableRealtimeWs?: boolean;
}

const DEFAULT_PLACEHOLDER_BLIND_ID = "0".repeat(64);
const DEFAULT_DRY_RUN_FAMILY_ID = "00000000-0000-4000-8000-000000000000";
const PROFILE_KEY_RE = /^[a-f0-9]{8,64}$/i;
const EXTENDED_UI_PREFS_FILE = "ui-prefs.json";
const ACCOUNT_PROFILES_FILE = "account-profiles.json";
const SAFETY_CURSOR_FILE = "safety-log-cursor.json";

const DEFAULT_QUIET_HOURS: QuietHoursConfig = {
  enabled: false,
  startHour: 23,
  endHour: 8,
  maxUtilizationPpm: 600_000,
};

const DEFAULT_LIFECYCLE_PREFS: LocalLifecycleReminderPrefs = {
  joinDateIso: null,
  paidThroughIso: null,
  costShareAmount: null,
  currency: "CNY",
};

const SURFACE_SCOPED_PLUGIN_DATA_RE =
  /(?:^|[\\/])\.gemini[\\/]antigravity(?:-(?:cli|ide|acp))?[\\/]plugin_data[\\/]agy-family-control[\\/]?$/i;

export function resolveRuntimeDirectories(
  opts?: Pick<RuntimeAdapterOptions, "pluginDataDir" | "localAppDataDir">,
  env: NodeJS.ProcessEnv = process.env,
): { pluginDataDir: string; localAppDataDir: string; auditFilePath: string } {
  const home = os.homedir();
  const localAppDataDir = path.resolve(
    opts?.localAppDataDir ||
      env.LOCALAPPDATA ||
      path.join(home, "AppData", "Local"),
  );

  // Honor explicit opts.pluginDataDir, AGY_FC_DATA_DIR_OVERRIDE, AGY_FC_STATE_DIR, or custom (non-surface-scoped) test sandboxes;
  // redirect surface-scoped Antigravity Desktop/CLI/IDE `plugin_data` paths to core's unified canonical state dir!
  const explicitOverride =
    opts?.pluginDataDir?.trim() ||
    env.AGY_FC_DATA_DIR_OVERRIDE?.trim() ||
    env.AGY_FC_STATE_DIR?.trim() ||
    "";
  const envPluginData =
    env.AGY_FC_PLUGIN_DATA?.trim() || env.PLUGIN_DATA?.trim() || "";
  const useCustomEnvDir =
    !explicitOverride &&
    envPluginData.length > 0 &&
    !SURFACE_SCOPED_PLUGIN_DATA_RE.test(envPluginData);

  const useWinLocalAppData =
    process.platform === "win32" || Boolean(opts?.localAppDataDir);
  const coreDirs = resolveCoreRuntimeDirectories({
    ...(explicitOverride
      ? { pluginDataDir: explicitOverride }
      : useCustomEnvDir
        ? { pluginDataDir: envPluginData }
        : {}),
    ...(useWinLocalAppData ? { localAppDataDir } : {}),
    env,
  });

  const auditFilePath = useWinLocalAppData
    ? path.join(
        localAppDataDir,
        "agy-family-control",
        "audit",
        "outbound-audit.jsonl",
      )
    : coreDirs.auditFilePath;
  return {
    pluginDataDir: coreDirs.pluginDataDir,
    localAppDataDir,
    auditFilePath,
  };
}

const SYNC_READ_WAIT_BUF = new Int32Array(new SharedArrayBuffer(4));

function readRawJsonObject(filePath: string): Record<string, unknown> | null {
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const parsed = JSON.parse(
        withWindowsFsRetrySync(() => fs.readFileSync(filePath, "utf8")),
      );
      return parsed && typeof parsed === "object" && !Array.isArray(parsed)
        ? (parsed as Record<string, unknown>)
        : null;
    } catch {
      if (attempt < 2) {
        try {
          Atomics.wait(SYNC_READ_WAIT_BUF, 0, 0, 4);
        } catch {
          // Ignore if Atomics.wait is restricted
        }
      }
    }
  }
  return null;
}

function readPersistedLocaleFallback(pluginDataDir: string): UiLocale | null {
  for (const filename of ["config.json", "quota-state.json", "ui-locale.json"]) {
    const raw = readRawJsonObject(path.join(pluginDataDir, filename));
    if (!raw) continue;
    if (typeof raw.locale === "string" && raw.locale.trim().length > 0) {
      return normalizeUiLocale(raw.locale);
    }
  }
  return null;
}

export function resolveEffectiveLocale(params: {
  pluginDataDir: string;
  snapshot?: QuotaStateSnapshot | null;
  config?: LocalConfig | null;
  explicitLocale?: UiLocale;
}): UiLocale {
  if (params.explicitLocale) {
    return normalizeUiLocale(params.explicitLocale);
  }
  if (params.snapshot?.locale) {
    return normalizeUiLocale(params.snapshot.locale);
  }
  if (params.config?.locale) {
    return normalizeUiLocale(params.config.locale);
  }
  return readPersistedLocaleFallback(params.pluginDataDir) ?? DEFAULT_UI_LOCALE;
}

export interface ExtendedUiPrefs {
  composerCoexistCompact: boolean;
  sidebarAccountSwitcherEnabled: boolean;
  themeOverride: UiThemeOverride;
  lifecyclePrefs: LocalLifecycleReminderPrefs;
}

function sanitizeIsoDateOrNull(val: unknown): string | null {
  if (typeof val !== "string") return null;
  const trimmed = val.trim();
  return /^\d{4}-\d{2}-\d{2}$/.test(trimmed) ? trimmed : null;
}

function sanitizeLifecyclePrefs(raw: unknown): LocalLifecycleReminderPrefs {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { ...DEFAULT_LIFECYCLE_PREFS };
  }
  const obj = raw as Record<string, unknown>;
  const amountNum = Number(obj.costShareAmount);
  const costShareAmount =
    obj.costShareAmount !== null &&
    obj.costShareAmount !== undefined &&
    Number.isFinite(amountNum) &&
    amountNum >= 0 &&
    amountNum <= 100_000
      ? Math.round(amountNum * 100) / 100
      : null;
  const currencyRaw =
    typeof obj.currency === "string" ? obj.currency.trim().toUpperCase().slice(0, 8) : "CNY";
  return {
    joinDateIso: sanitizeIsoDateOrNull(obj.joinDateIso),
    paidThroughIso: sanitizeIsoDateOrNull(obj.paidThroughIso),
    costShareAmount,
    currency: currencyRaw || "CNY",
  };
}

export function readExtendedUiPrefs(pluginDataDir: string): ExtendedUiPrefs {
  let composerCoexistCompact: boolean | undefined;
  let sidebarAccountSwitcherEnabled: boolean | undefined;
  let themeOverride: UiThemeOverride = "auto";
  let lifecyclePrefs: LocalLifecycleReminderPrefs = { ...DEFAULT_LIFECYCLE_PREFS };

  for (const filename of ["quota-state.json", "config.json", EXTENDED_UI_PREFS_FILE]) {
    const raw = readRawJsonObject(path.join(pluginDataDir, filename));
    if (!raw) continue;
    if (
      composerCoexistCompact === undefined &&
      typeof raw.composerCoexistCompact === "boolean"
    ) {
      composerCoexistCompact = raw.composerCoexistCompact;
    }
    if (
      sidebarAccountSwitcherEnabled === undefined &&
      typeof raw.sidebarAccountSwitcherEnabled === "boolean"
    ) {
      sidebarAccountSwitcherEnabled = raw.sidebarAccountSwitcherEnabled;
    }
    if (
      raw.themeOverride === "auto" ||
      raw.themeOverride === "dark" ||
      raw.themeOverride === "light"
    ) {
      themeOverride = raw.themeOverride;
    }
    if (raw.lifecyclePrefs && typeof raw.lifecyclePrefs === "object") {
      lifecyclePrefs = sanitizeLifecyclePrefs(raw.lifecyclePrefs);
    }
  }
  return {
    composerCoexistCompact: composerCoexistCompact ?? true,
    sidebarAccountSwitcherEnabled: sidebarAccountSwitcherEnabled ?? true,
    themeOverride,
    lifecyclePrefs,
  };
}

export function persistExtendedUiPrefs(
  pluginDataDir: string,
  patch: Partial<Omit<ExtendedUiPrefs, "lifecyclePrefs">> & {
    lifecyclePrefs?: Partial<LocalLifecycleReminderPrefs>;
  },
): ExtendedUiPrefs {
  const prev = readExtendedUiPrefs(pluginDataDir);
  const next: ExtendedUiPrefs = {
    composerCoexistCompact:
      typeof patch.composerCoexistCompact === "boolean"
        ? patch.composerCoexistCompact
        : prev.composerCoexistCompact,
    sidebarAccountSwitcherEnabled:
      typeof patch.sidebarAccountSwitcherEnabled === "boolean"
        ? patch.sidebarAccountSwitcherEnabled
        : prev.sidebarAccountSwitcherEnabled,
    themeOverride:
      patch.themeOverride === "auto" ||
      patch.themeOverride === "dark" ||
      patch.themeOverride === "light"
        ? patch.themeOverride
        : prev.themeOverride,
    lifecyclePrefs: patch.lifecyclePrefs
      ? sanitizeLifecyclePrefs({ ...prev.lifecyclePrefs, ...patch.lifecyclePrefs })
      : prev.lifecyclePrefs,
  };
  if (
    patch.composerCoexistCompact === undefined &&
    patch.sidebarAccountSwitcherEnabled === undefined &&
    patch.themeOverride === undefined &&
    patch.lifecyclePrefs === undefined
  ) {
    return next;
  }

  ensureDirSync(pluginDataDir);
  atomicWriteFileSync(
    path.join(pluginDataDir, EXTENDED_UI_PREFS_FILE),
    JSON.stringify(next, null, 2),
  );
  return next;
}

/**
 * Fix `B-22`: Preserves Paid AI Prompt Credits (`availablePromptCredits`, `monthlyPromptCredits`)
 * while strictly keeping Flow Credits stripped/null (`availableFlowCredits: null`, `monthlyFlowCredits: null`).
 */
export function sanitizeAiCredits(
  credits: AiCreditsSnapshot | null | undefined,
): AiCreditsSnapshot | null {
  if (!credits) {
    return null;
  }
  return {
    userTierId: credits.userTierId ?? null,
    userTierName: credits.userTierName ?? null,
    availablePromptCredits:
      typeof credits.availablePromptCredits === "number" &&
      Number.isFinite(credits.availablePromptCredits)
        ? credits.availablePromptCredits
        : null,
    monthlyPromptCredits:
      typeof credits.monthlyPromptCredits === "number" &&
      Number.isFinite(credits.monthlyPromptCredits)
        ? credits.monthlyPromptCredits
        : null,
    availableFlowCredits: null,
    monthlyFlowCredits: null,
  };
}

function sanitizeAccountSlot(raw: unknown): LocalAccountQuotaSlot | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return null;
  }
  const obj = raw as Record<string, unknown>;
  const bucketId = typeof obj.bucketId === "string" ? obj.bucketId.trim() : "";
  if (!bucketId || bucketId.toLowerCase().includes("flow")) {
    return null;
  }
  const winRaw = obj.window;
  const window: "5h" | "weekly" | "other" =
    winRaw === "5h" || winRaw === "weekly" || winRaw === "other"
      ? winRaw
      : bucketId.endsWith("-5h")
        ? "5h"
        : bucketId.includes("weekly") || bucketId.endsWith("-7d")
          ? "weekly"
          : "other";
  const remNum = Number(obj.remainingPpm);
  const remainingPpm = Number.isFinite(remNum)
    ? Math.max(0, Math.min(PPM_SCALE, Math.round(remNum)))
    : PPM_SCALE;
  const resetAtMs =
    typeof obj.resetAtMs === "number" && Number.isFinite(obj.resetAtMs)
      ? Math.max(0, Math.round(obj.resetAtMs))
      : null;
  return { bucketId, window, remainingPpm, resetAtMs };
}

const SAFE_UI_AVATAR_DATA_URL_RE =
  /^data:image\/(?:jpeg|jpg|png|webp|gif);base64,[A-Za-z0-9+/=]+$/i;
const MAX_UI_AVATAR_DATA_URL_CHARS = 49_152;

function sanitizeAccountProfile(raw: unknown): LocalAccountProfile | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return null;
  }
  const obj = raw as Record<string, unknown>;
  const profileKey =
    typeof obj.profileKey === "string" ? obj.profileKey.trim() : "";
  if (!PROFILE_KEY_RE.test(profileKey)) {
    return null;
  }
  const bucketsRaw = Array.isArray(obj.buckets) ? obj.buckets : [];
  const buckets: LocalAccountQuotaSlot[] = [];
  for (const item of bucketsRaw) {
    const slot = sanitizeAccountSlot(item);
    if (slot) buckets.push(slot);
  }
  const rawAvatar =
    typeof obj.avatarDataUrl === "string" ? obj.avatarDataUrl.trim() : "";
  const avatarDataUrl =
    rawAvatar &&
    rawAvatar.length <= MAX_UI_AVATAR_DATA_URL_CHARS &&
    SAFE_UI_AVATAR_DATA_URL_RE.test(rawAvatar)
      ? rawAvatar
      : "";
  return {
    profileKey,
    displayName:
      typeof obj.displayName === "string" ? obj.displayName.slice(0, 120) : "",
    email: typeof obj.email === "string" ? obj.email.slice(0, 200) : "",
    planTier:
      typeof obj.planTier === "string" ? obj.planTier.slice(0, 64) : "",
    alias: typeof obj.alias === "string" ? obj.alias.trim().slice(0, 32) : "",
    ...(avatarDataUrl ? { avatarDataUrl } : {}),
    ...(typeof obj.hasCredential === "boolean"
      ? { hasCredential: obj.hasCredential }
      : {}),
    isFamilyAccount: Boolean(obj.isFamilyAccount),
    mode: typeof obj.mode === "string" ? obj.mode.slice(0, 48) : "local_only",
    needsRelogin: Boolean(obj.needsRelogin),
    syncedAtMs:
      typeof obj.syncedAtMs === "number" && Number.isFinite(obj.syncedAtMs)
        ? Math.max(0, Math.round(obj.syncedAtMs))
        : 0,
    buckets,
  };
}

/**
 * Safely parses strictly local-only `${PLUGIN_DATA}/account-profiles.json`.
 * Never reads or returns OAuth tokens, cookies, or Flow buckets.
 */
export function readLocalAccountProfilesSafe(
  pluginDataDir: string,
): LocalAccountProfilesStore | null {
  const filePath = path.join(pluginDataDir, ACCOUNT_PROFILES_FILE);
  const raw = readRawJsonObject(filePath);
  if (!raw || !Array.isArray(raw.profiles)) {
    return null;
  }
  const profiles: LocalAccountProfile[] = [];
  for (const entry of raw.profiles.slice(0, 16)) {
    const clean = sanitizeAccountProfile(entry);
    if (clean) profiles.push(clean);
  }
  const activeProfileKey =
    typeof raw.activeProfileKey === "string" &&
    PROFILE_KEY_RE.test(raw.activeProfileKey.trim())
      ? raw.activeProfileKey.trim()
      : null;
  const updatedAtMs =
    typeof raw.updatedAtMs === "number" && Number.isFinite(raw.updatedAtMs)
      ? Math.max(0, Math.round(raw.updatedAtMs))
      : 0;
  return {
    version: 1,
    activeProfileKey,
    updatedAtMs,
    profiles,
  };
}

export function setLocalAccountAliasSafe(
  pluginDataDir: string,
  profileKey: string,
  alias: string,
): LocalAccountProfilesStore {
  const cleanKey = profileKey.trim();
  if (!PROFILE_KEY_RE.test(cleanKey)) {
    throw new Error("Invalid local account profile key.");
  }
  const store = readLocalAccountProfilesSafe(pluginDataDir);
  if (!store) {
    throw new Error("No local cached account profiles found.");
  }
  const cleanAlias = alias.trim().slice(0, 32);
  let matched = false;
  const nextProfiles = store.profiles.map((profile) => {
    if (profile.profileKey !== cleanKey) {
      return profile;
    }
    matched = true;
    return { ...profile, alias: cleanAlias };
  });
  if (!matched) {
    throw new Error("Account profile not found in local cache.");
  }
  const updated: LocalAccountProfilesStore = {
    version: 1,
    activeProfileKey: store.activeProfileKey,
    updatedAtMs: Date.now(),
    profiles: nextProfiles,
  };
  ensureDirSync(pluginDataDir);
  atomicWriteFileSync(
    path.join(pluginDataDir, ACCOUNT_PROFILES_FILE),
    JSON.stringify(updated, null, 2),
  );
  return updated;
}

export function removeLocalAccountProfileSafe(
  pluginDataDir: string,
  profileKey: string,
): LocalAccountProfilesStore {
  const cleanKey = profileKey.trim().toLowerCase();
  if (!PROFILE_KEY_RE.test(cleanKey)) {
    throw new Error("Invalid local account profile key.");
  }
  const filePath = path.join(pluginDataDir, ACCOUNT_PROFILES_FILE);
  return removeLocalAccountProfile(filePath, cleanKey, { force: false });
}

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "EPERM";
  }
}

export interface LiveHudBridgeStatusProvider {
  isAttached?: () => boolean;
  getAttachedTargetCount?: () => number;
  getAttachedCount?: () => number;
}

/**
 * Reads live Sidecar heartbeat (`sidecar-heartbeat.json` + legacy `sidecar-status.json` / `hud-status.json`)
 * and merges optional live in-process HUD bridge status cleanly (`U02`, `U23`).
 */
export function readSidecarHudStatus(
  pluginDataDir: string,
  opts?: {
    liveHudBridge?: LiveHudBridgeStatusProvider | null;
    realtimeWsConnected?: boolean;
    nowMs?: number;
  },
): UiSidecarHudStatusView {
  const nowMs = opts?.nowMs ?? Date.now();
  const hb = readRawJsonObject(path.join(pluginDataDir, "sidecar-heartbeat.json"));
  const legacySidecar = readRawJsonObject(path.join(pluginDataDir, "sidecar-status.json"));
  const legacyHud = readRawJsonObject(path.join(pluginDataDir, "hud-status.json"));

  const pid =
    typeof hb?.pid === "number"
      ? hb.pid
      : typeof legacySidecar?.pid === "number"
        ? legacySidecar.pid
        : 0;
  const heartbeatMs =
    typeof hb?.heartbeatMs === "number"
      ? hb.heartbeatMs
      : typeof hb?.heartbeatAtMs === "number"
        ? hb.heartbeatAtMs
        : typeof legacySidecar?.heartbeatAtMs === "number"
          ? legacySidecar.heartbeatAtMs
          : typeof legacySidecar?.updatedAtMs === "number"
            ? legacySidecar.updatedAtMs
            : null;
  const freshHb = heartbeatMs !== null && nowMs - heartbeatMs <= 90_000;
  const sidecarAlive = (pid > 0 && isPidAlive(pid)) || freshHb;
  const sidecarVersion =
    typeof hb?.version === "string"
      ? hb.version
      : typeof legacySidecar?.version === "string"
        ? legacySidecar.version
        : null;

  const liveAttached = Boolean(opts?.liveHudBridge?.isAttached?.());
  const liveTargets = Number(
    opts?.liveHudBridge?.getAttachedTargetCount?.() ??
      opts?.liveHudBridge?.getAttachedCount?.() ??
      (liveAttached ? 1 : 0),
  );

  const fileHudAttached = Boolean(
    hb?.hudAttached ??
      legacyHud?.attached ??
      legacyHud?.passiveCdpAttached ??
      legacySidecar?.passiveCdpAttached ??
      legacySidecar?.cdpAttached ??
      false,
  );
  const fileTargets =
    typeof hb?.activeTargets === "number"
      ? hb.activeTargets
      : fileHudAttached
        ? 1
        : 0;

  return {
    sidecarAlive,
    sidecarVersion,
    sidecarHeartbeatMs: heartbeatMs,
    hudAttached: liveAttached || fileHudAttached,
    activeTargets: Math.max(liveTargets, fileTargets),
    realtimeWsConnected: Boolean(
      opts?.realtimeWsConnected || legacySidecar?.wsConnected,
    ),
  };
}

/**
 * Local-only incremental 429 & Safety Classifier log enum reader (zero log lines or paths exported).
 */
export function readLocalSafetyStats(
  pluginDataDir: string,
  opts?: { userHomeDir?: string; appDataDir?: string; localAppDataDir?: string },
): UiSafetyCountersView {
  const cursorPath = path.join(pluginDataDir, SAFETY_CURSOR_FILE);
  let prevState: SafetyLogCursorState | null = null;
  const raw = readRawJsonObject(cursorPath);
  if (raw && raw.version === 1 && raw.totals && typeof raw.totals === "object") {
    prevState = raw as unknown as SafetyLogCursorState;
  }
  try {
    const summary = parseSafetyClassifierLogs({
      state: prevState ?? createEmptySafetyLogCursorState(),
      userHomeDir: opts?.userHomeDir,
      appDataDir: opts?.appDataDir,
      localAppDataDir: opts?.localAppDataDir,
    });
    if (summary.scannedBytes > 0) {
      ensureDirSync(pluginDataDir);
      atomicWriteFileSync(cursorPath, JSON.stringify(summary.nextState, null, 2));
    }
    return {
      total429Count: summary.total429Count,
      sirFlashLiteCount: summary.sirFlashLiteCount,
      severeInternalRisksAgyCount: summary.severeInternalRisksAgyCount,
      toolSafetyTriggeredCount: summary.toolSafetyTriggeredCount,
      rateLimitedClassifierCount: summary.rateLimitedClassifierCount,
      lastEventAtMs: summary.lastEventAtMs,
    };
  } catch {
    const totals = prevState?.totals;
    return {
      total429Count: totals?.total429Count ?? 0,
      sirFlashLiteCount: totals?.sirFlashLiteCount ?? 0,
      severeInternalRisksAgyCount: totals?.severeInternalRisksAgyCount ?? 0,
      toolSafetyTriggeredCount: totals?.toolSafetyTriggeredCount ?? 0,
      rateLimitedClassifierCount: totals?.rateLimitedClassifierCount ?? 0,
      lastEventAtMs: prevState?.lastEventAtMs ?? null,
    };
  }
}

export function computeLocalCacheSavings(
  localTelemetry: LocalSessionTelemetrySnapshot | null,
  cnyRate: number = DEFAULT_USD_TO_CNY_RATE,
): UiCacheSavingsView | null {
  if (!localTelemetry) return null;
  let totalCacheReadTokens = 0;
  const records: Array<{ model: string; cacheReadTokens: number }> = [];

  if (localTelemetry.byConversation && Object.keys(localTelemetry.byConversation).length > 0) {
    for (const conv of Object.values(localTelemetry.byConversation)) {
      const cr = conv.contextWindow?.cacheReuseTokens ?? 0;
      if (cr > 0) {
        totalCacheReadTokens += cr;
        records.push({ model: conv.actualModel || "claude-sonnet-4-5", cacheReadTokens: cr });
      }
    }
  } else if (localTelemetry.contextWindow?.cacheReuseTokens) {
    totalCacheReadTokens = localTelemetry.contextWindow.cacheReuseTokens;
    records.push({
      model: localTelemetry.actualModel || "claude-sonnet-4-5",
      cacheReadTokens: totalCacheReadTokens,
    });
  }

  if (records.length === 0) {
    return null;
  }
  const usd = estimateCacheSavingsUsd(records);
  const formatted = formatUsdAndCny(usd, cnyRate);
  return {
    usd: formatted.usd,
    cny: formatted.cny,
    cnyRate: formatted.cnyRate,
    usdText: formatted.usdText,
    cnyText: formatted.cnyText,
    combined: formatted.combined,
    cacheReadTokens: totalCacheReadTokens,
  };
}

export function buildSoftDiplomacyTemplates(params: {
  snapshot: QuotaStateSnapshot;
  locale: UiLocale;
  lifecyclePrefs: LocalLifecycleReminderPrefs;
  nowMs: number;
}): UiSoftDiplomacyItem[] {
  const { snapshot, locale, lifecyclePrefs, nowMs } = params;
  const binding =
    snapshot.buckets.find((b) => b.bucketId === snapshot.bindingBucketId) ??
    snapshot.buckets.find((b) => !b.bucketId.toLowerCase().includes("flow")) ??
    null;
  const bucketLabel = binding
    ? formatBucketLabel(binding.bucketId, locale, true)
    : locale === "zh-CN"
      ? "共享配额池"
      : "Shared Pool";
  const remainingPct = binding ? Math.round(binding.remainingPpm / 10_000) : undefined;
  const resetSummary = binding
    ? formatCountdownShortLocalized(binding.resetAtMs, nowMs, locale)
    : undefined;

  let daysUntilDue = 3;
  if (lifecyclePrefs.paidThroughIso) {
    const dueMs = Date.parse(`${lifecyclePrefs.paidThroughIso}T00:00:00.000Z`);
    if (Number.isFinite(dueMs)) {
      daysUntilDue = Math.max(0, Math.round((dueMs - nowMs) / 86_400_000));
    }
  }

  const scenarios = [
    {
      id: "concurrency_handover",
      notice: buildSoftDiplomacyNotice({
        scenario: "concurrency_handover",
        locale,
        bucketLabel,
        graceSeconds: 180,
      }),
    },
    {
      id: "pool_threshold_group_broadcast",
      notice: buildSoftDiplomacyNotice({
        scenario: "pool_threshold_group_broadcast",
        locale,
        bucketLabel,
        remainingPct,
        resetSummary,
      }),
    },
    {
      id: "personal_budget_nudge",
      notice: buildSoftDiplomacyNotice({
        scenario: "personal_budget_nudge",
        locale,
        bucketLabel,
        remainingPct,
        resetSummary,
      }),
    },
    {
      id: "renewal_reminder",
      notice: buildSoftDiplomacyNotice({
        scenario: "renewal_reminder",
        locale,
        dueDate: lifecyclePrefs.paidThroughIso ?? undefined,
        daysRemaining: daysUntilDue,
      }),
    },
  ];

  return scenarios.map((item) => ({
    id: item.id,
    channelScope: item.notice.channelScope,
    title: item.notice.title,
    body: item.notice.body,
  }));
}

export function createDefaultQuotaSnapshot(
  config: LocalConfig,
  nowMs: number = Date.now(),
  locale: UiLocale = DEFAULT_UI_LOCALE,
): QuotaStateSnapshot {
  return QuotaStateSnapshotSchema.parse({
    schemaVersion: 2,
    locale,
    updatedAtMs: nowMs,
    quotaUpdatedAtMs: nowMs,
    grantsUpdatedAtMs: null,
    lsVersion: null,
    mode:
      config.familyId && config.hubApiBaseUrl ? "signed_out" : "local_only",
    activeAccountBlindId: null,
    confirmedAccountFingerprint: null,
    pendingSwitch: false,
    storageUnverified: false,
    reportingPaused: config.reportingPaused,
    inFlightReservedPpm: 0,
    promptCreditsUnexpectedDrop: false,
    previousAvailablePromptCredits: null,
    zeroCreditBurnEnabled: config.zeroCreditBurnEnabled,
    economyAutopilotEnabled: false,
    economyAutoActivateBelowPpm: config.economyAutoActivateBelowPpm,
    economyTargetModel: config.economyTargetModel,
    swarmPreflightMinRemainingPpm: config.swarmPreflightMinRemainingPpm,
    softWarn80Ppm: config.softWarn80Ppm,
    sprintWarn95Ppm: config.sprintWarn95Ppm,
    hardBlock100Ppm: config.hardBlock100Ppm,
    runawayLoopHardCapPpm: config.runawayLoopHardCapPpm,
    ...(config.quietHours ? { quietHours: config.quietHours } : {}),
    composerHudEnabled: config.composerHudEnabled,
    composerCoexistCompact: config.composerCoexistCompact,
    composerLocalStatsEnabled: config.composerLocalStatsEnabled,
    sidebarAccountSwitcherEnabled: config.sidebarAccountSwitcherEnabled,
    votePopupEnabled: config.votePopupEnabled,
    credits: null,
    buckets: [],
    myBucketBudgets: [],
    peerActiveLeases: [],
    reconciliation: [],
    pendingGrants: [],
    slotQueue: [],
    unreadChatCount: 0,
    syncHealth: {
      lastSuccessAtMs: null,
      lastAttemptAtMs: null,
      lastErrorCode: null,
      pendingQueueCount: 0,
      consecutiveFailures: 0,
      clockOffsetMs: config.clockOffsetMs,
      proxyActive: Boolean(config.proxyUrl),
    },
    bindingBucketId: null,
    geminiFallbackHint: null,
    spikeAlert: null,
    swarmTreeRollups: [],
    configWarning: config.lastConfigSalvageWarning ?? null,
  });
}

export function loadOrCreateLocalConfig(pluginDataDir: string): LocalConfig {
  const configPath = path.join(pluginDataDir, "config.json");
  if (fs.existsSync(configPath)) {
    const raw = readRawJsonObject(configPath);
    if (raw) {
      const normalized = {
        ...raw,
        locale: normalizeUiLocale(raw.locale ?? DEFAULT_UI_LOCALE),
      };
      const parsed = LocalConfigSchema.safeParse(normalized);
      if (parsed.success) {
        return parsed.data;
      }
    }
  }
  const fresh = LocalConfigSchema.parse({
    schemaVersion: 2,
    locale: DEFAULT_UI_LOCALE,
    deviceId: randomUUID(),
  });
  ensureDirSync(pluginDataDir);
  atomicWriteFileSync(configPath, JSON.stringify(fresh, null, 2));
  return fresh;
}

export function saveLocalConfig(
  pluginDataDir: string,
  config: LocalConfig,
  locale?: UiLocale,
): LocalConfig {
  const effectiveLocale = normalizeUiLocale(locale ?? config.locale ?? DEFAULT_UI_LOCALE);
  const validated = LocalConfigSchema.parse({
    ...config,
    locale: effectiveLocale,
  });
  const configPath = path.join(pluginDataDir, "config.json");
  ensureDirSync(pluginDataDir);
  atomicWriteFileSync(configPath, JSON.stringify(validated, null, 2));
  return validated;
}

// ============================================================================
// Strictly Typed Production CoreRuntimeAdapter (ZERO `as unknown` casts!)
// ============================================================================

export class CoreRuntimeAdapter implements RuntimeAdapter {
  public readonly inner: FamilyControlRuntime;
  public readonly pluginDataDir: string;
  public readonly auditFilePath: string;

  constructor(inner: FamilyControlRuntime) {
    this.inner = inner;
    this.pluginDataDir = inner.pluginDataDir;
    this.auditFilePath = inner.auditFilePath;
  }

  public getSnapshot(): Promise<QuotaStateSnapshot> {
    return this.inner.getSnapshot();
  }

  public refreshNow(opts?: {
    identityOnly?: boolean;
    dryRunSync?: boolean;
    leaseAction?: RuntimeLeaseActionInput;
  }): Promise<QuotaStateSnapshot> {
    return this.inner.refreshNow({
      identityOnly: opts?.identityOnly,
      dryRunSync: opts?.dryRunSync,
      leaseAction: opts?.leaseAction,
    });
  }

  public async updateLocalPolicy(
    patch: LocalPolicyPatch,
  ): Promise<QuotaStateSnapshot> {
    if (patch.themeOverride !== undefined || patch.lifecyclePrefs !== undefined) {
      persistExtendedUiPrefs(this.pluginDataDir, {
        themeOverride: patch.themeOverride,
        lifecyclePrefs: patch.lifecyclePrefs,
      });
    }
    return this.inner.updateLocalPolicy({
      locale: patch.locale,
      zeroCreditBurnEnabled: patch.zeroCreditBurnEnabled,
      longTaskGuardEnabled: patch.longTaskGuardEnabled,
      swarmPreflightMinRemainingPpm: patch.swarmPreflightMinRemainingPpm,
      autoDowngradeSwarmModel: false,
      fallbackModel: patch.fallbackModel,
      composerHudEnabled: patch.composerHudEnabled,
      composerCoexistCompact: patch.composerCoexistCompact,
      composerLocalStatsEnabled: patch.composerLocalStatsEnabled,
      sidebarAccountSwitcherEnabled: patch.sidebarAccountSwitcherEnabled,
      votePopupEnabled: patch.votePopupEnabled,
      quietHours: patch.quietHours,
      privacyBlurEnabled: patch.privacyBlurEnabled,
      cnyRate: patch.cnyRate,
    });
  }

  public enrollFamilyHub(
    input: EnrollFamilyHubInput,
  ): Promise<EnrollFamilyHubResult> {
    return this.inner.enrollFamilyHub({
      endpointUrl: input.endpointUrl,
      familyId: input.familyId,
      familyPasskey: input.familyPasskey,
      enrollmentCode: input.enrollmentCode,
      deviceLabel: input.deviceLabel,
      dashboardUrl: input.dashboardUrl,
    });
  }

  public checkSwitchSafety(opts?: {
    locale?: UiLocale;
    targetMode?: SwitchTargetMode;
    refreshHubLeases?: boolean;
  }): Promise<SwitchSafetyReport> {
    return this.inner.checkSwitchSafety({
      locale: opts?.locale,
      targetMode: opts?.targetMode,
      refreshHubLeases: opts?.refreshHubLeases,
    });
  }

  public requestQuotaOverride(
    input: RequestQuotaOverrideInput,
  ): Promise<RequestQuotaOverrideResult> {
    return this.inner.requestQuotaOverride({
      selfBoost: input.selfBoost,
      bucketId: input.bucketId,
      extraPpm: input.extraPpm,
      reason: input.reason,
    });
  }

  public readOutboundAuditLog(limit?: number): Promise<OutboundAuditLogReport> {
    return this.inner.readOutboundAuditLog(limit);
  }

  public selfEraseAndLeaveFamily(opts?: {
    forceLocalOnly?: boolean;
  }): Promise<SelfEraseResult> {
    return this.inner.selfEraseAndLeaveFamily(opts);
  }

  public getLocalSessionTelemetry(): LocalSessionTelemetrySnapshot | null {
    return this.inner.getLocalSessionTelemetry();
  }

  public listGrantsDecrypted(): Promise<DecryptedGrantItem[]> {
    return this.inner.listGrantsDecrypted();
  }

  public voteOnGrant(input: VoteGrantInput): Promise<VoteGrantResult> {
    return this.inner.voteOnGrant({
      grantId: input.grantId,
      vote: input.vote,
    });
  }

  public withdrawGrant(
    grantId: string,
  ): Promise<{ ok: boolean; grantId: string; status: string }> {
    return this.inner.withdrawGrant(grantId);
  }

  public getSlotQueue(): Promise<{
    slotQueue: SlotQueueItem[];
    serverTimeMs: number;
  }> {
    return this.inner.getSlotQueue();
  }

  public slotQueueAction(
    input: SlotQueueActionInput,
  ): Promise<SlotQueueActionResult> {
    return this.inner.slotQueueAction(input);
  }

  public getSwarmTreeRollups(limit?: number): SwarmTreeBillingSummary[] {
    return this.inner.getSwarmTreeRollups(limit);
  }

  public async getFamilyRoster(): Promise<FamilyRosterViewResult> {
    const config = loadOrCreateLocalConfig(this.pluginDataDir);
    const enrolled = Boolean(config.familyId && config.hubApiBaseUrl);
    const raw = await this.inner.getFamilyRoster();
    const readOnlyFamilies = (await this.inner.getReadOnlyFamilies()).map(family => ({
      ...family, members:family.members.map(m => ({...m,
        emailMasked: !m.emailMasked || m.emailMasked.includes("***") ? m.emailMasked : maskEmailPrefix3(m.emailMasked),
        ...(m.activeDeviceCount !== undefined ? { activeDeviceCount: m.activeDeviceCount } : {}),
        ...(m.latestClientVersion !== undefined ? { latestClientVersion: m.latestClientVersion } : {}),
        ...(m.issueOnOtherDevice !== undefined ? { issueOnOtherDevice: m.issueOnOtherDevice } : {}),
      })),
    }));
    if (!raw) {
      const snap = await this.getSnapshot();
      return {
        serverTimeMs: Date.now(),
        readOnlyFamilies,
        familyId: config.familyId ?? null,
        policyRevision: config.knownPolicyRevision ?? 0,
        enrolled,
        members: [],
        reconciliation: snap.reconciliation ?? [],
        unmonitoredAnalysis: snap.unmonitoredAnalysis ?? null,
        recentViolations: snap.recentViolations ?? [],
      };
    }
    return {
      serverTimeMs: raw.serverTimeMs,
      readOnlyFamilies,
      familyId: raw.familyId ?? config.familyId ?? null,
      policyRevision: raw.policyRevision ?? config.knownPolicyRevision ?? 0,
      enrolled,
      members: (raw.members ?? []).map((m) => ({
        ...m,
        emailMasked: m.emailMasked
          ? m.emailMasked.includes("***")
            ? m.emailMasked
            : maskEmailPrefix3(m.emailMasked)
          : "",
        ...(m.activeDeviceCount !== undefined ? { activeDeviceCount: m.activeDeviceCount } : {}),
        ...(m.latestClientVersion !== undefined ? { latestClientVersion: m.latestClientVersion } : {}),
        ...(m.issueOnOtherDevice !== undefined ? { issueOnOtherDevice: m.issueOnOtherDevice } : {}),
      })),
      reconciliation: raw.reconciliation ?? [],
      unmonitoredAnalysis: raw.unmonitoredAnalysis ?? null,
      recentViolations: raw.recentViolations ?? [],
    };
  }

  public listChatRoomsDecrypted(): Promise<ChatRoomsDecryptedResult> {
    return this.inner.listChatRoomsDecrypted();
  }

  public createChatRoomEncrypted(input: {
    roomName: string;
    memberAccountBlindIds: string[];
  }): Promise<{ ok: boolean; roomId: string }> {
    return this.inner.createChatRoomEncrypted(input);
  }

  public listChatMessagesDecrypted(
    roomId: string,
    keyVersion?: number,
    limit?: number,
  ): Promise<DecryptedChatMessageItem[]> {
    return this.inner.listChatMessagesDecrypted(roomId, keyVersion, limit);
  }

  public sendChatMessageEncrypted(input: {
    roomId: string;
    text: string;
    msgKind?: "text" | "quota_card" | "grant_ref";
    keyVersion?: number;
  }): Promise<{ ok: boolean; msgId: string }> {
    return this.inner.sendChatMessageEncrypted(input);
  }

  public issueWebHandoffLink(): Promise<WebHandoffLinkResult> {
    return this.inner.issueWebHandoffLink();
  }

  public clearRecoveredTamperState(): Promise<{
    cleared: boolean;
    stateTamperDetected: boolean;
  }> {
    return this.inner.clearRecoveredTamperState();
  }

  public isRealtimeWsConnected(): boolean {
    return this.inner.isRealtimeWsConnected;
  }

  public startIdentityWatcher(): void {
    this.inner.startIdentityWatcher({
      onIdentityChanged: next => {
        if (next.localFingerprint && next.mode !== "signed_out") {
          void this.inner.refreshNow().catch(() => {});
        }
      },
    });
  }

  public async reconcileRealtime(): Promise<void> {
    const state = await this.inner.getSnapshot();
    if (state.mode !== "authorized_family" || state.pendingSwitch || state.realtimeAvailable === false ||
        state.syncHealth?.authRevoked || !state.quotaUpdatedAtMs) {
      this.inner.stopRealtimeWs();
      return;
    }
    await this.inner.startRealtimeWs();
  }

  public stopIdentityWatcher(): void {
    this.inner.stopIdentityWatcher();
  }

  public close(): void {
    this.inner.stopIdentityWatcher();
    this.inner.close();
  }
}

/**
 * Instantiates a strictly typed `CoreRuntimeAdapter` backed by `@agy-family-control/core`'s
 * `FamilyControlRuntime` with `enableRealtimeWs: true` for long-lived MCP server hosts (`B-05`, `B-10`).
 */
export async function createDefaultRuntimeAdapter(
  opts?: RuntimeAdapterOptions,
): Promise<RuntimeAdapter> {
  const dirs = resolveRuntimeDirectories(opts);
  const coreRuntime = new FamilyControlRuntime({
    pluginDataDir: dirs.pluginDataDir,
    pluginRootDir: opts?.pluginRootDir,
    localAppDataDir: dirs.localAppDataDir,
    userHomeDir: opts?.userHomeDir,
    appDataDir: opts?.appDataDir,
    vaultProvider: opts?.vaultProvider,
    fetchImpl: opts?.fetchImpl,
    allowLocalhostHttp: opts?.allowLocalhostHttp,
    enableRealtimeWs: opts?.enableRealtimeWs ?? true,
  });
  return new CoreRuntimeAdapter(coreRuntime);
}

// ============================================================================
// Self-Contained Local Fallback Adapter (Isolated Unit Tests & Air-Gap)
// ============================================================================

export class FallbackLocalRuntimeAdapter implements RuntimeAdapter {
  public readonly pluginDataDir: string;
  public readonly pluginRootDir?: string;
  public readonly localAppDataDir: string;
  public readonly auditFilePath: string;
  private readonly vaultProvider: VaultProvider;
  private readonly fetchImpl?: typeof globalThis.fetch;
  private readonly allowLocalhostHttp: boolean;
  private localSlotQueue: SlotQueueItem[] = [];

  constructor(opts?: RuntimeAdapterOptions) {
    const dirs = resolveRuntimeDirectories(opts);
    this.pluginDataDir = dirs.pluginDataDir;
    this.pluginRootDir = opts?.pluginRootDir;
    this.localAppDataDir = dirs.localAppDataDir;
    this.auditFilePath = dirs.auditFilePath;
    this.vaultProvider = opts?.vaultProvider ?? getDefaultVaultProvider();
    this.fetchImpl = opts?.fetchImpl;
    this.allowLocalhostHttp = Boolean(opts?.allowLocalhostHttp);
  }

  private get quotaStatePath(): string {
    return path.join(this.pluginDataDir, "quota-state.json");
  }

  public async getSnapshot(): Promise<QuotaStateSnapshot> {
    const config = loadOrCreateLocalConfig(this.pluginDataDir);
    const currentLocale = resolveEffectiveLocale({
      pluginDataDir: this.pluginDataDir,
      config,
    });
    if (fs.existsSync(this.quotaStatePath)) {
      const raw = readRawJsonObject(this.quotaStatePath);
      if (raw) {
        const parsed = QuotaStateSnapshotSchema.safeParse({
          ...raw,
          locale: normalizeUiLocale(raw.locale ?? currentLocale),
        });
        if (parsed.success) {
          return parsed.data;
        }
      }
    }
    const initial = createDefaultQuotaSnapshot(config, Date.now(), currentLocale);
    ensureDirSync(this.pluginDataDir);
    atomicWriteFileSync(this.quotaStatePath, JSON.stringify(initial, null, 2));
    return initial;
  }

  public async refreshNow(opts?: {
    identityOnly?: boolean;
    dryRunSync?: boolean;
    leaseAction?: RuntimeLeaseActionInput;
  }): Promise<QuotaStateSnapshot> {
    const config = loadOrCreateLocalConfig(this.pluginDataDir);
    const prev = await this.getSnapshot();
    const locale = resolveEffectiveLocale({
      pluginDataDir: this.pluginDataDir,
      snapshot: prev,
      config,
    });
    const nowMs = Date.now();
    const extPrefs = readExtendedUiPrefs(this.pluginDataDir);

    let nextLeases = [...prev.peerActiveLeases].filter((l) => l.expiresAtMs > nowMs);
    if (opts?.leaseAction && opts.leaseAction.op !== "none") {
      if (opts.leaseAction.op === "release") {
        nextLeases = nextLeases.filter(
          (l) => !l.isOwnOtherDevice && l.leaseId !== opts.leaseAction?.leaseId,
        );
      } else if (
        opts.leaseAction.op === "acquire" ||
        opts.leaseAction.op === "renew"
      ) {
        const leaseId = opts.leaseAction.leaseId ?? randomUUID();
        const bucketId = opts.leaseAction.bucketId ?? "3p-5h";
        nextLeases = [
          ...nextLeases.filter((l) => l.leaseId !== leaseId),
          {
            leaseId,
            bucketId,
            workloadKind: opts.leaseAction.workloadKind ?? "heavy_swarm",
            estBurnPpmPerMin: opts.leaseAction.estBurnPpmPerMin ?? 4_000,
            expiresAtMs: nowMs + (opts.leaseAction.ttlMs ?? 180_000),
            e2eeHintBlob: null,
            isOwnOtherDevice: true,
          },
        ];
      }
    }

    const next = QuotaStateSnapshotSchema.parse({
      ...prev,
      locale,
      updatedAtMs: nowMs,
      quotaUpdatedAtMs: nowMs,
      reportingPaused: config.reportingPaused,
      zeroCreditBurnEnabled: config.zeroCreditBurnEnabled,
      economyAutopilotEnabled: false,
      economyAutoActivateBelowPpm: config.economyAutoActivateBelowPpm,
      economyTargetModel: config.economyTargetModel,
      swarmPreflightMinRemainingPpm: config.swarmPreflightMinRemainingPpm,
      ...(config.quietHours ? { quietHours: config.quietHours } : {}),
      composerHudEnabled: config.composerHudEnabled,
      composerCoexistCompact: extPrefs.composerCoexistCompact,
      composerLocalStatsEnabled: config.composerLocalStatsEnabled,
      sidebarAccountSwitcherEnabled: extPrefs.sidebarAccountSwitcherEnabled,
      votePopupEnabled: config.votePopupEnabled,
      peerActiveLeases: nextLeases,
      slotQueue: this.localSlotQueue,
    });
    atomicWriteFileSync(this.quotaStatePath, JSON.stringify(next, null, 2));

    if (opts?.dryRunSync) {
      const envelope = buildDryRunPulseEnvelope(next, config, nowMs);
      const baseUrl = config.hubApiBaseUrl || "https://agy-api.example.com";
      await auditedFetch({
        url: `${baseUrl.replace(/\/+$/, "")}/api/v1/sync/pulse`,
        method: "POST",
        payload: envelope,
        schema: SyncPulseRequestSchema,
        dryRun: true,
        auditFilePath: this.auditFilePath,
        allowLocalhostHttp: this.allowLocalhostHttp,
      });
    }

    return next;
  }

  public async updateLocalPolicy(
    patch: LocalPolicyPatch,
  ): Promise<QuotaStateSnapshot> {
    const currentConfig = loadOrCreateLocalConfig(this.pluginDataDir);
    const currentSnap = await this.getSnapshot();
    const nextLocale = resolveEffectiveLocale({
      pluginDataDir: this.pluginDataDir,
      snapshot: currentSnap,
      config: currentConfig,
      explicitLocale: patch.locale,
    });

    const nextPreflightPpm =
      patch.swarmPreflightMinRemainingPpm !== undefined
        ? Math.max(0, Math.min(PPM_SCALE, Math.round(patch.swarmPreflightMinRemainingPpm)))
        : patch.longTaskGuardEnabled === undefined
          ? currentConfig.swarmPreflightMinRemainingPpm
          : patch.longTaskGuardEnabled
            ? Math.max(
                200_000,
                currentConfig.swarmPreflightMinRemainingPpm || 200_000,
              )
            : 0;

    const extPrefs = persistExtendedUiPrefs(this.pluginDataDir, {
      composerCoexistCompact: patch.composerCoexistCompact,
      sidebarAccountSwitcherEnabled: patch.sidebarAccountSwitcherEnabled,
      themeOverride: patch.themeOverride,
      lifecyclePrefs: patch.lifecyclePrefs,
    });

    const updatedConfig = saveLocalConfig(
      this.pluginDataDir,
      {
        ...currentConfig,
        locale: nextLocale,
        zeroCreditBurnEnabled:
          patch.zeroCreditBurnEnabled ?? currentConfig.zeroCreditBurnEnabled,
        swarmPreflightMinRemainingPpm: nextPreflightPpm,
        economyAutopilotEnabled: false,
        economyTargetModel:
          patch.fallbackModel && patch.fallbackModel.trim().length > 0
            ? patch.fallbackModel.trim().slice(0, 128)
            : currentConfig.economyTargetModel,
        composerHudEnabled:
          patch.composerHudEnabled ?? currentConfig.composerHudEnabled,
        composerCoexistCompact: extPrefs.composerCoexistCompact,
        composerLocalStatsEnabled:
          patch.composerLocalStatsEnabled ?? currentConfig.composerLocalStatsEnabled,
        sidebarAccountSwitcherEnabled: extPrefs.sidebarAccountSwitcherEnabled,
        votePopupEnabled:
          patch.votePopupEnabled ?? currentConfig.votePopupEnabled,
        reportingPaused:
          currentConfig.familyId && currentConfig.hubApiBaseUrl
            ? false
            : Boolean(currentConfig.reportingPaused || currentSnap.reportingPaused),
        privacyBlurEnabled:
          patch.privacyBlurEnabled ?? currentConfig.privacyBlurEnabled,
        cnyRate: patch.cnyRate ?? currentConfig.cnyRate,
        ...(patch.quietHours !== undefined
          ? { quietHours: patch.quietHours }
          : currentConfig.quietHours
            ? { quietHours: currentConfig.quietHours }
            : {}),
      },
      nextLocale,
    );

    const updatedSnap = QuotaStateSnapshotSchema.parse({
      ...currentSnap,
      locale: nextLocale,
      updatedAtMs: Date.now(),
      reportingPaused: updatedConfig.reportingPaused,
      zeroCreditBurnEnabled: updatedConfig.zeroCreditBurnEnabled,
      swarmPreflightMinRemainingPpm: updatedConfig.swarmPreflightMinRemainingPpm,
      economyAutopilotEnabled: false,
      economyTargetModel: updatedConfig.economyTargetModel,
      ...(updatedConfig.quietHours ? { quietHours: updatedConfig.quietHours } : {}),
      composerHudEnabled: updatedConfig.composerHudEnabled,
      composerCoexistCompact: extPrefs.composerCoexistCompact,
      composerLocalStatsEnabled: updatedConfig.composerLocalStatsEnabled,
      sidebarAccountSwitcherEnabled: extPrefs.sidebarAccountSwitcherEnabled,
      votePopupEnabled: updatedConfig.votePopupEnabled,
    });
    atomicWriteFileSync(
      this.quotaStatePath,
      JSON.stringify(updatedSnap, null, 2),
    );
    return updatedSnap;
  }

  public async enrollFamilyHub(
    input: EnrollFamilyHubInput,
  ): Promise<EnrollFamilyHubResult> {
    const config = loadOrCreateLocalConfig(this.pluginDataDir);
    const snap = await this.getSnapshot();
    const locale = resolveEffectiveLocale({
      pluginDataDir: this.pluginDataDir,
      snapshot: snap,
      config,
    });
    const familyId = input.familyId.trim().toLowerCase();
    const endpointUrl = input.endpointUrl.trim().replace(/\/+$/, "");

    const derivedKeys = await deriveFamilyKeys(input.familyPasskey, familyId);
    const kp = await generateDeviceEd25519KeyPair();

    try {
      this.vaultProvider.saveFamilyVault(familyId, {
        kMasterRaw: derivedKeys.kMasterRaw,
        ed25519PrivateKeyPkcs8: kp.privateKeyPkcs8Bytes,
        createdAtMs: Date.now(),
      });

      let e2eeDeviceLabel: string | null = null;
      if (input.deviceLabel && input.deviceLabel.trim().length > 0) {
        e2eeDeviceLabel = await encryptE2eeBlob(
          derivedKeys.kE2ee,
          { label: input.deviceLabel.trim().slice(0, 64) },
          {
            familyId,
            recordType: "device_label",
            deviceId: config.deviceId,
          },
        );
      }

      const enrollPayload = DeviceEnrollRequestSchema.parse({
        enrollmentCode: input.enrollmentCode.trim(),
        deviceId: config.deviceId,
        publicKeySpkiB64: kp.publicKeySpkiB64,
        ...(e2eeDeviceLabel ? { e2eeDeviceLabel } : {}),
      });

      const res = await auditedFetch({
        url: `${endpointUrl}/api/v1/agent/enroll`,
        method: "POST",
        payload: enrollPayload,
        schema: DeviceEnrollRequestSchema,
        auditFilePath: this.auditFilePath,
        allowLocalhostHttp: this.allowLocalhostHttp,
        fetchImpl: this.fetchImpl,
      });

      if (!res.response || !res.response.ok) {
        this.vaultProvider.deleteFamilyVault(familyId);
        const code = res.response ? res.response.status : "NO_RESPONSE";
        throw new Error(`HTTP ${code}`);
      }

      saveLocalConfig(
        this.pluginDataDir,
        {
          ...config,
          familyId,
          hubApiBaseUrl: endpointUrl,
          dashboardBaseUrl: input.dashboardUrl?.trim() || config.dashboardBaseUrl,
        },
        locale,
      );

      const updatedSnap = QuotaStateSnapshotSchema.parse({
        ...snap,
        locale,
        updatedAtMs: Date.now(),
        mode: snap.mode === "local_only" || snap.mode === "signed_out"
          ? "authorized_family"
          : snap.mode,
      });
      atomicWriteFileSync(
        this.quotaStatePath,
        JSON.stringify(updatedSnap, null, 2),
      );

      return { deviceId: config.deviceId, enrolled: true };
    } finally {
      derivedKeys.zeroizeMasterKey();
      kp.zeroizePrivateKey();
    }
  }

  public async checkSwitchSafety(opts?: {
    locale?: UiLocale;
    targetMode?: SwitchTargetMode;
    refreshHubLeases?: boolean;
  }): Promise<SwitchSafetyReport> {
    const config = loadOrCreateLocalConfig(this.pluginDataDir);
    const snap = await this.getSnapshot();
    const locale = resolveEffectiveLocale({
      pluginDataDir: this.pluginDataDir,
      snapshot: snap,
      config,
      explicitLocale: opts?.locale,
    });
    const isZh = locale === "zh-CN";
    const targetMode: SwitchTargetMode = opts?.targetMode ?? "family";
    const nowMs = Date.now();

    const peerActiveLeases = snap.peerActiveLeases.filter(
      (lease) =>
        lease.expiresAtMs > nowMs &&
        !lease.isOwnOtherDevice &&
        (lease.workloadKind === "heavy_swarm" ||
          lease.workloadKind === "heavy_goal"),
    ).length;

    const steps: string[] = isZh
      ? [
          "1. Antigravity 支持在对话中途随时切换账号，无需等待或关闭当前对话。",
          "2. 点击 Antigravity 左下角官方账户菜单即可切换；切换后插件会自动实时隔离。",
          "3. 切入个人非家庭号后 0 秒进入静默直通（0 字节外发、0 配额归集）。",
        ]
      : [
          "1. Antigravity supports switching accounts mid-conversation without closing active chats.",
          "2. Use Antigravity's official Account menu anytime; live switch isolation applies automatically.",
          "3. Personal non-family accounts enter 0-second Personal Bypass (0 network bytes, 0 tracking).",
        ];

    return {
      status: "safe",
      safeToSwitch: true,
      tier1Ready: true,
      lsReachable: true,
      storageUnverified: Boolean(snap.storageUnverified),
      targetMode,
      activeLocalConversations: 0,
      activeChildConversations: 0,
      activePresenceLocks: 0,
      peerActiveLeases,
      blockers: [],
      recommendedTier: 1,
      steps,
    };
  }

  public async requestQuotaOverride(
    input: RequestQuotaOverrideInput,
  ): Promise<RequestQuotaOverrideResult> {
    if (input.selfBoost) return {requested:false, message:"需要连接家庭服务 / Connect to the family hub"};
    const config = loadOrCreateLocalConfig(this.pluginDataDir);
    const snap = await this.getSnapshot();
    const isZh =
      resolveEffectiveLocale({
        pluginDataDir: this.pluginDataDir,
        snapshot: snap,
        config,
      }) === "zh-CN";
    const grantId = randomUUID();
    const nowMs = Date.now();
    const targetBucket = snap.buckets.find((b) => b.bucketId === input.bucketId);
    const windowResetAtMs = targetBucket?.resetAtMs;
    if (!windowResetAtMs || windowResetAtMs <= nowMs) {
      return {requested:false, message:isZh ? "请先刷新配额，确认当前窗口的重置时间后再申请。" :
        "Refresh quota to confirm the current reset time before requesting a grant."};
    }

    if (!config.familyId || !config.hubApiBaseUrl) {
      return {
        requested: false,
        message: isZh
          ? "当前处于纯本地离线模式；请先绑定家庭零知识协同中心后再提交远程临时提额申请。"
          : "Currently in Air-Gapped Local Mode. Enroll in a Family E2EE Hub first to submit remote quota override requests.",
      };
    }

    const accountBlindId =
      snap.activeAccountBlindId ?? DEFAULT_PLACEHOLDER_BLIND_ID;
    const vaultSecrets = this.vaultProvider.loadFamilyVault(config.familyId);
    if (!vaultSecrets) {
      return {
        requested: false,
        message: isZh
          ? "未找到本机 Win32 DPAPI 家庭密钥保险箱记录，请重新绑定当前设备。"
          : "Local Win32 DPAPI family vault key not found. Please re-enroll this device.",
      };
    }

    const subkeys = await deriveSubkeysFromMasterKey(
      vaultSecrets.kMasterRaw,
      config.familyId,
    );
    const privKey = await importEd25519PrivateKeyFromPkcs8(
      vaultSecrets.ed25519PrivateKeyPkcs8,
    );

    try {
      let e2eeReasonBlob: string | null = null;
      if (input.reason && input.reason.trim().length > 0) {
        e2eeReasonBlob = await encryptE2eeBlob(
          subkeys.kE2ee,
          { reason: input.reason.trim().slice(0, 240) },
          {
            familyId: config.familyId,
            recordType: "grant_note",
            grantId,
            accountBlindId,
            windowResetAtMs,
          },
        );
      }

      const payload = QuotaOverrideRequestOutboundSchema.parse({
        grantId,
        familyId: config.familyId,
        accountBlindId,
        bucketId: input.bucketId,
        windowResetAtMs,
        requestedExtraPpm: input.extraPpm,
        e2eeReasonBlob,
      });
      const rawBody = JSON.stringify(payload);
      const pathAndQuery = "/api/v1/agent/grant-request";
      const signed = await signCanonicalRequest({
        privateKey: privKey,
        deviceId: config.deviceId,
        method: "POST",
        pathAndQuery,
        rawBody,
      });

      const res = await auditedFetch({
        url: `${config.hubApiBaseUrl.replace(/\/+$/, "")}${pathAndQuery}`,
        method: "POST",
        payload,
        schema: QuotaOverrideRequestOutboundSchema,
        headers: { ...signed.headers },
        auditFilePath: this.auditFilePath,
        allowLocalhostHttp: this.allowLocalhostHttp,
        fetchImpl: this.fetchImpl,
      });

      if (!res.response || !res.response.ok) {
        const statusStr = res.response ? String(res.response.status) : "offline";
        return {
          requested: false,
          grantId,
          message: isZh
            ? `提交临时提额申请失败（服务端返回 HTTP ${statusStr}）。`
            : `Hub returned HTTP ${statusStr} when submitting grant request.`,
        };
      }

      const pctStr = (input.extraPpm / 10_000).toFixed(0);
      const bucketLabel = formatBucketLabel(
        input.bucketId,
        isZh ? "zh-CN" : "en",
      );
      return {
        requested: true,
        grantId,
        message: isZh
          ? `已通过端到端加密提交「${bucketLabel}」本周期临时提额申请 (+${pctStr}%)，过半同意后即刻生效。`
          : `Submitted E2EE temporary override (+${pctStr}%) for ${bucketLabel}.`,
      };
    } finally {
      subkeys.zeroizeMasterKey();
    }
  }

  public async readOutboundAuditLog(
    limit: number = 25,
  ): Promise<OutboundAuditLogReport> {
    const entries = readRecentOutboundAuditEntries({
      auditFilePath: this.auditFilePath,
      limit,
    });
    let totalBytes = 0;
    const backupPath = `${this.auditFilePath.replace(/\.jsonl$/i, "")}.1.jsonl`;
    for (const candidate of [this.auditFilePath, backupPath]) {
      if (fs.existsSync(candidate)) {
        try {
          totalBytes += fs.statSync(candidate).size;
        } catch {
          // ignore transient stat error
        }
      }
    }
    return {
      entries,
      totalBytes,
      auditFilePath: this.auditFilePath,
    };
  }

  public async selfEraseAndLeaveFamily(opts?: {
    forceLocalOnly?: boolean;
  }): Promise<SelfEraseResult> {
    const config = loadOrCreateLocalConfig(this.pluginDataDir);
    const currentSnap = await this.getSnapshot();
    const locale = resolveEffectiveLocale({
      pluginDataDir: this.pluginDataDir,
      snapshot: currentSnap,
      config,
    });
    const hadRemoteHub = Boolean(config.familyId && config.hubApiBaseUrl);
    let remoteErased = false;
    let localVaultCleared = false;

    if (config.familyId) {
      const vaultSecrets = this.vaultProvider.loadFamilyVault(config.familyId);
      if (vaultSecrets && config.hubApiBaseUrl) {
        try {
          const privKey = await importEd25519PrivateKeyFromPkcs8(
            vaultSecrets.ed25519PrivateKeyPkcs8,
          );
          const pathAndQuery = "/api/v1/agent/self-erase";
          const signed = await signCanonicalRequest({
            privateKey: privKey,
            deviceId: config.deviceId,
            method: "DELETE",
            pathAndQuery,
            rawBody: "",
          });
          const res = await auditedFetch({
            url: `${config.hubApiBaseUrl.replace(/\/+$/, "")}${pathAndQuery}`,
            method: "DELETE",
            headers: { ...signed.headers },
            auditFilePath: this.auditFilePath,
            allowLocalhostHttp: this.allowLocalhostHttp,
            fetchImpl: this.fetchImpl,
          });
          remoteErased = Boolean(res.response && res.response.ok);
        } catch {
          remoteErased = false;
        }
      }
      if (hadRemoteHub && !remoteErased && opts?.forceLocalOnly !== true) {
        return {
          remoteErased: false,
          localVaultCleared: false,
          retainedLocalVaultForRetry: true,
        };
      }
      localVaultCleared = this.vaultProvider.deleteFamilyVault(config.familyId);
    }

    saveLocalConfig(
      this.pluginDataDir,
      {
        ...config,
        familyId: null,
        hubApiBaseUrl: null,
        dashboardBaseUrl: null,
      },
      locale,
    );

    const airGappedSnap = QuotaStateSnapshotSchema.parse({
      ...currentSnap,
      locale,
      updatedAtMs: Date.now(),
      mode: "local_only",
      activeAccountBlindId: null,
      confirmedAccountFingerprint: null,
      peerActiveLeases: [],
      slotQueue: [],
    });
    atomicWriteFileSync(
      this.quotaStatePath,
      JSON.stringify(airGappedSnap, null, 2),
    );

    return {
      remoteErased,
      localVaultCleared,
      retainedLocalVaultForRetry: false,
    };
  }

  public getLocalSessionTelemetry(): LocalSessionTelemetrySnapshot | null {
    return readLocalSessionTelemetry(this.pluginDataDir);
  }

  public async listGrantsDecrypted(): Promise<DecryptedGrantItem[]> {
    const snap = await this.getSnapshot();
    return (snap.pendingGrants ?? []).map((g) => ({
      ...g,
      reasonText: null,
      decryptedReason: null,
    }));
  }

  public async voteOnGrant(input: VoteGrantInput): Promise<VoteGrantResult> {
    return {
      ok: true,
      grantId: input.grantId,
      status: "pending",
      approveCount: input.vote === "approve" ? 1 : 0,
      rejectCount: input.vote === "reject" ? 1 : 0,
      requiredApprovals: 2,
      eligibleVoterCount: 2,
    };
  }

  public async withdrawGrant(
    grantId: string,
  ): Promise<{ ok: boolean; grantId: string; status: string }> {
    const snap = await this.getSnapshot();
    const nextGrants = (snap.pendingGrants ?? []).map((g) =>
      g.grantId === grantId ? { ...g, status: "withdrawn" as const } : g,
    );
    atomicWriteFileSync(
      this.quotaStatePath,
      JSON.stringify({ ...snap, pendingGrants: nextGrants }, null, 2),
    );
    return { ok: true, grantId, status: "withdrawn" };
  }

  public async getSlotQueue(): Promise<{
    slotQueue: SlotQueueItem[];
    serverTimeMs: number;
  }> {
    const nowMs = Date.now();
    this.localSlotQueue = this.localSlotQueue.filter(
      (s) => s.reservedUntilMs > nowMs && s.status !== "released",
    );
    return { slotQueue: [...this.localSlotQueue], serverTimeMs: nowMs };
  }

  public async slotQueueAction(
    input: SlotQueueActionInput,
  ): Promise<SlotQueueActionResult> {
    const nowMs = Date.now();
    const snap = await this.getSnapshot();
    const acct = snap.activeAccountBlindId ?? DEFAULT_PLACEHOLDER_BLIND_ID;
    if (input.op === "reserve") {
      const queueId = randomUUID();
      const durMs = Math.max(1, Math.min(480, input.durationMinutes ?? 30)) * 60_000;
      const item: SlotQueueItem = {
        queueId,
        accountBlindId: acct,
        bucketId: input.bucketId,
        workloadKind: input.workloadKind,
        status: "queued",
        reservedFromMs: nowMs,
        reservedUntilMs: nowMs + durMs,
        graceRequestedAtMs: null,
        isOwn: true,
      };
      this.localSlotQueue = [item, ...this.localSlotQueue];
      return {
        ok: true,
        queueId,
        slotQueue: [...this.localSlotQueue],
        serverTimeMs: nowMs,
      };
    }
    if (input.op === "release") {
      this.localSlotQueue = this.localSlotQueue.filter(
        (s) => !(s.bucketId === input.bucketId && s.isOwn),
      );
      return {
        ok: true,
        slotQueue: [...this.localSlotQueue],
        serverTimeMs: nowMs,
      };
    }
    // request_grace
    this.localSlotQueue = this.localSlotQueue.map((s) =>
      s.bucketId === input.bucketId ? { ...s, graceRequestedAtMs: nowMs } : s,
    );
    return {
      ok: true,
      slotQueue: [...this.localSlotQueue],
      serverTimeMs: nowMs,
    };
  }

  public getSwarmTreeRollups(_limit = 20): SwarmTreeBillingSummary[] {
    const raw = readRawJsonObject(this.quotaStatePath);
    if (raw && Array.isArray(raw.swarmTreeRollups)) {
      return raw.swarmTreeRollups as SwarmTreeBillingSummary[];
    }
    return [];
  }

  public async getFamilyRoster(): Promise<FamilyRosterViewResult> {
    const config = loadOrCreateLocalConfig(this.pluginDataDir);
    const snap = await this.getSnapshot();
    const enrolled = Boolean(config.familyId && config.hubApiBaseUrl);
    return {
      serverTimeMs: Date.now(),
      familyId: config.familyId ?? null,
      policyRevision: config.knownPolicyRevision ?? 0,
      enrolled,
      members: [],
      reconciliation: (snap.reconciliation ?? []).filter(
        (r) => !r.bucketId.toLowerCase().includes("flow"),
      ),
      unmonitoredAnalysis: snap.unmonitoredAnalysis ?? null,
      recentViolations: snap.recentViolations ?? [],
    };
  }

  public async listChatRoomsDecrypted(): Promise<ChatRoomsDecryptedResult> {
    return { rooms: [], familyMembers: [] };
  }

  public async createChatRoomEncrypted(_input: {
    roomName: string;
    memberAccountBlindIds: string[];
  }): Promise<{ ok: boolean; roomId: string }> {
    throw new Error("Enroll in a Family E2EE Hub first to create group chat rooms.");
  }

  public async listChatMessagesDecrypted(): Promise<DecryptedChatMessageItem[]> {
    return [];
  }

  public async sendChatMessageEncrypted(_input: {
    roomId: string;
    text: string;
    msgKind?: "text" | "quota_card" | "grant_ref";
    keyVersion?: number;
  }): Promise<{ ok: boolean; msgId: string }> {
    throw new Error("Enroll in a Family E2EE Hub first to send group chat messages.");
  }

  public async issueWebHandoffLink(): Promise<WebHandoffLinkResult> {
    const config = loadOrCreateLocalConfig(this.pluginDataDir);
    const base = (
      config.dashboardBaseUrl ||
      config.hubApiBaseUrl?.replace("://agy-api.", "://agy.") ||
      ""
    ).replace(/\/+$/, "");
    const url = base ? `${base}/` : "";
    return {
      url,
      dashboardUrl: url || null,
      handoffToken: "",
      expiresAtMs: Date.now() + 300_000,
    };
  }

  public async clearRecoveredTamperState(): Promise<{
    cleared: boolean;
    stateTamperDetected: boolean;
  }> {
    const config = loadOrCreateLocalConfig(this.pluginDataDir);
    const snap = await this.getSnapshot();
    const sealKey = readLocalSealKeySync(this.pluginDataDir);
    const buildCheck = this.pluginRootDir
      ? await verifyPluginIntegrity(this.pluginRootDir).catch(() => null)
      : null;

    const configOk =
      !config.sealMac ||
      (sealKey !== null &&
        verifyStateSealMac(
          sealKey,
          "config",
          extractConfigSecurityFields(config),
          config.sealMac,
        ));
    const snapOk =
      !snap.sealMac ||
      (sealKey !== null &&
        verifyStateSealMac(
          sealKey,
          "quota-state",
          extractQuotaStateSecurityFields(snap),
          snap.sealMac,
        ));
    const buildOk =
      !buildCheck ||
      (buildCheck.status !== "mismatch" && buildCheck.status !== "state_tampered");

    if (!configOk || !snapOk || !buildOk) {
      return { cleared: false, stateTamperDetected: true };
    }

    const hadTamper =
      readLocalTamperStateSync(this.pluginDataDir).stateTamperCount > 0 ||
      Boolean(snap.stateTamperDetected);
    clearRecoveredTamperStateFile(this.pluginDataDir);
    const nextSnap: QuotaStateSnapshot = {
      ...snap,
      ...(buildCheck
        ? {
            localIntegrityStatus: buildCheck.status,
            localIntegrityModifiedFiles: buildCheck.modifiedFiles,
          }
        : {}),
      stateTamperDetected: false,
    };
    const sealedNext: QuotaStateSnapshot = sealKey
      ? {
          ...nextSnap,
          sealMac: computeStateSealMac(
            sealKey,
            "quota-state",
            extractQuotaStateSecurityFields(nextSnap),
          ),
        }
      : nextSnap;
    atomicWriteFileSync(this.quotaStatePath, JSON.stringify(sealedNext, null, 2));
    return { cleared: hadTamper, stateTamperDetected: false };
  }

  public isRealtimeWsConnected(): boolean {
    return false;
  }
}

// ============================================================================
// Dry-Run Envelope & Sanitized View-Model Builders
// ============================================================================

export function buildDryRunPulseEnvelope(
  snapshot: QuotaStateSnapshot,
  config: LocalConfig,
  nowMs: number = Date.now(),
): SyncPulseRequest {
  const minuteMs = Math.floor(nowMs / 60_000) * 60_000;
  const envelope: SyncPulseRequest = SyncPulseRequestSchema.parse({
    schemaVersion: 2,
    familyId: config.familyId ?? DEFAULT_DRY_RUN_FAMILY_ID,
    activeAccountBlindId:
      snapshot.activeAccountBlindId ?? DEFAULT_PLACEHOLDER_BLIND_ID,
    knownPolicyRevision: config.knownPolicyRevision ?? 1,
    quotaSample: {
      sampledAtMinuteMs: minuteMs,
      buckets: snapshot.buckets
        .filter((b) => !b.bucketId.toLowerCase().includes("flow"))
        .slice(0, 32)
        .map((b) => ({
          bucketId: b.bucketId,
          remainingPpm: b.remainingPpm,
          resetAtMs: b.resetAtMs,
        })),
    },
    leaseAction: {
      op: "none",
    },
    eventsBatch: [],
    ...(config.reportingPaused ? { reportingPaused: true } : {}),
  });
  assertZeroForbiddenOutboundData(envelope, "$.dryRunPulse");
  return envelope;
}

export async function generateDryRunPreview(params: {
  runtime: RuntimeAdapter;
  pluginDataDir: string;
  auditFilePath: string;
}): Promise<NonNullable<UiAppViewState["dryRunPreview"]>> {
  const snapshot = await params.runtime.refreshNow({ dryRunSync: true });
  const config = loadOrCreateLocalConfig(params.pluginDataDir);
  const audit = await params.runtime.readOutboundAuditLog(10);

  const latestDryRun = audit.entries.find(
    (e) =>
      e.dryRun &&
      e.endpointPath === "/api/v1/sync/pulse" &&
      SyncPulseRequestSchema.safeParse(e.payload).success,
  );

  if (latestDryRun) {
    const parsed = SyncPulseRequestSchema.parse(latestDryRun.payload);
    return {
      generatedAtMs: latestDryRun.timestampMs,
      byteLength: latestDryRun.byteLength,
      endpointPath: latestDryRun.endpointPath,
      envelope: parsed,
    };
  }

  const nowMs = Date.now();
  const envelope = buildDryRunPulseEnvelope(snapshot, config, nowMs);
  const serialized = JSON.stringify(envelope);
  const byteLength = Buffer.byteLength(serialized, "utf8");
  const baseUrl = (config.hubApiBaseUrl || "https://agy-api.example.com").replace(
    /\/+$/,
    "",
  );
  recordOutboundAudit(
    {
      timestampMs: nowMs,
      method: "POST",
      url: `${baseUrl}/api/v1/sync/pulse`,
      endpointPath: "/api/v1/sync/pulse",
      byteLength,
      dryRun: true,
      statusCode: null,
      schemaValidated: true,
      payload: envelope,
    },
    { auditFilePath: params.auditFilePath },
  );

  return {
    generatedAtMs: nowMs,
    byteLength,
    endpointPath: "/api/v1/sync/pulse",
    envelope,
  };
}

function mapWeeklyPaceBadge(
  status: "untouched" | "early" | "steady" | "fast" | "surplus",
  willExhaustEarly: boolean,
): UiPaceBadge {
  if (status === "fast" || willExhaustEarly) {
    return "Overburn";
  }
  if (status === "surplus" || status === "untouched") {
    return "Ahead";
  }
  return "On Track";
}

function maskUuidShort(uuid: string | null): string | null {
  if (!uuid) {
    return null;
  }
  const clean = uuid.trim();
  if (clean.length < 12) {
    return clean;
  }
  return `${clean.slice(0, 8)}...${clean.slice(-4)}`;
}

export function verifyAuditEntriesZeroPii(
  entries: readonly OutboundAuditEntry[],
): { verified: boolean; checkedCount: number; violationDetail: string | null } {
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i]!;
    try {
      assertZeroForbiddenOutboundData(entry.payload, `$.entries[${i}].payload`);
    } catch (err) {
      return {
        verified: false,
        checkedCount: i + 1,
        violationDetail: err instanceof Error ? err.message : String(err),
      };
    }
  }
  return {
    verified: true,
    checkedCount: entries.length,
    violationDetail: null,
  };
}

export function computeWeeklyPaceAndMemberBars(params: {
  snapshot: QuotaStateSnapshot;
  locale: UiLocale;
  nowMs: number;
}): {
  nonFlowBuckets: QuotaStateSnapshot["buckets"];
  weeklyPace: UiWeeklyPaceView[];
  memberBars: UiBudgetFloorBarView[];
  activePeerLeases: QuotaStateSnapshot["peerActiveLeases"];
} {
  const { snapshot, locale, nowMs } = params;
  const nonFlowBuckets = snapshot.buckets.filter(
    (b) => !b.bucketId.toLowerCase().includes("flow"),
  );
  const weeklyBuckets = nonFlowBuckets.filter(
    (b) => b.window === "7d" || b.bucketId.includes("weekly"),
  );
  const weeklyPace: UiWeeklyPaceView[] = weeklyBuckets.map((b) => {
    const pace = weeklyPaceSummary({
      remainingPpm: b.remainingPpm,
      resetAtMs: b.resetAtMs,
      nowMs,
    });
    return {
      bucketId: b.bucketId,
      displayName: formatBucketLabel(b.bucketId, locale),
      badge: mapWeeklyPaceBadge(pace.status, pace.willExhaustEarly),
      rawStatus: pace.status,
      remainingPct: Number((pace.remainingFraction * 100).toFixed(1)),
      usedPct: Number((pace.usedFraction * 100).toFixed(1)),
      elapsedPct: Number((pace.elapsedFraction * 100).toFixed(1)),
      paceDeltaPct: Number((pace.paceDeltaFraction * 100).toFixed(1)),
      daysUntilReset: Number(pace.daysUntilReset.toFixed(2)),
      dailyBudgetPct: Number((pace.dailyBudgetFraction * 100).toFixed(1)),
      projectedDaysLeft:
        pace.projectedDaysLeft !== null
          ? Number(pace.projectedDaysLeft.toFixed(1))
          : null,
      willExhaustEarly: pace.willExhaustEarly,
    };
  });

  const memberBars: UiBudgetFloorBarView[] = snapshot.myBucketBudgets
    .filter((mb) => !mb.bucketId.toLowerCase().includes("flow"))
    .map((raw) => {
      const liveBucket = nonFlowBuckets.find((b) => b.bucketId === raw.bucketId);
      const effectiveNowMs = nowMs + (snapshot.syncHealth?.clockOffsetMs ?? 0);
      const mb = currentMemberBudget(raw, liveBucket, effectiveNowMs, snapshot, nowMs) ??
        {...raw, windowResetAtMs:0, myUsedPpm:0, approvedExtraPpm:0, poolOfficialRemainingPpm:null};
      const poolRem =
        mb.poolOfficialRemainingPpm ?? liveBucket?.remainingPpm ?? null;
      const used = poolRem === null ? 0 : Math.min(mb.myUsedPpm, 1_000_000 - poolRem);
      const eff = computeEffectiveMemberBudget({
        bucketId: mb.bucketId,
        windowResetAtMs: mb.windowResetAtMs,
        nowMs: effectiveNowMs,
        allocatedPpm: mb.allocatedPpm,
        burstMaxPpm: mb.burstMaxPpm,
        tailBurstMaxPpm: mb.tailBurstMaxPpm,
        tailPoolFloorPpm: mb.tailPoolFloorPpm,
        tailWindowMinutes: mb.tailWindowMinutes,
        tailReleaseActive: mb.tailReleaseActive,
        approvedExtraPpm: mb.approvedExtraPpm,
        myUsedPpm: used,
        poolOfficialRemainingPpm: poolRem,
        elasticFreezeFloorPpm: mb.elasticFreezeFloorPpm,
        serverElasticFrozen: mb.elasticFrozen,
      });
      return {
        bucketId: mb.bucketId,
        allocatedPct: Number((mb.allocatedPpm / 10_000).toFixed(1)),
        burstMaxPct: Number((eff.effectiveBurstPpm / 10_000).toFixed(1)),
        tailBurstMaxPct: Number((eff.effectiveTailBurstPpm / 10_000).toFixed(1)),
        elasticFreezeFloorPct: Number((eff.effectiveFreezeFloorPpm / 10_000).toFixed(1)),
        tailPoolFloorPct: Number((eff.tailPoolFloorPpm / 10_000).toFixed(1)),
        tailWindowMinutes: eff.tailWindowMinutes,
        tailReleaseActive: eff.tailReleaseActive,
        approvedExtraPct: Number((mb.approvedExtraPpm / 10_000).toFixed(1)),
        effectiveCeilingPct: Number((eff.effectiveCeilingPpm / 10_000).toFixed(1)),
        myUsedOfPoolPct: Math.floor(used / 100) / 100,
        utilizationOfCeilingPct: Math.floor(eff.utilizationPpm / 1000) / 10,
        poolOfficialRemainingPct:
          poolRem !== null ? Number((poolRem / 10_000).toFixed(1)) : null,
        elasticFrozen: eff.elasticFrozen,
        hardBlockEnabled: mb.hardBlockEnabled,
        windowResetAtMs: mb.windowResetAtMs,
      };
    });

  const activePeerLeases = snapshot.peerActiveLeases.filter(
    (l) => !l.bucketId.toLowerCase().includes("flow") && l.expiresAtMs > nowMs,
  );

  return { nonFlowBuckets, weeklyPace, memberBars, activePeerLeases };
}

export async function readLocalPluginIntegrity(
  pluginRootDir: string | undefined,
  snapshot: QuotaStateSnapshot,
  pluginDataDir?: string,
): Promise<LocalIntegrityView | null> {
  // Non-sticky tamper check (`P0-8`): combine current snapshot flag and live `tamper-state.json` counter
  // so once `clearRecoveredTamperState()` resets both, `state_tampered` clears cleanly!
  const tamperFileCount = pluginDataDir
    ? readLocalTamperStateSync(pluginDataDir).stateTamperCount
    : 0;
  const tamperDetected =
    Boolean(snapshot.stateTamperDetected) || tamperFileCount > 0;
  if (!pluginRootDir) {
    if (snapshot.localIntegrityStatus || tamperDetected) {
      return {
        version: APP_VERSION,
        status: tamperDetected
          ? "state_tampered"
          : (snapshot.localIntegrityStatus ?? "unknown"),
        localMatchesManifest:
          !tamperDetected && snapshot.localIntegrityStatus === "verified",
        manifestHash: "",
        expectedBuildHash: null,
        modifiedFiles: snapshot.localIntegrityModifiedFiles ?? [],
        missingFiles: [],
        stateTamperDetected: tamperDetected,
        checkedAtMs: Date.now(),
      };
    }
    return null;
  }
  try {
    const res = await verifyPluginIntegrity(pluginRootDir);
    const effectiveStatus = tamperDetected
      ? "state_tampered"
      : res.status;
    return {
      version: res.version,
      status: effectiveStatus,
      localMatchesManifest: res.localMatchesManifest && !tamperDetected,
      manifestHash: res.manifestHash,
      expectedBuildHash: res.expectedBuildHash,
      modifiedFiles: res.modifiedFiles,
      missingFiles: res.missingFiles,
      stateTamperDetected: tamperDetected,
      checkedAtMs: res.checkedAtMs,
    };
  } catch {
    return {
      version: APP_VERSION,
      status: tamperDetected ? "state_tampered" : "unknown",
      localMatchesManifest: false,
      manifestHash: "",
      expectedBuildHash: null,
      modifiedFiles: [],
      missingFiles: [],
      stateTamperDetected: tamperDetected,
      checkedAtMs: Date.now(),
    };
  }
}

export async function buildUiAppViewState(params: {
  runtime: RuntimeAdapter;
  pluginDataDir: string;
  pluginRootDir?: string;
  auditFilePath?: string;
  activeTab?: PanelTabId;
  explicitLocale?: UiLocale;
  dryRunPreview?: UiAppViewState["dryRunPreview"];
  snapshotOverride?: QuotaStateSnapshot;
  liveHudBridge?: LiveHudBridgeStatusProvider | null;
}): Promise<UiAppViewState> {
  const nowMs = Date.now();
  const config = loadOrCreateLocalConfig(params.pluginDataDir);
  const snapshot = params.snapshotOverride
    ? params.snapshotOverride
    : await params.runtime.getSnapshot();

  const locale = resolveEffectiveLocale({
    pluginDataDir: params.pluginDataDir,
    snapshot,
    config,
    explicitLocale: params.explicitLocale,
  });

  const [switchSafety, auditLog, localIntegrity] = await Promise.all([
    params.runtime.checkSwitchSafety({ locale }),
    params.runtime.readOutboundAuditLog(20),
    readLocalPluginIntegrity(
      params.pluginRootDir,
      snapshot,
      params.pluginDataDir,
    ),
  ]);

  const { nonFlowBuckets, weeklyPace, memberBars, activePeerLeases } =
    computeWeeklyPaceAndMemberBars({ snapshot, locale, nowMs });

  const extPrefs = readExtendedUiPrefs(params.pluginDataDir);
  const quietHours: QuietHoursConfig =
    snapshot.quietHours ?? config.quietHours ?? { ...DEFAULT_QUIET_HOURS };

  const policy: UiPolicyStateView = {
    locale,
    zeroCreditBurnEnabled: snapshot.zeroCreditBurnEnabled,
    longTaskGuardEnabled: snapshot.swarmPreflightMinRemainingPpm > 0,
    swarmPreflightMinRemainingPpm: snapshot.swarmPreflightMinRemainingPpm,
    autoDowngradeSwarmModel: false,
    fallbackModel: snapshot.economyTargetModel,
    economyAutoActivateBelowPpm: snapshot.economyAutoActivateBelowPpm,
    composerHudEnabled: snapshot.composerHudEnabled ?? config.composerHudEnabled,
    composerCoexistCompact:
      snapshot.composerCoexistCompact ??
      config.composerCoexistCompact ??
      extPrefs.composerCoexistCompact,
    composerLocalStatsEnabled:
      snapshot.composerLocalStatsEnabled ?? config.composerLocalStatsEnabled,
    sidebarAccountSwitcherEnabled:
      snapshot.sidebarAccountSwitcherEnabled ??
      config.sidebarAccountSwitcherEnabled ??
      extPrefs.sidebarAccountSwitcherEnabled,
    votePopupEnabled: snapshot.votePopupEnabled ?? config.votePopupEnabled,
    quietHours,
    privacyBlurEnabled: Boolean(config.privacyBlurEnabled),
    cnyRate: config.cnyRate ?? DEFAULT_USD_TO_CNY_RATE,
    themeOverride: extPrefs.themeOverride,
  };

  let endpointOrigin: string | null = null;
  if (config.hubApiBaseUrl) {
    try {
      endpointOrigin = new URL(config.hubApiBaseUrl).origin;
    } catch {
      endpointOrigin = null;
    }
  }
  let dashboardOrigin: string | null = null;
  const dashRaw =
    config.dashboardBaseUrl ||
    config.hubApiBaseUrl?.replace("://agy-api.", "://agy.") ||
    null;
  if (dashRaw) {
    try {
      dashboardOrigin = new URL(dashRaw).origin;
    } catch {
      dashboardOrigin = null;
    }
  }

  const realtimeWsConnected = Boolean(params.runtime.isRealtimeWsConnected?.());
  const enrolled = Boolean(config.familyId && endpointOrigin);
  const hub: UiHubStatusView = {
    officeTestOrigin: readOfficeTestOrigin(params.pluginDataDir),
    enrolled,
    airGapped:
      !enrolled || snapshot.pendingSwitch || snapshot.mode === "signed_out" ||
      snapshot.mode === "personal_bypass" ||
      snapshot.mode === "local_only",
    privacyMode: config.privacyMode,
    endpointOrigin,
    dashboardOrigin,
    familyIdMasked: maskUuidShort(config.familyId),
    deviceIdMasked: maskUuidShort(config.deviceId) ?? "00000000...0000",
    accountBlindShort: snapshot.activeAccountBlindId
      ? `${snapshot.activeAccountBlindId.slice(0, 10)}...${snapshot.activeAccountBlindId.slice(-6)}`
      : null,
    realtimeWsConnected,
  };

  const piiCheck = verifyAuditEntriesZeroPii(auditLog.entries);

  const tightest5h = [...nonFlowBuckets]
    .filter((b) => b.window === "5h")
    .sort((a, b) => a.remainingPpm - b.remainingPpm)[0];

  const tightestLabel = tightest5h
    ? formatBucketLabel(tightest5h.bucketId, locale, true)
    : "";

  const tokenSaverDirective =
    locale === "zh-CN"
      ? [
          `[家庭配额省流护航模式 — ${tightest5h ? `${tightestLabel} 剩余 ${(tightest5h.remainingPpm / 10_000).toFixed(1)}%` : "家庭共享池保护已启用"}]`,
          "请优先采用低 Token 开销的执行方式以节约家庭共享配额：",
          "1) 优先按精确行号区间读取文件，合并同一轮并行工具调用；",
          "2) 非必要不派生大规模多代理并发扇出，回复保持精炼直击重点；",
          `3) 遵守防超额硬锁 (${snapshot.zeroCreditBurnEnabled ? "已开启" : "已关闭"}) 与 6 档多色用量警醒。`,
        ].join(" ")
      : [
          `[Family Quota Token-Saver Mode — ${tightest5h ? `${tightestLabel} ${(tightest5h.remainingPpm / 10_000).toFixed(1)}% remaining` : "shared family budget active"}]`,
          "Keep edits and reads surgical to conserve shared family pool quota:",
          "1) Read targeted line ranges instead of whole files; batch parallel tool calls.",
          "2) Avoid spawning multi-agent fan-outs unless strictly necessary; prefer concise responses.",
          `3) Respect Zero-Credit-Burn (${snapshot.zeroCreditBurnEnabled ? "ON" : "OFF"}) and 6-tier color usage alerts.`,
        ].join(" ");

  const localTelemetry = snapshot.composerLocalStatsEnabled === false ? null :
    params.runtime.getLocalSessionTelemetry() ??
    readLocalSessionTelemetry(params.pluginDataDir);
  let switchIntent: UiAppViewState["switchIntent"] = null;
  try {
    const rec = JSON.parse(fs.readFileSync(path.join(params.pluginDataDir,"switch-intent.json"),"utf8"));
    if (rec && /^[a-f0-9]{16}$/.test(rec.target) && Number.isSafeInteger(rec.startedAtMs) &&
        nowMs - rec.startedAtMs < 900000 && rec.startedAtMs <= nowMs) {
      switchIntent = {target:rec.target,from:rec.from,startedAtMs:rec.startedAtMs};
    }
  } catch { /* No local switch request. */ }
  const accountProfiles = readLocalAccountProfilesSafe(params.pluginDataDir);
  const sidecarHud = readSidecarHudStatus(params.pluginDataDir, {
    liveHudBridge: params.liveHudBridge,
    realtimeWsConnected,
    nowMs,
  });
  const safetyStats = readLocalSafetyStats(params.pluginDataDir);
  const cacheSavings = computeLocalCacheSavings(localTelemetry, policy.cnyRate);
  const syncErrorLocalized = snapshot.syncHealth?.lastErrorCode
    ? localizeErrorCode(snapshot.syncHealth.lastErrorCode, locale)
    : null;
  const covenant = createDefaultFamilyCovenant(locale);
  const softDiplomacyTemplates = buildSoftDiplomacyTemplates({
    snapshot,
    locale,
    lifecyclePrefs: extPrefs.lifecyclePrefs,
    nowMs,
  });

  const swarmRollups =
    (snapshot.swarmTreeRollups && snapshot.swarmTreeRollups.length > 0
      ? snapshot.swarmTreeRollups
      : params.runtime.getSwarmTreeRollups(8)) ?? [];

  const sanitizedCredits = sanitizeAiCredits(snapshot.credits);
  const auditFileUri = auditLog.auditFilePath
    ? pathToFileURL(auditLog.auditFilePath).href
    : params.auditFilePath
      ? pathToFileURL(params.auditFilePath).href
      : null;

  return {
    appVersion: APP_VERSION,
    serverTimeMs: nowMs,
    locale,
    activeTab: params.activeTab ?? "quota",
    snapshot: {
      ...snapshot,
      buckets: nonFlowBuckets,
      credits: sanitizedCredits,
    },
    policy,
    hub,
    weeklyPace,
    memberBars,
    activePeerLeases,
    slotQueue: (snapshot.slotQueue ?? []).filter(
      (s) => s.reservedUntilMs > nowMs && s.status !== "released",
    ),
    reconciliation: (snapshot.reconciliation ?? []).filter(
      (r) => !r.bucketId.toLowerCase().includes("flow"),
    ),
    unmonitoredAnalysis: snapshot.unmonitoredAnalysis ?? null,
    recentViolations: snapshot.recentViolations ?? [],
    localIntegrity,
    pendingGrants: (snapshot.pendingGrants ?? []).filter(
      (g) => !g.bucketId.toLowerCase().includes("flow"),
    ),
    swarmTreeRollups: swarmRollups.slice(0, 12),
    cacheSavings,
    safetyStats,
    sidecarHud,
    syncErrorLocalized,
    covenant,
    softDiplomacyTemplates,
    lifecyclePrefs: extPrefs.lifecyclePrefs,
    localTelemetry,
    switchIntent: switchIntent && accountProfiles?.profiles.some(p => p.profileKey === switchIntent?.target) ? switchIntent : null,
    accountProfiles: accountProfiles && (snapshot.mode === "signed_out" || snapshot.pendingSwitch ||
      snapshot.quotaError === "signed_out" || snapshot.quotaSource === "cli" ||
      (snapshot.identityGeneration && !snapshot.quotaUpdatedAtMs && !snapshot.quotaError))
      ? {...accountProfiles, activeProfileKey:null} : accountProfiles,
    switchSafety,
    auditFileUri,
    auditSummary: {
      entryCount: auditLog.entries.length,
      totalBytes: auditLog.totalBytes,
      zeroPiiVerified: piiCheck.verified,
      recentEntries: auditLog.entries,
    },
    dryRunPreview: params.dryRunPreview ?? null,
    tokenSaverDirective,
  };
}
