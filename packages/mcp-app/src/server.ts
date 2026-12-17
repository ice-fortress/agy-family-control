import fs from "node:fs";
import os from "node:os";
import { PluginUpdater } from "./updater.ts";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  registerAppResource,
  registerAppTool,
  RESOURCE_MIME_TYPE,
} from "@modelcontextprotocol/ext-apps/server";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import { suppressSqliteExperimentalWarning } from "@agy-family-control/core/quiet-sqlite-warning";
import {
  archiveOldConversationsSafely,
  auditedFetch,
  ProxyAuthenticationError,
  atomicWriteFileSync,
  readLocalAccountProfiles,
  switchLocalAccount,
  assertZeroForbiddenOutboundData,
  BucketIdSchema,
  classifyModelBucketGroup,
  classifyQuotaAlertTier,
  decodeJoinPackage,
  defaultFiveHourBucketForGroup,
  defaultWeeklyBucketForGroup,
  discoverLocalLanguageServer,
  remoteLsAuthHint,
  ERROR_CODE_DICTIONARY,
  evaluateTurnGuardrail,
  formatUsdAndCny,
  formatZeroPiiStatusCard,
  isLoopbackHost,
  readOfficeTestOrigin,
  localizeErrorCode,
  MAX_CHAT_PLAINTEXT_CHARS,
  QuietHoursConfigSchema,
  runHealthDoctor,
  scanConversationsDiskUsage,
  stripForbiddenKeysRecursive,
  SyncHttpError,
  UuidV4Schema,
  WorkloadKindSchema,
  type HealthDoctorCheck,
  type HealthDoctorReport,
} from "@agy-family-control/core";
import {
  buildUiAppViewState,
  computeLocalCacheSavings,
  computeWeeklyPaceAndMemberBars,
  createDefaultRuntimeAdapter,
  generateDryRunPreview,
  loadOrCreateLocalConfig,
  persistExtendedUiPrefs,
  readLocalAccountProfilesSafe,
  readLocalSafetyStats,
  readSidecarHudStatus,
  removeLocalAccountProfileSafe,
  resolveEffectiveLocale,
  resolveRuntimeDirectories,
  sanitizeAiCredits,
  setLocalAccountAliasSafe,
  verifyAuditEntriesZeroPii,
  type LiveHudBridgeStatusProvider,
  type RuntimeAdapterOptions,
} from "./runtime-adapter.ts";
import {
  APP_RESOURCE_URI,
  APP_VERSION,
  MCP_PLUGIN_TOOL_PREFIX,
  QUOTA_CURRENT_RESOURCE_URI,
  type PanelTabId,
  type RuntimeAdapter,
  type UiAppViewState,
  type UiLocale,
} from "./types.ts";
import {
  formatBucketLabel,
  formatCountdownLocalized,
  formatExactResetLocalized,
  localizePaceBadge,
} from "./ui/i18n.ts";

export const MAX_APP_HTML_BYTES = 10 * 1024 * 1024; // 10 MiB Antigravity MCP App cap
export const MAX_TOOL_RESULT_BYTES = 1024 * 1024; // 1 MiB single CallToolResult cap
export const AUDIT_PATH_DISPLAY_LABEL =
  "%LOCALAPPDATA%\\agy-family-control\\audit\\outbound-audit.jsonl";

export const MODEL_VISIBLE_TOOL_NAMES = [
  "panel",
  "quota_status",
  "switch_check",
  "privacy_audit",
  "budget_preflight",
  "swarm_cost_summary",
  "lease_manage",
] as const;

export const UI_ONLY_TOOL_NAMES = [
  "ui_get_state",
  "ui_refresh",
  "ui_get_roster",
  "ui_set_policy",
  "ui_set_alias",
  "ui_remove_profile",
  "ui_switch_account",
  "ui_enroll_hub",
  "ui_switch_check",
  "ui_request_grant",
  "ui_list_grants",
  "ui_vote_grant",
  "ui_withdraw_grant",
  "ui_slot_queue_list",
  "ui_slot_queue_action",
  "ui_chat_rooms",
  "ui_chat_create",
  "ui_chat_msgs",
  "ui_chat_send",
  "ui_web_handoff",
  "ui_local_stats",
  "ui_audit_log",
  "ui_dry_run_pulse",
  "ui_self_erase",
  "ui_health_doctor",
  "ui_parse_join_package",
  "ui_copy_status_card",
  "ui_disk_cleanup_scan",
  "ui_archive_old_conversations",
  "ui_swarm_tree_rollups",
  "ui_safety_stats",
  "ui_clear_tamper_state",
  "ui_plugin_update",
] as const;

suppressSqliteExperimentalWarning();

const PanelTabSchema = z.enum([
  "quota",
  "family",
  "switch",
  "chat",
  "privacy",
  "guardrails",
]);
const UiLocaleParamSchema = z.enum(["zh-CN", "en"]);
const ThemeOverrideSchema = z.enum(["auto", "dark", "light"]);
const IsoDateOptionalSchema = z
  .string()
  .regex(/^\d{4}-\d{2}-\d{2}$/)
  .nullable()
  .optional();

export interface CreateFamilyControlMcpServerOptions
  extends RuntimeAdapterOptions {
  runtime?: RuntimeAdapter;
  appHtmlPath?: string;
  pluginRootDir?: string;
  onPolicyUpdated?: () => void;
  liveHudBridgeProvider?: () => LiveHudBridgeStatusProvider | null;
}

export function resolveAppHtmlPath(
  opts?: Pick<
    CreateFamilyControlMcpServerOptions,
    "appHtmlPath" | "pluginRootDir"
  >,
  env: NodeJS.ProcessEnv = process.env,
): string {
  const candidates: string[] = [];

  if (opts?.appHtmlPath) {
    candidates.push(path.resolve(opts.appHtmlPath));
  }
  if (env.AGY_FC_APP_HTML) {
    candidates.push(path.resolve(env.AGY_FC_APP_HTML));
  }
  if (opts?.pluginRootDir) {
    candidates.push(
      path.resolve(opts.pluginRootDir, "dist", "mcp-app", "app.html"),
    );
  }
  if (env.AGY_FC_PLUGIN_ROOT) {
    candidates.push(
      path.resolve(env.AGY_FC_PLUGIN_ROOT, "dist", "mcp-app", "app.html"),
    );
  }

  const selfDir = path.dirname(fileURLToPath(import.meta.url));
  candidates.push(
    path.resolve(selfDir, "app.html"),
    path.resolve(selfDir, "..", "..", "dist", "mcp-app", "app.html"),
    path.resolve(selfDir, "..", "..", "..", "dist", "mcp-app", "app.html"),
  );

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return candidates[0]!;
}

export function readValidatedAppHtml(htmlPath: string): string {
  if (!fs.existsSync(htmlPath)) {
    throw new Error(
      `MCP App UI bundle not found at "${path.basename(htmlPath)}". Run build.mjs first.`,
    );
  }
  const html = fs.readFileSync(htmlPath, "utf8");
  const byteLength = Buffer.byteLength(html, "utf8");
  if (byteLength === 0) {
    throw new Error("MCP App UI HTML document is empty");
  }
  if (byteLength >= MAX_APP_HTML_BYTES) {
    throw new Error(
      `MCP App UI HTML exceeds 10 MiB limit (${byteLength} bytes)`,
    );
  }
  return html;
}

function summarizeQuotaText(params: {
  locale: UiLocale;
  serverTimeMs: number;
  mode: string;
  enrolled: boolean;
  zeroCreditBurnEnabled: boolean;
  reportingPaused?: boolean;
  remoteAuthMissing: boolean;
  buckets: UiAppViewState["snapshot"]["buckets"];
  weeklyPace: UiAppViewState["weeklyPace"];
  activePeerLeases: UiAppViewState["activePeerLeases"];
  credits?: UiAppViewState["snapshot"]["credits"];
  bindingBucketId?: string | null;
}): string {
  const { locale, serverTimeMs, mode, enrolled, zeroCreditBurnEnabled } = params;
  const isZh = locale === "zh-CN";
  const lines: string[] = [];

  if (params.remoteAuthMissing) lines.push("remote_ls_auth_missing · " + remoteLsAuthHint(!isZh));
  const modeLabel =
    mode === "personal_bypass"
      ? isZh
        ? "私人号静默直通 (0 字节出境)"
        : "Personal Bypass (0-byte Air-Gap)"
      : enrolled
        ? isZh
          ? "家庭端到端加密协同中心"
          : "Enrolled Family E2EE Hub"
        : isZh
          ? "纯本地离线模式"
          : "Air-Gapped Local Mode";

  if (isZh) {
    lines.push(
      `家庭配额与护栏控制 v${APP_VERSION} [${modeLabel}] | 防超额硬锁: ${zeroCreditBurnEnabled ? "已开启" : "已关闭"}${params.reportingPaused ? " | 上报已暂停" : ""}`,
    );
    if (params.buckets.length === 0) {
      lines.push("- 当前尚无可用配额池采样（待采样）");
    }
    for (const b of params.buckets) {
      const pct = (b.remainingPpm / 10_000).toFixed(1);
      const usedPct = Math.max(0, 100 - b.remainingPpm / 10_000).toFixed(1);
      const label = formatBucketLabel(b.bucketId, locale);
      const timer = formatCountdownLocalized(b.resetAtMs, serverTimeMs, locale);
      const exact = formatExactResetLocalized(b.resetAtMs, serverTimeMs, locale);
      const resetNote = exact ? `${timer} / 精确重置 ${exact}` : timer;
      const bindingTag = params.bindingBucketId === b.bucketId ? " [当前瓶颈]" : "";
      lines.push(`- ${label}${bindingTag}: 剩余 ${pct}% / 已用 ${usedPct}% (${resetNote})`);
    }
    if (
      params.credits &&
      (params.credits.availablePromptCredits !== null ||
        params.credits.monthlyPromptCredits !== null)
    ) {
      lines.push(
        `付费 AI Credits (Prompt Credits): 可用 ${params.credits.availablePromptCredits ?? "--"} / 月额 ${params.credits.monthlyPromptCredits ?? "--"}`,
      );
    }
    if (params.weeklyPace.length > 0) {
      const paceParts = params.weeklyPace.map(
        (p) =>
          `${formatBucketLabel(p.bucketId, locale, true)}: ${localizePaceBadge(p.badge, locale)} (日均可用 ${p.dailyBudgetPct.toFixed(1)}%/天)`,
      );
      lines.push(`7 天匀速领航: ${paceParts.join(" | ")}`);
    }
    if (params.activePeerLeases.length > 0) {
      lines.push(
        `家庭活跃高负载租约 (${params.activePeerLeases.length}): ${params.activePeerLeases
          .map((l) => `${formatBucketLabel(l.bucketId, locale, true)} [${l.workloadKind}]`)
          .join(", ")}`,
      );
    } else {
      lines.push("家庭活跃高负载租约: 0 (无 /swarm 或 /goal 并发撞车)");
    }
    return lines.join("\n");
  }

  lines.push(
    `Family Quota Control v${APP_VERSION} [${modeLabel}] | Zero-Credit-Burn: ${zeroCreditBurnEnabled ? "ON" : "OFF"}${params.reportingPaused ? " | Reporting Paused" : ""}`,
  );
  if (params.buckets.length === 0) {
    lines.push("- No quota bucket samples recorded yet (pending)");
  }
  for (const b of params.buckets) {
    const pct = (b.remainingPpm / 10_000).toFixed(1);
    const usedPct = Math.max(0, 100 - b.remainingPpm / 10_000).toFixed(1);
    const label = formatBucketLabel(b.bucketId, locale);
    const timer = formatCountdownLocalized(b.resetAtMs, serverTimeMs, locale);
    const exact = formatExactResetLocalized(b.resetAtMs, serverTimeMs, locale);
    const resetNote = exact ? `${timer} / resets at ${exact}` : timer;
    const bindingTag = params.bindingBucketId === b.bucketId ? " [Binding]" : "";
    lines.push(`- ${label}${bindingTag}: ${pct}% left / ${usedPct}% used (${resetNote})`);
  }
  if (
    params.credits &&
    (params.credits.availablePromptCredits !== null ||
      params.credits.monthlyPromptCredits !== null)
  ) {
    lines.push(
      `Paid AI Credits (Prompt Credits): ${params.credits.availablePromptCredits ?? "--"} / ${params.credits.monthlyPromptCredits ?? "--"} monthly`,
    );
  }
  if (params.weeklyPace.length > 0) {
    const paceParts = params.weeklyPace.map(
      (p) =>
        `${formatBucketLabel(p.bucketId, locale, true)}: ${localizePaceBadge(p.badge, locale)} (${p.dailyBudgetPct.toFixed(1)}%/day left)`,
    );
    lines.push(`Weekly Pace Autopilot: ${paceParts.join(" | ")}`);
  }
  if (params.activePeerLeases.length > 0) {
    lines.push(
      `Peer Active Leases (${params.activePeerLeases.length}): ${params.activePeerLeases
        .map((l) => `${formatBucketLabel(l.bucketId, locale, true)} [${l.workloadKind}]`)
        .join(", ")}`,
    );
  } else {
    lines.push("Peer Active Leases: 0 (no /swarm or /goal collision)");
  }
  return lines.join("\n");
}

function clampPayloadToOneMiB(
  payload: Record<string, unknown>,
): Record<string, unknown> {
  const bytes = Buffer.byteLength(JSON.stringify(payload), "utf8");
  if (bytes <= MAX_TOOL_RESULT_BYTES - 8192) {
    return payload;
  }
  const trimmed = { ...payload };
  if (
    trimmed.auditSummary &&
    typeof trimmed.auditSummary === "object" &&
    "recentEntries" in (trimmed.auditSummary as Record<string, unknown>)
  ) {
    trimmed.auditSummary = {
      ...(trimmed.auditSummary as Record<string, unknown>),
      recentEntries: [],
    };
  }
  if (
    trimmed.state &&
    typeof trimmed.state === "object" &&
    "auditSummary" in (trimmed.state as Record<string, unknown>)
  ) {
    const st = trimmed.state as Record<string, unknown>;
    if (st.auditSummary && typeof st.auditSummary === "object") {
      trimmed.state = {
        ...st,
        auditSummary: {
          ...(st.auditSummary as Record<string, unknown>),
          recentEntries: [],
        },
      };
    }
  }
  if (Array.isArray(trimmed.messages) && trimmed.messages.length > 0) {
    const msgs = [...trimmed.messages];
    while (
      msgs.length > 1 &&
      Buffer.byteLength(JSON.stringify({ ...trimmed, messages: msgs }), "utf8") >
        MAX_TOOL_RESULT_BYTES - 8192
    ) {
      msgs.shift();
    }
    trimmed.messages = msgs;
    trimmed.messagesTruncated = true;
  }
  return trimmed;
}

/**
 * Model-visible result helper: strictly strips ALL forbidden keys (emails, paths, local telemetry, etc.)
 * and guarantees CallToolResult <= 1 MiB.
 */
function toStructuredToolResult(
  text: string,
  structured: Record<string, unknown>,
): CallToolResult {
  const safeStructured = clampPayloadToOneMiB(
    stripForbiddenKeysRecursive(structured) as Record<string, unknown>,
  );
  return {
    content: [{ type: "text", text }],
    structuredContent: safeStructured,
  };
}

/**
 * Model-visible `panel` isolation projection (`B-28`):
 * Completely strips `accountProfiles` (zero local account aliases, emails, display names, or plan tiers),
 * `localTelemetry`, and `auditFileUri` so remote LLMs NEVER see private local account metadata!
 */
export function buildModelSafePanelView(
  view: UiAppViewState,
): Record<string, unknown> {
  const copy: Record<string, unknown> = { ...(view as unknown as Record<string, unknown>) };
  delete copy.accountProfiles;
  delete copy.switchIntent;
  delete copy.localTelemetry;
  delete copy.auditFileUri;
  if (view.hub?.officeTestOrigin) {
    const { officeTestOrigin, ...hub } = view.hub;
    if (hub.endpointOrigin === officeTestOrigin) hub.endpointOrigin = null;
    if (hub.dashboardOrigin === officeTestOrigin) hub.dashboardOrigin = null;
    copy.hub = hub;
  }
  return copy;
}

/**
 * Local-only UI iframe result helper strictly for `visibility: ["app"]` tools (`B-28`).
 * Scrubs forbidden fields across the envelope while keeping sanitized local-only
 * cached `accountProfiles` (incl. email) and `auditFileUri` (for conditional `toggle-aux-pane`).
 */
function toAppViewToolResult(
  text: string,
  structured: Record<string, unknown>,
): CallToolResult {
  const safeStructured = stripForbiddenKeysRecursive(structured) as Record<
    string,
    unknown
  >;
  if ("accountProfiles" in structured) {
    safeStructured.accountProfiles = structured.accountProfiles;
  }
  if ("auditFileUri" in structured) {
    safeStructured.auditFileUri = structured.auditFileUri;
  }
  if ("roster" in structured) {
    safeStructured.roster = structured.roster;
  }
  if (
    structured.state &&
    typeof structured.state === "object" &&
    safeStructured.state &&
    typeof safeStructured.state === "object"
  ) {
    const rawState = structured.state as Record<string, unknown>;
    const safeState = safeStructured.state as Record<string, unknown>;
    if ("accountProfiles" in rawState) {
      safeState.accountProfiles = rawState.accountProfiles;
    }
    if ("auditFileUri" in rawState) {
      safeState.auditFileUri = rawState.auditFileUri;
    }
  }
  return {
    content: [{ type: "text", text }],
    structuredContent: clampPayloadToOneMiB(safeStructured),
  };
}

function extractKnownErrorCode(err: unknown): string | null {
  if (err instanceof SyncHttpError) {
    if (err.errorCode && err.errorCode in ERROR_CODE_DICTIONARY) {
      return err.errorCode;
    }
    if (err.statusCode >= 400 && err.statusCode <= 599) {
      return `http_${err.statusCode}`;
    }
  }
  const msg = err instanceof Error ? err.message : String(err);
  const lower = msg.toLowerCase();
  for (const code of Object.keys(ERROR_CODE_DICTIONARY)) {
    if (lower.includes(code)) {
      return code;
    }
  }
  const httpMatch = lower.match(/\bhttp[\s_-]?([45]\d{2})\b/);
  if (httpMatch?.[1]) {
    const httpKey = `http_${httpMatch[1]}`;
    if (httpKey in ERROR_CODE_DICTIONARY) {
      return httpKey;
    }
  }
  if (lower.includes("exceeds maximum length") || lower.includes("1,000")) {
    return "chat_message_too_long";
  }
  if (lower.includes("econnrefused") || lower.includes("enotfound") || lower.includes("fetch failed")) {
    return "network_unreachable";
  }
  return null;
}

function toErrorToolResult(
  err: unknown,
  locale: UiLocale = "zh-CN",
): CallToolResult {
  const rawMsg = err instanceof Error ? err.message : String(err);
  const knownCode = extractKnownErrorCode(err);
  if (knownCode) {
    const localized = localizeErrorCode(knownCode, locale);
    const formatted = `${localized.title} — ${localized.recoveryHint}`;
    return {
      isError: true,
      content: [{ type: "text", text: formatted }],
      structuredContent: {
        ok: false,
        errorCode: localized.code,
        category: localized.category,
        title: localized.title,
        detail: localized.detail,
        recoveryHint: localized.recoveryHint,
        message: formatted,
      },
    };
  }
  return {
    isError: true,
    content: [{ type: "text", text: rawMsg }],
    structuredContent: {
      ok: false,
      errorCode: "unknown",
      message: rawMsg,
    },
  };
}

function detectLikelyDashboardUrl(endpointUrl: string): boolean {
  try {
    const u = new URL(endpointUrl);
    const host = u.hostname.toLowerCase();
    // Common misconfiguration: user pastes `agy.domain.tld` instead of `agy-api.domain.tld`
    if (host.startsWith("agy.") && !host.startsWith("agy-api.")) {
      return true;
    }
    if (host.startsWith("dashboard.") || host.startsWith("web.")) {
      return true;
    }
  } catch {
    return false;
  }
  return false;
}

export async function createFamilyControlMcpServer(
  options?: CreateFamilyControlMcpServerOptions,
): Promise<{
  server: McpServer;
  runtime: RuntimeAdapter;
  pluginDataDir: string;
  auditFilePath: string;
  appHtmlPath: string;
  updater: PluginUpdater;
}> {
  const dirs = resolveRuntimeDirectories(options);
  const resolvedPluginRootDir = path.resolve(
    options?.pluginRootDir ||
      process.env.AGY_FC_PLUGIN_ROOT ||
      path.join(path.dirname(fileURLToPath(import.meta.url)), "..", ".."),
  );
  const runtime =
    options?.runtime ??
    (await createDefaultRuntimeAdapter({
      ...options,
      pluginRootDir: resolvedPluginRootDir,
    }));
  const appHtmlPath = resolveAppHtmlPath(options);
  const fetchFn = options?.fetchImpl ?? globalThis.fetch;

  async function currentLocale(explicit?: UiLocale): Promise<UiLocale> {
    if (explicit) {
      return explicit;
    }
    const config = loadOrCreateLocalConfig(dirs.pluginDataDir);
    const snap = await runtime.getSnapshot();
    return resolveEffectiveLocale({
      pluginDataDir: dirs.pluginDataDir,
      snapshot: snap,
      config,
    });
  }

  const server = new McpServer(
    {
      name: "agy-family-control-fc",
      version: APP_VERSION,
    },
    {
      capabilities: {
        resources: {},
        tools: {},
      },
    },
  );

  // --------------------------------------------------------------------------
  // 1a. Register Self-Contained 3-Surface MCP App HTML Resource
  // --------------------------------------------------------------------------
  registerAppResource(
    server,
    "家庭配额与护栏控制 (Family Control)",
    APP_RESOURCE_URI,
    {
      description:
        "三面一体主题自适应家庭配额、7天匀速领航、付费 AI Credits 硬锁、合规切号与零知识隐私审计面板 (zh-CN / EN)",
      mimeType: RESOURCE_MIME_TYPE,
      _meta: {
        ui: {
          prefersBorder: false,
          csp: {
            connectDomains: [],
            resourceDomains: [],
            frameDomains: [],
            baseUriDomains: [],
          },
        },
      },
    },
    async () => {
      const htmlText = readValidatedAppHtml(appHtmlPath);
      return {
        contents: [
          {
            uri: APP_RESOURCE_URI,
            mimeType: RESOURCE_MIME_TYPE,
            text: htmlText,
            _meta: {
              ui: {
                prefersBorder: false,
                csp: {
                  connectDomains: [],
                  resourceDomains: [],
                  frameDomains: [],
                  baseUriDomains: [],
                },
              },
            },
          },
        ],
      };
    },
  );

  // --------------------------------------------------------------------------
  // 1b. Register Fast Read-Only Quota Snapshot Resource (`family-control://quota/current`, `N-07`)
  //     Reads quota-state.json snapshot directly — zero SQLite WAL copy, zero PII!
  // --------------------------------------------------------------------------
  server.registerResource(
    "Current Family Quota Snapshot",
    QUOTA_CURRENT_RESOURCE_URI,
    {
      description:
        "Fast, read-only, Zero-PII JSON snapshot of current Antigravity family quota pools, binding bucket, burn-rate ETA, Prompt Credits, and active peer leases.",
      mimeType: "application/json",
    },
    async () => {
      const nowMs = Date.now();
      const snapshot = await runtime.getSnapshot();
      const nonFlowBuckets = snapshot.buckets.filter(
        (b) => !b.bucketId.toLowerCase().includes("flow"),
      );
      const activePeers = snapshot.peerActiveLeases.filter(
        (l) =>
          !l.bucketId.toLowerCase().includes("flow") &&
          !l.isOwnOtherDevice &&
          l.expiresAtMs > nowMs,
      );
      const resourcePayload = {
        schemaVersion: 2,
        appVersion: APP_VERSION,
        updatedAtMs: snapshot.updatedAtMs,
        quotaUpdatedAtMs: snapshot.quotaUpdatedAtMs ?? snapshot.updatedAtMs,
        mode: snapshot.mode,
        reportingPaused: Boolean(snapshot.reportingPaused),
        zeroCreditBurnEnabled: snapshot.zeroCreditBurnEnabled,
        bindingBucketId: snapshot.bindingBucketId ?? null,
        promptCreditsUnexpectedDrop: Boolean(snapshot.promptCreditsUnexpectedDrop),
        credits: sanitizeAiCredits(snapshot.credits),
        buckets: nonFlowBuckets.map((b) => ({
          bucketId: b.bucketId,
          window: b.window,
          remainingPct: Number((b.remainingPpm / 10_000).toFixed(1)),
          remainingPpm: b.remainingPpm,
          resetAtMs: b.resetAtMs,
          untouched: b.untouched,
          likelyReset: b.likelyReset,
        })),
        burnRateByBucket: snapshot.burnRateByBucket ?? {},
        geminiFallbackHint: snapshot.geminiFallbackHint ?? null,
        activePeerLeases: activePeers.map((l) => ({
          bucketId: l.bucketId,
          workloadKind: l.workloadKind,
          estBurnPpmPerMin: l.estBurnPpmPerMin,
          expiresAtMs: l.expiresAtMs,
        })),
        slotQueueCount: (snapshot.slotQueue ?? []).filter(
          (s) => s.reservedUntilMs > nowMs && s.status !== "released",
        ).length,
        syncHealth: snapshot.syncHealth ?? null,
      };
      const scrubbed = stripForbiddenKeysRecursive(resourcePayload);
      assertZeroForbiddenOutboundData(scrubbed, "$.quotaCurrentResource");
      return {
        contents: [
          {
            uri: QUOTA_CURRENT_RESOURCE_URI,
            mimeType: "application/json",
            text: JSON.stringify(scrubbed, null, 2),
          },
        ],
      };
    },
  );

  // --------------------------------------------------------------------------
  // 2. Model-Visible Tools (7 tools, every full namespaced ID <= 46 chars!)
  // --------------------------------------------------------------------------

  // Tool 1: `panel` -> mounts on inline conversation card, `aux_pane` ("家庭配额控制"), and `global` ("家庭配额控制")
  registerAppTool(
    server,
    "panel",
    {
      title: "家庭配额控制面板 (Family Quota Control)",
      description:
        "打开家庭配额与护栏控制面板（v0.8.1，支持中英切换与暗/亮主题，查看配额、家庭成员权限、账号隔离、提额投票与群聊）。",
      inputSchema: {
        tab: PanelTabSchema.optional().describe(
          "初始打开标签页: quota (配额), family (家庭成员与权限), switch (账号), chat (群聊投票), privacy (绑定与安全)",
        ),
        refresh: z
          .boolean()
          .optional()
          .describe("渲染前是否立即刷新本地配额采样"),
        locale: UiLocaleParamSchema.optional().describe(
          "可选界面语言覆盖: zh-CN (默认中文) 或 en (English)",
        ),
      },
      _meta: {
        ui: {
          resourceUri: APP_RESOURCE_URI,
          visibility: ["model", "app"],
        },
        "com.google.antigravity/ui": {
          entrypoints: [
            { type: "aux_pane", title: "家庭配额控制" },
            { type: "global", title: "家庭配额控制" },
          ],
        },
      },
    },
    async (args) => {
      try {
        if (args?.locale) {
          await runtime.updateLocalPolicy({ locale: args.locale });
        }
        const snapshotOverride = args?.refresh
          ? await runtime.refreshNow()
          : undefined;
        const view = await buildUiAppViewState({
          runtime,
          pluginDataDir: dirs.pluginDataDir,
          pluginRootDir: resolvedPluginRootDir,
          auditFilePath: dirs.auditFilePath,
          activeTab: (args?.tab as PanelTabId | undefined) ?? "quota",
          explicitLocale: args?.locale,
          snapshotOverride,
          liveHudBridge: options?.liveHudBridgeProvider?.() ?? null,
        });
        // `B-28`: Completely strip `accountProfiles`, `localTelemetry`, `auditFileUri` from model-visible `panel`!
        const modelSafeView = buildModelSafePanelView(view);
        const panelConfig = loadOrCreateLocalConfig(dirs.pluginDataDir);
        return toStructuredToolResult(
          summarizeQuotaText({
            locale: view.locale,
            serverTimeMs: view.serverTimeMs,
            mode: view.snapshot.mode,
            remoteAuthMissing: view.snapshot.identityError === "remote_ls_auth_missing",
            enrolled: view.hub.enrolled,
            zeroCreditBurnEnabled: view.policy.zeroCreditBurnEnabled,
            reportingPaused: Boolean(
              view.snapshot.reportingPaused ?? panelConfig.reportingPaused,
            ),
            buckets: view.snapshot.buckets,
            weeklyPace: view.weeklyPace,
            activePeerLeases: view.activePeerLeases,
            credits: view.snapshot.credits,
            bindingBucketId: view.snapshot.bindingBucketId,
          }),
          modelSafeView,
        );
      } catch (err) {
        return toErrorToolResult(err, await currentLocale(args?.locale).catch(() => "zh-CN" as const));
      }
    },
  );

  // Tool 2: `quota_status` -> fast lightweight snapshot read (`B-31`) with Prompt Credits (`B-22`), ETA & syncHealth
  server.registerTool(
    "quota_status",
    {
      title: "家庭配额实时状态 (Quota Status)",
      description:
        "快速读取 5 小时与 7 天滚动模型池实时余量、瓶颈桶、EWMA 燃速 ETA、Prompt Credits、同步健康度及家庭同伴活跃租约摘要。",
      inputSchema: {
        refresh: z
          .boolean()
          .optional()
          .describe("查询前是否立即刷新本地配额采样（默认 false 走极速快照）"),
        locale: UiLocaleParamSchema.optional().describe("输出语言: zh-CN 或 en"),
      },
    },
    async (args) => {
      try {
        const nowMs = Date.now();
        const config = loadOrCreateLocalConfig(dirs.pluginDataDir);
        const snapshot = args?.refresh
          ? await runtime.refreshNow()
          : await runtime.getSnapshot();
        const locale = resolveEffectiveLocale({
          pluginDataDir: dirs.pluginDataDir,
          snapshot,
          config,
          explicitLocale: args?.locale,
        });
        const { nonFlowBuckets, weeklyPace, memberBars, activePeerLeases } =
          computeWeeklyPaceAndMemberBars({ snapshot, locale, nowMs });
        const credits = sanitizeAiCredits(snapshot.credits);
        const enrolled = Boolean(config.familyId && config.hubApiBaseUrl);
        const bindingBucketId =
          snapshot.bindingBucketId ??
          [...nonFlowBuckets].sort((a, b) => a.remainingPpm - b.remainingPpm)[0]
            ?.bucketId ??
          null;
        const bindingBurn = bindingBucketId
          ? snapshot.burnRateByBucket?.[bindingBucketId] ?? null
          : null;
        const bindingBucket = bindingBucketId
          ? nonFlowBuckets.find((b) => b.bucketId === bindingBucketId)
          : undefined;
        const bindingTier = classifyQuotaAlertTier({
          officialRemainingPpm: bindingBucket?.remainingPpm ?? null,
          promptCreditsUnexpectedDrop: snapshot.promptCreditsUnexpectedDrop,
        });

        const text = summarizeQuotaText({
          locale,
          serverTimeMs: nowMs,
          mode: snapshot.mode,
          remoteAuthMissing: snapshot.identityError === "remote_ls_auth_missing",
          enrolled,
          zeroCreditBurnEnabled: snapshot.zeroCreditBurnEnabled,
          reportingPaused: Boolean(snapshot.reportingPaused ?? config.reportingPaused),
          buckets: nonFlowBuckets,
          weeklyPace,
          activePeerLeases,
          credits,
          bindingBucketId,
        });

        return toStructuredToolResult(text, {
          appVersion: APP_VERSION,
          serverTimeMs: nowMs,
          locale,
          mode: snapshot.mode,
          ...(snapshot.identityError === "remote_ls_auth_missing" ? { identityError: snapshot.identityError } : {}),
          reportingPaused: Boolean(snapshot.reportingPaused ?? config.reportingPaused),
          zeroCreditBurnEnabled: snapshot.zeroCreditBurnEnabled,
          longTaskGuardEnabled: snapshot.swarmPreflightMinRemainingPpm > 0,
          fallbackModel: snapshot.economyTargetModel,
          credits,
          bindingBucketId,
          etaMinutes: bindingBurn?.minutesToExhaust ?? null,
          burnRateByBucket: snapshot.burnRateByBucket ?? {},
          geminiFallbackHint: snapshot.geminiFallbackHint ?? null,
          creditHardLockActive: bindingTier.creditHardLockActive,
          syncHealth: snapshot.syncHealth ?? null,
          buckets: nonFlowBuckets.map((b) => ({
            bucketId: b.bucketId,
            window: b.window,
            remainingPct: Number((b.remainingPpm / 10_000).toFixed(1)),
            remainingPpm: b.remainingPpm,
            resetAtMs: b.resetAtMs,
            likelyReset: b.likelyReset,
          })),
          weeklyPace,
          memberBars,
          activePeerLeases,
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale(args?.locale).catch(() => "zh-CN" as const));
      }
    },
  );

  // Tool 3: `switch_check` -> Lightweight account switch status & live isolation check
  server.registerTool(
    "switch_check",
    {
      title: "账号切换状态 (Switch Status)",
      description:
        "查看当前账号切换实时隔离状态、LS 可达性与家庭同伴重型租约概览（Antigravity 支持对话中途直接切换，绝不阻塞）。",
      inputSchema: {
        targetMode: z
          .enum(["family", "personal"])
          .optional()
          .describe("目标账号类型: family (家庭共享号) 或 personal (个人直通号)"),
        refreshHubLeases: z
          .boolean()
          .optional()
          .describe("查询前是否先拉取云端最新租约"),
        locale: UiLocaleParamSchema.optional().describe("输出语言: zh-CN 或 en"),
      },
    },
    async (args) => {
      try {
        const loc = await currentLocale(args?.locale);
        const isZh = loc === "zh-CN";
        const report = await runtime.checkSwitchSafety({
          locale: loc,
          targetMode: args?.targetMode ?? "family",
          refreshHubLeases: args?.refreshHubLeases,
        });

        const headline = !report.safeToSwitch
          ? (isZh ? "切号检查未通过，请先核对以下状态" : "Switch check incomplete. Review the following status.")
          : isZh
          ? "随时可切换账号（换号实时隔离已就绪，支持对话中途自由切换）"
          : "READY TO SWITCH (Live switch isolation active; mid-conversation switching supported)";

        const detailLines = isZh
          ? [
              headline,
              `- LS 可达: ${report.lsReachable ? "是" : "否"}`,
              `- 家庭共享池同伴重型租约: ${report.peerActiveLeases}`,
              ...(report.safeToSwitch ? report.steps : report.blockers).map((s) => `  ${s}`),
            ]
          : [
              headline,
              `- LS Reachable: ${report.lsReachable ? "Yes" : "No"}`,
              `- Peer Shared Pool Leases: ${report.peerActiveLeases}`,
              ...(report.safeToSwitch ? report.steps : report.blockers).map((s) => `  ${s}`),
            ];

        return toStructuredToolResult(detailLines.join("\n"), {
          locale: loc,
          ...(report as unknown as Record<string, unknown>),
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale(args?.locale).catch(() => "zh-CN" as const));
      }
    },
  );

  // Tool 4: `privacy_audit` -> inspects local outbound-audit.jsonl & verifies Zero-PII
  server.registerTool(
    "privacy_audit",
    {
      title: "本机外发隐私审计 (Privacy Audit)",
      description:
        "检视本机 outbound-audit.jsonl 最近外发报文并验证 12 类零隐私外泄合规状态。",
      inputSchema: {
        limit: z
          .number()
          .int()
          .min(1)
          .max(100)
          .optional()
          .describe("最多检视最近条数（默认 20）"),
        locale: UiLocaleParamSchema.optional().describe("输出语言: zh-CN 或 en"),
      },
    },
    async (args) => {
      try {
        const loc = await currentLocale(args?.locale);
        const isZh = loc === "zh-CN";
        const limit = args?.limit ?? 20;
        const audit = await runtime.readOutboundAuditLog(limit);
        const check = verifyAuditEntriesZeroPii(audit.entries);

        const summaryText = isZh
          ? [
              `本机外发隐私审计: ${check.verified ? "通过 (12/12 类敏感隐私零外泄)" : "检测到违规字段"}`,
              `- 审计日志路径: ${AUDIT_PATH_DISPLAY_LABEL}`,
              `- 已核验记录条数: ${check.checkedCount} (日志总字节: ${audit.totalBytes} B)`,
              ...(check.violationDetail
                ? [`- 异常详情: ${check.violationDetail}`]
                : []),
            ].join("\n")
          : [
              `Outbound Privacy Audit: ${check.verified ? "PASS (0 PII across 12 forbidden categories)" : "VIOLATION DETECTED"}`,
              `- Audit Log Location: ${AUDIT_PATH_DISPLAY_LABEL}`,
              `- Inspected Entries: ${check.checkedCount} (Total Log Size: ${audit.totalBytes} bytes)`,
              ...(check.violationDetail
                ? [`- Violation: ${check.violationDetail}`]
                : []),
            ].join("\n");

        return toStructuredToolResult(summaryText, {
          locale: loc,
          zeroPiiVerified: check.verified,
          checkedCount: check.checkedCount,
          totalBytes: audit.totalBytes,
          auditPathLabel: AUDIT_PATH_DISPLAY_LABEL,
          entries: audit.entries,
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale(args?.locale).catch(() => "zh-CN" as const));
      }
    },
  );

  // Tool 5 (NEW `B-45`): `budget_preflight` -> Agent-facing pre-launch check before /swarm or /goal
  server.registerTool(
    "budget_preflight",
    {
      title: "重任务配额预检 (Budget Preflight)",
      description:
        "在启动多代理 /swarm 或长周期 /goal 前快速预检当前共享池余量、燃速 ETA、同伴重型租约冲突与付费积分硬锁状态，返回 proceed/caution/defer 建议。",
      inputSchema: {
        model: z
          .string()
          .max(128)
          .optional()
          .describe("拟使用的模型名（如 claude-opus-4-6 / gemini-3-5-pro）"),
        workerCount: z
          .number()
          .int()
          .min(1)
          .max(32)
          .optional()
          .describe("拟并发派生 Worker 数量（默认 1）"),
        estimatedDurationMin: z
          .number()
          .min(1)
          .max(480)
          .optional()
          .describe("预计任务耗时（分钟）"),
        locale: UiLocaleParamSchema.optional().describe("输出语言: zh-CN 或 en"),
      },
    },
    async (args) => {
      try {
        const nowMs = Date.now();
        const config = loadOrCreateLocalConfig(dirs.pluginDataDir);
        const enrolled = Boolean(config.familyId && config.hubApiBaseUrl);
        const snapshot = await runtime.getSnapshot();
        const loc = await currentLocale(args?.locale);
        const isZh = loc === "zh-CN";
        const workerCount = args?.workerCount ?? 1;
        const estimatedDurationMin = args?.estimatedDurationMin;
        const peerVisibilityBlind =
          !enrolled && snapshot.mode !== "personal_bypass";

        const decision = evaluateTurnGuardrail({
          state: snapshot,
          invocationNum: 0,
          modelName: args?.model ?? null,
          lastUserInput: workerCount >= 2 ? "/swarm" : null,
          nowMs,
        });

        const group = classifyModelBucketGroup(args?.model ?? "claude");
        const fallback5h = defaultFiveHourBucketForGroup(group);
        const fallback7d = defaultWeeklyBucketForGroup(group);
        const bindingBucketId =
          decision.bindingBucketId && decision.bindingBucketId !== "none"
            ? decision.bindingBucketId
            : snapshot.bindingBucketId ?? fallback5h;

        const targetBucket =
          snapshot.buckets.find((b) => b.bucketId === bindingBucketId) ??
          snapshot.buckets.find((b) => b.bucketId === fallback5h) ??
          snapshot.buckets.find((b) => b.bucketId === fallback7d) ??
          null;
        const remainingPct = targetBucket
          ? Number((targetBucket.remainingPpm / 10_000).toFixed(1))
          : decision.officialRemainingPpm !== null
            ? Number((decision.officialRemainingPpm / 10_000).toFixed(1))
            : null;
        const burn = bindingBucketId
          ? snapshot.burnRateByBucket?.[bindingBucketId] ?? null
          : null;
        const etaMinutes =
          burn?.minutesToExhaust !== undefined && burn?.minutesToExhaust !== null
            ? Number(burn.minutesToExhaust.toFixed(1))
            : null;

        const peerActiveLeases = snapshot.peerActiveLeases.filter(
          (l) =>
            !l.isOwnOtherDevice &&
            l.expiresAtMs > nowMs &&
            (l.workloadKind === "heavy_swarm" || l.workloadKind === "heavy_goal"),
        ).length;

        const geminiFallbackHint =
          decision.geminiFallbackHint ?? snapshot.geminiFallbackHint ?? null;
        const creditHardLockActive =
          decision.creditHardLockActive ||
          Boolean(snapshot.promptCreditsUnexpectedDrop);

        let recommendation: "proceed" | "caution" | "defer" = "proceed";
        if (snapshot.mode === "personal_bypass") {
          recommendation = "proceed";
        } else if (
          decision.action === "block_terminate" ||
          creditHardLockActive ||
          (remainingPct !== null && remainingPct <= 5) ||
          (etaMinutes !== null &&
            estimatedDurationMin !== undefined &&
            etaMinutes < estimatedDurationMin)
        ) {
          recommendation = "defer";
        } else if (
          peerActiveLeases > 0 ||
          decision.action === "warn_95_sprint" ||
          decision.action === "warn_80_advisory" ||
          (remainingPct !== null && remainingPct < 30) ||
          (workerCount >= 4 && remainingPct !== null && remainingPct < 50) ||
          Boolean(snapshot.spikeAlert?.active)
        ) {
          recommendation = "caution";
        }

        const bucketName = formatBucketLabel(bindingBucketId, loc, true);
        const remLabel = remainingPct !== null ? `${remainingPct}%` : isZh ? "待采样" : "pending";
        const etaPart =
          etaMinutes !== null
            ? isZh
              ? `，预计耗尽 ${etaMinutes} 分钟`
              : `, ETA ~${etaMinutes}m`
            : "";
        const offlineWarning = peerVisibilityBlind
          ? isZh
            ? "离线盲区警告：当前处于纯本地离线模式（未绑定家庭组），无法探测其他家庭成员的重型 /swarm 或 /goal 租约，并发启动仍可能撞车 429 限流（请在「绑定与安全」页绑定家庭中枢）。"
            : "OFFLINE PEER-VISIBILITY BLIND: Running in Local-Only mode (unenrolled); family peer heavy /swarm & /goal leases CANNOT be seen and concurrent runs may collide with HTTP 429 (enroll in the 'Sync & Safety' tab)."
          : null;
        const peerText = peerVisibilityBlind
          ? isZh
            ? "同伴重型租约: 盲区（本地离线未绑定）"
            : "Peer heavy leases: BLIND (offline/unenrolled)"
          : isZh
            ? `同伴重型租约 ${peerActiveLeases}`
            : `Peer heavy leases: ${peerActiveLeases}`;
        const summary = isZh
          ? `[${recommendation.toUpperCase()}] ${bucketName} 剩余 ${remLabel}${etaPart} | ${peerText} | 付费积分硬锁: ${creditHardLockActive ? "激活" : "未触发"}${geminiFallbackHint?.recommended ? ` | ${geminiFallbackHint.reasonZh}` : ""}${offlineWarning ? `\n⚠️ ${offlineWarning}` : ""}`
          : `[${recommendation.toUpperCase()}] ${bucketName} ${remLabel} left${etaPart} | ${peerText} | Credit hard-lock: ${creditHardLockActive ? "ACTIVE" : "clear"}${geminiFallbackHint?.recommended ? ` | ${geminiFallbackHint.reasonEn}` : ""}${offlineWarning ? `\n⚠️ ${offlineWarning}` : ""}`;

        return toStructuredToolResult(summary, {
          recommendation,
          enrolled,
          peerVisibilityBlind,
          offlineWarning,
          bindingBucketId,
          remainingPct,
          etaMinutes,
          peerActiveLeases,
          geminiFallbackHint,
          creditHardLockActive,
          workerCount,
          estimatedDurationMin: estimatedDurationMin ?? null,
          summary,
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale(args?.locale).catch(() => "zh-CN" as const));
      }
    },
  );

  // Tool 6 (NEW `B-45`): `swarm_cost_summary` -> Pseudonymized Swarm tree cost rollups (zero prompts/paths!)
  server.registerTool(
    "swarm_cost_summary",
    {
      title: "Swarm 任务树成本汇总 (Swarm Cost Summary)",
      description:
        "汇总本机近期 Swarm 根会话及子代理树的 Token 消耗与参考费用（已匿名化，不含任何对话正文或文件路径）。",
      inputSchema: {
        limit: z
          .number()
          .int()
          .min(1)
          .max(20)
          .optional()
          .describe("最多返回任务树条数（默认 8）"),
        locale: UiLocaleParamSchema.optional().describe("输出语言: zh-CN 或 en"),
      },
    },
    async (args) => {
      try {
        const config = loadOrCreateLocalConfig(dirs.pluginDataDir);
        const loc = await currentLocale(args?.locale);
        const isZh = loc === "zh-CN";
        const limit = args?.limit ?? 8;
        const cnyRate = config.cnyRate ?? 7.25;
        const rawRollups = runtime.getSwarmTreeRollups(limit);
        const snapshot = rawRollups.length === 0 ? await runtime.getSnapshot() : null;
        const rollups = (
          rawRollups.length > 0 ? rawRollups : (snapshot?.swarmTreeRollups ?? [])
        ).slice(0, limit);

        let totalTokens = 0;
        let totalCostMicroUsd = 0;
        let totalSteps = 0;
        const formattedTrees = rollups.map((r) => {
          totalTokens += r.totalTokens;
          totalCostMicroUsd += r.costMicroUsd;
          totalSteps += r.stepsCount;
          const money = formatUsdAndCny(r.costMicroUsd / 1_000_000, cnyRate);
          return {
            rootSessionKey: r.rootSessionKey.slice(0, 12),
            stepsCount: r.stepsCount,
            totalTokens: r.totalTokens,
            thinkingTokens: r.thinkingTokens,
            compactionTokens: r.compactionTokens,
            costMicroUsd: r.costMicroUsd,
            costUsd: money.usdText,
            costCny: money.cnyText,
          };
        });
        const totalMoney = formatUsdAndCny(totalCostMicroUsd / 1_000_000, cnyRate);

        const text =
          formattedTrees.length === 0
            ? isZh
              ? "本机暂无 Swarm 任务树成本记录。"
              : "No local Swarm tree cost rollups recorded yet."
            : isZh
              ? `本机近 ${formattedTrees.length} 个 Swarm 任务树汇总：共 ${totalSteps} 步 / ${(totalTokens / 1000).toFixed(1)}k tokens / 参考费用 ${totalMoney.combined}`
              : `Recent ${formattedTrees.length} Swarm tree(s): ${totalSteps} steps / ${(totalTokens / 1000).toFixed(1)}k tokens / ref cost ${totalMoney.combined}`;

        return toStructuredToolResult(text, {
          locale: loc,
          treeCount: formattedTrees.length,
          totalSteps,
          totalTokens,
          totalCostMicroUsd,
          totalCostFormatted: totalMoney.combined,
          trees: formattedTrees,
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale(args?.locale).catch(() => "zh-CN" as const));
      }
    },
  );

  // Tool 7 (NEW `B-45`): `lease_manage` -> 180s collision lease & slot queue coordinator
  server.registerTool(
    "lease_manage",
    {
      title: "协同租约与排麦管理 (Lease & Queue Manager)",
      description:
        "查询或操作 180 秒防撞车并发租约（status/acquire/renew/release）与排麦预约队列（reserve/request_grace）。",
      inputSchema: {
        action: z
          .enum(["status", "acquire", "renew", "release", "reserve", "request_grace"])
          .describe("动作类型"),
        workloadKind: WorkloadKindSchema.optional().describe(
          "负载类型: heavy_swarm / heavy_goal / interactive",
        ),
        bucketId: BucketIdSchema.optional().describe("目标模型池（默认 3p-5h）"),
        durationMinutes: z
          .number()
          .int()
          .min(1)
          .max(480)
          .optional()
          .describe("排麦预约时长（分钟，1-480）"),
        leaseId: UuidV4Schema.optional().describe("续约或释放的租约 UUID"),
        targetLeaseId: UuidV4Schema.optional().describe("发送宽限接力提醒的目标租约 UUID"),
        graceSeconds: z
          .number()
          .int()
          .min(10)
          .max(3600)
          .optional()
          .describe("宽限接力等待秒数（默认 180）"),
        locale: UiLocaleParamSchema.optional().describe("输出语言: zh-CN 或 en"),
      },
    },
    async (args) => {
      try {
        const loc = await currentLocale(args?.locale);
        const isZh = loc === "zh-CN";
        const bucketId = args.bucketId ?? "3p-5h";
        const workloadKind = args.workloadKind ?? "heavy_swarm";
        const config = loadOrCreateLocalConfig(dirs.pluginDataDir);
        const enrolled = Boolean(config.familyId && config.hubApiBaseUrl);

        if (args.action === "status") {
          const snap = await runtime.getSnapshot();
          const qRes = enrolled
            ? await runtime.getSlotQueue().catch(() => ({
                slotQueue: snap.slotQueue ?? [],
                serverTimeMs: Date.now(),
              }))
            : { slotQueue: [], serverTimeMs: Date.now() };
          const nowMs = Date.now();
          const activeLeases = snap.peerActiveLeases.filter(
            (l) => l.expiresAtMs > nowMs,
          );
          const peerVisibilityBlind = !enrolled && snap.mode !== "personal_bypass";
          const text = peerVisibilityBlind
            ? isZh
              ? `当前为纯本地离线模式（未绑定家庭组）：无法感知同伴活跃租约与排麦队列（本机缓存租约: ${activeLeases.length}）。请在「绑定与安全」页绑定家庭中枢。`
              : `Local-Only offline mode (unenrolled): family peer leases and slot queue are unavailable (cached local entries: ${activeLeases.length}). Enroll in 'Sync & Safety' to coordinate leases.`
            : isZh
              ? `活跃并发租约: ${activeLeases.length} | 排麦队列: ${qRes.slotQueue.length}`
              : `Active leases: ${activeLeases.length} | Slot queue entries: ${qRes.slotQueue.length}`;
          return toStructuredToolResult(text, {
            ok: true,
            enrolled,
            peerVisibilityBlind,
            action: "status",
            activeLeases,
            slotQueue: qRes.slotQueue,
            serverTimeMs: qRes.serverTimeMs,
          });
        }

        // `P1-8`: Never pretend lease/queue actions succeeded when unenrolled or outside `authorized_family`!
        const currentSnap = await runtime.getSnapshot();
        if (!enrolled || currentSnap.mode !== "authorized_family") {
          const reason = !enrolled ? "not_enrolled" : `mode_${currentSnap.mode}`;
          const offlineText = !enrolled
            ? isZh
              ? `无法执行协同租约动作 [${args.action}]：当前处于纯本地离线模式（尚未绑定家庭组）。180 秒防撞车租约与排麦队列需先在 MCP App「绑定与安全」页粘贴 agy-join:// 串完成入组。`
              : `Cannot execute family lease action [${args.action}]: plugin is in Local-Only offline mode (unenrolled). Open the MCP App 'Sync & Safety' tab and enroll with your agy-join:// package to coordinate 180s family leases.`
            : isZh
              ? `无法执行协同租约动作 [${args.action}]：当前账号处于 ${currentSnap.mode} 模式（仅已授权家庭共享账号支持云端协同租约）。`
              : `Cannot execute family lease action [${args.action}]: active account mode is '${currentSnap.mode}' (cloud leases require an authorized_family seat).`;
          return toStructuredToolResult(offlineText, {
            ok: false,
            offline: !enrolled,
            enrolled,
            mode: currentSnap.mode,
            reason,
            action: args.action,
            bucketId,
            activeLeases: [],
            slotQueue: [],
          });
        }

        if (args.action === "reserve" || args.action === "request_grace") {
          const res = await runtime.slotQueueAction({
            op: args.action,
            bucketId,
            workloadKind,
            durationMinutes: args.durationMinutes ?? 30,
            targetLeaseId: args.targetLeaseId,
            graceSeconds: args.graceSeconds ?? 180,
          });
          const bucketLabel = formatBucketLabel(bucketId, loc, true);
          const text =
            args.action === "reserve"
              ? isZh
                ? `已为「${bucketLabel}」登记 ${args.durationMinutes ?? 30} 分钟错峰排麦预约（当前队列 ${res.slotQueue.length} 项）。`
                : `Reserved ${args.durationMinutes ?? 30}m slot for ${bucketLabel} (${res.slotQueue.length} in queue).`
              : isZh
                ? `已向「${bucketLabel}」当前重任务持有方发送礼貌接力宽限提醒。`
                : `Sent polite handover grace request for ${bucketLabel}.`;
          return toStructuredToolResult(text, {
            action: args.action,
            ok: res.ok,
            enrolled: true,
            queueId: res.queueId ?? null,
            slotQueue: res.slotQueue,
            serverTimeMs: res.serverTimeMs,
          });
        }

        // acquire / renew / release 180s lease via sync pulse
        const snap = await runtime.refreshNow({
          leaseAction: {
            op: args.action,
            bucketId,
            workloadKind,
            leaseId: args.leaseId,
          },
        });
        const bucketLabel = formatBucketLabel(bucketId, loc, true);
        const text = isZh
          ? `已执行租约动作 [${args.action}]（${bucketLabel}），当前活跃租约 ${snap.peerActiveLeases.length} 个。`
          : `Executed lease action [${args.action}] on ${bucketLabel}; active leases: ${snap.peerActiveLeases.length}.`;
        return toStructuredToolResult(text, {
          ok: true,
          enrolled: true,
          action: args.action,
          bucketId,
          activeLeases: snap.peerActiveLeases,
          slotQueue: snap.slotQueue ?? [],
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale(args?.locale).catch(() => "zh-CN" as const));
      }
    },
  );

  // --------------------------------------------------------------------------
  // 3. UI-Private Tools (`visibility: ["app"]` — hidden from LLM tool list!)
  // --------------------------------------------------------------------------
  const updater = new PluginUpdater(resolvedPluginRootDir, dirs.pluginDataDir);
  const APP_ONLY_META = {
    ui: {
      visibility: ["app" as const],
    },
  };

  registerAppTool(server, "ui_plugin_update", {
    title: "Plugin updates", description: "Check and install an official release while idle.",
    inputSchema: { action: z.enum(["status","check","install"]), version: z.string().max(24).optional() },
    _meta: APP_ONLY_META,
  }, async ({ action, version }) => {
    const update = action === "check" ? await updater.check(true)
      : action === "install" ? updater.install(version ?? "") : updater.get();
    return toAppViewToolResult("update", { update });
  });

  registerAppTool(
    server,
    "ui_get_state",
    {
      title: "UI Get State",
      description: "Load current Family Control UI view state.",
      inputSchema: {
        identityOnly: z.boolean().optional(),
        probeIdentity: z.boolean().optional(),
        tab: PanelTabSchema.optional(),
        locale: UiLocaleParamSchema.optional(),
      },
      _meta: APP_ONLY_META,
    },
    async (args) => {
      try {
        if (args?.identityOnly) {
          const snap = await runtime.getSnapshot();
          const update = updater.get();
          return toAppViewToolResult("local_identity", { generation:snap.identityGeneration ?? 0,
            availableVersion: update.phase === "available" ? update.version : undefined,
            mode:snap.mode, pending:Boolean(snap.pendingSwitch), quotaAt:snap.quotaUpdatedAtMs ?? 0 });
        }
        if (args?.probeIdentity) await runtime.refreshNow({identityOnly:true});
        const view = await buildUiAppViewState({
          runtime,
          pluginDataDir: dirs.pluginDataDir,
          pluginRootDir: resolvedPluginRootDir,
          auditFilePath: dirs.auditFilePath,
          activeTab: args?.tab ?? "quota",
          explicitLocale: args?.locale,
          liveHudBridge: options?.liveHudBridgeProvider?.() ?? null,
        });
        return toAppViewToolResult(
          "ok",
          view as unknown as Record<string, unknown>,
        );
      } catch (err) {
        return toErrorToolResult(err, await currentLocale(args?.locale).catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_refresh",
    {
      title: "UI Refresh Telemetry",
      description: "Force an immediate local quota refresh.",
      inputSchema: {
        tab: PanelTabSchema.optional(),
        locale: UiLocaleParamSchema.optional(),
      },
      _meta: APP_ONLY_META,
    },
    async (args) => {
      try {
        const snap = await runtime.refreshNow();
        const view = await buildUiAppViewState({
          runtime,
          pluginDataDir: dirs.pluginDataDir,
          pluginRootDir: resolvedPluginRootDir,
          auditFilePath: dirs.auditFilePath,
          activeTab: args?.tab ?? "quota",
          explicitLocale: args?.locale,
          snapshotOverride: snap,
          liveHudBridge: options?.liveHudBridgeProvider?.() ?? null,
        });
        return toAppViewToolResult(
          snap.quotaError ? "quota_unavailable" : "refreshed",
          view as unknown as Record<string, unknown>,
        );
      } catch (err) {
        return toErrorToolResult(err, await currentLocale(args?.locale).catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_get_roster",
    {
      title: "UI Get Live Family Roster & Permissions",
      description:
        "Fetch real-time family members, locally decrypted v2 permissions/tags/masked emails, plugin install & online status, integrity badges, usage-linked reconciliation, and public fair violation alerts.",
      inputSchema: {},
      _meta: APP_ONLY_META,
    },
    async () => {
      try {
        const before = await runtime.getSnapshot();
        const roster = await runtime.getFamilyRoster();
        const after = await runtime.getSnapshot();
        if (before.identityGeneration !== after.identityGeneration || before.mode !== after.mode ||
            before.pendingSwitch !== after.pendingSwitch) return toAppViewToolResult("identity_changed", {ok:false});
        return toAppViewToolResult("roster_loaded", {
          generation:after.identityGeneration ?? 0,
          ok: true,
          roster,
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale().catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_set_policy",
    {
      title: "UI Update Guardrail, HUD, Threshold & Language Policy",
      description:
        "Persist local language, theme, privacy blur, thresholds, quiet hours, HUD, and lifecycle preferences.",
      inputSchema: {
        locale: UiLocaleParamSchema.optional(),
        zeroCreditBurnEnabled: z.boolean().optional(),
        longTaskGuardEnabled: z.boolean().optional(),
        swarmPreflightMinRemainingPpm: z.number().int().min(0).max(1_000_000).optional(),
        autoDowngradeSwarmModel: z.boolean().optional(),
        fallbackModel: z.string().min(1).max(128).optional(),
        composerHudEnabled: z.boolean().optional(),
        composerCoexistCompact: z.boolean().optional(),
        composerLocalStatsEnabled: z.boolean().optional(),
        sidebarAccountSwitcherEnabled: z.boolean().optional(),
        votePopupEnabled: z.boolean().optional(),
        quietHours: QuietHoursConfigSchema.optional(),
        privacyBlurEnabled: z.boolean().optional(),
        cnyRate: z.number().min(1).max(20).optional(),
        themeOverride: ThemeOverrideSchema.optional(),
        lifecyclePrefs: z
          .object({
            joinDateIso: IsoDateOptionalSchema,
            paidThroughIso: IsoDateOptionalSchema,
            costShareAmount: z.number().min(0).max(100_000).nullable().optional(),
            currency: z.string().max(8).optional(),
          })
          .optional(),
        tab: PanelTabSchema.optional(),
      },
      _meta: APP_ONLY_META,
    },
    async (args) => {
      try {
        const snap = await runtime.updateLocalPolicy({
          locale: args?.locale,
          zeroCreditBurnEnabled: args?.zeroCreditBurnEnabled,
          longTaskGuardEnabled: args?.longTaskGuardEnabled,
          swarmPreflightMinRemainingPpm: args?.swarmPreflightMinRemainingPpm,
          autoDowngradeSwarmModel: args?.autoDowngradeSwarmModel,
          fallbackModel: args?.fallbackModel,
          composerHudEnabled: args?.composerHudEnabled,
          composerCoexistCompact: args?.composerCoexistCompact,
          composerLocalStatsEnabled: args?.composerLocalStatsEnabled,
          sidebarAccountSwitcherEnabled: args?.sidebarAccountSwitcherEnabled,
          votePopupEnabled: args?.votePopupEnabled,
          quietHours: args?.quietHours,
          privacyBlurEnabled: args?.privacyBlurEnabled,
          cnyRate: args?.cnyRate,
          themeOverride: args?.themeOverride,
          lifecyclePrefs: args?.lifecyclePrefs,
        });
        const extPrefs = persistExtendedUiPrefs(dirs.pluginDataDir, {
          composerCoexistCompact: args?.composerCoexistCompact,
          sidebarAccountSwitcherEnabled: args?.sidebarAccountSwitcherEnabled,
          themeOverride: args?.themeOverride,
          lifecyclePrefs: args?.lifecyclePrefs,
        });
        const view = await buildUiAppViewState({
          runtime,
          pluginDataDir: dirs.pluginDataDir,
          pluginRootDir: resolvedPluginRootDir,
          auditFilePath: dirs.auditFilePath,
          activeTab: args?.tab ?? "privacy",
          explicitLocale: args?.locale,
          snapshotOverride: snap,
          liveHudBridge: options?.liveHudBridgeProvider?.() ?? null,
        });
        view.policy.composerCoexistCompact = extPrefs.composerCoexistCompact;
        view.policy.sidebarAccountSwitcherEnabled =
          extPrefs.sidebarAccountSwitcherEnabled;
        view.policy.themeOverride = extPrefs.themeOverride;
        view.lifecyclePrefs = extPrefs.lifecyclePrefs;
        options?.onPolicyUpdated?.();
        return toAppViewToolResult(
          "policy_updated",
          view as unknown as Record<string, unknown>,
        );
      } catch (err) {
        return toErrorToolResult(err, await currentLocale(args?.locale).catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_set_alias",
    {
      title: "UI Set Local Account Alias",
      description:
        "Save a friendly local-only alias label (<=32 chars) for a cached account profile on disk.",
      inputSchema: {
        profileKey: z.string().regex(/^[a-f0-9]{8,64}$/i),
        alias: z.string().max(32),
      },
      _meta: APP_ONLY_META,
    },
    async (args) => {
      try {
        const accountProfiles = setLocalAccountAliasSafe(
          dirs.pluginDataDir,
          args.profileKey,
          args.alias,
        );
        const state = await buildUiAppViewState({
          runtime,
          pluginDataDir: dirs.pluginDataDir,
          pluginRootDir: resolvedPluginRootDir,
          auditFilePath: dirs.auditFilePath,
          activeTab: "switch",
          liveHudBridge: options?.liveHudBridgeProvider?.() ?? null,
        });
        state.accountProfiles = accountProfiles;
        options?.onPolicyUpdated?.();
        return toAppViewToolResult("alias_updated", {
          ok: true,
          accountProfiles,
          state,
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale().catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_remove_profile",
    {
      title: "UI Remove Cached Local Account Profile",
      description:
        "Remove a non-active cached local account profile from local account-profiles.json after user confirmation (`U33`).",
      inputSchema: {
        profileKey: z.string().regex(/^[a-f0-9]{8,64}$/i),
        confirmRemove: z.literal(true),
      },
      _meta: APP_ONLY_META,
    },
    async (args) => {
      try {
        const accountProfiles = removeLocalAccountProfileSafe(
          dirs.pluginDataDir,
          args.profileKey,
        );
        const state = await buildUiAppViewState({
          runtime,
          pluginDataDir: dirs.pluginDataDir,
          pluginRootDir: resolvedPluginRootDir,
          auditFilePath: dirs.auditFilePath,
          activeTab: "switch",
          liveHudBridge: options?.liveHudBridgeProvider?.() ?? null,
        });
        state.accountProfiles = accountProfiles;
        options?.onPolicyUpdated?.();
        return toAppViewToolResult("profile_removed", {
          ok: true,
          accountProfiles,
          state,
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale().catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_enroll_hub",
    {
      title: "UI Enroll Family E2EE Hub",
      description:
        "Derive E2EE subkeys into Win32 CredMan/DPAPI and enroll Ed25519 public key with Family Hub.",
      inputSchema: {
        joinPackage: z.string().max(4096).optional(),
        endpointUrl: z.string().url().max(256).optional(),
        familyId: UuidV4Schema.optional(),
        familyPasskey: z.string().min(12).max(256),
        enrollmentCode: z.string().min(12).max(128).optional(),
        deviceLabel: z.string().max(64).optional(),
        dashboardUrl: z.string().url().max(256).optional(),
      },
      _meta: APP_ONLY_META,
    },
    async (args) => {
      try {
        const invitation = args.joinPackage
          ? decodeJoinPackage(args.joinPackage, { allowLocalhostHttp: options?.allowLocalhostHttp, officeTestOrigin: readOfficeTestOrigin(dirs.pluginDataDir) })
          : args;
        const { endpointUrl, familyId, enrollmentCode, dashboardUrl } = invitation;
        if (!endpointUrl || !familyId || !enrollmentCode || enrollmentCode.length < 12) {
          throw new Error("请粘贴完整的设备邀请。Paste the complete device invitation.");
        }
        const enrollment = await runtime.enrollFamilyHub({
          endpointUrl, familyId, enrollmentCode, dashboardUrl,
          familyPasskey: args.familyPasskey,
          deviceLabel: args.deviceLabel,
        });
        const state = await buildUiAppViewState({
          runtime,
          pluginDataDir: dirs.pluginDataDir,
          pluginRootDir: resolvedPluginRootDir,
          auditFilePath: dirs.auditFilePath,
          activeTab: "privacy",
          liveHudBridge: options?.liveHudBridgeProvider?.() ?? null,
        });
        return toAppViewToolResult("enrolled", {
          enrollment,
          state,
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale().catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_switch_check",
    {
      title: "UI Switch Status Check",
      description: "Query live account switch isolation status from the UI.",
      inputSchema: {
        targetProfile: z.string().regex(/^[a-f0-9]{16}$/).optional(),
        cancel: z.boolean().optional(),
        targetMode: z.enum(["family", "personal"]).optional(),
        refreshHubLeases: z.boolean().optional(),
        locale: UiLocaleParamSchema.optional(),
      },
      _meta: APP_ONLY_META,
    },
    async (args) => {
      try {
        const loc = await currentLocale(args?.locale);
        const intentPath = path.join(dirs.pluginDataDir, "switch-intent.json");
        if (args?.cancel) {
          atomicWriteFileSync(intentPath,"null");
        } else if (args?.targetProfile) {
          const store = readLocalAccountProfiles(path.join(dirs.pluginDataDir,"account-profiles.json"));
          if (!store.profiles.some(p=>p.profileKey===args.targetProfile)) throw new Error("unknown_profile");
          atomicWriteFileSync(intentPath,JSON.stringify({target:args.targetProfile,from:store.activeProfileKey,startedAtMs:Date.now()}));
        }
        const switchSafety = await runtime.checkSwitchSafety({
          locale: loc,
          targetMode: args?.targetMode ?? "family",
          refreshHubLeases: args?.refreshHubLeases,
        });
        const state = await buildUiAppViewState({
          runtime,
          pluginDataDir: dirs.pluginDataDir,
          pluginRootDir: resolvedPluginRootDir,
          auditFilePath: dirs.auditFilePath,
          activeTab: "switch",
          explicitLocale: loc,
          liveHudBridge: options?.liveHudBridgeProvider?.() ?? null,
        });
        return toAppViewToolResult("checked", {
          switchSafety,
          state: {
            ...state,
            switchSafety,
          },
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale(args?.locale).catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_switch_account",
    {
      title: "UI Switch Local Antigravity Account",
      description:
        "Switch to a saved local Antigravity account via the OS Keyring and safely restart Antigravity.",
      inputSchema: {
        profileKey: z.string().regex(/^[a-f0-9]{16}$/i),
        locale: UiLocaleParamSchema.optional(),
      },
      _meta: APP_ONLY_META,
    },
    async (args) => {
      try {
        const loc = await currentLocale(args.locale);
        const switchRes = await switchLocalAccount({
          pluginDataDir: dirs.pluginDataDir,
          pluginRootDir: resolvedPluginRootDir,
          profileKey: args.profileKey.toLowerCase(),
        });
        const state = await buildUiAppViewState({
          runtime,
          pluginDataDir: dirs.pluginDataDir,
          pluginRootDir: resolvedPluginRootDir,
          auditFilePath: dirs.auditFilePath,
          activeTab: "switch",
          explicitLocale: loc,
          liveHudBridge: options?.liveHudBridgeProvider?.() ?? null,
        });
        if (!switchRes.ok) {
          throw new Error(switchRes.message || switchRes.errorCode || "switch_failed");
        }
        return toAppViewToolResult("account_switching", {
          ok: true,
          profileKey: switchRes.profileKey,
          relaunching: switchRes.relaunching ?? false,
          unchanged: switchRes.unchanged ?? false,
          state,
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale(args?.locale).catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_request_grant",
    {
      title: "UI Request Temporary Quota Override",
      description:
        "Submit an E2EE temporary quota override request for the current window.",
      inputSchema: {
        bucketId: BucketIdSchema,
        selfBoost: z.boolean().optional(),
        extraPpm: z.number().int().min(10_000).max(1_000_000),
        reason: z.string().max(240).optional(),
      },
      _meta: APP_ONLY_META,
    },
    async (args) => {
      try {
        const grantResult = await runtime.requestQuotaOverride({
          selfBoost:args.selfBoost,
          bucketId: args.bucketId,
          extraPpm: args.extraPpm,
          reason: args.reason,
        });
        const state = await buildUiAppViewState({
          runtime,
          pluginDataDir: dirs.pluginDataDir,
          pluginRootDir: resolvedPluginRootDir,
          auditFilePath: dirs.auditFilePath,
          activeTab: args.selfBoost ? "quota" : "chat",
          liveHudBridge: options?.liveHudBridgeProvider?.() ?? null,
        });
        // `B-28`: Use `toAppViewToolResult` so UI iframe retains `accountProfiles[].email`!
        return toAppViewToolResult(grantResult.message, {
          grantResult,
          state,
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale().catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_list_grants",
    {
      title: "UI List Majority-Vote Override Grants",
      description:
        "Fetch decrypted pending/recent quota override grants for authorized family members (`B-05`, `U08`).",
      inputSchema: {},
      _meta: APP_ONLY_META,
    },
    async () => {
      try {
        const grants = await runtime.listGrantsDecrypted();
        return toStructuredToolResult("grants_loaded", { grants });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale().catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_vote_grant",
    {
      title: "UI Vote on Quota Override Grant",
      description:
        "Cast a signed 1-person-1-vote approve/reject decision on a pending family override grant (`B-05`).",
      inputSchema: {
        grantId: UuidV4Schema,
        vote: z.enum(["approve", "reject"]),
      },
      _meta: APP_ONLY_META,
    },
    async (args) => {
      try {
        // `B-05`: Pass `{ grantId, vote }` object strictly matching `FamilyControlRuntime.voteOnGrant`!
        const voteResult = await runtime.voteOnGrant({
          grantId: args.grantId,
          vote: args.vote,
        });
        const state = await buildUiAppViewState({
          runtime,
          pluginDataDir: dirs.pluginDataDir,
          pluginRootDir: resolvedPluginRootDir,
          auditFilePath: dirs.auditFilePath,
          activeTab: "chat",
          liveHudBridge: options?.liveHudBridgeProvider?.() ?? null,
        });
        // `B-28`: Use `toAppViewToolResult` so UI iframe retains `accountProfiles[].email`!
        return toAppViewToolResult("voted", { voteResult, state });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale().catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_withdraw_grant",
    {
      title: "UI Withdraw Own Pending Override Grant",
      description:
        "Withdraw a pending quota override grant originally requested by the current member (`B-23`, `U08`).",
      inputSchema: {
        grantId: UuidV4Schema,
      },
      _meta: APP_ONLY_META,
    },
    async (args) => {
      try {
        const withdrawResult = await runtime.withdrawGrant(args.grantId);
        const grants = await runtime.listGrantsDecrypted().catch(() => []);
        const state = await buildUiAppViewState({
          runtime,
          pluginDataDir: dirs.pluginDataDir,
          pluginRootDir: resolvedPluginRootDir,
          auditFilePath: dirs.auditFilePath,
          activeTab: "chat",
          liveHudBridge: options?.liveHudBridgeProvider?.() ?? null,
        });
        return toAppViewToolResult("withdrawn", {
          withdrawResult,
          grants,
          state,
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale().catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_slot_queue_list",
    {
      title: "UI List Heavy Workload Slot Queue",
      description: "Fetch active family heavy-task slot queue reservations.",
      inputSchema: {},
      _meta: APP_ONLY_META,
    },
    async () => {
      try {
        const res = await runtime.getSlotQueue();
        return toStructuredToolResult("slot_queue_loaded", res);
      } catch (err) {
        return toErrorToolResult(err, await currentLocale().catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_slot_queue_action",
    {
      title: "UI Slot Queue Reserve / Release / Grace Request",
      description:
        "Reserve a heavy workload slot, release an own reservation, or request a polite handover grace period.",
      inputSchema: {
        op: z.enum(["reserve", "release", "request_grace"]),
        bucketId: BucketIdSchema,
        workloadKind: WorkloadKindSchema.optional(),
        durationMinutes: z.number().int().min(1).max(480).optional(),
        targetLeaseId: UuidV4Schema.optional(),
        graceSeconds: z.number().int().min(10).max(3600).optional(),
      },
      _meta: APP_ONLY_META,
    },
    async (args) => {
      try {
        const queueResult = await runtime.slotQueueAction({
          op: args.op,
          bucketId: args.bucketId,
          workloadKind: args.workloadKind ?? "heavy_swarm",
          durationMinutes: args.durationMinutes,
          targetLeaseId: args.targetLeaseId,
          graceSeconds: args.graceSeconds,
        });
        const state = await buildUiAppViewState({
          runtime,
          pluginDataDir: dirs.pluginDataDir,
          pluginRootDir: resolvedPluginRootDir,
          auditFilePath: dirs.auditFilePath,
          activeTab: "quota",
          liveHudBridge: options?.liveHudBridgeProvider?.() ?? null,
        });
        state.slotQueue = queueResult.slotQueue;
        return toAppViewToolResult("slot_queue_updated", {
          queueResult,
          slotQueue: queueResult.slotQueue,
          state,
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale().catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_chat_rooms",
    {
      title: "UI List 6-Member E2EE Chat Rooms",
      description:
        "Fetch decrypted family E2EE group chat rooms and family seat roster.",
      inputSchema: {},
      _meta: APP_ONLY_META,
    },
    async () => {
      try {
        const data = await runtime.listChatRoomsDecrypted();
        return toStructuredToolResult("chat_rooms_loaded", {
          rooms: data.rooms,
          familyMembers: data.familyMembers,
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale().catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_chat_create",
    {
      title: "UI Create E2EE Group Chat Room",
      description:
        "Create a standalone E2EE group chat room inviting up to 6 family members.",
      inputSchema: {
        roomName: z.string().min(1).max(64),
        memberAccountBlindIds: z
          .array(z.string().regex(/^[0-9a-f]{64}$/))
          .min(1)
          .max(6),
      },
      _meta: APP_ONLY_META,
    },
    async (args) => {
      try {
        const res = await runtime.createChatRoomEncrypted({
          roomName: args.roomName,
          memberAccountBlindIds: args.memberAccountBlindIds,
        });
        return toStructuredToolResult("chat_room_created", res);
      } catch (err) {
        return toErrorToolResult(err, await currentLocale().catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_chat_msgs",
    {
      title: "UI List E2EE Chat Messages",
      description:
        "Fetch and locally decrypt messages for a family E2EE group chat room.",
      inputSchema: {
        roomId: UuidV4Schema,
        keyVersion: z.number().int().min(1).max(1000).optional(),
        limit: z.number().int().min(1).max(100).optional(),
      },
      _meta: APP_ONLY_META,
    },
    async (args) => {
      try {
        const messages = await runtime.listChatMessagesDecrypted(
          args.roomId,
          args.keyVersion ?? 1,
          args.limit ?? 50,
        );
        // App-only local decrypted E2EE messages: bypass `stripForbiddenKeysRecursive`
        // (which strips top-level `messages` for outbound zero-exfiltration) while
        // strictly enforcing the 1 MiB MCP Apps CallToolResult cap.
        return {
          content: [{ type: "text", text: "chat_messages_loaded" }],
          structuredContent: clampPayloadToOneMiB({ messages }),
        };
      } catch (err) {
        return toErrorToolResult(err, await currentLocale().catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_chat_send",
    {
      title: "UI Send E2EE Chat Message",
      description:
        "Encrypt and send a message (<=1,000 chars) to a 6-member E2EE family group chat room.",
      inputSchema: {
        roomId: UuidV4Schema,
        text: z.string().min(1).max(MAX_CHAT_PLAINTEXT_CHARS),
        msgKind: z.enum(["text", "quota_card", "grant_ref"]).optional(),
        keyVersion: z.number().int().min(1).max(1000).optional(),
      },
      _meta: APP_ONLY_META,
    },
    async (args) => {
      try {
        const res = await runtime.sendChatMessageEncrypted({
          roomId: args.roomId,
          text: args.text,
          msgKind: args.msgKind,
          keyVersion: args.keyVersion,
        });
        return toStructuredToolResult("chat_sent", res);
      } catch (err) {
        return toErrorToolResult(err, await currentLocale().catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_web_handoff",
    {
      title: "UI Issue PIN-less Web Claim Link",
      description:
        "Generate a single-use 5-minute PIN-less seat-claim URL (`{ url, expiresAtMs }`) for the Family Web Console (`B-05`, `U04`).",
      inputSchema: {},
      _meta: APP_ONLY_META,
    },
    async () => {
      try {
        const res = await runtime.issueWebHandoffLink();
        return toStructuredToolResult("handoff_issued", {
          url: res.url,
          dashboardUrl: res.dashboardUrl,
          handoffToken: res.handoffToken,
          expiresAtMs: res.expiresAtMs,
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale().catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_local_stats",
    {
      title: "UI Read Local-Only Session Stats",
      description:
        "Read local-only context window, speed stats & Prompt Cache savings (never uploaded to any server).",
      inputSchema: {},
      _meta: APP_ONLY_META,
    },
    async () => {
      try {
        const config = loadOrCreateLocalConfig(dirs.pluginDataDir);
        const telemetry = runtime.getLocalSessionTelemetry();
        const cacheSavings = computeLocalCacheSavings(
          telemetry,
          config.cnyRate ?? 7.25,
        );
        return toStructuredToolResult("local_stats_loaded", {
          localOnly: true,
          neverUploaded: true,
          telemetry,
          cacheSavings,
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale().catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_audit_log",
    {
      title: "UI Read Outbound Audit Log",
      description:
        "Read recent outbound-audit.jsonl packets for transparency inspection.",
      inputSchema: {
        limit: z.number().int().min(1).max(100).optional(),
      },
      _meta: APP_ONLY_META,
    },
    async (args) => {
      try {
        const limit = args?.limit ?? 25;
        const report = await runtime.readOutboundAuditLog(limit);
        const check = verifyAuditEntriesZeroPii(report.entries);
        return toAppViewToolResult("audit_loaded", {
          entries: report.entries,
          totalBytes: report.totalBytes,
          auditPathLabel: AUDIT_PATH_DISPLAY_LABEL,
          auditFileUri: report.auditFilePath
            ? pathToFileURL(report.auditFilePath).href
            : null,
          zeroPiiVerified: check.verified,
          checkedCount: check.checkedCount,
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale().catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_dry_run_pulse",
    {
      title: "UI Dry-Run Sync Pulse Preview",
      description:
        "Generate a zero-network dry-run /api/v1/sync/pulse envelope and log it to outbound-audit.jsonl.",
      inputSchema: {},
      _meta: APP_ONLY_META,
    },
    async () => {
      try {
        const dryRunPreview = await generateDryRunPreview({
          runtime,
          pluginDataDir: dirs.pluginDataDir,
          auditFilePath: dirs.auditFilePath,
        });
        const state = await buildUiAppViewState({
          runtime,
          pluginDataDir: dirs.pluginDataDir,
          pluginRootDir: resolvedPluginRootDir,
          auditFilePath: dirs.auditFilePath,
          activeTab: "privacy",
          dryRunPreview,
          liveHudBridge: options?.liveHudBridgeProvider?.() ?? null,
        });
        // `B-28`: Use `toAppViewToolResult` so UI iframe retains `accountProfiles[].email`!
        return toAppViewToolResult("dry_run_generated", {
          dryRunPreview,
          state,
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale().catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_self_erase",
    {
      title: "UI Cryptographic Self-Erase & Leave Family",
      description:
        "Execute signed remote device erasure and shred local Win32 CredMan/DPAPI keys (`B-19`).",
      inputSchema: {
        confirmErase: z.literal(true),
        forceLocalOnly: z.boolean().optional(),
      },
      _meta: APP_ONLY_META,
    },
    async (args) => {
      try {
        const eraseResult = await runtime.selfEraseAndLeaveFamily({
          forceLocalOnly: args.forceLocalOnly,
        });
        const state = await buildUiAppViewState({
          runtime,
          pluginDataDir: dirs.pluginDataDir,
          pluginRootDir: resolvedPluginRootDir,
          auditFilePath: dirs.auditFilePath,
          activeTab: "privacy",
          liveHudBridge: options?.liveHudBridgeProvider?.() ?? null,
        });
        return toAppViewToolResult("erased", {
          eraseResult,
          state,
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale().catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_health_doctor",
    {
      title: "UI Run Local Health Doctor & Redacted Diagnostics",
      description:
        "Run comprehensive local diagnostics (Node, LS latency, lsSchemaHealth, Hook freshness, Sidecar heartbeat, optional Passive CDP HUD `isAttached`, Cloud sync, clock offset) and return Zero-PII redacted JSON (`U23`).",
      inputSchema: {
        checkCloud: z.boolean().optional(),
        locale: UiLocaleParamSchema.optional(),
      },
      _meta: APP_ONLY_META,
    },
    async (args) => {
      try {
        const loc = await currentLocale(args?.locale);
        const isEn = loc === "en";
        const baseReport = await runHealthDoctor({
          pluginDataDir: dirs.pluginDataDir,
          localAppDataDir: dirs.localAppDataDir,
          userHomeDir: options?.userHomeDir,
          appDataDir: options?.appDataDir,
          locale: loc,
          fetchImpl: fetchFn,
          checkCloudConnectivity: args?.checkCloud ?? true,
          checkSafetyLogs: true,
          allowLocalhostHttp: options?.allowLocalhostHttp,
        });

        const sidecarHud = readSidecarHudStatus(dirs.pluginDataDir, {
          liveHudBridge: options?.liveHudBridgeProvider?.() ?? null,
          realtimeWsConnected: Boolean(runtime.isRealtimeWsConnected?.()),
        });

        // Merge live `sidecar-heartbeat.json` + in-process HUD bridge attachment cleanly
        const mergedChecks: HealthDoctorCheck[] = baseReport.checks.map((c) => {
          if (c.id === "sidecar_alive" && sidecarHud.sidecarAlive) {
            const ageSec =
              sidecarHud.sidecarHeartbeatMs !== null
                ? Math.max(0, Math.round((Date.now() - sidecarHud.sidecarHeartbeatMs) / 1000))
                : null;
            return {
              ...c,
              status: "ok",
              summary: isEn
                ? `Background sidecar active${sidecarHud.sidecarVersion ? ` (v${sidecarHud.sidecarVersion})` : ""}`
                : `后台同步守护进程运行中${sidecarHud.sidecarVersion ? `（v${sidecarHud.sidecarVersion}）` : ""}`,
              metrics: {
                ...(c.metrics ?? {}),
                alive: true,
                wsConnected: sidecarHud.realtimeWsConnected,
                heartbeatAgeSeconds: ageSec,
              },
            };
          }
          if (c.id === "hud_passive_cdp") {
            return {
              ...c,
              status: "ok",
              summary: sidecarHud.hudAttached
                ? isEn
                  ? `Optional passive CDP HUD attached (${sidecarHud.activeTargets} target(s))`
                  : `可选被动 CDP 输入框悬浮条已附着（${sidecarHud.activeTargets} 个窗口）`
                : isEn
                  ? "Optional passive CDP HUD not attached (native MCP App & Hooks unaffected)"
                  : "可选被动 CDP 输入框悬浮条未附着（不影响原生 MCP 控制舱与 Hooks 护栏）",
              metrics: {
                optionalEnhancement: true,
                attached: sidecarHud.hudAttached,
                activeTargets: sidecarHud.activeTargets,
              },
            };
          }
          return c;
        });

        const overallStatus: HealthDoctorReport["overallStatus"] = mergedChecks.some(
          (c) => c.status === "error",
        )
          ? "error"
          : mergedChecks.some((c) => c.status === "warning")
            ? "warning"
            : "healthy";

        const redactedPayload = {
          schemaVersion: 1,
          coreVersion: baseReport.coreVersion,
          appVersion: APP_VERSION,
          generatedAtMs: baseReport.generatedAtMs,
          platform: baseReport.platform,
          overallStatus,
          hudAttached: sidecarHud.hudAttached,
          realtimeWsConnected: sidecarHud.realtimeWsConnected,
          checks: mergedChecks.map((c) => ({
            id: c.id,
            status: c.status,
            metrics: c.metrics ?? {},
          })),
        };
        assertZeroForbiddenOutboundData(redactedPayload, "$.uiHealthDoctor");
        const redactedDiagnosticsJson = JSON.stringify(redactedPayload, null, 2);

        const report: HealthDoctorReport = {
          ...baseReport,
          overallStatus,
          checks: mergedChecks,
          redactedDiagnosticsJson,
        };

        return toStructuredToolResult("health_doctor_ready", {
          report,
          sidecarHud,
          hudAttached: sidecarHud.hudAttached,
          redactedDiagnosticsJson,
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale(args?.locale).catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_parse_join_package",
    {
      title: "UI Parse Join Package & Test Hub Connection",
      description:
        "Decode an `agy-join://v1/...` onboarding package and optionally verify `/healthz` reachability (`U05`).",
      inputSchema: {
        raw: z.string().max(4096).optional(),
        endpointUrl: z.string().url().max(256).optional(),
        testConnection: z.boolean().optional(),
        locale: UiLocaleParamSchema.optional(),
      },
      _meta: APP_ONLY_META,
    },
    async (args) => {
      try {
        const loc = await currentLocale(args?.locale);
        const isZh = loc === "zh-CN";
        let parsed: ReturnType<typeof decodeJoinPackage> | null = null;
        if (args.raw && args.raw.trim().length > 0) {
          parsed = decodeJoinPackage(args.raw, {
            officeTestOrigin: readOfficeTestOrigin(dirs.pluginDataDir),
            allowLocalhostHttp: options?.allowLocalhostHttp,
          });
        }
        const targetEndpoint = (
          parsed?.endpointUrl ??
          args.endpointUrl ??
          ""
        )
          .trim()
          .replace(/\/+$/, "");

        const likelyDashboardUrl = targetEndpoint
          ? detectLikelyDashboardUrl(targetEndpoint)
          : false;

        let connectionTest: {
          tested: boolean;
          reachable: boolean;
          statusCode: number | null;
          latencyMs: number;
          message: string;
        } | null = null;

        if (args.testConnection && targetEndpoint) {
          let parsedUrl: URL;
          try {
            parsedUrl = new URL(targetEndpoint);
          } catch {
            throw new Error(isZh ? "无效的同步接口地址。" : "Invalid endpoint URL.");
          }
          const isHttps = parsedUrl.protocol === "https:";
          const isLocalAllowed =
            Boolean(options?.allowLocalhostHttp) &&
            parsedUrl.protocol === "http:" &&
            isLoopbackHost(parsedUrl.hostname);
          const officeTestOrigin = readOfficeTestOrigin(dirs.pluginDataDir, targetEndpoint);
          if (!isHttps && !isLocalAllowed && !officeTestOrigin) {
            throw new Error(
              isZh ? "同步接口地址必须使用 https://" : "Endpoint URL must use https://",
            );
          }

          const healthPath = officeTestOrigin ? "/health" : "/healthz";
          const startMs = Date.now();
          let statusCode: number | null = null;
          let reachable = false;
          try {
            const { response } = await auditedFetch({
              method: "GET", url: `${targetEndpoint}${healthPath}`, timeoutMs: 4000, officeTestOrigin,
              auditFilePath: dirs.auditFilePath, allowLocalhostHttp: options?.allowLocalhostHttp,
              proxyUrl: loadOrCreateLocalConfig(dirs.pluginDataDir).proxyUrl,
              fetchImpl: options?.fetchImpl,
            });
            statusCode = response?.status ?? null;
            reachable = Boolean(response?.ok && !response.headers.get("content-type")?.toLowerCase().includes("text/html"));
          } catch (error) {
            if (error instanceof ProxyAuthenticationError) throw error;
            reachable = false;
          }
          const latencyMs = Math.max(0, Date.now() - startMs);
          connectionTest = {
            tested: true,
            reachable,
            statusCode,
            latencyMs,
            message: reachable
              ? isZh
                ? `连接测试通过（HTTP ${statusCode}，延迟 ${latencyMs}ms）。`
                : `Connection test passed (HTTP ${statusCode}, ${latencyMs}ms).`
              : likelyDashboardUrl
                ? isZh
                  ? "连接异常：该地址似乎是网页看板域名，请改填 Agent API 同步域名（如 agy-api.*）。"
                  : "Connection failed: this looks like a Web Dashboard domain; use the Agent API endpoint (e.g. agy-api.*)."
                : isZh
                  ? `无法连通 ${healthPath}（HTTP ${statusCode ?? "离线"}，耗时 ${latencyMs}ms），请检查网络或代理设置。`
                  : `Unable to reach ${healthPath} (HTTP ${statusCode ?? "offline"}, ${latencyMs}ms). Check network or proxy.`,
          };
        }

        return toStructuredToolResult("join_package_parsed", {
          ok: true,
          parsed,
          likelyDashboardUrl,
          warning: likelyDashboardUrl
            ? isZh
              ? "提示：检测到的域名类似网页控制台域名，请确认同步接口为 Agent API 地址（如 agy-api.*）。"
              : "Warning: endpoint looks like a Web Dashboard domain; confirm it is the Agent API endpoint."
            : null,
          connectionTest,
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale(args?.locale).catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_copy_status_card",
    {
      title: "UI Format Zero-PII Status Card",
      description:
        "Generate a formatted Zero-PII family quota status card ready to copy into WeChat / QQ / Telegram / Discord (`U28`).",
      inputSchema: {
        locale: UiLocaleParamSchema.optional(),
      },
      _meta: APP_ONLY_META,
    },
    async (args) => {
      try {
        const loc = await currentLocale(args?.locale);
        const snapshot = await runtime.getSnapshot();
        const text = formatZeroPiiStatusCard(snapshot, {
          locale: loc,
          nowMs: Date.now(),
        });
        return toStructuredToolResult("status_card_ready", {
          ok: true,
          locale: loc,
          text,
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale(args?.locale).catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_disk_cleanup_scan",
    {
      title: "UI Scan Conversations Disk Usage",
      description:
        "Scan local Antigravity conversations/ and brain/ storage size (>2 GiB alert) and list stale (>30d) conversations (`N-09`).",
      inputSchema: {
        staleDays: z.number().int().min(1).max(365).optional(),
      },
      _meta: APP_ONLY_META,
    },
    async (args) => {
      try {
        const report = scanConversationsDiskUsage({
          userHomeDir: options?.userHomeDir,
          staleDays: args?.staleDays ?? 30,
        });
        return toStructuredToolResult("disk_scan_ready", {
          ok: true,
          totalBytes: report.totalBytes,
          conversationsBytes: report.conversationsBytes,
          brainBytes: report.brainBytes,
          thresholdBytes: report.thresholdBytes,
          exceedsThreshold: report.exceedsThreshold,
          staleDays: report.staleDays,
          totalConversationsCount: report.totalConversationsCount,
          staleCount: report.staleCount,
          staleTotalBytes: report.staleTotalBytes,
          staleConversationIds: report.conversations
            .filter((c) => c.isOlderThanStaleDays)
            .slice(0, 50)
            .map((c) => c.conversationId),
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale().catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_archive_old_conversations",
    {
      title: "UI Reversibly Archive Stale Conversations",
      description:
        "Safely mark stale (>30d) local conversations as `archived: true` while read-merging existing tags via LS RPC — NEVER deletes conversations (`N-09`).",
      inputSchema: {
        conversationIds: z.array(z.string().min(8).max(128)).max(50).optional(),
        staleDays: z.number().int().min(1).max(365).optional(),
        dryRun: z.boolean().optional(),
      },
      _meta: APP_ONLY_META,
    },
    async (args) => {
      try {
        const loc = await currentLocale();
        const conn = await discoverLocalLanguageServer({
          userHomeDir: options?.userHomeDir,
          appDataDir: options?.appDataDir,
          localAppDataDir: dirs.localAppDataDir,
          fetchImpl: fetchFn,
        });
        if (!conn) {
          throw new Error("ls_offline");
        }
        let targetIds = args?.conversationIds ?? [];
        if (targetIds.length === 0) {
          const scan = scanConversationsDiskUsage({
            userHomeDir: options?.userHomeDir,
            staleDays: args?.staleDays ?? 30,
          });
          targetIds = scan.conversations
            .filter((c) => c.isOlderThanStaleDays)
            .slice(0, 30)
            .map((c) => c.conversationId);
        }
        const result = await archiveOldConversationsSafely({
          conn,
          conversationIds: targetIds,
          archive: true,
          dryRun: args?.dryRun === true,
          lsOptions: { fetchImpl: fetchFn },
        });
        const msg =
          loc === "zh-CN"
            ? `已可逆归档 ${result.archivedCount}/${result.processedCount} 个旧会话（保留原有标签，未删除任何历史数据）。`
            : `Reversibly archived ${result.archivedCount}/${result.processedCount} stale conversation(s) with preserved tags (zero deletions).`;
        return toStructuredToolResult(msg, {
          ok: true,
          dryRun: result.dryRun,
          processedCount: result.processedCount,
          archivedCount: result.archivedCount,
          failedCount: result.failedCount,
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale().catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_swarm_tree_rollups",
    {
      title: "UI Read Local Swarm Tree Cost Rollups",
      description:
        "Load recent Swarm tree billing rollups and local Prompt Cache savings (USD/CNY) for the global view chart (`D-13`).",
      inputSchema: {
        limit: z.number().int().min(1).max(20).optional(),
      },
      _meta: APP_ONLY_META,
    },
    async (args) => {
      try {
        const config = loadOrCreateLocalConfig(dirs.pluginDataDir);
        const cnyRate = config.cnyRate ?? 7.25;
        const rollups = runtime.getSwarmTreeRollups(args?.limit ?? 12);
        const telemetry = runtime.getLocalSessionTelemetry();
        const cacheSavings = computeLocalCacheSavings(telemetry, cnyRate);
        const totalCostMicroUsd = rollups.reduce((acc, r) => acc + r.costMicroUsd, 0);
        return toStructuredToolResult("swarm_rollups_loaded", {
          ok: true,
          cnyRate,
          rollups,
          totalFormatted: formatUsdAndCny(totalCostMicroUsd / 1_000_000, cnyRate),
          cacheSavings,
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale().catch(() => "zh-CN" as const));
      }
    },
  );

  registerAppTool(
    server,
    "ui_safety_stats",
    {
      title: "UI Read Local 429 & Safety Classifier Stats",
      description:
        "Read local-only incremental 429 / Safety Classifier enum counters and Prompt Cache savings (USD/CNY).",
      inputSchema: {},
      _meta: APP_ONLY_META,
    },
    async () => {
      try {
        const config = loadOrCreateLocalConfig(dirs.pluginDataDir);
        const safetyStats = readLocalSafetyStats(dirs.pluginDataDir, {
          userHomeDir: options?.userHomeDir,
          appDataDir: options?.appDataDir,
          localAppDataDir: dirs.localAppDataDir,
        });
        const telemetry = runtime.getLocalSessionTelemetry();
        const cacheSavings = computeLocalCacheSavings(
          telemetry,
          config.cnyRate ?? 7.25,
        );
        return toStructuredToolResult("safety_stats_loaded", {
          ok: true,
          localOnly: true,
          safetyStats,
          cacheSavings,
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale().catch(() => "zh-CN" as const));
      }
    },
  );

  // Tool UI-31 (`P0-8`): `ui_clear_tamper_state` -> Non-sticky local tamper recovery when manifest & seals pass
  registerAppTool(
    server,
    "ui_clear_tamper_state",
    {
      title: "UI Verify & Clear Recovered Tamper State",
      description:
        "Re-verify local build manifest and state seals; if all checks pass, clear stale stateTamperDetected state.",
      inputSchema: {
        tab: PanelTabSchema.optional(),
        locale: UiLocaleParamSchema.optional(),
      },
      _meta: APP_ONLY_META,
    },
    async (args) => {
      try {
        const result = runtime.clearRecoveredTamperState
          ? await runtime.clearRecoveredTamperState()
          : { cleared: false, stateTamperDetected: false };
        const view = await buildUiAppViewState({
          runtime,
          pluginDataDir: dirs.pluginDataDir,
          pluginRootDir: resolvedPluginRootDir,
          auditFilePath: dirs.auditFilePath,
          activeTab: (args?.tab as PanelTabId | undefined) ?? "privacy",
          explicitLocale: args?.locale,
          liveHudBridge: options?.liveHudBridgeProvider?.() ?? null,
        });
        return toAppViewToolResult("tamper_state_checked", {
          ok: !result.stateTamperDetected,
          cleared: result.cleared,
          stateTamperDetected: result.stateTamperDetected,
          state: view,
        });
      } catch (err) {
        return toErrorToolResult(err, await currentLocale(args?.locale).catch(() => "zh-CN" as const));
      }
    },
  );

  // Sanity guards:
  // - All model-visible tools fit under the strict 46-char LLM function-calling budget
  // - All tools (including `visibility: ["app"]`) fit strictly under the 64-char platform cap
  for (const name of MODEL_VISIBLE_TOOL_NAMES) {
    const fullName = `${MCP_PLUGIN_TOOL_PREFIX}${name}`;
    if (fullName.length > 46) {
      throw new Error(
        `Model-visible MCP tool identifier "${fullName}" (${fullName.length} chars) exceeds 46-char strict budget`,
      );
    }
  }
  for (const name of UI_ONLY_TOOL_NAMES) {
    const fullName = `${MCP_PLUGIN_TOOL_PREFIX}${name}`;
    if (fullName.length > 64) {
      throw new Error(
        `UI-only MCP tool identifier "${fullName}" (${fullName.length} chars) exceeds 64-char cap`,
      );
    }
  }

  return {
    server,
    runtime,
    pluginDataDir: dirs.pluginDataDir,
    auditFilePath: dirs.auditFilePath,
    appHtmlPath,
    updater,
  };
}

export const SIDECAR_OWNERSHIP_STALE_MS = 30_000;

/**
 * Checks whether the Monitor Sidecar (`sidecars/monitor/main.mjs`) currently owns background
 * identity watching & passive-CDP HUD attachment (live PID via `process.kill(pid, 0)` or fresh
 * heartbeat `< 30s`), avoiding duplicate watchers and HUD lock contention (`03-P1-4`).
 */
export function isSidecarHeartbeatFreshForOwnership(
  pluginDataDir: string,
  nowMs: number = Date.now(),
  staleMs: number = SIDECAR_OWNERSHIP_STALE_MS,
): boolean {
  try {
    const hbPath = path.join(pluginDataDir, "sidecar-heartbeat.json");
    if (!fs.existsSync(hbPath)) {
      return false;
    }
    const st = fs.statSync(hbPath);
    if (!st.isFile() || st.size > 16 * 1024) {
      return false;
    }
    const parsed = JSON.parse(fs.readFileSync(hbPath, "utf8")) as Record<string, unknown> | null;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return false;
    }
    const rawPid = typeof parsed.pid === "number" ? parsed.pid : null;
    if (rawPid !== null && Number.isInteger(rawPid) && rawPid > 0) {
      try {
        process.kill(rawPid, 0);
        return true;
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code === "EPERM") {
          return true;
        }
        // Fall through to timestamp freshness check (e.g. synthetic test fixtures)
      }
    }
    const rawTs =
      typeof parsed.heartbeatMs === "number"
        ? parsed.heartbeatMs
        : typeof parsed.heartbeatAtMs === "number"
          ? parsed.heartbeatAtMs
          : typeof parsed.updatedAtMs === "number"
            ? parsed.updatedAtMs
            : null;
    if (rawTs === null || !Number.isFinite(rawTs)) {
      return false;
    }
    return nowMs - rawTs < staleMs && rawTs <= nowMs + 60_000;
  } catch {
    return false;
  }
}

export async function startStdioMcpServer(
  options?: CreateFamilyControlMcpServerOptions,
): Promise<void> {
  let hudBridge: {
    pushNow?: () => void;
    stop?: () => void;
    isAttached?: () => boolean;
    getAttachedTargetCount?: () => number;
    getAttachedCount?: () => number;
  } | null = null;

  const created = await createFamilyControlMcpServer({
    ...options,
    enableRealtimeWs: options?.enableRealtimeWs ?? true,
    liveHudBridgeProvider: () => hudBridge,
    onPolicyUpdated: () => {
      options?.onPolicyUpdated?.();
      hudBridge?.pushNow?.();
    },
  });
  const { server, runtime, pluginDataDir } = created;

  // Coordinate background ownership with Monitor Sidecar (`03-P1-4`):
  // - Skip starting duplicate identity watcher & passive-CDP HUD bridge when sidecar heartbeat is fresh (<30s).
  // - Automatically fail over if sidecar heartbeat goes stale (>=30s), and yield back if sidecar recovers!
  const tmpNorm = path.resolve(os.tmpdir()).toLowerCase();
  const dataNorm = path.resolve(pluginDataDir).toLowerCase();
  const isTempTest = dataNorm.startsWith(tmpNorm);
  let backupWatcherActive = false;
  let hudStartInFlight = false;
  let sidecarHbWatcher: fs.FSWatcher | null = null;
  let sidecarHbDebounce: ReturnType<typeof setTimeout> | null = null;

  // The sidecar uses a short-lived sync worker. This long-lived process owns
  // the websocket and follows completed identity transitions from that worker.
  let realtimeDebounce: ReturnType<typeof setTimeout> | null = null;
  let realtimeKey = "";
  const reconcileRealtime = async () => {
    if (options?.enableRealtimeWs === false || !runtime.reconcileRealtime) return;
    const s = await runtime.getSnapshot();
    const key = JSON.stringify([s.identityGeneration, s.mode, s.pendingSwitch,
      s.syncHealth?.authRevoked, s.realtimeAvailable, Boolean(s.quotaUpdatedAtMs)]);
    if (realtimeKey === key) return;
    realtimeKey = key;
    try { await runtime.reconcileRealtime(); }
    catch { if (realtimeKey === key) realtimeKey = ""; }
  };

  const startBackupHudBridge = async (): Promise<void> => {
    if (
      hudBridge ||
      hudStartInFlight ||
      isTempTest ||
      process.env.AGY_FC_DISABLE_COMPOSER_HUD === "1"
    ) {
      return;
    }
    hudStartInFlight = true;
    try {
      const pluginRoot = path.resolve(
        options?.pluginRootDir ||
          process.env.AGY_FC_PLUGIN_ROOT ||
          path.join(path.dirname(fileURLToPath(import.meta.url)), "..", ".."),
      );
      if (
        process.env.AGY_FC_DISABLE_HUD_BRIDGE === "1" ||
        Boolean(process.env.NODE_TEST_CONTEXT)
      ) {
        return;
      }
      const canonicalPrefix = (dirPath: string): string => {
        const resolved = path.resolve(dirPath);
        try {
          return fs.realpathSync.native(resolved);
        } catch {
          return resolved;
        }
      };
      const isInsideTmp = (targetPath: string): boolean => {
        if (!targetPath) return false;
        const base = canonicalPrefix(os.tmpdir());
        const cand = canonicalPrefix(targetPath);
        const normBase =
          (process.platform === "win32" || process.platform === "darwin"
            ? base.toLowerCase()
            : base
          ).replace(/[\\/]+$/, "") + path.sep;
        const normCand =
          (process.platform === "win32" || process.platform === "darwin"
            ? cand.toLowerCase()
            : cand
          ).replace(/[\\/]+$/, "") + path.sep;
        return normCand.startsWith(normBase);
      };
      const hostAppData =
        process.env.ANTIGRAVITY_USER_DATA_DIR ||
        process.env.APPDATA ||
        (process.platform === "darwin"
          ? path.join(os.homedir(), "Library", "Application Support")
          : process.env.XDG_CONFIG_HOME || path.join(os.homedir(), ".config"));
      if (isInsideTmp(pluginDataDir) && !isInsideTmp(hostAppData)) {
        return;
      }
      const bridgePath = path.join(pluginRoot, "sidecars", "monitor", "composer-hud-bridge.mjs");
      const sidecarMainPath = path.join(pluginRoot, "sidecars", "monitor", "main.mjs");
      if (!fs.existsSync(bridgePath) || !fs.existsSync(sidecarMainPath)) {
        return;
      }
      const [bridgeMod, sidecarMod] = await Promise.all([
        import(pathToFileURL(bridgePath).href) as Promise<{
          startComposerHudBridge?: (opts: Record<string, unknown>) => {
            pushNow?: () => void;
            stop?: () => void;
            isAttached?: () => boolean;
            getAttachedTargetCount?: () => number;
            getAttachedCount?: () => number;
          };
        }>,
        import(pathToFileURL(sidecarMainPath).href) as Promise<{
          readQuotaStateSummary?: (opts: { statePath: string }) => Record<string, unknown>;
        }>,
      ]);
      if (typeof bridgeMod.startComposerHudBridge === "function") {
        const statePath = path.join(pluginDataDir, "quota-state.json");
        const profilesPath = path.join(pluginDataDir, "account-profiles.json");
        const waitBuf = new Int32Array(new SharedArrayBuffer(4));
        const hasDiskBytes = (p: string): boolean => {
          try {
            return fs.statSync(p).size > 32;
          } catch {
            return false;
          }
        };
        const readJsonSafe = (p: string): unknown => {
          for (let attempt = 0; attempt < 3; attempt++) {
            try {
              return JSON.parse(fs.readFileSync(p, "utf8"));
            } catch {
              if (attempt < 2) {
                try {
                  Atomics.wait(waitBuf, 0, 0, 4);
                } catch {
                  // Ignore
                }
              }
            }
          }
          return null;
        };
        let lastGoodSummary: Record<string, unknown> | null = null;
        let lastGoodRawState: Record<string, unknown> = {};
        let lastGoodProfiles: ReturnType<typeof readLocalAccountProfilesSafe> = null;
        hudBridge = bridgeMod.startComposerHudBridge({
          pluginDataDir,
          pluginRootDir: pluginRoot,
          getHudPayload: () => {
            let summary = sidecarMod.readQuotaStateSummary?.({ statePath }) ?? null;
            if (
              summary &&
              summary.mode &&
              summary.mode !== "local_standby"
            ) {
              lastGoodSummary = summary;
            } else if (
              lastGoodSummary &&
              (!summary || summary.mode === "local_standby") &&
              hasDiskBytes(statePath)
            ) {
              summary = lastGoodSummary;
            }
            const parsedRawState = readJsonSafe(statePath) as Record<string, unknown> | null;
            if (parsedRawState && Object.keys(parsedRawState).length > 0) {
              lastGoodRawState = parsedRawState;
            }
            const rawState =
              parsedRawState ??
              (hasDiskBytes(statePath) ? lastGoodRawState : {});
            const localTelemetry = readJsonSafe(
              path.join(pluginDataDir, "local-session-telemetry.json"),
            );
            const grantsView = readJsonSafe(
              path.join(pluginDataDir, "local-grants-view.json"),
            ) as { grants?: unknown[] } | null;
            const pendingGrants = Array.isArray(grantsView?.grants)
              ? grantsView.grants
              : Array.isArray(rawState.pendingGrants)
                ? rawState.pendingGrants
                : [];
            const reconciliation = Array.isArray(rawState.reconciliation)
              ? rawState.reconciliation
              : [];
            const baseSettings =
              (summary?.settings as Record<string, unknown> | undefined) ?? {};
            let accountProfiles = readLocalAccountProfilesSafe(pluginDataDir);
            if (accountProfiles && accountProfiles.profiles.length > 0) {
              lastGoodProfiles = accountProfiles;
            } else if (
              lastGoodProfiles &&
              lastGoodProfiles.profiles.length > 0 &&
              hasDiskBytes(profilesPath)
            ) {
              accountProfiles = lastGoodProfiles;
            }
            return {
              locale: (summary?.locale as string | undefined) ?? "zh-CN",
              settings: {
                composerHudEnabled: true,
                composerLocalStatsEnabled: true,
                votePopupEnabled: true,
                composerCoexistCompact: true,
                sidebarAccountSwitcherEnabled: true,
                ...baseSettings,
              },
              summary,
              localTelemetry,
              accountProfiles,
              pendingGrants,
              reconciliation,
            };
          },
          onSettingsPatch: (patch: Record<string, unknown>) => {
            void runtime
              .updateLocalPolicy({
                ...(typeof patch.composerHudEnabled === "boolean"
                  ? { composerHudEnabled: patch.composerHudEnabled }
                  : {}),
                ...(typeof patch.composerCoexistCompact === "boolean"
                  ? { composerCoexistCompact: patch.composerCoexistCompact }
                  : {}),
                ...(typeof patch.composerLocalStatsEnabled === "boolean"
                  ? { composerLocalStatsEnabled: patch.composerLocalStatsEnabled }
                  : {}),
                ...(typeof patch.sidebarAccountSwitcherEnabled === "boolean"
                  ? {
                      sidebarAccountSwitcherEnabled:
                        patch.sidebarAccountSwitcherEnabled,
                    }
                  : {}),
                ...(typeof patch.votePopupEnabled === "boolean"
                  ? { votePopupEnabled: patch.votePopupEnabled }
                  : {}),
                ...(typeof patch.privacyBlurEnabled === "boolean"
                  ? { privacyBlurEnabled: patch.privacyBlurEnabled }
                  : {}),
              })
              .then(() => {
                hudBridge?.pushNow?.();
              })
              .catch(() => {});
          },
        });
      }
    } catch {
      // Degrade silently if optional passive-CDP HUD bridge is unavailable
    } finally {
      hudStartInFlight = false;
    }
  };

  const reconcileSidecarOwnership = async (): Promise<void> => {
    if (isTempTest) return;
    const sidecarOwns = isSidecarHeartbeatFreshForOwnership(pluginDataDir);
    if (sidecarOwns) {
      if (backupWatcherActive) {
        try {
          runtime.stopIdentityWatcher?.();
        } catch {
          // Non-fatal
        }
        backupWatcherActive = false;
      }
      if (hudBridge) {
        try {
          hudBridge.stop?.();
        } catch {
          // Non-fatal
        }
        hudBridge = null;
      }
      return;
    }

    // Sidecar heartbeat missing or stale (>=30s) -> MCP server takes over cleanly!
    if (!backupWatcherActive) {
      try {
        runtime.startIdentityWatcher?.();
        backupWatcherActive = true;
      } catch {
        // Non-fatal in constrained host environments
      }
    }
    await startBackupHudBridge();
  };

  if (!isTempTest) {
    await reconcileSidecarOwnership();
    void reconcileRealtime().catch(() => {});
    // Event-driven failover via `fs.watch` on `sidecar-heartbeat.json` (ZERO background polling timers!)
    try {
      if (fs.existsSync(pluginDataDir)) {
        sidecarHbWatcher = fs.watch(pluginDataDir, { persistent: false }, (_ev, filename) => {
          const lower = filename ? String(filename).toLowerCase() : "";
          if (lower === "release-hint.json") {
            void created.updater.check().catch(() => {});
            return;
          }
          if (!lower || lower === "quota-state.json") {
            if (realtimeDebounce) clearTimeout(realtimeDebounce);
            realtimeDebounce = setTimeout(() => { void reconcileRealtime().catch(() => {}); }, 300);
            realtimeDebounce.unref?.();
          }
          if (lower && lower !== "sidecar-heartbeat.json") return;
          if (sidecarHbDebounce) clearTimeout(sidecarHbDebounce);
          sidecarHbDebounce = setTimeout(() => {
            sidecarHbDebounce = null;
            void reconcileSidecarOwnership();
          }, 300);
          sidecarHbDebounce.unref?.();
        });
        sidecarHbWatcher.on("error", () => {});
      }
    } catch {
      sidecarHbWatcher = null;
    }
  }

  // The Node test hub has no WebSocket pushes. Keep the ordinary identity checks,
  // transcript scanner, encrypted queue and signed retry path on every heartbeat.
  const officeOrigin = readOfficeTestOrigin(pluginDataDir);
  let officeTimer: ReturnType<typeof setTimeout> | undefined;
  let shutdownDone = false;
  const scheduleOfficePulse = () => {
    if (!officeOrigin || shutdownDone || readOfficeTestOrigin(pluginDataDir) !== officeOrigin) return;
    officeTimer = setTimeout(async () => {
      if (shutdownDone || readOfficeTestOrigin(pluginDataDir) !== officeOrigin) return;
      try {
        const config = loadOrCreateLocalConfig(pluginDataDir);
        if (config.hubApiBaseUrl !== officeOrigin || !config.familyId) return;
        const snapshot = await runtime.getSnapshot();
        if (snapshot.syncHealth?.authRevoked) return;
        if (Date.now() - (snapshot.syncHealth?.lastAttemptAtMs ?? 0) >= 25000) await runtime.refreshNow();
      } catch {
        // A transient failure still schedules a fresh identity check after the request completes.
      } finally {
        scheduleOfficePulse();
      }
    }, 30000);
    officeTimer.unref();
  };
  scheduleOfficePulse();
  const stopUpdates = !isTempTest && !officeOrigin ? created.updater.start() : undefined;
  const cleanupAll = (): void => {
    if (shutdownDone) return;
    shutdownDone = true;
    if (officeTimer) clearTimeout(officeTimer);
    stopUpdates?.();
    if (realtimeDebounce) clearTimeout(realtimeDebounce);
    if (sidecarHbDebounce !== null) {
      clearTimeout(sidecarHbDebounce);
      sidecarHbDebounce = null;
    }
    if (sidecarHbWatcher !== null) {
      try {
        sidecarHbWatcher.close();
      } catch {
        // Ignore shutdown error
      }
      sidecarHbWatcher = null;
    }
    try {
      runtime.stopIdentityWatcher?.();
    } catch {
      // Ignore shutdown error
    }
    backupWatcherActive = false;
    hudBridge?.stop?.();
    hudBridge = null;
    runtime.close?.();
  };

  process.once("exit", cleanupAll);
  process.once("SIGINT", cleanupAll);
  process.once("SIGTERM", cleanupAll);

  const transport = new StdioServerTransport();
  await server.connect(transport);
}

const isDirectEntrypoint = (() => {
  if (!process.argv[1]) {
    return false;
  }
  try {
    return (
      path.resolve(fileURLToPath(import.meta.url)).toLowerCase() ===
      path.resolve(process.argv[1]).toLowerCase()
    );
  } catch {
    return false;
  }
})();

if (isDirectEntrypoint) {
  startStdioMcpServer().catch((err) => {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(
      `[agy-family-control/mcp-app] Fatal startup error: ${msg}\n`,
    );
    process.exitCode = 1;
  });
}
