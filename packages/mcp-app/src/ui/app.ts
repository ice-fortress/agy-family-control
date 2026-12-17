import type { UpdateState } from "../updater.ts";
import { mountTide, windows } from "./tide/dial.ts";
import {
  App,
  applyDocumentTheme,
  applyHostStyleVariables,
} from "./mcp-bridge.ts";
import {
  APP_VERSION,
  QUOTA_CURRENT_RESOURCE_URI,
  type DecryptedGrantItem,
  type DecryptedRosterMember,
  type FamilyRosterViewResult,
  type HealthDoctorReport,
  type IntegrityStatus,
  type LocalAccountProfile,
  type LocalAccountProfilesStore,
  type LocalAccountQuotaSlot,
  type LocalQuotaBucketState,
  type OutboundAuditEntry,
  type PanelTabId,
  type PluginInstallLiveStatus,
  type PolicyViolationAlert,
  type PolicyViolationKind,
  type SlotQueueItem,
  type SwarmTreeRollupView,
  type UiAppViewState,
  type UiBudgetFloorBarView,
  type UiLocale,
  type UiThemeOverride,
  type UiWeeklyPaceView,
  type UnmonitoredUsageAnalysis,
} from "../types.ts";
import { crest, drawCover, drawSurf } from "./tide/engraving.ts";
import {
  DEFAULT_UI_LOCALE,
  evaluateRosterMemberCardPresentation,
  formatBucketLabel,
  formatCountdownLocalized,
  formatCountdownShortLocalized,
  formatExactResetLocalized,
  getAlertTierMeta,
  localizePaceBadge,
  normalizeUiLocale,
  t,
  UI_LOCALE_STORAGE_KEY,
} from "./i18n.ts";

const PASSTHROUGH_RESULT_SCHEMA = {
  safeParse: (data: unknown) => ({
    success: true as const,
    data: (data ?? {}) as { isError?: boolean },
  }),
};

type HostCapabilities = ReturnType<App["getHostCapabilities"]>;
type AccountWindowKey = "5h" | "weekly";
type VisibleTabId = "quota" | "family" | "switch" | "chat" | "privacy";

interface LoadedGrantItem {
  grantId: string;
  accountBlindId: string;
  requesterAccountBlindId?: string;
  bucketId: string;
  extraPpm: number;
  status: string;
  approveCount: number;
  rejectCount: number;
  requiredApprovals: number;
  eligibleVoterCount: number;
  bucketOfficialRemainingPpm?: number | null;
  expiresAtMs?: number | null;
  quorumMode?: "all" | "active_24h" | "online";
  myVote?: string | null;
  reasonText?: string | null;
  decryptedReason?: string | null;
}

interface ChatRoomItem {
  roomId: string;
  roomName: string;
  keyVersion: number;
  memberAccountBlindIds: string[];
  unreadCount?: number;
  needsRekey?: boolean;
}

interface ChatFamilyMemberItem {
  accountBlindId: string;
  nickname: string;
  accessPolicy: string;
}

interface ChatMessageItem {
  msgId: string;
  senderAccountBlindId: string;
  senderLabel?: string;
  msgKind?: "text" | "quota_card" | "grant_ref";
  text: string;
  sentAtMs: number;
}

interface DiskScanState {
  totalBytes: number;
  conversationsBytes: number;
  brainBytes: number;
  thresholdBytes: number;
  exceedsThreshold: boolean;
  staleDays: number;
  totalConversationsCount: number;
  staleCount: number;
  staleTotalBytes: number;
  staleConversationIds: string[];
}

interface ActiveReminder {
  key: string;
  label: string;
  targetMs: number;
}

const MAX_CHAT_CHARS = 1000;

function normalizePanelTab(tab: unknown): VisibleTabId {
  if (tab === "family" || tab === "switch" || tab === "chat" || tab === "privacy") {
    return tab;
  }
  if (tab === "guardrails") {
    return "chat";
  }
  return "quota";
}

// ============================================================================
// Safe HTML Escaping, Formatting, Prefix-3 Email Masking & Inline SVG Icons
// ============================================================================

function escapeHtml(raw: unknown): string {
  const str = raw === null || raw === undefined ? "" : String(raw);
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatPctCompact(val: number): string {
  const clamped = Math.min(100, Math.max(0, val));
  const rounded = Math.round(clamped * 10) / 10;
  return Number.isInteger(rounded) ? String(rounded) : rounded.toFixed(1);
}

/**
 * Uniform v0.5.0 zero-full-email masking rule (`maskEmailPrefix3`):
 * - local length >= 4 -> `local.slice(0, 3) + "***@" + domain`
 * - local length === 3 -> `local.slice(0, 2) + "***@" + domain`
 * - local length <= 2 -> `local.slice(0, 1) + "***@" + domain`
 */
function maskEmailAddress(email: string): string {
  const clean = typeof email === "string" ? email.trim().toLowerCase() : "";
  if (!clean) return "";
  const atIdx = clean.indexOf("@");
  if (atIdx <= 0 || atIdx === clean.length - 1) {
    return clean.length <= 2 ? `${clean.slice(0, 1)}***` : `${clean.slice(0, 3)}***`;
  }
  const local = clean.slice(0, atIdx);
  const domain = clean.slice(atIdx + 1);
  if (local.includes("***")) {
    return `${local}@${domain}`;
  }
  if (local.length >= 4) {
    return `${local.slice(0, 3)}***@${domain}`;
  }
  if (local.length === 3) {
    return `${local.slice(0, 2)}***@${domain}`;
  }
  return `${local.slice(0, 1)}***@${domain}`;
}

function formatClockHm(tsMs: number): string {
  const d = new Date(tsMs);
  if (Number.isNaN(d.getTime())) return "--:--";
  return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
}

function formatLocalDateTime(tsMs: number): string {
  const d = new Date(tsMs);
  if (Number.isNaN(d.getTime())) return "--";
  const mm = String(d.getMonth() + 1).padStart(2, "0");
  const dd = String(d.getDate()).padStart(2, "0");
  const hh = String(d.getHours()).padStart(2, "0");
  const mi = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  return `${mm}-${dd} ${hh}:${mi}:${ss}`;
}

function formatBytesHuman(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const gib = 1024 * 1024 * 1024;
  const mib = 1024 * 1024;
  const kib = 1024;
  if (bytes >= gib) return `${(bytes / gib).toFixed(2)} GiB`;
  if (bytes >= mib) return `${(bytes / mib).toFixed(1)} MiB`;
  if (bytes >= kib) return `${(bytes / kib).toFixed(1)} KiB`;
  return `${Math.round(bytes)} B`;
}

function isFlowBucketId(bucketId: string): boolean {
  return bucketId.toLowerCase().includes("flow");
}

function isGeminiBucketId(bucketId: string): boolean {
  return bucketId.toLowerCase().startsWith("gemini");
}

function initialMonogram(name: string): string {
  const clean = name.trim();
  if (!clean) return "A";
  return Array.from(clean)[0]!.toUpperCase();
}

function computeLocalLifecycleStatus(
  joinDateIso: string | null,
  paidThroughIso: string | null,
  nowMs: number,
  locale: UiLocale,
): { cooldownMsg: string | null; renewalMsg: string | null; renewalKind: "ok" | "warning" | "danger" } {
  let cooldownMsg: string | null = null;
  let renewalMsg: string | null = null;
  let renewalKind: "ok" | "warning" | "danger" = "ok";

  if (joinDateIso && /^\d{4}-\d{2}-\d{2}$/.test(joinDateIso)) {
    const join = new Date(`${joinDateIso}T00:00:00`);
    if (!Number.isNaN(join.getTime())) {
      const unlock = new Date(join.getTime());
      unlock.setFullYear(unlock.getFullYear() + 1);
      const diffDays = Math.ceil((unlock.getTime() - nowMs) / 86_400_000);
      if (diffDays > 0) {
        const unlockStr = `${unlock.getFullYear()}-${String(unlock.getMonth() + 1).padStart(2, "0")}-${String(unlock.getDate()).padStart(2, "0")}`;
        cooldownMsg = t(locale, "covenant_cooldown_active", {
          days: diffDays,
          date: unlockStr,
        });
      } else {
        cooldownMsg = t(locale, "covenant_cooldown_clear");
      }
    }
  }

  if (paidThroughIso && /^\d{4}-\d{2}-\d{2}$/.test(paidThroughIso)) {
    const paid = new Date(`${paidThroughIso}T23:59:59`);
    if (!Number.isNaN(paid.getTime())) {
      const diffDays = Math.ceil((paid.getTime() - nowMs) / 86_400_000);
      if (diffDays < 0) {
        renewalKind = "danger";
        renewalMsg = t(locale, "covenant_renewal_overdue", {
          date: paidThroughIso,
          days: Math.abs(diffDays),
        });
      } else if (diffDays <= 7) {
        renewalKind = "warning";
        renewalMsg = t(locale, "covenant_renewal_due", {
          date: paidThroughIso,
          days: diffDays,
        });
      } else {
        renewalKind = "ok";
        renewalMsg = t(locale, "covenant_renewal_ok", {
          date: paidThroughIso,
          days: diffDays,
        });
      }
    }
  }

  return { cooldownMsg, renewalMsg, renewalKind };
}

type IconName =
  | "refresh"
  | "check"
  | "x"
  | "alert"
  | "shield"
  | "eye"
  | "eyeOff"
  | "edit"
  | "copy"
  | "send"
  | "layers"
  | "lock"
  | "link"
  | "plus"
  | "clock"
  | "bell"
  | "sun"
  | "moon"
  | "trash"
  | "external"
  | "activity"
  | "archive"
  | "users"
  | "chevron";

function fcIcon(name: IconName, size = 14): string {
  let body = "";
  switch (name) {
    case "refresh":
      body =
        '<polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/>';
      break;
    case "check":
      body = '<polyline points="20 6 9 17 4 12"/>';
      break;
    case "x":
      body = '<line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>';
      break;
    case "alert":
      body =
        '<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>';
      break;
    case "shield":
      body =
        '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><polyline points="9 12 11 14 15 10"/>';
      break;
    case "eye":
      body =
        '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>';
      break;
    case "eyeOff":
      body =
        '<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/><line x1="1" y1="1" x2="23" y2="23"/>';
      break;
    case "edit":
      body =
        '<path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/>';
      break;
    case "copy":
      body =
        '<rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>';
      break;
    case "send":
      body =
        '<line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/>';
      break;
    case "layers":
      body =
        '<polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/>';
      break;
    case "lock":
      body =
        '<rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>';
      break;
    case "link":
      body =
        '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>';
      break;
    case "plus":
      body = '<line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/>';
      break;
    case "clock":
      body = '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>';
      break;
    case "bell":
      body =
        '<path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/>';
      break;
    case "sun":
      body =
        '<circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/>';
      break;
    case "moon":
      body = '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>';
      break;
    case "trash":
      body =
        '<polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/><path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/>';
      break;
    case "external":
      body =
        '<path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/>';
      break;
    case "activity":
      body = '<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>';
      break;
    case "archive":
      body =
        '<polyline points="21 8 21 21 3 21 3 8"/><rect x="1" y="3" width="22" height="5"/><line x1="10" y1="12" x2="14" y2="12"/>';
      break;
    case "users":
      body =
        '<path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>';
      break;
    case "chevron":
      body = '<polyline points="6 9 12 15 18 9"/>';
      break;
  }
  return `<svg class="fc-icon" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${body}</svg>`;
}

function renderTickBar(
  remainingPct: number | null,
  color: string,
  ariaLabel: string,
  compact = false,
): string {
  const total = 20;
  if (remainingPct === null || !Number.isFinite(remainingPct)) {
    let emptySegs = "";
    for (let i = 0; i < total; i++) {
      emptySegs += '<span class="tick-seg"></span>';
    }
    return `<div class="tick-track${compact ? " tick-track-sm" : ""}" role="img" aria-label="${escapeHtml(ariaLabel)}">${emptySegs}</div>`;
  }
  const clamped = Math.min(100, Math.max(0, remainingPct));
  const filled =
    clamped <= 0 ? 0 : Math.max(1, Math.min(total, Math.round((clamped / 100) * total)));
  let segments = "";
  for (let i = 0; i < total; i++) {
    segments +=
      i < filled
        ? `<span class="tick-seg on" style="--seg-color:${escapeHtml(color)};"></span>`
        : '<span class="tick-seg"></span>';
  }
  return `<div class="tick-track${compact ? " tick-track-sm" : ""}" role="img" aria-label="${escapeHtml(ariaLabel)}">${segments}</div>`;
}

function readStoredLocale(): UiLocale {
  try {
    const raw = window.localStorage.getItem(UI_LOCALE_STORAGE_KEY);
    if (raw) {
      return normalizeUiLocale(raw);
    }
  } catch {
    // Sandboxed iframe origin may restrict localStorage — default strictly to zh-CN
  }
  return DEFAULT_UI_LOCALE;
}

function writeStoredLocale(locale: UiLocale): void {
  try {
    window.localStorage.setItem(UI_LOCALE_STORAGE_KEY, locale);
  } catch {
    // Ignore storage restriction in opaque iframe sandbox
  }
}

// ============================================================================
// Standalone Browser Preview Seed (Zero PII, Example Domains Only)
// ============================================================================

function createPreviewAccountProfiles(
  nowMs: number,
  locale: UiLocale,
): LocalAccountProfilesStore {
  const isZh = locale === "zh-CN";
  const g5h = nowMs + 4 * 3_600_000 + 45 * 60_000;
  const g7d = nowMs + 3 * 86_400_000 + 14 * 3_600_000;
  const c5h = nowMs + 3 * 3_600_000 + 3 * 60_000;
  const c7d = nowMs + 5 * 86_400_000 + 8 * 3_600_000;
  const elapsedReset = nowMs - 25 * 60_000;

  return {
    version: 1,
    activeProfileKey: "a1b2c3d4e5f60718",
    updatedAtMs: nowMs,
    profiles: [
      {
        profileKey: "a1b2c3d4e5f60718",
        displayName: "Alex Lin",
        email: "alex.lin@example.com",
        planTier: "AI Ultra",
        alias: isZh ? "主开发号" : "Primary Dev",
        isFamilyAccount: true,
        mode: "authorized_family",
        needsRelogin: false,
        syncedAtMs: nowMs - 40_000,
        buckets: [
          { bucketId: "gemini-5h", window: "5h", remainingPpm: 860_000, resetAtMs: g5h },
          { bucketId: "gemini-weekly", window: "weekly", remainingPpm: 740_000, resetAtMs: g7d },
          { bucketId: "3p-5h", window: "5h", remainingPpm: 420_000, resetAtMs: c5h },
          { bucketId: "3p-weekly", window: "weekly", remainingPpm: 310_000, resetAtMs: c7d },
        ],
      },
      {
        profileKey: "b2c3d4e5f6071829",
        displayName: "Maya Chen",
        email: "maya.chen@example.org",
        planTier: "AI Pro",
        alias: isZh ? "协作备用号" : "Standby Seat",
        isFamilyAccount: true,
        mode: "authorized_family",
        needsRelogin: false,
        syncedAtMs: nowMs - 6 * 3_600_000,
        buckets: [
          { bucketId: "gemini-5h", window: "5h", remainingPpm: 540_000, resetAtMs: elapsedReset },
          { bucketId: "gemini-weekly", window: "weekly", remainingPpm: 820_000, resetAtMs: g7d },
          { bucketId: "3p-5h", window: "5h", remainingPpm: 280_000, resetAtMs: elapsedReset },
          { bucketId: "3p-weekly", window: "weekly", remainingPpm: 640_000, resetAtMs: c7d },
        ],
      },
      {
        profileKey: "c3d4e5f60718293a",
        displayName: "Personal Dev",
        email: "personal.dev@example.com",
        planTier: "Personal",
        alias: isZh ? "私人学习号" : "Personal Lab",
        isFamilyAccount: false,
        mode: "personal_bypass",
        needsRelogin: false,
        syncedAtMs: nowMs - 12 * 3_600_000,
        buckets: [
          { bucketId: "gemini-5h", window: "5h", remainingPpm: 1_000_000, resetAtMs: null },
          { bucketId: "gemini-weekly", window: "weekly", remainingPpm: 950_000, resetAtMs: g7d },
          { bucketId: "3p-5h", window: "5h", remainingPpm: 900_000, resetAtMs: c5h },
          { bucketId: "3p-weekly", window: "weekly", remainingPpm: 880_000, resetAtMs: c7d },
        ],
      },
    ],
  };
}

function createPreviewRoster(
  locale: UiLocale,
  nowMs: number,
): FamilyRosterViewResult {
  const isZh = locale === "zh-CN";
  const adminBlind = "a".repeat(64);
  const mayaBlind = "b".repeat(64);
  const liamBlind = "c".repeat(64);
  const chenBlind = "d".repeat(64);

  return {
    serverTimeMs: nowMs,
    familyId: "4f8c2a10-1234-4567-89ab-012345679e3b",
    policyRevision: 4,
    enrolled: true,
    members: [
      {
        accountBlindId: adminBlind,
        role: "admin",
        accessPolicy: "authorized",
        status: "active",
        nickname: isZh ? "林晨" : "Alex",
        emailMasked: "ale***@example.com",
        permissions: {
          antigravity: true,
          googleOne: true,
          youtubePremium: true,
          geminiPro: true,
          playFamily: true,
        },
        tags: isZh ? ["主力开发", "续费协调"] : ["Primary Dev", "Billing"],
        pluginInstalled: true,
        activeStatus: "installed_online",
        lastSeenMs: nowMs - 45_000,
        integrityStatus: "verified",
        clientVersion: APP_VERSION,
        todayUsage: { stepsCount: 24, totalTokens: 168_000, costMicroUsd: 1_920_000 },
        liveWindowUsedPct: 22.0,
      },
      {
        accountBlindId: mayaBlind,
        role: "member",
        accessPolicy: "authorized",
        status: "active",
        nickname: isZh ? "陈漫" : "Maya",
        emailMasked: "may***@example.org",
        permissions: {
          antigravity: true,
          googleOne: true,
          youtubePremium: false,
          geminiPro: true,
          playFamily: false,
        },
        tags: isZh ? ["前端研发", "AI 共享"] : ["Frontend", "AI Shared"],
        pluginInstalled: true,
        activeStatus: "installed_idle",
        lastSeenMs: nowMs - 14 * 60_000,
        integrityStatus: "verified",
        clientVersion: APP_VERSION,
        todayUsage: { stepsCount: 15, totalTokens: 96_000, costMicroUsd: 1_040_000 },
        liveWindowUsedPct: 16.0,
      },
      {
        accountBlindId: liamBlind,
        role: "member",
        accessPolicy: "authorized",
        status: "active",
        nickname: isZh ? "周远" : "Liam",
        emailMasked: "lia***@example.com",
        permissions: {
          antigravity: true,
          googleOne: false,
          youtubePremium: true,
          geminiPro: true,
          playFamily: false,
        },
        tags: isZh ? ["待装插件"] : ["Pending Plugin"],
        pluginInstalled: false,
        activeStatus: "not_installed",
        lastSeenMs: null,
        integrityStatus: "unknown",
        clientVersion: null,
        todayUsage: { stepsCount: 0, totalTokens: 0, costMicroUsd: 0 },
        liveWindowUsedPct: null,
      },
      {
        accountBlindId: chenBlind,
        role: "member",
        accessPolicy: "restricted",
        status: "active",
        nickname: isZh ? "苏禾" : "Sam",
        emailMasked: "sam***@example.org",
        permissions: {
          antigravity: false,
          googleOne: true,
          youtubePremium: true,
          geminiPro: false,
          playFamily: true,
        },
        tags: isZh ? ["仅云盘与影音"] : ["Storage & Media Only"],
        pluginInstalled: false,
        activeStatus: "not_installed",
        lastSeenMs: null,
        integrityStatus: "unknown",
        clientVersion: null,
        todayUsage: { stepsCount: 0, totalTokens: 0, costMicroUsd: 0 },
        liveWindowUsedPct: null,
      },
    ],
    reconciliation: [
      {
        bucketId: "3p-5h",
        officialUsedPct: 58.0,
        reportedTotalUsedPct: 38.0,
        unattributedGapPct: 20.0,
        ghostDropPct: 0,
        status: "alert_unattributed",
        suspectCount: 1,
        authorizedNotInstalledBlindIds: [liamBlind],
        authorizedOfflineOrSuspectBlindIds: [],
        restrictedViolationBlindIds: [],
        analysisSeverity: "warn_unattributed",
      },
    ],
    unmonitoredAnalysis: {
      analysisSeverity: "warn_unattributed",
      authorizedNotInstalledBlindIds: [liamBlind],
      authorizedOfflineOrSuspectBlindIds: [],
      restrictedViolationBlindIds: [],
      worstBucketId: "3p-5h",
      officialUsedPct: 58.0,
      reportedTotalUsedPct: 38.0,
      unattributedGapPct: 20.0,
      ghostDropPct: 0,
    },
    recentViolations: [
      {
        alertId: "preview-vio-01",
        accountBlindId: chenBlind,
        actorRole: "member",
        violationKind: "restricted_usage_attempt",
        bucketId: "3p-5h",
        detailCode: "hook_blocked",
        occurredAtMs: nowMs - 22 * 60_000,
      },
    ],
  };
}

function createInitialPreviewViewState(
  locale: UiLocale = DEFAULT_UI_LOCALE,
  standalone = false,
): UiAppViewState {
  const nowMs = Date.now();
  const g5h = nowMs + 4 * 3_600_000 + 45 * 60_000;
  const g7d = nowMs + 3 * 86_400_000 + 14 * 3_600_000;
  const c5h = nowMs + 3 * 3_600_000 + 3 * 60_000;
  const c7d = nowMs + 5 * 86_400_000 + 8 * 3_600_000;
  const isPreview = standalone;
  const isZh = locale === "zh-CN";
  const previewRoster = isPreview ? createPreviewRoster(locale, nowMs) : null;

  return {
    appVersion: APP_VERSION,
    serverTimeMs: nowMs,
    locale,
    activeTab: "quota",
    snapshot: {
      schemaVersion: 2,
      locale,
      updatedAtMs: nowMs,
      lsVersion: isPreview ? "2.41.0" : null,
      mode: isPreview ? "authorized_family" : "local_only",
      activeAccountBlindId: isPreview ? "a".repeat(64) : null,
      confirmedAccountFingerprint: isPreview ? "a".repeat(64) : null,
      pendingSwitch: false,
      zeroCreditBurnEnabled: true,
      economyAutopilotEnabled: false,
      economyAutoActivateBelowPpm: 150_000,
      economyTargetModel: "gemini-4-pro",
      swarmPreflightMinRemainingPpm: 200_000,
      softWarn80Ppm: 800_000,
      sprintWarn95Ppm: 950_000,
      hardBlock100Ppm: 1_000_000,
      runawayLoopHardCapPpm: 1_050_000,
      composerHudEnabled: true,
      composerCoexistCompact: true,
      composerLocalStatsEnabled: true,
      sidebarAccountSwitcherEnabled: true,
      votePopupEnabled: true,
      reportingPaused: false,
      quietHours: { enabled: false, startHour: 23, endHour: 8, maxUtilizationPpm: 600_000 },
      activeLocalContextTokens: isPreview ? 48_200 : undefined,
      activeLocalCacheHitRatio: isPreview ? 0.78 : undefined,
      credits: isPreview
        ? {
            userTierId: "ultra",
            userTierName: "Google AI Ultra",
            availablePromptCredits: 920,
            availableFlowCredits: null,
            monthlyPromptCredits: 1000,
            monthlyFlowCredits: null,
          }
        : null,
      bindingBucketId: isPreview ? "3p-weekly" : null,
      burnRateByBucket: isPreview
        ? {
            "3p-5h": {
              bucketId: "3p-5h",
              estBurnPpmPerMin: 5_200,
              projectedExhaustAtMs: nowMs + 81 * 60_000,
              minutesToExhaust: 80.8,
              willExhaustBeforeReset: true,
              sampleCount: 6,
            },
          }
        : {},
      geminiFallbackHint: isPreview
        ? {
            recommended: false,
            thirdPartyBucketId: "3p-5h",
            geminiBucketId: "gemini-5h",
            thirdPartyRemainingPct: 42,
            geminiRemainingPct: 86,
            reasonZh: "当前 Claude / GPT 仍可正常使用，Gemini 池余量充裕。",
            reasonEn: "Claude / GPT remains usable while Gemini pool is plentiful.",
          }
        : null,
      buckets: isPreview
        ? [
            {
              bucketId: "gemini-5h",
              displayName: formatBucketLabel("gemini-5h", locale),
              groupName: "Gemini",
              window: "5h",
              remainingFraction: 0.86,
              remainingPpm: 860_000,
              resetTimeIso: new Date(g5h).toISOString(),
              resetAtMs: g5h,
              untouched: false,
              likelyReset: false,
            },
            {
              bucketId: "gemini-weekly",
              displayName: formatBucketLabel("gemini-weekly", locale),
              groupName: "Gemini",
              window: "7d",
              remainingFraction: 0.74,
              remainingPpm: 740_000,
              resetTimeIso: new Date(g7d).toISOString(),
              resetAtMs: g7d,
              untouched: false,
              likelyReset: false,
            },
            {
              bucketId: "3p-5h",
              displayName: formatBucketLabel("3p-5h", locale),
              groupName: "Claude / GPT",
              window: "5h",
              remainingFraction: 0.42,
              remainingPpm: 420_000,
              resetTimeIso: new Date(c5h).toISOString(),
              resetAtMs: c5h,
              untouched: false,
              likelyReset: false,
            },
            {
              bucketId: "3p-weekly",
              displayName: formatBucketLabel("3p-weekly", locale),
              groupName: "Claude / GPT",
              window: "7d",
              remainingFraction: 0.31,
              remainingPpm: 310_000,
              resetTimeIso: new Date(c7d).toISOString(),
              resetAtMs: c7d,
              untouched: false,
              likelyReset: false,
            },
          ]
        : [],
      myBucketBudgets: isPreview
        ? [
            {
              bucketId: "gemini-5h",
              windowResetAtMs: g5h,
              allocatedPpm: 250_000,
              burstMaxPpm: 350_000,
              tailBurstMaxPpm: 400_000,
              tailPoolFloorPpm: 500_000,
              tailWindowMinutes: 45,
              tailReleaseActive: false,
              approvedExtraPpm: 0,
              myUsedPpm: 110_000,
              poolOfficialRemainingPpm: 860_000,
              elasticFreezeFloorPpm: 600_000,
              elasticFrozen: false,
              hardBlockEnabled: true,
            },
            {
              bucketId: "3p-5h",
              windowResetAtMs: c5h,
              allocatedPpm: 250_000,
              burstMaxPpm: 350_000,
              tailBurstMaxPpm: 400_000,
              tailPoolFloorPpm: 500_000,
              tailWindowMinutes: 45,
              tailReleaseActive: false,
              approvedExtraPpm: 0,
              myUsedPpm: 220_000,
              poolOfficialRemainingPpm: 420_000,
              elasticFreezeFloorPpm: 600_000,
              elasticFrozen: true,
              hardBlockEnabled: true,
            },
          ]
        : [],
      peerActiveLeases: isPreview
        ? [
            {
              leaseId: "11111111-2222-4333-8444-555555555555",
              bucketId: "3p-5h",
              workloadKind: "heavy_swarm",
              estBurnPpmPerMin: 6_500,
              expiresAtMs: nowMs + 134_000,
              e2eeHintBlob: null,
            },
          ]
        : [],
      slotQueue: [],
      swarmTreeRollups: isPreview
        ? [
            {
              rootSessionKey: "root-swarm-01",
              stepsCount: 18,
              totalTokens: 142_000,
              thinkingTokens: 36_000,
              compactionTokens: 12_000,
              costMicroUsd: 1_850_000,
            },
            {
              rootSessionKey: "root-goal-02",
              stepsCount: 9,
              totalTokens: 64_500,
              thinkingTokens: 11_000,
              compactionTokens: 0,
              costMicroUsd: 620_000,
            },
          ]
        : [],
    },
    policy: {
      locale,
      zeroCreditBurnEnabled: true,
      longTaskGuardEnabled: true,
      swarmPreflightMinRemainingPpm: 200_000,
      autoDowngradeSwarmModel: false,
      fallbackModel: "gemini-4-pro",
      economyAutoActivateBelowPpm: 150_000,
      composerHudEnabled: true,
      composerCoexistCompact: true,
      composerLocalStatsEnabled: true,
      sidebarAccountSwitcherEnabled: true,
      votePopupEnabled: true,
      quietHours: { enabled: false, startHour: 23, endHour: 8, maxUtilizationPpm: 600_000 },
      privacyBlurEnabled: false,
      cnyRate: 7.25,
      themeOverride: "auto",
    },
    hub: isPreview
      ? {
          enrolled: true,
          airGapped: false,
          privacyMode: "e2ee_strict",
          endpointOrigin: "https://agy-api.example.com",
          dashboardOrigin: "https://agy.example.com",
          familyIdMasked: "4f8c2a10...9e3b",
          deviceIdMasked: "7d91b204...c41a",
          accountBlindShort: "8c31f0a92d...41be7c",
          realtimeWsConnected: true,
        }
      : {
          enrolled: false,
          airGapped: true,
          privacyMode: "e2ee_strict",
          endpointOrigin: null,
          dashboardOrigin: null,
          familyIdMasked: null,
          deviceIdMasked: "local-airgap",
          accountBlindShort: null,
          realtimeWsConnected: false,
        },
    weeklyPace: isPreview
      ? [
          {
            bucketId: "gemini-weekly",
            displayName: formatBucketLabel("gemini-weekly", locale),
            badge: "Ahead",
            rawStatus: "surplus",
            remainingPct: 74,
            usedPct: 26,
            elapsedPct: 48.8,
            paceDeltaPct: -22.8,
            daysUntilReset: 3.58,
            dailyBudgetPct: 20.7,
            projectedDaysLeft: 10.2,
            willExhaustEarly: false,
          },
          {
            bucketId: "3p-weekly",
            displayName: formatBucketLabel("3p-weekly", locale),
            badge: "Overburn",
            rawStatus: "fast",
            remainingPct: 31,
            usedPct: 69,
            elapsedPct: 23.8,
            paceDeltaPct: 45.2,
            daysUntilReset: 5.33,
            dailyBudgetPct: 5.8,
            projectedDaysLeft: 1.1,
            willExhaustEarly: true,
          },
        ]
      : [],
    memberBars: isPreview
      ? [
          {
            bucketId: "gemini-5h",
            allocatedPct: 25,
            burstMaxPct: 35,
            tailBurstMaxPct: 40,
            elasticFreezeFloorPct: 60,
            tailPoolFloorPct: 50,
            tailWindowMinutes: 45,
            tailReleaseActive: false,
            approvedExtraPct: 0,
            effectiveCeilingPct: 35,
            myUsedOfPoolPct: 11,
            utilizationOfCeilingPct: 31.4,
            poolOfficialRemainingPct: 86,
            elasticFrozen: false,
            hardBlockEnabled: true,
            windowResetAtMs: g5h,
          },
          {
            bucketId: "3p-5h",
            allocatedPct: 25,
            burstMaxPct: 35,
            tailBurstMaxPct: 40,
            elasticFreezeFloorPct: 60,
            tailPoolFloorPct: 50,
            tailWindowMinutes: 45,
            tailReleaseActive: false,
            approvedExtraPct: 0,
            effectiveCeilingPct: 25,
            myUsedOfPoolPct: 22,
            utilizationOfCeilingPct: 88,
            poolOfficialRemainingPct: 42,
            elasticFrozen: true,
            hardBlockEnabled: true,
            windowResetAtMs: c5h,
          },
        ]
      : [],
    activePeerLeases: isPreview
      ? [
          {
            leaseId: "11111111-2222-4333-8444-555555555555",
            bucketId: "3p-5h",
            workloadKind: "heavy_swarm",
            estBurnPpmPerMin: 6_500,
            expiresAtMs: nowMs + 134_000,
            e2eeHintBlob: null,
          },
        ]
      : [],
    slotQueue: [],
    reconciliation: previewRoster?.reconciliation ?? [],
    unmonitoredAnalysis: previewRoster?.unmonitoredAnalysis ?? null,
    recentViolations: previewRoster?.recentViolations ?? [],
    localIntegrity: isPreview
      ? {
          version: APP_VERSION,
          status: "verified",
          localMatchesManifest: true,
          manifestHash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          expectedBuildHash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          modifiedFiles: [],
          missingFiles: [],
          stateTamperDetected: false,
          checkedAtMs: nowMs,
        }
      : null,
    pendingGrants: [],
    swarmTreeRollups: isPreview
      ? [
          {
            rootSessionKey: "root-swarm-01",
            stepsCount: 18,
            totalTokens: 142_000,
            thinkingTokens: 36_000,
            compactionTokens: 12_000,
            costMicroUsd: 1_850_000,
          },
          {
            rootSessionKey: "root-goal-02",
            stepsCount: 9,
            totalTokens: 64_500,
            thinkingTokens: 11_000,
            compactionTokens: 0,
            costMicroUsd: 620_000,
          },
        ]
      : [],
    cacheSavings: isPreview
      ? {
          usd: 0.42,
          cny: 3.05,
          cnyRate: 7.25,
          usdText: "$0.42",
          cnyText: "¥3.05",
          combined: "$0.42 / ¥3.05",
          cacheReadTokens: 186_000,
        }
      : null,
    safetyStats: {
      total429Count: 0,
      sirFlashLiteCount: 0,
      severeInternalRisksAgyCount: 0,
      toolSafetyTriggeredCount: 0,
      rateLimitedClassifierCount: 0,
      lastEventAtMs: null,
    },
    sidecarHud: {
      sidecarAlive: isPreview,
      sidecarVersion: isPreview ? APP_VERSION : null,
      sidecarHeartbeatMs: isPreview ? nowMs - 8_000 : null,
      hudAttached: isPreview,
      activeTargets: isPreview ? 1 : 0,
      realtimeWsConnected: isPreview,
    },
    syncErrorLocalized: null,
    covenant: {
      version: 1,
      updatedAtMs: nowMs,
      suggestedOverageSetting: "never",
      rules: isZh
        ? [
            "软治理优先：遇共享池紧张时先私聊协商或登记排麦，群内仅发中性提醒。",
            "错峰并发：启动大型 /swarm 或 /goal 前先看余量与 180 秒并发租约。",
            "零隐私出境：绝不上传对话正文、代码、工作区路径或完整邮箱，个人号 0 字节直通。",
            "冷静期透明：留意 Google 家庭组 12 个月换组冷却限制，到期续费提前沟通。",
          ]
        : [
            "Soft-governance first: coordinate privately or reserve a slot before heavy runs.",
            "Stagger heavy workloads: check remaining quota and active 180s peer leases first.",
            "Zero-PII boundary: never upload prompts, code, workspace paths, or full emails.",
            "Lifecycle clarity: track the 12-month Google Play family cooldown and renewals.",
          ],
      budgetNotes: isZh
        ? "建议将 AI Credit Overages 设为 Never，防止免费池见底后触发非预期付费积分消耗。"
        : "Keep AI Credit Overages set to Never to prevent unintended paid credit charges.",
      quietHoursNote: isZh
        ? "夜间静默时段默认仅温和提醒，不强制中断紧急修复。"
        : "Quiet hours default to gentle reminders without abruptly breaking urgent fixes.",
    },
    softDiplomacyTemplates: isZh
      ? [
          {
            id: "high_burn_private",
            channelScope: "private_first",
            title: "温和私聊协调",
            body: "你好，看到共享池余量偏紧，方便说下你这轮任务大概还要多久吗？我好错峰安排。",
          },
          {
            id: "slot_handover_group",
            channelScope: "group_neutral",
            title: "群内错峰提醒",
            body: "大家好，共享池余量偏低，建议重型 /swarm 任务先在面板排麦或暂用 Gemini 池。",
          },
        ]
      : [
          {
            id: "high_burn_private",
            channelScope: "private_first",
            title: "Private Check-In",
            body: "Hi! Noticed the shared pool is getting low—mind sharing roughly how much longer your current run needs?",
          },
          {
            id: "slot_handover_group",
            channelScope: "group_neutral",
            title: "Neutral Group Note",
            body: "Heads up everyone: the shared pool is getting tight. Please reserve a slot for heavy /swarm runs or use Gemini.",
          },
        ],
    lifecyclePrefs: {
      joinDateIso: null,
      paidThroughIso: null,
      costShareAmount: null,
      currency: "CNY",
    },
    localTelemetry: null,
    accountProfiles: isPreview ? createPreviewAccountProfiles(nowMs, locale) : null,
    switchSafety: {
      status: "safe",
      safeToSwitch: true,
      tier1Ready: true,
      lsReachable: true,
      storageUnverified: false,
      targetMode: "family",
      activeLocalConversations: 0,
      activeChildConversations: 0,
      activePresenceLocks: 0,
      peerActiveLeases: 0,
      blockers: [],
      recommendedTier: 1,
      steps: [],
    },
    auditFileUri: null,
    auditSummary: {
      entryCount: 0,
      totalBytes: 0,
      zeroPiiVerified: true,
      recentEntries: [],
    },
    dryRunPreview: null,
    tokenSaverDirective: isZh
      ? `[家庭配额省流护航模式 — ${formatBucketLabel("3p-5h", locale, true)}] 请优先按精确行号读取文件、合并并行工具调用并保持精炼输出，以节约家庭共享配额。`
      : `[Family Quota Token-Saver Mode — ${formatBucketLabel("3p-5h", locale, true)}] Prefer surgical line-range reads, batch tool calls, and concise output to conserve shared family budget.`,
  };
}

function createPreviewGrants(locale: UiLocale): LoadedGrantItem[] {
  const nowMs = Date.now();
  return [
    {
      grantId: "22222222-3333-4444-8555-666666666666",
      accountBlindId: "b".repeat(64),
      requesterAccountBlindId: "b".repeat(64),
      bucketId: "3p-5h",
      extraPpm: 200_000,
      status: "pending",
      approveCount: 1,
      rejectCount: 0,
      requiredApprovals: 3,
      eligibleVoterCount: 5,
      bucketOfficialRemainingPpm: 420_000,
      expiresAtMs: nowMs + 2 * 3_600_000,
      quorumMode: "active_24h",
      myVote: null,
      reasonText:
        locale === "zh-CN"
          ? "需要完成发布前的集成回归验证，预计 40 分钟内收尾。"
          : "Finishing pre-release integration regression run; wrapping up within 40 minutes.",
      decryptedReason:
        locale === "zh-CN"
          ? "需要完成发布前的集成回归验证，预计 40 分钟内收尾。"
          : "Finishing pre-release integration regression run; wrapping up within 40 minutes.",
    },
  ];
}

function createPreviewChat(
  locale: UiLocale,
  nowMs: number,
): {
  rooms: ChatRoomItem[];
  members: ChatFamilyMemberItem[];
  activeRoomId: string;
  messages: ChatMessageItem[];
} {
  const isZh = locale === "zh-CN";
  const mainId = "33333333-4444-4555-8666-777777777777";
  const sprintId = "44444444-5555-4666-8777-888888888888";
  return {
    rooms: [
      {
        roomId: mainId,
        roomName: isZh ? "家庭主协同群" : "Family Main Room",
        keyVersion: 1,
        memberAccountBlindIds: ["a".repeat(64), "b".repeat(64), "c".repeat(64)],
      },
      {
        roomId: sprintId,
        roomName: isZh ? "发版冲刺小组" : "Release Sprint",
        keyVersion: 1,
        memberAccountBlindIds: ["a".repeat(64), "b".repeat(64)],
      },
    ],
    members: [
      { accountBlindId: "a".repeat(64), nickname: isZh ? "林晨" : "Alex", accessPolicy: "authorized" },
      { accountBlindId: "b".repeat(64), nickname: isZh ? "陈漫" : "Maya", accessPolicy: "authorized" },
      { accountBlindId: "c".repeat(64), nickname: isZh ? "周远" : "Liam", accessPolicy: "authorized" },
    ],
    activeRoomId: mainId,
    messages: [
      {
        msgId: "m1",
        senderAccountBlindId: "b".repeat(64),
        senderLabel: isZh ? "陈漫" : "Maya",
        msgKind: "text",
        text: isZh
          ? "我在跑一轮并发测试，大约 2 分钟后释放租约。"
          : "Running a short concurrent suite; releasing the lease in ~2 minutes.",
        sentAtMs: nowMs - 4 * 60_000,
      },
      {
        msgId: "m2",
        senderAccountBlindId: "a".repeat(64),
        senderLabel: isZh ? "林晨" : "Alex",
        msgKind: "quota_card",
        text: isZh
          ? `${t(locale, "chat_quota_card_prefix")} · ${formatBucketLabel("gemini-5h", locale, true)} 剩余 86% / 已用 14%`
          : `${t(locale, "chat_quota_card_prefix")} · ${formatBucketLabel("gemini-5h", locale, true)} 86% left / 14% used`,
        sentAtMs: nowMs - 2 * 60_000,
      },
    ],
  };
}

// ============================================================================
// Application Controller
// ============================================================================

class FamilyControlUiController {
  private readonly app: App;
  private readonly rootEl: HTMLElement;
  private readonly isStandalone: boolean;
  private locale: UiLocale;
  private view: UiAppViewState;
  private tideSelected = 0;
  private activeTab: VisibleTabId = "quota";
  private accountWindow: AccountWindowKey = "5h";
  private accountGeminiOnly = false;
  private maskEmails = true;
  private editingAliasKey: string | null = null;
  private removeProfileArmedKey: string | null = null;
  private connected = false;
  private hostTheme: "light" | "dark" | null = null;
  private hostCaps: HostCapabilities;
  private busyAction: string | null = null;
  private statusToast: {
    kind: "info" | "success" | "warning" | "danger";
    text: string;
  } | null = null;
  private copyFallbackText: string | null = null;
  private pillAttached = false;
  private selfEraseArmed = false;
  private selfEraseRetainedForRetry = false;
  private showPasskeyPlain = false;
  private receivedInitialResult = false;
  private hydratedPrivateProfiles = false;
  private userExplicitlySwitchedLocale = false;
  private loadedRoster: FamilyRosterViewResult | null = null;
  private loadedGrants: LoadedGrantItem[] = [];
  private chatRooms: ChatRoomItem[] = [];
  private chatFamilyMembers: ChatFamilyMemberItem[] = [];
  private activeChatRoomId = "";
  private chatMessages: ChatMessageItem[] = [];
  private chatDraftLength = 0;
  private lastHandoffUrl: string | null = null;
  private lastHandoffExpiresAtMs: number | null = null;
  private manualEnrollment = false;
  // Only the static engraving is reused. Never retain account data or form nodes here.
  private readonly artwork = new Map<VisibleTabId, Element>();
  private joinPackageWarning: string | null = null;
  private connectionTestSummary: { reachable: boolean; message: string } | null = null;
  private healthDoctorReport: HealthDoctorReport | null = null;
  private diskScan: DiskScanState | null = null;
  private reminders = new Map<string, ActiveReminder>();
  private offlineBannerDismissed = false;
  private readonly collapsedGaps = new Set<string>();
  private readonly gapKeys = new Map<string, string>();
  private isComposing = false;
  private deferredRenderPending: { preserveFormDrafts: boolean } | null = null;

  constructor(rootEl: HTMLElement) {
    this.rootEl = rootEl;
    this.isStandalone =
      typeof window === "undefined" || !window.parent || window.parent === window;
    this.locale = readStoredLocale();
    this.view = createInitialPreviewViewState(this.locale, this.isStandalone);
    if (this.isStandalone) {
      this.loadedRoster = createPreviewRoster(this.locale, Date.now());
      this.loadedGrants = createPreviewGrants(this.locale);
      const chat = createPreviewChat(this.locale, Date.now());
      this.chatRooms = chat.rooms;
      this.chatFamilyMembers = chat.members;
      this.activeChatRoomId = chat.activeRoomId;
      this.chatMessages = chat.messages;
    }
    this.syncDocumentLanguage();

    this.app = new App(
      {
        name: "家庭配额与护栏控制 (Family Control)",
        version: APP_VERSION,
      },
      {},
      { autoResize: true },
    );
  }

  private syncDocumentLanguage(): void {
    document.documentElement.lang = this.locale;
    document.title = t(this.locale, "app_title");
  }

  private applyEffectiveTheme(): void {
    const override = this.view.policy.themeOverride ?? "auto";
    if (override === "light" || override === "dark") {
      applyDocumentTheme(override);
      return;
    }
    if (this.hostTheme === "light" || this.hostTheme === "dark") {
      applyDocumentTheme(this.hostTheme);
    } else {
      document.documentElement.removeAttribute("data-theme");
    }
  }

  public async init(): Promise<void> {
    this.ensureInlineStyleMounted();

    // Register MCP App lifecycle handlers BEFORE connect()
    this.app.ontoolinput = (params) => {
      const tabArg = params.arguments?.tab;
      if (typeof tabArg === "string") {
        this.activeTab = normalizePanelTab(tabArg);
      }
      const locArg = params.arguments?.locale;
      if (typeof locArg === "string") {
        this.applyLocaleLocalOnly(normalizeUiLocale(locArg), false);
      } else {
        this.render();
      }
    };

    this.app.ontoolresult = (result) => {
      this.receivedInitialResult = true;
      if (result.structuredContent) {
        this.ingestServerState(result.structuredContent as Record<string, unknown>);
      }
      // `B-28`: Model-visible `panel` strips `accountProfiles` completely; immediately
      // hydrate private UI state via `ui_get_state` so top bar & Accounts tab have profiles!
      if (
        !this.hydratedPrivateProfiles &&
        this.connected &&
        this.hostCaps?.serverTools
      ) {
        void this.callUiTool("ui_get_state", { tab: this.activeTab }, true);
      }
    };

    this.app.ontoolcancelled = (params) => {
      this.busyAction = null;
      if (params.reason) {
        this.setToast(
          "warning",
          t(this.locale, "toast_cancelled", { reason: params.reason }),
        );
      }
      this.render();
    };

    this.app.onhostcontextchanged = (ctx) => {
      if (ctx.theme === "light" || ctx.theme === "dark") {
        this.hostTheme = ctx.theme;
        this.applyEffectiveTheme();
      }
      if (ctx.styles?.variables) {
        applyHostStyleVariables(ctx.styles.variables);
      }
    };

    this.bindDelegatedEvents();
    this.render();
    this.startCountdownTicker();

    if (!this.isStandalone) {
      await this.connectToHost();
    }
  }

  private async connectToHost(): Promise<void> {
    try {
      await this.app.connect();
      this.connected = true;
      this.hostCaps = this.app.getHostCapabilities();
      const hostCtx = this.app.getHostContext();
      if (hostCtx?.theme === "light" || hostCtx?.theme === "dark") {
        this.hostTheme = hostCtx.theme;
      }
      this.applyEffectiveTheme();
      if (hostCtx?.styles?.variables) {
        applyHostStyleVariables(hostCtx.styles.variables);
      }
      this.render();

      setTimeout(() => {
        if (!this.receivedInitialResult && this.hostCaps?.serverTools) {
          void this.callUiTool("ui_get_state", { tab: this.activeTab }, true);
        }
      }, 120);
    } catch {
      this.connected = false;
      this.render();
    }
  }

  private ensureInlineStyleMounted(): void {
    // Primary stylesheet (`APP_CSS`) is pre-inlined into `<style id="fc-app-inline-styles">` by `build.mjs`.
  }

  private update: UpdateState = {phase:"idle"};
  private updateReading = false;
  private updateNext = 0;
  private updateShown = false;
  private async readUpdate(action: "status" | "check" | "install" = "status") {
    if (this.updateReading || !this.connected || !this.hostCaps?.serverTools) return;
    this.updateReading = true;
    const previous = this.update;
    if (action !== "status") {
      this.updateShown = true;
      this.update = {phase:action === "check" ? "checking" : "downloading", version:previous.version};
      this.render(true);
    }
    try {
      const res = await this.app.callServerTool({ name:"ui_plugin_update", arguments:{ action, version:previous.version } });
      const next = res.structuredContent?.update as UpdateState | undefined;
      if (!next?.phase) throw Error("No update state");
      this.update = next;
      if ((next.phase === "available" || next.phase === "reload_pending") && (previous.version !== next.version || previous.phase !== next.phase)) this.updateShown = true;
      if (previous.phase === "current" && next.phase === "current" && action === "status") this.updateShown = false;
    } catch {
      this.update = action === "status" ? previous : {phase:"failed",reason:"network"};
    } finally {
      this.updateReading = false;
      this.updateNext = Date.now() + (["checking","installing","downloading","waiting"].includes(this.update.phase) ? 3000 : 300000);
      if (action !== "status" || JSON.stringify(previous) !== JSON.stringify(this.update)) this.render(true);
    }
  }

  private updateNotice(): string {
    const {phase, version, reason} = this.update;
    if (!this.updateShown || phase === "idle") return "";
    const en = this.locale === "en";
    const v = version ? "v" + escapeHtml(version) : "";
    const messages = {
      checking: ["正在检查更新…","Checking for updates…"],
      current: ["已是最新版本","Up to date"],
      available: version === APP_VERSION ? ["发现同版本修订 " + v, "New build available · " + v] : ["发现新版本 " + v, "Update available · " + v],
      downloading: ["正在下载并校验 " + v, "Downloading and verifying " + v],
      waiting: ["已校验，等待对话空闲后自动安装","Verified. Waiting for conversations to finish."],
      installing: ["正在安装 " + v, "Installing " + v],
      installed: [v + " 已安装，重新打开面板查看新版",v + " installed. Reopen the panel to see changes."],
      reload_pending: [v + " 已安装，当前窗口还在使用旧版。空闲后可重载",v + " installed. Reload the old session when idle."],
      failed: ({
        proxy:["代理认证失败（407），请检查代理用户名和密码","Proxy authentication failed (407). Check your proxy credentials."],
        network:["无法连接 GitHub，请稍后重试","Could not reach GitHub. Try again later."],
        integrity:["更新包校验失败，已停止安装","Verification failed. Installation stopped."],
        location:["仅支持默认目录的正式安装","Automatic updates require the default installation folder."],
        busy:["另一窗口正在检查或更新","Another window is checking or updating."],
        install:["未能完成自动安装，请稍后重试","Automatic installation could not finish. Try again later."],
      })[reason ?? "install"],
    };
    const busy = ["checking","installing","waiting","downloading"].includes(phase);
    const btn = phase === "available" || phase === "reload_pending" ? '<button type="button" class="fc-btn fc-btn-sm fc-btn-primary" data-action="install-update">' + (phase === "reload_pending" ? (en?"Reload":"重载插件") : (en?"Update now":"一键更新")) + '</button>' : "";
    return '<div class="fc-banner fc-banner-' + (phase === "failed" ? "warning" : phase === "installed" || phase === "current" ? "success" : "info") +
      '" role="status"><div class="fc-banner-top"><span class="fc-banner-title">' + messages[phase][en ? 1 : 0] +
      '</span><div>' + btn + (busy ? "" : '<button type="button" class="fc-btn fc-btn-sm fc-btn-ghost" data-action="hide-update">' + (en?"Dismiss":"关闭") + '</button>') +
      '</div></div>' + (phase === "available" ? '<div class="fc-banner-body">' + (en?"Download from GitHub. Applies when idle.":"从 GitHub 下载，等对话空闲后自动安装，保留绑定和设置。") + '</div>' : "") + '</div>';
  }

  private switchPollKey = 0;
  private switchPollCount = 0;
  private switchNextPoll = 0;
  private switchReading = false;
  private switchLastProbe = 0;

  private async readSwitchProgress(onReturn = false): Promise<void> {
    if (!this.connected || !this.hostCaps?.serverTools || document.hidden || this.busyAction || this.switchReading) return;
    const intent = this.view.switchIntent;
    const now = Date.now();
    if (intent && intent.startedAtMs !== this.switchPollKey) {
      this.switchPollKey = intent.startedAtMs;
      this.switchPollCount = 0;
      this.switchNextPoll = 0;
    }
    const snap = this.view.snapshot;
    const complete = intent && this.view.accountProfiles?.activeProfileKey === intent.target &&
      !snap.pendingSwitch && !snap.quotaError && (snap.quotaUpdatedAtMs ?? 0) >= intent.startedAtMs &&
      (this.view.hub.airGapped || (snap.syncHealth?.lastSuccessAtMs ?? 0) >= intent.startedAtMs);
    if (intent && now - intent.startedAtMs >= 900000) {
      this.view.switchIntent = null;
      this.render(true);
      return;
    }
    if (complete || (!onReturn && (!intent || now < this.switchNextPoll))) return;
    if (onReturn && now - this.switchLastProbe < 1500) return;
    if (onReturn && !intent && this.activeTab !== "switch") return;
    const tab = this.activeTab;
    this.switchReading = true;
    this.switchNextPoll = now + Math.min(30000, 1000 * 2 ** Math.min(5, this.switchPollCount++));
    try {
      // Refresh the local identity only. Never initiate login, family sync or chat reads on focus.
      this.switchLastProbe = now;
      const result = await this.app.callServerTool({ name: "ui_get_state", arguments: { tab, probeIdentity:true } });
      if (result.isError || !result.structuredContent || this.busyAction || this.activeTab !== tab ||
          this.view.switchIntent?.startedAtMs !== intent?.startedAtMs) return;
      this.ingestServerState(result.structuredContent as Record<string, unknown>);
    } catch { /* A manual refresh is still available. */ }
    finally { this.switchReading = false; }
  }

  private startCountdownTicker(): void {
    let lastRosterCheck = Date.now(), lastIdentityRead = 0;
    let readingIdentity = false, identityDue = false;
    const checkIdentity = async () => {
      if (document.hidden || !this.connected || !this.hostCaps?.serverTools) return;
      if (this.busyAction || this.switchReading || readingIdentity) { identityDue = true; return; }
      readingIdentity = true;
      identityDue = false;
      lastIdentityRead = Date.now();
      const tab = this.activeTab;
      try {
        const result = await this.app.callServerTool({name:"ui_get_state",arguments:{identityOnly:true}});
        const local = result.structuredContent, snap = this.view.snapshot;
        if (this.busyAction || tab !== this.activeTab) { identityDue = true; return; }
        if (!local || local.generation === undefined) return;
        // Reuse the lightweight identity poll to surface a verified release in an open panel.
        if (local.availableVersion && (local.availableVersion !== this.update.version || this.update.phase === "current")) void this.readUpdate();
        const changed = local.generation !== (snap.identityGeneration ?? 0) ||
          local.mode !== snap.mode || local.pending !== Boolean(snap.pendingSwitch);
        if (!changed && (tab !== "quota" || local.quotaAt === (snap.quotaUpdatedAtMs ?? 0))) return;
        await this.callUiTool("ui_get_state", { tab }, true);
        if (changed && this.activeTab === "family" && !this.view.snapshot.pendingSwitch) void this.autoLoadRoster(true);
      } catch { /* The plugin may be reloading. */ }
      finally { readingIdentity = false; }
    };
    document.addEventListener("visibilitychange", () => { if (!document.hidden) void checkIdentity(); });
    window.addEventListener("focus", () => { void this.readSwitchProgress(true); void this.readUpdate(); });
    document.addEventListener("visibilitychange", () => { void this.readSwitchProgress(true); });
    setInterval(() => {
      if (document.hidden && !this.reminders.size) return;
      if (identityDue || Date.now() - lastIdentityRead >= 15000) void checkIdentity();
      if (!document.hidden && Date.now() >= this.updateNext && !this.busyAction) void this.readUpdate();
      if (this.view.switchIntent) void this.readSwitchProgress();
      const nowMs = Date.now();
      if (this.activeTab === "family" && !document.hidden && !this.busyAction &&
          this.view.hub.enrolled && !this.view.snapshot.pendingSwitch && this.view.snapshot.mode !== "signed_out" && nowMs - lastRosterCheck >= 30 * 60_000) {
        lastRosterCheck = nowMs;
        void this.autoLoadRoster(true);
      }
      if (!document.hidden) {
        this.rootEl.querySelectorAll<HTMLElement>("[data-reset-ms], [data-reset-short-ms]").forEach((node) => {
          const short = node.hasAttribute("data-reset-short-ms");
          const raw = short ? node.dataset.resetShortMs : node.dataset.resetMs;
          const ms = raw ? Number(raw) : Number.NaN;
          const text = short ? formatCountdownShortLocalized(Number.isFinite(ms) ? ms : null, nowMs, this.locale)
            : Number.isFinite(ms) ? formatCountdownLocalized(ms, nowMs, this.locale) : t(this.locale, "countdown_untouched");
          if (node.textContent !== text) node.textContent = text;
        });
      }

      let firedAny = false;
      for (const [key, rem] of this.reminders.entries()) {
        if (rem.targetMs <= nowMs) {
          this.reminders.delete(key);
          this.setToast("info", t(this.locale, "reminder_fired_toast", { label: rem.label }));
          firedAny = true;
          try {
            if (typeof Notification !== "undefined" && Notification.permission === "granted") {
              new Notification(t(this.locale, "app_title"), {
                body: t(this.locale, "reminder_fired_toast", { label: rem.label }),
              });
            }
          } catch {
            // Sandboxed iframe may disallow Web Notifications
          }
        }
      }
      if (firedAny) {
        this.render(true);
      }
    }, 1000);
  }

  private captureFormDrafts(): Map<string, string> {
    const drafts = new Map<string, string>();
    const controls = this.rootEl.querySelectorAll<
      HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement
    >("input[id], select[id], textarea[id]");
    controls.forEach((el) => {
      if (el.id) {
        drafts.set(
          el.id,
          el.type === "checkbox" ? String((el as HTMLInputElement).checked) : el.value,
        );
      }
    });
    return drafts;
  }

  private restoreFormDrafts(drafts: Map<string, string>): void {
    if (drafts.size === 0) return;
    drafts.forEach((val, id) => {
      const el = this.rootEl.querySelector<
        HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement
      >(`#${CSS.escape(id)}`);
      if (!el) return;
      if (el instanceof HTMLInputElement && el.type === "checkbox") {
        el.checked = val === "true";
      } else if (el instanceof HTMLSelectElement) {
        if (Array.from(el.options).some((opt) => opt.value === val)) {
          el.value = val;
        }
      } else {
        // Restore even when cleared to "" so user-cleared prefilled inputs never revert on poll!
        el.value = val;
      }
    });
  }

  private captureFocusAndScroll(): {
    activeId: string | null;
    selectionStart: number | null;
    selectionEnd: number | null;
    selectionDirection: "forward" | "backward" | "none" | null;
    viewportScrollTop: number;
    chatFeedScrollTop: number;
  } {
    const active = document.activeElement as HTMLElement | null;
    let activeId: string | null = null;
    let selectionStart: number | null = null;
    let selectionEnd: number | null = null;
    let selectionDirection: "forward" | "backward" | "none" | null = null;

    if (active && this.rootEl.contains(active) && active.id) {
      activeId = active.id;
      if (
        active instanceof HTMLInputElement ||
        active instanceof HTMLTextAreaElement
      ) {
        try {
          selectionStart = active.selectionStart;
          selectionEnd = active.selectionEnd;
          selectionDirection = active.selectionDirection;
        } catch {
          // Non-text inputs (e.g. number/checkbox) throw on selectionStart
        }
      }
    }

    const viewport = this.rootEl.querySelector<HTMLElement>(".fc-viewport");
    const chatFeed = this.rootEl.querySelector<HTMLElement>(".fc-chat-feed");
    return {
      activeId,
      selectionStart,
      selectionEnd,
      selectionDirection,
      viewportScrollTop: viewport ? viewport.scrollTop : 0,
      chatFeedScrollTop: chatFeed ? chatFeed.scrollTop : 0,
    };
  }

  private restoreFocusAndScroll(saved: {
    activeId: string | null;
    selectionStart: number | null;
    selectionEnd: number | null;
    selectionDirection: "forward" | "backward" | "none" | null;
    viewportScrollTop: number;
    chatFeedScrollTop: number;
  }): void {
    const viewport = this.rootEl.querySelector<HTMLElement>(".fc-viewport");
    if (viewport && saved.viewportScrollTop > 0) {
      viewport.scrollTop = saved.viewportScrollTop;
    }
    const chatFeed = this.rootEl.querySelector<HTMLElement>(".fc-chat-feed");
    if (chatFeed && saved.chatFeedScrollTop > 0) {
      chatFeed.scrollTop = saved.chatFeedScrollTop;
    }
    if (saved.activeId) {
      const target = this.rootEl.querySelector<HTMLElement>(
        `#${CSS.escape(saved.activeId)}`,
      );
      if (target) {
        try {
          target.focus({ preventScroll: true });
        } catch {
          target.focus();
        }
        if (
          (target instanceof HTMLInputElement ||
            target instanceof HTMLTextAreaElement) &&
          saved.selectionStart !== null &&
          saved.selectionEnd !== null
        ) {
          try {
            target.setSelectionRange(
              saved.selectionStart,
              saved.selectionEnd,
              saved.selectionDirection ?? undefined,
            );
          } catch {
            // Non-text inputs ignore setSelectionRange
          }
        }
      }
    }
  }

  private scrollChatFeedToBottom(): void {
    const feed = this.rootEl.querySelector<HTMLElement>(".fc-chat-feed");
    if (feed) {
      feed.scrollTop = feed.scrollHeight;
    }
  }

  private async copyTextWithFallback(text: string, successToast?: string): Promise<void> {
    const trimmed = text;
    if (!trimmed) return;
    let copied = false;
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(trimmed);
        copied = true;
      }
    } catch {
      copied = false;
    }
    if (!copied) {
      try {
        const ta = document.createElement("textarea");
        ta.value = trimmed;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.focus();
        ta.select();
        copied = document.execCommand("copy");
        document.body.removeChild(ta);
      } catch {
        copied = false;
      }
    }
    if (copied) {
      this.copyFallbackText = null;
      this.setToast("success", successToast ?? t(this.locale, "toast_copied"));
    } else {
      this.copyFallbackText = trimmed;
      this.setToast("warning", t(this.locale, "toast_copy_failed"));
    }
    this.render(true);
  }

  private applyLocaleLocalOnly(nextLocale: UiLocale, persistServer: boolean): void {
    const normalized = normalizeUiLocale(nextLocale);
    this.locale = normalized;
    this.userExplicitlySwitchedLocale = true;
    writeStoredLocale(normalized);
    this.syncDocumentLanguage();

    if (this.isStandalone && !this.receivedInitialResult) {
      const prevPolicy = this.view.policy;
      const prevProfiles = this.view.accountProfiles;
      const prevDryRun = this.view.dryRunPreview;
      this.view = {
        ...createInitialPreviewViewState(normalized, true),
        policy: { ...prevPolicy, locale: normalized },
        accountProfiles: prevProfiles,
        dryRunPreview: prevDryRun ?? null,
      };
      this.loadedRoster = createPreviewRoster(normalized, Date.now());
      this.loadedGrants = createPreviewGrants(normalized);
      const chat = createPreviewChat(normalized, Date.now());
      this.chatRooms = chat.rooms;
      this.chatFamilyMembers = chat.members;
      if (!this.chatRooms.some((r) => r.roomId === this.activeChatRoomId)) {
        this.activeChatRoomId = chat.activeRoomId;
      }
      this.chatMessages = chat.messages;
    } else {
      this.view = {
        ...this.view,
        locale: normalized,
        policy: { ...this.view.policy, locale: normalized },
      };
    }
    this.render(true);

    if (persistServer && this.connected && this.hostCaps?.serverTools) {
      void this.app
        .callServerTool({
          name: "ui_set_policy",
          arguments: { locale: normalized, tab: this.activeTab },
        })
        .then((res) => {
          if (!res.isError && res.structuredContent) {
            this.ingestServerState(res.structuredContent as Record<string, unknown>);
          }
        })
        .catch(() => {
          // Local UI switch already succeeded
        });
    }
  }

  private ingestServerState(payload: Record<string, unknown>): void {
    const candidateState =
      payload.snapshot && payload.policy && payload.hub
        ? (payload as unknown as UiAppViewState)
        : payload.state && typeof payload.state === "object"
          ? (payload.state as UiAppViewState)
          : null;

    let resetDrafts = false;
    if (candidateState) {
      const next = candidateState.snapshot;
      const prev = this.view.snapshot;
      if (next.identityGeneration && prev.identityGeneration && next.identityGeneration < prev.identityGeneration) return;
      if (next.identityGeneration !== prev.identityGeneration || next.activeAccountBlindId !== prev.activeAccountBlindId ||
          next.mode !== prev.mode || next.pendingSwitch !== prev.pendingSwitch ||
          candidateState.hub.airGapped !== this.view.hub.airGapped) {
        resetDrafts = true;
        this.loadedRoster = null;
        this.collapsedGaps.clear();
        this.gapKeys.clear();
        this.loadedGrants = [];
        this.chatMessages = [];
        this.chatRooms = [];
        this.chatFamilyMembers = [];
        this.activeChatRoomId = "";
        this.chatDraftLength = 0;
      }
      const serverLocale = normalizeUiLocale(
        candidateState.locale ??
          candidateState.policy?.locale ??
          (candidateState.snapshot as { locale?: unknown })?.locale ??
          DEFAULT_UI_LOCALE,
      );

      if (!this.userExplicitlySwitchedLocale || serverLocale === this.locale) {
        this.locale = serverLocale;
        writeStoredLocale(serverLocale);
        this.syncDocumentLanguage();
      }

      const prevDryRun = resetDrafts ? null : this.view.dryRunPreview;
      const incomingProfiles =
        candidateState.accountProfiles !== undefined &&
        candidateState.accountProfiles !== null
          ? candidateState.accountProfiles
          : resetDrafts ? null : this.view.accountProfiles ?? null;

      if (
        incomingProfiles &&
        (incomingProfiles.profiles.length > 0 ||
          incomingProfiles.profiles.some(
            (p) => typeof p.email === "string" && p.email.length > 0,
          ))
      ) {
        this.hydratedPrivateProfiles = true;
      }

      this.view = {
        ...this.view,
        ...candidateState,
        appVersion: candidateState.appVersion ?? APP_VERSION,
        locale: this.locale,
        policy: {
          ...this.view.policy,
          ...candidateState.policy,
          composerCoexistCompact: candidateState.policy.composerCoexistCompact ?? true,
          sidebarAccountSwitcherEnabled:
            candidateState.policy.sidebarAccountSwitcherEnabled ?? true,
          privacyBlurEnabled: Boolean(candidateState.policy.privacyBlurEnabled),
          themeOverride: candidateState.policy.themeOverride ?? this.view.policy.themeOverride ?? "auto",
          quietHours: candidateState.policy.quietHours ?? this.view.policy.quietHours,
        },
        accountProfiles: incomingProfiles,
        slotQueue: candidateState.slotQueue ?? this.view.slotQueue ?? [],
        unmonitoredAnalysis:
          candidateState.unmonitoredAnalysis ?? null,
        recentViolations:
          candidateState.recentViolations ?? [],
        localIntegrity:
          candidateState.localIntegrity ?? this.view.localIntegrity ?? null,
        swarmTreeRollups: candidateState.swarmTreeRollups ?? this.view.swarmTreeRollups ?? [],
        cacheSavings: candidateState.cacheSavings ?? this.view.cacheSavings ?? null,
        safetyStats: candidateState.safetyStats ?? this.view.safetyStats,
        sidecarHud: candidateState.sidecarHud ?? this.view.sidecarHud,
        covenant: candidateState.covenant ?? this.view.covenant,
        softDiplomacyTemplates:
          candidateState.softDiplomacyTemplates ?? this.view.softDiplomacyTemplates,
        lifecyclePrefs: candidateState.lifecyclePrefs ?? this.view.lifecyclePrefs,
        dryRunPreview: candidateState.dryRunPreview ?? prevDryRun ?? null,
      };
      this.applyEffectiveTheme();
      if (
        candidateState.activeTab &&
        normalizePanelTab(candidateState.activeTab) !== this.activeTab &&
        !this.busyAction
      ) {
        this.activeTab = normalizePanelTab(candidateState.activeTab);
      }
    }
    if (!resetDrafts && !this.view.hub.airGapped && payload.roster && typeof payload.roster === "object") {
      this.loadedRoster = payload.roster as FamilyRosterViewResult;
    }
    this.render(!resetDrafts);
  }

  private setToast(
    kind: "info" | "success" | "warning" | "danger",
    text: string,
  ): void {
    this.statusToast = { kind, text };
  }

  private async callUiTool(
    toolName: string,
    args: Record<string, unknown> = {},
    silent = false,
  ): Promise<Record<string, unknown> | null> {
    if (!this.connected || !this.hostCaps?.serverTools) {
      if (!silent) {
        this.setToast(
          this.isStandalone ? "info" : "danger",
          this.isStandalone
            ? t(this.locale, "toast_standalone_readonly")
            : t(this.locale, "toast_disconnected_error"),
        );
        this.render(true);
      }
      return null;
    }

    const familyRequest = /^ui_(get_roster|chat_|list_grants|vote_grant|slot_queue)/.test(toolName);
    const readOnlyRoster = toolName === "ui_get_roster" && this.view.snapshot.mode === "personal_bypass";
    if (familyRequest && this.view.hub.airGapped && !readOnlyRoster) return null;
    const generation = this.view.snapshot.identityGeneration;
    this.busyAction = toolName;
    if (!silent) this.render(true);
    try {
      const res = await this.app.callServerTool({
        name: toolName,
        arguments: args,
      });
      this.busyAction = null;
      if (res.isError) {
        const sc = res.structuredContent as Record<string, unknown> | undefined;
        const localizedMsg =
          typeof sc?.message === "string" && sc.message.length > 0
            ? sc.message
            : typeof sc?.title === "string" && sc.title.length > 0
              ? sc.title
              : t(this.locale, "toast_tool_error");
        const hint =
          typeof sc?.actionHint === "string" && sc.actionHint.length > 0
            ? ` ${sc.actionHint}`
            : "";
        this.setToast("danger", `${localizedMsg}${hint}`);
        this.render(true);
        return null;
      }
      if (familyRequest && (generation !== this.view.snapshot.identityGeneration || (this.view.hub.airGapped && !readOnlyRoster))) return null;
      const structured = (res.structuredContent ?? {}) as Record<string, unknown>;
      if (toolName === "ui_get_roster" && structured.generation !== undefined &&
          structured.generation !== (this.view.snapshot.identityGeneration ?? 0)) return null;
      if (toolName !== "ui_get_roster") this.ingestServerState(structured);
      return structured;
    } catch (err) {
      this.busyAction = null;
      const msg = err instanceof Error ? err.message : String(err);
      if (!silent) {
        this.setToast("danger", t(this.locale, "toast_tool_failed", { msg }));
      }
      this.render(true);
      return null;
    }
  }

  private async autoLoadRoster(silent = true): Promise<void> {
    if (!this.connected || !this.hostCaps?.serverTools) return;
    const res = await this.callUiTool("ui_get_roster", {}, silent);
    if (!res?.roster) { this.loadedRoster = null; this.render(true); return; }
    if (res && res.roster && typeof res.roster === "object") {
      this.loadedRoster = res.roster as FamilyRosterViewResult;
      if (!silent) {
        this.setToast("success", t(this.locale, "toast_roster_loaded"));
      }
      this.render(true);
    }
  }

  private async autoLoadGrants(silent = true): Promise<void> {
    if (!this.connected || !this.hostCaps?.serverTools) return;
    const res = await this.callUiTool("ui_list_grants", {}, silent);
    if (res && Array.isArray(res.grants)) {
      this.loadedGrants = res.grants as DecryptedGrantItem[];
      this.render(true);
    }
  }

  private async autoLoadChat(silent = true): Promise<void> {
    if (!this.connected || !this.hostCaps?.serverTools) return;
    const res = await this.callUiTool("ui_chat_rooms", {}, silent);
    if (res) {
      this.chatRooms = (res.rooms as ChatRoomItem[]) ?? [];
      this.chatFamilyMembers = (res.familyMembers as ChatFamilyMemberItem[]) ?? [];
      if (!this.activeChatRoomId && this.chatRooms[0]) {
        this.activeChatRoomId = this.chatRooms[0].roomId;
      }
      if (this.activeChatRoomId) {
        const mr = await this.callUiTool(
          "ui_chat_msgs",
          { roomId: this.activeChatRoomId },
          true,
        );
        if (mr && Array.isArray(mr.messages)) {
          this.chatMessages = mr.messages as ChatMessageItem[];
        }
      }
      this.render(true);
      this.scrollChatFeedToBottom();
    }
  }

  private async handleInjectTokenSaverPill(clear = false): Promise<void> {
    if (!this.connected || !this.hostCaps?.updateModelContext) {
      this.setToast("info", t(this.locale, "toast_pill_need_chat"));
      this.render(true);
      return;
    }

    this.busyAction = "context_pill";
    this.render(true);
    try {
      if (clear) {
        await this.app.updateModelContext({ content: [] });
        this.pillAttached = false;
        this.setToast("info", t(this.locale, "toast_pill_cleared"));
      } else {
        await this.app.updateModelContext({
          content: [
            {
              type: "text",
              text: this.view.tokenSaverDirective,
              _meta: {
                "com.google.antigravity/ui": {
                  label: t(this.locale, "pill_ui_label"),
                },
              },
            },
            {
              type: "resource_link",
              uri: QUOTA_CURRENT_RESOURCE_URI,
              name: "current-quota.json",
              title:
                this.locale === "zh-CN"
                  ? "实时家庭配额只读快照 (family-control://quota/current)"
                  : "Live Family Quota Snapshot (family-control://quota/current)",
              mimeType: "application/json",
            },
          ],
        });
        this.pillAttached = true;
        this.setToast("success", t(this.locale, "toast_pill_attached"));
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.setToast("danger", t(this.locale, "toast_pill_error", { msg }));
    } finally {
      this.busyAction = null;
      this.render(true);
    }
  }

  private async handleSendCompact(): Promise<void> {
    if (!this.connected || !this.hostCaps?.message) return;
    try {
      const res = await this.app.sendMessage({
        role: "user",
        content: [{ type: "text", text: "/compact" }],
      });
      if (!res?.isError) {
        this.setToast("success", t(this.locale, "toast_compact_sent"));
      } else {
        this.setToast("warning", t(this.locale, "toast_tool_error"));
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.setToast("danger", t(this.locale, "toast_tool_failed", { msg }));
    }
    this.render(true);
  }

  private async handleSendWeeklyReport(): Promise<void> {
    if (!this.connected || !this.hostCaps?.message) return;
    const prompt =
      this.locale === "zh-CN"
        ? "请读取 family-control://quota/current 并调用 quota_status 与 swarm_cost_summary，生成一份精炼的零隐私家庭配额周报（含各池余量、7 天匀速评估、Swarm 成本摘要与下周错峰建议，禁止包含任何邮箱或本地路径）。"
        : "Read family-control://quota/current and call quota_status + swarm_cost_summary to draft a concise Zero-PII family weekly quota report (pool balances, 7d pace, Swarm cost summary, staggering tips; zero emails or local paths).";
    try {
      const params = {
        role: "user" as const,
        content: [{ type: "text" as const, text: prompt }],
        _meta: {
          "com.google.antigravity/message": {
            target: "new",
          },
        },
      };
      const res = await this.app.sendMessage(
        params as Parameters<App["sendMessage"]>[0],
      );
      if (!res?.isError) {
        this.setToast("success", t(this.locale, "toast_weekly_report_sent"));
      } else {
        this.setToast("warning", t(this.locale, "toast_tool_error"));
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.setToast("danger", t(this.locale, "toast_tool_failed", { msg }));
    }
    this.render(true);
  }

  private async openUserGuide(): Promise<void> {
    const { hub, snapshot } = this.view;
    const lang = this.locale === "en" ? "en" : "zh-CN";
    let url = "https://github.com/Cunningham520/agy-family-control/blob/main/docs/guides/member-" + lang + ".pdf";
    if (this.connected && hub.enrolled && !hub.airGapped && !snapshot.pendingSwitch &&
        snapshot.activeAccountBlindId && hub.dashboardOrigin?.startsWith("https://")) {
      if (!this.loadedRoster?.enrolled) await this.autoLoadRoster(true);
      if (this.view.snapshot.identityGeneration !== snapshot.identityGeneration ||
          this.view.snapshot.activeAccountBlindId !== snapshot.activeAccountBlindId ||
          this.view.hub.dashboardOrigin !== hub.dashboardOrigin || this.view.hub.airGapped) return;
      // The roster is only a navigation hint. The dashboard checks the signed-in role again.
      if (this.loadedRoster?.members.some(m => m.accountBlindId === snapshot.activeAccountBlindId && m.role === "admin")) {
        url = hub.dashboardOrigin + "/?guide=" + lang;
      }
    }
    await this.handleOpenExternalLink(url);
  }

  private async handleOpenExternalLink(url: string): Promise<void> {
    if (!url) return;
    if (this.connected && this.hostCaps?.openLinks) {
      try {
        const res = await this.app.openLink({ url });
        if (!res?.isError) return;
      } catch {
        // Fallback below
      }
    }
    await this.copyTextWithFallback(url);
  }

  private async handleOpenAuditInSidePane(): Promise<void> {
    const uri = this.view.auditFileUri;
    if (!uri || !this.connected) {
      this.setToast("info", t(this.locale, "audit_open_pane_fallback"));
      this.render(true);
      return;
    }
    try {
      const reqClient = this.app as unknown as {
        request?: (
          req: { method: string; params: Record<string, unknown> },
          schema: unknown,
        ) => Promise<{ isError?: boolean }>;
      };
      if (typeof reqClient.request !== "function") {
        this.setToast("info", t(this.locale, "audit_open_pane_fallback"));
        this.render(true);
        return;
      }
      const res = await reqClient.request(
        {
          method: "com.google.antigravity/toggle-aux-pane",
          params: { tabType: "fileView", uri },
        },
        PASSTHROUGH_RESULT_SCHEMA,
      );
      if (res?.isError) {
        this.setToast("info", t(this.locale, "audit_open_pane_fallback"));
        this.render(true);
      }
    } catch {
      this.setToast("info", t(this.locale, "audit_open_pane_fallback"));
      this.render(true);
    }
  }

  private buildShareQuotaCardText(): string {
    const nonFlow = this.view.snapshot.buckets.filter(
      (b) => !isFlowBucketId(b.bucketId),
    );
    const fiveHourBuckets = nonFlow.filter((b) => b.window === "5h");
    const chosen = fiveHourBuckets.length > 0 ? fiveHourBuckets.slice(0, 2) : nonFlow.slice(0, 1);
    if (chosen.length === 0) {
      return t(this.locale, "chat_quota_card_empty");
    }
    const nowMs = Date.now();
    const parts = chosen.map((b) => {
      const rem = formatPctCompact(b.remainingPpm / 10_000);
      const used = formatPctCompact(100 - b.remainingPpm / 10_000);
      const label = formatBucketLabel(b.bucketId, this.locale, true);
      const exact = formatExactResetLocalized(b.resetAtMs, nowMs, this.locale);
      const metric = t(this.locale, "rem_used_label", { rem, used });
      return exact ? `${label}: ${metric} (${exact})` : `${label}: ${metric}`;
    });
    return `${t(this.locale, "chat_quota_card_prefix")} · ${parts.join(" | ")}`;
  }

  private bindDelegatedEvents(): void {
    // Pause background re-renders during CJK IME composition (`P1-U5`)
    this.rootEl.addEventListener("compositionstart", () => {
      this.isComposing = true;
    });
    this.rootEl.addEventListener("compositionend", () => {
      this.isComposing = false;
      if (this.deferredRenderPending) {
        const pending = this.deferredRenderPending;
        this.deferredRenderPending = null;
        this.render(pending.preserveFormDrafts);
      }
    });

    this.rootEl.addEventListener("input", (ev) => {
      const el = ev.target as HTMLElement | null;
      if (el instanceof HTMLInputElement && el.id === "fc-chat-msg-input") {
        this.chatDraftLength = el.value.length;
        const counter = this.rootEl.querySelector<HTMLElement>("#fc-chat-char-counter");
        if (counter) {
          counter.textContent = t(this.locale, "chat_char_count", {
            used: this.chatDraftLength,
            max: MAX_CHAT_CHARS,
          });
          counter.classList.toggle(
            "fc-char-counter-warn",
            this.chatDraftLength >= Math.floor(MAX_CHAT_CHARS * 0.9),
          );
        }
      }
    });

    this.rootEl.addEventListener("click", (ev) => {
      const target = (ev.target as HTMLElement | null)?.closest<HTMLElement>(
        "[data-action]",
      );
      if (!target) return;
      const action = target.getAttribute("data-action");
      if (!action) return;

      if (action === "self-boost") {
        const bucketId = target.getAttribute("data-bucket");
        if (!bucketId || this.busyAction || !this.connected) return;
        void this.callUiTool("ui_request_grant", {bucketId, extraPpm:500_000, selfBoost:true}).then(res => {
          const result = res?.grantResult as {requested:boolean; message:string} | undefined;
          if (result) this.setToast(result.requested ? "success" : "warning", result.message);
          this.render(false);
        });
        return;
      }

      if (action === "user-guide") {
        void this.openUserGuide();
        return;
      }
      if (action === "set-locale") {
        const nextLoc = target.getAttribute("data-locale");
        if (nextLoc === "zh-CN" || nextLoc === "en") {
          this.applyLocaleLocalOnly(nextLoc, true);
        }
        return;
      }

      if (action === "cycle-theme") {
        const cur = this.view.policy.themeOverride ?? "auto";
        const next: UiThemeOverride =
          cur === "auto" ? "dark" : cur === "dark" ? "light" : "auto";
        this.view = {
          ...this.view,
          policy: { ...this.view.policy, themeOverride: next },
        };
        this.applyEffectiveTheme();
        this.render(true);
        if (this.connected && this.hostCaps?.serverTools) {
          void this.callUiTool(
            "ui_set_policy",
            { themeOverride: next, tab: this.activeTab },
            true,
          );
        }
        return;
      }

      if (action === "toggle-privacy-blur") {
        const nextBlur = !this.view.policy.privacyBlurEnabled;
        this.view = {
          ...this.view,
          policy: { ...this.view.policy, privacyBlurEnabled: nextBlur },
        };
        this.render(true);
        if (this.connected && this.hostCaps?.serverTools) {
          void this.callUiTool(
            "ui_set_policy",
            { privacyBlurEnabled: nextBlur, tab: this.activeTab },
            true,
          );
        }
        return;
      }

      if (action === "check-update" || action === "install-update") {
        void this.readUpdate(action === "check-update" ? "check" : "install");
        return;
      }
      if (action === "hide-update") { this.updateShown = false; this.render(true); return; }
      if (action === "retry-connect") {
        void this.connectToHost();
        return;
      }

      if (action === "go-to-enroll") {
        this.activeTab = "privacy";
        this.selfEraseArmed = false;
        this.editingAliasKey = null;
        this.removeProfileArmedKey = null;
        this.render(false);
        const focusEl =
          this.rootEl.querySelector<HTMLInputElement>("#fc-join-pkg-input") ??
          this.rootEl.querySelector<HTMLInputElement>("#fc-enroll-endpoint");
        if (focusEl) {
          const parent = focusEl.closest("details");
          if (parent) parent.open = true;
          focusEl.scrollIntoView?.({ block: "center" });
          focusEl.focus();
        }
        return;
      }

      if (action === "toggle-local-gap") {
        const key = this.gapKeys.get(target.getAttribute("data-bucket") ?? "");
        if (!key) return;
        if (this.collapsedGaps.has(key)) this.collapsedGaps.delete(key);
        else this.collapsedGaps.add(key);
        this.render(true);
        return;
      }

      if (action === "dismiss-offline-banner") {
        this.offlineBannerDismissed = true;
        this.render(true);
        return;
      }

      if (action === "clear-tamper-state") {
        if (!this.connected) {
          this.setToast("danger", t(this.locale, "toast_disconnected_error"));
          this.render(true);
          return;
        }
        void this.callUiTool("ui_clear_tamper_state", {
          tab: this.activeTab,
          locale: this.locale,
        }).then((res) => {
          if (!res) return;
          if (res.stateTamperDetected === false) {
            this.setToast("success", t(this.locale, "toast_tamper_cleared"));
          } else {
            this.setToast("warning", t(this.locale, "toast_tamper_still_invalid"));
          }
          this.render(true);
        });
        return;
      }

      if (action === "switch-tab") {
        const rawTab = target.getAttribute("data-tab") as PanelTabId | null;
        if (rawTab) {
          const tab = normalizePanelTab(rawTab);
          this.activeTab = tab;
          this.selfEraseArmed = false;
          this.editingAliasKey = null;
          this.removeProfileArmedKey = null;
          this.render(false);
          if (tab === "family") {
            void this.autoLoadRoster(true);
          } else if (tab === "chat") {
            void this.autoLoadRoster(true);
            void this.autoLoadGrants(true);
            void this.autoLoadChat(true);
            this.scrollChatFeedToBottom();
          } else if (
            tab === "switch" &&
            this.connected &&
            this.hostCaps?.serverTools &&
            !this.hydratedPrivateProfiles
          ) {
            void this.callUiTool("ui_get_state", { tab: "switch" }, true);
          }
        }
        return;
      }

      if (action === "reload-roster") {
        if (!this.connected) {
          this.setToast("info", t(this.locale, "toast_standalone_preview"));
          this.render(true);
          return;
        }
        void this.autoLoadRoster(false);
        return;
      }

      if (action === "switch-account-direct") {
        const profileKey = (target.dataset.profileKey ?? "").trim().toLowerCase();
        if (!profileKey) return;
        const zh = this.locale === "zh-CN";
        void this.callUiTool("ui_switch_account", {
          profileKey,
          locale: this.locale,
        }).then((result) => {
          if (result) {
            this.setToast(
              "success",
              zh
                ? "系统凭据校验通过，正在安全重启 Antigravity 切换账号…"
                : "OS keyring verified — restarting Antigravity to switch account…",
            );
            this.render(true);
          }
        });
        return;
      }

      if (action === "switch-target" || action === "cancel-switch") {
        const profile = this.view.accountProfiles?.profiles.find(p => p.profileKey === target.dataset.profileKey);
        void this.callUiTool("ui_switch_check", action === "cancel-switch" ? {cancel:true} : {
          targetProfile: profile?.profileKey, targetMode: profile?.isFamilyAccount ? "family" : "personal",
          refreshHubLeases:false,locale:this.locale,
        }).then(result => {
          if (result && profile) {
            this.setToast("info",t(this.locale,"toast_account_menu_guide"));
            this.render(true);
          }
        });
        return;
      }
      if (action === "open-menu-guide") {
        this.setToast("info", t(this.locale, "toast_account_menu_guide"));
        this.render(true);
        return;
      }

      if (action === "set-acct-window") {
        const win = target.getAttribute("data-win");
        if (win === "5h" || win === "weekly") {
          this.accountWindow = win;
          this.render(true);
        }
        return;
      }

      if (action === "toggle-acct-gemini-only") {
        this.accountGeminiOnly = !this.accountGeminiOnly;
        this.render(true);
        return;
      }

      if (action === "toggle-email-mask") {
        this.maskEmails = !this.maskEmails;
        this.render(true);
        return;
      }

      if (action === "start-edit-alias") {
        const key = target.getAttribute("data-profile-key");
        if (key) {
          this.editingAliasKey = key;
          this.render(false);
          const input = this.rootEl.querySelector<HTMLInputElement>("#fc-alias-input");
          input?.focus();
          input?.select();
        }
        return;
      }

      if (action === "cancel-edit-alias") {
        this.editingAliasKey = null;
        this.render(false);
        return;
      }

      if (action === "arm-remove-profile") {
        const key = target.getAttribute("data-profile-key");
        this.removeProfileArmedKey = this.removeProfileArmedKey === key ? null : key;
        this.render(true);
        return;
      }

      if (action === "confirm-remove-profile") {
        const key = target.getAttribute("data-profile-key");
        if (!key) return;
        this.removeProfileArmedKey = null;
        if (!this.connected) {
          if (this.view.accountProfiles) {
            this.view = {
              ...this.view,
              accountProfiles: {
                ...this.view.accountProfiles,
                profiles: this.view.accountProfiles.profiles.filter(
                  (p) => p.profileKey !== key,
                ),
              },
            };
          }
          this.setToast("info", t(this.locale, "toast_profile_removed"));
          this.render(true);
          return;
        }
        void this.callUiTool("ui_remove_profile", {
          profileKey: key,
          confirmRemove: true,
        }).then((res) => {
          if (res) {
            this.setToast("success", t(this.locale, "toast_profile_removed"));
            this.render(true);
          }
        });
        return;
      }

      if (action === "dismiss-toast") {
        this.statusToast = null;
        this.render(true);
        return;
      }

      if (action === "dismiss-copy-fallback") {
        this.copyFallbackText = null;
        this.render(true);
        return;
      }

      if (action === "refresh") {
        if (!this.connected) {
          if (this.isStandalone) {
            this.setToast("info", t(this.locale, "toast_standalone_preview"));
            this.render(true);
          } else {
            this.setToast("danger", t(this.locale, "toast_disconnected_error"));
            this.render(true);
          }
          return;
        }
        void this.callUiTool("ui_refresh", {
          tab: this.activeTab,
          locale: this.locale,
        }).then((res) => {
          if (res) {
            const snap = this.view.snapshot;
            if (snap.quotaError || snap.pendingSwitch) {
              this.setToast("warning", (this.locale === "zh-CN" ? "未完成刷新 · " : "Refresh incomplete · ") +
                (snap.identityError ?? snap.quotaError ?? "pending"));
            } else this.setToast("success", t(this.locale, "toast_refreshed"));
            if (this.activeTab === "family") {
              void this.autoLoadRoster(true);
            }
            this.render(true);
          }
        });
        return;
      }

      if (action === "copy-status-card") {
        if (!this.connected) {
          const text = this.buildShareQuotaCardText();
          void this.copyTextWithFallback(text, t(this.locale, "status_card_copied"));
          return;
        }
        void this.callUiTool("ui_copy_status_card", { locale: this.locale }).then((res) => {
          if (res && typeof res.text === "string") {
            void this.copyTextWithFallback(res.text, t(this.locale, "status_card_copied"));
          }
        });
        return;
      }

      if (action === "arm-reminder") {
        const key = target.getAttribute("data-rem-key") || "";
        const label = target.getAttribute("data-rem-label") || "";
        const targetMs = Number(target.getAttribute("data-rem-ms") || "");
        if (!key || !Number.isFinite(targetMs) || targetMs <= Date.now()) return;
        if (this.reminders.has(key)) {
          this.reminders.delete(key);
        } else {
          this.reminders.set(key, { key, label, targetMs });
          this.setToast("info", t(this.locale, "reminder_armed_toast", { label }));
          try {
            if (typeof Notification !== "undefined" && Notification.permission === "default") {
              void Notification.requestPermission();
            }
          } catch {
            // Ignore in strict sandbox
          }
        }
        this.render(true);
        return;
      }

      if (action === "inject-pill") {
        void this.handleInjectTokenSaverPill(false);
        return;
      }

      if (action === "clear-pill") {
        void this.handleInjectTokenSaverPill(true);
        return;
      }

      if (action === "send-compact") {
        void this.handleSendCompact();
        return;
      }

      if (action === "send-weekly-report") {
        void this.handleSendWeeklyReport();
        return;
      }

      if (action === "reload-swarm-trees") {
        void this.callUiTool("ui_swarm_tree_rollups", { limit: 10 }).then((res) => {
          if (res && Array.isArray(res.rollups)) {
            this.view = {
              ...this.view,
              swarmTreeRollups: res.rollups as SwarmTreeRollupView[],
            };
            this.render(true);
          }
        });
        return;
      }

      if (action === "reload-safety-stats") {
        void this.callUiTool("ui_safety_stats", {}).then((res) => {
          if (res?.safetyStats) {
            this.view = {
              ...this.view,
              safetyStats: res.safetyStats as UiAppViewState["safetyStats"],
              cacheSavings:
                (res.cacheSavings as UiAppViewState["cacheSavings"]) ??
                this.view.cacheSavings,
            };
            this.render(true);
          }
        });
        return;
      }

      if (action === "reload-slot-queue") {
        void this.callUiTool("ui_slot_queue_list", {}).then((res) => {
          if (res && Array.isArray(res.slotQueue)) {
            this.view = {
              ...this.view,
              slotQueue: res.slotQueue as SlotQueueItem[],
            };
            this.render(true);
          }
        });
        return;
      }

      if (action === "release-slot") {
        const bucketId = target.getAttribute("data-bucket-id") || "3p-5h";
        void this.callUiTool("ui_slot_queue_action", {
          op: "release",
          bucketId,
          workloadKind: "heavy_swarm",
        }).then((res) => {
          if (res) {
            this.setToast("info", t(this.locale, "toast_slot_released"));
            this.render(true);
          }
        });
        return;
      }

      if (action === "request-grace") {
        const bucketId = target.getAttribute("data-bucket-id") || "3p-5h";
        const leaseId = target.getAttribute("data-lease-id") || undefined;
        void this.callUiTool("ui_slot_queue_action", {
          op: "request_grace",
          bucketId,
          workloadKind: "heavy_swarm",
          targetLeaseId: leaseId,
          graceSeconds: 180,
        }).then((res) => {
          if (res) {
            this.setToast("success", t(this.locale, "toast_grace_sent"));
            this.render(true);
          }
        });
        return;
      }

      if (action === "toggle-policy") {
        const key = target.getAttribute("data-policy-key");
        if (!key) return;
        const current = Boolean(
          (this.view.policy as unknown as Record<string, unknown>)[key],
        );
        if (!this.connected) {
          this.view = {
            ...this.view,
            policy: {
              ...this.view.policy,
              [key]: !current,
            },
          };
          this.setToast("info", t(this.locale, "toast_standalone_preview"));
          this.render(true);
          return;
        }
        void this.callUiTool("ui_set_policy", {
          [key]: !current,
          locale: this.locale,
          tab: this.activeTab,
        }).then((res) => {
          if (res) {
            this.setToast("success", t(this.locale, "toast_policy_updated"));
            this.render(true);
          }
        });
        return;
      }

      if (action === "toggle-passkey-vis") {
        this.showPasskeyPlain = !this.showPasskeyPlain;
        const input = this.rootEl.querySelector<HTMLInputElement>(
          "#fc-enroll-passkey",
        );
        if (input) {
          input.type = this.showPasskeyPlain ? "text" : "password";
          target.textContent = this.showPasskeyPlain
            ? t(this.locale, "btn_hide")
            : t(this.locale, "btn_show");
        }
        return;
      }

      if (action === "toggle-enroll-mode") {
        this.manualEnrollment = !this.manualEnrollment;
        this.joinPackageWarning = null;
        this.connectionTestSummary = null;
        this.render(true);
        return;
      }

      if (action === "test-hub-connection") {
        const rawJoin =
          this.rootEl.querySelector<HTMLInputElement>("#fc-join-pkg-input")?.value.trim() ??
          "";
        const endpointInput =
          this.rootEl.querySelector<HTMLInputElement>("#fc-enroll-endpoint")?.value.trim() ??
          "";
        const testConnection = action === "test-hub-connection";
        if (!rawJoin && !endpointInput) return;

        void this.callUiTool("ui_parse_join_package", {
          raw: rawJoin || undefined,
          endpointUrl: !rawJoin && endpointInput ? endpointInput : undefined,
          testConnection,
          locale: this.locale,
        }).then((res) => {
          if (!res) return;
          this.joinPackageWarning = typeof res.warning === "string" ? res.warning : null;
          const ct = res.connectionTest as {
            reachable: boolean;
            message: string;
          } | null;
          if (ct) {
            this.connectionTestSummary = {
              reachable: ct.reachable,
              message: ct.message,
            };
            this.setToast(ct.reachable ? "success" : "warning", ct.message);

          }
          this.render(true);
        });
        return;
      }

      if (action === "dry-run-pulse") {
        if (!this.connected) {
          const nowMs = Date.now();
          const minuteMs = Math.floor(nowMs / 60_000) * 60_000;
          const envelope = {
            schemaVersion: 2 as const,
            familyId: "00000000-0000-4000-8000-000000000000",
            activeAccountBlindId: "0".repeat(64),
            knownPolicyRevision: 1,
            quotaSample: {
              sampledAtMinuteMs: minuteMs,
              buckets: this.view.snapshot.buckets
                .filter((b) => !isFlowBucketId(b.bucketId))
                .map((b) => ({
                  bucketId: b.bucketId,
                  remainingPpm: b.remainingPpm,
                  resetAtMs: b.resetAtMs,
                })),
            },
            leaseAction: { op: "none" as const },
            eventsBatch: [],
          };
          this.view = {
            ...this.view,
            dryRunPreview: {
              generatedAtMs: nowMs,
              byteLength: JSON.stringify(envelope).length,
              endpointPath: "/api/v1/sync/pulse",
              envelope,
            },
          };
          this.setToast("success", t(this.locale, "toast_dry_run_ok"));
          this.render(true);
          return;
        }
        void this.callUiTool("ui_dry_run_pulse", {}).then((res) => {
          if (res?.dryRunPreview) {
            this.view = {
              ...this.view,
              dryRunPreview:
                res.dryRunPreview as UiAppViewState["dryRunPreview"],
            };
            this.setToast("success", t(this.locale, "toast_dry_run_ok"));
            this.render(true);
          }
        });
        return;
      }

      if (action === "run-health-doctor") {
        void this.callUiTool("ui_health_doctor", {
          checkCloud: true,
          locale: this.locale,
        }).then((res) => {
          if (res?.report) {
            this.healthDoctorReport = res.report as HealthDoctorReport;
            if (res.sidecarHud) {
              this.view = {
                ...this.view,
                sidecarHud: res.sidecarHud as UiAppViewState["sidecarHud"],
              };
            }
            this.setToast("success", t(this.locale, "toast_doctor_done"));
            this.render(true);
          }
        });
        return;
      }

      if (action === "copy-diag-json") {
        if (this.healthDoctorReport?.redactedDiagnosticsJson) {
          void this.copyTextWithFallback(
            this.healthDoctorReport.redactedDiagnosticsJson,
          );
        }
        return;
      }

      if (action === "scan-disk-cleanup") {
        void this.callUiTool("ui_disk_cleanup_scan", { staleDays: 30 }).then((res) => {
          if (res && typeof res.totalBytes === "number") {
            this.diskScan = res as unknown as DiskScanState;
            this.setToast("info", t(this.locale, "toast_disk_scanned"));
            this.render(true);
          }
        });
        return;
      }

      if (action === "archive-stale-convs") {
        void this.callUiTool("ui_archive_old_conversations", {
          staleDays: 30,
          conversationIds: this.diskScan?.staleConversationIds.slice(0, 30),
        }).then((res) => {
          if (res) {
            this.setToast(
              "success",
              this.locale === "zh-CN"
                ? `已可逆归档 ${String(res.archivedCount ?? 0)}/${String(res.processedCount ?? 0)} 个旧会话（未删除任何数据）。`
                : `Reversibly archived ${String(res.archivedCount ?? 0)}/${String(res.processedCount ?? 0)} stale conversations.`,
            );
            this.render(true);
          }
        });
        return;
      }

      if (action === "refresh-audit") {
        void this.callUiTool("ui_audit_log", { limit: 25 }).then((res) => {
          if (res) {
            this.view = {
              ...this.view,
              auditFileUri:
                typeof res.auditFileUri === "string"
                  ? res.auditFileUri
                  : this.view.auditFileUri,
              auditSummary: {
                entryCount: Array.isArray(res.entries) ? res.entries.length : 0,
                totalBytes: Number(res.totalBytes ?? 0),
                zeroPiiVerified: Boolean(res.zeroPiiVerified ?? true),
                recentEntries: (res.entries as OutboundAuditEntry[]) ?? [],
              },
            };
            this.setToast("info", t(this.locale, "toast_audit_reloaded"));
            this.render(true);
          }
        });
        return;
      }

      if (action === "open-audit-pane") {
        void this.handleOpenAuditInSidePane();
        return;
      }

      if (action === "copy-audit-json") {
        const payload = JSON.stringify(this.view.auditSummary.recentEntries, null, 2);
        void this.copyTextWithFallback(payload);
        return;
      }

      if (action === "reload-votes") {
        void this.autoLoadGrants(false);
        return;
      }

      if (action === "vote-grant") {
        const grantId = target.getAttribute("data-grant-id");
        const vote = target.getAttribute("data-vote");
        if (!grantId || (vote !== "approve" && vote !== "reject")) return;
        if (!this.connected) {
          this.loadedGrants = this.loadedGrants.map((g) => {
            if (g.grantId !== grantId) return g;
            const approveCount = g.approveCount + (vote === "approve" ? 1 : 0);
            const rejectCount = g.rejectCount + (vote === "reject" ? 1 : 0);
            const status =
              approveCount >= g.requiredApprovals
                ? "approved"
                : rejectCount >= g.requiredApprovals
                  ? "rejected"
                  : "pending";
            return { ...g, approveCount, rejectCount, status, myVote: vote };
          });
          this.setToast("info", t(this.locale, "toast_standalone_preview"));
          this.render(true);
          return;
        }
        void this.callUiTool("ui_vote_grant", { grantId, vote }).then((res) => {
          if (res?.voteResult) {
            const vr = res.voteResult as {
              status: string;
              approveCount: number;
              requiredApprovals: number;
            };
            this.setToast(
              "success",
              t(this.locale, "toast_vote_ok", {
                status: this.localizeVoteStatus(vr.status),
                approve: vr.approveCount,
                req: vr.requiredApprovals,
              }),
            );
            void this.autoLoadGrants(true);
          }
        });
        return;
      }

      if (action === "withdraw-grant") {
        const grantId = target.getAttribute("data-grant-id");
        if (!grantId) return;
        if (!this.connected) {
          this.loadedGrants = this.loadedGrants.map((g) =>
            g.grantId === grantId ? { ...g, status: "withdrawn" } : g,
          );
          this.setToast("info", t(this.locale, "toast_grant_withdrawn"));
          this.render(true);
          return;
        }
        void this.callUiTool("ui_withdraw_grant", { grantId }).then((res) => {
          if (res) {
            if (Array.isArray(res.grants)) {
              this.loadedGrants = res.grants as DecryptedGrantItem[];
            }
            this.setToast("success", t(this.locale, "toast_grant_withdrawn"));
            this.render(true);
          }
        });
        return;
      }

      if (action === "issue-web-handoff") {
        if (!this.connected) {
          this.lastHandoffUrl = "https://agy.example.com/#handoff=preview-5m-token";
          this.lastHandoffExpiresAtMs = Date.now() + 300_000;
          this.setToast("success", t(this.locale, "toast_handoff_ok"));
          this.render(true);
          return;
        }
        void this.callUiTool("ui_web_handoff", {}).then((res) => {
          if (!res) return;
          const directUrl =
            typeof res.url === "string" && res.url.length > 0 ? res.url : null;
          const dashUrl =
            typeof res.dashboardUrl === "string" && res.dashboardUrl.length > 0
              ? res.dashboardUrl
              : null;
          const tok = typeof res.handoffToken === "string" ? res.handoffToken : "";
          this.lastHandoffUrl =
            directUrl ??
            (dashUrl
              ? tok
                ? `${dashUrl.replace(/\/+$/, "")}/#handoff=${tok}`
                : dashUrl
              : null);
          this.lastHandoffExpiresAtMs =
            typeof res.expiresAtMs === "number" ? res.expiresAtMs : Date.now() + 300_000;
          if (this.lastHandoffUrl) {
            this.setToast("success", t(this.locale, "toast_handoff_ok"));
          } else {
            this.setToast("warning", t(this.locale, "toast_tool_error"));
          }
          this.render(true);
        });
        return;
      }

      if (action === "open-handoff") {
        if (this.lastHandoffUrl) {
          void this.handleOpenExternalLink(this.lastHandoffUrl);
        }
        return;
      }

      if (action === "copy-handoff") {
        if (this.lastHandoffUrl) {
          void this.copyTextWithFallback(this.lastHandoffUrl);
        }
        return;
      }

      if (action === "reload-chat") {
        void this.autoLoadChat(false);
        return;
      }

      if (action === "select-chat-room") {
        const rid = target.getAttribute("data-room-id") || "";
        if (!rid) return;
        this.activeChatRoomId = rid;
        if (!this.connected) {
          this.render(true);
          this.scrollChatFeedToBottom();
          return;
        }
        void this.callUiTool("ui_chat_msgs", { roomId: rid }).then((mr) => {
          if (mr && Array.isArray(mr.messages)) {
            this.chatMessages = mr.messages as ChatMessageItem[];
          }
          this.render(true);
          this.scrollChatFeedToBottom();
        });
        return;
      }

      if (action === "insert-diplomacy") {
        const idx = Number(target.getAttribute("data-tpl-idx") ?? "-1");
        const tpl = this.view.softDiplomacyTemplates[idx];
        const msgIn = this.rootEl.querySelector<HTMLInputElement>("#fc-chat-msg-input");
        if (tpl && msgIn) {
          msgIn.value = tpl.body.slice(0, MAX_CHAT_CHARS);
          this.chatDraftLength = msgIn.value.length;
          msgIn.focus();
          const counter = this.rootEl.querySelector<HTMLElement>("#fc-chat-char-counter");
          if (counter) {
            counter.textContent = t(this.locale, "chat_char_count", {
              used: this.chatDraftLength,
              max: MAX_CHAT_CHARS,
            });
          }
        }
        return;
      }

      if (action === "chat-share-quota") {
        if (!this.activeChatRoomId) return;
        const txt = this.buildShareQuotaCardText();
        if (!this.connected) {
          this.chatMessages = [
            ...this.chatMessages,
            {
              msgId: `preview-${Date.now()}`,
              senderAccountBlindId: "a".repeat(64),
              senderLabel: this.locale === "zh-CN" ? "林晨" : "Alex",
              msgKind: "quota_card",
              text: txt,
              sentAtMs: Date.now(),
            },
          ];
          this.setToast("success", t(this.locale, "toast_chat_sent"));
          this.render(true);
          this.scrollChatFeedToBottom();
          return;
        }
        void this.callUiTool("ui_chat_send", {
          roomId: this.activeChatRoomId,
          text: txt,
          msgKind: "quota_card",
        }).then((res) => {
          if (res) {
            this.setToast("success", t(this.locale, "toast_chat_sent"));
            void this.callUiTool(
              "ui_chat_msgs",
              { roomId: this.activeChatRoomId },
              true,
            ).then((mr) => {
              if (mr && Array.isArray(mr.messages)) {
                this.chatMessages = mr.messages as ChatMessageItem[];
              }
              this.render(true);
              this.scrollChatFeedToBottom();
            });
          }
        });
        return;
      }

      if (action === "arm-self-erase") {
        this.selfEraseArmed = !this.selfEraseArmed;
        this.render(true);
        return;
      }

      if (action === "confirm-self-erase" || action === "force-local-erase") {
        const forceLocalOnly = action === "force-local-erase";
        this.selfEraseArmed = false;
        void this.callUiTool("ui_self_erase", {
          confirmErase: true,
          ...(forceLocalOnly ? { forceLocalOnly: true } : {}),
        }).then((res) => {
          if (!res) return;
          const er = res.eraseResult as {
            remoteErased?: boolean;
            localVaultCleared?: boolean;
            retainedLocalVaultForRetry?: boolean;
          } | undefined;
          if (er?.retainedLocalVaultForRetry) {
            this.selfEraseRetainedForRetry = true;
            this.setToast("warning", t(this.locale, "erase_retry_warning"));
          } else {
            this.selfEraseRetainedForRetry = false;
            this.setToast("success", t(this.locale, "toast_erase_ok"));
          }
          this.render(false);
        });
      }
    });

    this.rootEl.addEventListener("submit", (ev) => {
      const form = ev.target as HTMLFormElement | null;
      if (!form) return;
      ev.preventDefault();

      if (form.id === "fc-slot-reserve-form") {
        const bucketId =
          form.querySelector<HTMLSelectElement>("#fc-slot-bucket")?.value ?? "3p-5h";
        const durationMinutes = Number(
          form.querySelector<HTMLSelectElement>("#fc-slot-duration")?.value ?? "30",
        );
        void this.callUiTool("ui_slot_queue_action", {
          op: "reserve",
          bucketId,
          workloadKind: "heavy_swarm",
          durationMinutes,
        }).then((res) => {
          if (res) {
            this.setToast("success", t(this.locale, "toast_slot_reserved"));
            this.render(true);
          }
        });
        return;
      }

      if (form.id === "fc-thresholds-form") {
        const pctRaw = Number(
          form.querySelector<HTMLInputElement>("#fc-preflight-pct")?.value ?? "20",
        );
        const clampedPct = Math.min(50, Math.max(0, Math.round(pctRaw)));
        const quietEnabled = Boolean(
          form.querySelector<HTMLInputElement>("#fc-quiet-enabled")?.checked,
        );
        const startHour = Math.min(
          23,
          Math.max(
            0,
            Math.round(
              Number(form.querySelector<HTMLInputElement>("#fc-quiet-start")?.value ?? "23"),
            ),
          ),
        );
        const endHour = Math.min(
          23,
          Math.max(
            0,
            Math.round(
              Number(form.querySelector<HTMLInputElement>("#fc-quiet-end")?.value ?? "7"),
            ),
          ),
        );
        const maxCapPct = Math.min(
          100,
          Math.max(
            10,
            Math.round(
              Number(form.querySelector<HTMLInputElement>("#fc-quiet-cap")?.value ?? "60"),
            ),
          ),
        );

        const patch = {
          swarmPreflightMinRemainingPpm: clampedPct * 10_000,
          quietHours: {
            enabled: quietEnabled,
            startHour,
            endHour,
            maxUtilizationPpm: maxCapPct * 10_000,
          },
          locale: this.locale,
          tab: "privacy" as const,
        };
        if (!this.connected) {
          this.view = {
            ...this.view,
            policy: {
              ...this.view.policy,
              swarmPreflightMinRemainingPpm: patch.swarmPreflightMinRemainingPpm,
              quietHours: patch.quietHours,
            },
          };
          this.setToast("info", t(this.locale, "toast_standalone_preview"));
          this.render(false);
          return;
        }
        void this.callUiTool("ui_set_policy", patch).then((res) => {
          if (res) {
            this.setToast("success", t(this.locale, "toast_policy_updated"));
            this.render(false);
          }
        });
        return;
      }

      if (form.id === "fc-lifecycle-form") {
        const joinDateIso =
          form.querySelector<HTMLInputElement>("#fc-join-date")?.value.trim() || null;
        const paidThroughIso =
          form.querySelector<HTMLInputElement>("#fc-paid-through")?.value.trim() || null;
        const costRaw =
          form.querySelector<HTMLInputElement>("#fc-cost-share")?.value.trim() ?? "";
        const costShareAmount =
          costRaw.length > 0 && Number.isFinite(Number(costRaw)) ? Number(costRaw) : null;

        const lifecyclePrefs = {
          joinDateIso,
          paidThroughIso,
          costShareAmount,
          currency: this.view.lifecyclePrefs.currency || "CNY",
        };
        if (!this.connected) {
          this.view = { ...this.view, lifecyclePrefs };
          this.setToast("info", t(this.locale, "toast_standalone_preview"));
          this.render(false);
          return;
        }
        void this.callUiTool("ui_set_policy", {
          lifecyclePrefs,
          tab: "privacy",
        }).then((res) => {
          if (res) {
            this.setToast("success", t(this.locale, "toast_policy_updated"));
            this.render(false);
          }
        });
        return;
      }

      if (form.id === "fc-alias-form") {
        const profileKey = form.getAttribute("data-profile-key") || "";
        const aliasInput = form.querySelector<HTMLInputElement>("#fc-alias-input");
        const alias = (aliasInput?.value ?? "").trim().slice(0, 32);
        if (!profileKey) return;
        this.editingAliasKey = null;
        if (!this.connected) {
          if (this.view.accountProfiles) {
            this.view = {
              ...this.view,
              accountProfiles: {
                ...this.view.accountProfiles,
                updatedAtMs: Date.now(),
                profiles: this.view.accountProfiles.profiles.map((p) =>
                  p.profileKey === profileKey ? { ...p, alias } : p,
                ),
              },
            };
          }
          this.setToast("success", t(this.locale, "toast_alias_saved"));
          this.render(false);
          return;
        }
        void this.callUiTool("ui_set_alias", { profileKey, alias }).then((res) => {
          if (res) {
            this.setToast("success", t(this.locale, "toast_alias_saved"));
            this.render(false);
          }
        });
        return;
      }

      if (form.id === "fc-chat-create-form") {
        const nameIn = form.querySelector<HTMLInputElement>("#fc-chat-room-name");
        const roomName = nameIn?.value.trim() || "";
        const checked = Array.from(
          form.querySelectorAll<HTMLInputElement>("input.fc-chat-cb:checked"),
        ).map((el) => el.value);
        if (!roomName || checked.length === 0 || checked.length > 6) return;
        if (!this.connected) {
          const rid = `preview-room-${Date.now()}`;
          this.chatRooms = [
            ...this.chatRooms,
            { roomId: rid, roomName, keyVersion: 1, memberAccountBlindIds: checked },
          ];
          this.activeChatRoomId = rid;
          if (nameIn) nameIn.value = "";
          this.render(false);
          return;
        }
        void this.callUiTool("ui_chat_create", {
          roomName,
          memberAccountBlindIds: checked,
        }).then((res) => {
          if (res?.roomId) {
            this.activeChatRoomId = String(res.roomId);
            if (nameIn) nameIn.value = "";
            void this.autoLoadChat(true);
          }
        });
        return;
      }

      if (form.id === "fc-chat-send-form") {
        const msgIn = form.querySelector<HTMLInputElement>("#fc-chat-msg-input");
        const text = msgIn?.value.trim() || "";
        if (!this.activeChatRoomId || !text) return;
        if (!this.connected) {
          if (msgIn) msgIn.value = "";
          this.chatDraftLength = 0;
          this.chatMessages = [
            ...this.chatMessages,
            {
              msgId: `preview-msg-${Date.now()}`,
              senderAccountBlindId: "a".repeat(64),
              senderLabel: this.locale === "zh-CN" ? "林晨" : "Alex",
              msgKind: "text",
              text,
              sentAtMs: Date.now(),
            },
          ];
          this.render(true);
          this.scrollChatFeedToBottom();
          return;
        }
        void this.callUiTool("ui_chat_send", {
          roomId: this.activeChatRoomId,
          text,
          msgKind: "text",
        }).then((res) => {
          if (res) {
            const currentIn = this.rootEl.querySelector<HTMLInputElement>(
              "#fc-chat-msg-input",
            );
            if (currentIn) currentIn.value = "";
            this.chatDraftLength = 0;
            this.setToast("success", t(this.locale, "toast_chat_sent"));
            void this.callUiTool(
              "ui_chat_msgs",
              { roomId: this.activeChatRoomId },
              true,
            ).then((mr) => {
              if (mr && Array.isArray(mr.messages)) {
                this.chatMessages = mr.messages as ChatMessageItem[];
              }
              this.render(true);
              this.scrollChatFeedToBottom();
            });
          }
        });
        return;
      }

      if (form.id === "fc-grant-form") {
        const bucketId = (
          form.querySelector<HTMLSelectElement>("#fc-grant-bucket")?.value ?? "3p-5h"
        ).trim();
        const extraPpm = Number(
          form.querySelector<HTMLSelectElement>("#fc-grant-ppm")?.value ?? "200000",
        );
        const reasonInput = form.querySelector<HTMLInputElement>("#fc-grant-reason");
        const reason = reasonInput?.value.trim() || undefined;
        if (!this.connected) {
          this.loadedGrants = [
            {
              grantId: `preview-grant-${Date.now()}`,
              accountBlindId: this.view.snapshot.activeAccountBlindId ?? "a".repeat(64),
              requesterAccountBlindId:
                this.view.snapshot.activeAccountBlindId ?? "a".repeat(64),
              bucketId,
              extraPpm,
              status: "pending",
              approveCount: 1,
              rejectCount: 0,
              requiredApprovals: 3,
              eligibleVoterCount: 5,
              reasonText: reason ?? null,
              decryptedReason: reason ?? null,
            },
            ...this.loadedGrants,
          ];
          this.setToast("info", t(this.locale, "toast_standalone_preview"));
          this.render(false);
          return;
        }
        void this.callUiTool("ui_request_grant", {
          bucketId,
          extraPpm,
          reason,
        }).then((res) => {
          if (res?.grantResult) {
            const gr = res.grantResult as { requested: boolean; message: string };
            this.setToast(gr.requested ? "success" : "warning", gr.message);
            void this.autoLoadGrants(true);
            this.render(false);
          }
        });
        return;
      }

      if (form.id === "fc-enroll-form") {
        const endpointUrl =
          form.querySelector<HTMLInputElement>("#fc-enroll-endpoint")?.value.trim() ??
          "";
        const familyId =
          form.querySelector<HTMLInputElement>("#fc-enroll-family")?.value.trim() ??
          "";
        const passkeyInput =
          form.querySelector<HTMLInputElement>("#fc-enroll-passkey");
        const familyPasskey = passkeyInput?.value ?? "";
        const enrollmentCode =
          form.querySelector<HTMLInputElement>("#fc-enroll-code")?.value.trim() ?? "";
        const deviceLabel =
          form.querySelector<HTMLInputElement>("#fc-enroll-label")?.value.trim() ||
          undefined;

        const joinPackage = form.querySelector<HTMLInputElement>("#fc-join-pkg-input")?.value.trim();
        void this.callUiTool("ui_enroll_hub", {
          ...(this.manualEnrollment ? { endpointUrl, familyId, enrollmentCode } : { joinPackage }),
          familyPasskey, deviceLabel,
        }).then((res) => {
          if (res?.enrollment) {
            const pk = this.rootEl.querySelector<HTMLInputElement>("#fc-enroll-passkey");
            if (pk) pk.value = "";
            this.showPasskeyPlain = false;
            this.manualEnrollment = false;
            this.connectionTestSummary = null;
            this.joinPackageWarning = null;
            this.setToast("success", t(this.locale, "toast_enrolled_ok"));
            this.render(false);
          }
        });
      }
    });
  }

  // ==========================================================================
  // Section Renderers
  // ==========================================================================

  private localizeVoteStatus(status: string): string {
    if (status === "approved") return t(this.locale, "vote_status_approved");
    if (status === "rejected") return t(this.locale, "vote_status_rejected");
    if (status === "withdrawn") return t(this.locale, "vote_status_withdrawn");
    return t(this.locale, "vote_status_pending");
  }

  private localizeQuorumMode(mode?: string): string {
    if (mode === "online") return t(this.locale, "vote_quorum_online");
    if (mode === "active_24h") return t(this.locale, "vote_quorum_active_24h");
    return t(this.locale, "vote_quorum_all");
  }

  private localizeViolationKind(kind: PolicyViolationKind): string {
    switch (kind) {
      case "restricted_usage_attempt":
        return t(this.locale, "violation_restricted_attempt");
      case "restricted_usage_recorded":
        return t(this.locale, "violation_restricted_recorded");
      case "integrity_mismatch":
        return t(this.locale, "violation_integrity_mismatch");
      case "state_tamper_detected":
        return t(this.locale, "violation_state_tamper");
      case "hook_bypass_suspect":
        return t(this.locale, "violation_hook_suspect");
    }
  }

  private getVisibleGrants(): LoadedGrantItem[] {
    const raw: LoadedGrantItem[] =
      this.loadedGrants.length > 0
        ? this.loadedGrants
        : (this.view.pendingGrants ?? []).map((g) => ({
            ...g,
            requesterAccountBlindId: g.accountBlindId,
            reasonText: null,
            decryptedReason: null,
          }));
    return raw.filter((g) => !isFlowBucketId(g.bucketId));
  }

  private resolveActiveAccountBadge(): string {
    const mode = this.view.snapshot.mode;
    if (this.view.snapshot.pendingSwitch || mode === "local_only" || mode === "signed_out") return "";
    const isPersonal = mode === "personal_bypass";
    const isRestricted = mode === "restricted_family";
    const store = this.view.accountProfiles;
    const activeProfile =
      store?.profiles.find((p) => p.profileKey === store.activeProfileKey) ?? null;
    const alias = activeProfile?.alias?.trim() || activeProfile?.displayName?.trim() || "";
    const tag = isPersonal
      ? t(this.locale, "acct_badge_personal")
      : isRestricted
        ? t(this.locale, "acct_badge_restricted")
        : t(this.locale, "acct_badge_family");
    const cls = isPersonal
      ? "fc-badge-info"
      : isRestricted
        ? "fc-badge-danger"
        : "fc-badge-accent";
    return `<span class="fc-badge ${cls}"><span class="fc-dot"></span>[${escapeHtml(tag)}]${alias ? ` <span class="fc-blur-target">${escapeHtml(alias)}</span>` : ""}</span>`;
  }

  private renderModeBadge(): string {
    if (this.view.snapshot.pendingSwitch) return `<span class="fc-badge fc-badge-info">${this.locale === "zh-CN" ? "身份待确认" : "Verifying account"}</span>`;
    const mode = this.view.snapshot.mode;
    if (mode === "personal_bypass") {
      return `<span class="fc-badge fc-badge-info"><span class="fc-dot"></span>${escapeHtml(t(this.locale, "mode_personal_bypass"))}</span>`;
    }
    if (mode === "restricted_family") {
      return `<span class="fc-badge fc-badge-danger"><span class="fc-dot"></span>${escapeHtml(t(this.locale, "mode_restricted"))}</span>`;
    }
    if (mode === "signed_out") {
      return `<span class="fc-badge fc-badge-neutral"><span class="fc-dot"></span>${escapeHtml(t(this.locale, "mode_signed_out"))}</span>`;
    }
    if (this.view.hub.enrolled) {
      const wsLive =
        this.view.hub.realtimeWsConnected || this.view.sidecarHud?.realtimeWsConnected;
      return `<span class="fc-badge fc-badge-accent"><span class="fc-dot"></span>${escapeHtml(t(this.locale, "mode_family_e2ee"))}${wsLive ? ` · ${escapeHtml(t(this.locale, "ws_live_badge"))}` : ""}</span>`;
    }
    return `<button type="button" class="fc-badge fc-badge-neutral fc-badge-clickable" data-action="go-to-enroll" title="${escapeHtml(t(this.locale, "mode_local_only_title"))}"><span class="fc-dot"></span>${escapeHtml(t(this.locale, "mode_local_only"))}</button>`;
  }

  private renderOfflineEnrollBanner(): string {
    if (
      this.view.hub.enrolled ||
      this.view.snapshot.mode === "personal_bypass" ||
      this.offlineBannerDismissed
    ) {
      return "";
    }
    return `
      <div class="fc-offline-callout" role="region" aria-label="${escapeHtml(t(this.locale, "offline_banner_title"))}">
        <div class="fc-offline-callout-head">
          <span class="fc-offline-callout-title">${fcIcon("link", 14)}${escapeHtml(t(this.locale, "offline_banner_title"))}</span>
          <div class="fc-row-actions">
            <button type="button" class="fc-btn fc-btn-sm fc-btn-primary" data-action="go-to-enroll">
              ${fcIcon("lock", 12)}${escapeHtml(t(this.locale, "btn_go_to_enroll"))}
            </button>
            <button type="button" class="fc-btn fc-btn-sm fc-btn-ghost" data-action="dismiss-offline-banner" aria-label="${escapeHtml(t(this.locale, "btn_dismiss"))}">
              ${escapeHtml(t(this.locale, "btn_dismiss"))}
            </button>
          </div>
        </div>
        <p class="fc-offline-callout-body">${escapeHtml(t(this.locale, "offline_banner_body"))}</p>
      </div>
    `;
  }

  private renderLanguageTogglePill(): string {
    const isZh = this.locale === "zh-CN";
    return `
      <div class="fc-seg" role="group" aria-label="${escapeHtml(t(this.locale, "lang_switch_aria"))}">
        <button
          type="button"
          class="fc-seg-btn"
          data-action="set-locale"
          data-locale="zh-CN"
          aria-pressed="${isZh ? "true" : "false"}"
          title="${escapeHtml(t(this.locale, "lang_zh_title"))}"
        >中文</button>
        <button
          type="button"
          class="fc-seg-btn"
          data-action="set-locale"
          data-locale="en"
          aria-pressed="${!isZh ? "true" : "false"}"
          title="${escapeHtml(t(this.locale, "lang_en_title"))}"
        >EN</button>
      </div>
    `;
  }

  private renderReconciliationBanner(): string {
    const zh = this.locale === "zh-CN";
    const snap = this.view.snapshot;
    const time = (ms?: number | null) => ms ? formatClockHm(ms) : "—";
    const pct = (value:number) => value > 0 && value < 0.05 ? "<0.1" : value.toFixed(1);
    const rows: string[] = [];
    this.gapKeys.clear();
    for (const r of this.view.reconciliation || []) {
      if (isFlowBucketId(r.bucketId) || !["alert_unattributed", "alert_ghost_drop"].includes(r.status)) continue;
      const bucket = snap.buckets.find(b => b.bucketId === r.bucketId);
      const reset = bucket?.resetAtMs;
      if (bucket?.likelyReset || (reset && reset <= Date.now())) continue;
      // Older hubs do not acknowledge dismissals. Scope the UI preference to this panel only.
      const key = JSON.stringify([this.view.hub.familyIdMasked, snap.identityGeneration,
        snap.activeAccountBlindId, r.bucketId, reset, r.status, r.analysisSeverity]);
      this.gapKeys.set(r.bucketId, key);
      const hidden = this.collapsedGaps.has(key);
      const bucketName = formatBucketLabel(r.bucketId, this.locale);
      const summary = t(this.locale, "recon_alert_body", {bucket:bucketName,
        official:pct(r.officialUsedPct), reported:pct(r.reportedTotalUsedPct), gap:pct(r.unattributedGapPct)});
      const action = hidden ? (zh ? "恢复提示" : "Show alert") : (zh ? "仅本面板收起" : "Hide in this panel");
      const sample = time(snap.quotaUpdatedAtMs);
      const synced = time(snap.syncHealth?.lastSuccessAtMs);
      const pending = !snap.syncHealth?.lastSuccessAtMs || snap.syncHealth.lastSuccessAtMs < (snap.quotaUpdatedAtMs ?? 0);
      const status = zh ? `配额采样 ${sample} · 最近同步 ${synced}${pending ? " · 家庭同步待确认" : ""} · 本机待传 ${snap.syncHealth?.pendingQueueCount ?? "—"}`
        : `Sample ${sample} · Last sync ${synced}${pending ? " · Sync pending" : ""} · Queued ${snap.syncHealth?.pendingQueueCount ?? "—"}`;
      rows.push(`<div class="fc-banner ${hidden ? "" : "fc-banner-danger"}" role="${hidden ? "status" : "alert"}">
        <div class="fc-banner-top"><span class="fc-banner-title">${escapeHtml(hidden ? bucketName : t(this.locale,"recon_alert_title"))}</span>
        <button type="button" class="fc-btn fc-btn-sm fc-btn-ghost" data-action="toggle-local-gap" data-bucket="${escapeHtml(r.bucketId)}">${action}</button></div>
        ${hidden ? "" : `<div class="fc-banner-body">${escapeHtml(summary)}<br/>${escapeHtml(status)}</div>`}</div>`);
    }
    const active = new Set(this.gapKeys.values());
    for (const key of this.collapsedGaps) if (!active.has(key)) this.collapsedGaps.delete(key);
    return rows.join("");
  }

  private renderSpikeAndFallbackBanners(): string {
    const parts: string[] = [];
    const spike = this.view.snapshot.spikeAlert;
    if (spike?.active && spike.bucketId) {
      parts.push(`
        <div class="fc-banner fc-banner-warning" role="alert">
          <div class="fc-banner-top">
            <span class="fc-banner-title">${fcIcon("activity", 15)}${escapeHtml(t(this.locale, "spike_alert_title"))}</span>
          </div>
          <div class="fc-banner-body">${escapeHtml(
            t(this.locale, "spike_alert_body", {
              bucket: formatBucketLabel(spike.bucketId, this.locale, true),
              pct: (spike.deltaPpm / 10_000).toFixed(1),
            }),
          )}</div>
        </div>
      `);
    }
    const hint = this.view.snapshot.geminiFallbackHint;
    if (hint?.recommended) {
      parts.push(`
        <div class="fc-banner fc-banner-info" role="status">
          <div class="fc-banner-top">
            <span class="fc-banner-title">${fcIcon("layers", 15)}${escapeHtml(t(this.locale, "gemini_fallback_title"))}</span>
            <span class="fc-badge fc-badge-info fc-mono">${escapeHtml(formatBucketLabel(hint.geminiBucketId, this.locale, true))}</span>
          </div>
          <div class="fc-banner-body">${escapeHtml(
            this.locale === "zh-CN" ? hint.reasonZh : hint.reasonEn,
          )}</div>
        </div>
      `);
    }
    return parts.join("");
  }

  private renderPeerLeaseAlertBanner(): string {
    const leases = (this.view.activePeerLeases || []).filter(
      (l) => !isFlowBucketId(l.bucketId),
    );
    if (leases.length === 0) return "";
    const nowMs = Date.now();
    const rows = leases
      .map((l) => {
        const burnPctMin = (l.estBurnPpmPerMin / 10_000).toFixed(2);
        const expText = formatCountdownLocalized(l.expiresAtMs, nowMs, this.locale);
        const kindLabel =
          l.workloadKind === "heavy_swarm"
            ? t(this.locale, "lease_kind_swarm")
            : l.workloadKind === "heavy_goal"
              ? t(this.locale, "lease_kind_goal")
              : t(this.locale, "lease_kind_interactive");
        const bucketLabel = formatBucketLabel(l.bucketId, this.locale);
        const remKey = `lease:${l.leaseId}`;
        const armed = this.reminders.has(remKey);
        return `
          <div class="fc-lease-row">
            <span><strong>${escapeHtml(bucketLabel)}</strong> (${escapeHtml(kindLabel)})</span>
            <div class="fc-row-actions">
              <span class="fc-badge fc-badge-warning fc-mono">
                ${fcIcon("clock", 12)}~${escapeHtml(burnPctMin)}%${escapeHtml(t(this.locale, "lease_burn_per_min"))} / <span data-reset-ms="${l.expiresAtMs}">${escapeHtml(expText)}</span>
              </span>
              <button type="button" class="fc-btn fc-btn-sm fc-btn-ghost" data-action="arm-reminder" data-rem-key="${escapeHtml(remKey)}" data-rem-label="${escapeHtml(bucketLabel)}" data-rem-ms="${l.expiresAtMs}">
                ${fcIcon("bell", 12)}${escapeHtml(armed ? t(this.locale, "btn_remind_armed") : t(this.locale, "btn_remind_lease"))}
              </button>
              <button type="button" class="fc-btn fc-btn-sm fc-btn-ghost" data-action="request-grace" data-bucket-id="${escapeHtml(l.bucketId)}" data-lease-id="${escapeHtml(l.leaseId)}">
                ${escapeHtml(t(this.locale, "btn_request_grace"))}
              </button>
            </div>
          </div>
        `;
      })
      .join("");

    return `
      <div class="fc-banner fc-banner-info" role="alert">
        <div class="fc-banner-top">
          <span class="fc-banner-title">
            <span class="fc-dot" style="color:var(--l2);"></span>
            ${escapeHtml(t(this.locale, "lease_alert_title"))} (${leases.length})
          </span>
          <span class="fc-badge fc-badge-info">${escapeHtml(t(this.locale, "lease_alert_badge"))}</span>
        </div>
        <div class="fc-lease-list">${rows}</div>
        <div class="fc-banner-body">${escapeHtml(t(this.locale, "lease_alert_hint"))}</div>
      </div>
    `;
  }

  private findBucket(id: string): LocalQuotaBucketState | undefined {
    return this.view.snapshot.buckets.find(
      (b) => b.bucketId === id && !isFlowBucketId(b.bucketId),
    );
  }

  private renderBurnStrip(bucketId: string | undefined): string {
    if (!bucketId) return "";
    const burn = this.view.snapshot.burnRateByBucket?.[bucketId];
    if (!burn) return "";
    const pctPerMin = burn.estBurnPpmPerMin / 10_000;
    const rateText = `${pctPerMin.toFixed(2)}%${t(this.locale, "lease_burn_per_min")}`;
    let etaText = t(this.locale, "burn_idle_label");
    if (burn.minutesToExhaust !== null && Number.isFinite(burn.minutesToExhaust)) {
      etaText =
        burn.minutesToExhaust >= 120
          ? t(this.locale, "burn_eta_hours", {
              h: (burn.minutesToExhaust / 60).toFixed(1),
            })
          : t(this.locale, "burn_eta_mins", {
              m: Math.max(1, Math.round(burn.minutesToExhaust)),
            });
    }
    return `
      <div class="fc-burn-strip fc-mono">
        <span>${escapeHtml(t(this.locale, "burn_rate_prefix"))}: <strong>${escapeHtml(rateText)}</strong></span>
        <span>${escapeHtml(t(this.locale, "burn_eta_prefix"))}: <strong>${escapeHtml(etaText)}</strong></span>
      </div>
    `;
  }

  private renderPoolCard(params: {
    poolTitle: string;
    poolDesc: string;
    fiveHour: LocalQuotaBucketState | undefined;
    weekly: LocalQuotaBucketState | undefined;
    pace: UiWeeklyPaceView | undefined;
    floorBars: UiBudgetFloorBarView[];
  }): string {
    const nowMs = Date.now();
    const bindingId = this.view.snapshot.bindingBucketId ?? null;
    const is5hBinding = Boolean(params.fiveHour && bindingId === params.fiveHour.bucketId);
    const is7dBinding = Boolean(params.weekly && bindingId === params.weekly.bucketId);
    const isCardBinding = is5hBinding || is7dBinding;

    const pct5h = params.fiveHour && !params.fiveHour.likelyReset && (!params.fiveHour.resetAtMs || params.fiveHour.resetAtMs > nowMs)
      ? Math.min(100, Math.max(0, params.fiveHour.remainingPpm / 10_000))
      : null;
    const pct7d = params.weekly && !params.weekly.likelyReset && (!params.weekly.resetAtMs || params.weekly.resetAtMs > nowMs)
      ? Math.min(100, Math.max(0, params.weekly.remainingPpm / 10_000))
      : null;

    const tier5h = pct5h !== null ? getAlertTierMeta(pct5h, this.locale) : null;
    const tier7d = pct7d !== null ? getAlertTierMeta(pct7d, this.locale) : null;
    const worstTier =
      tier5h && tier7d
        ? tier5h.level >= tier7d.level
          ? tier5h
          : tier7d
        : tier5h ?? tier7d;

    const reset5hMs = params.fiveHour?.resetAtMs ?? null;
    const reset7dMs = params.weekly?.resetAtMs ?? null;
    const exact5h = formatExactResetLocalized(reset5hMs, nowMs, this.locale);
    const exact7d = formatExactResetLocalized(reset7dMs, nowMs, this.locale);

    const rawBadge = params.pace?.badge ?? "Ahead";
    const paceLabel = localizePaceBadge(rawBadge, this.locale);
    const paceTip =
      rawBadge === "Overburn"
        ? t(this.locale, "pace_tip_overburn")
        : rawBadge === "Ahead"
          ? t(this.locale, "pace_tip_ahead")
          : t(this.locale, "pace_tip_on_track");
    const paceStyle =
      rawBadge === "Overburn"
        ? "background:var(--warn-bg);border-color:var(--warn-border);color:var(--warn-ink);"
        : "";
    const dailyPct = params.pace ? params.pace.dailyBudgetPct.toFixed(1) : "--";

    const renderReadout = (pct: number | null): string => {
      if (pct === null) {
        return `<span class="fc-badge fc-badge-neutral fc-mono">${escapeHtml(t(this.locale, "unsampled_pct_label"))}</span>`;
      }
      const remStr = formatPctCompact(pct);
      const usedStr = formatPctCompact(100 - pct);
      const suffix =
        this.locale === "zh-CN"
          ? `剩余 / 已用 ${usedStr}%`
          : `left / ${usedStr}% used`;
      return `<span class="fc-pct-readout"><span class="fc-pct-hero">${escapeHtml(remStr)}%</span><span>${escapeHtml(suffix)}</span></span>`;
    };

    const renderRemindBtn = (bucket: LocalQuotaBucketState | undefined, resetMs: number | null): string => {
      if (!bucket || !resetMs || resetMs <= nowMs) return "";
      const remKey = `reset:${bucket.bucketId}`;
      const armed = this.reminders.has(remKey);
      const lbl = formatBucketLabel(bucket.bucketId, this.locale, true);
      return `<button type="button" class="fc-btn fc-btn-sm fc-btn-ghost" data-action="arm-reminder" data-rem-key="${escapeHtml(remKey)}" data-rem-label="${escapeHtml(lbl)}" data-rem-ms="${resetMs}">${fcIcon("bell", 12)}${escapeHtml(armed ? t(this.locale, "btn_remind_armed") : t(this.locale, "btn_remind_reset"))}</button>`;
    };

    const floorHtml = params.floorBars.map(b => this.renderFloorBarBlock(b)).join("");

    return `
      <section class="fc-card${isCardBinding ? " fc-card-binding" : ""}">
        <div class="fc-card-head">
          <div class="fc-card-titles">
            <h3 class="fc-card-title">
              ${escapeHtml(params.poolTitle)}
              ${isCardBinding ? `<span class="fc-badge fc-badge-warning">${escapeHtml(t(this.locale, "binding_bucket_badge"))}</span>` : ""}
            </h3>
            <p class="fc-meta-note">${escapeHtml(params.poolDesc)}</p>
          </div>
          ${
            worstTier
              ? `<span class="fc-tier-badge"><span class="fc-dot" style="color:${escapeHtml(worstTier.color)};"></span>${escapeHtml(worstTier.label)}</span>`
              : `<span class="fc-badge fc-badge-neutral">${escapeHtml(t(this.locale, "unsampled_pct_label"))}</span>`
          }
        </div>

        <div class="fc-window-block">
          <div class="fc-line-split">
            <span class="fc-window-name">
              ${escapeHtml(t(this.locale, "window_5h_label"))}
              ${is5hBinding ? `<span class="fc-badge fc-badge-warning">${escapeHtml(t(this.locale, "binding_bucket_badge"))}</span>` : ""}
            </span>
            ${renderReadout(pct5h)}
          </div>
          ${renderTickBar(
            pct5h,
            tier5h?.color ?? "var(--tick-off)",
            `${params.poolTitle} ${t(this.locale, "window_5h_label")}`,
          )}
          <div class="fc-reset-line">
            ${
              pct5h === null
                ? `<span>${escapeHtml(t(this.locale, "unsampled_hint"))}</span>`
                : `<span data-reset-short-ms="${reset5hMs ?? ""}">${escapeHtml(formatCountdownShortLocalized(reset5hMs, nowMs, this.locale))}</span>`
            }
            <div class="fc-row-actions">
              <span class="fc-mono" data-reset-exact-ms="${reset5hMs ?? ""}">${exact5h ? escapeHtml(`${t(this.locale, "exact_reset_label")} ${exact5h}`) : ""}</span>
              ${renderRemindBtn(params.fiveHour, reset5hMs)}
            </div>
          </div>
          ${this.renderBurnStrip(params.fiveHour?.bucketId)}
        </div>

        <div class="fc-window-block fc-window-divider">
          <div class="fc-line-split">
            <span class="fc-window-name">
              ${escapeHtml(t(this.locale, "window_7d_label"))}
              ${is7dBinding ? `<span class="fc-badge fc-badge-warning">${escapeHtml(t(this.locale, "binding_bucket_badge"))}</span>` : ""}
            </span>
            ${renderReadout(pct7d)}
          </div>
          ${renderTickBar(
            pct7d,
            tier7d?.color ?? "var(--tick-off)",
            `${params.poolTitle} ${t(this.locale, "window_7d_label")}`,
          )}
          <div class="fc-reset-line">
            ${
              pct7d === null
                ? `<span>${escapeHtml(t(this.locale, "unsampled_hint"))}</span>`
                : `<span data-reset-short-ms="${reset7dMs ?? ""}">${escapeHtml(formatCountdownShortLocalized(reset7dMs, nowMs, this.locale))}</span>`
            }
            <div class="fc-row-actions">
              <span class="fc-mono" data-reset-exact-ms="${reset7dMs ?? ""}">${exact7d ? escapeHtml(`${t(this.locale, "exact_reset_label")} ${exact7d}`) : ""}</span>
              ${renderRemindBtn(params.weekly, reset7dMs)}
            </div>
          </div>
          ${
            params.pace
              ? `<div class="fc-pace-strip" style="${paceStyle}" title="${escapeHtml(paceTip)}">
                   <span>${escapeHtml(t(this.locale, "pace_prefix"))}：<strong>${escapeHtml(paceLabel)}</strong></span>
                   <span class="fc-mono">${escapeHtml(t(this.locale, "daily_allowance_label"))} <strong>${escapeHtml(dailyPct)}%${escapeHtml(t(this.locale, "per_day_suffix"))}</strong></span>
                 </div>`
              : ""
          }
        </div>

        ${floorHtml}
      </section>
    `;
  }

  private renderPromptCreditsCard(): string {
    const credits = this.view.snapshot.credits;
    const dropAlert = Boolean(this.view.snapshot.promptCreditsUnexpectedDrop);
    const hasPromptCredits =
      credits !== null &&
      (credits.availablePromptCredits !== null ||
        credits.monthlyPromptCredits !== null);

    const avail = credits?.availablePromptCredits;
    const monthly = credits?.monthlyPromptCredits;
    const pct =
      typeof avail === "number" && typeof monthly === "number" && monthly > 0
        ? Math.min(100, Math.max(0, (avail / monthly) * 100))
        : null;
    const tier = pct !== null ? getAlertTierMeta(pct, this.locale, dropAlert) : null;

    return `
      <section class="fc-card${dropAlert ? " fc-card-danger" : ""}">
        <div class="fc-card-head">
          <div class="fc-card-titles">
            <h3 class="fc-card-title">${escapeHtml(t(this.locale, "credits_card_title"))}</h3>
            <p class="fc-meta-note">${escapeHtml(t(this.locale, "credits_card_desc"))}</p>
          </div>
          ${
            credits?.userTierName
              ? `<span class="fc-badge fc-badge-info">${escapeHtml(credits.userTierName)}</span>`
              : ""
          }
        </div>

        ${
          dropAlert
            ? `<div class="fc-banner fc-banner-danger" role="alert">
                 <div class="fc-banner-top">
                   <span class="fc-banner-title">${fcIcon("alert", 15)}${escapeHtml(t(this.locale, "credits_drop_alert_title"))}</span>
                 </div>
                 <div class="fc-banner-body">${escapeHtml(t(this.locale, "credits_drop_alert_body"))}</div>
               </div>`
            : ""
        }

        ${
          hasPromptCredits
            ? `<div class="fc-grid-3">
                 <div class="fc-stat-cell">
                   <span class="fc-stat-label">${escapeHtml(t(this.locale, "credits_available_label"))}</span>
                   <span class="fc-stat-val fc-mono">${avail !== null && avail !== undefined ? escapeHtml(String(avail)) : "--"}</span>
                 </div>
                 <div class="fc-stat-cell">
                   <span class="fc-stat-label">${escapeHtml(t(this.locale, "credits_monthly_label"))}</span>
                   <span class="fc-stat-val fc-mono">${monthly !== null && monthly !== undefined ? escapeHtml(String(monthly)) : "--"}</span>
                 </div>
                 <div class="fc-stat-cell">
                   <span class="fc-stat-label">${escapeHtml(t(this.locale, "credits_tier_label"))}</span>
                   <span class="fc-stat-val">${escapeHtml(credits?.userTierName ?? credits?.userTierId ?? "--")}</span>
                 </div>
               </div>
               ${pct !== null ? renderTickBar(pct, tier?.color ?? "var(--l2)", "Prompt Credits", true) : ""}`
            : `<p class="fc-meta-note">${escapeHtml(t(this.locale, "credits_not_available"))}</p>`
        }
        <p class="fc-meta-note">${escapeHtml(t(this.locale, "credits_flow_excluded_note"))}</p>
      </section>
    `;
  }

  private renderSwarmTreeSvgCard(): string {
    const rollups = this.view.swarmTreeRollups ?? [];
    const cnyRate = this.view.policy.cnyRate ?? 7.25;
    const maxTokens = Math.max(1, ...rollups.map((r) => r.totalTokens));
    const barW = 280;
    const rowH = 34;
    const svgH = Math.max(40, rollups.length * rowH + 8);

    const svgRows = rollups
      .slice(0, 8)
      .map((r, idx) => {
        const y = idx * rowH + 6;
        const totalW = Math.max(4, Math.round((r.totalTokens / maxTokens) * barW));
        const thinkW = Math.min(
          totalW,
          Math.round((r.thinkingTokens / Math.max(1, r.totalTokens)) * totalW),
        );
        const compactW = Math.min(
          totalW - thinkW,
          Math.round((r.compactionTokens / Math.max(1, r.totalTokens)) * totalW),
        );
        const baseW = Math.max(0, totalW - thinkW - compactW);
        const usd = r.costMicroUsd / 1_000_000;
        const cny = usd * cnyRate;
        const label = `${r.rootSessionKey.slice(0, 10)} · ${t(this.locale, "swarm_tree_steps", { n: r.stepsCount })}`;
        const rightMeta = `${(r.totalTokens / 1000).toFixed(1)}k · $${usd.toFixed(2)} / ¥${cny.toFixed(2)}`;
        return `
          <g transform="translate(0, ${y})">
            <text x="0" y="10" fill="var(--ink-2)" font-size="11" font-family="var(--fc-font-mono)">${escapeHtml(label)}</text>
            <text x="460" y="10" text-anchor="end" fill="var(--ink)" font-size="11" font-family="var(--fc-font-mono)">${escapeHtml(rightMeta)}</text>
            <rect x="0" y="15" width="${barW}" height="10" rx="3" fill="var(--tick-off)" />
            <rect x="0" y="15" width="${baseW}" height="10" rx="3" fill="var(--accent)" />
            ${thinkW > 0 ? `<rect x="${baseW}" y="15" width="${thinkW}" height="10" rx="2" fill="var(--l2)" />` : ""}
            ${compactW > 0 ? `<rect x="${baseW + thinkW}" y="15" width="${compactW}" height="10" rx="2" fill="var(--l4)" />` : ""}
            <text x="${barW + 8}" y="23" fill="var(--ink-meta)" font-size="10" font-family="var(--fc-font-mono)">${escapeHtml(t(this.locale, "swarm_tree_thinking", { k: (r.thinkingTokens / 1000).toFixed(1) }))} · ${escapeHtml(t(this.locale, "swarm_tree_compaction", { k: (r.compactionTokens / 1000).toFixed(1) }))}</text>
          </g>
        `;
      })
      .join("");

    return `
      <section class="fc-card">
        <div class="fc-card-head">
          <div class="fc-card-titles">
            <h3 class="fc-card-title">${escapeHtml(t(this.locale, "swarm_tree_card_title"))}</h3>
            <p class="fc-card-desc">${escapeHtml(t(this.locale, "swarm_tree_card_desc"))}</p>
          </div>
          <button type="button" class="fc-btn fc-btn-sm" data-action="reload-swarm-trees">
            ${fcIcon("refresh", 13)}${escapeHtml(t(this.locale, "btn_reload_swarm_trees"))}
          </button>
        </div>
        ${
          rollups.length === 0
            ? `<div class="fc-well-row"><span class="fc-meta-note">${escapeHtml(t(this.locale, "swarm_tree_empty"))}</span></div>`
            : `<svg class="fc-svg-chart" viewBox="0 0 465 ${svgH}" role="img" aria-label="${escapeHtml(t(this.locale, "swarm_tree_card_title"))}">${svgRows}</svg>`
        }
      </section>
    `;
  }

  private renderSlotQueueCard(): string {
    const queue = this.view.slotQueue ?? [];
    const nowMs = Date.now();
    const bucketOptions = ["3p-5h", "gemini-5h", "3p-weekly", "gemini-weekly"];

    return `
      <section class="fc-card">
        <div class="fc-card-head">
          <div class="fc-card-titles">
            <h3 class="fc-card-title">${escapeHtml(t(this.locale, "slot_queue_card_title"))}</h3>
            <p class="fc-card-desc">${escapeHtml(t(this.locale, "slot_queue_card_desc"))}</p>
          </div>
          <button type="button" class="fc-btn fc-btn-sm" data-action="reload-slot-queue">
            ${fcIcon("refresh", 13)}${escapeHtml(t(this.locale, "btn_slot_reload"))}
          </button>
        </div>

        <form id="fc-slot-reserve-form" class="fc-row-actions">
          <select id="fc-slot-bucket" class="fc-select fc-input-sm" style="width:auto;min-width:150px;" aria-label="${escapeHtml(t(this.locale, "slot_queue_bucket_label"))}">
            ${bucketOptions
              .map(
                (id) =>
                  `<option value="${escapeHtml(id)}">${escapeHtml(formatBucketLabel(id, this.locale, true))}</option>`,
              )
              .join("")}
          </select>
          <select id="fc-slot-duration" class="fc-select fc-input-sm" style="width:auto;min-width:105px;" aria-label="${escapeHtml(t(this.locale, "slot_queue_duration_label"))}">
            <option value="15">${escapeHtml(t(this.locale, "slot_queue_dur_15"))}</option>
            <option value="30" selected>${escapeHtml(t(this.locale, "slot_queue_dur_30"))}</option>
            <option value="60">${escapeHtml(t(this.locale, "slot_queue_dur_60"))}</option>
          </select>
          <button type="submit" class="fc-btn fc-btn-primary fc-btn-sm">
            ${fcIcon("clock", 13)}${escapeHtml(t(this.locale, "btn_slot_reserve"))}
          </button>
        </form>

        ${
          queue.length === 0
            ? `<div class="fc-well-row"><span class="fc-meta-note">${escapeHtml(t(this.locale, "slot_queue_empty"))}</span></div>`
            : `<div class="fc-switch-list">
                 ${queue
                   .map(
                     (item) => `
                     <div class="fc-check-item">
                       <div style="min-width:0;">
                         <div class="fc-check-title">
                           ${escapeHtml(formatBucketLabel(item.bucketId, this.locale, true))}
                           ${item.isOwn ? `<span class="fc-badge fc-badge-accent">${escapeHtml(t(this.locale, "slot_queue_own_badge"))}</span>` : ""}
                         </div>
                         <div class="fc-check-detail fc-mono">
                           <span data-reset-ms="${item.reservedUntilMs}">${escapeHtml(formatCountdownLocalized(item.reservedUntilMs, nowMs, this.locale))}</span>
                         </div>
                       </div>
                       ${
                         item.isOwn
                           ? `<button type="button" class="fc-btn fc-btn-sm fc-btn-ghost" data-action="release-slot" data-bucket-id="${escapeHtml(item.bucketId)}">${escapeHtml(t(this.locale, "btn_slot_release"))}</button>`
                           : `<span class="fc-badge fc-badge-neutral">${escapeHtml(item.workloadKind)}</span>`
                       }
                     </div>
                   `,
                   )
                   .join("")}
               </div>`
        }
      </section>
    `;
  }

  private renderFloorBarBlock(bar: UiBudgetFloorBarView): string {
    const label = formatBucketLabel(bar.bucketId, this.locale, true);
    const en = this.locale === "en";
    const full = this.findBucket(bar.bucketId)?.untouched && bar.poolOfficialRemainingPct === 100;
    const pending = !full && (bar.poolOfficialRemainingPct === null || bar.windowResetAtMs <= Date.now());
    const pct = bar.utilizationOfCeilingPct;
    const caption = pending ? (en ? "Awaiting sample" : "待采样") : bar.effectiveCeilingPct <= 0 ?
      (en ? "No allocation" : "无配额") : `${pct.toFixed(1)}%`;
    const freezeFloorPct = bar.elasticFreezeFloorPct ?? 60;
    const tailPoolFloorPct = bar.tailPoolFloorPct ?? 50;
    const tailBurstPct = bar.tailBurstMaxPct ?? bar.burstMaxPct;
    const hasElasticPolicy = bar.burstMaxPct > bar.allocatedPct || tailBurstPct > bar.allocatedPct;
    const stateBadgeText =
      bar.allocatedPct <= 0
        ? ""
        : bar.tailReleaseActive
          ? t(this.locale, "floor_tail_release_badge", {
              tail: formatPctCompact(tailBurstPct),
              tailFloor: formatPctCompact(tailPoolFloorPct),
            })
          : bar.elasticFrozen && hasElasticPolicy
            ? t(this.locale, "floor_frozen_badge", {
                base: formatPctCompact(bar.allocatedPct),
                floor: formatPctCompact(freezeFloorPct),
              })
            : bar.burstMaxPct > bar.allocatedPct
              ? t(this.locale, "floor_elastic_active_badge", {
                  burst: formatPctCompact(bar.burstMaxPct),
                  floor: formatPctCompact(freezeFloorPct),
                })
              : t(this.locale, "floor_base_only_badge", {
                  base: formatPctCompact(bar.allocatedPct),
                });
    const stateBadgeCls = bar.tailReleaseActive
      ? "fc-badge-success"
      : bar.elasticFrozen && hasElasticPolicy
        ? "fc-badge-warning"
        : "fc-badge-info";
    const boostAvailable = !full && !pending && this.view.snapshot.mode === "authorized_family" &&
      /^(gemini|3p|argon)-5h$/.test(bar.bucketId) && bar.effectiveCeilingPct > 0 && bar.effectiveCeilingPct < 50;
    return `<div class="fc-floor-box">
      <div class="fc-row-between"><span>${escapeHtml(label)} · ${en ? "My usage (est.)" : "个人已用（估算）"}</span><strong class="fc-mono">${caption}</strong></div>
      ${pending ? "" : `<div class="fc-elastic-track" role="img" aria-label="${escapeHtml(label)} ${caption}">
        <div class="fc-elastic-fill" style="width:${Math.min(100,pct)}%;background:var(--l${pct >= 95 ? 5 : pct >= 80 ? 4 : 1});"></div></div>
        <div class="fc-legend-row" style="display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap;">
          <span>${en ? "Share of family pool · used / limit" : "占家庭总池 · 已用 / 上限"} ${bar.myUsedOfPoolPct}% / ${bar.effectiveCeilingPct}%${bar.approvedExtraPct ? ` (+${bar.approvedExtraPct}%)` : ""}</span>
          ${stateBadgeText ? `<span class="fc-badge ${stateBadgeCls}" style="font-size:11px;">${escapeHtml(stateBadgeText)}</span>` : ""}
        </div>`}
      ${boostAvailable ? `<button type="button" class="fc-btn fc-btn-sm" data-action="self-boost" data-bucket="${escapeHtml(bar.bucketId)}" ${!this.connected || this.busyAction ? "disabled" : ""}>${en ? "Raise to 50% · once this 5h window" : "本轮破限至 50% · 仅限 5 小时，限一次"}</button>` : ""}
      ${!pending && bar.bucketId.endsWith("-weekly") && pct >= 80 ? `<button type="button" class="fc-btn fc-btn-sm" data-action="switch-tab" data-tab="chat">${en ? "Request a weekly increase by vote" : "申请周提额投票"}</button>` : ""}
    </div>`;
  }

  // ==========================================================================
  // Tab 1: Quota Overview
  // ==========================================================================

  private renderMemberUsage(id: string, bucketId?: string): string {
    const windows = this.loadedRoster?.members.find(m => m.accountBlindId === id)?.usageWindows;
    if (!windows) return "";
    const rows = windows.filter(w => (!bucketId || w.bucketId === bucketId) && w.windowResetAtMs > Date.now());
    if (!rows.length) return this.locale === "en" ? "Awaiting sample" : "待采样";
    return rows.map(w => {
      const pct = w.ceilingPpm ? `${Math.floor(w.usedPpm * 1000 / w.ceilingPpm) / 10}%` : "—";
      return `<div class="fc-reset-line"><span>${escapeHtml(formatBucketLabel(w.bucketId, this.locale, true))} · ${this.locale === "en" ? "Personal (est.)" : "个人已用（估算）"}</span><strong>${pct}</strong><span>${Math.floor(w.usedPpm / 100) / 100}% / ${w.ceilingPpm / 10000}% ${this.locale === "en" ? "of pool" : "总池"}</span></div>`;
    }).join("");
  }

  private renderTabQuota(): string {
    const nowMs = Date.now();
    const gemini5h = this.findBucket("gemini-5h");
    const gemini7d = this.findBucket("gemini-weekly");
    const claude5h = this.findBucket("3p-5h");
    const claude7d = this.findBucket("3p-weekly");

    const geminiPace = this.view.weeklyPace.find(
      (p) => p.bucketId === "gemini-weekly",
    );
    const claudePace = this.view.weeklyPace.find(
      (p) => p.bucketId === "3p-weekly",
    );
    const geminiBar = this.view.memberBars.filter(m => m.bucketId.startsWith("gemini-"));
    const claudeBar = this.view.memberBars.filter(m => m.bucketId.startsWith("3p-"));

    const extraBuckets = this.view.snapshot.buckets.filter(
      (b) =>
        !isFlowBucketId(b.bucketId) &&
        b.bucketId !== "gemini-5h" &&
        b.bucketId !== "gemini-weekly" &&
        b.bucketId !== "3p-5h" &&
        b.bucketId !== "3p-weekly",
    );

    const canAttachContextPill = Boolean(
      this.connected && this.hostCaps?.updateModelContext,
    );
    const canSendMessage = Boolean(this.connected && this.hostCaps?.message);
    const isGlobalLikeSurface = !canSendMessage;

    const pillDisabledTitle = canAttachContextPill
      ? t(this.locale, "pill_tooltip_enabled")
      : t(this.locale, "pill_tooltip_disabled_global");

    const ctxTokens =
      this.view.snapshot.activeLocalContextTokens ??
      this.view.localTelemetry?.contextWindow?.usedTokens;
    const isHeavyContext = typeof ctxTokens === "number" && ctxTokens >= 120_000;
    const cachePct =
      typeof this.view.snapshot.activeLocalCacheHitRatio === "number" &&
      Number.isFinite(this.view.snapshot.activeLocalCacheHitRatio)
        ? Math.round(this.view.snapshot.activeLocalCacheHitRatio * 100)
        : typeof this.view.localTelemetry?.cacheHitPct === "number" &&
            Number.isFinite(this.view.localTelemetry.cacheHitPct)
          ? Math.round(this.view.localTelemetry.cacheHitPct)
          : null;
    const ctxTokensText =
      typeof ctxTokens === "number" && Number.isFinite(ctxTokens)
        ? `${(ctxTokens / 1000).toFixed(1)}k tokens`
        : t(this.locale, "swarm_ctx_not_sampled");
    const cacheRatioText =
      cachePct !== null
        ? `${cachePct}%`
        : t(this.locale, "swarm_ctx_not_sampled");
    const leaseCount = (this.view.activePeerLeases || []).filter(
      (l) => !isFlowBucketId(l.bucketId),
    ).length;

    const savingsText =
      this.view.cacheSavings?.combined ?? t(this.locale, "swarm_ctx_not_sampled");
    const ss = this.view.safetyStats;
    const totalSafetyEvents =
      (ss?.sirFlashLiteCount ?? 0) +
      (ss?.severeInternalRisksAgyCount ?? 0) +
      (ss?.toolSafetyTriggeredCount ?? 0) +
      (ss?.rateLimitedClassifierCount ?? 0);
    const safetyText =
      (ss?.total429Count ?? 0) === 0 && totalSafetyEvents === 0
        ? t(this.locale, "swarm_ctx_safety_clear")
        : t(this.locale, "swarm_ctx_safety_detail", {
            c429: ss?.total429Count ?? 0,
            csafe: totalSafetyEvents,
          });

    const extraBucketsHtml =
      extraBuckets.length > 0
        ? `
        <section class="fc-card">
          <div class="fc-card-head">
            <h3 class="fc-card-title">${escapeHtml(t(this.locale, "pool_extra_title"))} (${extraBuckets.length})</h3>
          </div>
          <div class="fc-grid-2">
            ${extraBuckets
              .map((b) => {
                const rem = Math.min(100, Math.max(0, b.remainingPpm / 10_000));
                const remStr = formatPctCompact(rem);
                const usedStr = formatPctCompact(100 - rem);
                const tier = getAlertTierMeta(rem, this.locale);
                const label = formatBucketLabel(b.bucketId, this.locale);
                const exact = formatExactResetLocalized(b.resetAtMs, nowMs, this.locale);
                return `
                  <div class="fc-well-row">
                    <div class="fc-line-split">
                      <span class="fc-window-name">${escapeHtml(label)}</span>
                      <span class="fc-mono" style="font-size:12.5px;"><strong>${escapeHtml(remStr)}%</strong> / ${escapeHtml(usedStr)}%</span>
                    </div>
                    ${renderTickBar(rem, tier.color, `${label} ${remStr}%`, true)}
                    <div class="fc-reset-line">
                      <span data-reset-short-ms="${b.resetAtMs ?? ""}">${escapeHtml(formatCountdownShortLocalized(b.resetAtMs, nowMs, this.locale))}</span>
                      <span class="fc-mono" data-reset-exact-ms="${b.resetAtMs ?? ""}">${exact ? escapeHtml(`${t(this.locale, "exact_reset_label")} ${exact}`) : ""}</span>
                    </div>
                  </div>
                `;
              })
              .join("")}
          </div>
        </section>
      `
        : "";

    const visiblePace = (this.view.weeklyPace || []).filter(
      (p) => !isFlowBucketId(p.bucketId),
    );

    return `
      ${this.renderOfflineEnrollBanner()}
      ${this.view.snapshot.identityError === "remote_ls_auth_missing" ? `<div class="fc-card" role="status">${this.locale === "en" ? "Remote-SSH needs an authenticated language server connection. Reconnect from the signed-in window and run /fc doctor on the remote host." : "Remote-SSH 缺少可用的语言服务连接或认证。请从已登录的窗口重连，在远端运行 /fc doctor。身份与配额尚未核实。"}</div>` : ""}
      ${this.renderReconciliationBanner()}
      ${this.renderSpikeAndFallbackBanners()}
      ${this.renderPeerLeaseAlertBanner()}

      <div class="fc-row-between">
        <span class="fc-meta-note">${escapeHtml(t(this.locale, "no_flow_note"))}</span>
        <button type="button" class="fc-btn fc-btn-sm" data-action="copy-status-card" title="${escapeHtml(t(this.locale, "btn_copy_status_card_title"))}">
          ${fcIcon("copy", 13)}${escapeHtml(t(this.locale, "btn_copy_status_card"))}
        </button>
      </div>

      <div class="fc-grid-2">
        ${this.renderPoolCard({
          poolTitle: t(this.locale, "pool_gemini_title"),
          poolDesc: t(this.locale, "pool_gemini_desc"),
          fiveHour: gemini5h,
          weekly: gemini7d,
          pace: geminiPace,
          floorBars: geminiBar,
        })}
        ${this.renderPoolCard({
          poolTitle: t(this.locale, "pool_claude_title"),
          poolDesc: t(this.locale, "pool_claude_desc"),
          fiveHour: claude5h,
          weekly: claude7d,
          pace: claudePace,
          floorBars: claudeBar,
        })}
      </div>

      ${extraBucketsHtml}
      ${this.view.memberBars.filter(b => !/^(3p|gemini)-/.test(b.bucketId)).map(b => this.renderFloorBarBlock(b)).join("")}

      ${this.renderPromptCreditsCard()}

      <section class="fc-card">
        <div class="fc-card-head">
          <h3 class="fc-card-title">${escapeHtml(t(this.locale, "swarm_ctx_card_title"))}</h3>
          <div class="fc-row-actions">
            <span class="fc-badge fc-badge-neutral">${fcIcon("lock", 12)}${escapeHtml(t(this.locale, "swarm_ctx_local_badge"))}</span>
            <button type="button" class="fc-btn fc-btn-sm fc-btn-ghost" data-action="reload-safety-stats" title="${escapeHtml(t(this.locale, "btn_refresh"))}">
              ${fcIcon("refresh", 12)}
            </button>
          </div>
        </div>
        <div class="fc-grid-5">
          <div class="fc-stat-cell">
            <span class="fc-stat-label">${escapeHtml(t(this.locale, "swarm_ctx_tokens_label"))}</span>
            <span class="fc-stat-val fc-mono">${escapeHtml(ctxTokensText)}</span>
          </div>
          <div class="fc-stat-cell">
            <span class="fc-stat-label">${escapeHtml(t(this.locale, "swarm_ctx_cache_label"))}</span>
            <span class="fc-stat-val fc-mono">${escapeHtml(cacheRatioText)}</span>
          </div>
          <div class="fc-stat-cell">
            <span class="fc-stat-label">${escapeHtml(t(this.locale, "swarm_ctx_leases_label"))}</span>
            <span class="fc-stat-val fc-mono">${leaseCount > 0 ? String(leaseCount) : escapeHtml(t(this.locale, "swarm_ctx_idle_val"))}</span>
          </div>
          <div class="fc-stat-cell">
            <span class="fc-stat-label">${escapeHtml(t(this.locale, "swarm_ctx_savings_label"))}</span>
            <span class="fc-stat-val fc-mono">${escapeHtml(savingsText)}</span>
          </div>
          <div class="fc-stat-cell">
            <span class="fc-stat-label">${escapeHtml(t(this.locale, "swarm_ctx_safety_label"))}</span>
            <span class="fc-stat-val fc-mono" style="font-size:13px;">${escapeHtml(safetyText)}</span>
          </div>
        </div>
      </section>

      <section class="fc-card">
        <div class="fc-card-head">
          <div class="fc-card-titles">
            <h3 class="fc-card-title">${escapeHtml(t(this.locale, "autopilot_card_title"))}</h3>
            <p class="fc-card-desc">${escapeHtml(t(this.locale, "autopilot_card_desc"))}</p>
          </div>
          <span class="fc-badge ${canAttachContextPill ? "fc-badge-success" : "fc-badge-neutral"}">
            ${escapeHtml(
              canAttachContextPill
                ? t(this.locale, "surface_chat_active")
                : t(this.locale, "surface_global_inactive"),
            )}
          </span>
        </div>

        ${
          visiblePace.length > 0
            ? `<div class="fc-grid-2">
                ${visiblePace
                  .map((p) => {
                    const deltaSign = p.paceDeltaPct > 0 ? "+" : "";
                    const badgeCls =
                      p.badge === "Overburn"
                        ? "fc-badge-warning"
                        : p.badge === "Ahead"
                          ? "fc-badge-success"
                          : "fc-badge-info";
                    const paceTip =
                      p.badge === "Overburn"
                        ? t(this.locale, "pace_tip_overburn")
                        : p.badge === "Ahead"
                          ? t(this.locale, "pace_tip_ahead")
                          : t(this.locale, "pace_tip_on_track");
                    const statsLine = t(this.locale, "pace_used_vs_elapsed", {
                      used: p.usedPct.toFixed(1),
                      elapsed: p.elapsedPct.toFixed(1),
                      delta: `${deltaSign}${p.paceDeltaPct.toFixed(1)}`,
                    });
                    const projLine =
                      p.projectedDaysLeft !== null
                        ? t(this.locale, "pace_proj_days", {
                            days: p.projectedDaysLeft.toFixed(1),
                          })
                        : t(this.locale, "pace_steady_label");
                    return `
                      <div class="fc-well-row" title="${escapeHtml(paceTip)}">
                        <div class="fc-row-between">
                          <span class="fc-window-name">${escapeHtml(formatBucketLabel(p.bucketId, this.locale, true))}</span>
                          <span class="fc-badge ${badgeCls}">${escapeHtml(localizePaceBadge(p.badge, this.locale))}</span>
                        </div>
                        <div class="fc-reset-line">
                          <span>${escapeHtml(statsLine)}</span>
                          <span class="fc-mono">${escapeHtml(projLine)}</span>
                        </div>
                      </div>
                    `;
                  })
                  .join("")}
              </div>`
            : ""
        }

        <div class="fc-row-between">
          <div class="fc-row-actions">
            <button
              type="button"
              class="fc-btn fc-btn-primary"
              data-action="inject-pill"
              ${canAttachContextPill && this.busyAction !== "context_pill" ? "" : "disabled"}
              title="${escapeHtml(pillDisabledTitle)}"
            >
              ${fcIcon("layers", 14)}
              ${escapeHtml(
                this.pillAttached
                  ? t(this.locale, "btn_update_pill")
                  : t(this.locale, "btn_inject_pill"),
              )}
            </button>
            ${
              canAttachContextPill && this.pillAttached
                ? `<button type="button" class="fc-btn fc-btn-sm" data-action="clear-pill">${escapeHtml(t(this.locale, "btn_clear_pill"))}</button>`
                : ""
            }
            ${
              canSendMessage
                ? `<button type="button" class="fc-btn ${isHeavyContext ? "fc-btn-primary" : ""}" data-action="send-compact">
                     ${fcIcon("send", 13)}${escapeHtml(t(this.locale, "btn_send_compact"))}
                   </button>
                   <button type="button" class="fc-btn" data-action="send-weekly-report">
                     ${fcIcon("activity", 13)}${escapeHtml(t(this.locale, "btn_send_weekly_report"))}
                   </button>`
                : ""
            }
          </div>
          <span class="fc-meta-note">
            ${escapeHtml(
              canAttachContextPill
                ? t(this.locale, "pill_helper_enabled")
                : t(this.locale, "pill_helper_disabled"),
            )}
          </span>
        </div>
      </section>

      ${isGlobalLikeSurface ? `<div class="fc-grid-2">${this.renderSwarmTreeSvgCard()}${this.renderSlotQueueCard()}</div>` : this.renderSlotQueueCard()}
    `;
  }

  // ==========================================================================
  // Tab 2 (NEW v0.5.0): Real-Time Family Members, Permissions, Tags & Alerts
  // ==========================================================================

  private renderPluginStatusBadge(status: PluginInstallLiveStatus): string {
    switch (status) {
      case "installed_online":
        return `<span class="fc-badge fc-badge-success"><span class="fc-dot" style="color:var(--l1);"></span>${escapeHtml(t(this.locale, "family_status_online"))}</span>`;
      case "installed_idle":
        return `<span class="fc-badge fc-badge-warning"><span class="fc-dot" style="color:var(--l3);"></span>${escapeHtml(t(this.locale, "family_status_idle"))}</span>`;
      case "installed_offline":
        return `<span class="fc-badge fc-badge-neutral"><span class="fc-dot"></span>${escapeHtml(t(this.locale, "family_status_offline"))}</span>`;
      case "not_installed":
        return `<span class="fc-badge fc-badge-danger"><span class="fc-dot" style="color:var(--l5);"></span>${escapeHtml(t(this.locale, "family_status_not_installed"))}</span>`;
    }
  }

  private renderIntegrityBadge(status: IntegrityStatus): string {
    switch (status) {
      case "verified":
        return `<span class="fc-badge fc-badge-success">${fcIcon("shield", 12)}${escapeHtml(t(this.locale, "family_integrity_verified"))}</span>`;
      case "mismatch":
        return `<span class="fc-badge fc-badge-danger">${fcIcon("alert", 12)}${escapeHtml(t(this.locale, "family_integrity_mismatch"))}</span>`;
      case "state_tampered":
        return `<span class="fc-badge fc-badge-danger">${fcIcon("alert", 12)}${escapeHtml(t(this.locale, "family_integrity_state_tampered"))}</span>`;
      case "hook_suspect":
        return `<span class="fc-badge fc-badge-warning">${fcIcon("alert", 12)}${escapeHtml(t(this.locale, "family_integrity_hook_suspect"))}</span>`;
      case "unknown":
        return `<span class="fc-badge fc-badge-neutral">${fcIcon("clock", 12)}${escapeHtml(t(this.locale, "family_integrity_unknown"))}</span>`;
    }
  }

  private renderPermissionChip(label: string, granted: boolean): string {
    const valText = granted
      ? t(this.locale, "family_perm_yes")
      : t(this.locale, "family_perm_no");
    return `
      <span class="fc-perm-chip ${granted ? "fc-perm-yes" : "fc-perm-no"}">
        ${fcIcon(granted ? "check" : "x", 11)}
        <span>${escapeHtml(label)}</span>
        <strong>${escapeHtml(valText)}</strong>
      </span>
    `;
  }

  private formatRosterMemberLabel(
    blindId: string,
    memberMap: Map<string, DecryptedRosterMember>,
  ): string {
    const m = memberMap.get(blindId);
    if (!m) {
      return `${blindId.slice(0, 8)}…`;
    }
    const masked = m.emailMasked ? maskEmailAddress(m.emailMasked) : "";
    return masked ? `${m.nickname} (${masked})` : m.nickname;
  }

  private renderUnmonitoredBanner(
    analysis: UnmonitoredUsageAnalysis | null,
    memberMap: Map<string, DecryptedRosterMember>,
  ): string {
    if (!analysis) return "";
    const sev = analysis.analysisSeverity;
    const bannerCls =
      sev === "critical_violation" || sev === "critical_unattributed"
        ? "fc-banner-danger"
        : sev === "warn_unattributed"
          ? "fc-banner-warning"
          : sev === "info_pending_install"
            ? "fc-banner-info"
            : "fc-banner-success";
    const titleKey =
      sev === "critical_violation" || sev === "critical_unattributed"
        ? "family_unmonitored_banner_critical"
        : sev === "warn_unattributed"
          ? "family_unmonitored_banner_warn"
          : sev === "info_pending_install"
            ? "family_unmonitored_banner_pending"
            : "family_unmonitored_banner_ok";

    const lines: string[] = [];
    const metricsLine = t(this.locale, "family_unmonitored_metrics", {
      official: analysis.officialUsedPct.toFixed(1),
      reported: analysis.reportedTotalUsedPct.toFixed(1),
      gap: analysis.unattributedGapPct.toFixed(1),
    });
    const bucketPrefix = analysis.worstBucketId
      ? `${formatBucketLabel(analysis.worstBucketId, this.locale, true)} · `
      : "";
    lines.push(`<div class="fc-mono" style="font-size:12px;">${escapeHtml(bucketPrefix + metricsLine)}</div>`);

    if (analysis.authorizedNotInstalledBlindIds.length > 0) {
      const list = analysis.authorizedNotInstalledBlindIds
        .map((id) => this.formatRosterMemberLabel(id, memberMap))
        .join("、");
      lines.push(
        `<div class="fc-blur-target">${escapeHtml(t(this.locale, "family_unmonitored_not_installed_list", { list }))}</div>`,
      );
    }
    if (analysis.authorizedOfflineOrSuspectBlindIds.length > 0) {
      const list = analysis.authorizedOfflineOrSuspectBlindIds
        .map((id) => this.formatRosterMemberLabel(id, memberMap))
        .join("、");
      lines.push(
        `<div class="fc-blur-target">${escapeHtml(t(this.locale, "family_unmonitored_offline_list", { list }))}</div>`,
      );
    }
    if (analysis.restrictedViolationBlindIds.length > 0) {
      const list = analysis.restrictedViolationBlindIds
        .map((id) => this.formatRosterMemberLabel(id, memberMap))
        .join("、");
      lines.push(
        `<div class="fc-blur-target">${escapeHtml(t(this.locale, "family_unmonitored_restricted_list", { list }))}</div>`,
      );
    }

    return `
      <div class="fc-banner ${bannerCls}" role="alert">
        <div class="fc-banner-top">
          <span class="fc-banner-title">
            ${fcIcon(sev === "ok" ? "shield" : "alert", 15)}
            ${escapeHtml(t(this.locale, titleKey))}
          </span>
        </div>
        <div class="fc-banner-body" style="display:flex;flex-direction:column;gap:4px;">
          ${lines.join("")}
        </div>
      </div>
    `;
  }

  private renderRosterMemberCard(m: DecryptedRosterMember): string {
    const maskedEmail = m.emailMasked
      ? maskEmailAddress(m.emailMasked)
      : `${m.accountBlindId.slice(0, 8)}…`;
    const roleLabel =
      m.role === "admin"
        ? t(this.locale, "family_role_admin")
        : t(this.locale, "family_role_member");
    const localIntegrityStatus =
      this.view?.snapshot?.localIntegrityStatus &&
      this.view.snapshot.localIntegrityStatus !== "unknown"
        ? this.view.snapshot.localIntegrityStatus
        : (this.view?.localIntegrity?.status ??
          this.view?.snapshot?.localIntegrityStatus ??
          null);
    const pres = evaluateRosterMemberCardPresentation({
      locale: this.locale,
      appVersion: this.view?.appVersion || APP_VERSION,
      activeAccountBlindId: this.view?.snapshot?.activeAccountBlindId ?? null,
      localIntegrityStatus,
      member: {
        accountBlindId: m.accountBlindId,
        pluginInstalled: m.pluginInstalled,
        activeStatus: m.activeStatus,
        integrityStatus: m.integrityStatus,
        clientVersion: m.clientVersion,
        activeDeviceCount: m.activeDeviceCount,
        latestClientVersion: m.latestClientVersion,
        issueOnOtherDevice: m.issueOnOtherDevice,
        antigravityPermitted: m.permissions.antigravity,
        stepsToday: m.todayUsage?.stepsCount ?? null,
      },
    });
    const windowPctStr =
      typeof m.liveWindowUsedPct === "number" && Number.isFinite(m.liveWindowUsedPct)
        ? `${m.liveWindowUsedPct.toFixed(1)}%`
        : "--";

    return `
      <article class="fc-roster-card${pres.cardExtraCls}">
        <div class="fc-acct-top">
          <div class="fc-acct-ident">
            <span class="fc-monogram" aria-hidden="true">${escapeHtml(initialMonogram(m.nickname))}</span>
            <div class="fc-brand-titles">
              <div class="fc-acct-name-row">
                <span class="fc-acct-name fc-blur-target">${escapeHtml(m.nickname)}</span>
                <span class="fc-badge ${m.role === "admin" ? "fc-badge-accent" : "fc-badge-neutral"}">${escapeHtml(roleLabel)}</span>
              </div>
              <span class="fc-acct-email fc-mono fc-blur-target">${escapeHtml(maskedEmail)}</span>
            </div>
          </div>
          ${this.renderPluginStatusBadge(m.activeStatus)}
        </div>
        <div class="fc-meta-note">${escapeHtml(pres.runtimeStatusLine)}</div>
        ${
          pres.multiDeviceNote
            ? `<div class="fc-meta-note" style="color:var(--l3);font-weight:500;">${fcIcon("shield", 12)} ${escapeHtml(pres.multiDeviceNote)}</div>`
            : ""
        }

        <div class="fc-acct-badges">
          <span class="fc-meta-note">${escapeHtml(t(this.locale, "family_last_contact"))} ${m.lastSeenMs ? escapeHtml(new Date(m.lastSeenMs).toLocaleString(this.locale)) : "—"}</span>
          <span class="fc-badge fc-badge-${pres.badgeVariant}">${fcIcon(pres.badgeIcon, 12)}${escapeHtml(pres.badgeLabel)}</span>
          ${pres.displayVersion ? `<span class="fc-badge fc-badge-neutral fc-mono">v${escapeHtml(pres.displayVersion)}</span>` : ""}
        </div>

        <div class="fc-perm-grid">
          ${this.renderPermissionChip(t(this.locale, "family_perm_antigravity"), m.permissions.antigravity)}
          ${this.renderPermissionChip(t(this.locale, "family_perm_google_one"), m.permissions.googleOne)}
          ${this.renderPermissionChip(t(this.locale, "family_perm_youtube"), m.permissions.youtubePremium)}
          ${this.renderPermissionChip(t(this.locale, "family_perm_gemini"), m.permissions.geminiPro)}
          ${this.renderPermissionChip(t(this.locale, "family_perm_play"), m.permissions.playFamily)}
        </div>

        <div class="fc-tag-rail">
          ${
            m.tags.length > 0
              ? m.tags
                  .map((tag) => `<span class="fc-tag-chip fc-blur-target">${escapeHtml(tag)}</span>`)
                  .join("")
              : `<span class="fc-meta-note">${escapeHtml(t(this.locale, "family_no_tags"))}</span>`
          }
        </div>

        <div class="fc-row-between" style="padding-top:4px;border-top:1px solid var(--border);margin-top:auto;">
          ${this.renderMemberUsage(m.accountBlindId) || `<span class="fc-meta-note fc-mono">${escapeHtml(t(this.locale, "family_usage_window_label"))}: <strong>${escapeHtml(windowPctStr)}</strong></span>`}
          <span class="fc-meta-note fc-mono">${escapeHtml(t(this.locale, "family_usage_today_label"))}: <strong style="color:var(--ink);">${m.todayUsage.stepsCount}</strong></span>
        </div>
      </article>
    `;
  }

  private renderViolationsCard(
    violations: PolicyViolationAlert[],
    memberMap: Map<string, DecryptedRosterMember>,
  ): string {
    return `
      <section class="fc-card${violations.length > 0 ? " fc-card-danger" : ""}">
        <div class="fc-card-head">
          <div class="fc-card-titles">
            <h3 class="fc-card-title">${escapeHtml(t(this.locale, "family_violations_title"))}</h3>
            <p class="fc-card-desc">${escapeHtml(t(this.locale, "family_violations_desc"))}</p>
          </div>
          <span class="fc-badge ${violations.length > 0 ? "fc-badge-danger" : "fc-badge-success"} fc-mono">
            ${violations.length}
          </span>
        </div>
        ${
          violations.length === 0
            ? `<div class="fc-well-row"><span class="fc-meta-note">${escapeHtml(t(this.locale, "family_violations_empty"))}</span></div>`
            : `<div class="fc-switch-list">
                 ${violations
                   .slice(0, 12)
                   .map((v) => {
                     const actorLabel = this.formatRosterMemberLabel(v.accountBlindId, memberMap);
                     const roleLabel =
                       v.actorRole === "admin"
                         ? t(this.locale, "family_role_admin")
                         : t(this.locale, "family_role_member");
                     const kindText = this.localizeViolationKind(v.violationKind);
                     const bucketText = v.bucketId
                       ? formatBucketLabel(v.bucketId, this.locale, true)
                       : "";
                     return `
                       <div class="fc-violation-row">
                         <div style="min-width:0;display:flex;flex-direction:column;gap:3px;">
                           <div class="fc-row-actions">
                             <span class="fc-badge ${v.actorRole === "admin" ? "fc-badge-danger" : "fc-badge-warning"}">${escapeHtml(roleLabel)}</span>
                             <strong class="fc-blur-target" style="font-size:12.5px;">${escapeHtml(actorLabel)}</strong>
                           </div>
                           <div style="font-size:12px;color:var(--ink-2);">
                             ${escapeHtml(kindText)}${bucketText ? ` · <span class="fc-mono">${escapeHtml(bucketText)}</span>` : ""}
                           </div>
                         </div>
                         <span class="fc-meta-note fc-mono">${escapeHtml(formatLocalDateTime(v.occurredAtMs))}</span>
                       </div>
                     `;
                   })
                   .join("")}
               </div>`
        }
      </section>
    `;
  }

  private renderTabFamily(): string {
    const roster = this.loadedRoster;
    const members = roster?.members ?? [];
    const memberMap = new Map<string, DecryptedRosterMember>(
      members.map((m) => [m.accountBlindId, m]),
    );
    const analysis =
      roster?.unmonitoredAnalysis ?? this.view.unmonitoredAnalysis ?? null;
    const violations =
      roster?.recentViolations ?? this.view.recentViolations ?? [];
    const enrolled = this.view.hub.enrolled || Boolean(roster?.enrolled);
    const zh = this.locale !== "en";
    const personal = this.view.snapshot.mode === "personal_bypass";
    const currentLabel = personal ? (zh ? "当前账号 · 未加入家庭" : "Current account · Personal")
      : t(this.locale, "family_card_title") + (roster?.familyId && !this.view.hub.airGapped
        ? (zh ? " · 当前家庭 " : " · Active family ") + roster.familyId.slice(0,8) : "");
    const otherCards = (roster?.readOnlyFamilies ?? []).map(f =>
      `<section class="fc-card"><div class="fc-card-head">
         <div class="fc-card-titles"><h3 class="fc-card-title">${fcIcon("users",15)}${zh?"已加入的家庭":"Saved family"} · ${escapeHtml(f.familyId.slice(0,8))}</h3>
         <p class="fc-card-desc">${zh?"仅查看成员用量，不参与当前账号的配额和限制。":"Usage only. Does not affect the current account."}</p></div>
         <span class="fc-badge fc-badge-neutral">${zh?"只读":"Read only"}</span></div>
         ${f.unavailable ? '<div class="fc-meta-note">'+(zh?"暂时无法查看，请检查连接或成员权限。":"Unavailable. Check connection or access.")+'</div>'
           : '<div class="fc-roster-grid">' + f.members.map(m=>this.renderRosterMemberCard(m)).join("") + '</div>'}
       </section>`).join("");

    return `
      ${this.renderOfflineEnrollBanner()}
      ${this.renderUnmonitoredBanner(analysis, memberMap)}

      <section class="fc-card">
        <div class="fc-card-head">
          <div class="fc-card-titles">
            <h3 class="fc-card-title">${fcIcon("users", 15)}${escapeHtml(currentLabel)}</h3>
            <p class="fc-card-desc">${escapeHtml(t(this.locale, "family_card_desc"))}</p>
          </div>
          <button
            type="button"
            class="fc-btn fc-btn-sm"
            data-action="reload-roster"
            ${this.busyAction === "ui_get_roster" ? "disabled" : ""}
            title="${escapeHtml(t(this.locale, "btn_reload_roster_title"))}"
          >
            ${fcIcon("refresh", 13)}${escapeHtml(t(this.locale, "btn_reload_roster"))}
          </button>
        </div>

        ${
          !enrolled || personal
            ? `<div class="fc-well-row">
                 <div class="fc-row-between">
                   <span class="fc-meta-note">${escapeHtml(personal ? (zh ? "此账号不向旧家庭上报用量，也不受旧家庭限制。" : "No usage reporting or limits from your previous family.") : t(this.locale, "family_empty_unenrolled"))}</span>
                   <button type="button" class="fc-btn fc-btn-sm fc-btn-primary" data-action="go-to-enroll">
                     ${fcIcon("lock", 12)}${escapeHtml(t(this.locale, "btn_go_to_enroll"))}
                   </button>
                 </div>
               </div>`
            : members.length === 0
              ? `<div class="fc-well-row"><span class="fc-meta-note">${escapeHtml(t(this.locale, "family_empty_members"))}</span></div>`
              : `<div class="fc-roster-grid">
                   ${members.map((m) => this.renderRosterMemberCard(m)).join("")}
                 </div>`
        }
      </section>

      ${personal ? "" : this.renderViolationsCard(violations, memberMap)}
      ${otherCards}
    `;
  }

  // ==========================================================================
  // Tab 3: Accounts (Zero-bloat, action-only, NO Tier 1/2/3 or lock warnings!)
  // ==========================================================================

  private renderAccountAvatarBadge(
    avatarDataUrl: string | undefined,
    fallbackTitle: string,
  ): string {
    const cleanUrl =
      typeof avatarDataUrl === "string" &&
      avatarDataUrl.length <= 49_152 &&
      /^data:image\/(?:jpeg|jpg|png|webp|gif);base64,[A-Za-z0-9+/=]+$/i.test(avatarDataUrl.trim())
        ? avatarDataUrl.trim()
        : "";
    if (!this.maskEmails && !this.view.policy.privacyBlurEnabled && cleanUrl) {
      return `<span class="fc-monogram fc-has-avatar fc-blur-target" aria-hidden="true"><img class="fc-avatar-img" src="${escapeHtml(cleanUrl)}" alt="" draggable="false" /></span>`;
    }
    return `<span class="fc-monogram" aria-hidden="true">${escapeHtml(initialMonogram(fallbackTitle))}</span>`;
  }

  private renderAccountSlotRow(
    slot: LocalAccountQuotaSlot,
    nowMs: number,
    isActive = false,
    syncedAtMs = 0,
  ): string {
    const elapsed = slot.resetAtMs !== null && slot.resetAtMs <= nowMs;
    const rawPct = Math.min(100, Math.max(0, slot.remainingPpm / 10_000));
    const snapshotAfterReset =
      slot.resetAtMs !== null && syncedAtMs >= slot.resetAtMs;
    const inactivePromoted = !isActive && elapsed && !snapshotAfterReset && rawPct < 100;
    const activePending = isActive && elapsed && rawPct < 100;
    const remPct = inactivePromoted ? 100 : rawPct;
    const remStr = formatPctCompact(remPct);
    const tier = getAlertTierMeta(remPct, this.locale);
    const label = formatBucketLabel(slot.bucketId, this.locale, true);
    const hasFutureReset = slot.resetAtMs !== null && slot.resetAtMs > nowMs;
    const exact = !hasFutureReset
      ? ""
      : formatExactResetLocalized(slot.resetAtMs, nowMs, this.locale);

    return `
      <div class="fc-acct-slot">
        <div class="fc-row-between" style="font-size:12.5px;">
          <span style="color:var(--ink-2);">${escapeHtml(label)}</span>
          ${
            activePending
              ? `<span class="fc-badge fc-badge-success fc-mono">${escapeHtml(t(this.locale, "accounts_est_reset"))}</span>`
              : `<span class="fc-mono" style="color:var(--ink);font-weight:600;">${inactivePromoted ? "&approx;" : ""}${escapeHtml(remStr)}%</span>`
          }
        </div>
        ${activePending ? "" : renderTickBar(remPct, tier.color, `${label} ${remStr}%`, true)}
        ${
          hasFutureReset
            ? `<div class="fc-reset-line">
                 <span data-reset-short-ms="${slot.resetAtMs ?? ""}">${escapeHtml(formatCountdownShortLocalized(slot.resetAtMs, nowMs, this.locale))}</span>
                 <span class="fc-mono">${escapeHtml(exact)}</span>
               </div>`
            : ""
        }
      </div>
    `;
  }

  private renderAccountProfileCard(
    profile: LocalAccountProfile,
    isActive: boolean,
    nowMs: number,
    allowEdit: boolean,
  ): string {
    const primaryTitle =
      profile.alias.trim() || profile.displayName.trim() || profile.profileKey.slice(0, 8);
    const emailRaw = (profile.email || "").trim();
    const emailShown = emailRaw
      ? this.maskEmails
        ? maskEmailAddress(emailRaw)
        : emailRaw
      : profile.displayName && profile.alias
        ? profile.displayName
        : profile.profileKey.slice(0, 12);

    const matchingSlots = profile.buckets.filter(
      (b) =>
        !isFlowBucketId(b.bucketId) &&
        (!this.accountGeminiOnly || isGeminiBucketId(b.bucketId)) &&
        (this.accountWindow === "5h"
          ? b.window === "5h" || b.bucketId.endsWith("-5h")
          : b.window === "weekly" || b.bucketId.includes("weekly") || b.bucketId.endsWith("-7d")),
    );

    const isEditing = allowEdit && this.editingAliasKey === profile.profileKey;
    const isRemoveArmed =
      allowEdit && !isActive && this.removeProfileArmedKey === profile.profileKey;

    const modeBadgeCls =
      profile.mode === "restricted_family"
        ? "fc-badge-danger"
        : profile.isFamilyAccount
          ? "fc-badge-success"
          : "fc-badge-info";
    const modeBadgeText = profile.mode === "local_only" ? t(this.locale,"mode_local_only") :
      profile.mode === "restricted_family"
        ? t(this.locale, "accounts_badge_restricted")
        : profile.isFamilyAccount
          ? t(this.locale, "accounts_badge_family")
          : t(this.locale, "accounts_badge_bypass");

    return `
      <article class="fc-acct-card${isActive ? " fc-acct-card-active" : ""}">
        <div class="fc-acct-top">
          <div class="fc-acct-ident">
            ${this.renderAccountAvatarBadge(profile.avatarDataUrl, primaryTitle)}
            <div class="fc-brand-titles">
              <div class="fc-acct-name-row">
                <span class="fc-acct-name fc-blur-target">${escapeHtml(primaryTitle)}</span>
                ${
                  allowEdit && !isEditing
                    ? `<button type="button" class="fc-btn fc-btn-ghost fc-btn-icon" data-action="start-edit-alias" data-profile-key="${escapeHtml(profile.profileKey)}" title="${escapeHtml(t(this.locale, "accounts_alias_edit"))}" aria-label="${escapeHtml(t(this.locale, "accounts_alias_edit"))}">${fcIcon("edit", 12)}</button>`
                    : ""
                }
              </div>
              <span class="fc-acct-email fc-mono fc-blur-target">${escapeHtml(emailShown)}</span>
            </div>
          </div>
          ${profile.planTier ? `<span class="fc-badge fc-badge-neutral">${escapeHtml(profile.planTier)}</span>` : ""}
        </div>

        ${
          isEditing
            ? `<form id="fc-alias-form" class="fc-alias-form" data-profile-key="${escapeHtml(profile.profileKey)}">
                 <input id="fc-alias-input" type="text" maxlength="32" class="fc-input fc-input-sm" value="${escapeHtml(profile.alias)}" placeholder="${escapeHtml(t(this.locale, "accounts_alias_placeholder"))}" />
                 <button type="submit" class="fc-btn fc-btn-primary fc-btn-sm">${escapeHtml(t(this.locale, "accounts_alias_save"))}</button>
                 <button type="button" class="fc-btn fc-btn-ghost fc-btn-sm" data-action="cancel-edit-alias">${escapeHtml(t(this.locale, "accounts_alias_cancel"))}</button>
               </form>`
            : ""
        }

        <div class="fc-acct-badges">
          ${isActive ? `<span class="fc-badge fc-badge-accent"><span class="fc-dot"></span>${escapeHtml(t(this.locale, "accounts_badge_active"))}</span>` : ""}
          <span class="fc-badge ${modeBadgeCls}">
            ${escapeHtml(modeBadgeText)}
          </span>
          ${profile.needsRelogin ? `<span class="fc-badge fc-badge-danger">${escapeHtml(t(this.locale, "accounts_badge_relogin"))}</span>` : ""}
        </div>

        ${matchingSlots.map((slot) => this.renderAccountSlotRow(slot, nowMs, isActive, profile.syncedAtMs)).join("")}

        <div class="fc-row-between" style="padding-top:4px;border-top:1px solid var(--border);margin-top:auto;">
          <span class="fc-meta-note fc-mono">${escapeHtml(t(this.locale, "accounts_synced_at", { time: profile.syncedAtMs ? formatLocalDateTime(profile.syncedAtMs) : "—" }))}</span>
          ${
            allowEdit && !isActive
              ? isRemoveArmed
                ? `<div class="fc-row-actions">
                     <button type="button" class="fc-btn fc-btn-danger fc-btn-sm" data-action="confirm-remove-profile" data-profile-key="${escapeHtml(profile.profileKey)}">${escapeHtml(t(this.locale, "accounts_remove_confirm"))}</button>
                     <button type="button" class="fc-btn fc-btn-ghost fc-btn-sm" data-action="arm-remove-profile" data-profile-key="${escapeHtml(profile.profileKey)}">${escapeHtml(t(this.locale, "btn_cancel"))}</button>
                   </div>`
                : `<button type="button" class="fc-btn fc-btn-ghost fc-btn-sm" data-action="arm-remove-profile" data-profile-key="${escapeHtml(profile.profileKey)}">${fcIcon("trash", 12)}${escapeHtml(t(this.locale, "accounts_remove_btn"))}</button>`
              : ""
          }
        </div>
        ${
          allowEdit && !isActive
            ? `<div class="fc-row-actions">
                 ${
                   profile.hasCredential !== false && !profile.needsRelogin
                     ? `<button type="button" class="fc-btn fc-btn-primary fc-btn-sm" data-action="switch-account-direct" data-profile-key="${escapeHtml(profile.profileKey)}" ${this.busyAction === "ui_switch_account" ? "disabled" : ""}>${this.locale === "zh-CN" ? "一键切换账号" : "Switch Now"}</button>`
                     : ""
                 }
                 <button type="button" class="fc-btn fc-btn-sm" data-action="switch-target" data-profile-key="${escapeHtml(profile.profileKey)}">${this.locale === "zh-CN" ? "设为切换目标" : "Select target"}</button>
               </div>`
            : ""
        }
      </article>
    `;
  }

  private renderTabSwitch(): string {
    const nowMs = Date.now();
    const store = this.view.accountProfiles;
    const hasSaved = Boolean(store && store.profiles.length > 0);
    const activeProfile =
      store?.profiles.find((p) => p.profileKey === store.activeProfileKey) ??
      null;

    const activeName =
      activeProfile?.alias.trim() ||
      activeProfile?.displayName.trim() ||
      (this.locale === "zh-CN" ? "当前账号" : "Active Account");
    const activeEmailMasked = activeProfile?.email
      ? maskEmailAddress(activeProfile.email)
      : this.view.hub.accountBlindShort ?? "--";

    const mode = this.view.snapshot.mode;
    const modeCls =
      mode === "personal_bypass"
        ? "fc-badge-info"
        : mode === "restricted_family"
          ? "fc-badge-danger"
          : "fc-badge-accent";
    const modeText = this.view.snapshot.pendingSwitch ? (this.locale === "zh-CN" ? "身份待确认" : "Verifying") :
      mode === "local_only" ? t(this.locale,"mode_local_only") : mode === "signed_out" ? t(this.locale,"mode_signed_out") :
      mode === "personal_bypass"
        ? t(this.locale, "acct_badge_personal")
        : mode === "restricted_family"
          ? t(this.locale, "acct_badge_restricted")
          : t(this.locale, "acct_badge_family");

    const live: LocalAccountProfile = {
            profileKey: "active-session",
            displayName:
              this.locale === "zh-CN" ? "当前活跃会话" : "Current Active Session",
            email: "",
            planTier: "",
            alias: "",
            isFamilyAccount: mode === "authorized_family" || mode === "restricted_family",
            mode: this.view.snapshot.mode,
            needsRelogin: false,
            syncedAtMs: this.view.snapshot.quotaUpdatedAtMs ?? 0,
            buckets: this.view.snapshot.buckets
              .filter((b) => !isFlowBucketId(b.bucketId))
              .map((b) => ({
                bucketId: b.bucketId,
                window:
                  b.window === "5h"
                    ? "5h"
                    : b.window === "7d" || b.bucketId.includes("weekly")
                      ? "weekly"
                      : "other",
                remainingPpm: b.remainingPpm,
                resetAtMs: b.resetAtMs,
              })),
          };
    const profiles: LocalAccountProfile[] = hasSaved
      ? store!.profiles.map((profile) =>
          profile.profileKey === store!.activeProfileKey && live.buckets.length > 0
            ? {
                ...profile,
                buckets: live.buckets,
                syncedAtMs: Math.max(live.syncedAtMs, profile.syncedAtMs),
              }
            : profile,
        )
      : [live];
    const activeKey = hasSaved ? store!.activeProfileKey : "active-session";
    const intent = this.view.switchIntent;
    const target = store?.profiles.find(p=>p.profileKey===intent?.target);
    const zh = this.locale === "zh-CN";
    const snap = this.view.snapshot;
    const safety = this.view.switchSafety;
    const subStatus = !intent ? "" : snap.pendingSwitch ? (zh?"身份待确认":"Verifying") :
      activeKey === intent.target ? [zh?"账号已确认":"Account confirmed",
        snap.quotaError || (snap.quotaUpdatedAtMs ?? 0) < intent.startedAtMs ? (zh?"配额待刷新":"Quota pending") : (zh?"配额已更新":"Quota updated"),
        !this.view.hub.airGapped ? (snap.syncHealth?.lastSuccessAtMs ?? 0) >= intent.startedAtMs ? (zh?"家庭已同步":"Synced") : (zh?"家庭同步待确认":"Sync pending") : ""].filter(Boolean).join(" · ") :
      !activeKey || activeKey === intent.from ? t(this.locale,"toast_account_menu_guide") : (zh?"当前登录与目标不符":"Different account detected");

    return `
      ${intent && target ? `<section class="fc-card"><strong>${zh?"切换目标":"Target"} · ${escapeHtml(target.alias || target.displayName || maskEmailAddress(target.email))}</strong>
        <p>${escapeHtml(subStatus)}</p><p>${zh?"本机任务 / 家庭占用":"Local tasks / family leases"} · ${safety?.activeLocalConversations ?? "—"} / ${this.view.hub.airGapped ? "—" : safety?.peerActiveLeases ?? "—"}</p>
        <button type="button" class="fc-btn fc-btn-sm" data-action="refresh">${zh?"重新检测":"Check again"}</button>
        <button type="button" class="fc-btn fc-btn-sm" data-action="cancel-switch">${zh?"结束核对":"Dismiss"}</button></section>` : ""}
      <section class="fc-acct-live-bar">
        <div class="fc-acct-live-meta">
          ${this.renderAccountAvatarBadge(activeProfile?.avatarDataUrl, activeName)}
          <div class="fc-brand-titles">
            <div class="fc-row-actions">
              <strong class="fc-acct-name fc-blur-target">${escapeHtml(activeName)}</strong>
              <span class="fc-mono fc-blur-target" style="font-size:12px;color:var(--ink-2);">${escapeHtml(activeEmailMasked)}</span>
              <span class="fc-badge ${modeCls}">${escapeHtml(modeText)}</span>
              <span class="fc-badge fc-badge-success"><span class="fc-dot" style="color:var(--l1);"></span>${escapeHtml(t(this.locale, "accounts_live_isolation_badge"))}</span>
            </div>
            <span class="fc-meta-note">${escapeHtml(t(this.locale, "accounts_live_hint"))}</span>
          </div>
        </div>
        <div class="fc-row-actions">
          <button
            type="button"
            class="fc-btn fc-btn-sm fc-btn-primary"
            data-action="refresh"
            ${this.busyAction === "ui_refresh" ? "disabled" : ""}
            title="${escapeHtml(t(this.locale, "btn_refresh_account_title"))}"
          >
            ${fcIcon("refresh", 13)}${escapeHtml(t(this.locale, "btn_refresh_account"))}
          </button>
          <button
            type="button"
            class="fc-btn fc-btn-sm"
            data-action="open-menu-guide"
            title="${escapeHtml(t(this.locale, "btn_open_menu_guide_title"))}"
          >
            ${fcIcon("external", 13)}${escapeHtml(t(this.locale, "btn_open_menu_guide"))}
          </button>
        </div>
      </section>

      <section class="fc-card">
        <div class="fc-card-head">
          <div class="fc-card-titles">
            <h3 class="fc-card-title">${escapeHtml(t(this.locale, "accounts_card_title"))}</h3>
            <p class="fc-card-desc">${escapeHtml(t(this.locale, "accounts_card_desc"))}</p>
          </div>
          <div class="fc-row-actions">
            <button
              type="button"
              class="fc-btn fc-btn-sm ${this.accountGeminiOnly ? "fc-btn-primary" : "fc-btn-ghost"}"
              data-action="toggle-acct-gemini-only"
              aria-pressed="${this.accountGeminiOnly ? "true" : "false"}"
            >
              ${escapeHtml(t(this.locale, this.accountGeminiOnly ? "accounts_gemini_only" : "accounts_all_pools"))}
            </button>
            <button
              type="button"
              class="fc-btn fc-btn-sm fc-btn-ghost"
              data-action="toggle-email-mask"
              aria-pressed="${this.maskEmails ? "true" : "false"}"
            >
              ${fcIcon(this.maskEmails ? "eye" : "eyeOff", 13)}
              ${escapeHtml(t(this.locale, this.maskEmails ? "accounts_show_emails" : "accounts_mask_emails"))}
            </button>
            <div class="fc-seg" role="group">
              <button
                type="button"
                class="fc-seg-btn"
                data-action="set-acct-window"
                data-win="5h"
                aria-pressed="${this.accountWindow === "5h" ? "true" : "false"}"
              >${escapeHtml(t(this.locale, "accounts_win_5h"))}</button>
              <button
                type="button"
                class="fc-seg-btn"
                data-action="set-acct-window"
                data-win="weekly"
                aria-pressed="${this.accountWindow === "weekly" ? "true" : "false"}"
              >${escapeHtml(t(this.locale, "accounts_win_weekly"))}</button>
            </div>
          </div>
        </div>

        <div class="fc-grid-2">
          ${profiles
            .map((prof) =>
              this.renderAccountProfileCard(
                prof,
                prof.profileKey === activeKey,
                nowMs,
                hasSaved,
              ),
            )
            .join("")}
        </div>
        ${!hasSaved ? `<p class="fc-meta-note">${escapeHtml(t(this.locale, "accounts_empty_hint"))}</p>` : ""}
      </section>
    `;
  }

  // ==========================================================================
  // Tab 4: Chat & Votes (Merged cleanly!)
  // ==========================================================================

  private renderTabChat(): string {
    const enrolled = this.view.hub.enrolled;
    if (!enrolled) {
      return `
        ${this.renderOfflineEnrollBanner()}
        <section class="fc-card">
          <div class="fc-card-head">
            <div class="fc-card-titles">
              <h3 class="fc-card-title">${fcIcon("lock", 15)}${escapeHtml(t(this.locale, "chat_offline_title"))}</h3>
              <p class="fc-card-desc">${escapeHtml(t(this.locale, "chat_offline_body"))}</p>
            </div>
            <button type="button" class="fc-btn fc-btn-sm fc-btn-primary" data-action="go-to-enroll">
              ${fcIcon("link", 13)}${escapeHtml(t(this.locale, "btn_go_to_enroll"))}
            </button>
          </div>
        </section>
      `;
    }

    const nowMs = Date.now();
    const rawBuckets = this.view.snapshot.buckets
      .filter((b) => !isFlowBucketId(b.bucketId))
      .map((b) => b.bucketId);
    const bucketOptions =
      rawBuckets.length > 0
        ? rawBuckets
        : ["3p-5h", "3p-weekly", "gemini-5h", "gemini-weekly"];

    const grantsToShow = this.getVisibleGrants();
    const activeRoom =
      this.chatRooms.find((r) => r.roomId === this.activeChatRoomId) ?? null;
    const activeRoomNeedsRekey = Boolean(activeRoom?.needsRekey);
    const memberNickMap = new Map(
      this.chatFamilyMembers.map((m) => [m.accountBlindId, m.nickname]),
    );
    if (this.loadedRoster) {
      for (const rm of this.loadedRoster.members) {
        if (!memberNickMap.has(rm.accountBlindId)) {
          memberNickMap.set(rm.accountBlindId, rm.nickname);
        }
      }
    }
    const myBlindId = this.view.snapshot.activeAccountBlindId ?? null;
    const canOpenLinks = Boolean(this.connected && this.hostCaps?.openLinks);

    return `
      ${this.renderReconciliationBanner()}

      <div class="fc-grid-2">
        <section class="fc-card">
          <div class="fc-card-head">
            <div class="fc-card-titles">
              <h3 class="fc-card-title">${escapeHtml(t(this.locale, "votes_card_title"))}</h3>
              <p class="fc-card-desc">${escapeHtml(t(this.locale, "votes_card_desc"))}</p>
            </div>
            <button type="button" class="fc-btn fc-btn-sm" data-action="reload-votes">
              ${fcIcon("refresh", 13)}${escapeHtml(t(this.locale, "btn_reload_votes"))}
            </button>
          </div>

          ${
            grantsToShow.length === 0
              ? `<div class="fc-well-row"><span class="fc-meta-note">${escapeHtml(t(this.locale, "votes_empty"))}</span></div>`
              : grantsToShow
                  .map((g) => {
                    const req = Math.max(1, g.requiredApprovals);
                    const pct = Math.min(100, Math.round((g.approveCount / req) * 100));
                    const statusCls =
                      g.status === "approved"
                        ? "fc-badge-success"
                        : g.status === "rejected"
                          ? "fc-badge-danger"
                          : g.status === "withdrawn"
                            ? "fc-badge-neutral"
                            : "fc-badge-warning";
                    const reqBlind = g.requesterAccountBlindId ?? g.accountBlindId;
                    const requesterName =
                      memberNickMap.get(reqBlind) ?? `${reqBlind.slice(0, 8)}…`;
                    const isMine = Boolean(myBlindId && reqBlind === myBlindId);
                    const snapBucket = this.findBucket(g.bucketId);
                    const poolRemPpm =
                      typeof g.bucketOfficialRemainingPpm === "number"
                        ? g.bucketOfficialRemainingPpm
                        : snapBucket?.remainingPpm ?? null;
                    const poolRemText =
                      poolRemPpm !== null
                        ? `${formatPctCompact(poolRemPpm / 10_000)}%`
                        : "--";
                    const reasonText = g.reasonText ?? g.decryptedReason ?? null;
                    const voted = g.myVote === "approve" || g.myVote === "reject";

                    return `
                      <div class="fc-well-row">
                        <div class="fc-row-between">
                          <span class="fc-window-name">${escapeHtml(formatBucketLabel(g.bucketId, this.locale))} <strong class="fc-mono" style="color:var(--accent-text);">+${(g.extraPpm / 10_000).toFixed(0)}%</strong></span>
                          <span class="fc-badge ${statusCls}">${escapeHtml(this.localizeVoteStatus(g.status))}</span>
                        </div>
                        <div class="fc-reset-line">
                          <span>${escapeHtml(t(this.locale, "vote_requester_label"))}: <strong class="fc-blur-target">${escapeHtml(requesterName)}</strong></span>
                          <span class="fc-mono">${escapeHtml(t(this.locale, "vote_pool_rem_label"))}: <strong>${escapeHtml(poolRemText)}</strong></span>
                        </div>
                        ${this.renderMemberUsage(reqBlind, g.bucketId)}
                        <div class="fc-reset-line">
                          <span>${escapeHtml(t(this.locale, "vote_quorum_label"))}: ${escapeHtml(this.localizeQuorumMode(g.quorumMode))}</span>
                          ${
                            typeof g.expiresAtMs === "number"
                              ? `<span class="fc-mono">${escapeHtml(t(this.locale, "vote_expires_prefix"))}: <span data-reset-short-ms="${g.expiresAtMs}">${escapeHtml(formatCountdownShortLocalized(g.expiresAtMs, nowMs, this.locale))}</span></span>`
                              : ""
                          }
                        </div>
                        ${reasonText ? `<p class="fc-card-desc fc-blur-target">${escapeHtml(reasonText)}</p>` : ""}
                        <div class="fc-vote-bar"><div class="fc-vote-bar-fill" style="width:${pct}%;"></div></div>
                        <div class="fc-meta-note fc-mono">${escapeHtml(t(this.locale, "vote_progress_label", { approve: g.approveCount, req, reject: g.rejectCount, total: g.eligibleVoterCount }))}</div>
                        ${
                          g.status === "pending"
                            ? `<div class="fc-row-actions" style="padding-top:4px;">
                                 ${
                                   voted
                                     ? `<span class="fc-badge ${g.myVote === "approve" ? "fc-badge-success" : "fc-badge-danger"}">${fcIcon("lock", 12)}${escapeHtml(g.myVote === "approve" ? t(this.locale, "vote_already_voted_approve") : t(this.locale, "vote_already_voted_reject"))}</span>`
                                     : `<button type="button" class="fc-btn fc-btn-primary fc-btn-sm" data-action="vote-grant" data-grant-id="${escapeHtml(g.grantId)}" data-vote="approve">${fcIcon("check", 13)}${escapeHtml(t(this.locale, "btn_vote_approve"))}</button>
                                        <button type="button" class="fc-btn fc-btn-danger fc-btn-sm" data-action="vote-grant" data-grant-id="${escapeHtml(g.grantId)}" data-vote="reject">${fcIcon("x", 13)}${escapeHtml(t(this.locale, "btn_vote_reject"))}</button>`
                                 }
                                 ${
                                   isMine
                                     ? `<button type="button" class="fc-btn fc-btn-sm fc-btn-ghost" data-action="withdraw-grant" data-grant-id="${escapeHtml(g.grantId)}">${escapeHtml(t(this.locale, "btn_vote_withdraw"))}</button>`
                                     : ""
                                 }
                               </div>`
                            : ""
                        }
                      </div>
                    `;
                  })
                  .join("")
          }

          <div class="fc-well-row" style="margin-top:auto;">
            <div class="fc-row-between">
              <span class="fc-meta-note">${escapeHtml(t(this.locale, "handoff_hint"))}</span>
              <button type="button" class="fc-btn fc-btn-sm" data-action="issue-web-handoff">
                ${fcIcon("link", 13)}${escapeHtml(t(this.locale, "btn_open_web_handoff"))}
              </button>
            </div>
            ${
              this.lastHandoffUrl
                ? `<div class="fc-handoff-bay">
                     <a class="fc-handoff-link fc-blur-target" href="${escapeHtml(this.lastHandoffUrl)}" target="_blank" rel="noopener noreferrer" title="${escapeHtml(t(this.locale, "handoff_link_title"))}">${escapeHtml(this.lastHandoffUrl)}</a>
                     <div class="fc-row-actions">
                       ${
                         canOpenLinks
                           ? `<button type="button" class="fc-btn fc-btn-sm fc-btn-primary" data-action="open-handoff">${fcIcon("external", 12)}${escapeHtml(t(this.locale, "btn_open"))}</button>`
                           : ""
                       }
                       <button type="button" class="fc-btn fc-btn-sm fc-btn-ghost" data-action="copy-handoff">${fcIcon("copy", 12)}${escapeHtml(t(this.locale, "btn_copy"))}</button>
                     </div>
                   </div>`
                : ""
            }
          </div>
        </section>

        <section class="fc-card">
          <div class="fc-card-head">
            <div class="fc-card-titles">
              <h3 class="fc-card-title">${escapeHtml(t(this.locale, "grant_card_title"))}</h3>
              <p class="fc-card-desc">${escapeHtml(t(this.locale, "grant_card_desc"))}</p>
            </div>
          </div>

          <form id="fc-grant-form" class="fc-form-grid">
            <div class="fc-field fc-field-full">
              <label class="fc-label" for="fc-grant-bucket">${escapeHtml(t(this.locale, "grant_bucket_label"))}</label>
              <select id="fc-grant-bucket" class="fc-select">
                ${bucketOptions
                  .map(
                    (id) =>
                      `<option value="${escapeHtml(id)}" ${id === "3p-5h" ? "selected" : ""}>${escapeHtml(formatBucketLabel(id, this.locale))}</option>`,
                  )
                  .join("")}
              </select>
            </div>

            <div class="fc-field fc-field-full">
              <label class="fc-label" for="fc-grant-ppm">${escapeHtml(t(this.locale, "grant_ppm_label"))}</label>
              <select id="fc-grant-ppm" class="fc-select">
                <option value="100000">${escapeHtml(t(this.locale, "grant_opt_10"))}</option>
                <option value="200000" selected>${escapeHtml(t(this.locale, "grant_opt_20"))}</option>
                <option value="350000">${escapeHtml(t(this.locale, "grant_opt_35"))}</option>
                <option value="500000">${escapeHtml(t(this.locale, "grant_opt_50"))}</option>
              </select>
            </div>

            <div class="fc-field fc-field-full">
              <label class="fc-label" for="fc-grant-reason">${escapeHtml(t(this.locale, "grant_reason_label"))}</label>
              <input
                id="fc-grant-reason"
                type="text"
                maxlength="240"
                class="fc-input"
                placeholder="${escapeHtml(t(this.locale, "grant_reason_placeholder"))}"
              />
            </div>

            <div class="fc-field fc-field-full" style="align-items:flex-end;">
              <button
                type="submit"
                class="fc-btn fc-btn-primary"
                ${this.busyAction === "ui_request_grant" ? "disabled" : ""}
              >
                ${fcIcon("send", 13)}${escapeHtml(t(this.locale, "btn_submit_grant"))}
              </button>
            </div>
          </form>
        </section>
      </div>

      <section class="fc-card">
        <div class="fc-card-head">
          <div class="fc-card-titles">
            <h3 class="fc-card-title">${escapeHtml(t(this.locale, "chat_card_title"))}</h3>
            <p class="fc-card-desc">${escapeHtml(t(this.locale, "chat_card_desc"))}</p>
          </div>
          <button type="button" class="fc-btn fc-btn-sm" data-action="reload-chat">
            ${fcIcon("refresh", 13)}${escapeHtml(t(this.locale, "btn_reload_chat"))}
          </button>
        </div>

        <div class="fc-room-rail">
          ${
            this.chatRooms.length === 0
              ? `<span class="fc-meta-note">${escapeHtml(t(this.locale, "chat_empty_rooms"))}</span>`
              : this.chatRooms
                  .map(
                    (rm) => `
                    <button
                      type="button"
                      class="fc-btn fc-btn-sm ${rm.roomId === this.activeChatRoomId ? "fc-btn-primary" : "fc-btn-ghost"}"
                      data-action="select-chat-room"
                      data-room-id="${escapeHtml(rm.roomId)}"
                    >
                      <span class="fc-blur-target">${escapeHtml(rm.roomName)}</span> (${escapeHtml(t(this.locale, "chat_member_count", { n: rm.memberAccountBlindIds.length }))})
                      ${rm.unreadCount && rm.unreadCount > 0 ? `<span class="fc-count-chip fc-count-chip-info">${rm.unreadCount}</span>` : ""}
                    </button>
                  `,
                  )
                  .join("")
          }
        </div>

        <form id="fc-chat-create-form" class="fc-well-row">
          <div class="fc-chat-compose">
            <input
              id="fc-chat-room-name"
              type="text"
              maxlength="48"
              class="fc-input fc-input-sm"
              placeholder="${escapeHtml(t(this.locale, "chat_new_room_placeholder"))}"
            />
            <button type="submit" class="fc-btn fc-btn-sm">
              ${fcIcon("plus", 13)}${escapeHtml(t(this.locale, "btn_create_room"))}
            </button>
          </div>
          ${
            this.chatFamilyMembers.length > 0
              ? `<div class="fc-member-checks">
                  ${this.chatFamilyMembers
                    .slice(0, 6)
                    .map(
                      (fm) => `
                      <label class="fc-member-check">
                        <input type="checkbox" class="fc-chat-cb" value="${escapeHtml(fm.accountBlindId)}" checked />
                        <span class="fc-blur-target">${escapeHtml(fm.nickname)}</span>
                      </label>
                    `,
                    )
                    .join("")}
                </div>`
              : ""
          }
        </form>

        ${
          activeRoomNeedsRekey
            ? `<div class="fc-banner fc-banner-warning" role="alert">
                 <div class="fc-banner-top">
                   <span class="fc-banner-title">${fcIcon("alert", 14)}${escapeHtml(t(this.locale, "chat_room_rekey_title"))}</span>
                 </div>
                 <div class="fc-banner-body">${escapeHtml(t(this.locale, "chat_room_rekey_body"))}</div>
               </div>`
            : ""
        }

        <div class="fc-chat-feed" role="log" aria-live="polite">
          ${
            this.chatMessages.length === 0
              ? `<span class="fc-meta-note">${escapeHtml(t(this.locale, "chat_empty_msgs"))}</span>`
              : this.chatMessages
                  .map((m) => {
                    const sender =
                      m.senderLabel ??
                      memberNickMap.get(m.senderAccountBlindId) ??
                      m.senderAccountBlindId.slice(0, 8);
                    const isCard = m.msgKind === "quota_card";
                    return `
                      <div class="fc-chat-msg${isCard ? " fc-chat-msg-card" : ""}">
                        <div class="fc-chat-meta">
                          <strong class="fc-blur-target" style="color:var(--ink);">${escapeHtml(sender)}</strong>
                          <span class="fc-mono">${escapeHtml(formatClockHm(m.sentAtMs))}</span>
                        </div>
                        <div class="fc-chat-text fc-blur-target">${escapeHtml(m.text)}</div>
                      </div>
                    `;
                  })
                  .join("")
          }
        </div>

        ${
          this.view.softDiplomacyTemplates.length > 0
            ? `<div class="fc-well-row" style="gap:6px;">
                 <span class="fc-meta-note">${escapeHtml(t(this.locale, "chat_diplomacy_title"))}</span>
                 <div class="fc-diplomacy-rail">
                   ${this.view.softDiplomacyTemplates
                     .map(
                       (tpl, idx) => `
                       <button type="button" class="fc-btn fc-btn-sm fc-btn-ghost" data-action="insert-diplomacy" data-tpl-idx="${idx}" title="${escapeHtml(tpl.body)}">
                         <span class="fc-badge ${tpl.channelScope === "private_first" ? "fc-badge-info" : "fc-badge-accent"}">${escapeHtml(tpl.channelScope === "private_first" ? t(this.locale, "chat_diplomacy_private") : t(this.locale, "chat_diplomacy_group"))}</span>
                         ${escapeHtml(tpl.title)}
                       </button>
                     `,
                     )
                     .join("")}
                 </div>
               </div>`
            : ""
        }

        <form id="fc-chat-send-form" style="display:flex;flex-direction:column;gap:6px;">
          <div class="fc-chat-compose">
            <input
              id="fc-chat-msg-input"
              type="text"
              maxlength="${MAX_CHAT_CHARS}"
              class="fc-input"
              placeholder="${escapeHtml(t(this.locale, "chat_msg_placeholder"))}"
            />
            <button type="button" class="fc-btn fc-btn-sm" data-action="chat-share-quota">
              ${fcIcon("layers", 13)}${escapeHtml(t(this.locale, "btn_send_quota_card"))}
            </button>
            <button type="submit" class="fc-btn fc-btn-primary fc-btn-sm" ${this.busyAction === "ui_chat_send" || activeRoomNeedsRekey ? "disabled" : ""}>
              ${fcIcon("send", 13)}${escapeHtml(t(this.locale, "btn_send_chat"))}
            </button>
          </div>
          <div class="fc-row-between">
            <span class="fc-meta-note">AES-256-GCM E2EE</span>
            <span id="fc-chat-char-counter" class="fc-char-counter${this.chatDraftLength >= 900 ? " fc-char-counter-warn" : ""}">
              ${escapeHtml(t(this.locale, "chat_char_count", { used: this.chatDraftLength, max: MAX_CHAT_CHARS }))}
            </span>
          </div>
        </form>
      </section>
    `;
  }

  // ==========================================================================
  // Tab 5: Sync, Guardrails, Local Integrity & Collapsible More Diagnostics
  // ==========================================================================

  private renderPolicySwitchRow(
    policyKey: string,
    checked: boolean,
    label: string,
    hint: string,
  ): string {
    return `
      <div class="fc-switch-row">
        <div class="fc-switch-info">
          <span class="fc-switch-label">${escapeHtml(label)}</span>
          <span class="fc-switch-hint">${escapeHtml(hint)}</span>
        </div>
        <button
          type="button"
          role="switch"
          class="fc-toggle"
          aria-checked="${checked ? "true" : "false"}"
          aria-label="${escapeHtml(label)}"
          data-action="toggle-policy"
          data-policy-key="${escapeHtml(policyKey)}"
        ></button>
      </div>
    `;
  }

  private renderTabPrivacy(): string {
    const p = this.view.policy;
    const hub = this.view.hub;
    const audit = this.view.auditSummary;
    const dryRun = this.view.dryRunPreview;
    const sidecarHud = this.view.sidecarHud;
    const doctor = this.healthDoctorReport;
    const disk = this.diskScan;
    const integrity = this.view.localIntegrity;
    const nowMs = Date.now();

    const preflightPct = Math.round(
      p.swarmPreflightMinRemainingPpm > 0
        ? p.swarmPreflightMinRemainingPpm / 10_000
        : 20,
    );

    const lifecycleStatus = computeLocalLifecycleStatus(
      this.view.lifecyclePrefs.joinDateIso,
      this.view.lifecyclePrefs.paidThroughIso,
      nowMs,
      this.locale,
    );

    const integrityTampered =
      integrity?.status === "mismatch" ||
      integrity?.status === "state_tampered" ||
      Boolean(integrity?.stateTamperDetected);
    const integrityVerified =
      integrity?.status === "verified" && Boolean(integrity.localMatchesManifest);
    const integrityBadgeCls = integrityTampered
      ? "fc-badge-danger"
      : integrityVerified
        ? "fc-badge-success"
        : "fc-badge-neutral";
    const integrityLabel = integrity?.status === "state_tampered" &&
      !integrity.modifiedFiles.length && !integrity.missingFiles.length
      ? t(this.locale, "family_integrity_state_tampered")
      : integrityTampered
      ? t(this.locale, "integrity_status_modified")
      : integrityVerified
        ? t(this.locale, "integrity_status_ok")
        : t(this.locale, "integrity_status_unknown");
    const integrityFiles = [
      ...(integrity?.modifiedFiles ?? []),
      ...(integrity?.missingFiles ?? []),
    ];

    const enrollmentCardHtml = `
      <section class="fc-card${!hub.enrolled ? " fc-card-accent" : ""}">
        <div class="fc-card-head">
          <div class="fc-card-titles">
            <h3 class="fc-card-title">${escapeHtml(t(this.locale, "enroll_card_title"))}</h3>
            <p class="fc-card-desc">${escapeHtml(t(this.locale, "enroll_card_desc"))}</p>
          </div>
        </div>

        <form id="fc-enroll-form" class="fc-form-grid" autocomplete="off">
          ${this.manualEnrollment ? `
          <div class="fc-field">
            <label class="fc-label" for="fc-enroll-endpoint">${escapeHtml(t(this.locale, "enroll_endpoint_label"))}</label>
            <input
              id="fc-enroll-endpoint"
              type="url"
              required
              class="fc-input fc-mono"
              placeholder="https://agy-api.example.com"
              value="${escapeHtml(hub.endpointOrigin ?? "")}"
            />
          </div>

          <div class="fc-field">
            <label class="fc-label" for="fc-enroll-family">${escapeHtml(t(this.locale, "enroll_family_label"))}</label>
            <input
              id="fc-enroll-family"
              type="text"
              required
              class="fc-input fc-mono"
              placeholder="00000000-0000-4000-8000-000000000000"
            />
          </div>

          <div class="fc-field">
            <label class="fc-label" for="fc-enroll-code">${escapeHtml(t(this.locale, "enroll_code_label"))}</label>
            <input
              id="fc-enroll-code"
              type="text"
              required
              minlength="12"
              class="fc-input fc-mono"
              placeholder="${escapeHtml(t(this.locale, "enroll_code_placeholder"))}"
            />
          </div>

          ` : `
          <div class="fc-field fc-field-full">
            <label class="fc-label" for="fc-join-pkg-input">${escapeHtml(t(this.locale, "join_pkg_label"))}</label>
            <input id="fc-join-pkg-input" type="text" class="fc-input fc-mono" required spellcheck="false"
              maxlength="4096" pattern="agy-join://v1/.+" placeholder="${escapeHtml(t(this.locale, "join_pkg_placeholder"))}" />
          </div>`}
          <div class="fc-field fc-field-full">
            <label class="fc-label" for="fc-enroll-passkey">${escapeHtml(t(this.locale, "enroll_passkey_label"))}</label>
            <div class="fc-alias-form">
              <input
                id="fc-enroll-passkey"
                type="${this.showPasskeyPlain ? "text" : "password"}"
                required
                minlength="12"
                class="fc-input fc-mono"
                placeholder="agy-fam-v1-..."
              />
              <button type="button" class="fc-btn fc-btn-sm" data-action="toggle-passkey-vis">${escapeHtml(this.showPasskeyPlain ? t(this.locale, "btn_hide") : t(this.locale, "btn_show"))}</button>
            </div>
          </div>

          <details class="fc-field-full" id="fc-enroll-advanced">
            <summary>${this.locale === "en" ? "Device name and connection test" : "设备名称和连接测试"}</summary>
          <div class="fc-field fc-field-full">
            <label class="fc-label" for="fc-enroll-label">${escapeHtml(t(this.locale, "enroll_device_label"))}</label>
            <input
              id="fc-enroll-label"
              type="text"
              maxlength="64"
              class="fc-input"
              placeholder="${escapeHtml(t(this.locale, "enroll_device_placeholder"))}"
            />
          </div>

            <button type="button" class="fc-btn fc-btn-sm" data-action="test-hub-connection">${escapeHtml(t(this.locale, "btn_test_connection"))}</button>
          </details>
          ${this.joinPackageWarning ? `<p class="fc-field-full">${escapeHtml(this.joinPackageWarning)}</p>` : ""}
          ${this.connectionTestSummary ? `<p class="fc-field-full">${escapeHtml(this.connectionTestSummary.message)}</p>` : ""}
          <div class="fc-field fc-field-full">
            <button type="button" class="fc-btn fc-btn-ghost fc-btn-sm" data-action="toggle-enroll-mode">
              ${this.manualEnrollment ? (this.locale === "en" ? "Use an invitation" : "使用设备邀请") : (this.locale === "en" ? "Enter a legacy code manually" : "手动填写旧版绑定码")}
            </button>
          </div>
          <div class="fc-field fc-field-full" style="align-items:flex-end;">
            <button
              type="submit"
              class="fc-btn fc-btn-primary"
              ${this.busyAction === "ui_enroll_hub" ? "disabled" : ""}
            >
              ${fcIcon("lock", 13)}${escapeHtml(t(this.locale, "btn_enroll_submit"))}
            </button>
          </div>
        </form>
      </section>
    `;

    return `
      ${hub.officeTestOrigin ? `<section class="fc-card fc-card-danger" role="alert">
        <strong>${this.locale === "en" ? "Office HTTP test only" : "仅限办公室 HTTP 测试"}</strong>
        <code>${escapeHtml(hub.officeTestOrigin)}</code>
        <p>${this.locale === "en" ? "Plaintext transport. Codes and metadata can be intercepted, responses altered. Use disposable test accounts only." : "明文传输，绑定码和元数据可能被截获，响应可能被篡改。仅使用一次性测试账号和密钥。"}</p>
      </section>` : ""}
      ${!hub.enrolled ? enrollmentCardHtml : ""}

      <section class="fc-card ${integrityTampered ? "fc-card-danger" : integrityVerified ? "fc-card-ok" : ""}">
        <div class="fc-card-head">
          <div class="fc-card-titles">
            <h3 class="fc-card-title">${escapeHtml(t(this.locale, "integrity_card_title"))}</h3>
            <p class="fc-card-desc">${escapeHtml(t(this.locale, "integrity_card_desc"))}</p>
          </div>
          <div class="fc-row-actions">
            <span class="fc-badge ${integrityBadgeCls}">
              ${fcIcon(integrityTampered ? "alert" : "shield", 13)}
              ${escapeHtml(integrityLabel)}
            </span>
            <span class="fc-badge ${p.zeroCreditBurnEnabled ? "fc-badge-success" : "fc-badge-warning"}">
              <span class="fc-dot"></span>
              ${escapeHtml(
                p.zeroCreditBurnEnabled
                  ? t(this.locale, "guard_credits_locked")
                  : t(this.locale, "guard_credits_unlocked"),
              )}
            </span>
          </div>
        </div>

        ${
          integrity && (integrity.manifestHash || integrityFiles.length > 0 || integrityTampered)
            ? `<div class="fc-well-row">
                 <div class="fc-reset-line">
                   <span>${escapeHtml(t(this.locale, "integrity_hash_label"))}: <code class="fc-mono">${escapeHtml(integrity.manifestHash ? `${integrity.manifestHash.slice(0, 12)}…` : "--")}</code></span>
                   <span class="fc-mono">v${escapeHtml(integrity.version)}</span>
                 </div>
                 ${
                   integrityFiles.length > 0
                     ? `<div class="fc-meta-note" style="color:var(--danger-ink);">${escapeHtml(t(this.locale, "integrity_modified_label"))}: <code>${escapeHtml(integrityFiles.join(", "))}</code></div>`
                     : ""
                 }
                 ${
                   integrityTampered
                     ? `<div class="fc-row-actions" style="padding-top:4px;">
                          <button type="button" class="fc-btn fc-btn-sm" data-action="clear-tamper-state" ${this.busyAction === "ui_clear_tamper_state" ? "disabled" : ""}>
                            ${fcIcon("shield", 12)}${escapeHtml(t(this.locale, "btn_clear_tamper_state"))}
                          </button>
                        </div>`
                     : ""
                 }
               </div>`
            : ""
        }

        <div class="fc-switch-list">
          ${this.renderPolicySwitchRow(
            "zeroCreditBurnEnabled",
            p.zeroCreditBurnEnabled,
            t(this.locale, "guard_sw_zero_credit_title"),
            t(this.locale, "guard_sw_zero_credit_hint"),
          )}
          ${this.renderPolicySwitchRow(
            "longTaskGuardEnabled",
            p.longTaskGuardEnabled,
            t(this.locale, "guard_sw_preflight_title"),
            t(this.locale, "guard_sw_preflight_hint", { pct: preflightPct }),
          )}
          ${this.renderPolicySwitchRow(
            "composerHudEnabled",
            p.composerHudEnabled,
            t(this.locale, "guard_sw_hud_title"),
            t(this.locale, "guard_sw_hud_hint"),
          )}
          ${this.renderPolicySwitchRow(
            "composerCoexistCompact",
            p.composerCoexistCompact,
            t(this.locale, "guard_sw_coexist_title"),
            t(this.locale, "guard_sw_coexist_hint"),
          )}
          ${this.renderPolicySwitchRow(
            "composerLocalStatsEnabled",
            p.composerLocalStatsEnabled,
            t(this.locale, "guard_sw_local_stats_title"),
            t(this.locale, "guard_sw_local_stats_hint"),
          )}
          ${this.renderPolicySwitchRow(
            "sidebarAccountSwitcherEnabled",
            p.sidebarAccountSwitcherEnabled,
            t(this.locale, "guard_sw_sidebar_switcher_title"),
            t(this.locale, "guard_sw_sidebar_switcher_hint"),
          )}
          ${this.renderPolicySwitchRow(
            "votePopupEnabled",
            p.votePopupEnabled,
            t(this.locale, "guard_sw_vote_popup_title"),
            t(this.locale, "guard_sw_vote_popup_hint"),
          )}
        </div>
      </section>

      <section class="fc-card ${audit.zeroPiiVerified ? "fc-card-ok" : "fc-card-danger"}">
        <div class="fc-card-head">
          <div class="fc-card-titles">
            <h3 class="fc-card-title">${escapeHtml(t(this.locale, "privacy_card_title"))}</h3>
            <p class="fc-card-desc">${escapeHtml(t(this.locale, "privacy_card_desc"))}</p>
          </div>
          <span class="fc-badge ${audit.zeroPiiVerified ? "fc-badge-success" : "fc-badge-danger"}">
            ${fcIcon(audit.zeroPiiVerified ? "shield" : "alert", 13)}
            ${escapeHtml(
              audit.zeroPiiVerified
                ? t(this.locale, "privacy_zero_pii_ok")
                : t(this.locale, "privacy_zero_pii_fail"),
            )}
          </span>
        </div>

        <div class="fc-grid-2">
          <div class="fc-well-row">
            <div class="fc-row-between">
              <span class="fc-meta-note">${escapeHtml(t(this.locale, "privacy_sync_mode_label"))}</span>
              <strong style="font-size:13px;">${escapeHtml(
                hub.enrolled
                  ? t(this.locale, "privacy_sync_mode_cloud")
                  : t(this.locale, "privacy_sync_mode_local"),
              )}</strong>
            </div>
            <div class="fc-reset-line">
              <span>${escapeHtml(t(this.locale, "privacy_hub_origin_label"))} <code class="fc-blur-target">${escapeHtml(hub.endpointOrigin ?? t(this.locale, "privacy_hub_none"))}</code></span>
              <span>${escapeHtml(t(this.locale, "privacy_family_label"))} <code class="fc-blur-target">${escapeHtml(hub.familyIdMasked ?? t(this.locale, "privacy_not_enrolled"))}</code></span>
            </div>
          </div>

          <div class="fc-well-row">
            <div class="fc-row-between">
              <span class="fc-meta-note">${escapeHtml(t(this.locale, "privacy_blind_id_label"))}</span>
              <code class="fc-blur-target">${escapeHtml(hub.accountBlindShort ?? t(this.locale, "privacy_local_only_val"))}</code>
            </div>
            <div class="fc-reset-line">
              <span>${escapeHtml(t(this.locale, "privacy_device_label"))} <code class="fc-blur-target">${escapeHtml(hub.deviceIdMasked)}</code></span>
              <code>${escapeHtml(hub.privacyMode)}</code>
            </div>
          </div>
        </div>
      </section>

      ${hub.enrolled ? `<details id="fc-add-family"><summary>${this.locale === "en" ? "Join another family" : "加入其他家庭"}</summary>${enrollmentCardHtml}</details>` : ""}

      <details class="fc-more-ops">
        <summary class="fc-more-ops-summary">
          <span class="fc-row-actions">
            ${fcIcon("chevron", 14)}
            <span>${escapeHtml(t(this.locale, "more_ops_title"))}</span>
          </span>
          <span class="fc-badge fc-badge-neutral">${escapeHtml(t(this.locale, "more_ops_badge"))}</span>
        </summary>

        <div class="fc-more-ops-body">
          <form id="fc-thresholds-form" class="fc-well-row" style="gap:10px;">
            <div class="fc-row-between">
              <strong style="font-size:13px;">${escapeHtml(t(this.locale, "guard_thresholds_title"))}</strong>
              <label class="fc-member-check">
                <input id="fc-quiet-enabled" type="checkbox" ${p.quietHours?.enabled ? "checked" : ""} />
                <span>${escapeHtml(t(this.locale, "guard_quiet_enabled_label"))}</span>
              </label>
            </div>
            <div class="fc-form-grid">
              <div class="fc-field">
                <label class="fc-label" for="fc-preflight-pct">${escapeHtml(t(this.locale, "guard_preflight_pct_label"))}</label>
                <input id="fc-preflight-pct" type="number" min="0" max="50" step="1" class="fc-input fc-input-sm fc-mono" value="${preflightPct}" />
              </div>
              <div class="fc-field">
                <label class="fc-label" for="fc-quiet-cap">${escapeHtml(t(this.locale, "guard_quiet_cap_label"))}</label>
                <input id="fc-quiet-cap" type="number" min="10" max="100" step="5" class="fc-input fc-input-sm fc-mono" value="${Math.round((p.quietHours?.maxUtilizationPpm ?? 600_000) / 10_000)}" />
              </div>
              <div class="fc-field">
                <label class="fc-label" for="fc-quiet-start">${escapeHtml(t(this.locale, "guard_quiet_start_label"))}</label>
                <input id="fc-quiet-start" type="number" min="0" max="23" step="1" class="fc-input fc-input-sm fc-mono" value="${p.quietHours?.startHour ?? 23}" />
              </div>
              <div class="fc-field">
                <label class="fc-label" for="fc-quiet-end">${escapeHtml(t(this.locale, "guard_quiet_end_label"))}</label>
                <input id="fc-quiet-end" type="number" min="0" max="23" step="1" class="fc-input fc-input-sm fc-mono" value="${p.quietHours?.endHour ?? 7}" />
              </div>
            </div>
            <div class="fc-row-actions" style="justify-content:flex-end;">
              <button type="submit" class="fc-btn fc-btn-sm fc-btn-primary">${escapeHtml(t(this.locale, "btn_save_thresholds"))}</button>
            </div>
          </form>

          <form id="fc-lifecycle-form" class="fc-well-row" style="gap:10px;">
            <div class="fc-row-between">
              <strong style="font-size:13px;">${escapeHtml(t(this.locale, "covenant_card_title"))}</strong>
              <span class="fc-badge fc-badge-accent">Overages: ${escapeHtml(this.view.covenant.suggestedOverageSetting)}</span>
            </div>
            <div class="fc-grid-3">
              <div class="fc-field">
                <label class="fc-label" for="fc-join-date">${escapeHtml(t(this.locale, "covenant_join_date_label"))}</label>
                <input id="fc-join-date" type="date" class="fc-input fc-input-sm fc-mono" value="${escapeHtml(this.view.lifecyclePrefs.joinDateIso ?? "")}" />
              </div>
              <div class="fc-field">
                <label class="fc-label" for="fc-paid-through">${escapeHtml(t(this.locale, "covenant_paid_through_label"))}</label>
                <input id="fc-paid-through" type="date" class="fc-input fc-input-sm fc-mono" value="${escapeHtml(this.view.lifecyclePrefs.paidThroughIso ?? "")}" />
              </div>
              <div class="fc-field">
                <label class="fc-label" for="fc-cost-share">${escapeHtml(t(this.locale, "covenant_cost_share_label"))} (${escapeHtml(this.view.lifecyclePrefs.currency || "CNY")})</label>
                <input id="fc-cost-share" type="number" min="0" step="0.5" class="fc-input fc-input-sm fc-mono" value="${this.view.lifecyclePrefs.costShareAmount ?? ""}" placeholder="35" />
              </div>
            </div>
            <div class="fc-row-between">
              <div class="fc-row-actions">
                ${
                  lifecycleStatus.cooldownMsg
                    ? `<span class="fc-badge fc-badge-info">${escapeHtml(lifecycleStatus.cooldownMsg)}</span>`
                    : ""
                }
                ${
                  lifecycleStatus.renewalMsg
                    ? `<span class="fc-badge ${lifecycleStatus.renewalKind === "danger" ? "fc-badge-danger" : lifecycleStatus.renewalKind === "warning" ? "fc-badge-warning" : "fc-badge-success"}">${escapeHtml(lifecycleStatus.renewalMsg)}</span>`
                    : ""
                }
                ${
                  !lifecycleStatus.cooldownMsg && !lifecycleStatus.renewalMsg
                    ? `<span class="fc-meta-note">${escapeHtml(t(this.locale, "covenant_empty_dates"))}</span>`
                    : ""
                }
              </div>
              <button type="submit" class="fc-btn fc-btn-sm">${escapeHtml(t(this.locale, "btn_save_lifecycle"))}</button>
            </div>
          </form>

          <div class="fc-well-row">
            <div class="fc-row-between">
              <div class="fc-card-titles">
                <strong style="font-size:13px;">${escapeHtml(t(this.locale, "notify_card_title"))}</strong>
                <span class="fc-meta-note">${escapeHtml(t(this.locale, "notify_card_desc"))}</span>
              </div>
              <div class="fc-row-actions">
                <span class="fc-badge fc-badge-info">${escapeHtml(t(this.locale, "notify_webhook_badge"))}</span>
                <span class="fc-badge fc-badge-accent">${escapeHtml(t(this.locale, "notify_telegram_badge"))}</span>
              </div>
            </div>
          </div>

          <div class="fc-grid-2">
            <div class="fc-well-row" style="gap:8px;">
              <div class="fc-row-between">
                <strong style="font-size:13px;">${escapeHtml(t(this.locale, "doctor_card_title"))}</strong>
                <div class="fc-row-actions">
                  <button type="button" class="fc-btn fc-btn-sm fc-btn-primary" data-action="run-health-doctor" ${this.busyAction === "ui_health_doctor" ? "disabled" : ""}>
                    ${fcIcon("activity", 12)}${escapeHtml(t(this.locale, "btn_run_doctor"))}
                  </button>
                  ${
                    doctor?.redactedDiagnosticsJson
                      ? `<button type="button" class="fc-btn fc-btn-sm" data-action="copy-diag-json">${fcIcon("copy", 12)}${escapeHtml(t(this.locale, "btn_copy_diag_json"))}</button>`
                      : ""
                  }
                </div>
              </div>
              <div class="fc-row-actions">
                <span class="fc-badge ${sidecarHud?.sidecarAlive ? "fc-badge-success" : "fc-badge-neutral"}">
                  <span class="fc-dot"></span>
                  ${escapeHtml(sidecarHud?.sidecarAlive ? t(this.locale, "doctor_sidecar_alive") : t(this.locale, "doctor_sidecar_offline"))}
                </span>
                <span class="fc-badge ${sidecarHud?.hudAttached ? "fc-badge-info" : "fc-badge-neutral"}">
                  ${escapeHtml(sidecarHud?.hudAttached ? t(this.locale, "doctor_hud_attached", { n: sidecarHud.activeTargets }) : t(this.locale, "doctor_hud_detached"))}
                </span>
              </div>
              ${
                doctor
                  ? `<div class="fc-switch-list">
                       ${doctor.checks
                         .map((chk) => {
                           const cls =
                             chk.status === "ok"
                               ? "fc-badge-success"
                               : chk.status === "warning"
                                 ? "fc-badge-warning"
                                 : "fc-badge-danger";
                           return `
                             <div class="fc-check-item">
                               <div style="min-width:0;">
                                 <div class="fc-check-title">${escapeHtml(chk.summary)}</div>
                                 <div class="fc-check-detail">${escapeHtml(chk.detail)}</div>
                               </div>
                               <span class="fc-badge ${cls} fc-mono">${escapeHtml(chk.status.toUpperCase())}</span>
                             </div>
                           `;
                         })
                         .join("")}
                     </div>`
                  : `<span class="fc-meta-note">${escapeHtml(t(this.locale, "doctor_empty_hint"))}</span>`
              }
            </div>

            <div class="fc-well-row" style="gap:8px;">
              <div class="fc-row-between">
                <strong style="font-size:13px;">${escapeHtml(t(this.locale, "cleanup_card_title"))}</strong>
                <div class="fc-row-actions">
                  <button type="button" class="fc-btn fc-btn-sm" data-action="scan-disk-cleanup" ${this.busyAction === "ui_disk_cleanup_scan" ? "disabled" : ""}>
                    ${fcIcon("refresh", 12)}${escapeHtml(t(this.locale, "btn_scan_disk"))}
                  </button>
                  <button type="button" class="fc-btn fc-btn-sm fc-btn-primary" data-action="archive-stale-convs" ${!disk || disk.staleCount === 0 || this.busyAction === "ui_archive_old_conversations" ? "disabled" : ""}>
                    ${fcIcon("archive", 12)}${escapeHtml(t(this.locale, "btn_archive_stale"))}
                  </button>
                </div>
              </div>
              ${
                disk
                  ? `<div class="fc-grid-2">
                       <div class="fc-stat-cell">
                         <span class="fc-stat-label">${escapeHtml(t(this.locale, "cleanup_total_label"))}</span>
                         <span class="fc-stat-val fc-mono">${escapeHtml(formatBytesHuman(disk.totalBytes))}</span>
                       </div>
                       <div class="fc-stat-cell">
                         <span class="fc-stat-label">${escapeHtml(t(this.locale, "cleanup_stale_label"))}</span>
                         <span class="fc-stat-val fc-mono">${disk.staleCount} (${escapeHtml(formatBytesHuman(disk.staleTotalBytes))})</span>
                       </div>
                     </div>
                     <span class="fc-badge ${disk.exceedsThreshold ? "fc-badge-warning" : "fc-badge-success"}">
                       ${escapeHtml(disk.exceedsThreshold ? t(this.locale, "cleanup_over_limit_badge") : t(this.locale, "cleanup_ok_badge"))}
                     </span>`
                  : `<span class="fc-meta-note">${escapeHtml(t(this.locale, "cleanup_empty_hint"))}</span>`
              }
            </div>
          </div>

          <div class="fc-well-row" style="gap:8px;">
            <div class="fc-row-between">
              <div class="fc-card-titles">
                <strong style="font-size:13px;">${escapeHtml(t(this.locale, "audit_card_title"))}</strong>
                <span class="fc-meta-note">${escapeHtml(t(this.locale, "audit_card_desc", { bytes: audit.totalBytes }))}</span>
              </div>
              <div class="fc-row-actions">
                <button
                  type="button"
                  class="fc-btn fc-btn-sm"
                  data-action="dry-run-pulse"
                  ${this.busyAction === "ui_dry_run_pulse" ? "disabled" : ""}
                >
                  ${escapeHtml(t(this.locale, "btn_dry_run"))}
                </button>
                ${
                  this.view.auditFileUri && this.connected
                    ? `<button type="button" class="fc-btn fc-btn-sm fc-btn-ghost" data-action="open-audit-pane">${fcIcon("external", 12)}${escapeHtml(t(this.locale, "btn_open_audit_pane"))}</button>`
                    : ""
                }
                ${
                  audit.recentEntries.length > 0
                    ? `<button type="button" class="fc-btn fc-btn-sm fc-btn-ghost" data-action="copy-audit-json">${fcIcon("copy", 12)}${escapeHtml(t(this.locale, "btn_copy_audit_json"))}</button>`
                    : ""
                }
                <button
                  type="button"
                  class="fc-btn fc-btn-sm"
                  data-action="refresh-audit"
                  ${this.busyAction === "ui_audit_log" ? "disabled" : ""}
                >
                  ${fcIcon("refresh", 12)}${escapeHtml(t(this.locale, "btn_reload_audit"))}
                </button>
              </div>
            </div>

            ${
              dryRun
                ? `<div class="fc-window-block">
                     <div class="fc-row-between">
                       <span class="fc-meta-note fc-mono">${escapeHtml(
                         t(this.locale, "dry_run_title", {
                           path: dryRun.endpointPath,
                           bytes: dryRun.byteLength,
                         }),
                       )}</span>
                       <span class="fc-badge fc-badge-info">${escapeHtml(t(this.locale, "dry_run_badge"))}</span>
                     </div>
                     <pre class="fc-code-box">${escapeHtml(JSON.stringify(dryRun.envelope, null, 2))}</pre>
                   </div>`
                : ""
            }

            ${
              audit.recentEntries.length === 0
                ? `<span class="fc-meta-note">${escapeHtml(t(this.locale, "audit_empty_hint"))}</span>`
                : `<div class="fc-switch-list">
                    ${audit.recentEntries
                      .map((entry) => {
                        const localTs = formatLocalDateTime(entry.timestampMs);
                        const utcIso = new Date(entry.timestampMs).toISOString();
                        const isHttpOk =
                          typeof entry.statusCode === "number" &&
                          entry.statusCode >= 200 &&
                          entry.statusCode < 300;
                        const badgeCls = entry.dryRun
                          ? "fc-badge-info"
                          : isHttpOk
                            ? "fc-badge-success"
                            : "fc-badge-danger";
                        const statusLabel = entry.dryRun
                          ? t(this.locale, "audit_tag_dry_run")
                          : `HTTP ${entry.statusCode ?? "ERR"}`;
                        return `
                          <details class="fc-audit-item">
                            <summary class="fc-audit-summary">
                              <span><code>${escapeHtml(entry.method)} ${escapeHtml(entry.endpointPath)}</code> ${entry.byteLength} B</span>
                              <span class="fc-badge ${badgeCls} fc-mono" title="${escapeHtml(utcIso)}">
                                ${escapeHtml(statusLabel)} · ${escapeHtml(localTs)}
                              </span>
                            </summary>
                            <pre class="fc-code-box" style="margin-top:8px;">${escapeHtml(JSON.stringify(entry.payload, null, 2))}</pre>
                          </details>
                        `;
                      })
                      .join("")}
                  </div>`
            }
          </div>

          <div class="fc-well-row" style="border-color:var(--danger-border);gap:8px;">
            <div class="fc-row-between">
              <div class="fc-card-titles">
                <strong style="font-size:13px;color:var(--danger-ink);">${escapeHtml(t(this.locale, "erase_card_title"))}</strong>
                <span class="fc-meta-note">${escapeHtml(t(this.locale, "erase_card_desc"))}</span>
              </div>
              ${
                !this.selfEraseArmed
                  ? `<button type="button" class="fc-btn fc-btn-sm fc-btn-danger" data-action="arm-self-erase">${escapeHtml(t(this.locale, "btn_arm_erase"))}</button>`
                  : `<div class="fc-row-actions">
                       <button
                         type="button"
                         class="fc-btn fc-btn-sm fc-btn-danger"
                         data-action="confirm-self-erase"
                         ${this.busyAction === "ui_self_erase" ? "disabled" : ""}
                       >
                         ${escapeHtml(t(this.locale, "btn_confirm_erase"))}
                       </button>
                       <button type="button" class="fc-btn fc-btn-sm" data-action="arm-self-erase">${escapeHtml(t(this.locale, "btn_cancel"))}</button>
                     </div>`
              }
            </div>
            ${
              this.selfEraseRetainedForRetry
                ? `<div class="fc-banner fc-banner-warning">
                     <div class="fc-banner-body">${escapeHtml(t(this.locale, "erase_retry_warning"))}</div>
                     <div class="fc-row-actions">
                       <button type="button" class="fc-btn fc-btn-danger fc-btn-sm" data-action="force-local-erase">${escapeHtml(t(this.locale, "btn_force_local_erase"))}</button>
                     </div>
                   </div>`
                : ""
            }
          </div>
        </div>
      </details>
    `;
  }

  public render(preserveFormDrafts = true): void {
    // Defer background re-renders during CJK IME composition so composing text is never destroyed (`P1-U5`)
    if (this.isComposing) {
      this.deferredRenderPending = {
        preserveFormDrafts:
          (this.deferredRenderPending?.preserveFormDrafts ?? true) && preserveFormDrafts,
      };
      return;
    }

    const expanded = preserveFormDrafts
      ? Array.from(this.rootEl.querySelectorAll<HTMLDetailsElement>("details[open][id]"), el => el.id) : [];
    const drafts = preserveFormDrafts ? this.captureFormDrafts() : null;
    const savedFocusScroll = preserveFormDrafts ? this.captureFocusAndScroll() : null;
    const sampleTime = this.view.snapshot.quotaUpdatedAtMs;
    const updatedClock = (sampleTime ? formatClockHm(sampleTime) : "—") +
      (this.view.snapshot.quotaSource === "cli" ? " · CLI" : "") +
      (this.view.snapshot.quotaError || (sampleTime && Date.now() - sampleTime > 900000) ? (this.locale === "zh-CN" ? " · 待刷新" : " · stale") : "");
    const pendingVoteCount = this.getVisibleGrants().filter(
      (g) => g.status === "pending",
    ).length;
    const unreadChatCount = this.view.snapshot.unreadChatCount ?? 0;
    const chatTabCount = pendingVoteCount + unreadChatCount;
    const violationCount =
      (this.loadedRoster?.recentViolations ?? this.view.recentViolations ?? []).length;
    const unmonitoredSev =
      this.loadedRoster?.unmonitoredAnalysis?.analysisSeverity ??
      this.view.unmonitoredAnalysis?.analysisSeverity ??
      "ok";
    const familyAlertCount =
      violationCount > 0
        ? violationCount
        : unmonitoredSev === "warn_unattributed" ||
            unmonitoredSev === "critical_unattributed" ||
            unmonitoredSev === "critical_violation"
          ? 1
          : 0;
    const integrityAlertCount =
      this.view.localIntegrity?.status === "mismatch" ||
      this.view.localIntegrity?.status === "state_tampered" ||
      Boolean(this.view.localIntegrity?.stateTamperDetected)
        ? 1
        : 0;

    const isBlurOn = Boolean(this.view.policy.privacyBlurEnabled);
    const themeOverride = this.view.policy.themeOverride ?? "auto";
    const themeLabel =
      themeOverride === "dark"
        ? t(this.locale, "theme_dark")
        : themeOverride === "light"
          ? t(this.locale, "theme_light")
          : t(this.locale, "theme_auto");

    const disconnectedHtml =
      !this.connected && !this.isStandalone
        ? `
          <div class="fc-banner fc-banner-warning" role="alert">
            <div class="fc-banner-top">
              <span class="fc-banner-title">${fcIcon("alert", 15)}${escapeHtml(t(this.locale, "disconnected_banner_title"))}</span>
              <button type="button" class="fc-btn fc-btn-sm fc-btn-primary" data-action="retry-connect">${escapeHtml(t(this.locale, "btn_retry_connect"))}</button>
            </div>
            <div class="fc-banner-body">${escapeHtml(t(this.locale, "disconnected_banner_body"))}</div>
          </div>
        `
        : "";

    const syncHealth = this.view.snapshot.syncHealth;
    const upgradeBannerHtml = syncHealth?.upgradeRequired
      ? `
          <div class="fc-banner fc-banner-warning" role="alert">
            <div class="fc-banner-top">
              <span class="fc-banner-title">${fcIcon("alert", 14)}${escapeHtml(t(this.locale, "upgrade_required_title"))}</span>
              <span class="fc-badge fc-badge-warning fc-mono">&gt;= v${escapeHtml(syncHealth.minClientVersion ?? "latest")}</span>
            </div>
            <div class="fc-banner-body">${escapeHtml(
              t(this.locale, "upgrade_required_body", {
                minVer: syncHealth.minClientVersion ?? "latest",
                curVer: this.view.appVersion || APP_VERSION,
              }),
            )}</div>
          </div>
        `
      : "";

    const authRevokedBannerHtml = syncHealth?.authRevoked
      ? `
          <div class="fc-banner fc-banner-danger" role="alert">
            <div class="fc-banner-top">
              <span class="fc-banner-title">${fcIcon("alert", 14)}${escapeHtml(t(this.locale, "auth_revoked_title"))}</span>
              <button type="button" class="fc-btn fc-btn-sm fc-btn-primary" data-action="go-to-enroll">${escapeHtml(t(this.locale, "btn_go_to_enroll"))}</button>
            </div>
            <div class="fc-banner-body">${escapeHtml(t(this.locale, "auth_revoked_body"))}</div>
          </div>
        `
      : "";

    const syncErrorHtml = this.view.syncErrorLocalized
      ? `
          <div class="fc-banner fc-banner-warning" role="status">
            <div class="fc-banner-top">
              <span class="fc-banner-title">${fcIcon("alert", 14)}${escapeHtml(t(this.locale, "sync_error_title"))}: ${escapeHtml(this.view.syncErrorLocalized.title)}</span>
              <span class="fc-badge fc-badge-warning fc-mono">${escapeHtml(this.view.syncErrorLocalized.code)}</span>
            </div>
            <div class="fc-banner-body">${escapeHtml(this.view.syncErrorLocalized.detail)} ${escapeHtml(this.view.syncErrorLocalized.recoveryHint)}</div>
          </div>
        `
      : "";

    const toastHtml = this.statusToast
      ? `
        <div class="fc-banner fc-banner-${this.statusToast.kind}" role="status">
          <div class="fc-banner-top">
            <span class="fc-banner-title">${escapeHtml(this.statusToast.text)}</span>
            <button type="button" class="fc-btn fc-btn-sm fc-btn-ghost" data-action="dismiss-toast">${escapeHtml(t(this.locale, "btn_dismiss"))}</button>
          </div>
        </div>
      `
      : "";

    const copyFallbackHtml = this.copyFallbackText
      ? `
        <div class="fc-banner fc-banner-info" role="region">
          <div class="fc-banner-top">
            <span class="fc-banner-title">${fcIcon("copy", 14)}${escapeHtml(t(this.locale, "toast_copy_failed"))}</span>
            <button type="button" class="fc-btn fc-btn-sm fc-btn-ghost" data-action="dismiss-copy-fallback">${escapeHtml(t(this.locale, "btn_dismiss"))}</button>
          </div>
          <textarea class="fc-copy-fallback-box" readonly>${escapeHtml(this.copyFallbackText)}</textarea>
        </div>
      `
      : "";

    let bodyHtml = "";
    switch (this.activeTab) {
      case "quota":
        bodyHtml = this.renderTabQuota();
        break;
      case "family":
        bodyHtml = this.renderTabFamily();
        break;
      case "switch":
        bodyHtml = this.renderTabSwitch();
        break;
      case "chat":
        bodyHtml = this.renderTabChat();
        break;
      case "privacy":
        bodyHtml = this.renderTabPrivacy();
        break;
    }

    const tabs: Array<{
      id: VisibleTabId;
      longKey: Parameters<typeof t>[1];
      shortKey: Parameters<typeof t>[1];
      count?: number;
      countInfo?: boolean;
    }> = [
      { id: "quota", longKey: "tab_quota_long", shortKey: "tab_quota_short" },
      {
        id: "family",
        longKey: "tab_family_long",
        shortKey: "tab_family_short",
        count: familyAlertCount,
      },
      { id: "switch", longKey: "tab_switch_long", shortKey: "tab_switch_short" },
      {
        id: "chat",
        longKey: "tab_chat_long",
        shortKey: "tab_chat_short",
        count: chatTabCount,
        countInfo: pendingVoteCount === 0,
      },
      {
        id: "privacy",
        longKey: "tab_privacy_long",
        shortKey: "tab_privacy_short",
        count: integrityAlertCount,
      },
    ];

    const cover = this.activeTab === "quota"
      ? '<div class="fc-atlas"><div class="th-scene"><div class="th-surf"></div></div><div id="fc-astrolabe"></div></div>'
      : `<div class="fc-gallery fc-gallery-${this.activeTab}">${escapeHtml(t(this.locale, tabs.find(tab => tab.id === this.activeTab)!.longKey))}</div>`;
    this.rootEl.innerHTML = `
      <div class="fc-viewport${isBlurOn ? " fc-privacy-blur" : ""}">
        <div class="fc-shell">
          <header class="fc-header">
            <div class="fc-brand">
              <svg class="fc-emblem" fill="none" aria-hidden="true"></svg>
              <div class="fc-brand-titles">
                <div class="fc-title-row">
                  <h1 class="fc-title">${escapeHtml(t(this.locale, "app_title"))}</h1>
                  <button type="button" class="fc-ver-pill" data-action="check-update" title="${this.locale === "en" ? "Check for updates" : "检查更新"}" ${!this.connected ? "disabled" : ""}>v${escapeHtml(this.view.appVersion || APP_VERSION)} · ${this.locale === "en" ? "Check" : "检查更新"}</button>
                </div>
                <span class="fc-subtitle">
                  <span>${escapeHtml(t(this.locale, "updated_prefix"))} ${escapeHtml(updatedClock)}</span>
                  ${this.view.snapshot.lsVersion ? `<span>LS v${escapeHtml(this.view.snapshot.lsVersion)}</span>` : ""}
                  ${this.resolveActiveAccountBadge()}
                </span>
              </div>
            </div>

            <div class="fc-header-actions">
              ${this.renderModeBadge()}
              <button
                type="button"
                class="fc-btn fc-btn-sm ${isBlurOn ? "fc-btn-primary" : "fc-btn-ghost"}"
                data-action="toggle-privacy-blur"
                aria-pressed="${isBlurOn ? "true" : "false"}"
                title="${escapeHtml(t(this.locale, "btn_privacy_blur_title"))}"
              >
                ${fcIcon(isBlurOn ? "eyeOff" : "eye", 13)}
                <span>${escapeHtml(isBlurOn ? t(this.locale, "btn_privacy_blur_on") : t(this.locale, "btn_privacy_blur_off"))}</span>
              </button>
              <button
                type="button"
                class="fc-btn fc-btn-sm fc-btn-ghost"
                data-action="cycle-theme"
                title="${escapeHtml(t(this.locale, "theme_toggle_title"))}"
              >
                ${fcIcon(themeOverride === "light" ? "sun" : "moon", 13)}
                <span>${escapeHtml(themeLabel)}</span>
              </button>
              <button type="button" class="fc-btn fc-btn-sm fc-btn-ghost" data-action="user-guide">
                ${fcIcon("external", 13)}${this.locale === "en" ? "User guide" : "使用教程"}
              </button>
              ${this.renderLanguageTogglePill()}
              <button
                type="button"
                class="fc-btn fc-btn-sm"
                data-action="refresh"
                ${this.busyAction === "ui_refresh" ? "disabled" : ""}
                title="${escapeHtml(t(this.locale, "btn_refresh_title"))}"
                aria-label="${escapeHtml(t(this.locale, "btn_refresh"))}"
              >
                ${fcIcon("refresh", 14)}
                <span class="fc-btn-refresh-text">${escapeHtml(
                  this.busyAction === "ui_refresh"
                    ? t(this.locale, "btn_refreshing")
                    : t(this.locale, "btn_refresh"),
                )}</span>
              </button>
            </div>
          </header>

          <nav class="fc-tabs" role="tablist" aria-label="Family Control Sections">
            ${tabs
              .map(
                (tab) => `
                <button
                  type="button"
                  role="tab"
                  class="fc-tab-btn"
                  aria-selected="${this.activeTab === tab.id ? "true" : "false"}"
                  data-action="switch-tab"
                  data-tab="${tab.id}"
                >
                  <span class="fc-tab-label-long">${escapeHtml(t(this.locale, tab.longKey))}</span>
                  <span class="fc-tab-label-short">${escapeHtml(t(this.locale, tab.shortKey))}</span>
                  ${tab.count && tab.count > 0 ? `<span class="fc-count-chip${tab.countInfo ? " fc-count-chip-info" : ""}">${tab.count}</span>` : ""}
                </button>
              `,
              )
              .join("")}
          </nav>

          <main class="fc-main">
            ${disconnectedHtml}
            ${this.updateNotice()}
            ${upgradeBannerHtml}
            ${authRevokedBannerHtml}
            ${syncErrorHtml}
            ${toastHtml}
            ${copyFallbackHtml}
            ${cover}
            ${bodyHtml}
          </main>
        </div>
      </div>
    `;
    for (const id of expanded) {
      const details = document.getElementById(id);
      if (details instanceof HTMLDetailsElement) details.open = true;
    }

    const emblem = this.rootEl.querySelector(".fc-emblem");
    if (emblem) crest(emblem);
    const artHost = this.rootEl.querySelector<HTMLElement>(".fc-gallery, .th-surf");
    if (artHost) {
      const cached = this.artwork.get(this.activeTab);
      if (cached) artHost.appendChild(cached);
      else {
        if (this.activeTab === "quota") drawSurf(artHost, true);
        else drawCover(artHost, this.activeTab, true);
        const print = artHost.querySelector(".th-print");
        if (print) this.artwork.set(this.activeTab, print);
      }
    }
    const meter = this.rootEl.querySelector<HTMLElement>("#fc-astrolabe");
    if (meter) {
      mountTide(meter, {
        locale: this.locale,
        selected: this.tideSelected,
        onPick: (index) => { this.tideSelected = index; },
        samples: windows.map(id => {
          const bucket = this.findBucket(id);
          return { ppm: bucket?.remainingPpm, reset: bucket?.resetAtMs };
        }),
      });
    }
    if (drafts) {
      this.restoreFormDrafts(drafts);
    }
    if (savedFocusScroll) {
      this.restoreFocusAndScroll(savedFocusScroll);
    }
  }
}

function boot(): void {
  const root = document.getElementById("app");
  if (!root) return;
  const controller = new FamilyControlUiController(root);
  void controller.init();
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", boot, { once: true });
} else {
  boot();
}
