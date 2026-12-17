import type { webcrypto } from "node:crypto";
import type { z } from "zod";
import {
  encryptE2eeBlob,
  signCanonicalRequest,
} from "./crypto-e2ee.ts";
import {
  auditedFetch,
  ProxyAuthenticationError,
  recordOutboundAudit,
  validateOutboundTargetUrl,
  type AuditedFetchResult,
} from "./outbound-auditor.ts";
import {
  ActiveLeaseSchema,
  AgentChatMessageCreateSchema,
  AgentChatRoomCreateSchema,
  AgentGrantVoteRequestSchema,
  AgentGrantWithdrawRequestSchema,
  AgentIdentityProbeRequestSchema,
  AgentIdentityProbeResponseSchema,
  AgentRosterResponseSchema,
  AgentSlotQueueActionRequestSchema,
  AgentViolationReportRequestSchema,
  AgentViolationReportResponseSchema,
  AgentWebHandoffRequestSchema,
  DeviceEnrollRequestSchema,
  MemberBucketBudgetViewSchema,
  PendingGrantSummarySchema,
  PolicyViolationAlertSchema,
  PrivacyPolicyViolationError,
  QuotaOverrideRequestOutboundSchema,
  ReconciliationBucketStatusSchema,
  sanitizeViolationDetailCode,
  SlotQueueItemSchema,
  SyncPulseRequestSchema,
  SyncPulseResponseSchema,
  type AccountRuntimeMode,
  type ActiveLease,
  type AgentChatMessageCreate,
  type AgentChatRoomCreate,
  type AgentGrantVoteRequest,
  type AgentGrantWithdrawRequest,
  type AgentIdentityProbeRequest,
  type AgentIdentityProbeResponse,
  type AgentRosterResponse,
  type AgentSlotQueueActionRequest,
  type AgentViolationReportRequest,
  type AgentViolationReportResponse,
  type AgentWebHandoffRequest,
  type CalibrationSample,
  type ClientIntegrityPayload,
  type DeviceEnrollRequest,
  type LeaseAction,
  type LocalQuotaBucketState,
  type MemberBucketBudgetView,
  type OwnerSealedModelItem,
  type PendingGrantSummary,
  type PolicyViolationAlert,
  type PolicyViolationKind,
  type PromptCreditsSample,
  type QuotaOverrideRequestOutbound,
  type ReconciliationBucketStatus,
  type SessionWatermarkItem,
  type SlotQueueItem,
  type SyncPulseRequest,
  type SyncPulseResponse,
  type WorkloadKind,
} from "./schemas.ts";
import type {
  LocalStateDatabase,
  QueuedOutboundEventRow,
} from "./transcript-scanner.ts";

export const SYNC_PULSE_TARGET_MAX_BYTES = 52_000; // Safe headroom under 64 KiB hard cap (`B-14a`)
const MAX_CLOCK_OFFSET_MS = 86_400_000; // ±24h bounded clock offset clamp (`B-25`)
const MAX_PULSE_DRAIN_CHUNKS = 10;

export interface SyncTransportContext {
  /** Rechecked for every signed request, chunk, retry and socket connection. */
  readonly isCurrent?: () => boolean;
  readonly hubApiBaseUrl: string;
  readonly familyId: string;
  readonly deviceId: string;
  readonly ed25519PrivateKey: webcrypto.CryptoKey;
  readonly kE2ee?: webcrypto.CryptoKey | null;
  readonly auditFilePath?: string;
  readonly allowLocalhostHttp?: boolean;
  readonly officeTestOrigin?: string;
  readonly fetchImpl?: typeof globalThis.fetch;
  readonly timeoutMs?: number;
  readonly clockOffsetMs?: number;
  readonly onClockOffsetUpdated?: (nextOffsetMs: number) => void;
  readonly onReleaseHint?: (version: string) => void;
  readonly proxyUrl?: string | null;
  readonly detectSystemProxy?: boolean;
  readonly maxTransientRetries?: number;
}

export class SyncHttpError extends Error {
  public readonly statusCode: number;
  public readonly errorCode: string;
  public readonly minClientVersion: string | null;
  public readonly permanentAuthRevoked: boolean;

  constructor(
    message: string,
    statusCode: number,
    errorCode: string,
    opts?: {
      minClientVersion?: string | null;
      permanentAuthRevoked?: boolean;
    },
  ) {
    super(message);
    this.name = "SyncHttpError";
    this.statusCode = statusCode;
    this.errorCode = errorCode;
    this.minClientVersion = opts?.minClientVersion ?? null;
    this.permanentAuthRevoked =
      opts?.permanentAuthRevoked ??
      ((statusCode === 401 || statusCode === 403) && errorCode !== "clock_skew");
  }
}

function clampClockOffsetMs(offsetMs: number): number {
  if (!Number.isFinite(offsetMs)) return 0;
  return Math.max(
    -MAX_CLOCK_OFFSET_MS,
    Math.min(MAX_CLOCK_OFFSET_MS, Math.round(offsetMs)),
  );
}

function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function tryParseErrorPayload(
  response: Response,
): Promise<{
  error?: string;
  serverTimeMs?: number;
  minClientVersion?: string;
} | null> {
  try {
    const text = await response.clone().text();
    if (!text) return null;
    const parsed = JSON.parse(text) as {
      error?: unknown;
      serverTimeMs?: unknown;
      minClientVersion?: unknown;
    };
    return {
      error: typeof parsed.error === "string" ? parsed.error : undefined,
      serverTimeMs:
        typeof parsed.serverTimeMs === "number" &&
        Number.isFinite(parsed.serverTimeMs)
          ? parsed.serverTimeMs
          : undefined,
      minClientVersion:
        typeof parsed.minClientVersion === "string" &&
        parsed.minClientVersion.trim().length > 0
          ? parsed.minClientVersion.trim()
          : undefined,
    };
  } catch {
    return null;
  }
}

/**
 * Unified Ed25519-signed transport wrapper handling:
 * 1) `401 clock_skew` auto-calibration (`B-25`): parses `serverTimeMs`, persists bounded `clockOffsetMs`, re-signs with fresh nonce, retries once;
 * 2) 1–2 transient network / 502-504 retries with short backoff (fresh nonce per retry, `B-30`);
 * 3) External proxy forwarding while keeping loopback direct (`B-30`).
 */
async function signedAuditedFetch<TPayload = undefined>(params: {
  ctx: SyncTransportContext;
  method: "GET" | "POST" | "PUT" | "DELETE";
  apiPath: string;
  payload?: TPayload;
  schema?: z.ZodType<TPayload>;
  dryRun?: boolean;
  nowMs?: number;
  timeoutMs?: number;
}): Promise<AuditedFetchResult & { effectiveClockOffsetMs: number }> {
  const { fullUrl, pathAndQuery } = buildApiUrl(
    params.ctx.hubApiBaseUrl,
    params.apiPath,
  );
  const rawBody =
    params.payload !== undefined ? JSON.stringify(params.payload) : null;
  const maxRetries = Math.max(
    0,
    Math.min(2, params.ctx.maxTransientRetries ?? 1),
  );
  let clockOffsetMs = clampClockOffsetMs(params.ctx.clockOffsetMs ?? 0);
  let clockSkewRetried = false;

  for (let attempt = 0; attempt <= maxRetries + 1; attempt++) {
    const baseNow = params.nowMs !== undefined && attempt === 0 ? params.nowMs : Date.now();
    const signedTs = baseNow + clockOffsetMs;
    const signed = await signCanonicalRequest({
      privateKey: params.ctx.ed25519PrivateKey,
      deviceId: params.ctx.deviceId,
      method: params.method,
      pathAndQuery,
      rawBody,
      timestampMs: signedTs,
    });

    try {
      if (params.ctx.isCurrent && !params.ctx.isCurrent()) throw new Error("identity_changed");
      const fetchRes = await auditedFetch({
        url: fullUrl,
        method: params.method,
        payload: params.payload,
        schema: params.schema,
        headers: { ...signed.headers },
        dryRun: params.dryRun,
        auditFilePath: params.ctx.auditFilePath,
        allowLocalhostHttp: params.ctx.allowLocalhostHttp,
        officeTestOrigin: params.ctx.officeTestOrigin,
        fetchImpl: params.ctx.fetchImpl,
        timeoutMs: params.timeoutMs ?? params.ctx.timeoutMs ?? 8_000,
        proxyUrl: params.ctx.proxyUrl,
        detectSystemProxy: params.ctx.detectSystemProxy,
      });

      if (params.ctx.isCurrent && !params.ctx.isCurrent()) throw new Error("identity_changed");
      if (params.dryRun || !fetchRes.response) {
        return { ...fetchRes, effectiveClockOffsetMs: clockOffsetMs };
      }

      if (fetchRes.response.ok && params.ctx.onReleaseHint) {
        const version = fetchRes.response.headers?.get?.("x-agy-release");
        if (version && /^\d{1,7}\.\d{1,7}\.\d{1,7}$/.test(version)) {
          try { params.ctx.onReleaseHint(version); } catch { /* Updates never block sync. */ }
        }
      }

      // `B-25`: Catch 401 `clock_skew`, persist bounded offset, re-sign with fresh nonce, retry ONCE!
      if (fetchRes.response.status === 401 && !clockSkewRetried) {
        const errBody = await tryParseErrorPayload(fetchRes.response);
        if (
          errBody?.error === "clock_skew" &&
          typeof errBody.serverTimeMs === "number"
        ) {
          clockSkewRetried = true;
          const nextOffset = clampClockOffsetMs(
            errBody.serverTimeMs - Date.now(),
          );
          clockOffsetMs = nextOffset;
          try {
            params.ctx.onClockOffsetUpdated?.(nextOffset);
          } catch {
            // Non-fatal persistence callback error
          }
          continue;
        }
      }

      // `B-30`: Transient 502/503/504 retry with short backoff
      const status = fetchRes.response.status;
      if (
        (status === 502 || status === 503 || status === 504) &&
        attempt < maxRetries
      ) {
        await sleepMs(200 * (attempt + 1));
        continue;
      }

      return { ...fetchRes, effectiveClockOffsetMs: clockOffsetMs };
    } catch (err) {
      // Never retry privacy violations or payload cap errors
      if (err instanceof ProxyAuthenticationError || err instanceof PrivacyPolicyViolationError || err instanceof RangeError) {
        throw err;
      }
      if (attempt < maxRetries) {
        await sleepMs(200 * (attempt + 1));
        continue;
      }
      throw err;
    }
  }

  throw new Error("Signed fetch exhausted retry attempts");
}

function buildApiUrl(baseUrl: string, apiPath: string): {
  fullUrl: string;
  pathAndQuery: string;
} {
  const cleanBase = baseUrl.trim().replace(/\/+$/, "");
  const cleanPath = apiPath.startsWith("/") ? apiPath : `/${apiPath}`;
  const parsed = new URL(`${cleanBase}${cleanPath}`);
  return {
    fullUrl: parsed.toString(),
    pathAndQuery: `${parsed.pathname}${parsed.search}`,
  };
}

/**
 * Fetches `wrappedDataKeyBlob` via authenticated post-enrollment request when `ctx` is available.
 * Pre-enrollment callers MUST read `wrappedDataKeyBlob` directly from `POST /api/v1/agent/enroll` response
 * (Hub auth-gates `/api/v1/agent/enrollment-key` in v0.7.0, returning 401/403/404 to unauthenticated requests).
 */
export async function getEnrollmentEnvelope(params: {
  ctx?: SyncTransportContext | null;
  hubApiBaseUrl: string;
  familyId: string;
  auditFilePath?: string;
  allowLocalhostHttp?: boolean;
  fetchImpl?: typeof fetch;
  proxyUrl?: string | null;
}): Promise<string | null> {
  const apiPath = `/api/v1/agent/enrollment-key?familyId=${encodeURIComponent(params.familyId)}`;
  const res = params.ctx
    ? await signedAuditedFetch({
        ctx: params.ctx,
        method: "GET",
        apiPath,
      })
    : await auditedFetch({
        ...params,
        method: "GET",
        url: buildApiUrl(params.hubApiBaseUrl, apiPath).fullUrl,
      });
  const response = res.response;
  if (
    !response ||
    response.status === 401 ||
    response.status === 403 ||
    response.status === 404
  ) {
    return null;
  }
  if (!response.ok) {
    throw new Error(`Could not verify family enrollment keys (HTTP ${response.status})`);
  }
  const data = (await response.json()) as { wrappedDataKeyBlob?: string | null };
  return data.wrappedDataKeyBlob ?? null;
}

export async function enrollDeviceWithFamilyHub(params: {
  hubApiBaseUrl: string;
  familyId: string;
  deviceId: string;
  enrollmentCode: string;
  publicKeySpkiB64: string;
  deviceLabel?: string;
  kE2ee?: webcrypto.CryptoKey | null;
  dryRun?: boolean;
  auditFilePath?: string;
  allowLocalhostHttp?: boolean;
  officeTestOrigin?: string;
  fetchImpl?: typeof globalThis.fetch;
  proxyUrl?: string | null;
  detectSystemProxy?: boolean;
}): Promise<{ enrolled: boolean; statusCode: number | null; wrappedDataKeyBlob?: string | null }> {
  const { fullUrl } = buildApiUrl(
    params.hubApiBaseUrl,
    "/api/v1/agent/enroll",
  );

  const e2eeDeviceLabel =
    params.deviceLabel && params.deviceLabel.trim().length > 0 && params.kE2ee
      ? await encryptE2eeBlob(
          params.kE2ee,
          { label: params.deviceLabel.trim().slice(0, 64) },
          {
            familyId: params.familyId,
            recordType: "device_label",
            deviceId: params.deviceId,
          },
        )
      : null;

  const payload: DeviceEnrollRequest = {
    enrollmentCode: params.enrollmentCode.trim(),
    deviceId: params.deviceId,
    publicKeySpkiB64: params.publicKeySpkiB64,
    ...(e2eeDeviceLabel ? { e2eeDeviceLabel } : {}),
  };

  const res = await auditedFetch({
    url: fullUrl,
    method: "POST",
    payload,
    schema: DeviceEnrollRequestSchema,
    dryRun: params.dryRun,
    auditFilePath: params.auditFilePath,
    allowLocalhostHttp: params.allowLocalhostHttp,
    officeTestOrigin: params.officeTestOrigin,
    fetchImpl: params.fetchImpl,
    proxyUrl: params.proxyUrl,
    detectSystemProxy: params.detectSystemProxy,
  });

  if (params.dryRun) {
    return { enrolled: false, statusCode: null };
  }
  const ok = Boolean(res.response && res.response.ok);
  if (!ok) {
    const status = res.response?.status ?? 0;
    const errBody = res.response ? await tryParseErrorPayload(res.response) : null;
    throw new SyncHttpError(
      `Device enrollment rejected by Family Hub (HTTP ${status})`,
      status,
      errBody?.error ?? `http_${status}`,
      { minClientVersion: errBody?.minClientVersion ?? null },
    );
  }
  let wrappedDataKeyBlob: string | null = null;
  try {
    const result = (await res.response!.json()) as {
      wrappedDataKeyBlob?: string | null;
    };
    wrappedDataKeyBlob =
      typeof result?.wrappedDataKeyBlob === "string"
        ? result.wrappedDataKeyBlob
        : null;
  } catch {
    wrappedDataKeyBlob = null;
  }
  return { enrolled: true, statusCode: res.response!.status, wrappedDataKeyBlob };
}

export interface SendSyncPulseResult {
  readonly skippedPhysicalSilent: boolean;
  readonly dryRun: boolean;
  readonly response: SyncPulseResponse | null;
  readonly syncedEventsCount: number;
  readonly droppedRestrictedCount?: number;
  readonly deadLetteredCount?: number;
  readonly chunksSent?: number;
  readonly proxyUsed?: boolean;
}

/**
 * Dynamically packs `eventsBatch` so the entire serialized `SyncPulseRequest` stays `<= maxBytes` (`52_000 B` default, `B-14a`).
 */
export function packEventsBatchWithinByteCap(
  baseEnvelopeWithoutEvents: Omit<SyncPulseRequest, "eventsBatch">,
  candidates: readonly QueuedOutboundEventRow[],
  maxBytes: number = SYNC_PULSE_TARGET_MAX_BYTES,
): QueuedOutboundEventRow[] {
  const baseOverhead = Buffer.byteLength(
    JSON.stringify({ ...baseEnvelopeWithoutEvents, eventsBatch: [] }),
    "utf8",
  );
  const packed: QueuedOutboundEventRow[] = [];
  let runningBytes = baseOverhead;

  for (const row of candidates) {
    const itemBytes = Buffer.byteLength(JSON.stringify(row.event), "utf8") + 1; // +1 for comma
    if (packed.length > 0 && runningBytes + itemBytes > maxBytes) {
      break;
    }
    if (packed.length === 0 && runningBytes + itemBytes > 63_500) {
      // Single event exceeds safe envelope cap; still include alone only if under 64 KiB
      break;
    }
    packed.push(row);
    runningBytes += itemBytes;
  }

  return packed;
}

/**
 * Universal Baseline Gear: Stateless Event-Driven `POST /api/v1/sync/pulse` (`docs/03` §5.3 & `B-14a`):
 * - Hard physical disconnect guard: immediately returns `0` network requests when in `personal_bypass`,
 *   `local_only`, or `signed_out` mode (zero `non_family_bypass` telemetry!).
 * - Dynamically packs `eventsBatch` by serialized UTF-8 byte length `<= 52,000` bytes and loops to drain queue cleanly!
 * - Handles `droppedRestricted`, `401 clock_skew` auto-retry, and removes duplicate backoff on HTTP `>= 500`.
 */
export async function sendStatelessSyncPulse(params: {
  ctx: SyncTransportContext | null;
  mode: AccountRuntimeMode;
  activeAccountBlindId: string | null;
  knownPolicyRevision: number;
  buckets: readonly LocalQuotaBucketState[];
  leaseAction?: LeaseAction;
  ownerSealedModelBlobs?: readonly OwnerSealedModelItem[];
  promptCredits?: PromptCreditsSample;
  calibrationSamples?: readonly CalibrationSample[];
  knownPriceCatalogVersion?: number;
  reportingPaused?: boolean;
  clientIntegrity?: ClientIntegrityPayload;
  /** `K_blind`-salted session watermarks (`{ sessionDigest, totalTokens }`) for `session.wipe` detection. */
  sessionWatermarks?: readonly SessionWatermarkItem[];
  stateDb: LocalStateDatabase;
  dryRun?: boolean;
  nowMs?: number;
  maxBodyBytesPerChunk?: number;
}): Promise<SendSyncPulseResult> {
  const nowMs = params.nowMs ?? Date.now();
  const maxChunkBytes = params.maxBodyBytesPerChunk ?? SYNC_PULSE_TARGET_MAX_BYTES;

  // Physical silence invariant for Personal Non-Family Accounts & Air-Gapped Local Mode!
  if (
    !params.ctx ||
    params.mode === "personal_bypass" ||
    params.mode === "local_only" ||
    params.mode === "signed_out" ||
    !params.activeAccountBlindId ||
    !/^[0-9a-f]{64}$/.test(params.activeAccountBlindId)
  ) {
    return {
      skippedPhysicalSilent: true,
      dryRun: Boolean(params.dryRun),
      response: null,
      syncedEventsCount: 0,
      droppedRestrictedCount: 0,
      deadLetteredCount: 0,
      chunksSent: 0,
    };
  }

  const sampledAtMinuteMs = Math.floor(nowMs / 60_000) * 60_000;
  const firstQuotaSample =
    params.buckets.length > 0 && !params.reportingPaused
      ? {
          sampledAtMinuteMs,
          buckets: params.buckets.slice(0, 32).map((b) => ({
            bucketId: b.bucketId,
            remainingPpm: b.remainingPpm,
            resetAtMs: b.resetAtMs,
          })),
        }
      : null;

  let totalSynced = 0;
  let totalDroppedRestricted = 0;
  let totalDeadLettered = 0;
  let chunksSent = 0;
  let lastResponse: SyncPulseResponse | null = null;
  let proxyUsed = false;

  let batchLimit = 100;
  let deferOptional = false;
  for (let chunkIdx = 0; chunkIdx < MAX_PULSE_DRAIN_CHUNKS; chunkIdx++) {
    const isFirstChunk = chunksSent === 0;
    const rawCandidates = params.reportingPaused
      ? []
      : params.stateDb.dequeuePendingOutboundEvents({
          accountBlindId: params.activeAccountBlindId,
          nowMs,
          limit: batchLimit,
        });

    if (!isFirstChunk && rawCandidates.length === 0) {
      break;
    }

    const baseEnvelope: Omit<SyncPulseRequest, "eventsBatch"> = {
      schemaVersion: 2,
      familyId: params.ctx.familyId,
      activeAccountBlindId: params.activeAccountBlindId,
      knownPolicyRevision: params.knownPolicyRevision,
      quotaSample: isFirstChunk ? firstQuotaSample : null,
      leaseAction: isFirstChunk
        ? (params.leaseAction ?? { op: "none" })
        : { op: "none" },
      ...(isFirstChunk &&
      params.ownerSealedModelBlobs &&
      params.ownerSealedModelBlobs.length > 0 &&
      !params.reportingPaused
        ? { ownerSealedModelBlobs: [...params.ownerSealedModelBlobs] }
        : {}),
      ...(isFirstChunk && params.promptCredits
        ? { promptCredits: params.promptCredits }
        : {}),
      ...(isFirstChunk &&
      params.calibrationSamples &&
      params.calibrationSamples.length > 0 &&
      !params.reportingPaused
        ? { calibrationSamples: [...params.calibrationSamples] }
        : {}),
      ...(isFirstChunk && typeof params.knownPriceCatalogVersion === "number"
        ? { knownPriceCatalogVersion: params.knownPriceCatalogVersion }
        : {}),
      ...(params.reportingPaused !== undefined
        ? { reportingPaused: params.reportingPaused }
        : {}),
      ...(isFirstChunk && params.clientIntegrity
        ? { clientIntegrity: params.clientIntegrity }
        : {}),
      ...(isFirstChunk &&
      params.sessionWatermarks &&
      params.sessionWatermarks.length > 0 &&
      !params.reportingPaused
        ? { sessionWatermarks: [...params.sessionWatermarks].slice(0, 64) }
        : {}),
    };

    // Optional reports are regenerated from local state. Prioritize meter, lease and events.
    if (deferOptional || Buffer.byteLength(JSON.stringify(baseEnvelope)) > maxChunkBytes) {
      delete baseEnvelope.ownerSealedModelBlobs;
      delete baseEnvelope.calibrationSamples;
      delete baseEnvelope.sessionWatermarks;
    }
    // First-pulse metadata must not cause otherwise valid events to be quarantined.
    const envelopeOnly = isFirstChunk && rawCandidates.length > 0 &&
      packEventsBatchWithinByteCap(baseEnvelope, rawCandidates, maxChunkBytes).length === 0;
    const workingCandidates = [...rawCandidates];
    let packedBatch = packEventsBatchWithinByteCap(
      baseEnvelope,
      workingCandidates,
      maxChunkBytes,
    );
    while (!isFirstChunk && packedBatch.length === 0 && workingCandidates.length > 0) {
      const poisoned = workingCandidates.shift()!;
      if (!params.dryRun) params.stateDb.markEventIdsDeadLetter([poisoned.eventId], "oversized_payload");
      totalDeadLettered += 1;
      packedBatch = packEventsBatchWithinByteCap(
        baseEnvelope,
        workingCandidates,
        maxChunkBytes,
      );
    }

    if (!isFirstChunk && packedBatch.length === 0) {
      break;
    }

    const pulseBody: SyncPulseRequest = SyncPulseRequestSchema.parse({
      ...baseEnvelope,
      eventsBatch: packedBatch.map((q) => q.event),
    });

    try {
      const fetchRes = await signedAuditedFetch({
        ctx: params.ctx,
        method: "POST",
        apiPath: "/api/v1/sync/pulse",
        payload: pulseBody,
        schema: SyncPulseRequestSchema,
        dryRun: params.dryRun,
        nowMs: chunkIdx === 0 ? nowMs : Date.now(),
        timeoutMs: params.ctx.timeoutMs ?? 6_000,
      });
      if (fetchRes.proxyUsed) proxyUsed = true;

      if (params.ctx.isCurrent && !params.ctx.isCurrent()) throw new Error("identity_changed");
      if (params.dryRun || !fetchRes.response) {
        return {
          skippedPhysicalSilent: false,
          dryRun: true,
          response: null,
          syncedEventsCount: 0,
          droppedRestrictedCount: 0,
          deadLetteredCount: totalDeadLettered,
          chunksSent: 0,
        };
      }

      if (!fetchRes.response.ok) {
        const errBody = await tryParseErrorPayload(fetchRes.response);
        const code = errBody?.error ?? `http_${fetchRes.response.status}`;
        throw new SyncHttpError(
          `Sync pulse failed with HTTP ${fetchRes.response.status} (${code})`,
          fetchRes.response.status,
          code,
          { minClientVersion: errBody?.minClientVersion ?? null },
        );
      }

      const parsedJson = await fetchRes.response.json();
      const pulseRes = SyncPulseResponseSchema.parse(parsedJson);
      lastResponse = pulseRes;
      chunksSent += 1;

      if (!pulseRes.accountMatched) {
        // Unmatched blind ID -> non-family personal account! Purge any queued events for this blind ID immediately.
        params.stateDb.purgeAccountOutboundQueue(params.activeAccountBlindId);
        return {
          skippedPhysicalSilent: false,
          dryRun: false,
          response: pulseRes,
          syncedEventsCount: 0,
          droppedRestrictedCount: 0,
          deadLetteredCount: totalDeadLettered,
          chunksSent,
          proxyUsed,
        };
      }

      const droppedIds = pulseRes.droppedRestricted ?? [];
      if (droppedIds.length > 0) {
        params.stateDb.markEventIdsDropped(droppedIds);
        totalDroppedRestricted += droppedIds.length;
      }

      const droppedSet = new Set(droppedIds);
      const remainingToAck = packedBatch.filter(
        (row) => !droppedSet.has(row.eventId),
      );
      const totalAcked =
        pulseRes.ack.inserted + pulseRes.ack.updated + pulseRes.ack.unchanged;

      if (remainingToAck.length > 0) {
        if (totalAcked === remainingToAck.length || totalAcked === packedBatch.length) {
          params.stateDb.markBatchSynced(remainingToAck);
          totalSynced += remainingToAck.length;
        } else if (
          pulseRes.accessPolicy === "restricted" &&
          totalAcked === 0 &&
          droppedIds.length === 0
        ) {
          // Legacy server without `droppedRestricted`: drain restricted events cleanly instead of infinite retry (`B-14a`)
          params.stateDb.markEventIdsDropped(remainingToAck.map((r) => r.eventId));
          totalDroppedRestricted += remainingToAck.length;
        } else {
          params.stateDb.markBatchRetryBackoff(remainingToAck, nowMs);
          break;
        }
      }

      if (envelopeOnly) continue;
      if ((workingCandidates.length < batchLimit && workingCandidates.length <= packedBatch.length) || packedBatch.length === 0) {
        break;
      }
    } catch (err) {
      if (err instanceof SyncHttpError && err.statusCode === 413 && !deferOptional &&
          (baseEnvelope.ownerSealedModelBlobs || baseEnvelope.calibrationSamples || baseEnvelope.sessionWatermarks) &&
          chunkIdx + 1 < MAX_PULSE_DRAIN_CHUNKS) {
        deferOptional = true;
        continue;
      }
      if (packedBatch.length > 0 && !params.dryRun) {
        if (err instanceof SyncHttpError && err.permanentAuthRevoked) {
          // Permanent 401/403 device revocation: DO NOT spin retry backoff; caller halts sync!
        } else if (err instanceof SyncHttpError && [400, 413].includes(err.statusCode) &&
                   packedBatch.length > 1 && chunkIdx + 1 < MAX_PULSE_DRAIN_CHUNKS) {
          // A gateway can reject the whole request. Keep the rows and try a smaller batch.
          batchLimit = Math.ceil(packedBatch.length / 2);
          continue;
        } else {
          // Transient error or HTTP 426 upgrade required: single backoff write (zero duplicate backoff!)
          params.stateDb.markBatchRetryBackoff(packedBatch, nowMs);
        }
      }
      throw err;
    }
  }

  return {
    skippedPhysicalSilent: false,
    dryRun: false,
    response: lastResponse,
    syncedEventsCount: totalSynced,
    droppedRestrictedCount: totalDroppedRestricted,
    deadLetteredCount: totalDeadLettered,
    chunksSent,
    proxyUsed,
  };
}

/**
 * Lightweight zero-telemetry blind identity probe (`POST /api/v1/agent/identity-probe`, `B-08` / `B-18`):
 * Sends ONLY `{ accountBlindId }` (ZERO `quotaSample`, ZERO `eventsBatch`) with Ed25519 signature + nonce.
 */
export async function sendAgentIdentityProbe(params: {
  memberEcdhPublicJwk?: string;
  ctx: SyncTransportContext;
  accountBlindId: string;
  nowMs?: number;
}): Promise<{
  statusCode: number;
  notSupported404: boolean;
  response: AgentIdentityProbeResponse | null;
}> {
  const payload: AgentIdentityProbeRequest =
    AgentIdentityProbeRequestSchema.parse({
      ...(params.memberEcdhPublicJwk ? { memberEcdhPublicJwk: params.memberEcdhPublicJwk } : {}),
      accountBlindId: params.accountBlindId,
    });
  const res = await signedAuditedFetch({
    ctx: params.ctx,
    method: "POST",
    apiPath: "/api/v1/agent/identity-probe",
    payload,
    schema: AgentIdentityProbeRequestSchema,
    nowMs: params.nowMs,
    timeoutMs: params.ctx.timeoutMs ?? 5_000,
  });
  const status = res.response?.status ?? 0;
  if (status === 404) {
    return { statusCode: 404, notSupported404: true, response: null };
  }
  if (!res.response || !res.response.ok) {
    const errBody = res.response ? await tryParseErrorPayload(res.response) : null;
    const code = errBody?.error ?? `http_${status}`;
    throw new SyncHttpError(
      `Identity probe failed (HTTP ${status}: ${code})`,
      status,
      code,
    );
  }
  const parsed = AgentIdentityProbeResponseSchema.parse(
    await res.response.json(),
  );
  return { statusCode: status, notSupported404: false, response: parsed };
}

/**
 * Withdraws a pending temporary quota override grant initiated by the caller (`POST /api/v1/agent/grant-withdraw`, `B-23`).
 */
export async function sendAgentGrantWithdraw(params: {
  ctx: SyncTransportContext;
  grantId: string;
  nowMs?: number;
}): Promise<{ ok: boolean; grantId: string; status: string }> {
  const payload: AgentGrantWithdrawRequest =
    AgentGrantWithdrawRequestSchema.parse({
      grantId: params.grantId,
    });
  const res = await signedAuditedFetch({
    ctx: params.ctx,
    method: "POST",
    apiPath: "/api/v1/agent/grant-withdraw",
    payload,
    schema: AgentGrantWithdrawRequestSchema,
    nowMs: params.nowMs,
  });
  if (!res.response || !res.response.ok) {
    const status = res.response?.status ?? 0;
    const errBody = res.response ? await tryParseErrorPayload(res.response) : null;
    throw new SyncHttpError(
      `Grant withdraw failed (HTTP ${status})`,
      status,
      errBody?.error ?? `http_${status}`,
    );
  }
  const body = (await res.response.json()) as {
    ok?: boolean;
    grantId?: string;
    status?: string;
  };
  return {
    ok: body.ok !== false,
    grantId: body.grantId ?? params.grantId,
    status: body.status ?? "withdrawn",
  };
}

/**
 * Reads the active shared-pool slot reservation queue (`GET /api/v1/agent/slot-queue`, `B-35`).
 */
export async function fetchAgentSlotQueue(params: {
  ctx: SyncTransportContext;
  accountBlindId?: string;
  nowMs?: number;
}): Promise<{ slotQueue: SlotQueueItem[]; serverTimeMs: number }> {
  const res = await signedAuditedFetch({
    ctx: params.ctx,
    method: "GET",
    apiPath: params.accountBlindId
      ? `/api/v1/agent/slot-queue?accountBlindId=${encodeURIComponent(params.accountBlindId)}`
      : "/api/v1/agent/slot-queue",
    nowMs: params.nowMs,
  });
  if (!res.response || !res.response.ok) {
    const status = res.response?.status ?? 0;
    const errBody = res.response ? await tryParseErrorPayload(res.response) : null;
    throw new SyncHttpError(
      `Fetch slot queue failed (HTTP ${status})`,
      status,
      errBody?.error ?? `http_${status}`,
    );
  }
  const body = (await res.response.json()) as {
    slotQueue?: unknown[];
    serverTimeMs?: number;
  };
  return {
    slotQueue: (body.slotQueue ?? []).map((item) =>
      SlotQueueItemSchema.parse(item),
    ),
    serverTimeMs:
      typeof body.serverTimeMs === "number" ? body.serverTimeMs : Date.now(),
  };
}

/**
 * Submits a slot queue action (`reserve` / `release` / `request_grace`) (`POST /api/v1/agent/slot-queue`, `B-35`).
 */
export async function sendAgentSlotQueueAction(params: {
  ctx: SyncTransportContext;
  accountBlindId?: string;
  op: "reserve" | "release" | "request_grace";
  bucketId: string;
  workloadKind: WorkloadKind;
  durationMinutes?: number;
  targetLeaseId?: string;
  graceSeconds?: number;
  nowMs?: number;
}): Promise<{
  ok: boolean;
  queueId?: string;
  slotQueue: SlotQueueItem[];
  serverTimeMs: number;
}> {
  const payload: AgentSlotQueueActionRequest =
    AgentSlotQueueActionRequestSchema.parse({
      ...(params.accountBlindId ? { accountBlindId: params.accountBlindId } : {}),
      op: params.op,
      bucketId: params.bucketId,
      workloadKind: params.workloadKind,
      ...(params.durationMinutes !== undefined
        ? { durationMinutes: params.durationMinutes }
        : {}),
      ...(params.targetLeaseId !== undefined
        ? { targetLeaseId: params.targetLeaseId }
        : {}),
      ...(params.graceSeconds !== undefined
        ? { graceSeconds: params.graceSeconds }
        : {}),
    });
  const res = await signedAuditedFetch({
    ctx: params.ctx,
    method: "POST",
    apiPath: "/api/v1/agent/slot-queue",
    payload,
    schema: AgentSlotQueueActionRequestSchema,
    nowMs: params.nowMs,
  });
  if (!res.response || !res.response.ok) {
    const status = res.response?.status ?? 0;
    const errBody = res.response ? await tryParseErrorPayload(res.response) : null;
    throw new SyncHttpError(
      `Slot queue action failed (HTTP ${status})`,
      status,
      errBody?.error ?? `http_${status}`,
    );
  }
  const body = (await res.response.json()) as {
    ok?: boolean;
    queueId?: string;
    slotQueue?: unknown[];
    serverTimeMs?: number;
  };
  return {
    ok: body.ok !== false,
    ...(typeof body.queueId === "string" ? { queueId: body.queueId } : {}),
    slotQueue: (body.slotQueue ?? []).map((item) =>
      SlotQueueItemSchema.parse(item),
    ),
    serverTimeMs:
      typeof body.serverTimeMs === "number" ? body.serverTimeMs : Date.now(),
  };
}

/**
 * Submits a 1-click E2EE Temporary Quota Override Request (`POST /api/v1/agent/grant-request`).
 */
export async function sendQuotaOverrideRequest(params: {
  ctx: SyncTransportContext;
  grantId: string;
  accountBlindId: string;
  bucketId: string;
  windowResetAtMs: number;
  selfBoost?: boolean;
  requestedExtraPpm: number;
  reason?: string;
  dryRun?: boolean;
  nowMs?: number;
}): Promise<{ requested: boolean; grantId: string }> {
  const nowMs = params.nowMs ?? Date.now();
  const e2eeReasonBlob =
    params.reason && params.reason.trim().length > 0 && params.ctx.kE2ee
      ? await encryptE2eeBlob(
          params.ctx.kE2ee,
          { reason: params.reason.trim().slice(0, 200) },
          {
            familyId: params.ctx.familyId,
            recordType: "grant_note",
            grantId: params.grantId,
            accountBlindId: params.accountBlindId,
            windowResetAtMs: params.windowResetAtMs,
          },
        )
      : null;

  const payload: QuotaOverrideRequestOutbound =
    QuotaOverrideRequestOutboundSchema.parse({
      grantId: params.grantId,
      familyId: params.ctx.familyId,
      accountBlindId: params.accountBlindId,
      bucketId: params.bucketId,
      windowResetAtMs: params.windowResetAtMs,
      requestedExtraPpm: params.requestedExtraPpm,
      ...(params.selfBoost ? {selfBoost:true} : {}),
      e2eeReasonBlob,
    });

  const res = await signedAuditedFetch({
    ctx: params.ctx,
    method: "POST",
    apiPath: "/api/v1/agent/grant-request",
    payload,
    schema: QuotaOverrideRequestOutboundSchema,
    dryRun: params.dryRun,
    nowMs,
  });

  if (params.dryRun) {
    return { requested: false, grantId: params.grantId };
  }
  if (!res.response || !res.response.ok) {
    const status = res.response?.status ?? 0;
    const errBody = res.response ? await tryParseErrorPayload(res.response) : null;
    throw new SyncHttpError(
      `Quota override request failed (HTTP ${status})`,
      status,
      errBody?.error ?? `http_${status}`,
    );
  }
  return { requested: true, grantId: params.grantId };
}

/**
 * Signed Right-to-Erasure (`DELETE /api/v1/agent/self-erase`, `docs/03` §4.3):
 * Atomically erases this device and its cloud records using empty-body `Ed25519` signature.
 */
export async function sendSignedSelfErase(params: {
  ctx: SyncTransportContext;
  nowMs?: number;
}): Promise<{ remoteErased: boolean; statusCode: number | null }> {
  const res = await signedAuditedFetch({
    ctx: params.ctx,
    method: "DELETE",
    apiPath: "/api/v1/agent/self-erase",
    nowMs: params.nowMs,
  });

  const ok = Boolean(res.response && res.response.ok);
  return {
    remoteErased: ok,
    statusCode: res.response?.status ?? null,
  };
}

// ============================================================================
// v2.0+ Signed Agent APIs: Majority-Vote Grants, 6-Member E2EE Chat & Web Handoff
// ============================================================================

export async function sendAgentGrantVote(params: {
  ctx: SyncTransportContext;
  grantId: string;
  voterAccountBlindId: string;
  vote: "approve" | "reject";
  nowMs?: number;
}): Promise<{
  ok: boolean;
  grantId: string;
  status: string;
  approveCount: number;
  rejectCount: number;
  requiredApprovals: number;
  eligibleVoterCount: number;
}> {
  const payload: AgentGrantVoteRequest = AgentGrantVoteRequestSchema.parse({
    familyId: params.ctx.familyId,
    grantId: params.grantId,
    voterAccountBlindId: params.voterAccountBlindId,
    vote: params.vote,
  });
  const res = await signedAuditedFetch({
    ctx: params.ctx,
    method: "POST",
    apiPath: "/api/v1/agent/grant-vote",
    payload,
    schema: AgentGrantVoteRequestSchema,
    nowMs: params.nowMs,
  });
  if (!res.response || !res.response.ok) {
    const status = res.response?.status ?? 0;
    const errBody = res.response ? await tryParseErrorPayload(res.response) : null;
    throw new SyncHttpError(
      `Grant vote failed (HTTP ${status})`,
      status,
      errBody?.error ?? `http_${status}`,
    );
  }
  return (await res.response.json()) as {
    ok: boolean;
    grantId: string;
    status: string;
    approveCount: number;
    rejectCount: number;
    requiredApprovals: number;
    eligibleVoterCount: number;
  };
}

export async function fetchAgentGrants(params: {
  ctx: SyncTransportContext;
  accountBlindId: string;
  nowMs?: number;
}): Promise<PendingGrantSummary[]> {
  const queryPath = `/api/v1/agent/grants?accountBlindId=${encodeURIComponent(params.accountBlindId)}`;
  const res = await signedAuditedFetch({
    ctx: params.ctx,
    method: "GET",
    apiPath: queryPath,
    nowMs: params.nowMs,
  });
  if (!res.response || !res.response.ok) {
    const status = res.response?.status ?? 0;
    const errBody = res.response ? await tryParseErrorPayload(res.response) : null;
    throw new SyncHttpError(
      `Fetch grants failed (HTTP ${status})`,
      status,
      errBody?.error ?? `http_${status}`,
    );
  }
  const body = (await res.response.json()) as { grants?: unknown[] };
  return (body.grants ?? []).map((g) => PendingGrantSummarySchema.parse(g));
}

export interface RemoteChatRoomSummary {
  readonly roomKeyWraps?: Array<{ keyVersion: number; accountBlindId: string; wrappedKeyBlob: string }>;
  readonly roomId: string;
  readonly e2eeRoomNameBlob: string;
  readonly creatorAccountBlindId: string;
  readonly keyVersion: number;
  readonly isDefaultFamilyRoom: boolean;
  readonly memberAccountBlindIds: string[];
  readonly createdAtMs: number;
  readonly wrappedKeyBlob?: string | null;
  readonly needsRekey?: boolean;
}

export interface RemoteChatMessageRecord {
  readonly keyVersion?: number | null;
  readonly msgId: string;
  readonly roomId: string;
  readonly senderAccountBlindId: string;
  readonly msgKind: "text" | "quota_card" | "grant_ref";
  readonly e2eeBodyBlob: string;
  readonly sentAtMs: number;
}

export async function fetchAgentChatRooms(params: {
  ctx: SyncTransportContext;
  accountBlindId: string;
  nowMs?: number;
}): Promise<{
  rooms: RemoteChatRoomSummary[];
  familyMembers: Array<{
    accountBlindId: string;
    accessPolicy: "authorized" | "restricted";
    e2eeProfileBlob: string | null;
    memberEcdhPublicJwk?: string | null;
  }>;
}> {
  const queryPath = `/api/v1/agent/chat/rooms?accountBlindId=${encodeURIComponent(params.accountBlindId)}`;
  const res = await signedAuditedFetch({
    ctx: params.ctx,
    method: "GET",
    apiPath: queryPath,
    nowMs: params.nowMs,
  });
  if (!res.response || !res.response.ok) {
    const status = res.response?.status ?? 0;
    const errBody = res.response ? await tryParseErrorPayload(res.response) : null;
    throw new SyncHttpError(
      `Fetch chat rooms failed (HTTP ${status})`,
      status,
      errBody?.error ?? `http_${status}`,
    );
  }
  return (await res.response.json()) as {
    rooms: RemoteChatRoomSummary[];
    familyMembers: Array<{
      accountBlindId: string;
      accessPolicy: "authorized" | "restricted";
      e2eeProfileBlob: string | null;
    memberEcdhPublicJwk?: string | null;
    }>;
  };
}

export async function createAgentChatRoom(params: {
  roomKeyWraps?: Array<{ accountBlindId: string; wrappedKeyBlob: string }>;
  ctx: SyncTransportContext;
  roomId: string;
  creatorAccountBlindId: string;
  e2eeRoomNameBlob: string;
  memberAccountBlindIds: string[];
  nowMs?: number;
}): Promise<{ ok: boolean; roomId: string }> {
  const payload: AgentChatRoomCreate = AgentChatRoomCreateSchema.parse({
    roomKeyWraps: params.roomKeyWraps,
    familyId: params.ctx.familyId,
    roomId: params.roomId,
    creatorAccountBlindId: params.creatorAccountBlindId,
    e2eeRoomNameBlob: params.e2eeRoomNameBlob,
    memberAccountBlindIds: params.memberAccountBlindIds,
  });
  const res = await signedAuditedFetch({
    ctx: params.ctx,
    method: "POST",
    apiPath: "/api/v1/agent/chat/rooms",
    payload,
    schema: AgentChatRoomCreateSchema,
    nowMs: params.nowMs,
  });
  if (!res.response || !res.response.ok) {
    const status = res.response?.status ?? 0;
    const errBody = res.response ? await tryParseErrorPayload(res.response) : null;
    throw new SyncHttpError(
      `Create chat room failed (HTTP ${status})`,
      status,
      errBody?.error ?? `http_${status}`,
    );
  }
  return (await res.response.json()) as { ok: boolean; roomId: string };
}

export async function fetchAgentChatMessages(params: {
  ctx: SyncTransportContext;
  roomId: string;
  accountBlindId: string;
  limit?: number;
  nowMs?: number;
}): Promise<RemoteChatMessageRecord[]> {
  const lim = Math.min(100, Math.max(1, params.limit ?? 50));
  const queryPath = `/api/v1/agent/chat/messages?roomId=${encodeURIComponent(params.roomId)}&accountBlindId=${encodeURIComponent(params.accountBlindId)}&limit=${lim}`;
  const res = await signedAuditedFetch({
    ctx: params.ctx,
    method: "GET",
    apiPath: queryPath,
    nowMs: params.nowMs,
  });
  if (!res.response || !res.response.ok) {
    const status = res.response?.status ?? 0;
    const errBody = res.response ? await tryParseErrorPayload(res.response) : null;
    throw new SyncHttpError(
      `Fetch chat messages failed (HTTP ${status})`,
      status,
      errBody?.error ?? `http_${status}`,
    );
  }
  const body = (await res.response.json()) as { messages?: RemoteChatMessageRecord[] };
  return body.messages ?? [];
}

export async function sendAgentChatMessage(params: {
  keyVersion?: number;
  ctx: SyncTransportContext;
  roomId: string;
  msgId: string;
  senderAccountBlindId: string;
  msgKind?: "text" | "quota_card" | "grant_ref";
  e2eeBodyBlob: string;
  sentAtMs?: number;
}): Promise<{ ok: boolean; msgId: string }> {
  const sentAtMs = params.sentAtMs ?? Date.now();
  const payload: AgentChatMessageCreate = AgentChatMessageCreateSchema.parse({
    keyVersion: params.keyVersion,
    familyId: params.ctx.familyId,
    roomId: params.roomId,
    msgId: params.msgId,
    senderAccountBlindId: params.senderAccountBlindId,
    msgKind: params.msgKind ?? "text",
    e2eeBodyBlob: params.e2eeBodyBlob,
    sentAtMs,
  });
  const res = await signedAuditedFetch({
    ctx: params.ctx,
    method: "POST",
    apiPath: "/api/v1/agent/chat/messages",
    payload,
    schema: AgentChatMessageCreateSchema,
    nowMs: sentAtMs,
  });
  if (!res.response || !res.response.ok) {
    const status = res.response?.status ?? 0;
    const errBody = res.response ? await tryParseErrorPayload(res.response) : null;
    throw new SyncHttpError(
      `Send chat message failed (HTTP ${status})`,
      status,
      errBody?.error ?? `http_${status}`,
    );
  }
  return (await res.response.json()) as { ok: boolean; msgId: string };
}

export async function issueAgentWebHandoff(params: {
  ctx: SyncTransportContext;
  accountBlindId: string;
  nowMs?: number;
}): Promise<{ handoffToken: string; expiresAtMs: number }> {
  const payload: AgentWebHandoffRequest = AgentWebHandoffRequestSchema.parse({
    familyId: params.ctx.familyId,
    accountBlindId: params.accountBlindId,
  });
  const res = await signedAuditedFetch({
    ctx: params.ctx,
    method: "POST",
    apiPath: "/api/v1/agent/web-handoff",
    payload,
    schema: AgentWebHandoffRequestSchema,
    nowMs: params.nowMs,
  });
  if (!res.response || !res.response.ok) {
    const status = res.response?.status ?? 0;
    const errBody = res.response ? await tryParseErrorPayload(res.response) : null;
    throw new SyncHttpError(
      `Issue web handoff failed (HTTP ${status})`,
      status,
      errBody?.error ?? `http_${status}`,
    );
  }
  return (await res.response.json()) as { handoffToken: string; expiresAtMs: number };
}

// ============================================================================
// v0.5.0 Signed Agent APIs: Live Family Roster & Fair Policy Violation Alerts
// ============================================================================

/**
 * Fetches the live family member roster, E2EE profiles, plugin install/online status,
 * integrity badges, usage-linked unmonitored analysis, and public violation feed (`GET /api/v1/agent/roster`).
 */
export async function fetchAgentRoster(params: {
  ctx: SyncTransportContext;
  accountBlindId?: string;
  nowMs?: number;
}): Promise<AgentRosterResponse> {
  const res = await signedAuditedFetch({
    ctx: params.ctx,
    method: "GET",
    apiPath: params.accountBlindId
      ? `/api/v1/agent/roster?accountBlindId=${encodeURIComponent(params.accountBlindId)}&windows=1`
      : "/api/v1/agent/roster?windows=1",
    nowMs: params.nowMs,
    timeoutMs: params.ctx.timeoutMs ?? 6_000,
  });
  if (!res.response || !res.response.ok) {
    const status = res.response?.status ?? 0;
    const errBody = res.response ? await tryParseErrorPayload(res.response) : null;
    throw new SyncHttpError(
      `Fetch agent roster failed (HTTP ${status})`,
      status,
      errBody?.error ?? `http_${status}`,
    );
  }
  const parsed = AgentRosterResponseSchema.parse(await res.response.json());
  return parsed;
}

/**
 * Reports a role-agnostic policy violation or anti-tamper event (`POST /api/v1/agent/violation`).
 * Applies identically to restricted admins and restricted members (zero privilege exemption).
 */
export async function sendAgentViolationReport(params: {
  ctx: SyncTransportContext;
  accountBlindId: string;
  violationKind: PolicyViolationKind;
  bucketId?: string;
  detailCode?: string;
  nowMs?: number;
}): Promise<AgentViolationReportResponse> {
  const cleanDetailCode = sanitizeViolationDetailCode(params.detailCode);
  const payload: AgentViolationReportRequest =
    AgentViolationReportRequestSchema.parse({
      familyId: params.ctx.familyId,
      accountBlindId: params.accountBlindId,
      violationKind: params.violationKind,
      ...(params.bucketId ? { bucketId: params.bucketId } : {}),
      ...(cleanDetailCode ? { detailCode: cleanDetailCode } : {}),
    });
  const res = await signedAuditedFetch({
    ctx: params.ctx,
    method: "POST",
    apiPath: "/api/v1/agent/violation",
    payload,
    schema: AgentViolationReportRequestSchema,
    nowMs: params.nowMs,
    timeoutMs: params.ctx.timeoutMs ?? 6_000,
  });
  if (!res.response || !res.response.ok) {
    const status = res.response?.status ?? 0;
    const errBody = res.response ? await tryParseErrorPayload(res.response) : null;
    throw new SyncHttpError(
      `Violation report failed (HTTP ${status})`,
      status,
      errBody?.error ?? `http_${status}`,
    );
  }
  return AgentViolationReportResponseSchema.parse(await res.response.json());
}

// ============================================================================
// Turbo Gear: On-Demand Hibernating WebSocket Client (`/api/v1/sync/ws`)
// Activated ONLY while live Family Dashboard is open OR holding `/swarm`/`/goal` lease!
// ============================================================================

export interface HibernatingWsPushCallbacks {
  onRefreshRequested?: () => Promise<boolean | null> | void;
  onLeaseUpdated?: (leases: ActiveLease[]) => void;
  onPolicyUpdated?: (data: {
    policyRevision: number;
    myBucketBudgets?: MemberBucketBudgetView[];
    lockedBuckets?: string[];
  }) => void;
  onGrantEvent?: (data: {
    eventType: "GRANT_REQUEST_CREATED" | "GRANT_VOTE_UPDATED" | "GRANT_DECIDED";
    grant: PendingGrantSummary;
  }) => void;
  onChatMessage?: (data: {
    roomId: string;
    message: RemoteChatMessageRecord;
  }) => void;
  onReconciliationAlert?: (reconciliation: ReconciliationBucketStatus[]) => void;
  onSlotQueueUpdated?: (slotQueue: SlotQueueItem[]) => void;
  onRosterUpdated?: (data: {
    policyRevision?: number;
    reason?: string;
    serverTimeMs?: number;
  }) => void;
  onViolationAlert?: (alert: PolicyViolationAlert) => void;
  onAuthHalted?: (info: {
    closeCode?: number;
    reason?: string;
  }) => void;
  onDisconnect?: () => void;
}

/**
 * Full-jitter exponential backoff (`[500ms, min(60_000, 2_000 * 2^attempt)]`) preventing thundering herd reconnects.
 */
export function computeWsReconnectDelayMs(
  attempt: number,
  randFn: () => number = Math.random,
): number {
  const capMs = Math.min(60_000, 2_000 * Math.pow(2, Math.min(5, Math.max(0, attempt))));
  const r = Math.min(1, Math.max(0, randFn()));
  return Math.max(500, Math.floor(r * capMs));
}

function isWsAuthRevocationClose(closeCode?: number, reason?: string): boolean {
  if (closeCode === 1008 || closeCode === 4401 || closeCode === 4403) {
    return true;
  }
  const lower = (reason ?? "").toLowerCase();
  return (
    lower.includes("401") ||
    lower.includes("403") ||
    lower.includes("unauthorized") ||
    lower.includes("forbidden") ||
    lower.includes("revoked")
  );
}

export class FamilyHibernatingWsClient {
  private ws: WebSocket | null = null;
  private keepaliveTimer: ReturnType<typeof setInterval> | null = null;
  private pongWatchdogTimer: ReturnType<typeof setTimeout> | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private reconnectAttempt = 0;
  private closedExplicitly = false;
  private authHalted = false;
  private lastConnectArgs: {
    ctx: SyncTransportContext;
    activeAccountBlindId: string;
    callbacks: HibernatingWsPushCallbacks;
    autoReconnect: boolean;
    keepaliveIntervalMs: number;
    pongTimeoutMs: number;
    randomFn: () => number;
  } | null = null;

  public get isConnected(): boolean {
    return this.ws !== null && this.ws.readyState === WebSocket.OPEN;
  }

  public get isAuthHalted(): boolean {
    return this.authHalted;
  }

  public async connect(
    ctx: SyncTransportContext,
    activeAccountBlindId: string,
    callbacks: HibernatingWsPushCallbacks,
    opts?: {
      autoReconnect?: boolean;
      keepaliveIntervalMs?: number;
      pongTimeoutMs?: number;
      randomFn?: () => number;
    },
  ): Promise<boolean> {
    this.disconnect();
    this.closedExplicitly = false;
    this.authHalted = false;
    this.reconnectAttempt = 0;
    const autoReconnect = opts?.autoReconnect ?? true;
    const keepaliveIntervalMs = Math.max(50, opts?.keepaliveIntervalMs ?? 45_000);
    const pongTimeoutMs = Math.max(20, opts?.pongTimeoutMs ?? 15_000);
    const randomFn = opts?.randomFn ?? Math.random;
    this.lastConnectArgs = {
      ctx,
      activeAccountBlindId,
      callbacks,
      autoReconnect,
      keepaliveIntervalMs,
      pongTimeoutMs,
      randomFn,
    };
    return this.openSocketOnce(
      ctx,
      activeAccountBlindId,
      callbacks,
      autoReconnect,
      keepaliveIntervalMs,
      pongTimeoutMs,
    );
  }

  private async openSocketOnce(
    ctx: SyncTransportContext,
    activeAccountBlindId: string,
    callbacks: HibernatingWsPushCallbacks,
    autoReconnect: boolean,
    keepaliveIntervalMs: number,
    pongTimeoutMs: number,
  ): Promise<boolean> {
    const wsBase = ctx.hubApiBaseUrl
      .trim()
      .replace(/^https:/i, "wss:")
      .replace(/^http:/i, "ws:")
      .replace(/\/+$/, "");

    const nowMs = Date.now() + clampClockOffsetMs(ctx.clockOffsetMs ?? 0);
    const pathOnly = "/api/v1/sync/ws";
    const signed = await signCanonicalRequest({
      privateKey: ctx.ed25519PrivateKey,
      deviceId: ctx.deviceId,
      method: "GET",
      pathAndQuery: pathOnly,
      rawBody: null,
      timestampMs: nowMs,
    });

    if (this.closedExplicitly || this.lastConnectArgs?.callbacks !== callbacks ||
        (ctx.isCurrent && !ctx.isCurrent())) return false;
    const targetUrl = `${wsBase}${pathOnly}`;
    const { sanitizedOriginAndPath, endpointPath } = validateOutboundTargetUrl(
      targetUrl,
      { allowLocalhostHttp: ctx.allowLocalhostHttp },
    );

    if (typeof globalThis.WebSocket !== "function") {
      return false;
    }

    const logWsAudit = (event: string, statusCode: number | null) => {
      try {
        recordOutboundAudit(
          {
            timestampMs: Date.now(),
            method: "WS",
            url: sanitizedOriginAndPath,
            endpointPath,
            byteLength: 0,
            dryRun: false,
            statusCode,
            schemaValidated: true,
            payload: {
              event,
              accountBlindId: activeAccountBlindId,
              deviceId: signed.headers["X-Agy-Device-Id"],
            },
          },
          { auditFilePath: ctx.auditFilePath },
        );
      } catch {
        // Non-fatal audit logging error
      }
    };

    return new Promise<boolean>((resolve) => {
      let settled = false;
      let everOpened = false;
      let closedHandled = false;
      try {
        const authTokenB64 = Buffer.from(
          JSON.stringify({
            d: signed.headers["X-Agy-Device-Id"],
            t: signed.headers["X-Agy-Timestamp"],
            n: signed.headers["X-Agy-Nonce"],
            s: signed.headers["X-Agy-Signature"],
            a: activeAccountBlindId,
          }),
          "utf8",
        ).toString("base64url");

        const socket = new WebSocket(sanitizedOriginAndPath, [
          "agy-fc-ws-v1",
          `auth.${authTokenB64}`,
        ]);
        this.ws = socket;

        const clearPongWatchdog = () => {
          if (this.pongWatchdogTimer) {
            clearTimeout(this.pongWatchdogTimer);
            this.pongWatchdogTimer = null;
          }
        };

        socket.addEventListener("open", () => {
          if (this.ws !== socket || (ctx.isCurrent && !ctx.isCurrent())) {
            socket.close(1000, "identity_changed");
            return;
          }
          everOpened = true;
          this.reconnectAttempt = 0;
          // `B-40`: Defer WS outbound audit logging until socket actually opens!
          logWsAudit("ws_hibernation_open", 101);

          // Edge 0-cost auto-response keepalive (`WebSocketRequestResponsePair("ping", "pong")`) + pong watchdog!
          this.keepaliveTimer = setInterval(() => {
            if (ctx.isCurrent && !ctx.isCurrent()) { this.disconnect(); return; }
            if (this.ws === socket && socket.readyState === WebSocket.OPEN) {
              clearPongWatchdog();
              this.pongWatchdogTimer = setTimeout(() => {
                this.pongWatchdogTimer = null;
                if (this.ws === socket && socket.readyState === WebSocket.OPEN) {
                  try {
                    socket.close(4000, "pong_timeout");
                  } catch {
                    // Ignore close error
                  }
                }
              }, pongTimeoutMs);
              this.pongWatchdogTimer.unref?.();
              try {
                socket.send("ping");
              } catch {
                clearPongWatchdog();
              }
            }
          }, keepaliveIntervalMs);
          this.keepaliveTimer.unref?.();

          if (!settled) {
            settled = true;
            resolve(true);
          }
        });

        socket.addEventListener("message", (ev) => {
          if (this.ws !== socket || (ctx.isCurrent && !ctx.isCurrent())) {
            socket.close(1000, "identity_changed");
            return;
          }
          // Any inbound frame (including `"pong"`) proves socket liveness -> reset pong watchdog!
          clearPongWatchdog();
          const text = typeof ev.data === "string" ? ev.data : "";
          if (!text || text === "pong") {
            return;
          }
          try {
            const msg = JSON.parse(text) as {
              type?: string;
              serverTimeMs?: number;
              reason?: string;
              peerActiveLeases?: unknown[];
              policyRevision?: number;
              myBucketBudgets?: unknown[];
              lockedBuckets?: unknown[];
              grant?: unknown;
              roomId?: string;
              message?: RemoteChatMessageRecord;
              reconciliation?: unknown[];
              slotQueue?: unknown[];
              alert?: unknown;
              violation?: unknown;
            };
            if (msg.type === "REFRESH_REQUESTED") {
              const requestId = (msg as {requestId?: string}).requestId;
              if (!requestId || !/^[0-9a-f-]{36}$/.test(requestId)) return;
              const result = callbacks.onRefreshRequested?.();
              if (result) void result.then(ok => {
                if (ok === null || this.ws !== socket || socket.readyState !== WebSocket.OPEN ||
                    (ctx.isCurrent && !ctx.isCurrent())) return;
                socket.send(JSON.stringify({ type: "REFRESH_RESULT", requestId, status: ok ? "completed" : "failed" }));
              }).catch(() => {});
            } else if (
              msg.type === "LEASE_UPDATED" &&
              Array.isArray(msg.peerActiveLeases)
            ) {
              const leases = msg.peerActiveLeases.map((l) =>
                ActiveLeaseSchema.parse(l),
              );
              callbacks.onLeaseUpdated?.(leases);
            } else if (
              msg.type === "POLICY_UPDATED" &&
              typeof msg.policyRevision === "number"
            ) {
              const budgets = Array.isArray(msg.myBucketBudgets)
                ? msg.myBucketBudgets.map((b) =>
                    MemberBucketBudgetViewSchema.parse(b),
                  )
                : undefined;
              const lockedBuckets = Array.isArray(msg.lockedBuckets)
                ? msg.lockedBuckets.filter(
                    (b): b is string => typeof b === "string" && b.trim().length > 0,
                  )
                : undefined;
              callbacks.onPolicyUpdated?.({
                policyRevision: msg.policyRevision,
                myBucketBudgets: budgets,
                ...(lockedBuckets ? { lockedBuckets } : {}),
              });
            } else if (
              (msg.type === "GRANT_REQUEST_CREATED" ||
                msg.type === "GRANT_VOTE_UPDATED" ||
                msg.type === "GRANT_DECIDED") &&
              msg.grant
            ) {
              callbacks.onGrantEvent?.({
                eventType: msg.type,
                grant: PendingGrantSummarySchema.parse(msg.grant),
              });
            } else if (
              msg.type === "CHAT_MESSAGE_CREATED" &&
              typeof msg.roomId === "string" &&
              msg.message
            ) {
              callbacks.onChatMessage?.({
                roomId: msg.roomId,
                message: msg.message,
              });
            } else if (
              msg.type === "RECONCILIATION_ALERT" &&
              Array.isArray(msg.reconciliation)
            ) {
              callbacks.onReconciliationAlert?.(
                msg.reconciliation.map((r) =>
                  ReconciliationBucketStatusSchema.parse(r),
                ),
              );
            } else if (
              msg.type === "SLOT_QUEUE_UPDATED" &&
              Array.isArray(msg.slotQueue)
            ) {
              callbacks.onSlotQueueUpdated?.(
                msg.slotQueue.map((item) => SlotQueueItemSchema.parse(item)),
              );
            } else if (msg.type === "ROSTER_UPDATED") {
              callbacks.onRosterUpdated?.({
                ...(typeof msg.policyRevision === "number"
                  ? { policyRevision: msg.policyRevision }
                  : {}),
                ...(typeof msg.reason === "string" ? { reason: msg.reason } : {}),
                ...(typeof msg.serverTimeMs === "number"
                  ? { serverTimeMs: msg.serverTimeMs }
                  : {}),
              });
            } else if (msg.type === "VIOLATION_ALERT") {
              const rawAlert = msg.alert ?? msg.violation;
              if (rawAlert) {
                callbacks.onViolationAlert?.(
                  PolicyViolationAlertSchema.parse(rawAlert),
                );
              }
            }
          } catch {
            // Ignore malformed push frame
          }
        });

        const handleClose = (
          isError: boolean,
          closeCode?: number,
          closeReason?: string,
        ) => {
          if (closedHandled) return;
          closedHandled = true;
          // A close event from an old socket can arrive after its replacement opened.
          // Do not clear the new connection's timers or revoke its authorization.
          if (this.ws !== socket) {
            if (!settled) resolve(false);
            return;
          }
          this.cleanupKeepalive();
          if (this.ws === socket) {
            this.ws = null;
          }
          logWsAudit(
            everOpened
              ? "ws_hibernation_close"
              : isError
                ? "ws_hibernation_error"
                : "ws_hibernation_close",
            null,
          );
          if (!settled) {
            settled = true;
            resolve(false);
          }
          if (!this.closedExplicitly && (!ctx.isCurrent || ctx.isCurrent())) {
            if (isWsAuthRevocationClose(closeCode, closeReason)) {
              this.authHalted = true;
              this.lastConnectArgs = null;
              this.cleanupTimers();
              callbacks.onAuthHalted?.({ closeCode, reason: closeReason });
              callbacks.onDisconnect?.();
              return;
            }
            callbacks.onDisconnect?.();
            if (autoReconnect && this.lastConnectArgs && !this.authHalted) {
              this.scheduleReconnect();
            }
          }
        };

        socket.addEventListener("error", (ev: unknown) => {
          const rec =
            ev && typeof ev === "object"
              ? (ev as { message?: unknown; error?: { message?: unknown } })
              : null;
          const msg =
            typeof rec?.message === "string"
              ? rec.message
              : typeof rec?.error?.message === "string"
                ? rec.error.message
                : undefined;
          handleClose(true, undefined, msg);
        });
        socket.addEventListener("close", (ev: unknown) => {
          const rec =
            ev && typeof ev === "object"
              ? (ev as { code?: unknown; reason?: unknown })
              : null;
          const code = typeof rec?.code === "number" ? rec.code : undefined;
          const reason = typeof rec?.reason === "string" ? rec.reason : undefined;
          handleClose(false, code, reason);
        });
      } catch {
        logWsAudit("ws_hibernation_error", null);
        this.disconnect();
        resolve(false);
      }
    });
  }

  private scheduleReconnect(): void {
    if (
      this.closedExplicitly ||
      this.authHalted ||
      this.reconnectTimer ||
      !this.lastConnectArgs
    ) {
      return;
    }
    const delayMs = computeWsReconnectDelayMs(
      this.reconnectAttempt,
      this.lastConnectArgs.randomFn,
    );
    this.reconnectAttempt += 1;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (this.closedExplicitly || this.authHalted || !this.lastConnectArgs) {
        return;
      }
      const args = this.lastConnectArgs;
      void this.openSocketOnce(
        args.ctx,
        args.activeAccountBlindId,
        args.callbacks,
        args.autoReconnect,
        args.keepaliveIntervalMs,
        args.pongTimeoutMs,
      );
    }, delayMs);
    this.reconnectTimer.unref?.();
  }

  private cleanupKeepalive(): void {
    if (this.keepaliveTimer) {
      clearInterval(this.keepaliveTimer);
      this.keepaliveTimer = null;
    }
    if (this.pongWatchdogTimer) {
      clearTimeout(this.pongWatchdogTimer);
      this.pongWatchdogTimer = null;
    }
  }

  private cleanupTimers(): void {
    this.cleanupKeepalive();
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  public disconnect(): void {
    this.closedExplicitly = true;
    this.lastConnectArgs = null;
    this.cleanupTimers();
    if (this.ws) {
      try {
        this.ws.close();
      } catch {
        // Ignore
      }
      this.ws = null;
    }
  }
}
