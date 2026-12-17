import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline/promises";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import {
  computeAccountBlindId, computePayloadHash, deriveFamilyKeys, encryptE2eeBlob, unwrapSecretWithOwnerKey,
} from "../packages/core/src/crypto-e2ee.ts";
import { UuidV4Schema } from "../packages/core/src/schemas.ts";
import { enrollDeviceWithFamilyHub, getEnrollmentEnvelope, sendStatelessSyncPulse, SyncHttpError } from "../packages/core/src/sync-client.ts";
import { LocalStateDatabase } from "../packages/core/src/transcript-scanner.ts";
import { officeOrigin } from "./lan.mjs";

// Use the plugin's transport and queue without opening any desktop profile.
export async function bindTestDevice({ origin, familyId, passkey, email, enrollmentCode, dir, fetchImpl }) {
  UuidV4Schema.parse(familyId);
  if (!/^[a-z0-9._+-]+@example\.invalid$/i.test(email)) throw new Error("Use a synthetic @example.invalid member");
  if (!/^agy-enroll-v1-[A-Za-z0-9_-]{1,240}$/.test(enrollmentCode)) throw new Error("Expected a test enrollment code");
  const pair = await crypto.subtle.generateKey("Ed25519", false, ["sign", "verify"]);
  const ctx = {
    hubApiBaseUrl: origin, familyId, deviceId: crypto.randomUUID(), ed25519PrivateKey: pair.privateKey,
    auditFilePath: join(dir, "audit.jsonl"), detectSystemProxy: false, fetchImpl,
    officeTestOrigin: origin.startsWith("http:") ? origin : undefined,
  };
  const publicKeySpkiB64 = Buffer.from(await crypto.subtle.exportKey("spki", pair.publicKey)).toString("base64");
  const wrapping = await deriveFamilyKeys(passkey, familyId);
  let stable;
  try {
    const { wrappedDataKeyBlob } = await enrollDeviceWithFamilyHub({ ...ctx, enrollmentCode, publicKeySpkiB64 });
    if (!wrappedDataKeyBlob || await getEnrollmentEnvelope({ ...ctx, ctx }) !== wrappedDataKeyBlob) {
      throw new Error("Signed key verification failed");
    }
    stable = await unwrapSecretWithOwnerKey(wrapping.kE2ee, wrappedDataKeyBlob, "family_data_key", familyId);
  } finally {
    wrapping.zeroizeMasterKey();
  }
  const keys = await deriveFamilyKeys(stable.familyKey, familyId);
  keys.zeroizeMasterKey();
  const activeAccountBlindId = await computeAccountBlindId(keys.kBlind, email);
  const stateDb = new LocalStateDatabase(dir);
  let knownPolicyRevision = 0;

  // One encrypted synthetic usage event per sample. The core owns retries and ACKs.
  async function sample() {
    const eventId = randomBytes(32).toString("hex");
    const occurredMinuteMs = Math.floor(Date.now() / 60000) * 60000;
    const event = {
      eventId, occurredMinuteMs, accountBlindId: activeAccountBlindId, bucketId: "3p-5h",
      windowResetAtMs: occurredMinuteMs + 5 * 3600000, totalTokens: 3, costMicroUsd: 1, pricingStatus: "priced",
      e2eeDetailBlob: await encryptE2eeBlob(keys.kE2ee, { model: "office-test", in: 2, out: 1 }, {
        familyId, recordType: "event_detail", accountBlindId: activeAccountBlindId, eventId, occurredMinuteMs,
      }),
    };
    event.payloadHash = await computePayloadHash(event);
    stateDb.db.prepare(`INSERT INTO outbound_events_queue
      (event_id, account_blind_id, bucket_id, occurred_minute_ms, payload_json, payload_hash, retry_count, next_retry_at_ms)
      VALUES (?, ?, ?, ?, ?, ?, 0, 0)`).run(eventId, activeAccountBlindId, event.bucketId, occurredMinuteMs,
        JSON.stringify(event), event.payloadHash);
  }

  async function pulse() {
    const result = await sendStatelessSyncPulse({
      ctx, mode: "authorized_family", activeAccountBlindId, knownPolicyRevision, buckets: [], stateDb,
    });
    if (!result.response?.accountMatched) throw new Error("Test member mismatch");
    knownPolicyRevision = result.response.policyRevision;
    return result;
  }
  return { deviceId: ctx.deviceId, sample, pulse, close: () => stateDb.close() };
}

export async function runDevice(device, signal, interval = 15000) {
  let failures = 0;
  let nextSample = 0;
  while (!signal.aborted) {
    if (Date.now() >= nextSample) {
      await device.sample();
      nextSample = Date.now() + 60000;
    }
    try {
      const result = await device.pulse();
      failures = 0;
      console.log("Pulse OK, policy", result.response.policyRevision, "events synced", result.syncedEventsCount);
    } catch (error) {
      const transient = error instanceof SyncHttpError
        ? error.statusCode >= 500 || [408, 429].includes(error.statusCode)
        : error.name === "AbortError" || error.name === "TimeoutError" || error instanceof TypeError && !!error.cause;
      if (!transient) throw error;
      failures++;
      console.warn("Temporary sync failure, reconnecting");
    }
    await delay(Math.min(60000, interval * 2 ** Math.min(failures, 2)), null, { signal })
      .catch(error => { if (!signal.aborted) throw error; });
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  if (process.argv[2] !== "--office-http") throw new Error("Explicit --office-http required");
  if (process.env.NODE_USE_ENV_PROXY === "1" || process.execArgv.includes("--use-env-proxy") ||
      process.env.NODE_OPTIONS?.includes("--use-env-proxy")) throw new Error("Disable Node environment proxies");
  const origin = officeOrigin(process.argv[3], Number(process.argv[4] || 18787));
  const input = createInterface({ input: process.stdin, output: process.stdout });
  const stop = new AbortController();
  const dir = mkdtempSync(join(tmpdir(), "office-device-"));
  let device;
  try {
    console.warn("HTTP TEST ONLY. Use disposable credentials. Input is visible.");
    const familyId = (await input.question("Family ID: ")).trim();
    const email = (await input.question("Member @example.invalid: ")).trim();
    const passkey = (await input.question("Test family key: ")).trim();
    const enrollmentCode = (await input.question("Enrollment code: ")).trim();
    input.close();
    for (const event of ["SIGINT", "SIGTERM"]) process.once(event, () => stop.abort());
    device = await bindTestDevice({ origin, familyId, email, passkey, enrollmentCode, dir });
    console.log("Bound test device", device.deviceId);
    await runDevice(device, stop.signal);
  } catch (error) {
    console.error("Office device failed", error.statusCode ?? error.name);
    process.exitCode = 1;
  } finally {
    input.close();
    device?.close();
    rmSync(dir, { recursive: true, force: true });
  }
}
