// Run only in the disposable Linux container described in README.md.
import assert from "node:assert/strict";
import { promisify } from "node:util";
import { execFile, execFileSync } from "node:child_process";
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { networkInterfaces } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { deriveFamilyKeys, computeAccountBlindId, deriveOwnerKeys, wrapSecretWithOwnerKey,
  generateOwnerAsymmetricKeyPair, decryptE2eeBlob } from "../packages/core/src/crypto-e2ee.ts";
import { startNodeServer } from "../packages/server-node/src/server.mjs";
import { officeOrigin } from "./lan.mjs";

assert.ok(process.platform === "linux" && existsSync("/.dockerenv") && process.env.OFFICE_TEST_CONTAINER === "1");
const require = createRequire(new URL("../packages/mcp-app/package.json", import.meta.url));
const { Client } = require("@modelcontextprotocol/sdk/client/index.js");
const { StdioClientTransport } = require("@modelcontextprotocol/sdk/client/stdio.js");
const base = mkdtempSync("/tmp/plugin-office-");
const profile = join(base, ".local/state/agy-fc-office-test");
const home = join(profile, "home");
const root = join(home, ".gemini/config/plugins/agy-fc-test");
const state = join(profile, "state");
const pin = join(state, "office-http-origin.txt");
const host = networkInterfaces().eth0.find(x => x.family === "IPv4").address;
const origin = officeOrigin(host);
execFileSync(process.execPath, ["office-http/install-plugin.mjs", "--office-http", host], {
  env: { HOME: base, PATH: process.env.PATH },
});
const familyId = crypto.randomUUID();
const email = "test@example.invalid";
const passkey = crypto.randomUUID();
const dataKey = crypto.randomUUID();
const keys = await deriveFamilyKeys(dataKey, familyId);
const account = await computeAccountBlindId(keys.kBlind, email);
const conversationId = crypto.randomUUID();
const logs = join(home, ".gemini/antigravity/brain", conversationId, ".system_generated/logs");
mkdirSync(logs, { recursive: true });

// Only the host identity and local conversation APIs are simulated.
const ls = createServer((req, res) => {
  const method = req.url.split("/").pop();
  const data = {
    GetUserStatus: { userStatus: { email, userTier: { id: "pro", name: "Pro" } } },
    ListConversations: { conversations: [{ conversationId, state: { runState: "RUN_STATE_IDLE" } }] },
    RetrieveUserQuotaSummary: { response: { groups: [] } },
  };
  res.setHeader("Content-Type", "application/json");
  res.end(JSON.stringify(data[method] ?? {}));
});
await new Promise(resolve => ls.listen(0, "127.0.0.1", resolve));
const env = {
  HOME: home, PATH: process.env.PATH, AGY_FC_PLUGIN_ROOT: root, AGY_FC_OFFICE_PROFILE: "1", AGY_FC_DATA_DIR_OVERRIDE: state,
  AGY_FC_APP_STORAGE_PATH: join(home, "app_storage.json"),
  ANTIGRAVITY_LS_ADDRESS: "http://127.0.0.1:" + ls.address().port, ANTIGRAVITY_CSRF_TOKEN: crypto.randomUUID(),
};
writeFileSync(env.AGY_FC_APP_STORAGE_PATH, JSON.stringify({ "agy.onboarding.lastLoginUsername": email }));

const hub = await startNodeServer({ host, port: 18787, dbPath: ":memory:", publicHost: host,
  dashboardAdminToken: "", trustProxy: "", singleOriginMode: "true", realtimeDisabled: "true" });
const requests = [];
let offline = false;
hub.server.prependListener("request", req => {
  if (!req.url.startsWith("/api/v1/agent/") && !req.url.startsWith("/api/v1/sync/")) return;
  if (offline && req.url.endsWith("/sync/pulse")) { req.socket.destroy(); return; }
  let body = "";
  req.on("data", chunk => { body += chunk; });
  req.on("end", () => requests.push({ url: req.url, body: body ? JSON.parse(body) : null }));
});
async function post(path, body) {
  const response = await fetch(origin + "/api/v1/dashboard/" + path, {
    method: "POST", redirect: "error", headers: {
      "Content-Type": "application/json", "X-Requested-With": "agy-fc-dashboard",
      "X-Agy-Admin-Token": hub.dashboardAdminToken, Origin: origin,
    }, body: JSON.stringify(body),
  });
  assert.ok(response.ok, path + " HTTP " + response.status);
  return response.json();
}
const client = new Client({ name: "office-plugin-test", version: "1" });
async function call(name, args = {}) {
  const result = await client.callTool({ name, arguments: args });
  assert.ok(!result.isError, name + " failed");
  return result.structuredContent;
}
const pulses = () => requests.filter(r => r.url === "/api/v1/sync/pulse");
const snapshot = () => JSON.parse(readFileSync(join(state, "quota-state.json"), "utf8"));
function addStep(index) {
  appendFileSync(join(logs, "transcript_full.jsonl"), JSON.stringify({
    type: "PLANNER_RESPONSE", status: "DONE", step_index: index, created_at: new Date().toISOString(),
    model: "claude-opus-4-6", input_tokens: 1200, output_tokens: 80,
  }) + "\n");
}
try {
  await post("bootstrap", { familyId, adminAccountBlindId: account, privacyMode: "e2ee_strict" });
  const family = await deriveFamilyKeys(passkey, familyId);
  const owner = await deriveOwnerKeys(crypto.randomUUID(), familyId);
  const pair = await generateOwnerAsymmetricKeyPair();
  await post("v2-keys", {
    wrappedDataKeyBlob: await wrapSecretWithOwnerKey(family.kE2ee, { familyKey: dataKey }, "family_data_key", familyId),
    memberAuthProofHex: family.memberAuthProofHex, ownerAuthProofHex: owner.ownerAuthProofHex,
    adminPublicKeySpkiB64: pair.publicKeySpkiB64,
    wrappedAdminPrivateKeyBlob: await wrapSecretWithOwnerKey(owner.kOwnerWrap,
      { privateKey: Buffer.from(pair.privateKeyPkcs8Bytes).toString("base64") }, "owner_ecdh_priv", familyId),
    wrappedFamilyKeyForOwnerBlob: await wrapSecretWithOwnerKey(owner.kOwnerWrap, { familyKey: passkey }, "owner_family_key", familyId),
  });
  const { enrollmentCode } = await post("enroll-code", { ttlSeconds: 3600, boundAccountBlindId: account });
  const raw = "agy-join://v1/" + Buffer.from(JSON.stringify({
    v: 1, familyId, enrollmentCode, endpointUrl: origin, dashboardUrl: origin,
  })).toString("base64url");
  assert.equal(readFileSync(pin, "utf8").trim(), origin);
  await client.connect(new StdioClientTransport({ command: process.execPath, args: [join(root, "dist/mcp-app/server.mjs")], env }));
  // An invitation cannot grant itself plaintext access or change the administrator-pinned address.
  const denyJoin = async invitation => {
    const result = await client.callTool({ name: "ui_parse_join_package", arguments: { raw: invitation, testConnection: true } });
    assert.equal(result.isError, true);
  };
  rmSync(pin);
  await denyJoin(raw);
  writeFileSync(pin, origin);
  const wrong = "agy-join://v1/" + Buffer.from(JSON.stringify({
    v: 1, familyId, enrollmentCode, endpointUrl: origin, dashboardUrl: "http://192.168.20.3:18787",
  })).toString("base64url");
  await denyJoin(wrong);
  assert.equal(requests.length, 0);
  const parsed = await call("ui_parse_join_package", { raw, testConnection: true });
  assert.ok(parsed.connectionTest.reachable);
  const joined = await call("ui_enroll_hub", { joinPackage: raw, familyPasskey: passkey });
  assert.ok(joined.enrollment.enrolled);
  assert.equal(joined.state.hub.officeTestOrigin, origin);
  assert.equal(snapshot().mode, "authorized_family");
  assert.equal(snapshot().localIntegrityStatus, "verified");
  assert.ok(requests.some(r => r.url.endsWith("/identity-probe")));
  assert.equal(pulses().length, 1);
  console.log("Installed bundle enrolled, identity verified, first pulse accepted");
  addStep(1);
  await promisify(execFile)(process.execPath, [join(root, "dist/hooks/sync-detached.mjs"), "--mode", "sync"], { env });
  assert.equal(pulses().length, 2);
  const event = pulses().at(-1).body.eventsBatch[0];
  assert.ok(event?.e2eeDetailBlob);
  const detail = await decryptE2eeBlob(keys.kE2ee, event.e2eeDetailBlob, {
    familyId, recordType: "event_detail", accountBlindId: account, eventId: event.eventId, occurredMinuteMs: event.occurredMinuteMs,
  });
  assert.equal(detail.in, 1200);
  assert.equal(detail.out, 80);
  console.log("Detached worker uploaded decryptable synthetic usage");
  addStep(2);
  offline = true;
  await call("ui_refresh");
  assert.ok(snapshot().syncHealth.consecutiveFailures > 0);
  offline = false;
  const before = pulses().length;
  for (let i = 0; i < 70 && !pulses().slice(before).some(r => r.body.eventsBatch.length); i++) await delay(1000);
  assert.ok(pulses().length > before);
  assert.equal(snapshot().mode, "authorized_family");
  assert.ok(pulses().at(-1).body.eventsBatch.some(e => e.eventId !== event.eventId));
  await hub.runAlarmsNow(true);
  const detailResponse = await fetch(origin + "/api/v1/dashboard/members/" + account + "/detail", {
    headers: { "X-Agy-Admin-Token": hub.dashboardAdminToken },
  });
  assert.equal(detailResponse.status, 200);
  const days = (await detailResponse.json()).daily7d;
  assert.equal(days.reduce((n, day) => n + day.totalTokens, 0), 2560);
  rmSync(pin);
  const count = requests.length;
  await call("ui_refresh");
  assert.equal(requests.length, count);
  console.log("Automatic recovery and opt-out verified");
} finally {
  await client.close();
  ls.close();
  await hub.close();
  rmSync(base, { recursive: true, force: true });
}
