import { enrollDeviceWithFamilyHub, getEnrollmentEnvelope } from "../packages/core/src/sync-client.ts";
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import http from "node:http";
import https from "node:https";
import { chromium } from "playwright-core";
import { startNodeServer } from "../packages/server-node/src/server.mjs";
import { DASHBOARD_JS } from "../packages/cf-hub/src/web-assets.ts";
import { setDefaultCACertificates, getCACertificates } from "node:tls";
import { validateOutboundTargetUrl } from "../packages/core/src/outbound-auditor.ts";
import { bindTestDevice, runDevice } from "./device.mjs";
import { officeOptions } from "./start.mjs";

// Check the default Node entry without the memory database's HTTP exception.
test("normal service redirects dashboards and refuses cleartext agent traffic", async t => {
  const dir = mkdtempSync(join(tmpdir(), "https-test-"));
  const server = await startNodeServer({
    host: "127.0.0.1", port: 0, dbPath: join(dir, "fresh.db"), disableBackgroundJobs: true,
    trustProxy: "", allowInsecureHttp: "", dashboardAdminToken: "", serverAccessPepper: "",
    ephemeralRlSecret: "", publicHost: "office.test", dashboardHost: "", agentApiHost: "",
    singleOriginMode: "true", webhookEncryptionKey: "", cfAccessTeamDomain: "",
    cfAccessAud: "", requireCloudflareAccessEdge: "", realtimeDisabled: "true",
  });
  t.after(async () => {
    await server.close();
    rmSync(dir, { recursive: true });
  });
  const read = path => new Promise((resolve, reject) => {
    http.get({ host: "127.0.0.1", port: server.port, path,
      headers: { host: "office.test", "x-forwarded-proto": "https" } }, res => {
      res.resume();
      resolve(res);
    }).on("error", reject);
  });
  const script = await read("/app.js");
  assert.equal(script.statusCode, 308);
  assert.equal(script.headers.location, "https://office.test/app.js");
  assert.equal((await read("/api/v1/agent/enrollment-key")).statusCode, 403);
});

// Keep all sockets on loopback. Use a non-localhost origin so Chrome withholds WebCrypto.
test("HTTP dashboard and native HTTPS interoperability", async t => {
  const opts = await officeOptions("192.168.10.2");
  const req = { socket: { localPort: 18787, remoteAddress: "10.0.1.3" } };
  const target = new URL("http://192.168.10.2:18787/");
  assert.ok(opts.accept(req, target));
  assert.ok(!opts.accept(req, new URL("http://example.org:18787/")));
  assert.ok(!opts.accept(req, new URL("http://192.168.10.2:8787/")));
  await assert.rejects(officeOptions("192.168.10.2", 8787));
  req.socket.remoteAddress = "203.0.113.4";
  assert.ok(!opts.accept(req, target));
  await assert.rejects(officeOptions("0.0.0.0"));

  const inst = await startNodeServer({
    host: "127.0.0.1", port: 0, dbPath: ":memory:", trustProxy: "true",
    officeHttp: { ...opts, accept: (_, url) => ["office.test", "127.0.0.1"].includes(url.hostname) },
    dashboardAdminToken: "", serverAccessPepper: "", ephemeralRlSecret: "",
    publicHost: "", dashboardHost: "", agentApiHost: "", singleOriginMode: "true",
    webhookEncryptionKey: "", cfAccessTeamDomain: "", cfAccessAud: "",
    requireCloudflareAccessEdge: "", realtimeDisabled: "true", allowInsecureHttp: "true",
  });
  t.after(() => inst.close());
  const dir = mkdtempSync(join(tmpdir(), "office-test-"));
  t.after(() => rmSync(dir, { recursive: true }));
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
    "-subj", "/CN=office.test", "-addext", "subjectAltName=IP:127.0.0.1,DNS:office.test", "-keyout", "key", "-out", "cert"], { cwd: dir, stdio: "ignore" });
  const tls = https.createServer({ key: readFileSync(join(dir, "key")), cert: readFileSync(join(dir, "cert")) }, (incoming, res) => {
    const proxy = http.request({ host: "127.0.0.1", port: inst.port, method: incoming.method,
      path: incoming.url, headers: { ...incoming.headers, "x-forwarded-proto": "https" } }, upstream => {
      res.writeHead(upstream.statusCode, upstream.headers);
      upstream.pipe(res);
    });
    incoming.pipe(proxy);
  });
  await new Promise(resolve => tls.listen(0, "127.0.0.1", resolve));
  t.after(() => tls.close());
  const browser = await chromium.launch({ channel: "chrome",
    args: ["--no-proxy-server", "--host-resolver-rules=MAP office.test 127.0.0.1"] });
  t.after(() => browser.close());
  const errors = [];
  async function pageFor(secure) {
    const page = await browser.newPage({ ignoreHTTPSErrors: true });
    page.setDefaultTimeout(15000);
    page.on("pageerror", err => { errors.push(err.message); console.error(err.message); });
    const origin = secure ? "https://office.test:" + tls.address().port : "http://office.test:" + inst.port;
    const script = page.waitForResponse(origin + "/app.js");
    await page.goto(origin);
    const response = await script;
    if (secure) assert.ok(await response.text() === DASHBOARD_JS);
    else assert.equal(response.headers()["cache-control"], "no-store");
    assert.deepEqual(await page.evaluate(() => [isSecureContext, !!window.crypto.subtle]), [secure, secure]);
    assert.equal(await page.getByText("仅限办公室 HTTP 测试", { exact: false }).count(), secure ? 0 : 1);
    return page;
  }

  const page = await pageFor(false);
  const submit = (p, id, value) => p.evaluate(([id, value]) => {
    const input = document.getElementById(id);
    input.value = value;
    input.form.requestSubmit();
  }, [id, value]);
  const responseFor = (p, path) => p.waitForResponse(r => new URL(r.url()).pathname === "/api/v1/dashboard/" + path);
  const summary = page.waitForResponse(r => r.url().endsWith("/summary") && !!r.request().headers()["x-agy-admin-token"]);
  await submit(page, "input-admin-token", inst.dashboardAdminToken);
  assert.ok((await (await summary).json()).needsBootstrap);
  await page.waitForFunction(() => document.querySelector("#input-passkey").value.length > 16);
  const familyId = await page.inputValue("#input-family-id");
  assert.match(familyId, /^[0-9a-f-]{14}4[0-9a-f-]{3}-[89ab][0-9a-f-]{16}$/);
  await page.fill("#boot-admin-nickname", "Test Admin");
  const boot = responseFor(page, "bootstrap");
  await submit(page, "boot-admin-email", "admin@example.invalid");
  const bootRes = await boot;
  assert.ok(bootRes.ok());
  const { adminAccountBlindId, e2eeProfileBlob } = bootRes.request().postDataJSON();
  assert.match(e2eeProfileBlob, /^v1\./);
  const ack = async () => {
    await page.check("#modal-backup-ack-cb");
    await page.click("#app-modal-foot button");
  };
  const members = responseFor(page, "members");
  await ack();
  assert.ok((await members).ok());
  await page.evaluate(() => document.querySelector("#btn-gen-dual-keys").click());
  const family = await page.inputValue("#v2-setup-family-key");
  const owner = await page.inputValue("#v2-setup-owner-key");
  await page.evaluate(() => document.querySelector("#btn-save-dual-keys").click());
  const saved = responseFor(page, "v2-keys");
  await ack();
  assert.ok((await saved).ok());

  // New contexts have no admin token or cached authentication.
  for (const secure of [false, true]) {
    for (const [role, key] of [["family", family], ["owner", owner]]) {
      const login = await pageFor(secure);
      const result = login.waitForResponse(r => r.url().endsWith("/summary") && !!r.request().headers()["x-agy-" + role + "-proof"]);
      await submit(login, "input-login-" + role + "-key", key);
      const resp = await result;
      assert.equal(resp.status(), 200);
      assert.ok(resp.request().headers()["x-agy-" + role + "-proof"]);
      assert.equal((await resp.json()).family.familyId, familyId);
      await login.close();
    }
  }

  const denied = await pageFor(false);
  const deniedResponse = denied.waitForResponse(r => r.url().endsWith("/summary") && !!r.request().headers()["x-agy-owner-proof"]);
  await submit(denied, "input-login-owner-key", owner + "-wrong");
  assert.equal((await deniedResponse).status(), 401);
  await denied.close();

  const issueCode = () => page.evaluate(async ({ token, account }) => {
    const response = await fetch("/api/v1/dashboard/enroll-code", {
      method: "POST", headers: { "Content-Type": "application/json", "X-Requested-With": "agy-fc-dashboard", "X-Agy-Admin-Token": token },
      body: JSON.stringify({ ttlSeconds: 3600, boundAccountBlindId: account }),
    });
    return (await response.json()).enrollmentCode;
  }, { token: inst.dashboardAdminToken, account: adminAccountBlindId });
  const code = await issueCode();
  assert.ok(code);
  assert.equal(await page.evaluate(async () => (await fetch("/api/v1/agent/enroll", { method: "POST" })).status), 403);
  const kp = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const publicKeySpkiB64 = Buffer.from(await crypto.subtle.exportKey("spki", kp.publicKey)).toString("base64");
  // Use the actual Node agent on its sanctioned loopback transport. Browser
  // requests to agent routes must remain forbidden.
  const ctx = {
    hubApiBaseUrl: "http://127.0.0.1:" + inst.port, familyId,
    deviceId: crypto.randomUUID(), ed25519PrivateKey: kp.privateKey,
    auditFilePath: join(dir, "audit.jsonl"), allowLocalhostHttp: true, detectSystemProxy: false,
  };
  const enrollment = await enrollDeviceWithFamilyHub({ ...ctx, enrollmentCode: code, publicKeySpkiB64 });
  assert.ok(enrollment.enrolled && enrollment.wrappedDataKeyBlob);
  assert.equal(await getEnrollmentEnvelope({ ...ctx, ctx }), enrollment.wrappedDataKeyBlob);
  await assert.rejects(enrollDeviceWithFamilyHub({ ...ctx, deviceId: crypto.randomUUID(), enrollmentCode: code, publicKeySpkiB64 }));

  // Exercise the real signed transport. Redirect only the test TCP destination to loopback.
  const origin = "http://192.168.10.2:18787";
  const params = { origin, familyId, passkey: family, email: "admin@example.invalid" };
  const drop = http.createServer(req => req.socket.destroy());
  await new Promise(resolve => drop.listen(0, "127.0.0.1", resolve));
  t.after(() => drop.close());
  let offline = false;
  let lastPulse;
  const fetchImpl = (url, init) => {
    assert.equal(new URL(url).origin, origin);
    assert.equal(init.redirect, "error");
    if (url.endsWith("/sync/pulse")) {
      lastPulse = init;
      assert.ok(!init.body.includes("office-test") && !init.body.includes(params.email));
      for (const event of JSON.parse(init.body).eventsBatch) assert.match(event.e2eeDetailBlob, /^v1\./);
    }
    const target = offline ? "http://127.0.0.1:" + drop.address().port : ctx.hubApiBaseUrl;
    return fetch(url.replace(origin, target), init);
  };
  const connect = async (override = {}) => {
    const device = await bindTestDevice({ ...params, fetchImpl, dir: mkdtempSync(join(dir, "client-")),
      enrollmentCode: override.enrollmentCode ?? await issueCode(), ...override });
    t.after(() => device.close());
    return device;
  };
  const probeCode = await issueCode();
  const first = await connect({ enrollmentCode: probeCode });
  await assert.rejects(connect({ enrollmentCode: probeCode }), /HTTP 4/);
  const second = await connect();
  assert.notEqual(first.deviceId, second.deviceId);
  await Promise.all([first.sample(), second.sample()]);
  for (const result of await Promise.all([first.pulse(), second.pulse()])) {
    assert.equal(result.response.ack.inserted, 1);
    assert.equal(result.syncedEventsCount, 1);
  }
  assert.equal((await second.pulse()).syncedEventsCount, 0);

  const endpoint = ctx.hubApiBaseUrl + "/api/v1/sync/pulse";
  assert.equal((await fetch(endpoint, lastPulse)).status, 409);
  const badHeaders = { ...lastPulse.headers, "X-Agy-Nonce": crypto.randomUUID().replaceAll("-", "") };
  assert.equal((await fetch(endpoint, { ...lastPulse, headers: badHeaders })).status, 401);

  // Lose both inner attempts, restore connectivity and wait for the real queue backoff.
  const stop = new AbortController();
  const timeout = setTimeout(() => stop.abort(), 40000);
  t.after(() => clearTimeout(timeout));
  offline = true;
  let recovered = false;
  await runDevice({ sample: first.sample, async pulse() {
    try {
      const result = await first.pulse();
      if (result.syncedEventsCount === 1) {
        recovered = true;
        stop.abort();
      }
      return result;
    } finally { offline = false; }
  } }, stop.signal, 3000);
  clearTimeout(timeout);
  assert.ok(recovered);
  assert.equal((await first.pulse()).syncedEventsCount, 0);

  // Trust only this fixture CA for the Node HTTPS request; retain certificate validation.
  const previous = getCACertificates();
  try {
    setDefaultCACertificates([readFileSync(join(dir, "cert"), "utf8")]);
    const secure = await connect({ origin: "https://127.0.0.1:" + tls.address().port, fetchImpl: undefined });
    await secure.sample();
    assert.equal((await secure.pulse()).response.ack.inserted, 1);
  } finally { setDefaultCACertificates(previous); }

  // Verify the four accepted samples reached the actual server rollup.
  await inst.runAlarmsNow(true);
  const detail = await fetch(ctx.hubApiBaseUrl + "/api/v1/dashboard/members/" + adminAccountBlindId + "/detail", {
    headers: { "X-Agy-Admin-Token": inst.dashboardAdminToken },
  });
  assert.equal(detail.status, 200);
  assert.equal((await detail.json()).daily7d.reduce((sum, day) => sum + day.totalTokens, 0), 12);

  // Cross-decrypt both directions, including a PKCS#8 round trip, with real browser modules.
  const native = await pageFor(true);
  for (const [sender, receiver] of [[page, native], [native, page]]) {
    const packet = await sender.evaluate(async ({ family, familyId }) => {
      const m = await import("/app.js");
      const keys = await m.deriveFamilyKeys(family, familyId);
      const pair = await m.generateOwnerAsymmetricKeyPair();
      const aad = new Uint8Array([3, 4]);
      const raw = crypto.getRandomValues(new Uint8Array(32));
      const roomKey = await m.wrapRoomKeyForMember(raw, pair.publicKeyJwkStr, aad);
      const chat = await m.unwrapRoomKeyForMember(pair.privateKey, roomKey, aad);
      return {
        proof: keys.memberAuthProofHex,
        blind: await m.computeAccountBlindId(keys.kBlind, "test@example.invalid"),
        blob: await m.encryptE2eeObject(keys.kE2ee, aad, { test: 1 }),
        roomKey, privateKey: pair.privateKeyPkcs8B64,
        message: await m.encryptE2eeObject(chat, aad, { test: 2 }),
      };
    }, { family, familyId });
    const ok = await receiver.evaluate(async ({ packet, family, familyId }) => {
      const m = await import("/app.js");
      const keys = await m.deriveFamilyKeys(family, familyId);
      const aad = new Uint8Array([3, 4]);
      const secret = await m.importOwnerEcdhPrivateKey(packet.privateKey);
      const chat = await m.unwrapRoomKeyForMember(secret, packet.roomKey, aad);
      return keys.memberAuthProofHex === packet.proof &&
        await m.computeAccountBlindId(keys.kBlind, "test@example.invalid") === packet.blind &&
        (await m.decryptE2eeObject(keys.kE2ee, aad, packet.blob))?.test === 1 &&
        (await m.decryptE2eeObject(chat, aad, packet.message))?.test === 2 &&
        await m.decryptE2eeObject(keys.kE2ee, new Uint8Array([4]), packet.blob) === null;
    }, { packet, family, familyId });
    assert.ok(ok);
  }
  assert.deepEqual(errors, []);
});

test("office HTTP requires a pinned private origin and an agent route", () => {
  const path = "/api/v1/sync/pulse";
  const origin = "http://192.168.10.2:18787";
  assert.throws(() => validateOutboundTargetUrl(origin + path, { allowLocalhostHttp: true }));
  assert.doesNotThrow(() => validateOutboundTargetUrl(origin + path, { officeTestOrigin: origin }));
  for (const target of ["http://example.com:18787", "http://172.32.0.1:18787", "http://127.0.0.1:18787",
    "http://10.0.0.1:8787", "http://10.0.0.1:80", "ws://10.0.0.1:18787"]) {
    assert.throws(() => validateOutboundTargetUrl(target + path, { officeTestOrigin: target }));
  }
  for (const url of [origin + "/api/v1/dashboard/summary", origin + path + "#x", "http://10.0.0.2:18787" + path]) {
    assert.throws(() => validateOutboundTargetUrl(url, { officeTestOrigin: origin }));
  }
});
