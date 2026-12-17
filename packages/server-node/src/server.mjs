#!/usr/bin/env node
// Zero-dependency Node 22+ HTTP server for Docker & self-hosted deployments.
// Reuses 100% of `@agy-family-control/cf-hub`'s modular core (E2EE, Ed25519 auth,
// FamilyHubDO, Zero-PII forensics, 6-channel webhooks, 3-tier ETag pricing sync).

import { randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createD1SqliteAdapter, DEFAULT_MIGRATIONS_DIR } from "./db-sqlite.mjs";
import { createNodeFamilyHubNamespace } from "./do-sqlite.mjs";

const PROXY_HEADERS_ALL = new Set([
  "cf-connecting-ip",
  "cf-ipcountry",
  "x-forwarded-for",
  "x-real-ip",
  "x-forwarded-host",
  "x-forwarded-proto",
]);
const SAFE_HOST_RE = /^[A-Za-z0-9.\-:\[\]]{1,255}$/;
const ERROR_HEADERS = Object.freeze({"Content-Type":"application/json; charset=utf-8", "Cache-Control":"no-store", "X-Content-Type-Options":"nosniff"});
const MAX_HTTP_BODY_BYTES = 256 * 1024;

function randomHexSecret(bytes = 24) {
  return randomBytes(bytes).toString("hex");
}

/**
 * Starts the self-hosted Node 22+ HTTP server backed by `node:sqlite`.
 */
export async function startNodeServer({
  port = Number(process.env.PORT || 8787),
  host = process.env.HOST || "0.0.0.0",
  dbPath = process.env.DB_PATH || resolve(process.cwd(), "data", "agy-family-control.db"),
  guidesDir = resolve(dirname(dbPath), "admin-guides"),
  migrationsDir = DEFAULT_MIGRATIONS_DIR,
  dashboardAdminToken = String(process.env.DASHBOARD_ADMIN_TOKEN || "").trim(),
  serverAccessPepper = String(process.env.SERVER_ACCESS_PEPPER || "").trim(),
  ephemeralRlSecret = String(process.env.EPHEMERAL_RL_SECRET || "").trim(),
  webhookEncryptionKey = String(process.env.WEBHOOK_ENCRYPTION_KEY || "").trim(),
  publicHost = String(process.env.PUBLIC_HOST || "").trim(),
  dashboardHost = String(process.env.DASHBOARD_HOST || "").trim(),
  agentApiHost = String(process.env.AGENT_API_HOST || "").trim(),
  singleOriginMode = String(process.env.SINGLE_ORIGIN_MODE || "").trim(),
  realtimeDisabled = String(process.env.REALTIME_DISABLED || "").trim(),
  cfAccessTeamDomain = String(process.env.CF_ACCESS_TEAM_DOMAIN || "").trim(),
  cfAccessAud = String(process.env.CF_ACCESS_AUD || "").trim(),
  requireCloudflareAccessEdge = String(
    process.env.REQUIRE_CLOUDFLARE_ACCESS_EDGE || "",
  ).trim(),
  trustProxy = process.env.TRUST_PROXY || "",
  allowInsecureHttp = String(process.env.ALLOW_INSECURE_HTTP || "").trim(),
  disableBackgroundJobs = dbPath === ":memory:",
  pricingFetchFn = undefined,
  webhookFetchFn = undefined,
  officeHttp = undefined,
} = {}) {
  const cfHubMod = await import("../../cf-hub/src/index.ts");
  const worker = cfHubMod.default;
  const FamilyHubDOClass = cfHubMod.FamilyHubDO;

  const effectiveAdminToken = dashboardAdminToken || randomHexSecret(24);
  const generatedAdminToken = !dashboardAdminToken;
  const effectivePepper = serverAccessPepper || randomHexSecret(32);
  const effectiveRlSecret = ephemeralRlSecret || randomHexSecret(32);

  const trustProxyMode = String(trustProxy === true ? "true" : trustProxy || "")
    .trim()
    .toLowerCase();
  const trustProxyEnabled = ["1", "true", "yes", "cloudflare"].includes(
    trustProxyMode,
  );
  const allowInsecureFlag =
    ["1", "true", "yes"].includes(allowInsecureHttp.toLowerCase()) ||
    dbPath === ":memory:";

  const d1 = await createD1SqliteAdapter({
    dbPath,
    migrationsDir,
    autoMigrate: true,
  });

  const doDataDir =
    dbPath === ":memory:" ? ":memory:" : resolve(dirname(dbPath), "do-state");
  const doNs = await createNodeFamilyHubNamespace({
    dataDir: doDataDir,
    FamilyHubDOClass,
  });

  const resolvedDashboardHost = dashboardHost || publicHost;
  const resolvedAgentApiHost = agentApiHost || publicHost;
  const hasDistinctDualHosts =
    Boolean(resolvedDashboardHost) &&
    Boolean(resolvedAgentApiHost) &&
    resolvedDashboardHost.toLowerCase() !== resolvedAgentApiHost.toLowerCase();
  const resolvedSingleOriginMode = singleOriginMode
    ? singleOriginMode
    : hasDistinctDualHosts
      ? "false"
      : "true";
  const resolvedRealtimeDisabled = realtimeDisabled || "true";

  const env = {
    DB: d1,
    ADMIN_GUIDES: {
      async get(key) {
        if (!["admin-zh-CN.pdf", "admin-en.pdf"].includes(key)) return null;
        try {
          return { body: await readFile(resolve(guidesDir, key)) };
        } catch (error) {
          if (error.code === "ENOENT") return null;
          throw error;
        }
      },
    },
    FAMILY_HUB: doNs,
    SINGLE_ORIGIN_MODE: resolvedSingleOriginMode,
    REALTIME_DISABLED: resolvedRealtimeDisabled,
    DASHBOARD_HOST: resolvedDashboardHost,
    AGENT_API_HOST: resolvedAgentApiHost,
    SERVER_ACCESS_PEPPER: effectivePepper,
    EPHEMERAL_RL_SECRET: effectiveRlSecret,
    DASHBOARD_ADMIN_TOKEN: effectiveAdminToken,
    ...(cfAccessTeamDomain
      ? { CF_ACCESS_TEAM_DOMAIN: cfAccessTeamDomain }
      : {}),
    ...(cfAccessAud ? { CF_ACCESS_AUD: cfAccessAud } : {}),
    ...(requireCloudflareAccessEdge
      ? { REQUIRE_CLOUDFLARE_ACCESS_EDGE: requireCloudflareAccessEdge }
      : {}),
    ...(webhookEncryptionKey
      ? { WEBHOOK_ENCRYPTION_KEY: webhookEncryptionKey }
      : {}),
    ...(allowInsecureFlag ? { ALLOW_INSECURE_HTTP_FOR_TESTS: "true" } : {}),
    ...(pricingFetchFn ? { __TEST_PRICING_FETCHER: pricingFetchFn } : {}),
    ...(webhookFetchFn ? { __TEST_WEBHOOK_FETCHER: webhookFetchFn } : {}),
  };
  doNs.bindEnv(env);

  const server = createServer(async (req, res) => {
    try {
      const rawPath = req.url || "/";
      if (
        !rawPath.startsWith("/") ||
        rawPath.startsWith("//") || rawPath.includes("\\") ||
        /[\r\n\0]/.test(rawPath)
      ) {
        res.writeHead(400, ERROR_HEADERS);
        res.end(JSON.stringify({ error: "invalid_request_url" }));
        return;
      }

      const rawProto = trustProxyEnabled
        ? String(req.headers["x-forwarded-proto"] || "")
            .split(",")[0]
            .trim()
            .toLowerCase()
        : "";
      const proto = rawProto === "https" || rawProto === "http" ? rawProto : "http";
      const candidateHost = String(
        (trustProxyEnabled ? req.headers["x-forwarded-host"] : "") ||
          req.headers.host ||
          "",
      )
        .split(",")[0]
        .trim();
      const base = `${proto}://${candidateHost}`;
      if (!SAFE_HOST_RE.test(candidateHost) || !URL.canParse(base) || !URL.canParse(rawPath, base)) {
        res.writeHead(400, ERROR_HEADERS);
        res.end(JSON.stringify({ error: "invalid_request_url" }));
        return;
      }
      const url = new URL(rawPath, base);
      if (officeHttp && !officeHttp.accept(req, url)) {
        res.writeHead(403, ERROR_HEADERS);
        res.end();
        return;
      }

      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (v === undefined) continue;
        const lk = k.toLowerCase();
        if (!trustProxyEnabled && PROXY_HEADERS_ALL.has(lk)) continue;
        headers.set(k, Array.isArray(v) ? v.join(", ") : v);
      }
      if (candidateHost) {
        headers.set("host", candidateHost);
      }

      let body = undefined;
      const method = String(req.method || "GET").toUpperCase();
      if (method !== "GET" && method !== "HEAD") {
        const chunks = [];
        let total = 0;
        for await (const chunk of req) {
          total += chunk.length;
          if (total > MAX_HTTP_BODY_BYTES) {
            res.writeHead(413, ERROR_HEADERS);
            res.end(JSON.stringify({ error: "payload_too_large" }));
            return;
          }
          chunks.push(chunk);
        }
        body = Buffer.concat(chunks);
      }

      const webReq = new Request(url.toString(), {
        method,
        headers,
        body,
      });

      const pendingWaitUntils = [];
      const ctx = {
        waitUntil(p) {
          pendingWaitUntils.push(Promise.resolve(p).catch(() => {}));
        },
        passThroughOnException() {},
      };

      // Keep shell authentication, CSP and rate limits. Never reuse a native JS ETag.
      const officeScript = officeHttp && proto === "http" && method === "GET" && url.pathname === "/app.js";
      if (officeScript) webReq.headers.delete("if-none-match");
      let webRes = await worker.fetch(webReq, env, ctx);
      if (officeScript && webRes.status === 200) {
        webRes = new Response(officeHttp.dashboard(await webRes.text()), { headers: webRes.headers });
        webRes.headers.delete("etag");
        webRes.headers.set("cache-control", "no-store");
      }
      if (pendingWaitUntils.length > 0) {
        await Promise.allSettled(pendingWaitUntils);
      }

      const outHeaders = {};
      webRes.headers.forEach((v, k) => {
        outHeaders[k] = v;
      });
      res.writeHead(webRes.status, outHeaders);
      if (webRes.status === 204 || webRes.status === 304 || method === "HEAD") {
        res.end();
      } else {
        const buf = Buffer.from(await webRes.arrayBuffer());
        res.end(buf);
      }
    } catch {
      res.writeHead(500, ERROR_HEADERS);
      res.end(JSON.stringify({ error: "internal_error" }));
    }
  });

  let alarmTimer = null;
  let pricingTimer = null;
  if (!disableBackgroundJobs) {
    // Periodic DO alarm loop (flushes buffered usage to SQLite every 30s if due)
    alarmTimer = setInterval(async () => {
      try {
        await doNs.runDueAlarms(Date.now(), false);
      } catch {
        // Ignore transient alarm errors
      }
    }, 30_000);
    alarmTimer.unref?.();

    // 6-hour live ETag pricing catalog refresh
    pricingTimer = setInterval(async () => {
      try {
        await worker.scheduled?.({}, env, {
          waitUntil(p) {
            void Promise.resolve(p).catch(() => {});
          },
        });
      } catch {
        // Ignore transient pricing refresh errors
      }
    }, 6 * 60 * 60 * 1000);
    pricingTimer.unref?.();
  }

  return await new Promise((resolveStart, rejectStart) => {
    server.once("error", rejectStart);
    server.listen(port, host, () => {
      const addr = server.address();
      const actualPort = typeof addr === "object" && addr ? addr.port : port;
      resolveStart({
        server,
        d1,
        doNs,
        env,
        port: actualPort,
        host,
        dashboardAdminToken: effectiveAdminToken,
        generatedAdminToken,
        runAlarmsNow: (force = true) => doNs.runDueAlarms(Date.now(), force),
        close: () =>
          new Promise((done) => {
            if (alarmTimer) {
              clearInterval(alarmTimer);
              alarmTimer = null;
            }
            if (pricingTimer) {
              clearInterval(pricingTimer);
              pricingTimer = null;
            }
            server.close(async () => {
              try {
                await doNs.runDueAlarms(Date.now(), true);
              } catch {
                // Best-effort final flush on shutdown
              }
              try {
                doNs.close();
              } catch {
                // Ignore close error
              }
              try {
                d1.close();
              } catch {
                // Ignore close error
              }
              done();
            });
          }),
      });
    });
  });
}

const isMain =
  Boolean(process.argv[1]) &&
  resolve(fileURLToPath(import.meta.url)).toLowerCase() ===
    resolve(process.argv[1]).toLowerCase();

if (isMain) {
  startNodeServer()
    .then((inst) => {
      console.log(
        `[agy-family-control] Node 22 SQLite hub listening on http://${inst.host}:${inst.port}`,
      );
      if (inst.generatedAdminToken) {
        console.log(
          "[agy-family-control] No persistent dashboard credential configured. Set DASHBOARD_ADMIN_TOKEN and restart for admin access.",
        );
      }
      const shutdown = async () => {
        await inst.close();
        process.exit(0);
      };
      process.on("SIGINT", shutdown);
      process.on("SIGTERM", shutdown);
    })
    .catch((err) => {
      console.error("[agy-family-control] Failed to start server:", err);
      process.exit(1);
    });
}
