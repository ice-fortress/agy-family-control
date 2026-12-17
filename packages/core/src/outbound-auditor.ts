import { execFile } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { promisify } from "node:util";
import type { z } from "zod";
import {
  assertZeroForbiddenOutboundData,
  OutboundAuditEntrySchema,
  type OutboundAuditEntry,
} from "./schemas.ts";
import {
  ensureDirSync,
  safeUnlinkSync,
  withWindowsFsRetrySync,
} from "./win32-fs-safe.ts";

const execFileAsync = promisify(execFile);

export const DEFAULT_AUDIT_MAX_FILE_BYTES = 5 * 1024 * 1024; // 5 MiB x 2 rolling files (`docs/03` §4.3)
export const DEFAULT_MAX_OUTBOUND_BODY_BYTES = 64 * 1024; // 64 KiB cap for `/pulse` & `/enroll`
export const COMMON_LOCAL_PROXY_PORTS = Object.freeze([
  7897, 7890, 10808, 10809, 1080, 20171,
] as const);

const WIN_INET_REG_KEY =
  "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
const PROXY_ENV_KEYS = [
  "HTTPS_PROXY",
  "https_proxy",
  "HTTP_PROXY",
  "http_proxy",
  "ALL_PROXY",
  "all_proxy",
] as const;

let cachedWinSystemProxy: { expiresAtMs: number; proxyUrl: string | null } | null =
  null;

export function resolveDefaultOutboundAuditLogPath(
  env: NodeJS.ProcessEnv = process.env,
  opts?: { platform?: NodeJS.Platform; userHomeDir?: string },
): string {
  // v0.7.0 (P2-1): Never pollute live user %LOCALAPPDATA% during `node --test` runs unless caller explicitly overrides LOCALAPPDATA.
  const hasExplicitCustomLocalAppData =
    env !== process.env &&
    typeof env.LOCALAPPDATA === "string" &&
    env.LOCALAPPDATA.trim().length > 0 &&
    env.LOCALAPPDATA !== process.env.LOCALAPPDATA;
  if (env.NODE_TEST_CONTEXT && !hasExplicitCustomLocalAppData) {
    return path.join(
      os.tmpdir(),
      "agy-family-control-test-audit",
      "outbound-audit.jsonl",
    );
  }
  const platform = opts?.platform ?? process.platform;
  const home = opts?.userHomeDir ?? os.homedir();
  if (platform === "darwin" && !env.LOCALAPPDATA) {
    return path.join(
      home,
      "Library",
      "Application Support",
      "agy-family-control",
      "audit",
      "outbound-audit.jsonl",
    );
  }
  if (platform !== "win32" && !env.LOCALAPPDATA) {
    const xdgState =
      env.XDG_STATE_HOME && env.XDG_STATE_HOME.trim().length > 0
        ? env.XDG_STATE_HOME.trim()
        : path.join(home, ".local", "state");
    return path.join(xdgState, "agy-family-control", "audit", "outbound-audit.jsonl");
  }
  const localAppData =
    env.LOCALAPPDATA || path.join(home, "AppData", "Local");
  return path.join(
    localAppData,
    "agy-family-control",
    "audit",
    "outbound-audit.jsonl",
  );
}

export function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  return (
    lower === "127.0.0.1" ||
    lower === "localhost" ||
    lower === "::1" ||
    lower.startsWith("127.")
  );
}

/**
 * Normalizes and validates an HTTP/HTTPS proxy URL (strictly rejects whitespace/control chars).
 */
export function normalizeProxyUrl(raw: string | null | undefined): string | null {
  if (typeof raw !== "string") return null;
  let trimmed = raw.trim();
  if (!trimmed || trimmed.length > 256 || /[\x00-\x1f\x7f\s'"`\\;$|&<>]/.test(trimmed)) {
    return null;
  }
  if (!trimmed.includes("://")) {
    trimmed = `http://${trimmed}`;
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return null;
  }
  if (!parsed.hostname || parsed.pathname !== "/" || parsed.search || parsed.hash) return null;
  if (parsed.username || parsed.password) {
    try {
      const user = decodeURIComponent(parsed.username);
      const password = decodeURIComponent(parsed.password);
      if (!user || user.includes(":") || /[\x00-\x1f\x7f]/.test(user + password)) return null;
    } catch { return null; }
  }
  const port = parsed.port ? Number(parsed.port) : parsed.protocol === "https:" ? 443 : 80;
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  const host = parsed.hostname.includes(":") && !parsed.hostname.startsWith("[")
    ? `[${parsed.hostname}]`
    : parsed.hostname;
  const auth = parsed.username ? `${parsed.username}:${parsed.password}@` : "";
  return `${parsed.protocol}//${auth}${host}:${port}`;
}

/**
 * Parses `reg.exe query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"` output (`B-30`).
 */
export function parseWindowsRegistryProxy(regOutput: string): string | null {
  const text = String(regOutput || "");
  const enableMatch = text.match(
    /^[ \t]+ProxyEnable[ \t]+REG_\w+[ \t]+([^\r\n]+?)[ \t]*$/im,
  );
  if (!enableMatch) return null;
  const rawEnable = enableMatch[1]!.trim();
  const enabled = /^0x/i.test(rawEnable)
    ? Number.parseInt(rawEnable, 16)
    : Number.parseInt(rawEnable, 10);
  if (enabled !== 1) return null;

  const serverMatch = text.match(
    /^[ \t]+ProxyServer[ \t]+REG_\w+[ \t]+([^\r\n]+?)[ \t]*$/im,
  );
  const server = serverMatch?.[1]?.trim() ?? "";
  if (!server) return null;

  if (!server.includes("=")) {
    return normalizeProxyUrl(server);
  }
  const map: Record<string, string> = {};
  for (const part of server.split(";")) {
    const m = part.trim().match(/^([a-z0-9]+)\s*=\s*(.+)$/i);
    if (!m) continue;
    map[m[1]!.toLowerCase()] = m[2]!.trim();
  }
  return (
    normalizeProxyUrl(map.https) ??
    normalizeProxyUrl(map.http) ??
    null
  );
}

function isBypassedByNoProxy(hostname: string, env: NodeJS.ProcessEnv): boolean {
  const raw = env.NO_PROXY ?? env.no_proxy ?? "";
  if (!raw.trim()) return false;
  const lowerHost = hostname.toLowerCase();
  for (const part of raw.split(",")) {
    const rule = part.trim().toLowerCase();
    if (!rule) continue;
    if (rule === "*") return true;
    const clean = rule.startsWith(".") ? rule.slice(1) : rule;
    if (lowerHost === clean || lowerHost.endsWith(`.${clean}`)) {
      return true;
    }
  }
  return false;
}

async function readWindowsSystemProxyUrl(env: NodeJS.ProcessEnv): Promise<string | null> {
  if (process.platform !== "win32" || env.NODE_TEST_CONTEXT) {
    return null;
  }
  const now = Date.now();
  if (cachedWinSystemProxy && cachedWinSystemProxy.expiresAtMs > now) {
    return cachedWinSystemProxy.proxyUrl;
  }
  try {
    const sysRoot = env.SystemRoot || "C:\\Windows";
    const regExe = path.join(sysRoot, "System32", "reg.exe");
    const bin = fs.existsSync(regExe) ? regExe : "reg.exe";
    const { stdout } = await execFileAsync(bin, ["query", WIN_INET_REG_KEY], {
      encoding: "utf8",
      windowsHide: true,
      timeout: 800,
    });
    const proxyUrl = parseWindowsRegistryProxy(stdout);
    cachedWinSystemProxy = { expiresAtMs: now + 30_000, proxyUrl };
    return proxyUrl;
  } catch {
    cachedWinSystemProxy = { expiresAtMs: now + 15_000, proxyUrl: null };
    return null;
  }
}

async function probeLocalTcpPort(port: number, timeoutMs = 120): Promise<boolean> {
  return new Promise<boolean>((resolve) => {
    const sock = net.createConnection({ host: "127.0.0.1", port });
    let settled = false;
    const done = (ok: boolean) => {
      if (!settled) {
        settled = true;
        sock.destroy();
        resolve(ok);
      }
    };
    sock.setTimeout(timeoutMs, () => done(false));
    sock.once("connect", () => done(true));
    sock.once("error", () => done(false));
  });
}

/**
 * Resolves an HTTP/HTTPS proxy strictly for external Hub targets while ALWAYS keeping
 * loopback (`127.0.0.1`/`localhost`) LS RPC connections 100% direct (`B-30`).
 */
export async function resolveOutboundProxyUrl(params: {
  targetUrl: string;
  proxyUrl?: string | null;
  env?: NodeJS.ProcessEnv;
  detectSystemProxy?: boolean;
  probeCommonLocalPorts?: boolean;
}): Promise<string | null> {
  let parsedTarget: URL;
  try {
    parsedTarget = new URL(params.targetUrl);
  } catch {
    return null;
  }
  if (isLoopbackHost(parsedTarget.hostname)) {
    return null;
  }
  const env = params.env ?? process.env;
  if (isBypassedByNoProxy(parsedTarget.hostname, env)) {
    return null;
  }
  const explicit = normalizeProxyUrl(params.proxyUrl);
  if (explicit) return explicit;
  if (params.proxyUrl?.trim()) throw new Error("Invalid HTTP proxy configuration");
  for (const key of PROXY_ENV_KEYS) {
    const envVal = normalizeProxyUrl(env[key]);
    if (envVal) {
      return envVal;
    }
  }
  if (params.detectSystemProxy !== false) {
    const sysProxy = await readWindowsSystemProxyUrl(env);
    if (sysProxy) {
      return sysProxy;
    }
  }
  if (params.probeCommonLocalPorts && !env.NODE_TEST_CONTEXT) {
    for (const port of COMMON_LOCAL_PROXY_PORTS) {
      if (await probeLocalTcpPort(port)) {
        return `http://127.0.0.1:${port}`;
      }
    }
  }
  return null;
}

export class ProxyAuthenticationError extends Error {
  constructor() {
    super("HTTP 407 · 代理需要身份验证，请检查代理用户名和密码。Check the proxy username and password (Basic).");
  }
}

// Only the release updater can inspect redirect responses. The caller validates
// each Location before making a new request. Never send Hub headers or bodies.
export async function fetchReleaseResource(params: {
  targetUrl: string;
  proxyUrl?: string | null;
  signal: AbortSignal;
  maxBytes: number;
}): Promise<Response> {
  const url = new URL(params.targetUrl);
  if (url.username || url.password ||
      !["https://github.com", "https://release-assets.githubusercontent.com"].includes(url.origin)) {
    throw new Error("Unexpected release host");
  }
  const proxyUrl = await resolveOutboundProxyUrl(params);
  const headers = { "User-Agent": "agy-family-control-updater" };
  if (!proxyUrl) return fetch(url.href, { headers, signal: params.signal, redirect: "manual" });
  return fetchThroughHttpProxy({ targetUrl: url.href, proxyUrl, headers, method: "GET", body: null,
    signal: params.signal, releaseLimit: params.maxBytes });
}

/**
 * Zero-dependency HTTPS-over-HTTP-CONNECT proxy transport returning a standard Web `Response`,
 * enforcing `redirect: "error"` for Hub requests and `AbortSignal` (`B-30`).
 */
async function fetchThroughHttpProxy(params: {
  targetUrl: string;
  proxyUrl: string;
  method: string;
  headers: Record<string, string>;
  body: string | null;
  signal: AbortSignal;
  releaseLimit?: number;
}): Promise<Response> {
  const target = new URL(params.targetUrl);
  const proxy = new URL(params.proxyUrl);
  // Credentials belong exclusively to the CONNECT request, never the origin or audit record.
  const proxyAuth = proxy.username
    ? Buffer.from(`${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password)}`, "utf8").toString("base64")
    : null;
  const targetPort = target.port
    ? Number(target.port)
    : target.protocol === "https:"
      ? 443
      : 80;
  const proxyPort = proxy.port
    ? Number(proxy.port)
    : proxy.protocol === "https:"
      ? 443
      : 80;

  return new Promise<Response>((resolve, reject) => {
    let settled = false;
    const fail = (err: Error) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    };
    let tunnel: import("node:stream").Duplex | undefined;
    let pending: http.ClientRequest | undefined;
    const onAbort = () => {
      pending?.destroy();
      tunnel?.destroy();
      fail(new Error("Proxy request aborted"));
    };
    if (params.signal.aborted) {
      onAbort();
      return;
    }
    params.signal.addEventListener("abort", onAbort, { once: true });

    const cleanup = () => {
      params.signal.removeEventListener("abort", onAbort);
    };

    const transport = proxy.protocol === "https:" ? https : http;
    const connectReq = pending = transport.request({
      host: proxy.hostname.replace(/^\[|\]$/g, ""),
      port: proxyPort,
      method: "CONNECT",
      path: `${target.hostname}:${targetPort}`,
      headers: {
        Host: `${target.hostname}:${targetPort}`,
        ...(proxyAuth ? { "Proxy-Authorization": `Basic ${proxyAuth}` } : {}),
      },
    });

    connectReq.once("error", (err) => {
      cleanup();
      fail(err);
    });

    connectReq.once("connect", (proxyRes, socket) => {
      tunnel = socket;
      if (settled) { socket.destroy(); return; }
      if (proxyRes.statusCode !== 200) {
        socket.destroy();
        cleanup();
        fail(
          proxyRes.statusCode === 407 ? new ProxyAuthenticationError() : new Error(
            `Proxy CONNECT failed with status ${proxyRes.statusCode ?? 0}`,
          ),
        );
        return;
      }

      const tlsSocket =
        target.protocol === "https:"
          ? tls.connect({
              socket,
              servername: target.hostname,
            })
          : socket;

      const reqModule = target.protocol === "https:" ? https : http;
      const innerReq = pending = reqModule.request(
        {
          host: target.hostname,
          port: targetPort,
          path: `${target.pathname}${target.search}`,
          method: params.method,
          headers: {
            Host: target.host,
            Connection: "close",
            ...params.headers,
            ...(params.body !== null
              ? { "Content-Length": String(Buffer.byteLength(params.body, "utf8")) }
              : {}),
          },
          createConnection: () => tlsSocket,
        },
        (res) => {
          const status = res.statusCode ?? 0;
          // Never follow redirects. Hub requests reject all 3xx responses.
          if (status >= 300 && status < 400) {
            res.resume();
            tlsSocket.destroy();
            cleanup();
            if (params.releaseLimit !== undefined) {
              settled = true;
              resolve(new Response(null, { status, headers: { location: res.headers.location ?? "" } }));
              return;
            }
            fail(new Error(`Redirect response (${status}) blocked by redirect:error policy`));
            return;
          }
          const chunks: Buffer[] = [];
          let size = 0;
          res.on("data", (c: Buffer) => {
            size += c.length;
            if (params.releaseLimit !== undefined && size > params.releaseLimit) {
              cleanup();
              fail(new Error("Release exceeds size limit"));
              res.destroy();
              return;
            }
            chunks.push(c);
          });
          res.once("end", () => {
            cleanup();
            if (!settled) {
              settled = true;
              const respHeaders = new Headers();
              for (const [k, v] of Object.entries(res.headers)) {
                if (Array.isArray(v)) {
                  respHeaders.set(k, v.join(", "));
                } else if (typeof v === "string") {
                  respHeaders.set(k, v);
                }
              }
              const buf = Buffer.concat(chunks);
              resolve(
                new Response(status === 204 || status === 304 ? null : buf, {
                  status,
                  headers: respHeaders,
                }),
              );
            }
          });
          res.once("error", (err) => {
            cleanup();
            fail(err);
          });
        },
      );

      innerReq.once("error", (err) => {
        cleanup();
        fail(err);
      });

      if (params.body !== null) {
        innerReq.write(params.body);
      }
      innerReq.end();
    });

    connectReq.end();
  });
}

// Local opt-in only. Never infer trust from a join URI, a server response or a saved binding.
export function isOfficeTestOrigin(origin: string): boolean {
  const match = /^http:\/\/([0-9.]+):([1-9][0-9]{3,4})$/.exec(origin);
  if (!match || !net.isIPv4(match[1]!)) return false;
  const port = Number(match[2]);
  return /^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)/.test(match[1]!) &&
    port >= 1024 && port <= 65535 && port !== 8787;
}

export function readOfficeTestOrigin(dir: string, endpoint?: string): string | undefined {
  if (endpoint !== undefined && !endpoint.startsWith("http://")) return undefined;
  try {
    const origin = fs.readFileSync(path.join(dir, "office-http-origin.txt"), "utf8").trim();
    if (endpoint !== undefined && endpoint !== origin) return undefined;
    return isOfficeTestOrigin(origin) ? origin : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Enforces HTTPS-only transport (except explicit localhost in dev/test), zero embedded URL credentials,
 * and zero query-string PII leakage before opening any socket.
 */
export function validateOutboundTargetUrl(
  rawUrl: string,
  options?: { allowLocalhostHttp?: boolean; officeTestOrigin?: string },
): { sanitizedOriginAndPath: string; endpointPath: string; parsedUrl: URL } {
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid outbound URL: ${rawUrl}`);
  }

  if (parsedUrl.username || parsedUrl.password) {
    throw new Error("Embedded credentials in outbound URL are strictly prohibited");
  }

  const isLocal = isLoopbackHost(parsedUrl.hostname);
  const allowedSecureProtocols = new Set(["https:", "wss:"]);
  const allowedLocalProtocols = new Set(["http:", "ws:", "https:", "wss:"]);

  // Pin all plaintext requests, including connection checks and identity recovery.
  if (options?.officeTestOrigin !== undefined) {
    if (!isOfficeTestOrigin(options.officeTestOrigin) || parsedUrl.origin !== options.officeTestOrigin ||
        parsedUrl.hash || !["/health", "/api/v1/agent/enroll", "/api/v1/agent/enrollment-key",
          "/api/v1/agent/identity-probe", "/api/v1/agent/roster", "/api/v1/sync/pulse"].includes(parsedUrl.pathname)) {
      throw new Error("Invalid office HTTP test target");
    }
  } else if (options?.allowLocalhostHttp && isLocal) {
    if (!allowedLocalProtocols.has(parsedUrl.protocol)) {
      throw new Error(`Disallowed local protocol: ${parsedUrl.protocol}`);
    }
  } else if (!allowedSecureProtocols.has(parsedUrl.protocol)) {
    throw new Error(
      `Insecure outbound protocol "${parsedUrl.protocol}" rejected: HTTPS/WSS is strictly required`,
    );
  }

  // Ensure query parameters carry zero forbidden PII
  const queryObj: Record<string, string> = {};
  for (const [k, v] of parsedUrl.searchParams.entries()) {
    queryObj[k] = v;
  }
  assertZeroForbiddenOutboundData(queryObj, "$.urlQuery");

  const endpointPath = `${parsedUrl.pathname}${parsedUrl.search}`;
  const sanitizedOriginAndPath = `${parsedUrl.origin}${endpointPath}`;
  return { sanitizedOriginAndPath, endpointPath, parsedUrl };
}

/**
 * Appends a validated `OutboundAuditEntry` to `outbound-audit.jsonl` with automatic `5 MiB x 2` file rotation.
 */
export function recordOutboundAudit(
  entryInput: OutboundAuditEntry,
  options?: {
    auditFilePath?: string;
    maxFileBytes?: number;
  },
): OutboundAuditEntry {
  assertZeroForbiddenOutboundData(entryInput.payload, "$.audit.payload");
  // Never persist a one-time invitation, including when enrollment failed.
  const validatedEntry = OutboundAuditEntrySchema.parse(entryInput.endpointPath === "/api/v1/agent/enroll"
    ? { ...entryInput, payload: null } : entryInput);

  const auditPath = path.resolve(
    options?.auditFilePath ?? resolveDefaultOutboundAuditLogPath(),
  );
  const maxBytes = options?.maxFileBytes ?? DEFAULT_AUDIT_MAX_FILE_BYTES;
  try {
    ensureDirSync(path.dirname(auditPath));

    const line = `${JSON.stringify(validatedEntry)}\n`;
    const lineBytes = Buffer.byteLength(line, "utf8");

    withWindowsFsRetrySync(() => {
      let currentSize = 0;
      if (fs.existsSync(auditPath)) {
        currentSize = fs.statSync(auditPath).size;
      }

      if (currentSize > 0 && currentSize + lineBytes > maxBytes) {
        const backupPath = `${auditPath.replace(/\.jsonl$/i, "")}.1.jsonl`;
        safeUnlinkSync(backupPath);
        fs.renameSync(auditPath, backupPath);
      }

      fs.appendFileSync(auditPath, line, { encoding: "utf8", mode: 0o600 });
    });

  } catch (error) {
    if (!(error instanceof Error && "code" in error)) throw error;
    console.warn("[family-control] Local audit write failed. Check disk space and file access.");
  }
  return validatedEntry;
}

/**
 * Reads the most recent entries from `outbound-audit.jsonl` (and `.1.jsonl` if needed) for the
 * MCP App "What Was Sent" Privacy Transparency Inspector (`docs/03` §4.3).
 */
export function readRecentOutboundAuditEntries(options?: {
  auditFilePath?: string;
  limit?: number;
}): OutboundAuditEntry[] {
  const auditPath = path.resolve(
    options?.auditFilePath ?? resolveDefaultOutboundAuditLogPath(),
  );
  const backupPath = `${auditPath.replace(/\.jsonl$/i, "")}.1.jsonl`;
  const limit = Math.max(1, Math.min(500, options?.limit ?? 50));

  const lines: string[] = [];
  for (const file of [backupPath, auditPath]) {
    if (!fs.existsSync(file)) {
      continue;
    }
    const text = withWindowsFsRetrySync(() => fs.readFileSync(file, "utf8"));
    for (const ln of text.split(/\r?\n/)) {
      const trimmed = ln.trim();
      if (trimmed.length > 0) {
        lines.push(trimmed);
      }
    }
  }

  const tail = lines.slice(-limit).reverse();
  const entries: OutboundAuditEntry[] = [];
  for (const rawLine of tail) {
    try {
      entries.push(OutboundAuditEntrySchema.parse(JSON.parse(rawLine)));
    } catch {
      // Skip malformed historical line if interrupted by power loss
    }
  }
  return entries;
}

export interface AuditedFetchParams<TPayload> {
  readonly url: string;
  readonly method: "GET" | "POST" | "PUT" | "DELETE";
  readonly payload?: TPayload;
  readonly schema?: z.ZodType<TPayload>;
  readonly headers?: Record<string, string>;
  readonly dryRun?: boolean;
  readonly maxBodyBytes?: number;
  readonly auditFilePath?: string;
  readonly maxAuditFileBytes?: number;
  readonly allowLocalhostHttp?: boolean;
  readonly officeTestOrigin?: string;
  readonly timeoutMs?: number;
  readonly fetchImpl?: typeof globalThis.fetch;
  readonly proxyUrl?: string | null;
  readonly detectSystemProxy?: boolean;
}

export interface AuditedFetchResult {
  readonly dryRun: boolean;
  readonly serializedBody: string | null;
  readonly byteLength: number;
  readonly auditEntry: OutboundAuditEntry;
  readonly response: Response | null;
  readonly proxyUsed?: boolean;
}

/**
 * Single Choke-Point Network Egress Gate (`docs/03` §4.3):
 * 1) Validates target URL (`https://` only, zero credentials, zero query PII);
 * 2) Scans payload against 12-category forbidden data denylist AND closed Zod `.strict()` schema BEFORE socket open;
 * 3) Enforces body byte cap (`64 KiB` default) and `redirect: "error"` (blocks `301`/`302` redirect hijacking);
 * 4) Appends exact outbound payload & status code to `outbound-audit.jsonl` (supports `dryRun: true` zero-network preview).
 */
export async function auditedFetch<TPayload = undefined>(
  params: AuditedFetchParams<TPayload>,
): Promise<AuditedFetchResult> {
  const { sanitizedOriginAndPath, endpointPath } = validateOutboundTargetUrl(
    params.url,
    { allowLocalhostHttp: params.allowLocalhostHttp, officeTestOrigin: params.officeTestOrigin },
  );

  // Inspect custom headers for accidental secret/email/IP leakage
  if (params.headers) {
    for (const [hk, hv] of Object.entries(params.headers)) {
      assertZeroForbiddenOutboundData(hv, `$.headers.${hk}`);
    }
  }

  let validatedPayload: unknown = null;
  let serializedBody: string | null = null;
  let byteLength = 0;

  if (params.payload !== undefined) {
    // 1. 12-category denylist scan first
    assertZeroForbiddenOutboundData(params.payload, "$.payload");
    // 2. Closed Zod strict schema validation
    validatedPayload = params.schema
      ? params.schema.parse(params.payload)
      : params.payload;
    serializedBody = JSON.stringify(validatedPayload);
    byteLength = Buffer.byteLength(serializedBody, "utf8");

    const maxBody = params.maxBodyBytes ?? DEFAULT_MAX_OUTBOUND_BODY_BYTES;
    if (byteLength > maxBody) {
      throw new RangeError(
        `Outbound payload size (${byteLength} bytes) exceeds hard cap (${maxBody} bytes)`,
      );
    }
  }

  const dryRun = Boolean(params.dryRun);
  if (dryRun) {
    const auditEntry = recordOutboundAudit(
      {
        timestampMs: Date.now(),
        method: params.method,
        url: sanitizedOriginAndPath,
        endpointPath,
        byteLength,
        dryRun: true,
        statusCode: null,
        schemaValidated: true,
        payload: validatedPayload,
      },
      {
        auditFilePath: params.auditFilePath,
        maxFileBytes: params.maxAuditFileBytes,
      },
    );
    return {
      dryRun: true,
      serializedBody,
      byteLength,
      auditEntry,
      response: null,
    };
  }

  if (params.officeTestOrigin && (process.env.NODE_USE_ENV_PROXY === "1" ||
      process.execArgv.includes("--use-env-proxy") || process.env.NODE_OPTIONS?.includes("--use-env-proxy"))) {
    throw new Error("Disable Node environment proxies for office HTTP testing");
  }
  const fetchFn = params.fetchImpl ?? globalThis.fetch;
  const controller = new AbortController();
  const timeoutMs = params.timeoutMs ?? 8_000;
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  let statusCode: number | null = null;
  try {
    const headers: Record<string, string> = {
      ...(serializedBody !== null
        ? { "Content-Type": "application/json" }
        : {}),
      ...(params.headers ?? {}),
    };

    for (const key of Object.keys(headers)) {
      if (key.toLowerCase() === "proxy-authorization") delete (headers as Record<string, string>)[key];
    }
    let response: Response;
    let proxyUsed = false;
    const resolvedProxy = !params.fetchImpl && !params.officeTestOrigin
      ? await resolveOutboundProxyUrl({
          targetUrl: sanitizedOriginAndPath,
          proxyUrl: params.proxyUrl,
          detectSystemProxy: params.detectSystemProxy,
        })
      : null;

    if (resolvedProxy && !params.fetchImpl) {
      proxyUsed = true;
      response = await fetchThroughHttpProxy({
        targetUrl: sanitizedOriginAndPath,
        proxyUrl: resolvedProxy,
        method: params.method,
        headers,
        body: serializedBody,
        signal: controller.signal,
      });
    } else {
      response = await fetchFn(sanitizedOriginAndPath, {
        method: params.method,
        headers,
        body: serializedBody ?? undefined,
        redirect: "error", // Iron rule: reject all 301/302 redirects (e.g. interactive HTML login hijacking)
        signal: controller.signal,
      });
    }
    statusCode = response.status;

    const auditEntry = recordOutboundAudit(
      {
        timestampMs: Date.now(),
        method: params.method,
        url: sanitizedOriginAndPath,
        endpointPath,
        byteLength,
        dryRun: false,
        statusCode,
        schemaValidated: true,
        payload: validatedPayload,
      },
      {
        auditFilePath: params.auditFilePath,
        maxFileBytes: params.maxAuditFileBytes,
      },
    );

    return {
      dryRun: false,
      serializedBody,
      byteLength,
      auditEntry,
      response,
      proxyUsed,
    };
  } catch (err) {
    if (err instanceof ProxyAuthenticationError) statusCode = 407;
    // Record attempted outbound payload even when transport fails/aborts so user has 100% visibility
    recordOutboundAudit(
      {
        timestampMs: Date.now(),
        method: params.method,
        url: sanitizedOriginAndPath,
        endpointPath,
        byteLength,
        dryRun: false,
        statusCode,
        schemaValidated: true,
        payload: validatedPayload,
      },
      {
        auditFilePath: params.auditFilePath,
        maxFileBytes: params.maxAuditFileBytes,
      },
    );
    throw err;
  } finally {
    clearTimeout(timer);
  }
}
