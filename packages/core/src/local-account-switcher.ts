/**
 * Strictly LOCAL-ONLY OS-Keyring Multi-Account Switcher, Add-Account Coordinator,
 * Detached Antigravity Relaunch Worker & Co-Installed Powertools Interop (`v0.8.0`).
 *
 * SECURITY & ZERO-PII INVARIANTS:
 *   - OAuth credentials live EXCLUSIVELY inside the OS Keyring (`gemini:antigravity` active target
 *     and `agy-family-control:account:<profileKey>` per-account vault target).
 *   - NEVER writes OAuth tokens, refresh tokens, or raw plaintext emails to `account-profiles.json`,
 *     `relaunch-job.json`, `pending-add-account.json`, or logs.
 *   - Enforces deterministic ownership (`deriveLocalProfileKey(extractedEmail) === profileKey`)
 *     and refresh-token non-collision (`refreshHash`) before every backup and restore.
 *   - Never touches `gemini:antigravity` on Windows/macOS while `Antigravity` or `language_server`
 *     processes are still running; swaps credentials only inside the detached relaunch worker after
 *     credential writers exit, then clears `credential-user-scope` & `jetski-standalone-oauth-token`
 *     and updates `app_storage.json` (`agy.onboarding.lastLoginUsername`) in transient memory.
 */

import { spawn, spawnSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  deriveLocalProfileKey,
  patchLocalAccountProfileMeta,
  readLocalAccountProfiles,
  refreshInactiveLocalAccountQuotas,
  upsertLocalAccountProfile,
  type LocalAccountProfilesStore,
  type LocalAccountQuotaSlotInput,
} from "./account-profiles.ts";
import {
  resolveAntigravityAppStoragePathFast,
} from "./app-storage-fast.ts";
import {
  discoverLocalLanguageServer,
  getUserStatusAndBlindIdentity,
  resolveSubscriptionTierLabel,
  retrieveUserQuotaSummary,
  sanitizeAvatarDataUrl,
  type LsClientOptions,
  type RawUserTierLike,
} from "./ls-client.ts";
import { atomicWriteFileSync } from "./win32-fs-safe.ts";

export const ACTIVE_ANTIGRAVITY_CRED_TARGET = "gemini:antigravity";
export const ACTIVE_UNIFIED_ANTIGRAVITY_CRED_TARGET = "gemini:antigravity-unified";
export const FC_ACCOUNT_CRED_PREFIX = "agy-family-control:account:";
export const PT_ACCOUNT_CRED_PREFIX = "agy-powertools:account:";

const PROFILE_KEY_HEX16_RE = /^[0-9a-f]{16}$/;
const PT_ACCOUNT_ID_RE = /^[a-zA-Z0-9_-]{1,64}$/;
const SHORT_CRED_HASH_RE = /^[0-9A-F]{12}$/;
const SAFE_CRED_EMAIL_RE = /^[^\s@"'`\\;|$<>]{1,120}@[^\s@"'`\\;|$<>]{1,120}\.[^\s@"'`\\;|$<>]{1,63}$/;
const GO_KEYRING_B64_PREFIX = "go-keyring-base64:";
const BASE64_BODY_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const NONCE_RE = /^[a-f0-9-]{16,64}$/i;
const JOB_TTL_MS = 60_000;
const ALLOWED_RELAUNCH_ARG_RE = /^--remote-debugging-port=0$/;
const TARGET_EXE_BASENAME_RE = /^antigravity(?:\.exe|\.app)?$/i;
const CREDENTIAL_WRITER_IMAGE_RE = /^(?:antigravity|language_server(?:[\w.-]*)?|agy)\.exe$/i;
const LANGUAGE_SERVER_IMAGE_RE = /^language_server(?:[\w.-]*)?\.exe$/i;
const SAFE_WINDOWS_USERNAME_RE = /^[\p{L}\p{N}_ .@()（）-]{1,64}$/u;

const SCRUB_RELAUNCH_ENV_KEYS = new Set([
  "ELECTRON_RUN_AS_NODE",
  "AGY_RELAUNCH_FROM_CMD",
  "AGY_RELAUNCH_DETACH_SELF",
  "NODE_OPTIONS",
  "ANTIGRAVITY_LS_ADDRESS",
  "ANTIGRAVITY_CSRF_TOKEN",
  "ANTIGRAVITY_AGENTAPI_EXE",
]);

export interface ExtractedCredentialMeta {
  readonly email: string;
  readonly profileKey: string;
  readonly refreshHash: string;
  readonly emailConflict: boolean;
  readonly emailSource?: "direct" | "unverified-jwt";
}

export interface InspectedCredentialSlot {
  readonly ok: boolean;
  readonly exists: boolean;
  readonly bytes: number;
  readonly hash: string;
  readonly email: string;
  readonly profileKey: string;
  readonly refreshHash: string;
  readonly emailConflict?: boolean;
  readonly emailSource?: "direct" | "unverified-jwt";
  readonly unavailable?: boolean;
  readonly error?: string;
}

export interface CopyCredentialResult {
  readonly ok: boolean;
  readonly bytes?: number;
  readonly hash?: string;
  readonly email?: string;
  readonly profileKey?: string;
  readonly refreshHash?: string;
  readonly mismatch?: boolean;
  readonly error?: string;
}

export interface AccountCredentialVault {
  readonly backend: "win32-credman" | "darwin-keychain" | "linux-secret-service" | "memory" | "unsupported";
  readonly unsupportedReasonCode?: string;
  isSupported(): boolean;
  getUnsupportedGuidance?(locale?: "zh-CN" | "en"): string;
  inspectTarget(target: string): InspectedCredentialSlot;
  inspectMany(targets: readonly string[]): Map<string, InspectedCredentialSlot>;
  copyTarget(
    srcTarget: string,
    dstTarget: string,
    opts?: {
      readonly dstUser?: string;
      readonly expectedProfileKey?: string;
      readonly expectedHash?: string;
    },
  ): CopyCredentialResult;
  removeTarget(target: string): boolean;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolvePromise) => setTimeout(resolvePromise, Math.max(0, ms)));
}

function canonicalizePathForCompare(p: string): string {
  const resolved = path.resolve(p);
  try {
    return fs.realpathSync.native(resolved);
  } catch {
    try {
      const parentReal = fs.realpathSync.native(path.dirname(resolved));
      return path.join(parentReal, path.basename(resolved));
    } catch {
      return resolved;
    }
  }
}

function samePath(a: string, b: string): boolean {
  const ra = canonicalizePathForCompare(a);
  const rb = canonicalizePathForCompare(b);
  return process.platform === "win32" || process.platform === "darwin"
    ? ra.toLowerCase() === rb.toLowerCase()
    : ra === rb;
}

function pickActiveAntigravityCredential(
  inspected: ReadonlyMap<string, InspectedCredentialSlot>,
  preferredProfileKey?: string | null,
): { target: string; slot: InspectedCredentialSlot | undefined } {
  const unified = inspected.get(ACTIVE_UNIFIED_ANTIGRAVITY_CRED_TARGET);
  const legacy = inspected.get(ACTIVE_ANTIGRAVITY_CRED_TARGET);
  const validUnified = Boolean(unified?.ok && unified.exists && !unified.emailConflict && unified.profileKey);
  const validLegacy = Boolean(legacy?.ok && legacy.exists && !legacy.emailConflict && legacy.profileKey);
  if (preferredProfileKey) {
    if (validUnified && unified!.profileKey === preferredProfileKey) {
      return { target: ACTIVE_UNIFIED_ANTIGRAVITY_CRED_TARGET, slot: unified };
    }
    if (validLegacy && legacy!.profileKey === preferredProfileKey) {
      return { target: ACTIVE_ANTIGRAVITY_CRED_TARGET, slot: legacy };
    }
  }
  if (validUnified) {
    return { target: ACTIVE_UNIFIED_ANTIGRAVITY_CRED_TARGET, slot: unified };
  }
  if (validLegacy) {
    return { target: ACTIVE_ANTIGRAVITY_CRED_TARGET, slot: legacy };
  }
  if (unified?.exists) {
    return { target: ACTIVE_UNIFIED_ANTIGRAVITY_CRED_TARGET, slot: unified };
  }
  return { target: ACTIVE_ANTIGRAVITY_CRED_TARGET, slot: legacy };
}

function normalizeCredEmail(raw: unknown): string {
  const clean = typeof raw === "string" ? raw.trim().toLowerCase() : "";
  return SAFE_CRED_EMAIL_RE.test(clean) ? clean : "";
}

function shortBlobHashUpper(buf: Buffer | Uint8Array): string {
  return createHash("sha256").update(buf).digest("hex").slice(0, 12).toUpperCase();
}

function hashRefreshSecretLower(secret: unknown): string {
  const clean = typeof secret === "string" ? secret.trim() : "";
  if (!clean) return "";
  const buf = Buffer.from(clean, "utf8");
  try {
    return createHash("sha256").update(buf).digest("hex").slice(0, 12).toLowerCase();
  } finally {
    buf.fill(0);
  }
}

function decodeStrictBase64(encoded: unknown): Buffer | null {
  if (typeof encoded !== "string") return null;
  const compact = encoded.replace(/\s+/g, "");
  if (!compact || !BASE64_BODY_RE.test(compact)) return null;
  const decoded = Buffer.from(compact, "base64");
  return decoded.length > 0 ? decoded : null;
}

function extractJwtEmailSafe(jwtToken: unknown): string {
  if (typeof jwtToken !== "string" || !jwtToken || jwtToken.length > 16_384) {
    return "";
  }
  const parts = jwtToken.split(".");
  if (parts.length !== 3) return "";
  let headerBuf: Buffer | null = null;
  let payloadBuf: Buffer | null = null;
  try {
    for (const p of parts) {
      if (!/^[A-Za-z0-9_-]+$/.test(p) || p.length % 4 === 1) return "";
    }
    headerBuf = Buffer.from(parts[0]!.replace(/-/g, "+").replace(/_/g, "/"), "base64");
    payloadBuf = Buffer.from(parts[1]!.replace(/-/g, "+").replace(/_/g, "/"), "base64");
    const header = JSON.parse(headerBuf.toString("utf8")) as Record<string, unknown>;
    const payload = JSON.parse(payloadBuf.toString("utf8")) as Record<string, unknown>;
    const alg = typeof header?.alg === "string" ? header.alg.trim() : "";
    if (!alg || alg.toLowerCase() === "none") return "";
    return normalizeCredEmail(payload?.email);
  } catch {
    return "";
  } finally {
    headerBuf?.fill(0);
    payloadBuf?.fill(0);
  }
}

function extractCredentialMetaInternal(
  input: Buffer | string,
  depth = 0,
  outerEmail = "",
): ExtractedCredentialMeta {
  if (!input || depth > 2) {
    return { email: "", profileKey: "", refreshHash: "", emailConflict: false };
  }
  try {
    const text = Buffer.isBuffer(input) ? input.toString("utf8") : String(input);
    const trimmed = text.trim();
    if (trimmed.startsWith(GO_KEYRING_B64_PREFIX)) {
      if (depth >= 2) {
        return { email: "", profileKey: "", refreshHash: "", emailConflict: false };
      }
      const decoded = decodeStrictBase64(trimmed.slice(GO_KEYRING_B64_PREFIX.length));
      if (!decoded) {
        return { email: "", profileKey: "", refreshHash: "", emailConflict: false };
      }
      try {
        return extractCredentialMetaInternal(decoded, depth + 1, outerEmail);
      } finally {
        decoded.fill(0);
      }
    }
    if (!trimmed.startsWith("{")) {
      return { email: "", profileKey: "", refreshHash: "", emailConflict: false };
    }
    const parsed = JSON.parse(trimmed) as Record<string, unknown>;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { email: "", profileKey: "", refreshHash: "", emailConflict: false };
    }

    const direct = normalizeCredEmail(parsed.id_token_email);
    const tokenObj =
      parsed.token && typeof parsed.token === "object" && !Array.isArray(parsed.token)
        ? (parsed.token as Record<string, unknown>)
        : null;
    const jwtEmail = extractJwtEmailSafe(parsed.id_token);
    const nestedJwtEmail = extractJwtEmailSafe(tokenObj?.id_token);

    let emailConflict = [jwtEmail, nestedJwtEmail].some(
      (claim) =>
        Boolean(claim) &&
        ((Boolean(direct) && claim !== direct) ||
          (Boolean(outerEmail) && claim !== outerEmail)),
    );

    let email = direct;
    let emailSource: "direct" | "unverified-jwt" | undefined = direct
      ? "direct"
      : undefined;
    if (
      !email &&
      (parsed.id_token_email == null ||
        (typeof parsed.id_token_email === "string" && !parsed.id_token_email.trim()))
    ) {
      email = parsed.id_token == null ? nestedJwtEmail : jwtEmail;
      if (email) {
        emailSource = "unverified-jwt";
      }
    }

    let refreshHash = hashRefreshSecretLower(
      tokenObj?.refresh_token ??
        (typeof parsed.refresh_token === "string" ? parsed.refresh_token : ""),
    );

    if (typeof parsed.token === "string" && parsed.token && depth < 2) {
      const inner = decodeStrictBase64(parsed.token);
      if (inner) {
        try {
          const nested = extractCredentialMetaInternal(
            inner,
            depth + 1,
            outerEmail || direct,
          );
          emailConflict = emailConflict || nested.emailConflict;
          if (!email && nested.email) {
            email = nested.email;
            emailSource = nested.emailSource;
          }
          if (!refreshHash && nested.refreshHash) {
            refreshHash = nested.refreshHash;
          }
        } finally {
          inner.fill(0);
        }
      }
    }

    if (emailConflict) {
      return { email: "", profileKey: "", refreshHash, emailConflict: true };
    }
    return {
      email,
      profileKey: email ? deriveLocalProfileKey(email) : "",
      refreshHash,
      emailConflict: false,
      ...(emailSource ? { emailSource } : {}),
    };
  } catch {
    return { email: "", profileKey: "", refreshHash: "", emailConflict: false };
  }
}

export function extractAccountCredentialMeta(
  bufferOrText: Buffer | string,
): ExtractedCredentialMeta {
  return extractCredentialMetaInternal(bufferOrText, 0);
}

export function fcVaultTargetForProfileKey(profileKey: string): string {
  const norm = profileKey.trim().toLowerCase();
  if (!PROFILE_KEY_HEX16_RE.test(norm)) {
    throw new Error("Invalid profileKey for credential vault target");
  }
  return `${FC_ACCOUNT_CRED_PREFIX}${norm}`;
}

export function ptVaultTargetForAccountId(ptAccountId: string): string {
  const norm = ptAccountId.trim();
  if (!PT_ACCOUNT_ID_RE.test(norm)) {
    throw new Error("Invalid powertools account id");
  }
  return `${PT_ACCOUNT_CRED_PREFIX}${norm}`;
}

function splitPosixCredTarget(target: string): { service: string; account: string } {
  if (target === ACTIVE_ANTIGRAVITY_CRED_TARGET) {
    return { service: "gemini", account: "antigravity" };
  }
  if (target === ACTIVE_UNIFIED_ANTIGRAVITY_CRED_TARGET) {
    return { service: "gemini", account: "antigravity-unified" };
  }
  if (target.startsWith(FC_ACCOUNT_CRED_PREFIX)) {
    const key = target.slice(FC_ACCOUNT_CRED_PREFIX.length).trim().toLowerCase();
    if (!PROFILE_KEY_HEX16_RE.test(key)) {
      throw new Error("Invalid agy-family-control credential target");
    }
    return { service: "agy-family-control-account", account: key };
  }
  if (target.startsWith(PT_ACCOUNT_CRED_PREFIX)) {
    const id = target.slice(PT_ACCOUNT_CRED_PREFIX.length).trim();
    if (!PT_ACCOUNT_ID_RE.test(id)) {
      throw new Error("Invalid agy-powertools credential target");
    }
    return { service: "agy-powertools-account", account: id };
  }
  throw new Error("Unsupported credential target");
}

function inspectLoadedCredentialBytes(rawBytes: Buffer | null): InspectedCredentialSlot {
  if (!rawBytes) {
    return {
      ok: true,
      exists: false,
      bytes: 0,
      hash: "",
      email: "",
      profileKey: "",
      refreshHash: "",
    };
  }
  try {
    const hash = shortBlobHashUpper(rawBytes);
    const meta = extractAccountCredentialMeta(rawBytes);
    return {
      ok: true,
      exists: true,
      bytes: rawBytes.byteLength,
      hash,
      email: meta.email,
      profileKey: meta.profileKey,
      refreshHash: meta.refreshHash,
      ...(meta.emailConflict ? { emailConflict: true } : {}),
      ...(meta.emailSource ? { emailSource: meta.emailSource } : {}),
    };
  } finally {
    rawBytes.fill(0);
  }
}

/**
 * Deterministic in-memory vault implementation for unit & integration tests (zero OS Keyring side effects).
 */
export class InMemoryAccountCredentialVault implements AccountCredentialVault {
  readonly backend = "memory" as const;
  private readonly items = new Map<string, Buffer>();

  isSupported(): boolean {
    return true;
  }

  seedTarget(target: string, rawPayload: string | Buffer): void {
    const buf = Buffer.isBuffer(rawPayload)
      ? Buffer.from(rawPayload)
      : Buffer.from(rawPayload, "utf8");
    this.items.set(target, buf);
  }

  readRawTargetForTest(target: string): string | null {
    const item = this.items.get(target);
    return item ? item.toString("utf8") : null;
  }

  inspectTarget(target: string): InspectedCredentialSlot {
    const item = this.items.get(target);
    if (!item) {
      return {
        ok: true,
        exists: false,
        bytes: 0,
        hash: "",
        email: "",
        profileKey: "",
        refreshHash: "",
      };
    }
    return inspectLoadedCredentialBytes(Buffer.from(item));
  }

  inspectMany(targets: readonly string[]): Map<string, InspectedCredentialSlot> {
    const out = new Map<string, InspectedCredentialSlot>();
    for (const t of targets) {
      out.set(t, this.inspectTarget(t));
    }
    return out;
  }

  copyTarget(
    srcTarget: string,
    dstTarget: string,
    opts?: {
      readonly dstUser?: string;
      readonly expectedProfileKey?: string;
      readonly expectedHash?: string;
    },
  ): CopyCredentialResult {
    const raw = this.items.get(srcTarget);
    if (!raw) {
      return { ok: false, error: "source-not-found" };
    }
    const copy = Buffer.from(raw);
    const hash = shortBlobHashUpper(copy);
    const meta = extractAccountCredentialMeta(copy);
    if (
      meta.emailConflict ||
      (opts?.expectedProfileKey && meta.profileKey !== opts.expectedProfileKey.toLowerCase())
    ) {
      copy.fill(0);
      return { ok: false, mismatch: true, error: "credential-profile-mismatch" };
    }
    if (opts?.expectedHash && hash !== opts.expectedHash.toUpperCase()) {
      copy.fill(0);
      return { ok: false, error: "credential-hash-changed" };
    }
    this.items.set(dstTarget, copy);
    return {
      ok: true,
      bytes: copy.byteLength,
      hash,
      email: meta.email,
      profileKey: meta.profileKey,
      refreshHash: meta.refreshHash,
    };
  }

  removeTarget(target: string): boolean {
    return this.items.delete(target);
  }
}

const WIN32_ACCOUNT_CRED_PS_SCRIPT = `
$ErrorActionPreference = 'Stop'
if ($ExecutionContext.SessionState.LanguageMode -eq 'ConstrainedLanguage') {
  Write-Output '{"ok":false,"error":"constrained-language"}'
  exit 1
}
[Console]::InputEncoding = [System.Text.Encoding]::UTF8
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class AgyFcAcctCred {
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  public struct CREDENTIAL {
    public uint Flags;
    public uint Type;
    public string TargetName;
    public string Comment;
    public long LastWritten;
    public uint CredentialBlobSize;
    public IntPtr CredentialBlob;
    public uint Persist;
    public uint AttributeCount;
    public IntPtr Attributes;
    public string TargetAlias;
    public string UserName;
  }

  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  public static extern bool CredReadW(string target, uint type, int reservedFlag, out IntPtr credentialPtr);

  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  public static extern bool CredWriteW([In] ref CREDENTIAL userCredential, uint flags);

  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  public static extern bool CredDeleteW(string target, uint type, int flags);

  [DllImport("advapi32.dll")]
  public static extern void CredFree(IntPtr cred);

  public static void ZeroNative(IntPtr ptr, int size) {
    if (ptr == IntPtr.Zero || size <= 0) return;
    byte[] zeros = new byte[Math.Min(size, 4096)];
    int offset = 0;
    while (offset < size) {
      int chunk = Math.Min(zeros.Length, size - offset);
      Marshal.Copy(zeros, 0, IntPtr.Add(ptr, offset), chunk);
      offset += chunk;
    }
  }
}
"@

$req = ConvertFrom-Json ([Console]::In.ReadToEnd())
$op = [string]$req.op

function Read-BlobB64([string]$target) {
  $ptr = [IntPtr]::Zero
  if (-not [AgyFcAcctCred]::CredReadW($target, 1, 0, [ref]$ptr)) {
    $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
    if ($err -eq 1168) {
      return @{ ok = $true; exists = $false; dataB64 = '' }
    }
    return @{ ok = $false; exists = $false; error = ('read_failed_' + $err) }
  }
  [byte[]]$bytes = $null
  try {
    $c = [System.Runtime.InteropServices.Marshal]::PtrToStructure($ptr, [Type][AgyFcAcctCred+CREDENTIAL])
    $size = [int]$c.CredentialBlobSize
    $bytes = New-Object byte[] $size
    if ($size -gt 0 -and $c.CredentialBlob -ne [IntPtr]::Zero) {
      [System.Runtime.InteropServices.Marshal]::Copy($c.CredentialBlob, $bytes, 0, $size)
    }
    return @{
      ok = $true
      exists = $true
      dataB64 = [Convert]::ToBase64String($bytes)
      persist = [uint32]$(if ($c.Persist -ne 0) { $c.Persist } else { 2 })
      userName = [string]$c.UserName
      comment = [string]$c.Comment
    }
  } finally {
    if ($null -ne $bytes) { [Array]::Clear($bytes, 0, $bytes.Length) }
    if ($ptr -ne [IntPtr]::Zero) { [AgyFcAcctCred]::CredFree($ptr) }
  }
}

if ($op -eq 'read_many') {
  $out = @{}
  foreach ($t in $req.targets) {
    $key = [string]$t
    $r = Read-BlobB64 $key
    $out[$key] = @{ ok = $r.ok; exists = $r.exists; dataB64 = $r.dataB64; error = $r.error }
  }
  Write-Output (ConvertTo-Json -InputObject @{ ok = $true; items = $out } -Compress -Depth 5)
} elseif ($op -eq 'write_b64') {
  [byte[]]$bytes = $null
  $blobPtr = [IntPtr]::Zero
  try {
    $bytes = [Convert]::FromBase64String([string]$req.dataB64)
    $size = $bytes.Length
    if ($size -gt 0) {
      $blobPtr = [System.Runtime.InteropServices.Marshal]::AllocHGlobal($size)
      [System.Runtime.InteropServices.Marshal]::Copy($bytes, 0, $blobPtr, $size)
    }
    $next = New-Object AgyFcAcctCred+CREDENTIAL
    $next.Flags = 0
    $next.Type = 1
    $next.TargetName = [string]$req.dst
    $next.Comment = if ([string]::IsNullOrEmpty([string]$req.comment)) { 'agy-family-control local account backup' } else { [string]$req.comment }
    $next.CredentialBlobSize = [uint32]$size
    $next.CredentialBlob = $blobPtr
    $next.Persist = 2
    $next.AttributeCount = 0
    $next.Attributes = [IntPtr]::Zero
    $next.TargetAlias = $null
    $next.UserName = if ([string]::IsNullOrEmpty([string]$req.userName)) { 'antigravity' } else { [string]$req.userName }
    if (-not [AgyFcAcctCred]::CredWriteW([ref]$next, 0)) {
      $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
      Write-Output ('{"ok":false,"error":"write_failed_' + $err + '"}')
      exit 1
    }
    Write-Output ('{"ok":true,"bytes":' + $size + '}')
  } finally {
    if ($null -ne $bytes) { [Array]::Clear($bytes, 0, $bytes.Length) }
    if ($blobPtr -ne [IntPtr]::Zero) {
      [AgyFcAcctCred]::ZeroNative($blobPtr, $size)
      [System.Runtime.InteropServices.Marshal]::FreeHGlobal($blobPtr)
    }
  }
} elseif ($op -eq 'delete') {
  $ok = [AgyFcAcctCred]::CredDeleteW([string]$req.target, 1, 0)
  if (-not $ok) {
    $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
    if ($err -ne 1168) {
      Write-Output ('{"ok":false,"error":"delete_failed_' + $err + '"}')
      exit 1
    }
  }
  Write-Output '{"ok":true}'
} else {
  Write-Output '{"ok":false,"error":"unknown_op"}'
  exit 1
}
`;

function resolveWindowsPowerShellExe(env: NodeJS.ProcessEnv): string {
  const sysRoot = env.SystemRoot || "C:\\Windows";
  const candidate = path.join(
    sysRoot,
    "System32",
    "WindowsPowerShell",
    "v1.0",
    "powershell.exe",
  );
  return fs.existsSync(candidate) ? candidate : "powershell.exe";
}

class Win32CredManAccountVault implements AccountCredentialVault {
  readonly backend = "win32-credman" as const;
  private readonly env: NodeJS.ProcessEnv;

  constructor(env: NodeJS.ProcessEnv = process.env) {
    this.env = env;
  }

  isSupported(): boolean {
    return process.platform === "win32";
  }

  private invokePs(payload: Record<string, unknown>): Record<string, unknown> | null {
    const ps = resolveWindowsPowerShellExe(this.env);
    const res = spawnSync(
      ps,
      ["-NoProfile", "-NonInteractive", "-Command", WIN32_ACCOUNT_CRED_PS_SCRIPT],
      {
        input: JSON.stringify(payload),
        encoding: "utf8",
        stdio: ["pipe", "pipe", "pipe"],
        windowsHide: true,
        timeout: 15_000,
        env: this.env,
      },
    );
    const out = typeof res.stdout === "string" ? res.stdout.trim() : "";
    if (!out) return null;
    try {
      const lines = out.split(/\r?\n/);
      return JSON.parse(lines[lines.length - 1] ?? "") as Record<string, unknown>;
    } catch {
      return null;
    }
  }

  private readRawBytes(target: string): { ok: boolean; exists: boolean; buf: Buffer | null; error?: string } {
    const parsed = this.invokePs({ op: "read_many", targets: [target] });
    const items =
      parsed?.ok && parsed.items && typeof parsed.items === "object"
        ? (parsed.items as Record<string, Record<string, unknown>>)
        : null;
    const entry = items?.[target];
    if (!entry || entry.ok !== true) {
      return {
        ok: false,
        exists: false,
        buf: null,
        error: typeof entry?.error === "string" ? entry.error : "credman_unavailable",
      };
    }
    if (entry.exists !== true || typeof entry.dataB64 !== "string" || !entry.dataB64) {
      return { ok: true, exists: false, buf: null };
    }
    return { ok: true, exists: true, buf: Buffer.from(entry.dataB64, "base64") };
  }

  inspectTarget(target: string): InspectedCredentialSlot {
    return this.inspectMany([target]).get(target) ?? {
      ok: false,
      exists: false,
      bytes: 0,
      hash: "",
      email: "",
      profileKey: "",
      refreshHash: "",
      unavailable: true,
    };
  }

  inspectMany(targets: readonly string[]): Map<string, InspectedCredentialSlot> {
    const unique = [...new Set(targets.filter(Boolean))];
    const out = new Map<string, InspectedCredentialSlot>();
    if (unique.length === 0) return out;
    const parsed = this.invokePs({ op: "read_many", targets: unique });
    const items =
      parsed?.ok && parsed.items && typeof parsed.items === "object"
        ? (parsed.items as Record<string, Record<string, unknown>>)
        : null;
    for (const target of unique) {
      const entry = items?.[target];
      if (!entry || entry.ok !== true) {
        out.set(target, {
          ok: false,
          exists: false,
          bytes: 0,
          hash: "",
          email: "",
          profileKey: "",
          refreshHash: "",
          unavailable: true,
          error: typeof entry?.error === "string" ? entry.error : "credman_unavailable",
        });
        continue;
      }
      if (entry.exists !== true || typeof entry.dataB64 !== "string" || !entry.dataB64) {
        out.set(target, inspectLoadedCredentialBytes(null));
        continue;
      }
      const rawBuf = Buffer.from(entry.dataB64, "base64");
      out.set(target, inspectLoadedCredentialBytes(rawBuf));
    }
    return out;
  }

  copyTarget(
    srcTarget: string,
    dstTarget: string,
    opts?: {
      readonly dstUser?: string;
      readonly expectedProfileKey?: string;
      readonly expectedHash?: string;
    },
  ): CopyCredentialResult {
    const loaded = this.readRawBytes(srcTarget);
    if (!loaded.ok || !loaded.exists || !loaded.buf) {
      return { ok: false, error: loaded.error ?? "source-not-found" };
    }
    const rawBuf = loaded.buf;
    try {
      const hash = shortBlobHashUpper(rawBuf);
      const meta = extractAccountCredentialMeta(rawBuf);
      if (
        meta.emailConflict ||
        (opts?.expectedProfileKey &&
          meta.profileKey !== opts.expectedProfileKey.toLowerCase())
      ) {
        return { ok: false, mismatch: true, error: "credential-profile-mismatch" };
      }
      if (opts?.expectedHash && hash !== opts.expectedHash.toUpperCase()) {
        return { ok: false, error: "credential-hash-changed" };
      }
      const writeRes = this.invokePs({
        op: "write_b64",
        dst: dstTarget,
        userName: opts?.dstUser ?? "antigravity",
        comment:
          dstTarget === ACTIVE_ANTIGRAVITY_CRED_TARGET ||
          dstTarget === ACTIVE_UNIFIED_ANTIGRAVITY_CRED_TARGET
            ? ""
            : "agy-family-control local account backup",
        dataB64: rawBuf.toString("base64"),
      });
      if (!writeRes || writeRes.ok !== true) {
        return {
          ok: false,
          error: typeof writeRes?.error === "string" ? writeRes.error : "credman_write_failed",
        };
      }
      return {
        ok: true,
        bytes: rawBuf.byteLength,
        hash,
        email: meta.email,
        profileKey: meta.profileKey,
        refreshHash: meta.refreshHash,
      };
    } finally {
      rawBuf.fill(0);
    }
  }

  removeTarget(target: string): boolean {
    const res = this.invokePs({ op: "delete", target });
    return Boolean(res?.ok);
  }
}

const MAC_KEYCHAIN_UNAVAILABLE_RE = /-25308|-25293|interaction not allowed|keychain.*locked/i;
const LINUX_KEYRING_UNAVAILABLE_RE =
  /cannot autolaunch d-bus|org\.freedesktop\.secrets|no such interface|cannot connect to|dbus|keyring.*locked|serviceunknown/i;

function buildMacKeychainReadJxaScript(service: string, account: string): string {
  return [
    "ObjC.import('Foundation');",
    "ObjC.import('Security');",
    "ObjC.import('stdlib');",
    "try {",
    "  if (typeof ObjC.bindFunction === 'function') {",
    "    ObjC.bindFunction('SecKeychainSetUserInteractionAllowed', ['int', ['bool']]);",
    "    ObjC.bindFunction('SecItemCopyMatching', ['int', ['id', 'id*']]);",
    "  }",
    "  if (typeof $.SecKeychainSetUserInteractionAllowed === 'function') $.SecKeychainSetUserInteractionAllowed(false);",
    "  const isRef = v => Boolean(v) && (Object.prototype.toString.call(v) === '[object Ref]' || String(v) === '[object Ref]');",
    "  const toObj = v => (isRef(v) && typeof ObjC.castRefToObject === 'function' ? ObjC.castRefToObject(v) : v);",
    `  const service = $(${JSON.stringify(service)});`,
    `  const account = $(${JSON.stringify(account)});`,
    "  const query = $.NSMutableDictionary.alloc.init;",
    "  query.setObjectForKey(toObj($.kSecClassGenericPassword) || $('genp'), toObj($.kSecClass) || $('class'));",
    "  query.setObjectForKey(service, toObj($.kSecAttrService) || $('svce'));",
    "  query.setObjectForKey(account, toObj($.kSecAttrAccount) || $('acct'));",
    "  query.setObjectForKey($.NSNumber.numberWithBool(true), toObj($.kSecReturnData) || $('r_Data'));",
    "  query.setObjectForKey(toObj($.kSecMatchLimitOne) || $('m_LimitOne'), toObj($.kSecMatchLimit) || $('m_Limit'));",
    "  const outRef = Ref();",
    "  const status = $.SecItemCopyMatching(query, outRef);",
    "  if (status !== 0) $.exit(status === -25300 ? 44 : 1);",
    "  const dataObj = toObj(outRef[0]);",
    "  if (!dataObj || (typeof dataObj.isNil === 'function' && dataObj.isNil())) $.exit(1);",
    "  const b64 = ObjC.unwrap(dataObj.base64EncodedStringWithOptions(0));",
    "  const outData = $(b64 + '\\n').dataUsingEncoding($.NSUTF8StringEncoding);",
    "  $.NSFileHandle.fileHandleWithStandardOutput.writeData(outData);",
    "} catch (e) { $.exit(1); }",
  ].join("\n") + "\n";
}

function buildMacKeychainWriteJxaScript(
  service: string,
  account: string,
  dataBase64: string,
): string {
  return [
    "ObjC.import('Foundation');",
    "ObjC.import('Security');",
    "ObjC.import('stdlib');",
    "try {",
    "  if (typeof ObjC.bindFunction === 'function') {",
    "    ObjC.bindFunction('SecItemUpdate', ['int', ['id', 'id']]);",
    "    ObjC.bindFunction('SecItemAdd', ['int', ['id', 'void*']]);",
    "  }",
    "  const isRef = v => Boolean(v) && (Object.prototype.toString.call(v) === '[object Ref]' || String(v) === '[object Ref]');",
    "  const toObj = v => (isRef(v) && typeof ObjC.castRefToObject === 'function' ? ObjC.castRefToObject(v) : v);",
    `  const service = $(${JSON.stringify(service)});`,
    `  const account = $(${JSON.stringify(account)});`,
    `  const data = $.NSData.alloc.initWithBase64EncodedStringOptions($(${JSON.stringify(dataBase64)}), 0);`,
    "  if (!data || data.isNil()) $.exit(1);",
    "  const kVal = toObj($.kSecValueData) || $('v_Data');",
    "  const query = $.NSMutableDictionary.alloc.init;",
    "  query.setObjectForKey(toObj($.kSecClassGenericPassword) || $('genp'), toObj($.kSecClass) || $('class'));",
    "  query.setObjectForKey(service, toObj($.kSecAttrService) || $('svce'));",
    "  query.setObjectForKey(account, toObj($.kSecAttrAccount) || $('acct'));",
    "  const attrs = $.NSMutableDictionary.alloc.init;",
    "  attrs.setObjectForKey(data, kVal);",
    "  let status = $.SecItemUpdate(query, attrs);",
    "  if (status === -25300) {",
    "    const addQuery = query.mutableCopy;",
    "    addQuery.setObjectForKey(data, kVal);",
    "    status = $.SecItemAdd(addQuery, null);",
    "    if (status === -25299) status = $.SecItemUpdate(query, attrs);",
    "  }",
    "  if (status !== 0) $.exit(1);",
    "} catch (e) { $.exit(1); }",
  ].join("\n") + "\n";
}

export function isHeadlessLinuxWithoutKeyring(
  platform: NodeJS.Platform,
  env: NodeJS.ProcessEnv,
): boolean {
  if (platform !== "linux") return false;
  return !env.DBUS_SESSION_BUS_ADDRESS && !env.DISPLAY && !env.WAYLAND_DISPLAY;
}

class PosixKeyringAccountVault implements AccountCredentialVault {
  readonly backend: "darwin-keychain" | "linux-secret-service" | "unsupported";
  readonly unsupportedReasonCode?: string;
  private readonly env: NodeJS.ProcessEnv;
  private readonly runSpawn: typeof spawnSync;

  constructor(
    platform: NodeJS.Platform = process.platform,
    env: NodeJS.ProcessEnv = process.env,
    runSpawn: typeof spawnSync = spawnSync,
  ) {
    this.env = env;
    this.runSpawn = runSpawn;
    if (platform === "darwin") {
      this.backend = "darwin-keychain";
    } else if (platform === "linux") {
      if (isHeadlessLinuxWithoutKeyring(platform, env)) {
        this.backend = "unsupported";
        this.unsupportedReasonCode = "linux_headless_no_keyring";
      } else {
        const check = this.runSpawn("secret-tool", ["--version"], {
          stdio: ["ignore", "pipe", "pipe"],
          env,
          timeout: 3000,
        });
        const errCode = (check.error as NodeJS.ErrnoException | undefined)?.code;
        if (errCode === "ENOENT" || (check.error && check.status !== 0)) {
          this.backend = "unsupported";
          this.unsupportedReasonCode = "linux_secret_tool_missing";
        } else {
          this.backend = "linux-secret-service";
        }
      }
    } else {
      this.backend = "unsupported";
      this.unsupportedReasonCode = "unsupported_platform";
    }
  }

  isSupported(): boolean {
    return this.backend !== "unsupported";
  }

  getUnsupportedGuidance(locale: "zh-CN" | "en" = "zh-CN"): string {
    const en = locale === "en";
    if (this.unsupportedReasonCode === "linux_headless_no_keyring") {
      return en
        ? "Headless Linux / Remote-SSH session detected (no desktop Secret Service keyring); switch accounts in your local desktop window and reconnect."
        : "当前处于无桌面密钥环的 Linux / Remote-SSH 环境（Secret Service 不可用），请在本机桌面端窗口切号后重连。";
    }
    if (this.unsupportedReasonCode === "linux_secret_tool_missing") {
      return en
        ? "secret-tool (libsecret-tools) is not installed on this Linux host; install libsecret-tools to enable OS keyring account switching."
        : "当前 Linux 环境未安装 secret-tool（libsecret-tools），请安装 libsecret-tools 后再使用系统密钥环一键切号。";
    }
    return en
      ? "OS credential keyring is unavailable on this system."
      : "当前系统环境暂不支持系统密钥环凭据切换。";
  }

  private readRawBytes(target: string): { ok: boolean; exists: boolean; buf: Buffer | null; error?: string } {
    if (!this.isSupported()) {
      return { ok: false, exists: false, buf: null, error: this.unsupportedReasonCode ?? "unsupported" };
    }
    const { service, account } = splitPosixCredTarget(target);
    if (this.backend === "darwin-keychain") {
      const readViaJxa = (): Buffer | null => {
        const jxa = buildMacKeychainReadJxaScript(service, account);
        const jxaRes = this.runSpawn("/usr/bin/osascript", ["-l", "JavaScript"], {
          input: jxa,
          encoding: "utf8",
          stdio: ["pipe", "pipe", "pipe"],
          timeout: 8000,
          env: this.env,
        });
        if (jxaRes.status !== 0 || typeof jxaRes.stdout !== "string") return null;
        const b64 = jxaRes.stdout.trim();
        return decodeStrictBase64(b64);
      };

      const res = this.runSpawn(
        "/usr/bin/security",
        ["find-generic-password", "-s", service, "-a", account, "-w"],
        { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 8000, env: this.env },
      );
      if (res.status === 0 && typeof res.stdout === "string") {
        const trimmed = res.stdout.replace(/[\r\n]+$/, "");
        return { ok: true, exists: Boolean(trimmed), buf: trimmed ? Buffer.from(trimmed, "utf8") : null };
      }
      const stderr = `${String(res.stderr ?? "")} ${String(res.stdout ?? "")}`;
      if (MAC_KEYCHAIN_UNAVAILABLE_RE.test(stderr)) {
        return { ok: false, exists: false, buf: null, error: "keychain_locked" };
      }
      // Fall back to JXA `SecItemCopyMatching` in case item was written with JXA ACLs (e.g. >3.8KB payload in agy-powertools)
      const jxaBuf = readViaJxa();
      if (jxaBuf) {
        return { ok: true, exists: true, buf: jxaBuf };
      }
      if (res.status === 44 || /could not be found/i.test(stderr)) {
        return { ok: true, exists: false, buf: null };
      }
      return { ok: false, exists: false, buf: null, error: "keychain_read_failed" };
    }

    const res = this.runSpawn(
      "secret-tool",
      ["lookup", "service", service, "username", account],
      { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 8000, env: this.env },
    );
    if (res.status === 0 && typeof res.stdout === "string" && res.stdout.length > 0) {
      return { ok: true, exists: true, buf: Buffer.from(res.stdout, "utf8") };
    }
    const stderr = String(res.stderr ?? "");
    if (res.error || LINUX_KEYRING_UNAVAILABLE_RE.test(stderr)) {
      return { ok: false, exists: false, buf: null, error: "secret_service_unavailable" };
    }
    if (res.status === 1 && !stderr.trim()) {
      return { ok: true, exists: false, buf: null };
    }
    return { ok: false, exists: false, buf: null, error: "secret_service_read_failed" };
  }

  inspectTarget(target: string): InspectedCredentialSlot {
    const loaded = this.readRawBytes(target);
    if (!loaded.ok) {
      return {
        ok: false,
        exists: false,
        bytes: 0,
        hash: "",
        email: "",
        profileKey: "",
        refreshHash: "",
        unavailable: true,
        error: loaded.error,
      };
    }
    return inspectLoadedCredentialBytes(loaded.buf);
  }

  inspectMany(targets: readonly string[]): Map<string, InspectedCredentialSlot> {
    const out = new Map<string, InspectedCredentialSlot>();
    for (const t of targets) {
      out.set(t, this.inspectTarget(t));
    }
    return out;
  }

  copyTarget(
    srcTarget: string,
    dstTarget: string,
    opts?: {
      readonly dstUser?: string;
      readonly expectedProfileKey?: string;
      readonly expectedHash?: string;
    },
  ): CopyCredentialResult {
    const loaded = this.readRawBytes(srcTarget);
    if (!loaded.ok || !loaded.exists || !loaded.buf) {
      return { ok: false, error: loaded.error ?? "source-not-found" };
    }
    const rawBuf = loaded.buf;
    try {
      const hash = shortBlobHashUpper(rawBuf);
      const meta = extractAccountCredentialMeta(rawBuf);
      if (
        meta.emailConflict ||
        (opts?.expectedProfileKey &&
          meta.profileKey !== opts.expectedProfileKey.toLowerCase())
      ) {
        return { ok: false, mismatch: true, error: "credential-profile-mismatch" };
      }
      if (opts?.expectedHash && hash !== opts.expectedHash.toUpperCase()) {
        return { ok: false, error: "credential-hash-changed" };
      }
      const { service, account } = splitPosixCredTarget(dstTarget);
      if (this.backend === "darwin-keychain") {
        // Match agy-powertools v2.20.8: prefer `/usr/bin/security -i` via stdin (zero argv leakage, preserves native
        // Keychain ACLs), falling back to Security.framework JXA `SecItemUpdate`/`SecItemAdd` over stdin for >=3.8KB blobs!
        const secretText = rawBuf.toString("utf8");
        const cmdPrefix = `add-generic-password -U -s ${JSON.stringify(service)} -a ${JSON.stringify(account)} -X `;
        const hexCmdBytes = Buffer.byteLength(cmdPrefix, "utf8") + rawBuf.length * 2 + 1;
        const singleQuoteSafe = /^[\x20-\x7e]+$/.test(secretText) && !secretText.includes("'");
        const rawCmd = singleQuoteSafe
          ? `add-generic-password -U -s ${JSON.stringify(service)} -a ${JSON.stringify(account)} -w '${secretText}'\n`
          : "";

        let writeRes: ReturnType<typeof spawnSync>;
        if (hexCmdBytes < 3800) {
          writeRes = this.runSpawn("/usr/bin/security", ["-i"], {
            input: `${cmdPrefix}${rawBuf.toString("hex")}\n`,
            stdio: ["pipe", "ignore", "pipe"],
            timeout: 8000,
            env: this.env,
          });
        } else if (rawCmd && Buffer.byteLength(rawCmd, "utf8") < 3800) {
          writeRes = this.runSpawn("/usr/bin/security", ["-i"], {
            input: rawCmd,
            stdio: ["pipe", "ignore", "pipe"],
            timeout: 8000,
            env: this.env,
          });
        } else {
          const jxa = buildMacKeychainWriteJxaScript(
            service,
            account,
            rawBuf.toString("base64"),
          );
          writeRes = this.runSpawn("/usr/bin/osascript", ["-l", "JavaScript"], {
            input: jxa,
            stdio: ["pipe", "ignore", "pipe"],
            timeout: 8000,
            env: this.env,
          });
        }
        if (writeRes.status !== 0) {
          return { ok: false, error: "keychain_write_failed" };
        }
      } else {
        const writeRes = this.runSpawn(
          "secret-tool",
          ["store", "--label=Antigravity Auth", "service", service, "username", account],
          { input: rawBuf, stdio: ["pipe", "ignore", "pipe"], timeout: 8000, env: this.env },
        );
        if (writeRes.status !== 0) {
          return { ok: false, error: "secret_service_write_failed" };
        }
      }
      return {
        ok: true,
        bytes: rawBuf.byteLength,
        hash,
        email: meta.email,
        profileKey: meta.profileKey,
        refreshHash: meta.refreshHash,
      };
    } finally {
      rawBuf.fill(0);
    }
  }

  removeTarget(target: string): boolean {
    if (!this.isSupported()) return false;
    const { service, account } = splitPosixCredTarget(target);
    if (this.backend === "darwin-keychain") {
      const res = this.runSpawn(
        "/usr/bin/security",
        ["delete-generic-password", "-s", service, "-a", account],
        { stdio: "ignore", timeout: 5000, env: this.env },
      );
      return res.status === 0 || res.status === 44;
    }
    const res = this.runSpawn(
      "secret-tool",
      ["clear", "service", service, "username", account],
      { stdio: "ignore", timeout: 5000, env: this.env },
    );
    return res.status === 0;
  }
}

export function createAccountCredentialVault(opts?: {
  readonly platform?: NodeJS.Platform;
  readonly env?: NodeJS.ProcessEnv;
  readonly runSpawn?: typeof spawnSync;
}): AccountCredentialVault {
  const platform = opts?.platform ?? process.platform;
  const env = opts?.env ?? process.env;
  // Office validation must never inspect, copy or delete credentials of a desktop account.
  if (env.AGY_FC_OFFICE_PROFILE === "1" || process.env.AGY_FC_OFFICE_PROFILE === "1") {
    return {
      backend: "unsupported", unsupportedReasonCode: "office_profile", isSupported: () => false,
      inspectTarget: () => ({ ok: false, exists: false, unavailable: true, bytes: 0,
        hash: "", email: "", profileKey: "", refreshHash: "" }),
      inspectMany: () => new Map(), copyTarget: () => ({ ok: false }), removeTarget: () => false,
    };
  }
  if (platform === "win32") {
    return new Win32CredManAccountVault(env);
  }
  return new PosixKeyringAccountVault(platform, env, opts?.runSpawn);
}

export function clearStandaloneDictationTokenSafe(userHomeDir = os.homedir()): void {
  try {
    const resolvedHome = fs.realpathSync.native(path.resolve(userHomeDir));
    const geminiDir = path.join(resolvedHome, ".gemini");
    if (!fs.existsSync(geminiDir) || !fs.lstatSync(geminiDir).isDirectory()) {
      return;
    }
    const tokenFile = path.join(geminiDir, "jetski-standalone-oauth-token");
    if (fs.existsSync(tokenFile) && fs.lstatSync(tokenFile).isFile()) {
      fs.unlinkSync(tokenFile);
    }
  } catch {
    // Non-fatal cleanup
  }
}

interface RawPowertoolsBucket {
  readonly bucketId?: string;
  readonly window?: string;
  readonly remainingFraction?: number | null;
  readonly resetTimeMs?: number | null;
  readonly disabled?: boolean;
}

interface RawPowertoolsGroup {
  readonly displayName?: string;
  readonly key?: string;
  readonly buckets?: readonly RawPowertoolsBucket[];
}

interface RawPowertoolsAccount {
  readonly id?: string;
  readonly email?: string;
  readonly name?: string;
  readonly alias?: string;
  readonly avatarUrl?: string;
  readonly tier?: RawUserTierLike | null;
  readonly groups?: readonly RawPowertoolsGroup[];
  readonly hasCredential?: boolean;
  readonly credHash?: string;
  readonly refreshHash?: string;
  readonly quarantined?: boolean;
  readonly disabled?: boolean;
  readonly syncedAtMs?: number | null;
}

export function convertPowertoolsGroupsToQuotaSlots(
  groups: unknown,
): LocalAccountQuotaSlotInput[] {
  if (!Array.isArray(groups)) return [];
  const slots: LocalAccountQuotaSlotInput[] = [];
  const seen = new Set<string>();
  for (let idx = 0; idx < groups.length; idx++) {
    const g = groups[idx] as RawPowertoolsGroup | null;
    if (!g || typeof g !== "object") continue;
    const rawBuckets = Array.isArray(g.buckets) ? g.buckets : [];
    const combined = `${String(g.displayName ?? "")} ${String(g.key ?? "")} ${rawBuckets
      .map((b) => String(b?.bucketId ?? ""))
      .join(" ")}`;
    const prefix = /argon/i.test(combined)
      ? "argon"
      : /claude|gpt|openai|\b3p\b/i.test(combined)
        ? "3p"
        : /gemini/i.test(combined)
          ? "gemini"
          : "";
    if (!prefix) continue;

    for (const b of rawBuckets) {
      if (!b || b.disabled === true) continue;
      if (typeof b.remainingFraction !== "number" || !Number.isFinite(b.remainingFraction)) {
        continue;
      }
      const isWeekly =
        b.window === "weekly" ||
        b.window === "7d" ||
        /weekly|7d/i.test(String(b.bucketId ?? ""));
      const window: "5h" | "weekly" = isWeekly ? "weekly" : "5h";
      const canonicalId = `${prefix}-${window}`;
      if (seen.has(canonicalId)) continue;
      seen.add(canonicalId);
      const clampedFrac = Math.max(0, Math.min(1, b.remainingFraction));
      const resetAtMs =
        typeof b.resetTimeMs === "number" && Number.isFinite(b.resetTimeMs) && b.resetTimeMs > 0
          ? Math.round(b.resetTimeMs)
          : null;
      slots.push({
        bucketId: canonicalId,
        window,
        remainingPpm: Math.round(clampedFrac * 1_000_000),
        resetAtMs,
      });
    }
  }
  return slots;
}

export function resolvePowertoolsPluginDataDir(
  userHomeDir: string,
  overrideDir?: string,
  opts?: {
    readonly platform?: NodeJS.Platform;
    readonly env?: NodeJS.ProcessEnv;
  },
): string {
  if (overrideDir && overrideDir.trim()) {
    return path.resolve(overrideDir.trim());
  }
  const env = opts?.env ?? process.env;
  if (typeof env.AGY_POWERTOOLS_DATA_DIR === "string" && env.AGY_POWERTOOLS_DATA_DIR.trim()) {
    return path.resolve(env.AGY_POWERTOOLS_DATA_DIR.trim());
  }
  const platform = opts?.platform ?? process.platform;
  const canonicalGeminiDir = path.join(
    userHomeDir,
    ".gemini",
    "antigravity",
    "plugin_data",
    "agy-powertools",
  );
  const candidates: string[] = [canonicalGeminiDir];
  if (platform === "darwin") {
    candidates.push(path.join(userHomeDir, "Library", "Application Support", "agy-powertools"));
  } else if (platform === "linux") {
    const xdgConfig =
      typeof env.XDG_CONFIG_HOME === "string" && path.isAbsolute(env.XDG_CONFIG_HOME.trim())
        ? env.XDG_CONFIG_HOME.trim()
        : path.join(userHomeDir, ".config");
    const xdgData =
      typeof env.XDG_DATA_HOME === "string" && path.isAbsolute(env.XDG_DATA_HOME.trim())
        ? env.XDG_DATA_HOME.trim()
        : path.join(userHomeDir, ".local", "share");
    candidates.push(path.join(xdgConfig, "agy-powertools"));
    candidates.push(path.join(xdgData, "agy-powertools"));
  } else if (platform === "win32") {
    const localAppData = env.LOCALAPPDATA?.trim() || path.join(userHomeDir, "AppData", "Local");
    candidates.push(path.join(localAppData, "agy-powertools"));
  }

  for (const dir of candidates) {
    if (
      fs.existsSync(path.join(dir, "accounts.json")) ||
      fs.existsSync(path.join(dir, "quota-snapshots.json"))
    ) {
      return dir;
    }
  }
  for (const dir of candidates) {
    if (fs.existsSync(dir)) {
      return dir;
    }
  }
  return canonicalGeminiDir;
}

function parsePowertoolsSnapshotTimestampMs(rawEntry: Record<string, unknown> | undefined): number {
  if (!rawEntry) return 0;
  for (const key of ["observedAt", "updatedAtMs", "syncedAtMs"] as const) {
    const val = rawEntry[key];
    if (typeof val === "number" && Number.isFinite(val) && val > 0) {
      return Math.round(val);
    }
    if (typeof val === "string" && val.trim()) {
      const parsed = Date.parse(val.trim());
      if (Number.isFinite(parsed) && parsed > 0) {
        return Math.round(parsed);
      }
    }
  }
  return 0;
}

function extractPowertoolsSnapshotsByEmail(
  ptSnapshotsDoc: Record<string, unknown> | null,
): Map<string, Record<string, unknown>> {
  const out = new Map<string, Record<string, unknown>>();
  if (!ptSnapshotsDoc) return out;
  const source =
    ptSnapshotsDoc.snapshots &&
    typeof ptSnapshotsDoc.snapshots === "object" &&
    !Array.isArray(ptSnapshotsDoc.snapshots)
      ? (ptSnapshotsDoc.snapshots as Record<string, unknown>)
      : ptSnapshotsDoc;
  for (const [key, rawVal] of Object.entries(source)) {
    if (!rawVal || typeof rawVal !== "object" || Array.isArray(rawVal)) continue;
    const entry = rawVal as Record<string, unknown>;
    const norm = normalizeCredEmail(entry.email) || normalizeCredEmail(key);
    if (norm) {
      out.set(norm, entry);
    }
  }
  return out;
}

function readJsonObjectSafe(filePath: string, maxBytes = 8 * 1024 * 1024): Record<string, unknown> | null {
  try {
    if (!fs.existsSync(filePath)) return null;
    const st = fs.statSync(filePath);
    if (!st.isFile() || st.size > maxBytes) return null;
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf8")) as unknown;
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

export interface SyncVaultAndInteropOptions {
  readonly pluginDataDir: string;
  readonly userHomeDir?: string;
  readonly powertoolsDataDir?: string;
  readonly activeEmailHint?: string | null;
  readonly vault?: AccountCredentialVault;
  readonly platform?: NodeJS.Platform;
  readonly env?: NodeJS.ProcessEnv;
  readonly nowMs?: number;
}

export interface SyncVaultAndInteropResult {
  readonly store: LocalAccountProfilesStore;
  readonly vaultSupported: boolean;
  readonly activeBackedUp: boolean;
  readonly importedFromPowertools: number;
  readonly updatedResetBuckets: number;
}

/**
 * Synchronizes local OS Keyring credential slots (`gemini:antigravity` <-> `agy-family-control:account:<profileKey>`),
 * enriches avatars / `Ultra 20x / 5x` tiers / cached quota snapshots / keyring backups from co-installed `agy-powertools`
 * when present on the same PC (writing ONLY masked emails to `account-profiles.json`), and promotes elapsed inactive reset windows.
 */
export function syncLocalAccountVaultAndPowertoolsInterop(
  opts: SyncVaultAndInteropOptions,
): SyncVaultAndInteropResult {
  const nowMs = opts.nowMs ?? Date.now();
  const userHomeDir = opts.userHomeDir ?? os.homedir();
  const profilesPath = path.join(opts.pluginDataDir, "account-profiles.json");
  const isSandboxedTestEnv =
    !opts.vault &&
    (Boolean((opts.env ?? process.env).NODE_TEST_CONTEXT) ||
      !samePath(userHomeDir, os.homedir()));
  const vault =
    opts.vault ??
    createAccountCredentialVault({
      platform: opts.platform,
      env: opts.env,
    });
  const vaultSupported = !isSandboxedTestEnv && vault.isSupported();

  let store = readLocalAccountProfiles(profilesPath);

  const ptDir = resolvePowertoolsPluginDataDir(userHomeDir, opts.powertoolsDataDir, {
    platform: opts.platform,
    env: opts.env,
  });
  const ptAccountsPath = path.join(ptDir, "accounts.json");
  const ptSnapshotsPath = path.join(ptDir, "quota-snapshots.json");
  const ptState = readJsonObjectSafe(ptAccountsPath);
  const ptSnapshotsDoc = readJsonObjectSafe(ptSnapshotsPath);
  const ptSnapshotsMap = extractPowertoolsSnapshotsByEmail(ptSnapshotsDoc);
  const ptAccounts: RawPowertoolsAccount[] = Array.isArray(ptState?.accounts)
    ? (ptState.accounts as RawPowertoolsAccount[])
    : [];

  // Build single batched keyring inspection list (covering both Antigravity 2.41+ unified target and legacy target)
  const targetsToInspect = new Set<string>([
    ACTIVE_ANTIGRAVITY_CRED_TARGET,
    ACTIVE_UNIFIED_ANTIGRAVITY_CRED_TARGET,
  ]);
  for (const p of store.profiles) {
    if (PROFILE_KEY_HEX16_RE.test(p.profileKey)) {
      targetsToInspect.add(fcVaultTargetForProfileKey(p.profileKey));
    }
  }
  for (const a of ptAccounts) {
    if (typeof a?.id === "string" && PT_ACCOUNT_ID_RE.test(a.id)) {
      targetsToInspect.add(ptVaultTargetForAccountId(a.id));
    }
    const normEmail = normalizeCredEmail(a?.email);
    if (normEmail) {
      targetsToInspect.add(fcVaultTargetForProfileKey(deriveLocalProfileKey(normEmail)));
    }
  }
  const hintEmail = normalizeCredEmail(opts.activeEmailHint);
  if (hintEmail) {
    targetsToInspect.add(fcVaultTargetForProfileKey(deriveLocalProfileKey(hintEmail)));
  }

  const inspected = vaultSupported
    ? vault.inspectMany([...targetsToInspect])
    : new Map<string, InspectedCredentialSlot>();

  const hintProfileKey = hintEmail ? deriveLocalProfileKey(hintEmail) : store.activeProfileKey;
  const pickedActive = pickActiveAntigravityCredential(inspected, hintProfileKey);
  const activeCredTarget = pickedActive.target;
  const activeCred = pickedActive.slot;
  let activeBackedUp = false;

  // 1. Back up active `gemini:antigravity[-unified]` credential to `agy-family-control:account:<profileKey>`
  if (
    vaultSupported &&
    activeCred?.ok &&
    activeCred.exists &&
    !activeCred.emailConflict &&
    activeCred.profileKey
  ) {
    const activeKey = activeCred.profileKey;
    const confirmedActive =
      (hintEmail && deriveLocalProfileKey(hintEmail) === activeKey) ||
      store.activeProfileKey === activeKey ||
      ptAccounts.some((a) => normalizeCredEmail(a?.email) === activeCred.email);

    const collidingOther = store.profiles.some(
      (p) =>
        p.profileKey !== activeKey &&
        p.hasCredential === true &&
        Boolean(activeCred.refreshHash) &&
        p.refreshHash === activeCred.refreshHash,
    );

    if (confirmedActive && !collidingOther && activeCred.emailSource !== "unverified-jwt") {
      const dstTarget = fcVaultTargetForProfileKey(activeKey);
      const existingSlot = inspected.get(dstTarget);
      if (
        !existingSlot?.exists ||
        existingSlot.hash !== activeCred.hash ||
        existingSlot.profileKey !== activeKey
      ) {
        const copied = vault.copyTarget(activeCredTarget, dstTarget, {
          dstUser: "antigravity",
          expectedProfileKey: activeKey,
          ...(activeCred.hash ? { expectedHash: activeCred.hash } : {}),
        });
        if (copied.ok) {
          activeBackedUp = true;
          inspected.set(dstTarget, {
            ok: true,
            exists: true,
            bytes: copied.bytes ?? activeCred.bytes,
            hash: copied.hash ?? activeCred.hash,
            email: activeCred.email,
            profileKey: activeKey,
            refreshHash: copied.refreshHash ?? activeCred.refreshHash,
          });
        }
      } else {
        activeBackedUp = true;
      }

      // Also heal co-installed `agy-powertools` active slot if it had a stale/missing backup (no pendingSwitch!)
      if (ptState && !ptState.pendingSwitch) {
        const matchingPtIdx = ptAccounts.findIndex(
          (a) =>
            normalizeCredEmail(a?.email) === activeCred.email &&
            typeof a?.id === "string" &&
            PT_ACCOUNT_ID_RE.test(a.id) &&
            !a.quarantined &&
            !a.disabled,
        );
        if (matchingPtIdx >= 0) {
          const ptAcct = ptAccounts[matchingPtIdx]!;
          const ptTarget = ptVaultTargetForAccountId(ptAcct.id!);
          const ptSlot = inspected.get(ptTarget);
          const ptCollides = ptAccounts.some(
            (other, idx) =>
              idx !== matchingPtIdx &&
              other?.hasCredential &&
              Boolean(activeCred.refreshHash) &&
              String(other.refreshHash ?? "").toLowerCase() === activeCred.refreshHash,
          );
          if (
            !ptCollides &&
            (!ptSlot?.exists ||
              ptSlot.profileKey !== activeKey ||
              !ptAcct.hasCredential ||
              ptState.activeId !== ptAcct.id)
          ) {
            const ptCopied =
              ptSlot?.exists && ptSlot.hash === activeCred.hash && ptSlot.profileKey === activeKey
                ? { ok: true, hash: ptSlot.hash, refreshHash: ptSlot.refreshHash }
                : vault.copyTarget(activeCredTarget, ptTarget, {
                    dstUser: "antigravity",
                    expectedProfileKey: activeKey,
                    ...(activeCred.hash ? { expectedHash: activeCred.hash } : {}),
                  });
            if (ptCopied.ok) {
              try {
                const clonedAccounts = (ptState.accounts as Record<string, unknown>[]).map(
                  (entry, idx) =>
                    idx === matchingPtIdx
                      ? {
                          ...entry,
                          hasCredential: true,
                          credHash: ptCopied.hash || activeCred.hash,
                          ...(activeCred.refreshHash ? { refreshHash: activeCred.refreshHash } : {}),
                          quarantined: false,
                        }
                      : entry,
                );
                atomicWriteFileSync(
                  ptAccountsPath,
                  JSON.stringify(
                    {
                      ...ptState,
                      activeId: ptAcct.id,
                      accounts: clonedAccounts,
                    },
                    null,
                    2,
                  ),
                );
              } catch {
                // Non-fatal interop heal
              }
            }
          }
        }
      }
    }
  }

  // 2. Import / enrich saved profiles, avatars, plan tiers, aliases, quotas & keyring slots from co-installed `agy-powertools`
  let importedFromPowertools = 0;
  for (const ptAcct of ptAccounts) {
    if (!ptAcct || ptAcct.disabled === true) continue;
    const normEmail = normalizeCredEmail(ptAcct.email);
    if (!normEmail) continue;
    const profileKey = deriveLocalProfileKey(normEmail);
    const existing = store.profiles.find((p) => p.profileKey === profileKey);

    // Copy verified credential from `agy-powertools:account:<id>` to `agy-family-control:account:<profileKey>` if needed
    const fcTarget = fcVaultTargetForProfileKey(profileKey);
    let fcSlot = inspected.get(fcTarget);
    if (
      vaultSupported &&
      (!fcSlot?.exists || fcSlot.profileKey !== profileKey) &&
      typeof ptAcct.id === "string" &&
      PT_ACCOUNT_ID_RE.test(ptAcct.id) &&
      !ptAcct.quarantined
    ) {
      const ptTarget = ptVaultTargetForAccountId(ptAcct.id);
      const ptSlot = inspected.get(ptTarget);
      if (ptSlot?.ok && ptSlot.exists && !ptSlot.emailConflict && ptSlot.profileKey === profileKey) {
        const copied = vault.copyTarget(ptTarget, fcTarget, {
          dstUser: "antigravity",
          expectedProfileKey: profileKey,
          ...(ptSlot.hash ? { expectedHash: ptSlot.hash } : {}),
        });
        if (copied.ok) {
          fcSlot = {
            ok: true,
            exists: true,
            bytes: copied.bytes ?? ptSlot.bytes,
            hash: copied.hash ?? ptSlot.hash,
            email: normEmail,
            profileKey,
            refreshHash: copied.refreshHash ?? ptSlot.refreshHash,
          };
          inspected.set(fcTarget, fcSlot);
        }
      }
    }

    const snapEntry = ptSnapshotsMap.get(normEmail);
    const snapGroups = Array.isArray(snapEntry?.groups)
      ? snapEntry.groups
      : Array.isArray(snapEntry?.buckets)
        ? [{ displayName: "Models", buckets: snapEntry.buckets }]
        : null;
    const snapUpdatedAtMs = parsePowertoolsSnapshotTimestampMs(snapEntry);
    const acctSyncedAtMs =
      typeof ptAcct.syncedAtMs === "number" && Number.isFinite(ptAcct.syncedAtMs)
        ? Math.round(ptAcct.syncedAtMs)
        : 0;

    const useSnap = snapGroups && snapUpdatedAtMs >= acctSyncedAtMs;
    const ptSlots = convertPowertoolsGroupsToQuotaSlots(
      useSnap ? snapGroups : ptAcct.groups,
    );
    const ptBestSyncedAtMs = Math.max(snapUpdatedAtMs, acctSyncedAtMs);

    const ptAvatar = sanitizeAvatarDataUrl(ptAcct.avatarUrl);
    const ptTierLabel = resolveSubscriptionTierLabel(ptAcct.tier ?? null);
    const ptDisplayName =
      typeof ptAcct.name === "string" && ptAcct.name.trim() ? ptAcct.name.trim() : null;
    const ptAlias =
      typeof ptAcct.alias === "string" && ptAcct.alias.trim() ? ptAcct.alias.trim() : "";

    const shouldAdoptBuckets =
      ptSlots.length > 0 &&
      (!existing ||
        existing.buckets.length === 0 ||
        ptBestSyncedAtMs > existing.syncedAtMs);

    const shouldUpsert =
      !existing ||
      shouldAdoptBuckets ||
      Boolean(ptAvatar && ptAvatar !== existing.avatarDataUrl) ||
      Boolean(
        ptTierLabel &&
          (!existing.planTier ||
            (existing.planTier === "Ultra" && ptTierLabel.startsWith("Ultra ")) ||
            existing.planTier === "Google AI Ultra"),
      ) ||
      Boolean(!existing.alias && ptAlias);

    if (shouldUpsert) {
      const isActiveKey =
        store.activeProfileKey === profileKey ||
        (!store.activeProfileKey &&
          activeCred?.exists &&
          activeCred.profileKey === profileKey);

      store = upsertLocalAccountProfile(
        profilesPath,
        {
          email: normEmail,
          profileKey,
          displayName: ptDisplayName ?? existing?.displayName ?? null,
          planTier: ptTierLabel || existing?.planTier || null,
          ...(existing?.alias ? {} : ptAlias ? { alias: ptAlias } : {}),
          avatarDataUrl: ptAvatar || existing?.avatarDataUrl || null,
          isFamilyAccount: existing?.isFamilyAccount ?? false,
          mode: existing?.mode ?? (existing?.isFamilyAccount ? "authorized_family" : "personal_bypass"),
          preserveQuota: !shouldAdoptBuckets,
          syncedAtMs: shouldAdoptBuckets
            ? ptBestSyncedAtMs || nowMs
            : existing?.syncedAtMs,
          setActive: isActiveKey ? true : false,
          buckets: shouldAdoptBuckets ? ptSlots : existing?.buckets ?? [],
        },
        nowMs,
      );
      importedFromPowertools++;
    }
  }

  // 3. Reconcile OS keyring status (`hasCredential`, `credHash`, `refreshHash`, `needsRelogin`) on every profile
  if (vaultSupported) {
    const usedRefreshOwners = new Map<string, string>();
    // Active profile claims its refreshHash first
    if (store.activeProfileKey) {
      const actSlot = inspected.get(fcVaultTargetForProfileKey(store.activeProfileKey));
      if (
        actSlot?.exists &&
        !actSlot.emailConflict &&
        actSlot.profileKey === store.activeProfileKey &&
        actSlot.refreshHash
      ) {
        usedRefreshOwners.set(actSlot.refreshHash, store.activeProfileKey);
      }
    }

    for (const prof of store.profiles) {
      const slot = inspected.get(fcVaultTargetForProfileKey(prof.profileKey));
      const validIdentity = Boolean(
        slot?.ok &&
          slot.exists &&
          !slot.emailConflict &&
          slot.profileKey === prof.profileKey,
      );
      let refreshCollision = false;
      if (validIdentity && slot?.refreshHash) {
        const owner = usedRefreshOwners.get(slot.refreshHash);
        if (owner && owner !== prof.profileKey) {
          refreshCollision = true;
        } else {
          usedRefreshOwners.set(slot.refreshHash, prof.profileKey);
        }
      }
      const hasCredential = validIdentity && !refreshCollision;
      const isAct = prof.profileKey === store.activeProfileKey;
      const activeMismatch = Boolean(
        isAct &&
          activeCred?.ok &&
          (!activeCred.exists ||
            activeCred.emailConflict ||
            (activeCred.profileKey && activeCred.profileKey !== prof.profileKey)),
      );
      const needsRelogin = !hasCredential || activeMismatch;
      const nextCredHash = hasCredential ? slot?.hash ?? "" : "";
      const nextRefreshHash = hasCredential ? slot?.refreshHash ?? "" : "";

      if (
        prof.hasCredential !== hasCredential ||
        prof.needsRelogin !== needsRelogin ||
        (prof.credHash ?? "") !== nextCredHash ||
        (prof.refreshHash ?? "") !== nextRefreshHash
      ) {
        store = patchLocalAccountProfileMeta(
          profilesPath,
          prof.profileKey,
          {
            hasCredential,
            needsRelogin,
            credHash: nextCredHash,
            refreshHash: nextRefreshHash,
          },
          nowMs,
        );
      }
    }
  }

  // 4. Promote elapsed reset windows on inactive accounts to 100% (`1_000_000` ppm)
  const resetRefresh = refreshInactiveLocalAccountQuotas(profilesPath, nowMs);
  store = resetRefresh.store;

  return {
    store,
    vaultSupported,
    activeBackedUp,
    importedFromPowertools,
    updatedResetBuckets: resetRefresh.updatedBuckets,
  };
}

export function resolveAntigravityExecutable(opts?: {
  readonly platform?: NodeJS.Platform;
  readonly env?: NodeJS.ProcessEnv;
  readonly userHomeDir?: string;
}): string | null {
  const platform = opts?.platform ?? process.platform;
  const env = opts?.env ?? process.env;
  const home = opts?.userHomeDir ?? os.homedir();

  if (platform === "win32") {
    const candidates = [
      env.LOCALAPPDATA
        ? path.join(env.LOCALAPPDATA, "Programs", "antigravity", "Antigravity.exe")
        : path.join(home, "AppData", "Local", "Programs", "antigravity", "Antigravity.exe"),
      env.ProgramFiles ? path.join(env.ProgramFiles, "Antigravity", "Antigravity.exe") : "",
      env["ProgramFiles(x86)"]
        ? path.join(env["ProgramFiles(x86)"], "Antigravity", "Antigravity.exe")
        : "",
    ].filter(Boolean);
    for (const cand of candidates) {
      if (fs.existsSync(cand)) return cand;
    }
    return null;
  }

  if (platform === "darwin") {
    const candidates = [
      "/Applications/Antigravity.app",
      path.join(home, "Applications", "Antigravity.app"),
    ];
    for (const cand of candidates) {
      if (fs.existsSync(cand)) return cand;
    }
    return null;
  }

  if (typeof env.APPIMAGE === "string" && env.APPIMAGE.trim() && fs.existsSync(env.APPIMAGE.trim())) {
    return env.APPIMAGE.trim();
  }
  const linuxCandidates = [
    "/usr/share/antigravity/antigravity",
    "/opt/Antigravity/antigravity",
    "/usr/bin/antigravity",
    "/usr/local/bin/antigravity",
    path.join(home, ".local", "bin", "antigravity"),
  ];
  for (const cand of linuxCandidates) {
    if (fs.existsSync(cand)) return cand;
  }
  return null;
}

export interface RelaunchCredentialSwitchSpec {
  readonly profileKey: string;
  readonly expectedHash: string;
  readonly switchId: string;
}

export interface RelaunchWorkerJob {
  readonly format: 1;
  readonly nonce: string;
  readonly requestedAt: number;
  readonly target: string;
  readonly args: readonly string[];
  readonly credentialSwitch: RelaunchCredentialSwitchSpec | null;
  readonly profileDir: string;
  readonly appStoragePath: string;
  readonly clearScopePath: string;
  readonly clearDictationToken: boolean;
  readonly pluginDataDir: string;
  readonly userHomeDir: string;
  readonly ackPath: string;
  readonly logPath: string;
}

export function validateRelaunchWorkerJob(
  rawJob: unknown,
  opts?: {
    readonly jobPath?: string;
    readonly nowMs?: number;
    readonly exists?: (p: string) => boolean;
    readonly allowAnyTargetForTest?: boolean;
  },
): { valid: true; job: RelaunchWorkerJob } | { valid: false; reason: string } {
  if (!rawJob || typeof rawJob !== "object" || Array.isArray(rawJob)) {
    return { valid: false, reason: "invalid-job-object" };
  }
  const job = rawJob as Record<string, unknown>;
  if (job.format !== 1) return { valid: false, reason: "invalid-format" };
  if (typeof job.nonce !== "string" || !NONCE_RE.test(job.nonce)) {
    return { valid: false, reason: "invalid-nonce" };
  }
  const nowMs = opts?.nowMs ?? Date.now();
  if (
    typeof job.requestedAt !== "number" ||
    !Number.isFinite(job.requestedAt) ||
    Math.abs(nowMs - job.requestedAt) > JOB_TTL_MS
  ) {
    return { valid: false, reason: "expired-job" };
  }
  if (
    typeof job.target !== "string" ||
    !job.target.trim() ||
    job.target.length > 512 ||
    /[\x00-\x1f\x7f]/.test(job.target)
  ) {
    return { valid: false, reason: "invalid-target" };
  }
  if (
    !opts?.allowAnyTargetForTest &&
    !TARGET_EXE_BASENAME_RE.test(path.win32.basename(job.target)) &&
    !TARGET_EXE_BASENAME_RE.test(path.posix.basename(job.target))
  ) {
    return { valid: false, reason: "disallowed-target" };
  }
  const exists = opts?.exists ?? fs.existsSync;
  if (!exists(job.target)) {
    return { valid: false, reason: "target-not-found" };
  }
  if (!Array.isArray(job.args) || job.args.length > 4) {
    return { valid: false, reason: "invalid-args" };
  }
  for (const arg of job.args) {
    if (typeof arg !== "string" || !ALLOWED_RELAUNCH_ARG_RE.test(arg)) {
      return { valid: false, reason: "disallowed-arg" };
    }
  }
  if (typeof job.ackPath !== "string" || !job.ackPath.trim()) {
    return { valid: false, reason: "invalid-ack-path" };
  }
  if (opts?.jobPath) {
    const jobDir = path.dirname(path.resolve(opts.jobPath));
    const ackDir = path.dirname(path.resolve(job.ackPath));
    if (!samePath(jobDir, ackDir) || samePath(opts.jobPath, job.ackPath)) {
      return { valid: false, reason: "ack-path-traversal" };
    }
    if (typeof job.logPath === "string" && job.logPath) {
      const logDir = path.dirname(path.resolve(job.logPath));
      if (!samePath(jobDir, logDir) || samePath(opts.jobPath, job.logPath)) {
        return { valid: false, reason: "log-path-traversal" };
      }
    }
  }

  let credentialSwitch: RelaunchCredentialSwitchSpec | null = null;
  if (job.credentialSwitch !== null && job.credentialSwitch !== undefined) {
    if (typeof job.credentialSwitch !== "object" || Array.isArray(job.credentialSwitch)) {
      return { valid: false, reason: "invalid-credential-switch" };
    }
    const cs = job.credentialSwitch as Record<string, unknown>;
    const profileKey =
      typeof cs.profileKey === "string" ? cs.profileKey.trim().toLowerCase() : "";
    const expectedHash =
      typeof cs.expectedHash === "string" ? cs.expectedHash.trim().toUpperCase() : "";
    const switchId = typeof cs.switchId === "string" ? cs.switchId.trim() : "";
    if (
      !PROFILE_KEY_HEX16_RE.test(profileKey) ||
      !SHORT_CRED_HASH_RE.test(expectedHash) ||
      !NONCE_RE.test(switchId)
    ) {
      return { valid: false, reason: "invalid-credential-switch" };
    }
    // Zero-PII check: reject if any plaintext email field was placed into job JSON
    if ("expectedEmail" in cs || "email" in cs) {
      return { valid: false, reason: "disallowed-plaintext-email-in-job" };
    }
    credentialSwitch = { profileKey, expectedHash, switchId };
  }

  return {
    valid: true,
    job: {
      format: 1,
      nonce: job.nonce,
      requestedAt: job.requestedAt,
      target: job.target,
      args: job.args as string[],
      credentialSwitch,
      profileDir: typeof job.profileDir === "string" ? job.profileDir : "",
      appStoragePath: typeof job.appStoragePath === "string" ? job.appStoragePath : "",
      clearScopePath: typeof job.clearScopePath === "string" ? job.clearScopePath : "",
      clearDictationToken: job.clearDictationToken !== false,
      pluginDataDir: typeof job.pluginDataDir === "string" ? job.pluginDataDir : "",
      userHomeDir: typeof job.userHomeDir === "string" ? job.userHomeDir : os.homedir(),
      ackPath: job.ackPath,
      logPath: typeof job.logPath === "string" ? job.logPath : "",
    },
  };
}

export const POSIX_PS_ARGS = Object.freeze(["-axww", "-o", "uid=,pid=,args="] as const);

export function parsePosixPsOutput(
  stdout: string,
  opts: {
    readonly ownPid?: number;
    readonly ownUid?: number | null;
    readonly excludePids?: ReadonlySet<number>;
    readonly matcher: (commandLine: string) => boolean;
  },
): number[] {
  const raw = String(stdout ?? "").trim();
  if (!raw) {
    throw new Error("process-list-unavailable");
  }
  const lines = raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  if (lines.length === 0) {
    throw new Error("process-list-unavailable");
  }
  const hasUidColumn = lines.every((line) => /^-?\d+\s+\d+(?:\s|$)/.test(line));
  const parsed: Array<{ uid: number | null; pid: number; command: string }> = [];
  for (const line of lines) {
    const match = hasUidColumn
      ? /^(-?\d+)\s+(\d+)(?:\s+(.*))?$/.exec(line)
      : /^(\d+)(?:\s+(.*))?$/.exec(line);
    if (!match) {
      throw new Error("process-list-unavailable");
    }
    const uid = hasUidColumn ? Number.parseInt(match[1]!, 10) : null;
    const pid = Number.parseInt(hasUidColumn ? match[2]! : match[1]!, 10);
    const command = (hasUidColumn ? match[3] : match[2]) ?? "";
    if (!Number.isInteger(pid) || pid <= 0) {
      throw new Error("process-list-unavailable");
    }
    parsed.push({ uid, pid, command });
  }

  const ownUid = opts.ownUid;
  const rows =
    hasUidColumn && typeof ownUid === "number" && Number.isInteger(ownUid)
      ? parsed.filter((row) => row.uid === ownUid)
      : parsed;

  if (
    typeof opts.ownPid === "number" &&
    opts.ownPid > 0 &&
    !rows.some((row) => row.pid === opts.ownPid)
  ) {
    throw new Error("process-list-unavailable");
  }

  const pids: number[] = [];
  const seen = new Set<number>();
  for (const row of rows) {
    if (
      (typeof opts.ownPid === "number" && row.pid === opts.ownPid) ||
      opts.excludePids?.has(row.pid) ||
      seen.has(row.pid)
    ) {
      continue;
    }
    const cmd = row.command.trim();
    if (!cmd || /relaunch-worker/i.test(cmd)) {
      continue;
    }
    if (opts.matcher(cmd)) {
      seen.add(row.pid);
      pids.push(row.pid);
    }
  }
  return pids;
}

export function buildPosixProcessMatchers(
  platform: NodeJS.Platform,
  targetPath: string,
): {
  readonly isTargetApp: (cmd: string) => boolean;
  readonly isLanguageServer: (cmd: string) => boolean;
  readonly isCredentialWriter: (cmd: string) => boolean;
} {
  const normTarget = targetPath.replace(/\\/g, "/").replace(/\/+$/, "").toLowerCase();
  const targetReal = (() => {
    try {
      return fs.realpathSync.native(targetPath).replace(/\\/g, "/").replace(/\/+$/, "").toLowerCase();
    } catch {
      return normTarget;
    }
  })();

  const isLanguageServer = (cmd: string): boolean => {
    const lower = cmd.replace(/\\/g, "/").toLowerCase();
    return /(?:^|[\s/])language_server(?:_[a-z0-9._-]+)?(?:\s|$)/.test(lower);
  };

  const isTargetApp = (cmd: string): boolean => {
    if (isLanguageServer(cmd)) return false;
    const lower = cmd.replace(/\\/g, "/").trim().toLowerCase();
    if (!lower) return false;
    if (platform === "darwin") {
      const prefixes = new Set<string>();
      if (normTarget.endsWith(".app")) {
        prefixes.add(`${normTarget}/contents/`);
      }
      if (targetReal.endsWith(".app")) {
        prefixes.add(`${targetReal}/contents/`);
      }
      for (const prefix of prefixes) {
        if (lower.startsWith(prefix) || lower.includes(` ${prefix}`)) {
          return true;
        }
      }
      return /\/antigravity\.app\/contents\/(?:macos|frameworks)\//.test(lower);
    }
    // Linux desktop binary / AppImage (exclude node/shell wrappers)
    if (/^(?:\/usr\/bin\/|\/usr\/local\/bin\/|\/bin\/)?(?:node|sh|bash|zsh)\b/.test(lower)) {
      return false;
    }
    for (const cand of new Set([normTarget, targetReal].filter(Boolean))) {
      if (lower === cand || lower.startsWith(`${cand} `)) {
        return true;
      }
    }
    return /(?:^|\s)(?:\/[\w./-]*\/)?antigravity(?:\.appimage)?(?:\s|$)/.test(lower);
  };

  const isCredentialWriter = (cmd: string): boolean =>
    isTargetApp(cmd) ||
    isLanguageServer(cmd) ||
    /(?:^|[\s/])agy(?:\s|$)/.test(cmd.replace(/\\/g, "/").toLowerCase());

  return { isTargetApp, isLanguageServer, isCredentialWriter };
}

function listPosixProcessesByMatcher(params: {
  readonly matcher: (cmd: string) => boolean;
  readonly excludePids: ReadonlySet<number>;
  readonly env: NodeJS.ProcessEnv;
  readonly ownPid?: number;
  readonly ownUid?: number | null;
  readonly runCommand?: typeof spawnSync;
}): number[] {
  const runCmd = params.runCommand ?? spawnSync;
  const psBin = fs.existsSync("/bin/ps") ? "/bin/ps" : "ps";
  const res = runCmd(psBin, [...POSIX_PS_ARGS], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "ignore"],
    timeout: 5000,
    maxBuffer: 8 * 1024 * 1024,
    env: params.env,
  });
  if (res.error || res.status !== 0 || typeof res.stdout !== "string") {
    throw new Error("process-list-unavailable");
  }
  return parsePosixPsOutput(res.stdout, {
    ownPid: params.ownPid,
    ownUid: params.ownUid,
    excludePids: params.excludePids,
    matcher: params.matcher,
  });
}

function parseWindowsTasklistPids(
  stdout: string,
  pattern: RegExp,
  excludePids: ReadonlySet<number>,
): number[] {
  const pids: number[] = [];
  const seen = new Set<number>();
  for (const rawLine of stdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    const match = /^"([^"]+)","(\d+)"/.exec(line);
    if (!match) continue;
    const img = match[1]!;
    const pid = Number.parseInt(match[2]!, 10);
    if (!Number.isInteger(pid) || pid <= 0 || excludePids.has(pid) || seen.has(pid)) {
      continue;
    }
    if (pattern.test(img)) {
      seen.add(pid);
      pids.push(pid);
    }
  }
  return pids;
}

function listWindowsProcessesByPattern(
  pattern: RegExp,
  excludePids: ReadonlySet<number>,
  env: NodeJS.ProcessEnv,
): number[] {
  const sysRoot = env.SystemRoot || "C:\\Windows";
  const tasklist = fs.existsSync(path.join(sysRoot, "System32", "tasklist.exe"))
    ? path.join(sysRoot, "System32", "tasklist.exe")
    : "tasklist.exe";
  const rawUser = typeof env.USERNAME === "string" ? env.USERNAME.trim() : "";
  const safeUser = SAFE_WINDOWS_USERNAME_RE.test(rawUser) ? rawUser : "";
  const args = safeUser
    ? ["/FI", `USERNAME eq ${safeUser}`, "/FO", "CSV", "/NH"]
    : ["/FO", "CSV", "/NH"];
  const res = spawnSync(tasklist, args, {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "ignore"],
    windowsHide: true,
    timeout: 8000,
    env,
  });
  if (res.error || res.status !== 0 || typeof res.stdout !== "string") {
    const fallback = safeUser
      ? spawnSync(tasklist, ["/FO", "CSV", "/NH"], {
          encoding: "utf8",
          stdio: ["ignore", "pipe", "ignore"],
          windowsHide: true,
          timeout: 8000,
          env,
        })
      : null;
    if (!fallback || fallback.error || fallback.status !== 0 || typeof fallback.stdout !== "string") {
      throw new Error("process-list-unavailable");
    }
    return parseWindowsTasklistPids(fallback.stdout, pattern, excludePids);
  }
  return parseWindowsTasklistPids(res.stdout, pattern, excludePids);
}

function scrubRelaunchEnvironment(baseEnv: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const clean: NodeJS.ProcessEnv = {};
  for (const [key, val] of Object.entries(baseEnv)) {
    if (val === undefined) continue;
    if (SCRUB_RELAUNCH_ENV_KEYS.has(key)) continue;
    if (key.startsWith("AGY_FC_")) continue;
    clean[key] = val;
  }
  return clean;
}

export interface RelaunchWorkerDependencies {
  readonly vault?: AccountCredentialVault;
  readonly platform?: NodeJS.Platform;
  readonly env?: NodeJS.ProcessEnv;
  readonly now?: () => number;
  readonly exists?: (p: string) => boolean;
  readonly allowAnyTargetForTest?: boolean;
  readonly ownPid?: number;
  readonly ownUid?: number | null;
  readonly runCommand?: typeof spawnSync;
  readonly listTargetPids?: () => number[];
  readonly listLanguageServerPids?: () => number[];
  readonly listWriterPids?: () => number[];
  readonly gracefulClosePids?: (pids: readonly number[]) => void;
  readonly forceKillPid?: (pid: number) => void;
  readonly spawnProcess?: typeof spawn;
  readonly clearDictationToken?: (homeDir: string) => void;
  readonly powertoolsDataDir?: string;
  readonly settleMs?: number;
  readonly gracefulTimeoutMs?: number;
  readonly forceTimeoutMs?: number;
  readonly writerTimeoutMs?: number;
  readonly postExitSettleMs?: number;
  readonly pollMs?: number;
}

export interface RelaunchWorkerResult {
  readonly ok: boolean;
  readonly reason?: string;
  readonly childPid?: number | null;
  readonly switchedProfileKey?: string;
}

/**
 * Executes a detached relaunch & OS-keyring credential swap job (`relaunch-job.json`).
 * Strictly stops `Antigravity` + `language_server` before restoring `gemini:antigravity`,
 * verifies readback hash + `profileKey`, clears `credential-user-scope` + dictation token,
 * updates `app_storage.json` (`agy.onboarding.lastLoginUsername`) in transient memory,
 * syncs `account-profiles.json` (and `agy-powertools/accounts.json` if co-installed), and launches Antigravity.
 */
export async function runRelaunchWorkerJob(
  rawJobPath: string,
  deps: RelaunchWorkerDependencies = {},
): Promise<RelaunchWorkerResult> {
  if (!rawJobPath || typeof rawJobPath !== "string") {
    return { ok: false, reason: "job-not-found" };
  }
  let jobPath: string;
  let parsedRaw: unknown;
  try {
    const resolved = path.resolve(rawJobPath);
    jobPath = path.join(fs.realpathSync.native(path.dirname(resolved)), path.basename(resolved));
    if (!fs.existsSync(jobPath) || !fs.lstatSync(jobPath).isFile()) {
      return { ok: false, reason: "job-not-found" };
    }
    parsedRaw = JSON.parse(fs.readFileSync(jobPath, "utf8")) as unknown;
  } catch {
    return { ok: false, reason: "job-parse-error" };
  }

  const nowFn = deps.now ?? Date.now;
  const validation = validateRelaunchWorkerJob(parsedRaw, {
    jobPath,
    nowMs: nowFn(),
    exists: deps.exists,
    allowAnyTargetForTest: deps.allowAnyTargetForTest,
  });
  if (!validation.valid) {
    return { ok: false, reason: validation.reason };
  }
  const job = validation.job;

  const claimDir = path.join(
    path.dirname(jobPath),
    `.${path.basename(jobPath).toLowerCase()}.${job.nonce}.claim`,
  );
  try {
    fs.mkdirSync(claimDir);
  } catch (err) {
    return {
      ok: false,
      reason: (err as NodeJS.ErrnoException)?.code === "EEXIST"
        ? "job-already-claimed"
        : "job-claim-failed",
    };
  }

  const stillCurrentJob = (): boolean => {
    try {
      const current = JSON.parse(fs.readFileSync(jobPath, "utf8")) as { nonce?: unknown };
      return current?.nonce === job.nonce;
    } catch {
      return false;
    }
  };

  const writeAck = (payload: Record<string, unknown>): void => {
    try {
      atomicWriteFileSync(job.ackPath, JSON.stringify({ nonce: job.nonce, ...payload }, null, 2));
    } catch {
      // Non-fatal ACK write
    }
  };

  const appendLog = (line: string): void => {
    if (!job.logPath) return;
    try {
      fs.mkdirSync(path.dirname(job.logPath), { recursive: true });
      fs.appendFileSync(job.logPath, `${new Date(nowFn()).toISOString()} ${line}\n`, "utf8");
    } catch {
      // Non-fatal log write (never logs emails or tokens!)
    }
  };

  try {
    if (!stillCurrentJob()) {
      return { ok: false, reason: "job-cancelled" };
    }

    // 1. Write immediate `ready` ACK so caller confirms launch succeeded
    writeAck({
      pid: process.pid,
      state: "ready",
      ...(job.credentialSwitch ? { switchId: job.credentialSwitch.switchId } : {}),
      at: nowFn(),
    });
    appendLog(`worker ready pid=${process.pid}`);

    const settleMs = deps.settleMs ?? 350;
    const gracefulTimeoutMs = deps.gracefulTimeoutMs ?? 3000;
    const forceTimeoutMs = deps.forceTimeoutMs ?? 5000;
    const writerTimeoutMs = deps.writerTimeoutMs ?? 5000;
    const postExitSettleMs = deps.postExitSettleMs ?? 450;
    const pollMs = deps.pollMs ?? 200;

    await sleep(settleMs);
    if (!stillCurrentJob()) {
      return { ok: false, reason: "job-cancelled" };
    }

    const effectivePlatform = deps.platform ?? process.platform;
    const baseEnv = deps.env ?? process.env;
    const ownPid = deps.ownPid ?? process.pid;
    const ownUid =
      deps.ownUid !== undefined
        ? deps.ownUid
        : typeof process.getuid === "function"
          ? process.getuid()
          : null;
    const excludePids = new Set<number>(
      [ownPid, process.pid, process.ppid].filter((n): n is number => Number.isInteger(n) && n > 0),
    );
    const posixMatchers =
      effectivePlatform !== "win32"
        ? buildPosixProcessMatchers(effectivePlatform, job.target)
        : null;

    const listTargetPids =
      deps.listTargetPids ??
      (() =>
        effectivePlatform === "win32"
          ? listWindowsProcessesByPattern(/^antigravity\.exe$/i, excludePids, baseEnv)
          : listPosixProcessesByMatcher({
              matcher: posixMatchers!.isTargetApp,
              excludePids,
              env: baseEnv,
              ownPid,
              ownUid,
              runCommand: deps.runCommand,
            }));
    const listLsPids =
      deps.listLanguageServerPids ??
      (deps.listTargetPids
        ? () => []
        : () =>
            effectivePlatform === "win32"
              ? listWindowsProcessesByPattern(LANGUAGE_SERVER_IMAGE_RE, excludePids, baseEnv)
              : listPosixProcessesByMatcher({
                  matcher: posixMatchers!.isLanguageServer,
                  excludePids,
                  env: baseEnv,
                  ownPid,
                  ownUid,
                  runCommand: deps.runCommand,
                }));
    const listWriterPids =
      deps.listWriterPids ??
      (deps.listTargetPids || deps.listLanguageServerPids
        ? null
        : () =>
            effectivePlatform === "win32"
              ? listWindowsProcessesByPattern(CREDENTIAL_WRITER_IMAGE_RE, excludePids, baseEnv)
              : listPosixProcessesByMatcher({
                  matcher: posixMatchers!.isCredentialWriter,
                  excludePids,
                  env: baseEnv,
                  ownPid,
                  ownUid,
                  runCommand: deps.runCommand,
                }));

    const gracefulClosePids =
      deps.gracefulClosePids ??
      ((pids: readonly number[]) => {
        if (pids.length === 0) return;
        if (effectivePlatform === "win32") {
          try {
            (deps.runCommand ?? spawnSync)(
              "taskkill.exe",
              pids.flatMap((pid) => ["/PID", String(pid)]),
              { stdio: "ignore", windowsHide: true, timeout: 5000 },
            );
          } catch {
            // Ignore
          }
        } else {
          for (const pid of pids) {
            try {
              process.kill(pid, "SIGTERM");
            } catch {
              // Ignore
            }
          }
        }
      });

    const forceKillPid =
      deps.forceKillPid ??
      ((pid: number) => {
        try {
          process.kill(pid);
        } catch {
          // Ignore
        }
      });

    const drainProcessGroup = async (
      listFn: () => number[],
      graceMs: number,
      label: string,
    ): Promise<number[]> => {
      const current = () => listFn().filter((pid) => !excludePids.has(pid));
      let pids = current();
      if (pids.length === 0) return [];
      appendLog(`closing ${label} count=${pids.length}`);
      gracefulClosePids(pids);
      const graceDeadline = nowFn() + graceMs;
      while (pids.length > 0 && nowFn() < graceDeadline) {
        await sleep(pollMs);
        pids = current();
      }
      if (pids.length === 0) return [];
      appendLog(`force-killing ${label} count=${pids.length}`);
      for (const pid of pids) {
        forceKillPid(pid);
      }
      const forceDeadline = nowFn() + forceTimeoutMs;
      while (pids.length > 0 && nowFn() < forceDeadline) {
        await sleep(pollMs);
        pids = current();
      }
      return pids;
    };

    // 2. Stop Antigravity & language_server BEFORE touching OS Keyring
    let restoreFailedReason = "";
    try {
      const stuckApp = await drainProcessGroup(listTargetPids, gracefulTimeoutMs, "Antigravity");
      if (stuckApp.length > 0) {
        writeAck({ pid: process.pid, state: "failed", ok: false, reason: "elevated-process-running", at: nowFn() });
        try { if (stillCurrentJob()) fs.unlinkSync(jobPath); } catch { /* ignore */ }
        return { ok: false, reason: "elevated-process-running" };
      }
      const stuckLs = await drainProcessGroup(
        listLsPids,
        Math.min(gracefulTimeoutMs, 1500),
        "language_server",
      );
      if (stuckLs.length > 0) {
        restoreFailedReason = "elevated-language-server-running";
      }
    } catch {
      restoreFailedReason = "process-list-unavailable";
    }

    await sleep(postExitSettleMs);

    if (job.credentialSwitch && !restoreFailedReason && listWriterPids) {
      const writerDeadline = nowFn() + writerTimeoutMs;
      while (true) {
        let writers: number[] = [];
        try {
          writers = listWriterPids().filter((pid) => !excludePids.has(pid));
        } catch {
          restoreFailedReason = "process-list-unavailable";
          break;
        }
        if (writers.length === 0) break;
        if (nowFn() >= writerDeadline) {
          restoreFailedReason = "credential-writers-still-running";
          break;
        }
        await sleep(pollMs);
      }
    }

    // 3. Swap OS Keyring `agy-family-control:account:<profileKey>` -> `gemini:antigravity`
    const sw = job.credentialSwitch;
    let restoredEmail = "";
    if (sw && !restoreFailedReason) {
      const vault =
        deps.vault ??
        createAccountCredentialVault({
          platform: effectivePlatform,
          env: baseEnv,
          runSpawn: deps.runCommand,
        });
      const srcTarget = fcVaultTargetForProfileKey(sw.profileKey);
      const unifiedBefore = vault.inspectTarget(ACTIVE_UNIFIED_ANTIGRAVITY_CRED_TARGET);
      const copied = vault.copyTarget(srcTarget, ACTIVE_ANTIGRAVITY_CRED_TARGET, {
        dstUser: "antigravity",
        expectedProfileKey: sw.profileKey,
        expectedHash: sw.expectedHash,
      });
      if (!copied.ok) {
        restoreFailedReason = copied.mismatch ? "credential-mismatch" : "credential-switch-failed";
      } else {
        const readback = vault.inspectTarget(ACTIVE_ANTIGRAVITY_CRED_TARGET);
        if (
          !readback.ok ||
          !readback.exists ||
          readback.profileKey !== sw.profileKey ||
          readback.hash !== sw.expectedHash
        ) {
          restoreFailedReason = "credential-readback-mismatch";
        } else {
          restoredEmail = readback.email;
          if (unifiedBefore.exists) {
            const unifiedCopied = vault.copyTarget(
              srcTarget,
              ACTIVE_UNIFIED_ANTIGRAVITY_CRED_TARGET,
              {
                dstUser: "antigravity-unified",
                expectedProfileKey: sw.profileKey,
                expectedHash: sw.expectedHash,
              },
            );
            const unifiedReadback = unifiedCopied.ok
              ? vault.inspectTarget(ACTIVE_UNIFIED_ANTIGRAVITY_CRED_TARGET)
              : null;
            if (
              !unifiedCopied.ok ||
              !unifiedReadback?.ok ||
              !unifiedReadback.exists ||
              unifiedReadback.profileKey !== sw.profileKey ||
              unifiedReadback.hash !== sw.expectedHash
            ) {
              restoreFailedReason = "credential-unified-readback-mismatch";
            }
          }
        }
      }
    }

    // 4. Clear `credential-user-scope`, standalone dictation token, and sync `app_storage.json` + local stores
    if (sw && !restoreFailedReason) {
      if (job.clearDictationToken) {
        (deps.clearDictationToken ?? clearStandaloneDictationTokenSafe)(job.userHomeDir);
      }
      if (job.clearScopePath) {
        try {
          if (fs.existsSync(job.clearScopePath) && fs.lstatSync(job.clearScopePath).isFile()) {
            fs.unlinkSync(job.clearScopePath);
            appendLog("cleared credential-user-scope");
          }
        } catch {
          restoreFailedReason = "scope-cleanup-failed";
        }
      }
      if (!restoreFailedReason && job.appStoragePath && restoredEmail) {
        try {
          if (fs.existsSync(job.appStoragePath) && fs.lstatSync(job.appStoragePath).isFile()) {
            const rawText = fs.readFileSync(job.appStoragePath, "utf8").replace(/^\uFEFF/, "");
            const obj = JSON.parse(rawText) as Record<string, unknown>;
            if (obj && typeof obj === "object" && !Array.isArray(obj)) {
              obj["agy.onboarding.lastLoginUsername"] = restoredEmail;
              atomicWriteFileSync(job.appStoragePath, JSON.stringify(obj, null, 2));
              appendLog("updated onboarding app_storage");
            }
          }
        } catch {
          restoreFailedReason = "onboarding-storage-update-failed";
        }
      }
      restoredEmail = "";

      if (!restoreFailedReason && job.pluginDataDir) {
        try {
          const profilesPath = path.join(job.pluginDataDir, "account-profiles.json");
          patchLocalAccountProfileMeta(
            profilesPath,
            sw.profileKey,
            { setActive: true, hasCredential: true, needsRelogin: false },
            nowFn(),
          );
        } catch {
          // Non-fatal local store update
        }

        // Keep co-installed `agy-powertools` `accounts.json` `activeId` in sync so neither plugin sees a mismatch!
        try {
          const ptDir = resolvePowertoolsPluginDataDir(job.userHomeDir, deps.powertoolsDataDir, {
            platform: effectivePlatform,
            env: baseEnv,
          });
          const ptAccountsPath = path.join(ptDir, "accounts.json");
          const ptState = readJsonObjectSafe(ptAccountsPath);
          if (ptState && Array.isArray(ptState.accounts)) {
            const matchedPt = (ptState.accounts as Record<string, unknown>[]).find((entry) => {
              const em = normalizeCredEmail(entry?.email);
              return em && deriveLocalProfileKey(em) === sw.profileKey;
            });
            if (matchedPt && typeof matchedPt.id === "string") {
              atomicWriteFileSync(
                ptAccountsPath,
                JSON.stringify(
                  {
                    ...ptState,
                    activeId: matchedPt.id,
                    pendingSwitch: null,
                  },
                  null,
                  2,
                ),
              );
            }
          }
        } catch {
          // Non-fatal co-installed powertools sync
        }
      }
    }

    // 5. Relaunch Antigravity even if restore had an error so the user's IDE is never stranded closed!
    const spawnFn = deps.spawnProcess ?? spawn;
    const launchEnv = scrubRelaunchEnvironment(baseEnv);
    let childPid: number | null = null;
    try {
      const child =
        effectivePlatform === "darwin" && job.target.toLowerCase().endsWith(".app")
          ? spawnFn("/usr/bin/open", ["-a", job.target, "--args", ...job.args], {
              detached: true,
              stdio: "ignore",
              env: launchEnv,
            })
          : spawnFn(job.target, [...job.args], {
              detached: true,
              stdio: "ignore",
              windowsHide: false,
              env: launchEnv,
            });
      child.on?.("error", () => {});
      child.unref?.();
      childPid = typeof child.pid === "number" ? child.pid : null;
      appendLog(`launched target childPid=${childPid ?? 0}`);
    } catch {
      writeAck({
        pid: process.pid,
        childPid: null,
        state: "failed",
        ok: false,
        reason: restoreFailedReason || "launch-failed",
        at: nowFn(),
      });
      try { if (stillCurrentJob()) fs.unlinkSync(jobPath); } catch { /* ignore */ }
      return { ok: false, reason: restoreFailedReason || "launch-failed" };
    }

    const ok = !restoreFailedReason;
    writeAck({
      pid: process.pid,
      childPid,
      state: "launched",
      ok,
      ...(restoreFailedReason ? { restoreFailed: true, reason: restoreFailedReason } : {}),
      ...(sw && ok ? { appliedSwitchId: sw.switchId, profileKey: sw.profileKey } : {}),
      at: nowFn(),
    });
    try {
      if (stillCurrentJob()) fs.unlinkSync(jobPath);
    } catch {
      // Ignore
    }
    return ok
      ? { ok: true, childPid, ...(sw ? { switchedProfileKey: sw.profileKey } : {}) }
      : { ok: false, childPid, reason: restoreFailedReason };
  } finally {
    try {
      fs.rmdirSync(claimDir);
    } catch {
      // Ignore
    }
  }
}

function resolveStandaloneNodeForRelaunch(
  env: NodeJS.ProcessEnv,
  platform: NodeJS.Platform = process.platform,
): string {
  if (platform === "win32") {
    const candidates = [
      /^node(?:\.exe)?$/i.test(path.win32.basename(process.execPath)) ? process.execPath : "",
      env.ProgramFiles ? path.join(env.ProgramFiles, "nodejs", "node.exe") : "C:\\Program Files\\nodejs\\node.exe",
      env.LOCALAPPDATA ? path.join(env.LOCALAPPDATA, "Programs", "nodejs", "node.exe") : "",
      env.APPDATA ? path.join(env.APPDATA, "Antigravity", "bin", "agy-node.exe") : "",
    ].filter(Boolean);
    for (const c of candidates) {
      if (fs.existsSync(c)) return c;
    }
    return "node.exe";
  }
  if (/^node$/i.test(path.posix.basename(process.execPath)) && fs.existsSync(process.execPath)) {
    return process.execPath;
  }
  for (const c of ["/opt/homebrew/bin/node", "/usr/local/bin/node", "/usr/bin/node"]) {
    if (fs.existsSync(c)) return c;
  }
  return "node";
}

async function waitForRelaunchReadyAck(
  ackPath: string,
  nonce: string,
  timeoutMs = 5500,
): Promise<Record<string, unknown> | null> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const ack = readJsonObjectSafe(ackPath, 64 * 1024);
    if (
      ack?.nonce === nonce &&
      typeof ack.state === "string" &&
      ["ready", "launched", "failed"].includes(ack.state)
    ) {
      return ack;
    }
    await sleep(80);
  }
  return null;
}

export interface ScheduleAccountSwitchRelaunchOptions {
  readonly pluginDataDir: string;
  readonly pluginRootDir: string;
  readonly userHomeDir?: string;
  readonly appDataDir?: string;
  readonly platform?: NodeJS.Platform;
  readonly env?: NodeJS.ProcessEnv;
  readonly credentialSwitch: RelaunchCredentialSwitchSpec | null;
  readonly targetOverride?: string;
  readonly spawnProcess?: typeof spawn;
  readonly ackTimeoutMs?: number;
  readonly nowMs?: number;
}

export async function scheduleAntigravityRelaunchJob(
  opts: ScheduleAccountSwitchRelaunchOptions,
): Promise<{
  readonly scheduled: boolean;
  readonly confirmed: boolean;
  readonly manualRestartRequired: boolean;
  readonly launchMethod?: string;
  readonly reason?: string;
  readonly jobPath?: string;
}> {
  const platform = opts.platform ?? process.platform;
  const env = opts.env ?? process.env;
  const userHomeDir = opts.userHomeDir ?? os.homedir();
  const nowMs = opts.nowMs ?? Date.now();
  const target =
    opts.targetOverride ??
    resolveAntigravityExecutable({ platform, env, userHomeDir });
  if (!target) {
    const headlessNoGui =
      isHeadlessLinuxWithoutKeyring(platform, env) ||
      Boolean(env.SSH_CONNECTION || env.SSH_CLIENT || env.SSH_TTY || env.ANTIGRAVITY_VSCODE_HOST === "1");
    return {
      scheduled: false,
      confirmed: false,
      manualRestartRequired: true,
      reason: headlessNoGui ? "headless-remote-no-gui" : "executable-not-found",
    };
  }

  const appStoragePath = resolveAntigravityAppStoragePathFast({
    platform,
    env,
    userHomeDir,
    appDataDir: opts.appDataDir,
  });
  const profileDir = path.dirname(appStoragePath);
  // Clear `credential-user-scope` across ALL 3 OSes (`%APPDATA%\Antigravity`, `~/Library/Application Support/Antigravity`, `~/.config/Antigravity`)
  const clearScopePath = path.join(profileDir, "credential-user-scope");

  fs.mkdirSync(opts.pluginDataDir, { recursive: true });
  const canonicalDataDir = canonicalizePathForCompare(opts.pluginDataDir);
  const jobPath = path.join(canonicalDataDir, "relaunch-job.json");
  const ackPath = path.join(canonicalDataDir, "relaunch-ack.json");
  const logPath = path.join(canonicalDataDir, "relaunch-worker.log");
  const nonce = randomUUID();

  const job: RelaunchWorkerJob = {
    format: 1,
    nonce,
    requestedAt: nowMs,
    target,
    args: ["--remote-debugging-port=0"],
    credentialSwitch: opts.credentialSwitch,
    profileDir,
    appStoragePath,
    clearScopePath,
    clearDictationToken: true,
    pluginDataDir: opts.pluginDataDir,
    userHomeDir,
    ackPath,
    logPath,
  };
  try {
    if (fs.existsSync(ackPath)) fs.unlinkSync(ackPath);
  } catch {
    // Ignore old ACK removal failure
  }
  atomicWriteFileSync(jobPath, JSON.stringify(job, null, 2));

  const spawnFn = opts.spawnProcess ?? spawn;
  const workerScript = path.join(opts.pluginRootDir, "dist", "hooks", "sync-detached.mjs");
  const cmdScript = path.join(opts.pluginRootDir, "sidecars", "monitor", "relaunch-antigravity.cmd");
  const cleanEnv = scrubRelaunchEnvironment(env);
  const nodeBin = resolveStandaloneNodeForRelaunch(env, platform);

  if (platform === "win32") {
    const standardCanonical = path.join(
      env.LOCALAPPDATA || path.join(userHomeDir, "AppData", "Local"),
      "agy-family-control",
      "state",
    );
    const standardLegacy = path.join(
      userHomeDir,
      ".gemini",
      "antigravity",
      "plugin_data",
      "agy-family-control",
    );
    const isStandardDataDir =
      samePath(opts.pluginDataDir, standardCanonical) ||
      samePath(opts.pluginDataDir, standardLegacy);

    const transports: Array<[string, string, string[], NodeJS.ProcessEnv]> = [];
    if (
      isStandardDataDir &&
      !/[%"\x00-\x1f\x7f]/.test(cmdScript) &&
      fs.existsSync(cmdScript)
    ) {
      const explorerExe = env.SystemRoot
        ? path.join(env.SystemRoot, "explorer.exe")
        : "explorer.exe";
      transports.push(["explorer-cmd", explorerExe, [cmdScript], cleanEnv]);
    }
    if (fs.existsSync(workerScript)) {
      transports.push([
        "node-worker",
        nodeBin,
        [workerScript, "--action", "relaunch-worker", jobPath],
        cleanEnv,
      ]);
    }

    let usedMethod = "";
    for (const [method, bin, args, childEnv] of transports) {
      try {
        const child = spawnFn(bin, args, {
          detached: true,
          stdio: "ignore",
          windowsHide: true,
          env: childEnv,
        });
        child.on?.("error", () => {});
        child.unref?.();
        usedMethod = method;
        const ack = await waitForRelaunchReadyAck(
          ackPath,
          nonce,
          opts.ackTimeoutMs ?? 3500,
        );
        if (ack) {
          if (ack.state === "failed" || ack.ok === false) {
            return {
              scheduled: false,
              confirmed: false,
              manualRestartRequired: true,
              launchMethod: method,
              reason: typeof ack.reason === "string" ? ack.reason : "relaunch-failed",
              jobPath,
            };
          }
          return {
            scheduled: true,
            confirmed: true,
            manualRestartRequired: false,
            launchMethod: method,
            jobPath,
          };
        }
      } catch {
        // Fall through to next transport
      }
    }

    try {
      const current = readJsonObjectSafe(jobPath, 64 * 1024);
      if (current?.nonce === nonce) fs.unlinkSync(jobPath);
    } catch {
      // Ignore
    }
    return {
      scheduled: false,
      confirmed: false,
      manualRestartRequired: true,
      launchMethod: usedMethod || undefined,
      reason: "relaunch-ack-timeout",
    };
  }

  // POSIX (macOS / Linux): double-fork shell reparented to init/launchd so it survives IDE shutdown
  if (!fs.existsSync(workerScript)) {
    return {
      scheduled: false,
      confirmed: false,
      manualRestartRequired: true,
      reason: "worker-not-found",
    };
  }
  const shScript =
    "trap '' HUP TERM\n" +
    '("$AGY_FC_NODE" "$AGY_FC_WORKER" --action relaunch-worker "$AGY_FC_JOB" </dev/null >/dev/null 2>&1) &\n';
  try {
    const child = spawnFn("/bin/sh", ["-c", shScript], {
      detached: true,
      stdio: "ignore",
      env: {
        ...cleanEnv,
        AGY_FC_NODE: nodeBin,
        AGY_FC_WORKER: workerScript,
        AGY_FC_JOB: jobPath,
      },
    });
    child.on?.("error", () => {});
    child.unref?.();
    const ack = await waitForRelaunchReadyAck(ackPath, nonce, opts.ackTimeoutMs ?? 3500);
    return {
      scheduled: true,
      confirmed: Boolean(ack && ack.state !== "failed"),
      manualRestartRequired: false,
      launchMethod: "posix-double-fork",
      jobPath,
    };
  } catch {
    return {
      scheduled: false,
      confirmed: false,
      manualRestartRequired: true,
      reason: "posix-spawn-failed",
    };
  }
}

function resolveStoredSwitchLocale(
  pluginDataDir: string,
  explicitLocale?: "zh-CN" | "en",
): "zh-CN" | "en" {
  if (explicitLocale === "en" || explicitLocale === "zh-CN") {
    return explicitLocale;
  }
  const cfg = readJsonObjectSafe(path.join(pluginDataDir, "config.json"), 64 * 1024);
  if (typeof cfg?.locale === "string" && cfg.locale.trim().toLowerCase().startsWith("en")) {
    return "en";
  }
  return "zh-CN";
}

export interface SwitchLocalAccountOptions {
  readonly pluginDataDir: string;
  readonly pluginRootDir: string;
  readonly profileKey: string;
  readonly userHomeDir?: string;
  readonly appDataDir?: string;
  readonly powertoolsDataDir?: string;
  readonly platform?: NodeJS.Platform;
  readonly locale?: "zh-CN" | "en";
  readonly env?: NodeJS.ProcessEnv;
  readonly vault?: AccountCredentialVault;
  readonly triggerRelaunch?: boolean;
  readonly targetOverride?: string;
  readonly spawnProcess?: typeof spawn;
  readonly ackTimeoutMs?: number;
  readonly nowMs?: number;
}

export interface SwitchLocalAccountResult {
  readonly ok: boolean;
  readonly profileKey: string;
  readonly unchanged?: boolean;
  readonly relaunching?: boolean;
  readonly manualRestartRequired?: boolean;
  readonly needsRelogin?: boolean;
  readonly errorCode?: string;
  readonly message?: string;
  readonly store: LocalAccountProfilesStore;
}

/**
 * Switches the active Antigravity Google account to a saved `profileKey` using the OS Keyring
 * and schedules a clean detached Antigravity restart (matching `agy-powertools` `switchAccount`).
 */
export async function switchLocalAccount(
  opts: SwitchLocalAccountOptions,
): Promise<SwitchLocalAccountResult> {
  const nowMs = opts.nowMs ?? Date.now();
  const locale = resolveStoredSwitchLocale(opts.pluginDataDir, opts.locale);
  const en = locale === "en";
  const targetKey = opts.profileKey.trim().toLowerCase();
  const profilesPath = path.join(opts.pluginDataDir, "account-profiles.json");
  const vault =
    opts.vault ??
    createAccountCredentialVault({
      platform: opts.platform,
      env: opts.env,
    });

  const synced = syncLocalAccountVaultAndPowertoolsInterop({
    pluginDataDir: opts.pluginDataDir,
    userHomeDir: opts.userHomeDir,
    powertoolsDataDir: opts.powertoolsDataDir,
    vault,
    platform: opts.platform,
    env: opts.env,
    nowMs,
  });
  let store = synced.store;

  if (!PROFILE_KEY_HEX16_RE.test(targetKey)) {
    return {
      ok: false,
      profileKey: targetKey,
      errorCode: "invalid_profile_key",
      message: en ? "Invalid target account key." : "目标账号标识格式无效。",
      store,
    };
  }

  const targetProfile = store.profiles.find((p) => p.profileKey === targetKey);
  if (!targetProfile) {
    return {
      ok: false,
      profileKey: targetKey,
      errorCode: "unknown_profile",
      message: en ? "Account profile not found." : "未找到对应的本地账号记录。",
      store,
    };
  }

  if (!vault.isSupported()) {
    return {
      ok: false,
      profileKey: targetKey,
      errorCode: vault.unsupportedReasonCode ?? "vault_unsupported",
      message:
        vault.getUnsupportedGuidance?.(locale) ??
        (en
          ? "OS credential keyring is unavailable on this system."
          : "当前系统环境暂不支持系统密钥环凭据切换。"),
      store,
    };
  }

  const activeInspected = vault.inspectMany([
    ACTIVE_ANTIGRAVITY_CRED_TARGET,
    ACTIVE_UNIFIED_ANTIGRAVITY_CRED_TARGET,
  ]);
  const legacyActive = activeInspected.get(ACTIVE_ANTIGRAVITY_CRED_TARGET);
  const unifiedActive = activeInspected.get(ACTIVE_UNIFIED_ANTIGRAVITY_CRED_TARGET);
  const hasAnyActive = Boolean(legacyActive?.exists || unifiedActive?.exists);
  const allPresentMatchTarget =
    hasAnyActive &&
    (!legacyActive?.exists ||
      (legacyActive.ok && !legacyActive.emailConflict && legacyActive.profileKey === targetKey)) &&
    (!unifiedActive?.exists ||
      (unifiedActive.ok && !unifiedActive.emailConflict && unifiedActive.profileKey === targetKey));
  if (targetKey === store.activeProfileKey && allPresentMatchTarget) {
    return {
      ok: true,
      profileKey: targetKey,
      unchanged: true,
      relaunching: false,
      manualRestartRequired: false,
      store,
    };
  }

  const targetSlot = vault.inspectTarget(fcVaultTargetForProfileKey(targetKey));
  if (
    !targetSlot.ok ||
    !targetSlot.exists ||
    targetSlot.emailConflict ||
    targetSlot.profileKey !== targetKey ||
    !SHORT_CRED_HASH_RE.test(targetSlot.hash)
  ) {
    store = patchLocalAccountProfileMeta(
      profilesPath,
      targetKey,
      { hasCredential: false, needsRelogin: true, credHash: "", refreshHash: "" },
      nowMs,
    );
    return {
      ok: false,
      profileKey: targetKey,
      needsRelogin: true,
      errorCode: "credential_missing",
      message: en
        ? "No valid OS keyring credential saved for this account yet. Click '+ Add Account' to sign in once."
        : "该账号尚未保存有效系统凭据，请点击「+ 添加账号」重新登录一次即可一键切换",
      store,
    };
  }

  // Guard against refreshHash collision with any other account
  const colliding = store.profiles.find(
    (p) =>
      p.profileKey !== targetKey &&
      p.hasCredential === true &&
      Boolean(targetSlot.refreshHash) &&
      p.refreshHash === targetSlot.refreshHash,
  );
  if (colliding) {
    store = patchLocalAccountProfileMeta(
      profilesPath,
      targetKey,
      { hasCredential: false, needsRelogin: true, credHash: "", refreshHash: "" },
      nowMs,
    );
    return {
      ok: false,
      profileKey: targetKey,
      needsRelogin: true,
      errorCode: "credential_collision",
      message: en
        ? "Detected a refresh-token collision with another saved account; blocked to prevent cross-account mixup. Click '+ Add Account' to sign in again."
        : "检测到该账号凭据与其他账号重复，为防串号已拦截，请点击「+ 添加账号」重新登录",
      store,
    };
  }

  const switchId = randomUUID();
  atomicWriteFileSync(
    path.join(opts.pluginDataDir, "switch-intent.json"),
    JSON.stringify({
      target: targetKey,
      from: store.activeProfileKey,
      switchId,
      startedAtMs: nowMs,
    }),
  );

  if (opts.triggerRelaunch === false) {
    return {
      ok: true,
      profileKey: targetKey,
      relaunching: false,
      manualRestartRequired: true,
      store,
    };
  }

  const relaunchRes = await scheduleAntigravityRelaunchJob({
    pluginDataDir: opts.pluginDataDir,
    pluginRootDir: opts.pluginRootDir,
    userHomeDir: opts.userHomeDir,
    appDataDir: opts.appDataDir,
    platform: opts.platform,
    env: opts.env,
    credentialSwitch: {
      profileKey: targetKey,
      expectedHash: targetSlot.hash,
      switchId,
    },
    targetOverride: opts.targetOverride,
    spawnProcess: opts.spawnProcess,
    ackTimeoutMs: opts.ackTimeoutMs,
    nowMs,
  });

  if (!relaunchRes.scheduled || !relaunchRes.confirmed) {
    const isHeadlessNoGui = relaunchRes.reason === "headless-remote-no-gui";
    const isExeMissing = relaunchRes.reason === "executable-not-found";
    return {
      ok: false,
      profileKey: targetKey,
      relaunching: false,
      manualRestartRequired: true,
      errorCode: relaunchRes.reason || "relaunch_blocked",
      message: isHeadlessNoGui
        ? en
          ? "Headless / Remote-SSH host has no local Antigravity desktop app to relaunch; active credentials were left untouched. Switch accounts in your local desktop window and reconnect."
          : "当前处于无桌面界面的 Linux / Remote-SSH 环境，无法在远端直接重启 Antigravity 客户端（未修改当前系统凭据），请在本机桌面窗口切换账号后重连。"
        : isExeMissing
          ? en
            ? "Could not locate the Antigravity desktop executable for automatic relaunch; active credentials were left untouched."
            : "未找到 Antigravity 桌面端可执行程序，为保障安全未修改当前系统凭据，请通过标准安装路径启动客户端后重试。"
          : en
            ? "Could not start the detached safe-relaunch worker; active credentials were left untouched. Please retry."
            : "未能自动拉起安全重启工作进程，未修改当前系统凭据，请重试",
      store,
    };
  }

  return {
    ok: true,
    profileKey: targetKey,
    relaunching: true,
    manualRestartRequired: false,
    store,
  };
}

export interface PrepareAddLocalAccountOptions {
  readonly pluginDataDir: string;
  readonly pendingAlias?: string;
  readonly userHomeDir?: string;
  readonly powertoolsDataDir?: string;
  readonly platform?: NodeJS.Platform;
  readonly env?: NodeJS.ProcessEnv;
  readonly vault?: AccountCredentialVault;
  readonly nowMs?: number;
}

export function prepareAddLocalAccount(opts: PrepareAddLocalAccountOptions): {
  readonly ok: boolean;
  readonly backedUpActive: boolean;
  readonly prevProfileKey: string | null;
  readonly prevCredHash: string;
} {
  const nowMs = opts.nowMs ?? Date.now();
  const vault =
    opts.vault ??
    createAccountCredentialVault({
      platform: opts.platform,
      env: opts.env,
    });
  const synced = syncLocalAccountVaultAndPowertoolsInterop({
    pluginDataDir: opts.pluginDataDir,
    userHomeDir: opts.userHomeDir,
    powertoolsDataDir: opts.powertoolsDataDir,
    vault,
    platform: opts.platform,
    env: opts.env,
    nowMs,
  });
  const activeCred = vault.isSupported()
    ? pickActiveAntigravityCredential(
        vault.inspectMany([
          ACTIVE_ANTIGRAVITY_CRED_TARGET,
          ACTIVE_UNIFIED_ANTIGRAVITY_CRED_TARGET,
        ]),
        synced.store.activeProfileKey,
      ).slot ?? null
    : null;
  const prevProfileKey =
    (activeCred?.exists && !activeCred.emailConflict && activeCred.profileKey) ||
    synced.store.activeProfileKey ||
    null;
  const prevCredHash = activeCred?.exists ? activeCred.hash : "";
  const prevRefreshHash = activeCred?.exists ? activeCred.refreshHash : "";
  const pendingAlias = String(opts.pendingAlias ?? "").trim().slice(0, 32);

  fs.mkdirSync(opts.pluginDataDir, { recursive: true });
  atomicWriteFileSync(
    path.join(opts.pluginDataDir, "pending-add-account.json"),
    JSON.stringify(
      {
        prevProfileKey,
        prevCredHash,
        prevRefreshHash,
        pendingAlias,
        startedAtMs: nowMs,
      },
      null,
      2,
    ),
  );

  return {
    ok: true,
    backedUpActive: synced.activeBackedUp,
    prevProfileKey,
    prevCredHash,
  };
}

export interface CompleteAddLocalAccountOptions {
  readonly pluginDataDir: string;
  readonly pluginRootDir: string;
  readonly userHomeDir?: string;
  readonly appDataDir?: string;
  readonly powertoolsDataDir?: string;
  readonly platform?: NodeJS.Platform;
  readonly locale?: "zh-CN" | "en";
  readonly env?: NodeJS.ProcessEnv;
  readonly vault?: AccountCredentialVault;
  readonly lsOptions?: LsClientOptions;
  readonly triggerRelaunch?: boolean;
  readonly targetOverride?: string;
  readonly spawnProcess?: typeof spawn;
  readonly ackTimeoutMs?: number;
  readonly nowMs?: number;
}

export async function completeAddLocalAccount(
  opts: CompleteAddLocalAccountOptions,
): Promise<{
  readonly ok: boolean;
  readonly profileKey: string;
  readonly accountChanged: boolean;
  readonly relaunching: boolean;
  readonly manualRestartRequired: boolean;
  readonly errorCode?: string;
  readonly message?: string;
  readonly store: LocalAccountProfilesStore;
}> {
  const nowMs = opts.nowMs ?? Date.now();
  const locale = resolveStoredSwitchLocale(opts.pluginDataDir, opts.locale);
  const en = locale === "en";
  const profilesPath = path.join(opts.pluginDataDir, "account-profiles.json");
  const pendingPath = path.join(opts.pluginDataDir, "pending-add-account.json");
  const pending = readJsonObjectSafe(pendingPath, 32 * 1024);
  const prevProfileKey =
    typeof pending?.prevProfileKey === "string" && PROFILE_KEY_HEX16_RE.test(pending.prevProfileKey)
      ? pending.prevProfileKey
      : null;
  const prevCredHash =
    typeof pending?.prevCredHash === "string" ? pending.prevCredHash.toUpperCase() : "";
  const pendingAlias =
    typeof pending?.pendingAlias === "string" ? pending.pendingAlias.trim().slice(0, 32) : "";

  const vault =
    opts.vault ??
    createAccountCredentialVault({
      platform: opts.platform,
      env: opts.env,
    });
  const inspectedAddTargets = vault.isSupported()
    ? vault.inspectMany([
        ACTIVE_ANTIGRAVITY_CRED_TARGET,
        ACTIVE_UNIFIED_ANTIGRAVITY_CRED_TARGET,
      ])
    : new Map<string, InspectedCredentialSlot>();

  // Probe live LS for displayName, avatar, tier, and fresh buckets if available
  const lsOpts: LsClientOptions = opts.lsOptions ?? {
    env: opts.env ?? process.env,
    userHomeDir: opts.userHomeDir ?? os.homedir(),
    ...(opts.appDataDir ? { appDataDir: opts.appDataDir } : {}),
    rpcTimeoutMs: 2500,
  };
  let lsEmail: string | null = null;
  let lsDisplayName: string | null = null;
  let lsAvatarDataUrl: string | null = null;
  let lsPlanTier: string | null = null;
  let lsBuckets: LocalAccountQuotaSlotInput[] = [];
  try {
    const conn = await discoverLocalLanguageServer(lsOpts);
    if (conn) {
      await getUserStatusAndBlindIdentity(conn, {
        lsOptions: lsOpts,
        onLocalIdentityResolved: (id) => {
          lsEmail = id.email;
          lsDisplayName = id.displayName;
          lsAvatarDataUrl = id.avatarDataUrl;
          lsPlanTier = id.planTier;
        },
      });
      const rawBuckets = await retrieveUserQuotaSummary(conn, { ...lsOpts, nowMs }).catch(
        () => [],
      );
      lsBuckets = rawBuckets.map((b) => ({
        bucketId: b.bucketId,
        window: b.window,
        remainingPpm: b.remainingPpm,
        resetAtMs: b.resetAtMs,
      }));
    }
  } catch {
    // Non-fatal if LS is still rotating
  }

  // Prefer LS-matched target first, then whichever target changed away from `prevProfileKey` / `prevCredHash`!
  const candidateTargets = [
    ACTIVE_UNIFIED_ANTIGRAVITY_CRED_TARGET,
    ACTIVE_ANTIGRAVITY_CRED_TARGET,
  ] as const;
  const lsKeyHint = lsEmail ? deriveLocalProfileKey(lsEmail) : null;
  let activeCredTargetForNew: string = ACTIVE_ANTIGRAVITY_CRED_TARGET;
  let activeCred: InspectedCredentialSlot | null = null;
  if (vault.isSupported()) {
    const validEntries = candidateTargets
      .map((t) => ({ target: t, slot: inspectedAddTargets.get(t) }))
      .filter(
        (e): e is { target: (typeof candidateTargets)[number]; slot: InspectedCredentialSlot } =>
          Boolean(e.slot?.ok && e.slot.exists && !e.slot.emailConflict && e.slot.profileKey),
      );
    const chosen =
      (lsKeyHint ? validEntries.find((e) => e.slot.profileKey === lsKeyHint) : undefined) ??
      (prevProfileKey
        ? validEntries.find((e) => e.slot.profileKey !== prevProfileKey)
        : undefined) ??
      (prevCredHash ? validEntries.find((e) => e.slot.hash !== prevCredHash) : undefined) ??
      validEntries[0];
    if (chosen) {
      activeCredTargetForNew = chosen.target;
      activeCred = chosen.slot;
    } else {
      const fallback = pickActiveAntigravityCredential(inspectedAddTargets, lsKeyHint);
      activeCredTargetForNew = fallback.target;
      activeCred = fallback.slot ?? null;
    }
  }

  const effectiveEmail =
    (activeCred?.exists && !activeCred.emailConflict && activeCred.email) ||
    lsEmail ||
    "";
  if (!effectiveEmail) {
    return {
      ok: false,
      profileKey: "",
      accountChanged: false,
      relaunching: false,
      manualRestartRequired: false,
      errorCode: "no_active_login",
      message: en
        ? "No newly signed-in OS keyring credential detected yet. Complete Google sign-in first."
        : "尚未检测到新登录账号的系统凭据，请先完成 Google 登录",
      store: readLocalAccountProfiles(profilesPath),
    };
  }

  const newProfileKey = deriveLocalProfileKey(effectiveEmail);
  const existingStore = readLocalAccountProfiles(profilesPath);

  if (vault.isSupported() && activeCred?.exists && !activeCred.emailConflict) {
    const colliding = existingStore.profiles.find(
      (p) =>
        p.profileKey !== newProfileKey &&
        p.hasCredential === true &&
        Boolean(activeCred.refreshHash) &&
        p.refreshHash === activeCred.refreshHash,
    );
    if (colliding) {
      return {
        ok: false,
        profileKey: newProfileKey,
        accountChanged: false,
        relaunching: false,
        manualRestartRequired: false,
        errorCode: "refresh_token_collision",
        message: en
          ? "Detected a refresh-token collision with an existing saved account; aborted to prevent mixup. Restart Antigravity and sign in again."
          : "检测到刷新令牌与已有账号重复，为防止串号已中止保存，请重启客户端后重新登录",
        store: existingStore,
      };
    }

    const copied = vault.copyTarget(
      activeCredTargetForNew,
      fcVaultTargetForProfileKey(newProfileKey),
      {
        dstUser: "antigravity",
        expectedProfileKey: newProfileKey,
        ...(activeCred.hash ? { expectedHash: activeCred.hash } : {}),
      },
    );
    if (!copied.ok) {
      return {
        ok: false,
        profileKey: newProfileKey,
        accountChanged: false,
        relaunching: false,
        manualRestartRequired: false,
        errorCode: "backup_failed",
        message: en
          ? "Could not save the new account credential to the OS keyring. Please sign in again."
          : "无法保存新账号系统凭据，请重新登录",
        store: existingStore,
      };
    }
  }

  const matchesLs = lsEmail === effectiveEmail;
  let store = upsertLocalAccountProfile(
    profilesPath,
    {
      email: effectiveEmail,
      profileKey: newProfileKey,
      displayName: matchesLs ? lsDisplayName : null,
      planTier: matchesLs ? lsPlanTier : null,
      ...(pendingAlias ? { alias: pendingAlias } : {}),
      avatarDataUrl: matchesLs ? lsAvatarDataUrl : null,
      hasCredential: Boolean(vault.isSupported() && activeCred?.exists),
      credHash: activeCred?.hash ?? null,
      refreshHash: activeCred?.refreshHash ?? null,
      needsRelogin: false,
      preserveQuota: !matchesLs || lsBuckets.length === 0,
      buckets: matchesLs ? lsBuckets : [],
    },
    nowMs,
  );

  try {
    if (fs.existsSync(pendingPath)) fs.unlinkSync(pendingPath);
  } catch {
    // Ignore
  }

  store = syncLocalAccountVaultAndPowertoolsInterop({
    pluginDataDir: opts.pluginDataDir,
    userHomeDir: opts.userHomeDir,
    powertoolsDataDir: opts.powertoolsDataDir,
    activeEmailHint: effectiveEmail,
    vault,
    platform: opts.platform,
    env: opts.env,
    nowMs,
  }).store;

  const accountChanged = Boolean(prevProfileKey && prevProfileKey !== newProfileKey);
  const tokenRotated = Boolean(
    prevCredHash && activeCred?.hash && prevCredHash !== activeCred.hash,
  );
  const needsRelaunch = (accountChanged || tokenRotated) && opts.triggerRelaunch !== false;

  if (!needsRelaunch) {
    return {
      ok: true,
      profileKey: newProfileKey,
      accountChanged,
      relaunching: false,
      manualRestartRequired: false,
      store,
    };
  }

  const switchId = randomUUID();
  const relaunchRes = await scheduleAntigravityRelaunchJob({
    pluginDataDir: opts.pluginDataDir,
    pluginRootDir: opts.pluginRootDir,
    userHomeDir: opts.userHomeDir,
    appDataDir: opts.appDataDir,
    platform: opts.platform,
    env: opts.env,
    credentialSwitch:
      activeCred?.hash && SHORT_CRED_HASH_RE.test(activeCred.hash)
        ? {
            profileKey: newProfileKey,
            expectedHash: activeCred.hash,
            switchId,
          }
        : null,
    targetOverride: opts.targetOverride,
    spawnProcess: opts.spawnProcess,
    ackTimeoutMs: opts.ackTimeoutMs,
    nowMs,
  });

  return {
    ok: true,
    profileKey: newProfileKey,
    accountChanged,
    relaunching: relaunchRes.scheduled && relaunchRes.confirmed,
    manualRestartRequired: relaunchRes.manualRestartRequired,
    store,
  };
}
