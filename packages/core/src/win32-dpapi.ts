import { spawnSync } from "node:child_process";
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  hkdfSync,
  pbkdf2Sync,
  randomBytes,
} from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { atomicWriteFileSync, ensureDirSync } from "./win32-fs-safe.ts";

const textEncoder = new TextEncoder();

// The disposable desktop profile must not share vault entries with the installed production plugin.
const vaultNamespace = process.env.AGY_FC_OFFICE_PROFILE === "1" ? "agy-family-control-office" : "agy-family-control";
// Keep a separately enrolled desktop device distinct from the synthetic validation device.
const officeDesktop = vaultNamespace === "agy-family-control-office" && process.env.AGY_FC_OFFICE_DEVICE_SLOT === "desktop";
export const WIN32_VAULT_TARGET_PREFIX = officeDesktop ? `${vaultNamespace}:vault:desktop:` : `${vaultNamespace}:vault:`;

export function buildVaultTargetName(familyId: string): string {
  const norm = familyId.trim().toLowerCase();
  if (!/^[a-z0-9-]{4,64}$/.test(norm)) {
    throw new Error(`Invalid familyId for vault target: ${familyId}`);
  }
  return `${WIN32_VAULT_TARGET_PREFIX}${norm}`;
}

export function buildDpapiEntropyBytes(familyId: string): Uint8Array {
  return textEncoder.encode(`agy-fc-dpapi-v1:${familyId.trim().toLowerCase()}`);
}

export interface FamilyVaultSecrets {
  readonly kMasterRaw: Uint8Array;
  readonly ed25519PrivateKeyPkcs8: Uint8Array;
  readonly createdAtMs: number;
}

export interface VaultProvider {
  protectBytes(plaintext: Uint8Array, entropy: Uint8Array): Uint8Array;
  unprotectBytes(ciphertext: Uint8Array, entropy: Uint8Array): Uint8Array;
  saveFamilyVault(familyId: string, secrets: FamilyVaultSecrets): void;
  loadFamilyVault(familyId: string): FamilyVaultSecrets | null;
  deleteFamilyVault(familyId: string): boolean;
}

/** Cross-OS alias for `VaultProvider` (`01-P1-20`). */
export type SecretVaultProvider = VaultProvider;

interface InnerVaultPayload {
  km: string; // Base64 32-byte K_master
  pk: string; // Base64 PKCS8 Ed25519 private key
  ts: number; // createdAtMs
}

function serializeInnerVaultPayload(secrets: FamilyVaultSecrets): Buffer {
  if (secrets.kMasterRaw.byteLength !== 32) {
    throw new Error("kMasterRaw must be 32 bytes");
  }
  const inner: InnerVaultPayload = {
    km: Buffer.from(secrets.kMasterRaw).toString("base64"),
    pk: Buffer.from(secrets.ed25519PrivateKeyPkcs8).toString("base64"),
    ts: secrets.createdAtMs,
  };
  return Buffer.from(JSON.stringify(inner), "utf8");
}

function parseInnerVaultPayload(plainBytes: Uint8Array): FamilyVaultSecrets {
  const inner = JSON.parse(
    Buffer.from(plainBytes).toString("utf8"),
  ) as InnerVaultPayload;
  return {
    kMasterRaw: new Uint8Array(Buffer.from(inner.km, "base64")),
    ed25519PrivateKeyPkcs8: new Uint8Array(Buffer.from(inner.pk, "base64")),
    createdAtMs: inner.ts,
  };
}

// ============================================================================
// 1. Windows CurrentUser DPAPI (Zero-Compile `System.Security.Cryptography.ProtectedData`)
//    + Win32 Credential Manager (`P0-7` / `P2-4`)
// ============================================================================

/**
 * Resolves the built-in Windows PowerShell executable using an explicit absolute path (`shell: false`).
 */
function resolvePowerShellExecutable(): string {
  const sysRoot = process.env.SystemRoot || "C:\\Windows";
  const winPs = path.join(
    sysRoot,
    "System32",
    "WindowsPowerShell",
    "v1.0",
    "powershell.exe",
  );
  if (fs.existsSync(winPs)) {
    return winPs;
  }
  return "powershell.exe";
}

/**
 * Fast zero-compile DPAPI script (`protect` / `unprotect`):
 * Loads built-in .NET `System.Security` assembly directly (NO `Add-Type -TypeDefinition` / NO `csc.exe` compile!)
 * and explicitly zeroizes all byte arrays in `finally` (`P2-4`).
 */
const WIN32_DPAPI_FAST_SCRIPT = `
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$stdinRaw = [Console]::In.ReadToEnd()
$req = ConvertFrom-Json -InputObject $stdinRaw
$op = [string]$req.op
$data = [Convert]::FromBase64String([string]$req.dataB64)
$ent = [Convert]::FromBase64String([string]$req.entB64)
$scope = [System.Security.Cryptography.DataProtectionScope]::CurrentUser
$out = $null
try {
    if ($op -eq 'protect') {
        $out = [System.Security.Cryptography.ProtectedData]::Protect($data, $ent, $scope)
    } elseif ($op -eq 'unprotect') {
        $out = [System.Security.Cryptography.ProtectedData]::Unprotect($data, $ent, $scope)
    } else {
        throw "Unknown DPAPI operation: $op"
    }
    [Console]::Out.Write([Convert]::ToBase64String($out))
} finally {
    if ($null -ne $data) { [Array]::Clear($data, 0, $data.Length) }
    if ($null -ne $ent) { [Array]::Clear($ent, 0, $ent.Length) }
    if ($null -ne $out) { [Array]::Clear($out, 0, $out.Length) }
}
`;

const ENCODED_WIN32_DPAPI_FAST_SCRIPT = Buffer.from(
  WIN32_DPAPI_FAST_SCRIPT,
  "utf16le",
).toString("base64");

/**
 * Win32 Credential Manager + `ProtectedData` script (`vault_save` / `vault_load` / `cred_*`).
 * Uses built-in .NET `ProtectedData` for DPAPI and zeroes all native & managed buffers in `finally`.
 */
const WIN32_CREDMAN_VAULT_SCRIPT = `
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
Add-Type -TypeDefinition @"
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class AgyFcWin32CredMan {
    private const uint CRED_TYPE_GENERIC = 1;
    private const uint CRED_PERSIST_LOCAL_MACHINE = 2;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CREDENTIAL {
        public uint Flags;
        public uint Type;
        public string TargetName;
        public string Comment;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
        public uint CredentialBlobSize;
        public IntPtr CredentialBlob;
        public uint Persist;
        public uint AttributeCount;
        public IntPtr Attributes;
        public string TargetAlias;
        public string UserName;
    }

    [DllImport("advapi32.dll", EntryPoint = "CredWriteW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredWrite([In] ref CREDENTIAL userCredential, [In] uint flags);

    [DllImport("advapi32.dll", EntryPoint = "CredReadW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredRead(string target, uint type, int reservedFlag, out IntPtr credentialPtr);

    [DllImport("advapi32.dll", EntryPoint = "CredDeleteW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredDelete(string target, uint type, int flags);

    [DllImport("advapi32.dll", EntryPoint = "CredFree", SetLastError = true)]
    private static extern void CredFree([In] IntPtr cred);

    private static void ZeroNative(IntPtr ptr, int length) {
        if (ptr == IntPtr.Zero || length <= 0) return;
        byte[] zeros = new byte[Math.Min(length, 4096)];
        int offset = 0;
        while (offset < length) {
            int chunk = Math.Min(zeros.Length, length - offset);
            Marshal.Copy(zeros, 0, IntPtr.Add(ptr, offset), chunk);
            offset += chunk;
        }
    }

    public static void WriteCred(string target, byte[] blob) {
        if (blob.Length > 2560) throw new ArgumentOutOfRangeException("CredentialBlob exceeds Win32 2560-byte limit");
        IntPtr blobPtr = Marshal.AllocHGlobal(Math.Max(1, blob.Length));
        if (blob.Length > 0) Marshal.Copy(blob, 0, blobPtr, blob.Length);
        try {
            CREDENTIAL cred = new CREDENTIAL();
            cred.Type = CRED_TYPE_GENERIC;
            cred.TargetName = target;
            cred.UserName = "agy-family-control";
            cred.CredentialBlobSize = (uint)blob.Length;
            cred.CredentialBlob = blobPtr;
            cred.Persist = CRED_PERSIST_LOCAL_MACHINE;
            cred.Comment = "agy-family-control zero-knowledge DPAPI vault";
            if (!CredWrite(ref cred, 0)) {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
        } finally {
            ZeroNative(blobPtr, blob.Length);
            Marshal.FreeHGlobal(blobPtr);
        }
    }

    public static byte[] ReadCred(string target) {
        IntPtr credPtr = IntPtr.Zero;
        if (!CredRead(target, CRED_TYPE_GENERIC, 0, out credPtr)) {
            int err = Marshal.GetLastWin32Error();
            if (err == 1168) return null; // ERROR_NOT_FOUND
            throw new Win32Exception(err);
        }
        try {
            CREDENTIAL cred = (CREDENTIAL)Marshal.PtrToStructure(credPtr, typeof(CREDENTIAL));
            byte[] res = new byte[cred.CredentialBlobSize];
            if (cred.CredentialBlobSize > 0 && cred.CredentialBlob != IntPtr.Zero) {
                Marshal.Copy(cred.CredentialBlob, res, 0, (int)cred.CredentialBlobSize);
            }
            return res;
        } finally {
            CredFree(credPtr);
        }
    }

    public static bool DeleteCred(string target) {
        if (!CredDelete(target, CRED_TYPE_GENERIC, 0)) {
            int err = Marshal.GetLastWin32Error();
            if (err == 1168) return false;
            throw new Win32Exception(err);
        }
        return true;
    }
}
"@

$stdinRaw = [Console]::In.ReadToEnd()
$req = ConvertFrom-Json -InputObject $stdinRaw
$op = [string]$req.op
$scope = [System.Security.Cryptography.DataProtectionScope]::CurrentUser
switch ($op) {
    'vault_save' {
        $p = [Convert]::FromBase64String([string]$req.dataB64)
        $e = [Convert]::FromBase64String([string]$req.entB64)
        $c = $null
        $envBytes = $null
        try {
            $c = [System.Security.Cryptography.ProtectedData]::Protect($p, $e, $scope)
            $envJson = '{"v":1,"ct":"' + [Convert]::ToBase64String($c) + '"}'
            $envBytes = [System.Text.Encoding]::UTF8.GetBytes($envJson)
            [AgyFcWin32CredMan]::WriteCred([string]$req.target, $envBytes)
            [Console]::Out.Write('OK')
        } finally {
            if ($null -ne $p) { [Array]::Clear($p, 0, $p.Length) }
            if ($null -ne $e) { [Array]::Clear($e, 0, $e.Length) }
            if ($null -ne $c) { [Array]::Clear($c, 0, $c.Length) }
            if ($null -ne $envBytes) { [Array]::Clear($envBytes, 0, $envBytes.Length) }
        }
    }
    'vault_load' {
        $b = [AgyFcWin32CredMan]::ReadCred([string]$req.target)
        if ($null -eq $b) {
            [Console]::Out.Write('NOT_FOUND')
        } else {
            $c = $null
            $e = $null
            $p = $null
            try {
                $envText = [System.Text.Encoding]::UTF8.GetString($b)
                $envObj = ConvertFrom-Json -InputObject $envText
                if ([int]$envObj.v -ne 1 -or [string]::IsNullOrEmpty([string]$envObj.ct)) {
                    throw 'Unsupported Win32 CredMan vault envelope version'
                }
                $c = [Convert]::FromBase64String([string]$envObj.ct)
                $e = [Convert]::FromBase64String([string]$req.entB64)
                $p = [System.Security.Cryptography.ProtectedData]::Unprotect($c, $e, $scope)
                [Console]::Out.Write([Convert]::ToBase64String($p))
            } finally {
                if ($null -ne $b) { [Array]::Clear($b, 0, $b.Length) }
                if ($null -ne $c) { [Array]::Clear($c, 0, $c.Length) }
                if ($null -ne $e) { [Array]::Clear($e, 0, $e.Length) }
                if ($null -ne $p) { [Array]::Clear($p, 0, $p.Length) }
            }
        }
    }
    'cred_write' {
        $b = [Convert]::FromBase64String([string]$req.dataB64)
        try {
            [AgyFcWin32CredMan]::WriteCred([string]$req.target, $b)
            [Console]::Out.Write('OK')
        } finally {
            if ($null -ne $b) { [Array]::Clear($b, 0, $b.Length) }
        }
    }
    'cred_read' {
        $b = [AgyFcWin32CredMan]::ReadCred([string]$req.target)
        if ($null -eq $b) { [Console]::Out.Write('NOT_FOUND') }
        else {
            try { [Console]::Out.Write([Convert]::ToBase64String($b)) }
            finally { [Array]::Clear($b, 0, $b.Length) }
        }
    }
    'cred_delete' {
        $ok = [AgyFcWin32CredMan]::DeleteCred([string]$req.target)
        if ($ok) { [Console]::Out.Write('DELETED') } else { [Console]::Out.Write('NOT_FOUND') }
    }
    default {
        throw "Unknown vault operation: $op"
    }
}
`;

const ENCODED_WIN32_CREDMAN_VAULT_SCRIPT = Buffer.from(
  WIN32_CREDMAN_VAULT_SCRIPT,
  "utf16le",
).toString("base64");

interface Win32VaultStdinRequest {
  op:
    | "protect"
    | "unprotect"
    | "vault_save"
    | "vault_load"
    | "cred_write"
    | "cred_read"
    | "cred_delete";
  target?: string;
  dataB64?: string;
  entB64?: string;
}

function invokeWin32VaultOp(request: Win32VaultStdinRequest): string {
  if (process.platform !== "win32") {
    throw new Error("Win32DpapiVaultProvider requires Windows (win32)");
  }
  const psExe = resolvePowerShellExecutable();
  const encodedScript =
    request.op === "protect" || request.op === "unprotect"
      ? ENCODED_WIN32_DPAPI_FAST_SCRIPT
      : ENCODED_WIN32_CREDMAN_VAULT_SCRIPT;
  // Pass all secret material strictly via stdin pipe (zero secret env vars in child PEB, `B-31`)
  const stdinJson = JSON.stringify(request);
  const res = spawnSync(
    psExe,
    [
      "-NoProfile",
      "-NonInteractive",
      "-ExecutionPolicy",
      "Bypass",
      "-EncodedCommand",
      encodedScript,
    ],
    {
      input: stdinJson,
      encoding: "utf8",
      shell: false,
      windowsHide: true,
      timeout: 45_000,
    },
  );

  if (res.error) {
    throw new Error(`Win32 DPAPI/CredMan invocation error: ${res.error.message}`);
  }
  if (res.status !== 0) {
    throw new Error(
      `Win32 DPAPI/CredMan exited with status ${res.status}: ${(res.stderr || "").trim()}`,
    );
  }
  return (res.stdout || "").trim();
}

/**
 * Production Windows CurrentUser DPAPI + Win32 Credential Manager Vault Provider (`docs/03` §4.1 & `B-31`).
 * Uses zero-compile `System.Security.Cryptography.ProtectedData` for DPAPI protect/unprotect and passes
 * all secrets strictly over child-process `stdin` with `finally` buffer zeroization.
 */
export class Win32DpapiVaultProvider implements VaultProvider {
  public protectBytes(plaintext: Uint8Array, entropy: Uint8Array): Uint8Array {
    const outB64 = invokeWin32VaultOp({
      op: "protect",
      dataB64: Buffer.from(plaintext).toString("base64"),
      entB64: Buffer.from(entropy).toString("base64"),
    });
    return new Uint8Array(Buffer.from(outB64, "base64"));
  }

  public unprotectBytes(
    ciphertext: Uint8Array,
    entropy: Uint8Array,
  ): Uint8Array {
    const outB64 = invokeWin32VaultOp({
      op: "unprotect",
      dataB64: Buffer.from(ciphertext).toString("base64"),
      entB64: Buffer.from(entropy).toString("base64"),
    });
    return new Uint8Array(Buffer.from(outB64, "base64"));
  }

  public saveFamilyVault(familyId: string, secrets: FamilyVaultSecrets): void {
    const target = buildVaultTargetName(familyId);
    const entropy = buildDpapiEntropyBytes(familyId);
    const innerBytes = serializeInnerVaultPayload(secrets);
    try {
      invokeWin32VaultOp({
        op: "vault_save",
        target,
        dataB64: innerBytes.toString("base64"),
        entB64: Buffer.from(entropy).toString("base64"),
      });
    } finally {
      innerBytes.fill(0);
    }
  }

  public loadFamilyVault(familyId: string): FamilyVaultSecrets | null {
    const target = buildVaultTargetName(familyId);
    const entropy = buildDpapiEntropyBytes(familyId);
    const rawOut = invokeWin32VaultOp({
      op: "vault_load",
      target,
      entB64: Buffer.from(entropy).toString("base64"),
    });
    if (rawOut === "NOT_FOUND" || !rawOut) {
      return null;
    }
    const plainBytes = Buffer.from(rawOut, "base64");
    try {
      return parseInnerVaultPayload(plainBytes);
    } finally {
      plainBytes.fill(0);
    }
  }

  public deleteFamilyVault(familyId: string): boolean {
    const target = buildVaultTargetName(familyId);
    const res = invokeWin32VaultOp({
      op: "cred_delete",
      target,
    });
    return res === "DELETED";
  }
}

// ============================================================================
// 2. Shared AES-256-GCM Entropy-Bound Byte Protection (for macOS & Linux Vaults)
// ============================================================================

const OS_VAULT_MAGIC = Buffer.from("AGYV", "ascii"); // 4-byte header: AGYV + 12B IV + 16B tag + ciphertext

function aesGcmProtectWithMaster(
  masterKey: Uint8Array | Buffer,
  plaintext: Uint8Array,
  entropy: Uint8Array,
): Uint8Array {
  const derivedKey = Buffer.from(
    hkdfSync(
      "sha256",
      masterKey,
      entropy.byteLength > 0 ? entropy : Buffer.from("agy-fc-empty-entropy"),
      Buffer.from("agy-fc/v7/os-vault-protect", "utf8"),
      32,
    ),
  );
  const iv = randomBytes(12);
  try {
    const cipher = createCipheriv("aes-256-gcm", derivedKey, iv);
    cipher.setAAD(Buffer.from(entropy));
    const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    return new Uint8Array(Buffer.concat([OS_VAULT_MAGIC, iv, tag, ct]));
  } finally {
    derivedKey.fill(0);
  }
}

function aesGcmUnprotectWithMaster(
  masterKey: Uint8Array | Buffer,
  ciphertext: Uint8Array,
  entropy: Uint8Array,
): Uint8Array {
  const buf = Buffer.from(ciphertext);
  if (
    buf.byteLength < OS_VAULT_MAGIC.byteLength + 12 + 16 ||
    !buf.subarray(0, 4).equals(OS_VAULT_MAGIC)
  ) {
    throw new Error("Corrupted OS vault ciphertext envelope");
  }
  const iv = buf.subarray(4, 16);
  const tag = buf.subarray(16, 32);
  const ct = buf.subarray(32);
  const derivedKey = Buffer.from(
    hkdfSync(
      "sha256",
      masterKey,
      entropy.byteLength > 0 ? entropy : Buffer.from("agy-fc-empty-entropy"),
      Buffer.from("agy-fc/v7/os-vault-protect", "utf8"),
      32,
    ),
  );
  try {
    const decipher = createDecipheriv("aes-256-gcm", derivedKey, iv);
    decipher.setAAD(Buffer.from(entropy));
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(ct), decipher.final()]);
    return new Uint8Array(plain);
  } finally {
    derivedKey.fill(0);
  }
}

// ============================================================================
// 3. macOS Keychain Vault Provider (`security` CLI on `darwin`, `01-P1-20`)
// ============================================================================

export type VaultCliRunner = (
  cmd: string,
  args: readonly string[],
  input?: string,
  env?: NodeJS.ProcessEnv,
) => { status: number | null; stdout: string; stderr: string; error?: Error };

function defaultCliRunner(
  cmd: string,
  args: readonly string[],
  input?: string,
  env?: NodeJS.ProcessEnv,
): { status: number | null; stdout: string; stderr: string; error?: Error } {
  const res = spawnSync(cmd, [...args], {
    env,
    input,
    encoding: "utf8",
    shell: false,
    windowsHide: true,
    timeout: 15_000,
  });
  return {
    status: res.status,
    stdout: res.stdout || "",
    stderr: res.stderr || "",
    error: res.error,
  };
}

const MACOS_KEYCHAIN_SERVICE = vaultNamespace;
const MACOS_MASTER_WRAP_ACCOUNT = `${vaultNamespace}:master-wrap-v1`;

/**
 * macOS Keychain Vault Provider backed by `/usr/bin/security` (`find/add/delete-generic-password`).
 * Persists family secrets and a 32-byte master wrap key in the user's login Keychain across restarts.
 */
export class MacOsKeychainVaultProvider implements VaultProvider {
  private readonly securityExe: string;
  private readonly runner: VaultCliRunner;
  private cachedMasterKey: Buffer | null = null;

  constructor(opts?: { securityExecutable?: string; runner?: VaultCliRunner }) {
    this.securityExe =
      opts?.securityExecutable ??
      (fs.existsSync("/usr/bin/security") ? "/usr/bin/security" : "security");
    this.runner = opts?.runner ?? defaultCliRunner;
  }

  // The desktop test profile changes HOME. Only security may see the OS account's home.
  private runSecurity(args: readonly string[], input?: string) {
    if (vaultNamespace !== "agy-family-control-office") return this.runner(this.securityExe, args, input);
    const { homedir, uid } = os.userInfo();
    const file = path.join(homedir, "Library", "Keychains", "login.keychain-db");
    const stat = fs.lstatSync(file, { throwIfNoEntry: false });
    if (!stat?.isFile() || stat.uid !== uid || /["\r\n]/.test(file)) {
      throw new Error("Existing login keychain unavailable. Do not reset the default keychain.");
    }
    const env: NodeJS.ProcessEnv = { ...process.env, HOME: homedir };
    delete env.CFFIXED_USER_HOME;
    // security -i reads its positional keychain argument from the same stdin command.
    return input
      ? this.runner(this.securityExe, args, input.trimEnd() + ' "' + file + '"\n', env)
      : this.runner(this.securityExe, [...args, file], undefined, env);
  }

  private readKeychainSecret(account: string): string | null {
    const res = this.runSecurity([
      "find-generic-password",
      "-s",
      MACOS_KEYCHAIN_SERVICE,
      "-a",
      account,
      "-w",
    ]);
    if (res.error) {
      throw new Error(`macOS Keychain CLI error: ${res.error.message}`);
    }
    if (res.status !== 0) {
      // Exit code 44 = errSecItemNotFound
      if (res.status === 44 || /could not be found/i.test(res.stderr)) {
        return null;
      }
      throw new Error(
        `macOS Keychain read failed (exit ${res.status}): ${res.stderr.trim()}`,
      );
    }
    return res.stdout.trim();
  }

  private writeKeychainSecret(account: string, secretValue: string): void {
    // Use interactive `-i` mode with stdin so secret value NEVER appears in process argv (`ps`)!
    const escapedSvc = MACOS_KEYCHAIN_SERVICE.replace(/"/g, '\\"');
    const escapedAcct = account.replace(/"/g, '\\"');
    const escapedVal = secretValue.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
    const batchCmd = `add-generic-password -U -s "${escapedSvc}" -a "${escapedAcct}" -w "${escapedVal}"\n`;
    const res = this.runSecurity(["-i"], batchCmd);
    if (res.error) {
      throw new Error(`macOS Keychain CLI error: ${res.error.message}`);
    }
    if (res.status !== 0) {
      throw new Error(
        `macOS Keychain write failed (exit ${res.status}): ${res.stderr.trim()}`,
      );
    }
  }

  private deleteKeychainSecret(account: string): boolean {
    const res = this.runSecurity([
      "delete-generic-password",
      "-s",
      MACOS_KEYCHAIN_SERVICE,
      "-a",
      account,
    ]);
    if (res.error) {
      throw new Error(`macOS Keychain CLI error: ${res.error.message}`);
    }
    if (res.status !== 0) {
      if (res.status === 44 || /could not be found/i.test(res.stderr)) {
        return false;
      }
      throw new Error(
        `macOS Keychain delete failed (exit ${res.status}): ${res.stderr.trim()}`,
      );
    }
    return true;
  }

  private getOrCreateMasterKey(): Buffer {
    if (this.cachedMasterKey && this.cachedMasterKey.byteLength === 32) {
      return this.cachedMasterKey;
    }
    const existingHex = this.readKeychainSecret(MACOS_MASTER_WRAP_ACCOUNT);
    if (existingHex && /^[0-9a-f]{64}$/i.test(existingHex)) {
      this.cachedMasterKey = Buffer.from(existingHex, "hex");
      return this.cachedMasterKey;
    }
    const fresh = randomBytes(32);
    this.writeKeychainSecret(MACOS_MASTER_WRAP_ACCOUNT, fresh.toString("hex"));
    this.cachedMasterKey = fresh;
    return fresh;
  }

  public protectBytes(plaintext: Uint8Array, entropy: Uint8Array): Uint8Array {
    return aesGcmProtectWithMaster(
      this.getOrCreateMasterKey(),
      plaintext,
      entropy,
    );
  }

  public unprotectBytes(
    ciphertext: Uint8Array,
    entropy: Uint8Array,
  ): Uint8Array {
    return aesGcmUnprotectWithMaster(
      this.getOrCreateMasterKey(),
      ciphertext,
      entropy,
    );
  }

  public saveFamilyVault(familyId: string, secrets: FamilyVaultSecrets): void {
    const target = buildVaultTargetName(familyId);
    const entropy = buildDpapiEntropyBytes(familyId);
    const plainBytes = serializeInnerVaultPayload(secrets);
    try {
      const protectedBytes = this.protectBytes(plainBytes, entropy);
      const envJson = JSON.stringify({
        v: 1,
        ct: Buffer.from(protectedBytes).toString("base64"),
      });
      this.writeKeychainSecret(target, envJson);
    } finally {
      plainBytes.fill(0);
    }
  }

  public loadFamilyVault(familyId: string): FamilyVaultSecrets | null {
    const target = buildVaultTargetName(familyId);
    const raw = this.readKeychainSecret(target);
    if (!raw) {
      return null;
    }
    const envObj = JSON.parse(raw) as { v?: number; ct?: string };
    if (envObj.v !== 1 || typeof envObj.ct !== "string") {
      throw new Error("Unsupported macOS Keychain vault envelope version");
    }
    const entropy = buildDpapiEntropyBytes(familyId);
    const plainBytes = this.unprotectBytes(
      new Uint8Array(Buffer.from(envObj.ct, "base64")),
      entropy,
    );
    try {
      return parseInnerVaultPayload(plainBytes);
    } finally {
      plainBytes.fill(0);
    }
  }

  public deleteFamilyVault(familyId: string): boolean {
    const target = buildVaultTargetName(familyId);
    return this.deleteKeychainSecret(target);
  }
}

// ============================================================================
// 4. Linux `secret-tool` (libsecret) + `0o600` PBKDF2-AES-256-GCM Keyfile Fallback
// ============================================================================

const LINUX_LIBSECRET_SERVICE = vaultNamespace;
const LINUX_MASTER_WRAP_TARGET = `${vaultNamespace}:master-wrap-v1`;
const KEYFILE_PBKDF2_ITERS = 210_000;

interface EncryptedKeyfileStore {
  readonly v: 1;
  readonly saltB64: string;
  readonly ivB64: string;
  readonly tagB64: string;
  readonly ctB64: string;
}

/**
 * Linux/POSIX Vault Provider (`01-P1-20`):
 * 1) Uses `secret-tool` (`libsecret` / GNOME Keyring / KWallet) passing secrets strictly via `stdin` when available;
 * 2) Falls back cleanly to a persistent `0o600` PBKDF2-HMAC-SHA256 + AES-256-GCM encrypted keyfile
 *    under `$XDG_CONFIG_HOME/agy-family-control/` (`~/.config/agy-family-control/`) on headless/CI hosts
 *    so sealed keys persist cleanly across process restarts (never silently falling back to ephemeral memory!).
 */
export class LinuxSecretVaultProvider implements VaultProvider {
  private readonly vaultDir: string;
  private readonly keyfilePath: string;
  private readonly keyfileSeedPath: string;
  private readonly runner: VaultCliRunner;
  private readonly preferLibsecret: boolean;
  private libsecretAvailable: boolean | null = null;
  private cachedMasterKey: Buffer | null = null;

  constructor(opts?: {
    vaultDir?: string;
    runner?: VaultCliRunner;
    preferLibsecret?: boolean;
  }) {
    const defaultConfigRoot =
      process.env.XDG_CONFIG_HOME?.trim() || path.join(os.homedir(), ".config");
    this.vaultDir = path.resolve(
      opts?.vaultDir ?? path.join(defaultConfigRoot, vaultNamespace),
    );
    this.keyfilePath = path.join(this.vaultDir, "vault.enc.json");
    this.keyfileSeedPath = path.join(this.vaultDir, ".vault-kdf.seed");
    this.runner = opts?.runner ?? defaultCliRunner;
    this.preferLibsecret = opts?.preferLibsecret ?? true;
  }

  private canUseLibsecret(): boolean {
    if (!this.preferLibsecret) {
      return false;
    }
    if (this.libsecretAvailable !== null) {
      return this.libsecretAvailable;
    }
    const probe = this.runner("secret-tool", ["--version"]);
    this.libsecretAvailable = !probe.error && probe.status === 0;
    return this.libsecretAvailable;
  }

  private tryLibsecretLookup(target: string): { ok: boolean; value: string | null } {
    if (!this.canUseLibsecret()) {
      return { ok: false, value: null };
    }
    const res = this.runner("secret-tool", [
      "lookup",
      "service",
      LINUX_LIBSECRET_SERVICE,
      "target",
      target,
    ]);
    if (res.error) {
      this.libsecretAvailable = false;
      return { ok: false, value: null };
    }
    if (res.status === 0) {
      return { ok: true, value: res.stdout.trim() || null };
    }
    // Exit 1 with empty stderr = item not found; D-Bus failure -> fallback to keyfile
    if (/dbus|cannot autolaunch|no such secret|keyring/i.test(res.stderr)) {
      this.libsecretAvailable = false;
      return { ok: false, value: null };
    }
    return { ok: true, value: null };
  }

  private tryLibsecretStore(target: string, secretValue: string): boolean {
    if (!this.canUseLibsecret()) {
      return false;
    }
    const res = this.runner(
      "secret-tool",
      [
        "store",
        `--label=agy-family-control (${target})`,
        "service",
        LINUX_LIBSECRET_SERVICE,
        "target",
        target,
      ],
      secretValue,
    );
    if (res.error || res.status !== 0) {
      if (
        res.error ||
        /dbus|cannot autolaunch|no such secret|keyring/i.test(res.stderr)
      ) {
        this.libsecretAvailable = false;
      }
      return false;
    }
    return true;
  }

  private tryLibsecretClear(target: string): { ok: boolean; deleted: boolean } {
    if (!this.canUseLibsecret()) {
      return { ok: false, deleted: false };
    }
    const existing = this.tryLibsecretLookup(target);
    if (!existing.ok) {
      return { ok: false, deleted: false };
    }
    if (!existing.value) {
      return { ok: true, deleted: false };
    }
    const res = this.runner("secret-tool", [
      "clear",
      "service",
      LINUX_LIBSECRET_SERVICE,
      "target",
      target,
    ]);
    if (res.error || res.status !== 0) {
      return { ok: false, deleted: false };
    }
    return { ok: true, deleted: true };
  }

  private getOrCreateKeyfilePassphrase(): Buffer {
    ensureDirSync(this.vaultDir);
    let seedHex: string;
    if (fs.existsSync(this.keyfileSeedPath)) {
      const raw = fs.readFileSync(this.keyfileSeedPath, "utf8").trim();
      if (/^[0-9a-f]{64}$/i.test(raw)) {
        seedHex = raw;
      } else {
        seedHex = randomBytes(32).toString("hex");
        atomicWriteFileSync(this.keyfileSeedPath, `${seedHex}\n`);
      }
    } else {
      seedHex = randomBytes(32).toString("hex");
      atomicWriteFileSync(this.keyfileSeedPath, `${seedHex}\n`);
    }
    try {
      fs.chmodSync(this.keyfileSeedPath, 0o600);
    } catch {
      // Best-effort POSIX permissions
    }
    const userInfo = (() => {
      try {
        return os.userInfo().username;
      } catch {
        return "local";
      }
    })();
    return createHash("sha256")
      .update(`agy-fc-linux-keyfile-v1:${userInfo}:${seedHex}`, "utf8")
      .digest();
  }

  private readKeyfileMap(): Record<string, string> {
    if (!fs.existsSync(this.keyfilePath)) {
      return {};
    }
    const envObj = JSON.parse(
      fs.readFileSync(this.keyfilePath, "utf8"),
    ) as EncryptedKeyfileStore;
    if (envObj.v !== 1 || !envObj.saltB64 || !envObj.ivB64 || !envObj.tagB64 || !envObj.ctB64) {
      throw new Error("Corrupted Linux encrypted vault keyfile");
    }
    const passBuf = this.getOrCreateKeyfilePassphrase();
    const salt = Buffer.from(envObj.saltB64, "base64");
    const iv = Buffer.from(envObj.ivB64, "base64");
    const tag = Buffer.from(envObj.tagB64, "base64");
    const ct = Buffer.from(envObj.ctB64, "base64");
    const key = pbkdf2Sync(passBuf, salt, KEYFILE_PBKDF2_ITERS, 32, "sha256");
    let plain: Buffer | null = null;
    try {
      const decipher = createDecipheriv("aes-256-gcm", key, iv);
      decipher.setAAD(Buffer.from("agy-fc-linux-vault-v1", "utf8"));
      decipher.setAuthTag(tag);
      plain = Buffer.concat([decipher.update(ct), decipher.final()]);
      const parsed = JSON.parse(plain.toString("utf8")) as unknown;
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return {};
      }
      return parsed as Record<string, string>;
    } finally {
      passBuf.fill(0);
      key.fill(0);
      plain?.fill(0);
    }
  }

  private writeKeyfileMap(map: Record<string, string>): void {
    ensureDirSync(this.vaultDir);
    const passBuf = this.getOrCreateKeyfilePassphrase();
    const salt = randomBytes(16);
    const iv = randomBytes(12);
    const key = pbkdf2Sync(passBuf, salt, KEYFILE_PBKDF2_ITERS, 32, "sha256");
    const plain = Buffer.from(JSON.stringify(map), "utf8");
    try {
      const cipher = createCipheriv("aes-256-gcm", key, iv);
      cipher.setAAD(Buffer.from("agy-fc-linux-vault-v1", "utf8"));
      const ct = Buffer.concat([cipher.update(plain), cipher.final()]);
      const tag = cipher.getAuthTag();
      const envelope: EncryptedKeyfileStore = {
        v: 1,
        saltB64: salt.toString("base64"),
        ivB64: iv.toString("base64"),
        tagB64: tag.toString("base64"),
        ctB64: ct.toString("base64"),
      };
      atomicWriteFileSync(this.keyfilePath, JSON.stringify(envelope, null, 2));
      try {
        fs.chmodSync(this.keyfilePath, 0o600);
      } catch {
        // Best-effort POSIX permissions
      }
    } finally {
      passBuf.fill(0);
      key.fill(0);
      plain.fill(0);
    }
  }

  private readSecret(target: string): string | null {
    const libRes = this.tryLibsecretLookup(target);
    if (libRes.ok && libRes.value !== null) {
      return libRes.value;
    }
    const map = this.readKeyfileMap();
    return typeof map[target] === "string" ? map[target]! : null;
  }

  private writeSecret(target: string, secretValue: string): void {
    if (this.tryLibsecretStore(target, secretValue)) {
      return;
    }
    const map = this.readKeyfileMap();
    map[target] = secretValue;
    this.writeKeyfileMap(map);
  }

  private deleteSecret(target: string): boolean {
    let deleted = false;
    const libRes = this.tryLibsecretClear(target);
    if (libRes.ok && libRes.deleted) {
      deleted = true;
    }
    if (fs.existsSync(this.keyfilePath)) {
      const map = this.readKeyfileMap();
      if (Object.prototype.hasOwnProperty.call(map, target)) {
        delete map[target];
        this.writeKeyfileMap(map);
        deleted = true;
      }
    }
    return deleted;
  }

  private getOrCreateMasterKey(): Buffer {
    if (this.cachedMasterKey && this.cachedMasterKey.byteLength === 32) {
      return this.cachedMasterKey;
    }
    const existingHex = this.readSecret(LINUX_MASTER_WRAP_TARGET);
    if (existingHex && /^[0-9a-f]{64}$/i.test(existingHex)) {
      this.cachedMasterKey = Buffer.from(existingHex, "hex");
      return this.cachedMasterKey;
    }
    const fresh = randomBytes(32);
    this.writeSecret(LINUX_MASTER_WRAP_TARGET, fresh.toString("hex"));
    this.cachedMasterKey = fresh;
    return fresh;
  }

  public protectBytes(plaintext: Uint8Array, entropy: Uint8Array): Uint8Array {
    return aesGcmProtectWithMaster(
      this.getOrCreateMasterKey(),
      plaintext,
      entropy,
    );
  }

  public unprotectBytes(
    ciphertext: Uint8Array,
    entropy: Uint8Array,
  ): Uint8Array {
    return aesGcmUnprotectWithMaster(
      this.getOrCreateMasterKey(),
      ciphertext,
      entropy,
    );
  }

  public saveFamilyVault(familyId: string, secrets: FamilyVaultSecrets): void {
    const target = buildVaultTargetName(familyId);
    const entropy = buildDpapiEntropyBytes(familyId);
    const plainBytes = serializeInnerVaultPayload(secrets);
    try {
      const protectedBytes = this.protectBytes(plainBytes, entropy);
      const envJson = JSON.stringify({
        v: 1,
        ct: Buffer.from(protectedBytes).toString("base64"),
      });
      this.writeSecret(target, envJson);
    } finally {
      plainBytes.fill(0);
    }
  }

  public loadFamilyVault(familyId: string): FamilyVaultSecrets | null {
    const target = buildVaultTargetName(familyId);
    const raw = this.readSecret(target);
    if (!raw) {
      return null;
    }
    const envObj = JSON.parse(raw) as { v?: number; ct?: string };
    if (envObj.v !== 1 || typeof envObj.ct !== "string") {
      throw new Error("Unsupported Linux vault envelope version");
    }
    const entropy = buildDpapiEntropyBytes(familyId);
    const plainBytes = this.unprotectBytes(
      new Uint8Array(Buffer.from(envObj.ct, "base64")),
      entropy,
    );
    try {
      return parseInnerVaultPayload(plainBytes);
    } finally {
      plainBytes.fill(0);
    }
  }

  public deleteFamilyVault(familyId: string): boolean {
    const target = buildVaultTargetName(familyId);
    return this.deleteSecret(target);
  }
}

// ============================================================================
// 5. Deterministic In-Memory Test Provider (for Unit Tests ONLY)
// ============================================================================

/**
 * Deterministic in-memory VaultProvider for fast unit/CI tests (simulates entropy-bound DPAPI & CredMan isolation).
 */
export class InMemoryVaultProvider implements VaultProvider {
  private readonly store = new Map<string, Uint8Array>();

  public protectBytes(plaintext: Uint8Array, entropy: Uint8Array): Uint8Array {
    // Bind entropy via XOR tag header so wrong-entropy unprotect deterministically fails in tests
    const tag = new Uint8Array(16);
    for (let i = 0; i < entropy.byteLength; i++) {
      tag[i % 16] = (tag[i % 16]! ^ entropy[i]! ^ ((i * 31) & 0xff)) & 0xff;
    }
    const masked = new Uint8Array(16 + plaintext.byteLength);
    masked.set(tag, 0);
    for (let i = 0; i < plaintext.byteLength; i++) {
      masked[16 + i] = (plaintext[i]! ^ tag[i % 16]! ^ 0xa5) & 0xff;
    }
    return masked;
  }

  public unprotectBytes(
    ciphertext: Uint8Array,
    entropy: Uint8Array,
  ): Uint8Array {
    if (ciphertext.byteLength < 16) {
      throw new Error("Corrupted DPAPI test ciphertext");
    }
    const expectedTag = new Uint8Array(16);
    for (let i = 0; i < entropy.byteLength; i++) {
      expectedTag[i % 16] =
        (expectedTag[i % 16]! ^ entropy[i]! ^ ((i * 31) & 0xff)) & 0xff;
    }
    for (let i = 0; i < 16; i++) {
      if (ciphertext[i] !== expectedTag[i]) {
        throw new Error("DPAPI entropy mismatch");
      }
    }
    const plain = new Uint8Array(ciphertext.byteLength - 16);
    for (let i = 0; i < plain.byteLength; i++) {
      plain[i] = (ciphertext[16 + i]! ^ expectedTag[i % 16]! ^ 0xa5) & 0xff;
    }
    return plain;
  }

  public saveFamilyVault(familyId: string, secrets: FamilyVaultSecrets): void {
    const target = buildVaultTargetName(familyId);
    const entropy = buildDpapiEntropyBytes(familyId);
    const jsonBytes = serializeInnerVaultPayload(secrets);
    try {
      this.store.set(target, this.protectBytes(jsonBytes, entropy));
    } finally {
      jsonBytes.fill(0);
    }
  }

  public loadFamilyVault(familyId: string): FamilyVaultSecrets | null {
    const target = buildVaultTargetName(familyId);
    const stored = this.store.get(target);
    if (!stored) {
      return null;
    }
    const entropy = buildDpapiEntropyBytes(familyId);
    const plain = this.unprotectBytes(stored, entropy);
    try {
      return parseInnerVaultPayload(plain);
    } finally {
      plain.fill(0);
    }
  }

  public deleteFamilyVault(familyId: string): boolean {
    const target = buildVaultTargetName(familyId);
    return this.store.delete(target);
  }
}

let defaultVaultProvider: VaultProvider | null = null;

/**
 * Selects the real OS-native persistent `SecretVaultProvider`:
 * - Windows (`win32`): `Win32DpapiVaultProvider` (DPAPI `ProtectedData` + Credential Manager)
 * - macOS (`darwin`): `MacOsKeychainVaultProvider` (`security` Keychain CLI)
 * - Linux/POSIX (`linux`+): `LinuxSecretVaultProvider` (`secret-tool` libsecret + `0o600` PBKDF2-AES-GCM keyfile fallback)
 */
export function createPlatformVaultProvider(
  platform: NodeJS.Platform = process.platform,
): VaultProvider {
  if (platform === "win32") {
    return new Win32DpapiVaultProvider();
  }
  if (platform === "darwin") {
    return new MacOsKeychainVaultProvider();
  }
  return new LinuxSecretVaultProvider();
}

export function getDefaultVaultProvider(): VaultProvider {
  if (!defaultVaultProvider) {
    defaultVaultProvider = createPlatformVaultProvider(process.platform);
  }
  return defaultVaultProvider;
}
