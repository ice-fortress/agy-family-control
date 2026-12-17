import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import { join } from "node:path";
import test from "node:test";

test("office keychain targets only the existing login file and isolates the command environment", async t => {
  const base = mkdtempSync(join(os.tmpdir(), "office keychain "));
  const original = { ...process.env };
  t.after(() => {
    process.env = original;
    rmSync(base, { recursive: true, force: true });
  });
  process.env.AGY_FC_OFFICE_PROFILE = "1";
  process.env.HOME = process.env.CFFIXED_USER_HOME = join(base, "sandbox");
  const info = os.userInfo();
  t.mock.method(os, "userInfo", () => ({ ...info, homedir: base }));
  const { MacOsKeychainVaultProvider } = await import("../src/win32-dpapi.ts");
  const { createAccountCredentialVault } = await import("../src/local-account-switcher.ts");
  for (const platform of ["darwin", "win32", "linux"] as const) {
    const accounts = createAccountCredentialVault({ platform, runSpawn: () => { throw Error("unexpected system access"); } });
    assert.equal(accounts.isSupported(), false);
    assert.equal(accounts.inspectMany(["test"]).size, 0);
  }
  const file = join(base, "Library/Keychains/login.keychain-db");
  let calls = 0;
  const vault = new MacOsKeychainVaultProvider({ runner: (_cmd, args, input, env) => {
    calls++;
    assert.equal(env?.HOME, base);
    assert.equal(env.CFFIXED_USER_HOME, undefined);
    assert.equal(process.env.HOME, join(base, "sandbox"));
    if (input) {
      assert.deepEqual(args, ["-i"]);
      assert.ok(input.startsWith('add-generic-password -U -s "agy-family-control-office" -a "agy-family-control-office:'));
      assert.ok(input.endsWith('"' + file + '"\n'));
    } else {
      assert.equal(args.at(-1), file);
      assert.equal(args[2], "agy-family-control-office");
      assert.ok(args[4]?.startsWith("agy-family-control-office:"));
    }
    return { status: args[0] === "find-generic-password" ? 44 : 0, stdout: "", stderr: "" };
  } });
  const id = crypto.randomUUID();
  assert.throws(() => vault.loadFamilyVault(id), /login keychain/);
  assert.equal(calls, 0);
  mkdirSync(join(base, "Library/Keychains"), { recursive: true });
  writeFileSync(file, "");
  vault.saveFamilyVault(id, { kMasterRaw: new Uint8Array(32), ed25519PrivateKeyPkcs8: new Uint8Array(48), createdAtMs: 1 });
  assert.ok(vault.deleteFamilyVault(id));
  assert.equal(calls, 4);
  rmSync(file);
  assert.throws(() => vault.deleteFamilyVault(id), /login keychain/);
  assert.equal(calls, 4);
});
