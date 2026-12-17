import { fileURLToPath } from "node:url";
import { createInterface } from "node:readline/promises";
import { signCanonicalRequest } from "../packages/core/src/crypto-e2ee.ts";
import { officeOrigin } from "./lan.mjs";

// A disposable protocol probe. Never open a desktop profile or persist a key.
export async function bindTestDevice(origin, enrollmentCode) {
  if (!/^agy-enroll-v1-[A-Za-z0-9_-]{1,240}$/.test(enrollmentCode)) {
    throw new Error("Expected a test enrollment code");
  }
  const deviceId = crypto.randomUUID();
  const pair = await crypto.subtle.generateKey("Ed25519", false, ["sign", "verify"]);
  const publicKeySpkiB64 = Buffer.from(await crypto.subtle.exportKey("spki", pair.publicKey)).toString("base64");
  const response = await fetch(origin + "/api/v1/agent/enroll", {
    method: "POST", redirect: "error", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ enrollmentCode, deviceId, publicKeySpkiB64 }),
  });
  if (!response.ok) throw new Error("Enrollment HTTP " + response.status);
  const data = await response.json();
  if (!data.enrolled || data.deviceId !== deviceId) throw new Error("Enrollment mismatch");

  // Confirm the server recognizes the new signing key, without sending usage.
  const pathAndQuery = "/api/v1/agent/enrollment-key";
  const { headers } = await signCanonicalRequest({ privateKey: pair.privateKey, deviceId, method: "GET", pathAndQuery });
  const proof = await fetch(origin + pathAndQuery, { headers, redirect: "error" });
  if (!proof.ok || (await proof.json()).wrappedDataKeyBlob !== (data.wrappedDataKeyBlob ?? null)) {
    throw new Error("Signed device check failed");
  }
  return deviceId;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const origin = officeOrigin(process.argv[2], Number(process.argv[3] || 18787));
  const input = createInterface({ input: process.stdin, output: process.stdout });
  try {
    const code = await input.question("HTTP test only. Disposable enrollment code: ");
    console.log("Bound and verified ephemeral device", await bindTestDevice(origin, code.trim()));
  } finally {
    input.close();
  }
}
