import { lan, officeOrigin } from "./lan.mjs";
import { fileURLToPath } from "node:url";
import { readFile } from "node:fs/promises";
import { build } from "esbuild";
import { startNodeServer } from "../packages/server-node/src/server.mjs";

export async function officeOptions(address, port = 18787) {
  const origin = officeOrigin(address, port);
  // Ship the MIT notices with the browser bundle, including transitive modules.
  const notices = await Promise.all(["hashes", "ciphers", "curves"].map(name =>
    readFile(new URL("./node_modules/@noble/" + name + "/LICENSE", import.meta.url), "utf8")));
  const result = await build({
    banner: { js: "/*!\n" + notices.join("\n") + "\n*/" },
    entryPoints: [fileURLToPath(new URL("./crypto.mjs", import.meta.url))],
    bundle: true, write: false, format: "iife", globalName: "officeCompat", minify: true,
  });
  return {
    accept(req, url) {
      return url.origin === origin && lan.check(req.socket.remoteAddress);
    },
    // app.js is an ES module, so this binding is local to the dashboard.
    dashboard(source) {
      const prelude = result.outputFiles[0].text + "\nconst crypto = officeCompat.default;\n";
      return prelude + source.replaceAll("端到端加密", "客户端加密（HTTP 明文传输）")
        .replace(/end-to-end encrypted/gi, "client-side encrypted (HTTP transport)");
    },
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const host = process.argv[2];
  const port = Number(process.argv[3] || 18787);
  const officeHttp = await officeOptions(host, port);
  // Never inherit a deployment's database, secrets or proxy settings.
  const inst = await startNodeServer({
    host, port, officeHttp, dbPath: ":memory:", publicHost: host,
    dashboardHost: "", agentApiHost: "", trustProxy: "", singleOriginMode: "true",
    dashboardAdminToken: "", serverAccessPepper: "", ephemeralRlSecret: "",
    webhookEncryptionKey: "", cfAccessTeamDomain: "", cfAccessAud: "",
    requireCloudflareAccessEdge: "", realtimeDisabled: "true", allowInsecureHttp: "true",
  });
  console.log("HTTP TEST ONLY — ephemeral data and credentials. http://" + host + ":" + inst.port);
  console.log("Temporary admin token (do not share):", inst.dashboardAdminToken);
}
