// Install a separate Antigravity desktop profile, never replace a normal plugin.
import { cpSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { generateIntegrityManifest } from "../scripts/generate-integrity-manifest.mjs";
import { officeOrigin } from "./lan.mjs";

const [flag, host, port] = process.argv.slice(2);
if (flag !== "--office-http") throw new Error("Explicit --office-http <private IPv4> [port] required");
const origin = officeOrigin(host, Number(port || 18787));
const base = process.platform === "win32" ? process.env.LOCALAPPDATA :
  process.platform === "darwin" ? join(homedir(), "Library/Application Support") :
  process.env.XDG_STATE_HOME || join(homedir(), ".local/state");
const profile = resolve(base, "agy-fc-office-test");
const id = "agy-fc-test";
const root = join(profile, "home/.gemini/config/plugins", id);
const source = fileURLToPath(new URL("../", import.meta.url));
console.warn("仅限隔离测试。HTTP 可泄露设备绑定码及元数据，响应可被篡改。请只使用测试账号。");
if (existsSync(profile)) throw new Error("Existing test profile preserved: " + profile);
mkdirSync(base, { recursive: true });
mkdirSync(profile, { mode: 0o700 });
mkdirSync(root, { recursive: true });
for (const name of ["dist", "sidecars", "rules", "skills", "assets/logo.svg", "LICENSE", "PRIVACY.md", "README.md"]) {
  cpSync(join(source, name), join(root, name), { recursive: true });
}

// Give the test plugin its own manifest, tool name and vault namespace.
const read = file => JSON.parse(readFileSync(join(source, file), "utf8"));
const save = (file, value) => writeFileSync(join(root, file), JSON.stringify(value, null, 2) + "\n");
save("plugin.json", { ...read("plugin.json"), name: id, displayName: "家庭配额控制 · HTTP 隔离测试" });
save("hooks.json", { [id]: read("hooks.json")["agy-family-control"] });
const fc = read("mcp_config.json").mcpServers.fc;
fc.env.AGY_FC_OFFICE_PROFILE = "1";
save("mcp_config.json", { mcpServers: { fc } });
generateIntegrityManifest({ rootDir: root });
mkdirSync(join(profile, "state"));
writeFileSync(join(profile, "state/office-http-origin.txt"), origin + "\n", { mode: 0o600 });
cpSync(join(source, "office-http/launch.mjs"), join(profile, "launch.mjs"));
console.log("Installed", id, origin, "\nLaunch with node", JSON.stringify(join(profile, "launch.mjs")));
