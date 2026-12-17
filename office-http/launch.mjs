// Only launch from the installed office profile. Never inherit live LS or account selectors.
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const profile = dirname(fileURLToPath(import.meta.url));
const home = join(profile, "home");
const data = join(profile, "desktop");
const state = join(profile, "state");
const root = join(home, ".gemini/config/plugins/agy-fc-test");
if (!existsSync(join(root, "plugin.json"))) throw new Error("Use the installed test launcher");
const app = process.platform === "darwin" ? "/Applications/Antigravity.app/Contents/MacOS/Antigravity" :
  process.platform === "win32" ? join(process.env.LOCALAPPDATA, "Programs/antigravity/Antigravity.exe") : "antigravity";
const env = {};
for (const name of ["PATH", "SystemRoot", "WINDIR", "ComSpec", "PATHEXT", "ProgramFiles", "ProgramFiles(x86)",
  "TEMP", "TMP", "TMPDIR", "LANG", "DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"]) {
  if (process.env[name]) env[name] = process.env[name];
}
Object.assign(env, {
  HOME: home, USERPROFILE: home, CFFIXED_USER_HOME: home, GEMINI_HOME: join(home, ".gemini"),
  APPDATA: join(home, "AppData/Roaming"), LOCALAPPDATA: join(home, "AppData/Local"),
  XDG_CONFIG_HOME: join(home, ".config"), XDG_STATE_HOME: join(home, ".local/state"),
  AGY_FC_DATA_DIR_OVERRIDE: state, AGY_FC_OFFICE_PROFILE: "1",
  AGY_FC_APP_STORAGE_PATH: join(data, "app_storage.json"),
  AGY_FC_DISABLE_COMPOSER_HUD: "1", AGY_FC_DISABLE_HUD_BRIDGE: "1",
});
for (const dir of [data, env.APPDATA, env.LOCALAPPDATA]) mkdirSync(dir, { recursive: true });
console.warn("HTTP 隔离测试，仅可登录测试账号。", readFileSync(join(state, "office-http-origin.txt"), "utf8").trim());
const child = spawn(app, ["--user-data-dir=" + data], { cwd: home, env, stdio: "ignore" });
child.once("error", error => { console.error(error.message); process.exitCode = 1; });
child.unref();
