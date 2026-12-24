#!/usr/bin/env node
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import { defaultNeutralHostStoreRoot, withNeutralHostStoreLock } from "../runtime/clients/core/hellolynk-neutral-host-installation-store.mjs";
import { clientAccountBaseRoot, resolveClientAccountRoot } from "../runtime/clients/core/hellolynk-client-account.mjs";
import { createHostProtectedStore } from "../runtime/clients/core/hellolynk-host-protected-store.mjs";
import { verifyClientUpdatePackage } from "../runtime/clients/core/hellolynk-client-update-runtime.mjs";
import { prepareWindowsClientRoot, secureWindowsClientReleaseTree } from "../runtime/clients/core/hellolynk-platform-credential-store.mjs";
import { pruneInstalledReleases } from "../runtime/clients/core/hellolynk-release-retention.mjs";

const source = fileURLToPath(new URL("../", import.meta.url));
const client = "antigravity";
const host = clientAccountBaseRoot(defaultNeutralHostStoreRoot());
const root = path.dirname(host);
const releasesRoot = path.join(root, "releases");
const config = path.resolve(process.env.USERPROFILE, ".gemini", "config");
const plugin = path.join(config, "plugins", "hellolynk");
const marker = ".hellolynk-install.json";
const read = async (dir, file) => JSON.parse(await fs.readFile(path.join(dir, file), "utf8"));
const stat = file => fs.lstat(file).catch(e => { if (e.code !== "ENOENT") throw e; });
const fail = code => { throw Object.assign(new Error(code), { code }); };
const quote = s => "'" + s.replaceAll("'", "''") + "'";
const [command, ...flags] = process.argv.slice(2);
const json = flags.includes("--json");

async function registered() {
  const info = await stat(plugin);
  if (!info) return null;
  if (!info.isDirectory() || info.isSymbolicLink()) fail("existing_plugin_not_managed");
  const installed = await read(plugin, marker).catch(() => null);
  if (installed?.client !== client || !/^antigravity-[0-9a-f]{64}$/.test(installed.releaseId))
    fail("existing_plugin_not_managed");
  return path.join(releasesRoot, installed.releaseId);
}

async function registration(release) {
  const folder = path.join(release, "runtime/integrations/antigravity");
  const mcp = await read(release, "mcp_config.json");
  const sidecar = await read(release, "sidecars/receiver/sidecar.json");
  for (const [item, file] of [[mcp.mcpServers.workbench, "app.mjs"], [sidecar, "receive.mjs"]]) {
    item.command = process.execPath;
    item.args = [path.join(folder, file)];
  }
  const skill = "skills/hellolynk/SKILL.md";
  const guide = (await fs.readFile(path.join(release, skill), "utf8"))
    .replace("以下 PowerShell 示例中的路径相对本技能文件所在目录，请先换成绝对路径。", "")
    .replace(/node "\.\.\/\.\.\/runtime\/integrations\/antigravity\/(call|inbox)\.mjs"/g,
      (_, name) => "& " + quote(process.execPath) + " " + quote(path.join(folder, name + ".mjs")));
  const logo = "runtime/clients/workbench/ui/hellolynk-mark.png";
  return {
    [marker]: JSON.stringify({ client, releaseId: path.basename(release) }),
    "plugin.json": await fs.readFile(path.join(release, "plugin.json")),
    [logo]: await fs.readFile(path.join(release, logo)),
    "mcp_config.json": JSON.stringify(mcp, null, 2),
    "sidecars/receiver/sidecar.json": JSON.stringify(sidecar, null, 2),
    [skill]: guide,
  };
}

async function diagnose(release, packageVersion) {
  if (!release) fail("plugin_not_installed");
  await verifyClientUpdatePackage(release, client, packageVersion);
  await secureWindowsClientReleaseTree(root, path.basename(release), { verifyOnly: true });
  for (const [name, data] of Object.entries(await registration(release))) {
    if (!(await fs.readFile(path.join(plugin, name))).equals(Buffer.from(data))) fail("plugin_configuration_changed");
  }
  let activated = false;
  const profile = path.join(path.dirname(resolveClientAccountRoot(client, host)), "profiles", "instance-antigravity.json");
  if (await stat(profile)) try {
    const binding = await createHostProtectedStore({ readOnly: true }).verifyAntigravityNeutralBinding({ profileId: "instance-antigravity" });
    activated = binding?.adapterId === client && binding.profileId === "instance-antigravity";
  } catch (e) {
    if (e.code !== "neutral_antigravity_binding_configuration_required") throw e;
  }
  return { ok: true, client, packageVersion, activated, stableReleaseVerified: true,
    exactBindingVerified: activated, clientConfigurationVerified: true };
}

async function manage(version) {
  const previousRelease = await registered();
  if (command === "uninstall" && !previousRelease) return { ok: true, removed: false };
  if (previousRelease) {
    const owned = new Set(Object.keys(await registration(previousRelease)));
    for (const item of await fs.readdir(plugin, { recursive: true, withFileTypes: true })) {
      const file = path.relative(plugin, path.join(item.parentPath, item.name)).split(path.sep).join("/");
      if (item.isSymbolicLink() || (!item.isDirectory() && !owned.has(file))) fail("existing_plugin_has_other_files");
    }
  }
  const id = "antigravity-" + (await read(source, "hellolynk-client-pack-pin.json")).manifestSha256;
  const currentRelease = path.join(releasesRoot, id);
  if (command !== "uninstall") {
    if (!(await stat(currentRelease))) {
      const pending = await fs.mkdtemp(path.join(releasesRoot, ".antigravity-"));
      try {
        await fs.cp(source, pending, { recursive: true });
        await verifyClientUpdatePackage(pending, client, version);
        await fs.rename(pending, currentRelease);
      } finally { await fs.rm(pending, { recursive: true, force: true }); }
    }
    await verifyClientUpdatePackage(currentRelease, client, version);
    await secureWindowsClientReleaseTree(root, id);
  }
  await fs.mkdir(path.dirname(plugin), { recursive: true });
  const temp = await fs.mkdtemp(path.join(config, ".hellolynk-"));
  const backup = path.join(temp, "old");
  const staged = path.join(temp, "new");
  let preserveBackup = false;
  try {
    if (command !== "uninstall") {
      for (const [name, data] of Object.entries(await registration(currentRelease))) {
        const file = path.join(staged, name);
        await fs.mkdir(path.dirname(file), { recursive: true });
        await fs.writeFile(file, data, { flag: "wx" });
      }
    }
    if (previousRelease) {
      await fs.rename(plugin, backup);
      preserveBackup = command !== "uninstall";
    }
    if (command === "uninstall") return { ok: true, removed: true };
    let switched = false;
    let result;
    try {
      await fs.rename(staged, plugin);
      switched = true;
      result = await diagnose(currentRelease, version);
      preserveBackup = false;
    } catch (e) {
      if (switched) await fs.rename(plugin, staged);
      if (previousRelease) await fs.rename(backup, plugin);
      preserveBackup = false;
      throw e;
    }
    if (!flags.includes("--defer-release-cleanup"))
      await pruneInstalledReleases({ releasesRoot, client, currentRelease, previousRelease }).catch(() => {});
    return result;
  } finally {
    if (!preserveBackup)
      await fs.rm(temp, { recursive: true, force: true });
  }
}

async function main() {
  const [major, minor] = process.versions.node.split(".").map(Number);
  if (process.platform !== "win32" || major < 22 || major === 22 && minor < 16) fail("windows_node_22_16_required");
  if (!["init", "setup", "doctor", "uninstall"].includes(command)
    || flags.some(f => f !== "--json" && !(command === "setup" && f === "--defer-release-cleanup")))
    fail("usage_init_doctor_uninstall");
  try {
    execFileSync("pwsh.exe", ["-NoProfile", "-NonInteractive", "-Command", "if ($PSVersionTable.PSVersion.Major -lt 7) {exit 1}"],
      { windowsHide: true, stdio: "ignore", timeout: 15000 });
  } catch { fail("powershell_7_required"); }
  const { version } = await read(source, "package.json");
  await verifyClientUpdatePackage(source, client, version);
  if (command === "doctor") return diagnose(await registered(), version);
  if (!(await stat(path.dirname(config)))?.isDirectory()) fail("open_antigravity_first");
  await registered();
  await prepareWindowsClientRoot(root);
  return withNeutralHostStoreLock(host, "antigravity-setup", () => manage(version));
}

try {
  const result = await main();
  console.log(json ? JSON.stringify(result) : command === "uninstall" ? "HelloLynk removed. Local data preserved. 已移除插件，本地数据保留。"
    : command === "doctor" ? "HelloLynk " + result.packageVersion + (result.activated ? " connected · 已连接" : " installed · 已安装，待连接")
    : "Restart Antigravity → Plugins → Open HelloLynk. 请重开反重力，选择「插件 → 打开 HelloLynk」。");
} catch (error) {
  const code = /^[a-z0-9_]+$/i.test(error.code || "") ? error.code : "antigravity_setup_failed";
  console.error(json ? JSON.stringify({ ok: false, code }) : "HelloLynk " + code + " · https://hellolynk.com/guide#install-antigravity");
  process.exitCode = 1;
}
