import path from "node:path";
import { readFile } from "node:fs/promises";
import { fileURLToPath, pathToFileURL } from "node:url";
import { spawn } from "node:child_process";
import { createHostProtectedStore } from "../../clients/core/hellolynk-host-protected-store.mjs";
import { createNeutralHostInstallationStore, HELLOLYNK_NEUTRAL_HOST_PROFILE_MANIFEST_FILE,
  HELLOLYNK_NEUTRAL_HOST_PROFILE_MANIFEST_CONTRACT } from "../../clients/core/hellolynk-neutral-host-installation-store.mjs";
import { startHelloLynkNeutralHostAssembly } from "../../clients/core/hellolynk-neutral-host-assembly.mjs";
import { verifyClientUpdatePackage } from "../../clients/core/hellolynk-client-update-runtime.mjs";
import safety from "../../clients/core/hellolynk-runtime-safety.cjs";

const self = fileURLToPath(import.meta.url);
const rootDir = path.resolve(path.dirname(self), "../../..");
// Only run the installed version. The isolated/development plugin remains attach-only.
export const installedRoot = /^antigravity-[0-9a-f]{64}$/.test(path.basename(rootDir))
  && path.basename(path.dirname(rootDir)) === "releases" ? rootDir : null;

export async function launchAntigravityHost(binding) {
  if (!installedRoot || binding.adapterId !== "antigravity" || binding.profileId !== "instance-antigravity")
    throw new Error("antigravity_launch_invalid");
  const pkg = JSON.parse(await readFile(path.join(installedRoot, "package.json"), "utf8"));
  await verifyClientUpdatePackage(installedRoot, "antigravity", pkg.version);
  const env = safety.standaloneHelloLynkNodeEnvironment(process.env);
  for (const key of Object.keys(env)) if (/^ANTIGRAVITY_/i.test(key)) delete env[key];
  const child = spawn(process.execPath, [self, path.dirname(binding.runtimeRoot)], {
    cwd: installedRoot, env, detached: true, windowsHide: true, shell: false, stdio: "ignore",
  });
  await new Promise((resolve, reject) => { child.once("error", reject); child.once("spawn", resolve); });
  child.unref();
}

export async function runAntigravityHost(root, {
  installationStore = createNeutralHostInstallationStore({ root }),
  protectedStore = createHostProtectedStore({ root, installationStore, followClientAccount: false }),
  start = startHelloLynkNeutralHostAssembly,
} = {}) {
  const profileId = "instance-antigravity";
  const binding = await protectedStore.verifyAntigravityNeutralBinding({ profileId });
  const runtimeRoot = path.join(root, "runtime");
  if (!path.isAbsolute(root) || binding.profileId !== profileId || binding.adapterId !== "antigravity"
    || binding.runtimeRoot !== runtimeRoot) throw new Error("antigravity_host_binding_invalid");
  const manifest = JSON.parse(await readFile(path.join(root, HELLOLYNK_NEUTRAL_HOST_PROFILE_MANIFEST_FILE), "utf8"));
  const profiles = manifest.profiles;
  const directory = path.join(path.dirname(root), "profiles");
  if (manifest.contract !== HELLOLYNK_NEUTRAL_HOST_PROFILE_MANIFEST_CONTRACT || !Array.isArray(profiles)
    || profiles.length > 32 || new Set(profiles).size !== profiles.length
    || !profiles.includes(path.join(directory, profileId + ".json"))
    || profiles.some(p => typeof p !== "string" || path.dirname(p) !== directory || path.resolve(p) !== p))
    throw new Error("antigravity_host_profiles_invalid");
  return start({ root, runtimeRoot, profiles: profiles.map(profileFile => ({ profileFile })) }, { installationStore, protectedStore });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    if (!installedRoot || process.argv.length !== 3) throw new Error("antigravity_launch_invalid");
    const assembly = await runAntigravityHost(process.argv[2]);
    // The common Host arbitrates concurrent launchers and release handover.
    const monitor = setInterval(() => {
      if (assembly.host.status === "failed") process.exit(1);
      if (assembly.host.status === "stopped") clearInterval(monitor);
    }, 1000);
  } catch { process.exitCode = 1; }
}
