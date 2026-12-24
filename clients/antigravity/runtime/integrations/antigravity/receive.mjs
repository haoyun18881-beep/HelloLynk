import { setTimeout as delay } from "node:timers/promises";
import { antigravityInbox, createAntigravityNative } from "./native.mjs";
import { attachAntigravity } from "./host.mjs";
import { installedRoot } from "./host-runner.mjs";
import { startInstalledClientUpdate } from "../../clients/core/hellolynk-client-update-entry.mjs";
import { defaultNeutralHostStoreRoot } from "../../clients/core/hellolynk-neutral-host-installation-store.mjs";

// The desktop manages the receiver. Its session token stays in this process.
const shutdown = new AbortController();
for (const signal of ["SIGINT", "SIGTERM"]) process.once(signal, () => shutdown.abort());
const { signal } = shutdown;
const native = createAntigravityNative();
if (installedRoot) void startInstalledClientUpdate({ client: "antigravity", packageRoot: installedRoot,
  storeRoot: defaultNeutralHostStoreRoot(), installContext: { nodePath: process.execPath } }).catch(() => {});
let previous;
while (!signal.aborted) {
  let adapter, inbox;
  try {
    adapter = await attachAntigravity();
    inbox = antigravityInbox(adapter, native);
    await inbox.start();
    previous = null;
    while (!signal.aborted && adapter.state === "attached") await delay(5000, null, { signal });
  } catch (error) {
    if (signal.aborted) break;
    const code = /^(?:neutral|workbench|host)_[a-z0-9_]+$/.test(error?.code) ? error.code : "antigravity_attach_failed";
    if (previous !== code) console.error(code);
    previous = code;
  } finally {
    try { await inbox?.close(); } finally { await adapter?.close(); }
  }
  if (!signal.aborted) await delay(5000, null, { signal }).catch(() => {});
}
