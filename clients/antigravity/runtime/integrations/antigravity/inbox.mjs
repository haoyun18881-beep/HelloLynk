import { pathToFileURL } from "node:url";
import { setTimeout as delay } from "node:timers/promises";
import { createClientAccountActions } from "../../clients/core/hellolynk-client-account.mjs";
import { workbenchConnectionError } from "../../clients/core/hellolynk-workbench-connection.mjs";
import { createWorkbenchLoopbackSurface } from "../../clients/workbench/loopback-surface.mjs";
import { connectDesktop } from "./connect.mjs";
import { attachAntigravity } from "./host.mjs";

// The desktop surfaces and the optional browser share the same account and
// attachment rules. Discovery of a UI alone never attaches to the Host.
export function createAntigravityWorkbench({ attach = attachAntigravity,
  accounts = createClientAccountActions({ client: "antigravity" }), connect = connectDesktop } = {}) {
  let flight, adapter, attachedRevision, closed = false;
  const release = async () => {
    await flight?.catch(() => {});
    const previous = adapter;
    adapter = null;
    await previous?.close();
  };
  async function active() {
    if (closed) throw new Error("antigravity_inbox_closed");
    const revision = accounts.readAccountState().revision;
    if (adapter?.state === "attached" && attachedRevision === revision) return adapter;
    flight ??= (async () => {
      await adapter?.close();
      try { adapter = await attach(); attachedRevision = revision; }
      catch (error) { throw workbenchConnectionError(error); }
    })().finally(() => { flight = null; });
    await flight;
    if (closed || !adapter || revision !== attachedRevision) throw new Error("workbench_account_changed");
    return adapter;
  }
  const connectAccount = Object.assign((input, revision) => connect(accounts, input, revision), accounts, {
    async disconnectAccount(input) {
      const result = await accounts.disconnectAccount(input);
      await release();
      return result;
    },
  });
  return {
    connectAccount,
    adapter: {
      readWorkbenchSnapshot: async input => (await active()).readWorkbenchSnapshot(input),
      readWorkbenchChanges: async input => (await active()).readWorkbenchChanges(input),
      issueWorkbenchActionGrant: async command => (await active()).issueWorkbenchActionGrant(command),
      executeWorkbenchCommand: async (command, context) => (await active()).executeWorkbenchCommand(command, context),
    },
    async close() { closed = true; await release(); },
  };
}

// Opened only at the human's request. The receiver never starts a web server.
export async function openAntigravityInbox(options) {
  const { adapter, connectAccount, close } = createAntigravityWorkbench(options);
  const surface = createWorkbenchLoopbackSurface({
    pagePath: "/inbox",
    readAccountState: connectAccount.readAccountState,
    runForAccount: connectAccount.runForAccount,
    runSafetyVerificationForAccount: connectAccount.runSafetyVerificationForAccount,
    disconnectAccount: connectAccount.disconnectAccount,
    connectAccount,
    adapter: {
      readSnapshot: adapter.readWorkbenchSnapshot,
      readChanges: adapter.readWorkbenchChanges,
      issueActionGrant: adapter.issueWorkbenchActionGrant,
      executeCommand: adapter.executeWorkbenchCommand,
    },
  });
  const { cleanUrl } = await surface.start();
  return { cleanUrl, status: surface.status, async close() {
    try { await surface.close(); } finally { await close(); }
  } };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const inbox = await openAntigravityInbox();
  console.log(inbox.cleanUrl);
  let closing = false;
  for (const signal of ["SIGINT", "SIGTERM"]) process.once(signal, () => { closing = true; });
  try {
    while (!closing) {
      const state = inbox.status();
      if (!state.navigationArmed && !state.liveSessionCount) break;
      await delay(1000);
    }
  } finally { await inbox.close(); }
}
