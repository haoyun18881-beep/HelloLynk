import { ANTIGRAVITY_BINDING, ANTIGRAVITY_SCOPES, createHostProtectedStore } from "../../clients/core/hellolynk-host-protected-store.mjs";
import { createRestrictedNeutralHostAdapter, validateRestrictedProtectedBinding } from "../trae-work/server/neutral-host-adapter.mjs";
import { createRestrictedStdioMcpSurface, dispatchTraeWorkMcp, TRAE_WORK_TOOLS } from "../trae-work/server/mcp-server.mjs";
import { conversationGuidance } from "../../clients/core/hellolynk-native-addressing-tools.cjs";
import { createAntigravityNative } from "./native.mjs";
import { installedRoot, launchAntigravityHost } from "./host-runner.mjs";

const policy = { adapterId: "antigravity", bindingContract: ANTIGRAVITY_BINDING, exactScopes: ANTIGRAVITY_SCOPES };
const surface = createRestrictedStdioMcpSurface({
  name: "hellolynk-antigravity", title: "HelloLynk 通讯", version: "0.1.0",
  instructions: conversationGuidance,
  tools: TRAE_WORK_TOOLS.filter(item => item.name !== "hellolynk_open_inbox"),
});

export async function attachAntigravity({ store = createHostProtectedStore({ readOnly: true }), discoverHost, requestHost } = {}) {
  // Installed clients can start the shared Host. Development copies only attach.
  return createRestrictedNeutralHostAdapter({
    ...(installedRoot ? { hostLauncher: launchAntigravityHost } : {}),
    adapterInstancePrefix: "antigravity", adapterContract: "hellolynk-antigravity-neutral-adapter-v2",
    discoverHost, requestHost, capabilityProvider: () => store.resolveAntigravityNeutralBinding(),
    validateBinding(value) {
      try { return validateRestrictedProtectedBinding(value, policy); }
      finally { value?.capability?.secretBuffer?.fill(0); }
    },
  });
}

// A command launched in the agent's shell has a conversation identity. A
// shared MCP server/sidecar does not. Never accept an origin from the payload.
export async function invokeAntigravityTool(name, args, { native = createAntigravityNative(), attach = attachAntigravity } = {}) {
  if (!surface.tools.some(tool => tool.name === name) || !args || typeof args !== "object" || Array.isArray(args)
    || Object.hasOwn(args, "_meta") || Object.hasOwn(args, "chatSessionId") || Object.hasOwn(args, "threadId"))
    throw Object.assign(new Error("invalid_params"), { code: "invalid_params" });
  const chatSessionId = await native.current();
  const adapter = await attach();
  try {
    return await dispatchTraeWorkMcp("tools/call", { name, arguments: args, _meta: { chatSessionId } }, { surface, adapter });
  } finally { await adapter.close(); }
}
