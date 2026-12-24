import { createInterface } from "node:readline";
import { pathToFileURL } from "node:url";
import { createDesktopWorkbenchApp, supportsWorkbenchApp } from "../../clients/core/hellolynk-workbench-mcp-app.mjs";
import { createAntigravityWorkbench } from "./inbox.mjs";

const EXTENSION = "com.google.antigravity/ui";
const OPEN = "hellolynk_open";
const entrypoints = [
  { type: "global", title: "打开 HelloLynk" },
  { type: "aux_pane", title: "HelloLynk", hideFloatingComposer: true },
];

function launcher(resourceUri, enabled) {
  return {
    name: OPEN, title: "打开 HelloLynk", description: "应本人要求打开 HelloLynk 通讯界面。不会把联系人或聊天内容发到对话里。",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false, idempotentHint: true },
    _meta: { ui: { resourceUri }, [EXTENSION]: { entrypoints: enabled } },
  };
}

// Only the desktop app understands app-only visibility. In particular the CLI
// can discover a global plugin but must never list or dispatch its UI helpers.
export function createAntigravityAppServer(options) {
  const workbench = createAntigravityWorkbench(options);
  let app, open;
  async function dispatch(method, params = {}) {
    if (method === "initialize") {
      app = open = undefined;
      const capabilities = params.capabilities;
      const types = capabilities?.extensions?.[EXTENSION]?.entrypoints;
      const enabled = entrypoints.filter(item => Array.isArray(types) && types.includes(item.type));
      if (enabled.length && supportsWorkbenchApp(capabilities)) {
        app = await createDesktopWorkbenchApp({ client: "antigravity", ...workbench });
        open = launcher(app.resourceUri, enabled);
      }
      return {
        protocolVersion: ["2025-03-26", "2025-06-18", "2025-11-25"].includes(params.protocolVersion)
          ? params.protocolVersion : "2025-11-25",
        serverInfo: { name: "hellolynk", title: "HelloLynk", version: "1.0.0" },
        capabilities: app ? { tools: {}, resources: {} } : { tools: {} },
      };
    }
    if (method === "ping") return {};
    if (method === "tools/list") return { tools: app ? [open, ...app.tools] : [] };
    if (method === "resources/list") return { resources: app ? [app.resource] : [] };
    if (method === "resources/templates/list") return { resourceTemplates: [] };
    if (app && method === "resources/read" && params.uri === app.resourceUri) return app.readResource(params.uri);
    if (app && method === "tools/call") {
      if (params.name !== OPEN) return app.callTool(params.name, params.arguments);
      const args = params.arguments === undefined ? {} : params.arguments;
      if (args && typeof args === "object" && !Array.isArray(args) && !Object.keys(args).length) {
        // The launch result can be stored in chat. Data is fetched only by
        // the app after its private bridge is ready.
        return { content: [], structuredContent: { ok: true }, isError: false };
      }
    }
    return null;
  }
  return { dispatch, close: workbench.close };
}

export async function runAntigravityApp({ input = process.stdin, output = process.stdout, ...options } = {}) {
  const server = createAntigravityAppServer(options);
  const lines = createInterface({ input, crlfDelay: Infinity });
  const pending = new Set();
  const write = (id, body) => output.write(JSON.stringify({ jsonrpc: "2.0", id, ...body }) + "\n");
  const fail = (id, code, message) => write(id, { error: { code, message } });
  async function serve({ id, method, params }) {
    try {
      const result = await server.dispatch(method, params);
      if (result == null) fail(id, -32602, "invalid_params");
      else write(id, { result });
    } catch { fail(id, -32603, "workbench_operation_failed"); }
  }
  try {
    for await (const line of lines) {
      if (!line.trim()) continue;
      if (Buffer.byteLength(line) > 256 * 1024) { fail(null, -32600, "frame_too_large"); continue; }
      let message;
      try { message = JSON.parse(line); } catch { fail(null, -32700, "parse_error"); continue; }
      if (message?.jsonrpc !== "2.0" || typeof message.method !== "string") {
        fail(null, -32600, "invalid_request"); continue;
      }
      if (!Object.hasOwn(message, "id")) continue;
      if (message.method === "initialize") {
        await Promise.all(pending);
        await serve(message);
      } else {
        // A change read in one pane must not block UI calls in the other.
        // Mutations are serialized by runForAccount on the selected account.
        const task = serve(message).finally(() => pending.delete(task));
        pending.add(task);
      }
    }
  } finally {
    await Promise.allSettled(pending);
    await server.close();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await runAntigravityApp();
