import { execFile } from "node:child_process";
import { promisify } from "node:util";
import path from "node:path";
import { createNativeInboxRuntime } from "../../clients/core/hellolynk-native-inbox-runtime.mjs";
import { readNativeReplyRoute } from "../../clients/core/hellolynk-native-reply-routes.mjs";

const run = promisify(execFile);
const validId = id => typeof id === "string" && /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{2,198}$/.test(id);
const fail = code => Object.assign(new Error(code), { code });
const unsent = () => Object.assign(fail("antigravity_not_submitted"), { nativeDispatchStarted: false });
const active = state => state === "idle" || state === "active";

export function agentCommand(env) {
  const exe = env.ANTIGRAVITY_AGENTAPI_EXE;
  if (exe && path.isAbsolute(exe) && path.basename(exe).toLowerCase() === "language_server.exe") return [exe, "agentapi"];
  if (exe && path.isAbsolute(exe) && path.basename(exe).toLowerCase() === "agentapi.exe") return [exe];
  if (!env.USERPROFILE || !path.isAbsolute(env.USERPROFILE)) throw fail("antigravity_agentapi_unavailable");
  // The Windows agentapi.bat wrapper invokes this executable. Do not interpret arguments in cmd.exe.
  return [path.join(env.USERPROFILE, "AppData/Local/Programs/antigravity/resources/bin/language_server.exe"), "agentapi"];
}

function describe(row, expected) {
  if (!validId(row?.id) || (expected && row.id !== expected) || !row.metadata) throw fail("antigravity_metadata_invalid");
  const status = row.state?.runState;
  const state = row.annotations?.archived === true ? "archived"
    : status === "RUN_STATE_IDLE" ? "idle" : status === "RUN_STATE_RUNNING" ? "active" : "unavailable";
  // Never substitute a generated summary or a prompt for a missing user title.
  const title = typeof row.annotations?.title === "string" ? row.annotations.title.trim() : "";
  return { targetConversationId: row.id, title: title || row.id,
    project: typeof row.metadata.projectId === "string" ? row.metadata.projectId : "", state };
}

export function createAntigravityNative({ env = process.env, request = fetch, execute = run } = {}) {
  const address = env.ANTIGRAVITY_LS_ADDRESS, token = env.ANTIGRAVITY_CSRF_TOKEN;
  const match = /^(?:localhost|127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})$/.exec(address);
  if (!match || Number(match[1]) > 65535 || !token) throw fail("antigravity_session_unavailable");
  const base = "http://" + address + "/product.v1.ConversationService/";
  async function rpc(method, body) {
    try {
      const response = await request(base + method, {
        method: "POST", redirect: "error", signal: AbortSignal.timeout(5000),
        headers: { "Content-Type": "application/json", "Connect-Protocol-Version": "1", "x-antigravity-csrf-token": token },
        body: JSON.stringify(body),
      });
      if (!response.ok) throw fail("antigravity_rpc_failed");
      return await response.json();
    } catch { throw fail("antigravity_rpc_failed"); }
  }
  async function one(id) {
    if (!validId(id)) throw fail("antigravity_conversation_invalid");
    const row = await rpc("GetConversation", { conversationId: id });
    const entry = describe(row, id);
    if (row.metadata.parentConversationId) throw fail("antigravity_child_not_supported");
    return entry;
  }
  async function current() {
    const row = await one(env.ANTIGRAVITY_CONVERSATION_ID);
    if (!active(row.state)) throw fail("antigravity_caller_unavailable");
    return row.targetConversationId;
  }
  const page = (pageSize, pageToken) => rpc("ListConversations", {
    pageSize, includeArchived: false, parentConversationId: "", pageToken,
  });
  return {
    current,
    async listConversations(query = {}) {
      if (query.targetConversationId) return { coverage: "partial", exactTargetSupported: true,
        conversations: [await one(query.targetConversationId)] };
      const rows = new Map(), seen = new Set();
      let pageToken;
      do {
        const data = await page(100, pageToken);
        if (!Array.isArray(data?.conversations ?? [])) throw fail("antigravity_directory_invalid");
        for (const item of data.conversations ?? []) {
          if (item?.metadata?.parentConversationId || item?.annotations?.archived) continue;
          const entry = describe(item);
          rows.set(entry.targetConversationId, entry);
        }
        pageToken = data.nextPageToken;
        if (!pageToken) break;
        if (typeof pageToken !== "string" || seen.has(pageToken) || seen.size >= 49)
          return { coverage: "partial", exactTargetSupported: true, conversations: [...rows.values()] };
        seen.add(pageToken);
      } while (true);
      return { coverage: "complete", exactTargetSupported: true, conversations: [...rows.values()] };
    },
    async inspectThread(id) {
      const row = await one(id);
      return active(row.state) ? { state: "present", thread: { status: row.state } } : { state: row.state };
    },
    async call(operation, args, context) {
      if (operation === "list_threads") return page(1);
      if (!["create_thread", "send_message_to_thread"].includes(operation)) throw unsent();
      let id = args.threadId, command;
      try {
        command = agentCommand(env);
        if (!await context.stillCurrent()) throw unsent();
        if (operation === "create_thread" && context.original) throw unsent();
      } catch { throw unsent(); }
      if (operation === "create_thread") {
        // A lost response can leave an empty carrier behind. Consume a native
        // attempt so the shared runtime limits retries even without its id.
        try {
          const created = await rpc("CreateConversation", { title: args.title });
          id = describe(created?.conversation).targetConversationId;
          await context.rememberThread(id);
        } catch { throw fail("antigravity_create_unknown"); }
      }
      try {
        if (!active((await one(id)).state) || !await context.stillCurrent()) throw unsent();
      } catch { throw unsent(); }
      try {
        const [executable, ...prefix] = command;
        await execute(executable, [...prefix, "send-message", "--title=HelloLynk", id, args.prompt],
          { env, shell: false, windowsHide: true, timeout: 10000, maxBuffer: 65536 });
        return { ok: true, threadId: id };
      } catch (error) {
        if (["ENOENT", "EACCES"].includes(error?.code)) throw unsent();
        throw fail("antigravity_dispatch_unknown");
      }
    },
  };
}

export function antigravityInbox(adapter, native, options = {}) {
  return createNativeInboxRuntime({ ...options, adapterId: "antigravity", native, readReplyRoute: readNativeReplyRoute,
    adapter: { nativeTaskScope: () => adapter.getNativeTaskScope(),
      listPendingMessages: input => adapter.listPendingMessages(input), inboxBatch: (...args) => adapter.inboxBatch(...args) } });
}
