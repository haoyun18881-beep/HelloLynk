import { readCodexConversationDirectory, readCodexIndexedThread } from "./native-conversation-directory.mjs";
import { readNativeCaller, readNativeCallers, readNativeReplyRoute } from "./native-reply-routes.mjs";
import crypto from "node:crypto";
import net from "node:net";

const MAX_FRAME_BYTES = 8 * 1024 * 1024;
const ALLOWED = new Set(["create_thread", "send_message_to_thread", "read_thread", "list_threads", "list_projects", "list_archived_threads", "wait_threads", "open_in_codex"]);

export function createNativeTaskClient({ env = process.env, connect = net.createConnection,
  timeoutMs = 30_000, connectTimeoutMs = 10_000, executorMetadata = null, registeredCallerThreadId = null,
  readIndexedThread = readCodexIndexedThread, now = Date.now, pendingOrigins } = {}) {
  const pipePath = env.CODEX_APP_TOOLS_PIPE_PATH?.trim();
  const environmentThreadId = env.CODEX_THREAD_ID?.trim();
  const metadataContext = inspectCodexExecutorMetadata(executorMetadata);
  if (metadataContext.conflict) return null;
  if (!pipePath) return null;
  const liveCaller = metadataContext.threadId || environmentThreadId;
  let callerThreadId = liveCaller || registeredCallerThreadId;
  let callerVerified = Boolean(liveCaller);
  let callerScope;
  const retryAfter = new Map();
  let socket = null;
  let connecting = null;
  let connectingSocket = null;
  let rejectConnecting = null;
  let closed = false;
  let generation = 0;
  let nextId = 1;
  let catalog = null;
  let threadListings = null;
  const pending = new Map();
  const isCurrentConnection = (connection) => !closed && connection?.socket === socket
    && socket && !socket.destroyed && connection.generation === generation;
  const assertCurrentConnection = (connection) => {
    if (closed) throw new Error("native_client_closed");
    if (!isCurrentConnection(connection)) throw new Error("native_pipe_changed");
  };

  const failSocket = (candidate, error) => {
    if (socket !== candidate) return; // A late close from an old pipe cannot cancel a new request.
    socket = null;
    catalog = null;
    threadListings = null;
    for (const [id, item] of pending) {
      if (item.generation !== generation) continue;
      pending.delete(id);
      item.reject(error);
    }
  };
  const connectOnce = async () => {
    if (closed) throw new Error("native_client_closed");
    if (socket && !socket.destroyed) return;
    if (connecting) return connecting;
    connecting = new Promise((resolve, reject) => {
      const candidate = connect(pipePath);
      connectingSocket = candidate;
      let settled = false;
      const finish = (error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timeout);
        candidate.off("error", onError);
        candidate.off("close", onClose);
        connectingSocket = null;
        rejectConnecting = null;
        if (error) { candidate.destroy(); reject(error); }
        else resolve();
      };
      const onError = () => finish(new Error("native_connect_failed"));
      const onClose = () => finish(new Error("native_connect_closed"));
      rejectConnecting = (error) => finish(error);
      const timeout = setTimeout(() => finish(new Error("native_connect_timeout")), connectTimeoutMs);
      timeout.unref?.();
      candidate.once("error", onError);
      candidate.once("close", onClose);
      candidate.once("connect", () => {
        if (closed) { finish(new Error("native_client_closed")); return; }
        candidate.off("error", onError);
        candidate.off("close", onClose);
        socket = candidate;
        generation += 1;
        const socketGeneration = generation;
        let buffer = Buffer.alloc(0);
        candidate.on("data", (chunk) => {
          if (socket !== candidate || generation !== socketGeneration) return;
          buffer = Buffer.concat([buffer, chunk]);
          while (buffer.length >= 4) {
            const length = buffer.readUInt32LE(0);
            if (length > MAX_FRAME_BYTES) { candidate.destroy(); failSocket(candidate, new Error("native_frame_too_large")); return; }
            if (buffer.length < length + 4) return;
            let response;
            try { response = JSON.parse(buffer.subarray(4, length + 4).toString("utf8")); }
            catch { candidate.destroy(); failSocket(candidate, new Error("native_frame_invalid")); return; }
            buffer = buffer.subarray(length + 4);
            if (response?.jsonrpc !== "2.0" || !Number.isSafeInteger(Number(response.id))) {
              candidate.destroy(); failSocket(candidate, new Error("native_response_invalid")); return;
            }
            const id = Number(response.id);
            const waiter = pending.get(id);
            if (!waiter || waiter.generation !== socketGeneration) continue;
            pending.delete(id);
            if (response.error) waiter.reject(new Error("native_tool_error"));
            else waiter.resolve(response.result);
          }
        });
        candidate.on("error", () => failSocket(candidate, new Error("native_pipe_error")));
        candidate.on("close", () => failSocket(candidate, new Error("native_pipe_closed")));
        finish();
      });
    }).finally(() => { connecting = null; });
    return connecting;
  };
  const request = async (method, params, connection, beforeWrite) => {
    // Discovery and the eventual byte-write must use the very same pipe.
    // Never reconnect inside a call carrying a previously selected namespace.
    assertCurrentConnection(connection);
    const candidate = connection.socket;
    const requestGeneration = connection.generation;
    const id = nextId++;
    const requestParams = method === "tools/call" ? { ...params, turnId: `mcp-turn-${id}` } : params;
    const payload = Buffer.from(JSON.stringify({ jsonrpc: "2.0", id, method, params: requestParams }), "utf8");
    if (payload.length > MAX_FRAME_BYTES) throw new Error("native_request_too_large");
    const frame = Buffer.alloc(4 + payload.length);
    frame.writeUInt32LE(payload.length, 0);
    payload.copy(frame, 4);
    const result = new Promise((resolve, reject) => {
      const timeout = setTimeout(() => {
        pending.delete(id);
        reject(new Error("native_request_timeout"));
      }, timeoutMs);
      timeout.unref?.();
      pending.set(id, {
        generation: requestGeneration,
        resolve(value) { clearTimeout(timeout); resolve(value); },
        reject(error) { clearTimeout(timeout); reject(error); },
      });
    });
    try {
      assertCurrentConnection(connection);
      beforeWrite?.();
      candidate.write(frame);
    } catch (error) {
      pending.get(id)?.reject(error);
      pending.delete(id);
    }
    return result;
  };
  const list = async () => {
    if (isCurrentConnection(catalog)) return catalog;
    await connectOnce();
    const connection = { socket, generation };
    const result = await request("tools/list", { threadStartKind: "all" }, connection);
    // A valid frame can be followed by close/bad-frame before this resumes.
    assertCurrentConnection(connection);
    if (!Array.isArray(result?.tools)) throw new Error("native_catalog_invalid");
    const tools = new Map(result.tools.filter(tool => ALLOWED.has(tool?.name) && typeof tool.namespace === "string" && tool.namespace)
      .map(tool => [tool.name, tool]));
    // Codex merged archive lookup into history. Resolve it once per pipe for
    // both receiver readiness and calls. A recent-only list cannot prove closure.
    const history = tools.get("list_threads");
    const fields = history?.inputSchema?.properties;
    if (!tools.has("list_archived_threads") && fields?.archived?.type === "boolean"
        && Array.isArray(fields.mode?.enum) && fields.mode.enum.includes("history")) {
      tools.set("list_archived_threads", history);
    }
    catalog = { ...connection, tools };
    return catalog;
  };

  const findLocalHistoryThread = async (threadId, { archived, connection, listings }) => {
    const tool = archived ? "list_archived_threads" : "list_threads";
    const query = { hostId: "local", source: "codex", limit: 50, ...(archived ? {} : { mode: "history", archived: false }) };
    const cachedPages = archived ? listings?.archivedPages : null;
    const unarchivedIds = !archived && listings ? new Set() : null;
    const seen = new Set();
    let cursor = null;
    for (let page = 0; page < 100; page += 1) {
      const pageKey = cursor ?? "";
      let reading = cachedPages?.get(pageKey);
      if (!reading) {
        reading = client.call(tool, cursor == null ? query : { ...query, cursor });
        cachedPages?.set(pageKey, reading);
      }
      const result = await reading;
      assertCurrentConnection(connection);
      if (!Array.isArray(result?.threads) || !Object.hasOwn(result, "nextCursor")
        || result.threads.some(row => row?.kind !== "codex" || row.hostId !== "local" || typeof row.id !== "string" || !row.id))
        throw new Error("native_thread_lifecycle_unknown");
      const thread = result.threads.find(row => row.id === threadId);
      if (thread) return thread;
      if (unarchivedIds) for (const row of result.threads) unarchivedIds.add(row.id);
      if (result.nextCursor === null) {
        if (unarchivedIds) listings.unarchivedIds = unarchivedIds;
        return null;
      }
      if (typeof result.nextCursor !== "string" || !result.nextCursor || seen.has(result.nextCursor)) break;
      cursor = result.nextCursor;
      seen.add(cursor);
    }
    throw new Error("native_thread_lifecycle_unknown");
  };

  const verifyLocalCaller = async (threadId, readOptions) => {
    const connection = await list();
    const { thread } = await client.call("read_thread", { threadId, hostId: "local", ...readOptions, includeOutputs: false });
    assertCurrentConnection(connection);
    if (thread?.id !== threadId || thread.kind !== "codex" || thread.hostId !== "local")
      throw new Error("native_caller_unavailable");
  };

  const readDirectory = (threadId, projects) => readCodexConversationDirectory({ home: env.CODEX_HOME, callerThreadId: threadId, projects });
  const readRegisteredDirectory = async (scope, projects) => {
    // Another proxy of the same binding may have seen a live executor since
    // this worker took its lease. Only use that receiver-owned registration.
    const threadId = await readNativeCaller(scope);
    if (!threadId || threadId === callerThreadId) return null;
    await verifyLocalCaller(threadId, { includeTurns: false });
    return readDirectory(threadId, projects);
  };

  const client = {
    get callerThreadId() { return callerThreadId; },
    get needsCallerRefresh() { return !callerVerified; },
    desktopKey: crypto.createHash("sha256").update(pipePath).digest("hex"),
    beforeTick() { threadListings = { archivedPages: new Map(), unarchivedIds: null }; },
    async ensureTools(names, scope) {
      const binding = scope && JSON.stringify(scope);
      if (callerScope !== binding) {
        // An inherited environment can outlive the window that launched it.
        // Only a current executor envelope is live evidence on a cold start.
        callerVerified = Boolean(metadataContext.threadId);
        retryAfter.clear();
        callerScope = binding;
      }
      const available = await list();
      assertCurrentConnection(available);
      if (!Array.isArray(names) || names.some((name) => !ALLOWED.has(name) || !available.tools.has(name)))
        throw new Error("native_tool_unavailable");
      if (!callerVerified) {
        // Runtime calls ensureTools before acquiring its worker lease. A window
        // that is still starting can retry on the existing tick without owning
        // delivery or needing a new model tool call.
        const registered = scope ? await readNativeCallers(scope) : [registeredCallerThreadId];
        const candidates = new Set([liveCaller, ...registered].filter(Boolean));
        for (const [id, at] of retryAfter) if (at <= now()) retryAfter.delete(id);
        let failure;
        const verify = async id => {
          if (retryAfter.has(id)) return false;
          callerThreadId = id;
          try {
            await verifyLocalCaller(id, { includeTurns: false });
            assertCurrentConnection(available);
            callerVerified = true;
            retryAfter.clear();
            return true;
          } catch (error) {
            callerThreadId = null;
            assertCurrentConnection(available);
            if (error.message === "native_tool_error") retryAfter.set(id, now() + 30_000);
            failure = error;
            return false;
          }
        };
        for (const id of candidates) if (await verify(id)) return true;
        // An older install may only have one (now closed) executor saved.
        // A reply proves its source via a scoped local send record. Never
        // promote a remote target, a title or a random history row to caller.
        if (scope && pendingOrigins) {
          const checked = new Set(candidates);
          for await (const item of pendingOrigins(scope)) {
            if (!item.wakeEligible || !item.replyToClientMessageId || item.targetConversationId) continue;
            const origin = await readNativeReplyRoute(scope, item);
            if (!origin || checked.has(origin.threadId)) continue;
            if (await verify(origin.threadId)) return true;
            checked.add(origin.threadId);
          }
        }
        if (!failure) return false;
        throw failure;
      }
      return true;
    },
    async call(tool, args, context) {
      let dispatched = false;
      try {
        if (!callerThreadId || (!callerVerified && tool !== "read_thread")) throw new Error("native_caller_unavailable");
        if (!ALLOWED.has(tool)) throw new Error("native_tool_disallowed");
        const available = await list();
        assertCurrentConnection(available);
        const method = available.tools.get(tool);
        if (!method) throw new Error("native_tool_unavailable");
        if (tool === "list_archived_threads" && method.name === "list_threads")
          args = { ...args, mode: "history", archived: true };
        const dispatch = tool === "create_thread" || tool === "send_message_to_thread";
        // Discovery/reconnect may outlive receiver stop or an account change.
        // Recheck after that wait; no native request has been written yet.
        if (dispatch && context?.stillCurrent && !await context.stillCurrent()) throw new Error("native_scope_changed");
        const result = await request("tools/call", {
          arguments: args, callId: `mcp-call-${crypto.randomUUID()}`, namespace: method.namespace,
          callerSource: "codex", threadId: callerThreadId, tool: method.name,
        }, available, () => {
          // Synchronous fence adjacent to write(), including stop while an
          // asynchronous scope check or argument serialization was pending.
          if (dispatch && context?.isStopped?.()) throw new Error("native_scope_changed");
          dispatched = true;
        });
        if (result?.success !== true || !Array.isArray(result.contentItems)) {
          // Only the host's exact not-found response is a deletion proof. A
          // timeout, unavailable host or unreadable result must keep the mapping.
          const message = result?.contentItems?.filter((item) => item.type === "inputText").map((item) => item.text).join("\n");
          if (tool === "read_thread" && args?.hostId === "local" && typeof args.threadId === "string" && localThreadMissing(message, args.threadId))
            throw new Error("native_thread_deleted");
          throw new Error("native_tool_result_unknown");
        }
        const text = result.contentItems.filter((item) => item.type === "inputText").map((item) => item.text).join("\n");
        try {
          const data = JSON.parse(text);
          return data && typeof data === "object" && !Array.isArray(data)
            ? { ...data, _nativeToolSuccess: true } : { value: data, _nativeToolSuccess: true };
        } catch { return { text, _nativeToolSuccess: true }; }
      } catch (error) {
        if (error.message === "native_tool_error" && callerVerified) callerVerified = false;
        // Discovery/connection failures cannot have executed this tool. Once
        // write() starts, even a synchronous error may be an unknown result.
        if (dispatched) throw error;
        // Socket failure objects can be shared by several pending requests.
        // The delivery classification belongs only to this invocation.
        const failure = new Error(error?.message || "native_call_failed", { cause: error });
        if (error?.code) failure.code = error.code;
        failure.nativeDispatchStarted = false;
        throw failure;
      }
    },
    async findCreatedThread(prompt, sourceThreadId = callerThreadId) {
      const escape = text => text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
      const expected = `<codex_delegation>\n  <source_thread_id>${escape(sourceThreadId)}</source_thread_id>\n  <input>${escape(prompt)}</input>\n</codex_delegation>`;
      if (expected.length > 20_000) return null; // Host output projection ceiling.
      const listed = await client.call("list_threads", { limit: 50 });
      if (!Array.isArray(listed?.pinnedThreads) || !Array.isArray(listed?.threads))
        throw new Error("native_thread_lifecycle_unknown");
      const candidates = new Map([...listed.pinnedThreads, ...listed.threads]
        .filter(thread => thread.kind === "codex" && thread.hostId === "local"
          && typeof thread.title === "string" && /^HelloLynk[\s·•:：-]*独立会话$/u.test(thread.title) && typeof thread.id === "string")
        .map(thread => [thread.id, thread]));
      const matches = [];
      for (const threadId of candidates.keys()) {
        let read;
        try { read = await client.call("read_thread", { threadId, hostId: "local", turnLimit: 10,
          includeOutputs: true, maxOutputCharsPerItem: expected.length }); }
        catch (error) {
          if (error?.message === "native_thread_deleted") continue;
          throw error; // Do not repeat an unavailable transport for every candidate.
        }
        // New unknown creates normally have one turn. Do not walk an old
        // conversation to find a match: a partial page cannot prove its origin.
        if (read?.thread?.id !== threadId || read.thread.kind !== "codex" || read.thread.hostId !== "local"
          || read.page?.order !== "newest_first" || read.page.hasMore !== false || !Array.isArray(read.turns)) continue;
        const first = read.turns.at(-1)?.items?.[0];
        const userMatch = first?.type === "userMessage" && first.content?.length === 1
          && first.content[0].type === "text" && first.content[0].text === expected;
        const toolMatch = first?.type === "functionCallOutput" && first.name === "create_thread"
          && first.namespace === "codex_app" && first.output?.truncated === false && first.output.text === expected;
        if (userMatch || toolMatch) matches.push(threadId);
      }
      return matches.length === 1 ? { threadId: matches[0] } : null;
    },
    async listConversations(query = {}, scope) {
      let projects = [];
      if (!query.exactTitle) {
        try { const value = await client.call("list_projects", {}); projects = value.projects || []; } catch {}
      }
      let directory;
      try { directory = await readDirectory(callerThreadId, projects); }
      catch (error) {
        if (scope && error.message === "codex_native_directory_owner_unavailable")
          directory = await readRegisteredDirectory(scope, projects).catch(() => null);
      }
      if (!directory) {
        const value = await client.call("list_threads", { limit: 50 });
        directory = { coverage: "partial", exactTargetSupported: true,
          conversations: [...(value.pinnedThreads || []), ...(value.threads || [])]
            .filter(row => row.kind === "codex" && row.hostId === "local").map(row => ({
              targetConversationId: row.id, title: row.name || row.id, project: row.project?.name || row.projectName || "",
              state: row.status?.type || row.status || "notLoaded" })) };
      }
      if (query.targetConversationId) {
        const state = await client.inspectThread(query.targetConversationId);
        const row = directory.conversations.find(row => row.targetConversationId === query.targetConversationId);
        const lifecycle = ["archived", "deleted"].includes(state.state) ? state.state : state.thread?.status?.type || state.thread?.status || "unavailable";
        if (row) row.state = lifecycle;
        else directory.conversations.push({ targetConversationId: query.targetConversationId,
          title: state.thread?.name || query.targetConversationId, project: "", state: lifecycle });
      }
      return directory;
    },
    async inspectThread(threadId) {
      // Both listings are local Codex metadata. read_thread can fall through
      // to ChatGPT history when the exact ID has no local match.
      const connection = await list();
      const listings = threadListings;
      if (await findLocalHistoryThread(threadId, { archived: true, connection, listings })) return { state: "archived" };
      assertCurrentConnection(connection);
      // Share a completed membership check for misses within this tick. For
      // a thread that exists, read its live status again before routing.
      if (!listings?.unarchivedIds || listings.unarchivedIds.has(threadId)) {
        const thread = await findLocalHistoryThread(threadId, { archived: false, connection, listings });
        if (thread) return { state: "present", thread };
      }
      // The app omits some local exec sessions from its history list. Check the
      // exact local index row before asking the app for their live metadata.
      const indexed = await readIndexedThread({ home: env.CODEX_HOME, threadId });
      assertCurrentConnection(connection);
      if (indexed === null) return { state: "deleted" };
      if (indexed?.archived) return { state: "archived" };
      try {
        const current = await client.call("read_thread", { threadId, hostId: "local", includeTurns: false, includeOutputs: false });
        assertCurrentConnection(connection);
        if (current?.thread?.id !== threadId || current.thread.kind !== "codex" || current.thread.hostId !== "local")
          throw new Error("native_thread_lifecycle_unknown");
        return { state: "present", thread: current.thread };
      } catch (error) {
        if (error.message === "native_thread_deleted") return { state: "deleted" };
        throw error;
      }
    },
    close() {
      if (closed) return;
      closed = true;
      rejectConnecting?.(new Error("native_client_closed"));
      connectingSocket?.destroy();
      const current = socket;
      socket = null;
      threadListings = null;
      current?.destroy();
      for (const item of pending.values()) item.reject(new Error("native_client_closed"));
      pending.clear();
    },
  };
  return Object.freeze(client);
}

// Our origins and carriers are local threads. Codex asks the preferred local
// host first and lists it as failed only when that lookup itself failed, so a
// failed cloud host beside a local not-found still proves the thread is gone.
function localThreadMissing(message, threadId) {
  if (typeof message !== "string") return false;
  const notFound = `No Codex thread found for threadId: ${threadId}`;
  if (message === notFound) return true;
  const hosts = (prefix) => {
    if (!message.startsWith(prefix)) return null;
    const entries = message.slice(prefix.length).split(", ");
    // Unexpected punctuation/whitespace is not the host's known error format.
    return entries.every((entry) => entry.length > 0 && !/[^a-z0-9_.:-]/.test(entry)) ? entries : null;
  };
  const unmatched = hosts(`${notFound}. Hosts without a readable match: `);
  if (unmatched) return unmatched.includes("local");
  const failed = hosts(`Could not determine whether Codex thread ${threadId} exists. Unavailable or failed hosts: `);
  return failed != null && !failed.includes("local");
}

// Only call this with params._meta from an executor-owned MCP tools/call
// request. Tool arguments and external message bodies are never sources of
// caller identity. These fields match the installed Codex app-tools bridge.
export function readCodexExecutorThreadId(metadata) {
  return inspectCodexExecutorMetadata(metadata).threadId;
}

export function inspectCodexExecutorMetadata(metadata) {
  if (!metadata || typeof metadata !== "object" || Array.isArray(metadata)) return { threadId: null, conflict: false };
  const ids = new Set();
  const add = (value) => { if (typeof value === "string" && value.trim()) ids.add(value.trim()); };
  for (const key of ["openai/threadId", "openai/thread_id", "codexThreadId", "codex_thread_id", "threadId", "thread_id"]) {
    add(metadata[key]);
  }
  let turn = metadata["x-codex-turn-metadata"];
  if (typeof turn === "string") {
    try { turn = JSON.parse(turn); } catch { turn = null; }
  }
  if (turn && typeof turn === "object" && !Array.isArray(turn)) add(turn.thread_id);
  const nested = metadata.thread;
  if (nested && typeof nested === "object" && !Array.isArray(nested)) add(nested.id);
  return { threadId: ids.size === 1 ? [...ids][0] : null, conflict: ids.size > 1 };
}
