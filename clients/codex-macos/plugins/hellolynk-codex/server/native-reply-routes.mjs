export { rememberNativeReplyRoute, readNativeReplyRoute } from "../runtime/core/hellolynk-native-reply-routes.mjs";
import { nativeReplyRouteLocation } from "../runtime/core/hellolynk-native-reply-routes.mjs";
import { withHelloLynkLocalMutationLock } from "../runtime/core/hellolynk-local-messaging.mjs";
import fs from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";

const validCaller = value => typeof value === "string" && /^[A-Za-z0-9][A-Za-z0-9_.:-]{2,240}$/.test(value);

// This is the executor's previously observed source, not a delivery destination.
// Keep it beside the existing routes, scoped to the same HelloLynk identity.
export async function rememberNativeCaller(scope, threadId) {
  if (!validCaller(threadId)) throw new Error("native_caller_invalid");
  const { directory } = nativeReplyRouteLocation(scope);
  await fs.mkdir(directory, { recursive: true });
  const file = path.join(directory, "caller.json");
  await withHelloLynkLocalMutationLock(file, async () => {
    // A desktop can close while another is still running. Keep a bounded
    // choice of real executor contexts, never titles, previews or pipe names.
    const current = await readNativeCallers(scope);
    if (current[0] === threadId) return;
    const recent = current.filter(id => id !== threadId).slice(0, 3);
    const temporary = `${file}.${process.pid}.${crypto.randomUUID()}.tmp`;
    try {
      await fs.writeFile(temporary, JSON.stringify({ threadId, recent }), { flag: "wx" });
      await fs.rename(temporary, file);
    } finally { await fs.unlink(temporary).catch(() => {}); }
  });
}

export async function readNativeCaller(scope) {
  return (await readNativeCallers(scope))[0] ?? null;
}

export async function readNativeCallers(scope) {
  const { directory } = nativeReplyRouteLocation(scope);
  try {
    const record = JSON.parse(await fs.readFile(path.join(directory, "caller.json"), "utf8"));
    return [...new Set([record?.threadId, ...(Array.isArray(record?.recent) ? record.recent.slice(0, 3) : [])].filter(validCaller))];
  } catch (error) {
    if (error.code === "ENOENT" || error instanceof SyntaxError) return [];
    throw error;
  }
}
