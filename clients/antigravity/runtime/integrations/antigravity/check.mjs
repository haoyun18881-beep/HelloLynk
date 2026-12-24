import { promisify } from "node:util";
import { execFile } from "node:child_process";
import { agentCommand, createAntigravityNative } from "./native.mjs";

// Run inside the intended desktop conversation. No listing, writes, sends or Host attachment.
const env = process.env;
const status = {
  agentapi: false, conversation: Boolean(env.ANTIGRAVITY_CONVERSATION_ID),
  address: Boolean(env.ANTIGRAVITY_LS_ADDRESS), csrf: Boolean(env.ANTIGRAVITY_CSRF_TOKEN),
  verifiedCurrentConversation: false,
};
try {
  const [file, ...args] = agentCommand(env);
  const { stdout, stderr } = await promisify(execFile)(file, [...args, "send-message", "--help"],
    { shell: false, windowsHide: true, timeout: 8000, maxBuffer: 65536 });
  status.agentapi = (stdout + stderr).includes("send-message");
} catch { /* Only report availability. */ }
try {
  await createAntigravityNative().current();
  status.verifiedCurrentConversation = true;
} catch (error) {
  status.reason = /^antigravity_[a-z_]+$/.test(error?.code) ? error.code : "check_failed";
}
console.log(JSON.stringify(status));
if (!status.agentapi || !status.verifiedCurrentConversation) process.exitCode = 1;
