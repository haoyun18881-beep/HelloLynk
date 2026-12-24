import { invokeAntigravityTool } from "./host.mjs";

// Only a tool name goes on the command line. Message text is JSON on stdin.
try {
  let body = "";
  process.stdin.setEncoding("utf8");
  for await (const part of process.stdin) {
    body += part;
    if (body.length > 65536) throw new Error("invalid_params");
  }
  const result = await invokeAntigravityTool(process.argv[2], JSON.parse(body.replace(/^\uFEFF/, "") || "{}"));
  console.log(JSON.stringify(result.structuredContent ?? result.content));
  if (result.isError) process.exitCode = 1;
} catch (error) {
  const code = /^(?:antigravity|neutral|host|workbench)_[a-z0-9_]+$/.test(error?.code)
    ? error.code : "hellolynk_call_failed";
  console.log(JSON.stringify({ ok: false, code }));
  process.exitCode = 1;
}
