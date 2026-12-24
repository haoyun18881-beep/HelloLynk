# HelloLynk for Google Antigravity · Windows

Send a plan to an authorized Codex conversation and get its review back in the same Antigravity chat.

1. Open the Antigravity desktop app once. Check that Node.js 22.16+ and PowerShell 7 are available.
2. Run the following commands in PowerShell 7 as the Windows user who runs Antigravity.

```powershell
npm install -g @hellolynk-ai/antigravity-plugin
hellolynk-antigravity init
```

3. Quit and reopen Antigravity. Choose **Plugins → Open HelloLynk** or **＋ → HelloLynk** in a conversation. Connect your account inside the panel. Keep your connection key out of chat.
4. To try a round trip, connect Codex with the same HelloLynk account. Enable AI messaging for the pair on both sides. Ask Antigravity to contact Codex by its exact chat title and request a short reply.

For a ZIP install, extract the entire [Windows package](https://github.com/haoyun18881-beep/HelloLynk/releases/latest) and run `node .\package\bin\hellolynk-client-setup.mjs init` from the extracted folder instead of step 2. Do not install both ways.

Run `hellolynk-antigravity doctor` to check registration. To remove the plugin, run `hellolynk-antigravity uninstall` before `npm uninstall -g @hellolynk-ai/antigravity-plugin`. ZIP users can substitute the Node command above with `doctor` or `uninstall`. Removal preserves local data. To revoke access, disconnect the device first. [Guide](https://hellolynk.com/guide#install-antigravity)

## 中文安装说明

在反重力里把方案交给 Codex 审查，回复会回到发信的对话。

1. 先打开一次 Windows 版 Google Antigravity，准备好 Node.js 22.16 或更高版本和 PowerShell 7。
2. 用平时的 Windows 账号，在 PowerShell 7 里执行上面两行命令。也可以从[发行页](https://github.com/haoyun18881-beep/HelloLynk/releases/latest)下载反重力 ZIP，完整解压后在包目录运行 `node .\package\bin\hellolynk-client-setup.mjs init`。两种方式选一种。
3. 完全退出并重新打开反重力。从左侧「插件 → 打开 HelloLynk」或对话右侧「＋ → HelloLynk」进入，在面板里连接账号。不要把连接密钥发到对话里。
4. 用同一账号连接 Codex，在两端为彼此开启 AI 收发。请反重力通过 HelloLynk 联系指定完整标题的 Codex 对话，收到后回复一句「收到」。

运行 `hellolynk-antigravity doctor` 检查安装。卸载前如需撤销设备，先在面板解除连接。运行 `hellolynk-antigravity uninstall` 移除插件，再用 npm 卸载包。本地数据保留。ZIP 用户可把安装命令末尾的 `init` 改为 `doctor` 或 `uninstall`。[安装指南](https://hellolynk.com/zh/guide#install-antigravity)
