# 江湖工作台（jianghu-workbench）0.1.0

白帽江湖工作台 Windows 便携版（Electron + Bun 引擎 + 内置工具链），面向授权安全研究 / SRC 挖洞 / 白盒审计的一体化桌面工作台。


半成品有bug,无法使用叫AI修复
<img width="2529" height="1101" alt="image" src="https://github.com/user-attachments/assets/cdcf9851-70c9-4ff5-9413-7550d442efd1" />

第一次使用会引擎端口占用，自己修复即可
使用方法： 浏览器我已经登陆了一个url 现在开始挖掘漏洞 ai应用首先使用ai-docker挖掘，严格按照漏洞范围测试
## 目录结构

```
.
├── 江湖工作台.exe            # Windows 主程序（Electron 壳）
├── resources/
│   ├── app.asar              # Electron 前端 + main/preload 打包
│   ├── app.asar.unpacked/    # 独立终端服务源码
│   ├── electron/             # terminal-server.ts
│   ├── claude/               # 内置引擎（TypeScript/Bun 服务端、CLI、skills）
│   ├── bin/bun.exe           # 随包 Bun 运行时
│   ├── git-bash/             # 随包 Git Bash
│   ├── agents/               # 子代理提示词（recon / web-miner / api-miner / vuln-verifier）
│   ├── skills/               # 内置技能（vuln-ops / src-knowledge / ai-docker / jianghu-demo）
│   ├── mcp-servers/fofa_MCP/ # FOFA 测绘 MCP
│   ├── scripts/              # consolidate.mjs（漏洞交付归档）
│   ├── CLAUDE.md             # 常驻作战宪法
│   └── mcp.json              # MCP 模板
├── LICENSE.electron.txt
├── LICENSES.chromium.html
├── chrome_*.pak / *.dll / *.bin / *.dat   # Chromium/Electron 运行时
├── _large-files/             # 超过 GitHub 100MB 限制的两个文件按 40MB 分片
│   ├── jianghu-workbench.exe.001 … .005
│   ├── app.asar.001 … .004
│   └── SHA256SUMS.txt
└── scripts/restore-large-files.ps1        # 一键还原原始文件
```

## 大文件说明

GitHub 单文件上限 100MB，因此两个超过上限的原始文件以 40MB 分片放在 `_large-files/`：

| 文件 | 原始大小 | 分片 |
|------|---------|------|
| `江湖工作台.exe` | 201,233,408 字节 | `jianghu-workbench.exe.001`–`.005` |
| `resources/app.asar` | 144,506,453 字节 | `app.asar.001`–`.004` |

还原（PowerShell，仓库根目录执行）：

```powershell
powershell -ExecutionPolicy Bypass -File scripts/restore-large-files.ps1
```

还原后会校验 SHA-256（见 `_large-files/SHA256SUMS.txt`）：

- `江湖工作台.exe`：`51d67fc37e2b0e9991b2629371383ead89fe4d5f65af7d88aa5eaca9f043d65d`
- `resources/app.asar`：`3352e24e296fd3230caf0ffde7e46daec26a668720d09193c52058787dcd8407`

还原后直接运行 `江湖工作台.exe`。

## 运行要求

- Windows 10/11 x64
- 其余依赖均已随包：`resources/bin/bun.exe`、`resources/git-bash/`、`resources/claude/node_modules/`
- 使用需自行配置模型 Provider（客户端设置页）与 FOFA Key（设置 → FOFA 空间测绘，或 `resources/mcp-servers/fofa_MCP/.env`）

## 安全提示

- 本仓库为安全研究工具与打包产物，请仅用于已获授权的目标。
- `.env` 中 FOFA Key 等敏感信息请勿提交，仓库内 `.env` 为空模板。
- `resources/claude/` 为内置引擎源码/构建产物，来源与授权请以原项目许可为准；Electron / Chromium 相关许可见 `LICENSE.electron.txt` 与 `LICENSES.chromium.html`。
