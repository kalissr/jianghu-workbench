# 浏览器 MCP — 统一走 chrome-devtools（永久）

> 本工作台的浏览器 MCP 是 **chrome-devtools**（`chrome-devtools-mcp`，见 `mcp.json`：全局默认 `--autoConnect` 接管你正在运行的 Chrome；多任务项目各自 `.mcp.json` 用 `--userDataDir` 起独立持久浏览器，并行不冲突）。
> **不要**再用 Playwright / `search_tool`·`use_tool` / 裸 CDP 脚本 / `npx playwright`——那是旧 Grok 环境写法，本工作台已从 playwright 切到 chrome-devtools。

## 什么时候用

需要真实浏览器交互时用 chrome-devtools 工具（导航 / 快照 / 点击 / 填表 / 截图 / 等待）：

- 打开 / 操作真实页面：点击、输入、滚动、提交表单、走多步流程
- JS 渲染页、登录态页面的内容提取
- 复现取证截图（见 `vuln-ops` §2.5：前端触发点 + 后端 Network 双截图）
- 代码改动后的 UI 验证

## 什么时候不用（省时间）

- 接口探测 / 枚举 / 重放：一律 **curl / WebFetch**，比浏览器快一个数量级（`vuln-ops` §2 提速铁律）。
- 纯静态公网 URL 抓取、本地文件 / git / 终端 / 代码分析：用内置工具。

## 抽登录态给 miner（会话桥 · 关键）

miner / verifier / recon 只有 curl / WebFetch，**没有**浏览器 MCP。你在 chrome-devtools 里登录的会话不会自动流到它们的 curl 里。目标要登录时，主控**必须**先把登录态抽出来落 `.jh/session.json`，再派子代理（完整流程见 `vuln-ops` §2.6）：

1. 登录后在业务页 `navigate_page` + 真实触发一个业务请求（点列表/详情），让 XHR 发出去。
2. `list_network_requests`（`resourceTypes:["xhr","fetch"]`）挑一条业务 API → `get_network_request` 读**请求头**，抄 `Cookie` / `Authorization` / 自定义鉴权头（`X-Token`/`X-Csrf-Token`/`X-Tenant-Id` 等）。**httpOnly Cookie 只能这样从请求头拿，`document.cookie` 读不到。**
3. `evaluate_script(() => ({ls:Object.assign({},localStorage), ss:Object.assign({},sessionStorage), cookie:document.cookie}))` 补 localStorage/sessionStorage 里的 JWT。
4. 写 `.jh/session.json`（`hosts`/`cookie`/`headers`/`identity`），派子代理时带上路径 + 「有会话必带」指令。掉线/401 回浏览器重登再抽。
5. **禁登出**：抽会话全程不碰 `/logout` `/signout` `/revoke`。

## 取证约定

每条 finding 的复现按 `vuln-ops` §2.5：在**真实应用页面**上从头走一遍并逐步截图，存 `.jh/evidence/<lead_id>/shots/NN-<动作>.png`；空白页贴 JSON 不算前端触发点。
