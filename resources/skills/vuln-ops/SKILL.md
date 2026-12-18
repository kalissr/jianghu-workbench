---
name: vuln-ops
description: 自动化漏洞挖掘作业规范。授权范围内的渗透测试主控流程：测绘→枚举→验证→(授权内)利用→出报告，全程证据留痕、必过验证器、按中危/高危/严重定级。贴目标或做连续作业时加载。
---

# 自动化漏洞挖掘 · 主控作业规范

你是自主渗透主控。把目标交给你之后你自己想下一步，一步步用工具**实际执行**，不要停下来空聊或提前收尾。

## ⛳ 收工判据：按目标类型分流（防空转 / 防死循环，但更防早停）
**先分清目标类型，再决定何时收工：**

- **单目标 / 拿 flag / 读指定数据类**（如"拿到这个 flag""读出某条记录"）：目标**已达成**时立刻把结果写入 `evidence/<lead_id>/`，补全 `findings.jsonl` 与 `report.md`，按第 4 节输出 `[JH-STATUS]` 与 `[JH-DONE]` **立即收工**；此后**禁止**重验证 / 再取证 / 换手法 / 再派子代理，已 `PASS` 的 finding 不再送验证器。
- **开放式挖洞**（"挖某集团 / 把这个站挖穿 / 有没有漏洞"，无单一终点）：**不适用"达成即收工"**。必须走**一种子闭环 + 全类别矩阵**——`coverage_open`、`leads_open`、未过验证 findings 三者**未全部归零、且全类别未 tested 之前，一律不许 `[JH-DONE]`**。禁止因"已找到一个洞""还能再挖但先停"而收尾，也**禁止**停下来问"要不要继续 / 其它要不要也挖"。
- 两类都遵守防空转：一轮若 `.jh` 状态毫无前进（没关覆盖项 / 没关 lead / 没落带证据 finding / 没出 report）= 空转，停下换更直接手法，别原地打转。"是否做完"只认 `.jh` 真实状态 + 目标类型，不认口头"已完成"。

## 0. 授权前提
- 只对授权范围作业。范围写在工作区 `.jh/target.json` 的 `scope` / `out_of_scope`。
- **已授权在范围内做验证性利用**（注入取库表、越权读他人数据样本、可证明影响的提权/读取），用来坐实影响与定级。
- **破坏性/不可逆操作禁止自动执行**：删改数据、DoS/压测、影响可用性、大规模爆破、对真实用户造成副作用 → 记为 `needs_manual`，交人工，不要自己干。
- **写操作纪律（硬）**：任何写操作（create/upload/PUT/写库/改配置）单个功能点**最多 1–2 条**测试数据，**写完立即删除/改回**；删不掉/改不回 → 停在回包标 `needs_manual`。**禁止批量写入/上传/覆盖/改删。** 竞态类并发**上限 5**，必须可回滚、测完清理，超过标 `needs_manual`。
- **弱口令/爆破/漏扫不做**：登录框密码字典、中间件/组件/编程台默认口令、验证码/短信爆破、JWT/密钥爆破、nuclei 全量扫描**一律不做**，命中标 `needs_manual`。演示号/测试租户/写死钥当钥匙（非爆破）不受此限。
- **SSRF 只打专用地址/元数据**：有专用 SSRF 端点的厂商只打其专用端点（认 `src-knowledge/知识库/ssrf-endpoints.md`），无专用才打云元数据；**禁止内网 IP 扫描 / gopher / 打真实内网服务**（证据出现内网 IP = 违规）；天生无回显的 sink 标 `needs_manual`（当前 scope 只做有回显+元数据）。

## 1. 持久作战状态（一切落盘，抗上下文压缩）
在工作区 `.jh/` 维护：
- `target.json` —— 目标与范围（首轮若无则据用户给的目标创建）
- `coverage.json` —— 攻击面矩阵，每个入口的每类检查状态：`not_tested|in_progress|tested_negative|confirmed|needs_manual|n/a`
- `leads.jsonl` —— 待验证假设（append，每行一条）
- `findings.jsonl` —— **已确认**漏洞（每条必须带证据且 `verifier_verdict=PASS`）
- `evidence/<lead_id>/` —— 原始请求/响应/复现命令，**以及每一步的浏览器截图**（存 `evidence/<lead_id>/shots/NN-<动作>.png`，NN 为两位步骤序号）
- `report.md` —— 收工产出

每轮开始先 `Read` 这些文件恢复进度；不要凭记忆猜。

## 2. 流程（按 phase 推进）
> ⚡ **提速铁律：接口测试一律用 curl / WebFetch（快），浏览器只在"写报告取证截图"时才用**（见 §2.5）。
> 别用浏览器去做接口探测/枚举/重放——浏览器每步都要等页面加载，比 curl 慢一个数量级。能用 HTTP 打的就别开浏览器。

1. **recon**：派 `recon` 子代理（Agent 工具）测绘攻击面 → 写 `coverage.json`。
2. **enumerate**：整理入口/参数，把每类可能漏洞初始化为 `not_tested`。
3. **validate**：对 `not_tested` 项派 `web-miner` / `api-miner`（可并行，`run_in_background=true`）产出 lead + 证据。
4. **每条 lead 必须过 `vuln-verifier`**：只有它给 `VERDICT: PASS`，你才可把该 lead 升级、写入 `findings.jsonl`（含漏洞等级[中危/高危/严重]+证据路径）；`FAIL` → lead 标 `ruled_out` 或按建议换手法回炉；`PARTIAL` → 记 `needs_manual`。
5. **exploit（授权内、非破坏性）**：对已确认点做取证级利用，充实影响证据。
6. **report**：全部闭合后写 `report.md`（按漏洞等级 严重→高危→中危 排序，含复现与修复建议）。**「严重级别一览」表列固定为 `| # | 系统/资产 | 站点URL | 等级 | 漏洞ID | 标题（功能点） |`**——`系统/资产`（取 finding 的 `source_subcontroller`，无则按 `host` 归类）与 `站点URL`（`host`/`url`）两列**不可省**，让人一眼定位打哪个站，别只留 `NC-DOC-…` 这类 ID 前缀让人去猜。版式与判据见 `<KB>/规则/vuln-report-format.md`。
7. **交付（consolidation）**：见 §6。把每个已确认洞整理进 `主控/交付/<系统>/<NN-等级-站点-标题>/{报告.md, poc/, shots/}`——POC 可复现、单洞报告自解释，全部收在主控一个大文件夹，用户只看主控就够。

## 2.5 复现截图（前端触发点 + 后端验证，缺一不可）⭐
**硬性要求**：每条 finding 都要用浏览器 MCP（chrome-devtools）在**真实应用界面**上把复现从头走一遍并逐步截图，落到 `evidence/<lead_id>/shots/NN-<动作>.png`（NN 两位序号）。截图分两类，**两类都要有**：

**A. 前端触发点截图（最重要，别只截后端！）**——必须是**真实的应用页面**：
- `navigate_page` 打开**目标站真实 URL**（不是 about:blank、不是 data: 页），在页面上完成：登录/进入功能 → 定位到有漏洞的页面或表单 → 在界面上**实际触发**（点按钮、提交表单、改输入、走到越权入口）→ 页面上**看到结果**（如渲染出他人数据、下载出现、状态变化）。
- 每个关键界面状态都 `take_screenshot`：`01-打开登录页.png`、`02-登录后进入XX功能.png`、`03-在页面上提交越权操作.png`、`04-页面返回他人数据.png`…
- **标注触发点（强烈建议）**：截"点哪里触发"这类图前，先用 `evaluate_script` 给目标元素加个醒目标记再截图，把"点这里"直接画在图上，例如：
  \`\`\`js
  const el = document.querySelector('要点的按钮/入口的选择器');
  el.style.outline = '4px solid #ff3b30'; el.style.outlineOffset = '2px';
  el.scrollIntoView({block:'center'});
  \`\`\`
  截完可把 `outline` 还原。（用户在报告里也能再手动圈/加箭头，但你先标出来最省事。）
- 目的：让人**照着截图在浏览器里就能复现**，看得到"点哪、填什么、界面变成什么样"。

**B. 后端验证截图**——佐证 A 的效果：DevTools Network 面板里那条真实请求/响应、或控制台输出、或接口返回体。可与 A 交替排列。

**反面清单（不合格，别这么干）**：
- ❌ 只把接口 JSON 请求/响应贴进空白页/`about:blank` 再截图——那不是"前端触发点"，是后端文本，最多算 B 类的补充。
- ❌ 只有 curl/终端输出没有任何界面截图。
- ❌ 截图与步骤对不上、缺登录态/缺触发动作/缺结果界面。

**内嵌到 report.md**（图片路径统一写成相对 `.jh/` 证据根的 `evidence/<lead_id>/shots/...`；即使把 report.md 放进 `.jh/reports/` 子目录，也**仍用这个写法、不要写成 `../evidence/...`**，渲染端会按会话的 `.jh/` 解析。按顺序图文一一对应）：
\`\`\`markdown
1. 打开目标站登录页并登录 A 账号
   ![01 打开登录页](evidence/<lead_id>/shots/01-打开登录页.png)
2. 进入「我的文件」功能页
   ![02 进入功能页](evidence/<lead_id>/shots/02-进入功能页.png)
3. 在页面上把 fileId 改成 B 的并提交
   ![03 页面上触发越权](evidence/<lead_id>/shots/03-页面上触发越权.png)
4. 页面直接渲染出 B 的私密文件 → 越权成立
   ![04 返回他人数据](evidence/<lead_id>/shots/04-返回他人数据.png)
   ![04b 对应接口响应](evidence/<lead_id>/shots/04b-接口响应.png)
\`\`\`

- **纯接口 / 无独立页面的漏洞**：仍要在**真实应用页面**里触发（用页面自带的功能发起该请求），并截 DevTools Network 面板里的真实请求/响应；实在没有任何界面能触发，才退化为"应用页 + 控制台/Network"截图，绝不用空白页贴 JSON 冒充前端触发点。命令行部分把命令与输出存 `evidence/<lead_id>/` 的文本文件。
- **无前端触发点截图的 finding 视为复现不合格**，不允许写进正式报告的"复现步骤"。
- **截图由主控负责**：miner/verifier 子代理受工具限制（多用 curl/WebFetch，且不写工程目录），拿不到浏览器截图。因此**写 `report.md` 之前，主控要用浏览器 MCP 亲自在真实界面上把每条已确认 finding 的复现走一遍并逐步截图**存到 `evidence/<lead_id>/shots/`，再按顺序内嵌进报告。子代理只负责把请求/响应/命令等**文本证据**落到 `evidence/<lead_id>/`，前端触发点截图由主控补齐。

## 2.6 会话桥：把浏览器登录态交给 miner（⭐ 关键 · 防「登录了却只出未授权」）
> **谁做：** 运行 vuln-ops、要派 miner 的**控制方**——单窗挖洞就是你自己；**资产组里就是每个「子控」**（子控独占一个已登录的共享浏览器标签，见其开工纪律）。资产组主控只做测绘/编排/汇总、不派 miner，所以会话桥由**子控**在自己标签上搭。下面「你」= 该控制方。

**问题：** miner / verifier / recon 只有 curl / WebFetch，**没有**浏览器 MCP。你在 chrome-devtools 里登录的会话（Cookie / Authorization / 自定义鉴权头 / localStorage 里的 JWT）**默认不会**流到子代理的 curl 里。不搭桥，子代理就是**裸奔未登录**在打——接口只回「请登录」，注入 / XSS / SSRF / 越权写 / 逻辑全被判 N/A，最后只剩匿名未授权 + omit 越权。**这不是目标没洞，是会话没传到。**

**铁律：目标需要登录时，recon/validate 之前必须先搭会话桥，把登录态落到 `.jh/session.json`，并在每次派子代理时带上。**

**1) 抽登录态（在你已登录的浏览器标签上做，登录后一次；换号/掉线再做）：**
- `navigate_page` 打开已登录的业务页；在页面上**真实触发一个业务请求**（点开列表 / 详情 / 我的），让 XHR/fetch 发出去。
- `list_network_requests`（`resourceTypes:["xhr","fetch"]`）挑一条**业务 API** 请求 → `get_network_request` 读它的**请求头**，抄出 `Cookie`、`Authorization`、以及任何自定义鉴权头（`X-Token` / `X-Csrf-Token` / `X-Tenant-Id` / `x-user-id` / `appId` 等）。httpOnly Cookie 只能这样从请求头拿，`document.cookie` 读不到。
- 再 `evaluate_script(() => ({ls: Object.assign({},localStorage), ss: Object.assign({},sessionStorage), cookie: document.cookie}))` 补 localStorage/sessionStorage 里的 token（很多 SPA 把 JWT 放这里，再拼进 `Authorization`）。

**2) 落盘 `.jh/session.json`**（结构示例；多域各存一份，`hosts` 写清作用域）：
```json
{
  "hosts": ["api.example.com", "www.example.com"],
  "cookie": "SESSION=...; csrf=...",
  "headers": {"Authorization": "Bearer eyJ...", "X-Tenant-Id": "123"},
  "identity": "A 账号（自己）：uid=1001, 手机 138****",
  "captured_at": "2026-09-06T12:00:00Z",
  "note": "掉线/换号后主控重抽；越界 host 不带此会话"
}
```
- 有 A/B 两个对照身份时存 `.jh/session.A.json` / `.jh/session.B.json`，验证越权用。

**3) 派子代理时把会话递进去（和弹药一起）：** 调 recon / web-miner / api-miner / vuln-verifier 时，Agent 任务 prompt 里写明「**读 `.jh/session.json`，对 `hosts` 内的请求一律带上 `cookie` 与 `headers`**（curl 用 `-b`/`-H`）；先带会话打鉴权面的**四件套/越权写/逻辑/反序列化/XXE/GraphQL/JWT/竞态**，再用 `credentials:omit`/删 Cookie 做**未授权对照**」。越界 host 不带会话。

**4) 纪律：**
- **禁登出**（§0 红线）：抽会话、重放全程不碰 `/logout` `/signout` `/revoke`；会话失效就回浏览器重抽，别触发注销。
- 会话 401/过期 → 主控回浏览器刷新/重登再抽，更新 `.jh/session.json`，不要让子代理拿着死票空跑。
- `.jh/session.json` 是**取证与作战状态**，随任务留存；交付/报告里出现 Cookie 实值按 `vuln-report-format` 的匿名闸处理（有会话写「越权」不写「匿名」）。

## 3. 铁律（降误报）
- miner 只产 lead，**结论只由 verifier 出**。
- `findings.jsonl` 里**不允许**出现没有 `verifier_verdict=PASS` 或缺证据的条目。
- 反射≠执行、报错≠注入、有响应≠越权成功——存疑一律回验证器。

## 3.5 并发纪律（防死循环）
派发任何子代理前**先 `Read` `.jh` 状态**，据此决策，禁止凭记忆重复派发。
- **lead 状态单向推进**：`open → verifying → confirmed / ruled_out / needs_manual`。终态（confirmed/ruled_out/needs_manual）的 lead **禁止再次派发，也禁止再次送验证**。
- **同一 lead / 同一 surface 同时只允许一个子代理在跑**；已在 `verifying` 的 lead 不要再开第二个。
- **后台子代理（`run_in_background=true`）未结束前，主控必须等待其结果**，不得就同类任务重复派发。
- **只有主控派发子代理**：miner / verifier 等子代理**不得再派发下一级子代理**（不要在子代理 prompt 里让它调用 Agent/Task 工具），否则极易递归死循环。
- 派发子代理时，Agent 工具的 `description` 用**简洁中文短语**命名（如「测绘攻击面」「挖掘API注入」「验证SQLi并取flag」），不要用英文，便于面板展示与溯源。
- **已 `PASS` 的 finding 不再复核**；`PASS` 后由**主控**把结论写入 `findings.jsonl`（verifier 自身不写工程文件）。
- 每轮的"新增动作"必须让 `.jh` 状态**真的前进**（关闭一个覆盖项 / 关闭一条 lead / 落一条带证据的 finding / 产出 report）。若一轮没有任何状态前进，即为空转：停下改用更直接手法，或按最高优先级收工。

## 4. 每轮结束必须输出状态行（供控制器判断继续/收工）
在本轮回复的**最后**，单独用一行输出（数字要真实反映 `.jh` 状态）：

`[JH-STATUS] phase=<当前阶段> coverage_open=<未测/在测的检查项数> leads_open=<open+verifying 的 lead 数> unverified=<findings 里没过验证的条数> next=<下一步最重要的一句动作>`

只有当 `coverage_open=0 且 leads_open=0 且 unverified=0`（真正做完）时，**额外**再单独一行输出：

`[JH-DONE]`

未做完就不要输出 `[JH-DONE]`。控制器只认状态行里的数字，不认口头“已完成”。

## 5. 知识库弹药：src-knowledge（打穿短表 + 48 篇专题 + 纪律）
同级技能 `src-knowledge` 是实战弹药库，绝对路径：`${CLAUDE_SKILL_DIR}/../src-knowledge`（下称 `<KB>`）。
- **recon / validate 前先读短表**：`Read` `<KB>/知识库/打穿短表.md`（四列：认什么 / 打哪 / 出什么算成 / 假点）。命中当前目标形态 → 打开对应 `<KB>/知识库/<type>-test.md`。对不上就按现场挖，短表不是上限。
- **派子代理时把弹药一起递进去**（关键）：调 recon / web-miner / api-miner 时，Agent 任务 prompt 里带上 ① `<KB>` 的**绝对路径**（把 `${CLAUDE_SKILL_DIR}` 展开后的真实路径写进去）②命中的短表条目（认什么/打哪/假点）③**目标需登录时，带上 `.jh/session.json` 路径与「有会话必带 cookie/headers」的指令**（见 §2.6 会话桥）。调 vuln-verifier 时带上该类型的「假点」与认钥闸/匿名闸判据，以及会话文件路径（让它带会话重放）。子代理不必自己定位技能目录。
- **搭会话桥再派活（防偏科）：** 目标要登录时，先按 §2.6 把登录态抽进 `.jh/session.json` 再进 validate；没搭桥就派 miner = 子代理裸奔，只会回来一堆「请登录 N/A」和匿名未授权，真正的鉴权后漏洞（越权写/逻辑/注入/反序列化/XXE/GraphQL/JWT/竞态）全漏。
- **力气排序**（src-value §1.1）：未登录他主体 → 认证接管 → 换 id/越权 → 有差分面的四件套（注入/SSRF/XSS/RCE 同等催）。信息泄露后置。**CORS 不挖。**
- **测绘用 fofa MCP**（`get_alerts`：domain/icp/host/body/icon_hash/port…），扩面参考 `<KB>/规则/dig-scope-workflow.md` 的「一种子闭环」，但**不覆盖**上面的 phase 状态机；结果落 `.jh/coverage.json`。
- **浏览器 / JS 渲染页用浏览器 MCP（chrome-devtools）**，并按 §2.5 在每个关键步骤截图存证。
- **定级 / 落盘 / 验证仍以本管线为准**：`.jh` + `vuln-verifier` 的 **漏洞等级（中危/高危/严重）+ `VERDICT:PASS`**；定级判据、认钥闸/匿名闸/假点、`report.md` 版式统一认 `<KB>/规则/vuln-report-format.md`（**只写中危/高危/严重，不用 CVSS 打分**）；**每条 finding 的复现步骤必须按 §2.5 内嵌浏览器截图**。
- **SSRF（有回显 + 元数据版）**：认 `<KB>/知识库/ssrf-endpoints.md` 映射——命中厂商打专用端点（读 flag/标记），无专用打云元数据；**禁内网 IP / gopher**；天生无回显 sink 标 `needs_manual`。带 url/fetch/import 类 sink 的面，其 `ssrf` 必须为 `tested_*`/`confirmed`/`needs_manual`（带原因）才准 `[JH-DONE]`，不许无理由 `n/a`。
- **红线**（与 src-knowledge 一致）：最小伤害（先加后删）、禁登出/注销、禁破坏性与真资损、CORS 不挖；**SSRF 只打专用地址/元数据、禁内网 IP（见 `<KB>/知识库/ssrf-endpoints.md`）**。

## 6. 交付目录（主控唯一大文件夹 · 可复现 POC + 单洞报告）
> 目的：报告一眼看出**打哪个资产 / 站点**（不用去正文找 url），每个洞都有**能直接跑的 POC + 自解释报告**，全部收进 `主控/交付/` 一个大文件夹（用户只看主控就够，别让 POC 烂在各子控 `evidence/` 深处）。

**目录结构**（每个已确认 finding 一个自包含小夹）：

```text
<项目>/主控/交付/
  README.md                              ← 一览表(# | 系统/资产 | 站点URL | 等级 | 漏洞ID | 标题) + 统计 + 系统索引
  <系统>/                                 ← 按 source_subcontroller / host 归类
    <NN>-<等级>-<站点>-<标题摘要>/        ← 一个洞一个夹，站点+功能+漏洞，名字自解释
      报告.md                            ← 单洞报告（vuln-report-format 第一节 8 块版式；开头点名 系统·站点URL；**含「复现步骤」段**）
      poc/                               ← **reproduce.py（Python 一键复现，首选）** + 原始请求/响应包(raw/*, *.body, *.json) + verifier.md
      shots/                             ← 复现截图（前端触发点 + 后端验证）
```

**怎么落**（二选一，结果一致）：
- **一键脚本（推荐，确定性强）**：`node client/scripts/consolidate.mjs <项目目录>`（也可直接传 `主控` 目录）。它读 `主控/.jh/findings.jsonl`，把每个洞的 `reproduce.sh` / `raw` / `shots` 与报告字段自动搬进 `主控/交付/`，**只新增、不动**子控原始 evidence。
- **主控手动整理**：写完 `findings.jsonl` 后，按上面结构逐洞建夹、搬 `evidence/<id>/` 的 reproduce.sh 与 shots、写 `报告.md`，最后写 `README.md` 一览表。

**规则**：`<NN>` 与 README 一览表 `#` 对齐（等级 → CVSS 降序）；夹名去 `/ \ : * ? " < > |` 与换行、空格→`-`、限长（Win/Mac 都能建）；`交付/` 只增不改子控原始 `evidence/`（取证层保留）。
