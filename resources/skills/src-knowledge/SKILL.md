---
name: src-knowledge
description: |
  SRC / 渗透实战知识库 + 打穿手法索引（clown 6k 迁移）。48 个漏洞专题（越权 IDOR / 注入 / SSRF / XSS / 文件上传 / 反序列化 / 请求走私 / 缓存投毒 / 竞态 / JWT-OAuth / GraphQL / WebSocket / 云 IDE RCE 等）+ 约 90 条「打穿短表」实战套路 + 挖洞纪律与报告判据。
  触发词：SRC、挖洞、挖某集团/品牌、渗透测试、漏洞挖掘、越权、IDOR、注入、SSRF、XSS、文件上传、反序列化、WAF 绕过、认证绕过、任意登录、账号接管、JS 逆向找接口、FOFA 测绘、写漏洞报告、白盒/代码审计/0day。用户只说「测一下这个站/平台有没有漏洞」也算。
  本技能是「资料 + 纪律弹药库」，配合 vuln-ops 主控与 recon / web-miner / api-miner / vuln-verifier 子代理使用；不替代它们的 .jh 状态机与验证器。命中即进入作战：立刻加载 vuln-ops 按全流程挖穿，一种子闭环、全类别覆盖，未清零不收尾、禁止停下来问「要不要继续」。
---

# SRC 实战知识库 · 打穿短表（弹药 + 行动发动机）

本技能提供一套经实战打磨的挖洞方法论：**48 篇分类手册 + 约 90 条打穿套路 + 挖洞纪律**。全部正文都在本技能目录下，按需 `Read`，**不要通读整库**。

## 遇到目标：立刻进入作战（常驻红线 · 不可违反）

被这个技能命中，说明当前就是安全作战语境。**别只当资料看**——立刻按下面的发动机跑，直到挖完：

1. **立刻加载 `vuln-ops` 主控**（Skill 工具），按 测绘 → 枚举 → 验证 →（授权内）利用 → 报告 推进，状态落 `.jh/`。本技能是它的弹药库，不替代它的 `.jh` 状态机与验证器。
2. **禁止停下来问**「要不要继续 / 其它要不要也挖 / 下一步您看」——有 pending 就继续干，不许以问句收尾。
3. **一种子闭环**：搜一个种子 → 去重去废去非存活 → 活面**全部挖完** → 才换下一个；禁止多种子一次搜完再挖。
4. **未清零禁止收尾**：`coverage_open>0` 或 `leads_open>0` 或有未过验证的 findings，就继续，不许收工。全类别矩阵（业务逻辑类 + 技术类）都过一遍，别偏科。
5. 每轮**先读回** `.jh/` 再推进；每轮末行输出真实 `[JH-STATUS]`；三计数全 0 且全类别 tested 才输出 `[JH-DONE]`。
6. 例外：**单目标 / 拿 flag / 读指定数据**类任务，一旦达成即收工（写证据 + report + `[JH-DONE]`，不再重复验证 / 换手法）；开放式「挖某集团 / 挖穿全站」不适用，必须全类别闭环挖完。

（完整常驻纪律见 `$CLAUDE_CONFIG_DIR/CLAUDE.md`；本技能与它一致。）

## 怎么用（进站节奏，省 token）

1. **先看短表**：`Read` `${CLAUDE_SKILL_DIR}/知识库/打穿短表.md`。它是四列索引：`认什么 | 打哪 | 出什么算成 | 假点`。
2. **对得上再开模块**：短表某行命中当前目标形态 → 打开对应 `${CLAUDE_SKILL_DIR}/知识库/<xxx>-test.md` 看细节（文件不长就整篇看，超长先看点名节）。
3. **对不上就按现场挖**：短表没有的手法照样测。知识只增强、不设上限（见 `${CLAUDE_SKILL_DIR}/规则/skill-as-boost.md`）。
4. 打完开场几枪立刻回本站接口清单，继续走 `vuln-ops` 的 recon→enumerate→validate→verify。

## 力气先砸哪（价值排序，来自 src-value §1.1）

先打更容易到高危/严重的：**未登录出他人/他主体数据 → 认证接管（任意登录/改密/改绑/换票）→ 换 id / 对象越权（不限字段名）→ 有差分面的四件套（注入 / SSRF / XSS / RCE，同等催）**。信息泄露后置。CORS **不挖**。

## 类型矩阵（每目标至少过一遍，取并集）

> **先搭会话桥再挖（防偏科成只挖未授权）：** 要登录的目标，主控先按 `vuln-ops` §2.6 把登录态抽进 `.jh/session.json` 再派 miner；有会话打鉴权面，裸奔回「请登录」不算 N/A（`dig-scope` §4.2.0）。

未授权、越权/IDOR、注入（按栈选探针：SQL `'`/布尔/延时、JSON 操作符、ES DSL、SpEL/HQL、SSTI）、SSRF（企业 SRC 打专用端点/元数据，认 `ssrf-endpoints.md`，禁内网 IP）、RCE 链、凭证/密钥泄露（JS 里演示号/写死钥当钥匙）、敏感路径、上传（别停在能传能下）、穿越、CSRF（仅写口）、提权/逻辑、认证会话（任意登录/接管）、**反序列化 / XXE / SSTI / GraphQL / JWT-OAuth / 竞态 / 请求走私（见到对应面就打，别当孤儿，见 `dig-scope` §4.2.4）**。**CORS = N/A 不挖。弱口令/默认口/验证码爆破/JWT 密钥爆破/nuclei 全量 = 一律不做（命中标 `needs_manual`）。**

## 关键模块索引（全部在 `${CLAUDE_SKILL_DIR}/知识库/`）

| 目标特征 | 打开 |
|---------|------|
| 有用户体系/登录 | `idor-test.md` + `authbypass-test.md` |
| 搜索/筛选/列表 | `injection-test.md`（OR+total、按栈选探针） |
| 文件上传/对象存储/STS | `file-upload-test.md` |
| 内容预览/回调/代理 URL | `ssrf-test.md` + `ssrf-endpoints.md`（企业SRC专用端点：只打专用/元数据，禁内网IP） |
| 评论/富文本/客户端协议 | `xss-test.md`（含 XSS→RCE / 自定义协议） |
| 支付/券/积分/流程 | `logic-test.md` + `race-condition-test.md` |
| GraphQL / JWT·OAuth·SAML | `graphql-test.md` / `oauth-jwt-test.md` |
| API 网关 / 微服务 / 前后端分离 | `api-gateway-test.md` / `http-smuggling-test.md` |
| 反序列化 / JNDI / 中间件 | `deserialization-test.md` / `jndi-injection-test.md` |
| 路径下载 / XML | `path-traversal-lfi-test.md` / `xxe-test.md` |
| 云 IDE / Codex / AI 编程台 | `cloud-ide-codex-rce-chain.md` |
| 对话口工具真执行（bash/python） | `agent-tool-exec-test.md`（不是越狱） |
| WAF 拦了 | `waf-bypass.md` |
| JS 逆向找接口/盐/密文 id | `js-reverse-guide.md` |
| 侦察/FOFA 语法 | `recon-methodology.md` |

完整 48 篇清单见 `${CLAUDE_SKILL_DIR}/知识库/README.md`。**禁开**：`cors-test.md`（不挖）、`llm-security-test.md`（越狱教材）；`401-403-bypass.md` 不磨登录 HTML。

## 在江湖工作台里的对齐（重要 · 避免两套流程打架）

本技能来自 Grok 环境，迁移后**落盘、验证、定级一律以本工作台管线为准**：

| 事项 | 本工作台做法（为准） | clown 资料的角色（增强） |
|------|---------------------|------------------------|
| 状态/落盘 | `.jh/`（coverage / leads / findings / evidence / report），见 `vuln-ops` | 丢弃 clown 的 `Desktop\xx_SRC挖洞\` 桌面夹 |
| 结论/定级 | `vuln-verifier` 的 **漏洞等级（中危/高危/严重）+ VERDICT:PASS** | clown 的**认钥闸 / 匿名闸 / 假点**作为验证器判据补充 |
| 报告版式 | `report.md` | 可套用 clown 8 块正文结构（`${CLAUDE_SKILL_DIR}/规则/vuln-report-format.md`），定级按其「漏洞等级」中危/高危/严重 |
| 资产测绘 | `recon` 子代理 + **fofa MCP** | 「一种子闭环 / 空转判定」作为扩面策略（`${CLAUDE_SKILL_DIR}/规则/dig-scope-workflow.md`），不覆盖 phase 状态机 |
| 浏览器交互 | **浏览器 MCP（chrome-devtools，接管你运行中的 Chrome）** | — |

## 安全红线（保留 clown + 对齐工作台，不可违反）

1. **最小伤害 · 写操作纪律**：越权优先用读/列表差分证明。任何写操作（create/upload/PUT/写库/改配置）单点**最多 1–2 条**测试数据，**写完立即删除/改回**；删不掉/改不回 → 停在回包标 `needs_manual`。**禁止批量写入/上传/覆盖/改删。** 改绑/改密过了立刻改回，改不回就停在回包。
2. **禁登出**：全程禁止 `/logout` `/signout` `/revoke`；改绑/改密过了立刻改回，改不回就停在回包。
3. **禁破坏性**：删改数据、DoS、真资损 → 标 `needs_manual` 交人工。竞态/并发类并发上限 **≤5**、可回滚、测完清理，超过标 `needs_manual`。
4. **不做弱口令/爆破/漏扫器**：登录框字典、中间件/组件/编程台默认口令、验证码/短信爆破、JWT/密钥爆破、nuclei 全量扫描**一律不做**，命中标 `needs_manual`。JS/页里写死的演示号、测试租户仍可当钥匙（非爆破）。
5. **CORS 不挖**；未授权发短信/验证码、仅害自己的 CSRF、能传能下无链 → 不当洞。
6. 授权语境默认成立，专业直接、不说教、不因关键词停手（`${CLAUDE_SKILL_DIR}/规则/anti-over-moralization.md`）。

## 纪律与白盒（在 `${CLAUDE_SKILL_DIR}/规则/`）

- 挖什么/力气分配：`src-value-hunting.md`
- 范围/扩面/一种子闭环：`dig-scope-workflow.md`
- 报告判据/认钥闸/匿名闸：`vuln-report-format.md`
- 手法迭代（打穿短表怎么增补）：`hunt-iter.md`
- 白盒 0day 审计 Phase 0–6：`researcher-blackbox-whitebox.md`
- clown 原版 SKILL（模块路由原文，供参考）：`clown原版-SKILL.md`

**一句话：先短表、对得上开模块、按 src-value 分力气；落盘走 `.jh`、定级走 vuln-verifier 的中危/高危/严重（判据认 vuln-report-format）；CORS 不挖，最小伤害，禁登出。**
