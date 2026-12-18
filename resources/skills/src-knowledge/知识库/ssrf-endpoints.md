# 企业 SRC · SSRF 专用端点映射（唯一权威 · 有回显 + 元数据版）

> SSRF 确认只走两条路：① 厂商**专用 SSRF 端点**（有回显，读 flag/标记）② 无专用厂商打**云元数据**。
> 本文件是 miner / verifier 判 SSRF 的唯一权威来源；`ssrf-test.md` 里的内网探测 / gopher / 绕过仅作原理参考，**非企业 SRC 执行路径**。

## 红线（与"禁登出"同级 · 不可违反）

1. **有专用地址的厂商 → 只打专用地址**；无专用 → 才打云元数据。
2. **禁止内网 IP 段扫描、gopher、打真实内网服务。** 证据里出现内网 IP = 违规，verifier 直接判 FAIL。
3. **当前 scope 只做有回显 + 元数据**：天生无回显（服务端 fetch 但不回带内容）的 sink → 标 `needs_manual`，不自行升级、不打内网。

## 映射表（按 target 域名匹配）

| 厂商 | 域名匹配 | 有回显专用端点 | 备用 / 说明 |
|------|---------|---------------|------------|
| 京东 | `jd.com` / `jd.local` | `http://ssrf.jd.local/c3f3f53c12674acdc9855f47b85299f0.html` | 读到该 html 的 flag 内容即成立 |
| 腾讯 | `qq.com` / `woa.com` / `tencent` | `http://tst.woa.com/flag.html` | 域名解析受限时用 IP `http://9.138.237.216/flag.html` |
| 字节 | `bytedance` / `douyin` / `jimeng` / `jianying` / `juejin` / 猫箱 / 海绵 / 小云雀 | `https://src-ssrf.bytedance.net/ssrf` | — |
| 快手 | `kuaishou` / `kwai` / 可灵 / 磁力 / 金牛 | `http://src.ssrf.corp.kuaishou.com/ssrf` | — |
| 小米 | `mi.com` / `xiaomi` | `https://ssrf.dun.mi.com/ssrf/hacker` | — |
| 美团 | `meituan` / `sankuai.com` / `longcat` / `nocode` / `catpaw` | `https://mtsrc-test.sankuai.com/ssrf` | — |
| 无专用（阿里 / 美图 …） | `quark` / `tongyi` / `aliwork` / 高德 / 美图 | 云元数据 `http://100.100.100.200/latest/meta-data/ram/security-credentials/` | AWS 系用 `http://169.254.169.254/latest/meta-data/` |

> 未列入的厂商：先判有没有官方专用 SSRF 地址（有就补进本表），没有就走云元数据。

## 常见 SSRF sink（见到就按上表打）

`url` / `targetUrl` / `link` / `fetch` / `callback` / `webhook` / `notify_url` / `redirect_url` / `preview` / `proxy` / `import` / `by_link` / `tos_url` / `image` / `imageUrl` / `video/url` / 截图·PDF 生成传入的 URL。

## 确认方式（有回显）

1. **基线**：sink 填一个自己可控的普通 https URL，记响应（体 + 长度 + 耗时）。
2. **探针**：sink 换成上表对应厂商的专用端点（无专用则换成云元数据地址）。
3. **判定**：
   - 专用端点：响应体**回带了该端点的 flag / 标记内容**（与基线明显不同）= SSRF 成立。
   - 云元数据：响应体回带元数据正文，或取出 `TmpSecretId` / `TmpSecretKey` / `Token` = 成立。
4. **仍无回显** → 标 `needs_manual`（不是 `tested_negative`，也不打内网）。

## 定级（交 verifier，按 vuln-report-format 中危/高危/严重）

- 命中专用 canary（证明服务端会去拉取攻击者可控 URL）= 确认 SSRF，中危起。
- 打到云元数据并取出临时钥（`TmpSecret*`），可 `GetCallerIdentity` 对上账号 = 严重。
