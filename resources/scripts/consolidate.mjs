#!/usr/bin/env node
// 主控交付归档：把 主控/.jh/findings.jsonl 里每个已确认洞，连同它的
// 可复现 POC(reproduce.sh/raw/请求包) 与截图(shots)，整理进 主控/交付/ 一个大文件夹。
//
// 解决两件事：
//   1) 报告一眼看出是哪个「系统/资产 + 站点URL」——README 一览表带这两列。
//   2) 每个洞都有可复现 POC + 单洞报告，自包含、名字自解释（站点+功能+漏洞）。
//
// 两种用法：
//   · 命令行：node client/scripts/consolidate.mjs <项目目录 或 主控目录> [--out 交付] [--no-shots] [--max 3] [--force] [--dry]
//   · 作为模块：import { consolidate } from './consolidate.mjs'; await consolidate({ projectDir })
//     （客户端「生成交付」按钮走这条：electron 主进程 import 本文件后调用）
//
// 只新增（写到 主控/交付/），不改动子控原始 .jh/evidence（取证层保留）。

import { promises as fsp, existsSync, statSync } from 'node:fs'
import { join, dirname, basename, resolve, isAbsolute } from 'node:path'
import { fileURLToPath } from 'node:url'

const TITLE_MAX = 48
const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }
const SEV_CN = { critical: '严重', high: '高危', medium: '中危', low: '低危', info: '信息' }

// ── 纯工具函数（不依赖具体项目上下文） ──────────────────────────────
function sevKey(f) {
  const raw = String(f.severity || f.level || f.risk || '').trim()
  const s = raw.toLowerCase()
  if (s in SEV_RANK) return s
  // 兼容中文等级（findings 多为中文）+ 模糊匹配（如「高危（可接管）」）
  if (/严重|critical/i.test(raw)) return 'critical'
  if (/高危|high/i.test(raw)) return 'high'
  if (/中危|中风险|medium|moderate/i.test(raw)) return 'medium'
  if (/低危|low/i.test(raw)) return 'low'
  return 'info'
}
function sevCn(f) { return SEV_CN[sevKey(f)] || '信息' }
function toArray(v) { if (v == null) return []; return Array.isArray(v) ? v : [v] }
// evidence 可能是数组、单串，或单串里用 ";"/换行塞了多条路径 → 摊平成路径列表。
function evidenceList(f) {
  const out = []
  for (const e of toArray(f.evidence)) {
    for (const part of String(e).split(/\s*[;\n]+\s*/)) { const s = part.trim(); if (s) out.push(s) }
  }
  return out
}
function sanitize(name, max = 80) {
  let s = String(name || '')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/[\\/:*?"<>|#%@`$!]+/g, '') // 去掉跨平台/URL/shell 不友好的字符（#@% 等）
    .replace(/[\u0000-\u001f]+/g, '')
    .replace(/\s+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^[-.]+|[-.]+$/g, '')
    .trim()
  if (s.length > max) s = s.slice(0, max).replace(/-+$/g, '')
  return s || 'x'
}
// markdown 链接：逐段 encodeURIComponent（CJK/括号/逗号都转义），末尾补 /
function mdUrl(rel) { return rel.split('/').map(encodeURIComponent).join('/') + '/' }
function firstHost(f) {
  let h = f.host || ''
  if (!h && f.url) { try { h = new URL(f.url).host } catch { /* ignore */ } }
  if (!h && f.surface) { const m = String(f.surface).match(/https?:\/\/([^/\s]+)/); if (m) h = m[1] }
  if (!h) { const m = String(f.detail || f.summary || '').match(/https?:\/\/([^/\s)"']+)/); if (m) h = m[1] }
  h = String(h).split(/[\s,]+/)[0].replace(/^https?:\/\//, '').replace(/\/.*$/, '')
  return h || '未知站点'
}
function siteUrl(f) {
  if (f.url) return String(f.url)
  const h = firstHost(f)
  if (h && h !== '未知站点') return 'https://' + h
  if (f.surface) return String(f.surface)
  return ''
}
function human(bytes) {
  if (bytes < 1024) return bytes + 'B'
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + 'KB'
  return (bytes / 1024 / 1024).toFixed(1) + 'MB'
}
function mergeStat(a, b) {
  a.copied += b.copied || 0; a.bytes += b.bytes || 0; a.skipped += b.skipped || 0; a.failed += b.failed || 0
  return a
}
// ── 复现 POC 生成（Python，方便直接跑） ────────────────────────────
// 需登录判定：auth_context / category 里出现登录/会话字样 → 需要 cookie。
function needsAuthOf(f) {
  const a = String(f.auth_context || '').toLowerCase()
  if (/unauth|anonymous|匿名|无需登录|no ?auth|no ?cookie/.test(a)) return false
  if (/login|session|required|any ?login|会话|需登录|authenticated/.test(a)) return true
  return !/unauth|匿名/.test(String(f.category || f.vuln_type || ''))
}
function isCrossAccess(f) {
  return /idor|unauth|越权|horizontal|vertical|water|bola|bfla/i.test(String(f.category || f.vuln_type || '') + ' ' + String(f.title || ''))
}
// 简易 shell 分词（尊重单/双引号），用于把 reproduce.sh / cmd.txt 里的 curl 转成步骤。
function shTokenize(s) {
  const out = []; let i = 0; const n = s.length
  while (i < n) {
    while (i < n && /\s/.test(s[i])) i++
    if (i >= n) break
    let cur = ''
    while (i < n && !/\s/.test(s[i])) {
      const c = s[i]
      if (c === "'") { i++; while (i < n && s[i] !== "'") cur += s[i++]; i++ }
      else if (c === '"') { i++; while (i < n && s[i] !== '"') { if (s[i] === '\\' && i + 1 < n) { cur += s[i + 1]; i += 2 } else cur += s[i++] } i++ }
      else { cur += c; i++ }
    }
    out.push(cur)
  }
  return out
}
function parseOneCurl(seg) {
  const t = shTokenize(seg)
  let method = 'GET', url = '', body = null, cookie = false
  const headers = {}
  for (let k = 0; k < t.length; k++) {
    const a = t[k]
    if (a === '-X' || a === '--request') method = (t[++k] || 'GET').toUpperCase()
    else if (a === '-H' || a === '--header') { const h = t[++k] || ''; const m = h.match(/^([^:]+):\s*(.*)$/); if (m) headers[m[1].trim()] = m[2] }
    else if (a === '-b' || a === '--cookie') { cookie = true; k++ }
    else if (a === '-d' || a === '--data' || a === '--data-raw' || a === '--data-binary' || a === '--data-ascii') { body = t[++k] ?? ''; if (method === 'GET') method = 'POST' }
    else if (a === '--url') url = t[++k] || ''
    else if (/^https?:\/\//.test(a)) url = a
  }
  return url ? { method, url, headers, body, cookie } : null
}
// 解析 sh 里的字面量变量赋值（跳过命令替换 $(...)），返回一个把 $VAR/${VAR} 展开的函数。
// 让 reproduce.sh 里 URL="https://..?$Q" / Q='app_name=..' 这类能还原成真实 URL；COOKIE/CSRF=$(..) 不展开(交给会话)。
function resolveVars(text) {
  const vars = {}
  for (const line of String(text).split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Za-z_]\w*)=(.+)$/)
    if (!m) continue
    const rhs = m[2].trim()
    if (/\$\(|`/.test(rhs)) continue
    const q = rhs.match(/^'([^']*)'$/) || rhs.match(/^"([^"]*)"$/)
    vars[m[1]] = q ? q[1] : rhs.split(/\s/)[0]
  }
  const subst = (s) => s.replace(/\$\{?([A-Za-z_]\w*)\}?/g, (mm, name) => (name in vars ? vars[name] : mm))
  for (let pass = 0; pass < 4; pass++) for (const k of Object.keys(vars)) vars[k] = subst(vars[k])
  return subst
}
function parseCurls(text) {
  if (!text) return []
  const merged = String(text).replace(/\\\r?\n/g, ' ')
  const subst = resolveVars(merged)
  const steps = []
  let label = ''
  for (const rawLine of merged.split(/\r?\n/)) {
    const line = subst(rawLine)
    const em = line.match(/echo\s+["']\[([^\]]*)\]\s*([^"']*)["']/)
    if (em) { label = (em[1] + ' ' + (em[2] || '')).trim(); continue }
    const ci = line.indexOf('curl')
    if (ci < 0) continue
    const step = parseOneCurl(line.slice(ci))
    if (step) { step.label = label || ('step ' + (steps.length + 1)); steps.push(step); label = '' }
  }
  return steps
}
// 无 curl 证据时，按 finding 结构合成步骤（endpoint / host / 鉴权 / 越权对照）。
function synthSteps(f) {
  const origin = (() => { try { return new URL(f.url).origin } catch { return 'https://' + firstHost(f) } })()
  const needsAuth = needsAuthOf(f)
  const cross = isCrossAccess(f)
  const eps = toArray(f.endpoint).length ? toArray(f.endpoint) : (f.url ? [f.url] : [])
  const steps = []
  for (const ep of eps) {
    const m = String(ep).match(/^\s*(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\S+)/i)
    let method = 'GET', path = String(ep).trim()
    if (m) { method = m[1].toUpperCase(); path = m[2] }
    const url = /^https?:\/\//.test(path) ? path : (origin + (path.startsWith('/') ? path : '/' + path))
    if (cross) steps.push({ label: '对照：不带会话 / 换他人对象（应失败或只出自己）', method, url, headers: {}, body: null, cookie: false, synth: true })
    steps.push({ label: needsAuth ? '带登录复现（换成他人对象 id 观察越权）' : '复现', method, url, headers: {}, body: null, cookie: needsAuth, synth: true })
  }
  if (!steps.length) steps.push({ label: '复现', method: 'GET', url: origin + '/', headers: {}, body: null, cookie: needsAuth, synth: true })
  return steps
}
async function collectPocSources(pocDir) {
  let curl = '', raw = ''
  let ents = []
  try { ents = await fsp.readdir(pocDir) } catch { return { curl, raw } }
  for (const nm of ents) {
    const p = join(pocDir, nm)
    let st; try { st = statSync(p) } catch { continue }
    if (!st.isFile()) continue
    if (/\.sh$/i.test(nm) || /^cmd.*\.txt$/i.test(nm)) { try { curl += '\n' + await fsp.readFile(p, 'utf8') } catch { /* */ } }
    else if (!raw && (/^req.*\.txt$/i.test(nm) || /\.http$/i.test(nm))) { try { raw = await fsp.readFile(p, 'utf8') } catch { /* */ } }
  }
  return { curl, raw }
}
function assemblePy(f, steps, rawReq, fromCurl) {
  const p = (v) => JSON.stringify(v == null ? '' : String(v)) // 生成合法 Python 字符串字面量
  const L = []
  L.push('#!/usr/bin/env python3')
  L.push('# -*- coding: utf-8 -*-')
  L.push('# 自动生成的复现 POC — ' + (f.id || '') + '  ' + String(f.title || '').replace(/\r?\n/g, ' '))
  L.push('# 等级: ' + sevCn(f) + '   类型: ' + (f.category || f.vuln_type || '') + '   鉴权: ' + (f.auth_context || '?'))
  L.push('# 站点: ' + (siteUrl(f) || firstHost(f)))
  if (f.summary) L.push('# 判定成立: ' + String(f.summary).replace(/\r?\n/g, ' '))
  if (f.sample_object) L.push('# 关键样例: ' + JSON.stringify(f.sample_object))
  L.push('#')
  L.push('# 用法: python3 reproduce.py [session.json]')
  L.push('#   需登录洞: 传入江湖自动写的 .jh/session.json（含 cookie/headers），或先 export JH_COOKIE="k=v; ..."')
  L.push('#   未授权洞: 不带票也应复现')
  if (!fromCurl) L.push('# 说明: 本 POC 由漏洞结构自动合成，body/参数请按上面「关键样例」补全后再跑。')
  L.push('import sys, os, json, ssl, urllib.request, urllib.error')
  L.push('')
  L.push('SESSION = sys.argv[1] if len(sys.argv) > 1 else ".jh/session.json"')
  L.push('def _load(pth):')
  L.push('    cookie = os.environ.get("JH_COOKIE", ""); headers = {}')
  L.push('    try:')
  L.push('        j = json.load(open(pth, encoding="utf-8"))')
  L.push('        cookie = cookie or j.get("cookie", "")')
  L.push('        headers = j.get("headers", {}) or {}')
  L.push('    except Exception: pass')
  L.push('    return cookie, headers')
  L.push('COOKIE, SESS_HEADERS = _load(SESSION)')
  L.push('def _csrf(c):')
  L.push('    for kv in (c or "").split(";"):')
  L.push('        kv = kv.strip()')
  L.push('        if kv.startswith("passport_csrf_token="): return kv.split("=", 1)[1]')
  L.push('    return ""')
  L.push('_CTX = ssl.create_default_context(); _CTX.check_hostname = False; _CTX.verify_mode = ssl.CERT_NONE')
  L.push('def http(method, url, headers=None, body=None, use_cookie=False):')
  L.push('    h = {"User-Agent": "Mozilla/5.0", "Accept": "*/*"}')
  L.push('    if use_cookie:')
  L.push('        h.update(SESS_HEADERS)')
  L.push('        if COOKIE:')
  L.push('            h["Cookie"] = COOKIE')
  L.push('            if not any(k.lower() == "x-tt-passport-csrf-token" for k in h):')
  L.push('                t = _csrf(COOKIE)')
  L.push('                if t: h["x-tt-passport-csrf-token"] = t')
  L.push('    if headers: h.update(headers)')
  L.push('    data = body.encode("utf-8") if isinstance(body, str) else body')
  L.push('    req = urllib.request.Request(url, data=data, method=method, headers=h)')
  L.push('    try:')
  L.push('        r = urllib.request.urlopen(req, timeout=25, context=_CTX)')
  L.push('        return r.status, r.read().decode("utf-8", "replace")')
  L.push('    except urllib.error.HTTPError as e:')
  L.push('        return e.code, e.read().decode("utf-8", "replace")')
  L.push('    except Exception as e:')
  L.push('        return -1, str(e)')
  L.push('')
  L.push('STEPS = [')
  for (const s of steps) {
    const hs = {}
    for (const [k, v] of Object.entries(s.headers || {})) { if (!/\$/.test(String(v))) hs[k] = v } // 丢弃 $COOKIE/$CSRF 这类 shell 变量头，改由会话注入
    const bodyRepr = (s.body != null && !/\$/.test(String(s.body))) ? p(s.body) : 'None'
    L.push('    {"label": ' + p(s.label || '') + ', "method": ' + p(s.method || 'GET') + ', "url": ' + p(s.url || '') + ', "headers": ' + JSON.stringify(hs) + ', "body": ' + bodyRepr + ', "cookie": ' + (s.cookie ? 'True' : 'False') + '},')
  }
  L.push(']')
  L.push('')
  L.push('for st in STEPS:')
  L.push('    code, text = http(st["method"], st["url"], st["headers"], st["body"], st["cookie"])')
  L.push('    print("[" + st["label"] + "] " + st["method"] + " " + st["url"])')
  L.push('    print("  -> HTTP", code)')
  L.push('    print("  " + text[:800])')
  L.push('    print("")')
  if (rawReq) {
    L.push('')
    L.push('# ── 实测原始请求（参考，Cookie 已脱敏，用你的会话替换）──')
    for (const ln of String(rawReq).split(/\r?\n/).slice(0, 60)) L.push('# ' + ln)
  }
  L.push('')
  return L.join('\n')
}
async function buildReproducePy(f, pocDir) {
  const { curl, raw } = await collectPocSources(pocDir)
  let steps = parseCurls(curl)
  const fromCurl = steps.length > 0
  if (!steps.length) steps = synthSteps(f)
  return assemblePy(f, steps, raw, fromCurl)
}

// 单洞报告正文（vuln-report-format 第一节 8 块，简版）。
function reportMd(f, sys, shots, poc) {
  const url = siteUrl(f)
  const L = []
  L.push(`# ${f.title || f.id || '未命名漏洞'}`, '')
  L.push(`- 系统/资产: ${sys}`)
  L.push(`- 站点URL: ${url || firstHost(f)}`)
  const cvss = f.cvss_score != null ? `（CVSS ${f.cvss_score}${f.cvss_vector ? ' ' + f.cvss_vector : ''}）` : ''
  L.push(`- 漏洞等级: ${sevCn(f)}${cvss}`)
  L.push(`- 漏洞ID: ${f.id || '-'}`)
  if (f.surface) L.push(`- 攻击面: ${f.surface}`)
  if (f.category) L.push(`- 类型: ${f.category}`)
  L.push('', '## 漏洞描述', f.detail || f.summary || '（见 findings.jsonl）')
  L.push('', '## 漏洞危害', f.impact || '（见 findings.jsonl）')
  // 复现步骤（从结构化字段合成，保证每个洞都有可照做的流程）
  const needsAuth = needsAuthOf(f)
  L.push('', '## 复现步骤')
  const rs = []
  rs.push(`${rs.length + 1}. 鉴权前提：${needsAuth ? '需要登录态' : '无需登录（匿名可复现）'}${f.auth_context ? `（${f.auth_context}）` : ''}。${needsAuth ? '把有效登录 Cookie 放进 `.jh/session.json` 的 `cookie`（江湖引擎会自动写入），或 `export JH_COOKIE="k=v; ..."`。' : ''}`)
  rs.push(`${rs.length + 1}. 目标站点：${url || firstHost(f)}`)
  const eps = toArray(f.endpoint)
  if (eps.length) { rs.push(`${rs.length + 1}. 涉及接口：`); for (const e of eps) rs.push(`   - \`${e}\``) }
  if (f.sample_object) rs.push(`${rs.length + 1}. 关键样例参数：\`${JSON.stringify(f.sample_object)}\`（复现时把其中的对象 id / uid 换成他人或可遍历的值）。`)
  if (isCrossAccess(f)) rs.push(`${rs.length + 1}. 对照验证：先用「不带会话 / 自己的对象」跑一次作为基线，再「带会话 / 换他人对象」跑一次；返回他人主体真实数据即成立。`)
  rs.push(`${rs.length + 1}. 一键复现：\`python3 poc/reproduce.py${needsAuth ? ' <本洞>/.jh 里的 session.json 路径' : ''}\`（脚本会自动读会话并逐步打印 HTTP 状态与响应片段）。`)
  if (f.summary) rs.push(`${rs.length + 1}. 判定成立：${f.summary}`)
  L.push(...rs)
  L.push('', '## 修复建议', f.fix || f.remediation || '（见 findings.jsonl）')
  L.push('', '## 可复现 POC')
  if (poc?.hasPy) L.push('- **`poc/reproduce.py`**：Python 一键复现脚本（零依赖，读 `.jh/session.json` 的 cookie/headers；未授权洞不带票也能跑）。运行：`python3 poc/reproduce.py [session.json]`。')
  if (poc?.hasSh) L.push('- `poc/reproduce.sh`：原始 curl 复现（如子控已产出）。')
  L.push('- `poc/` 下另有原始请求/响应与证据 JSON，供逐字段比对。')
  L.push('')
  L.push('## 复现截图')
  if (shots.length) {
    shots.sort()
    let i = 1
    for (const s of shots) {
      if (/\.(png|jpe?g|gif|webp)$/i.test(s)) L.push(`${i}. ![${s}](shots/${encodeURIComponent(s)})`)
      else L.push(`${i}. [${s}](shots/${encodeURIComponent(s)})`)
      i++
    }
  } else {
    L.push('> ⚠ 本洞暂无复现截图。请用共享(已登录)浏览器按上面「复现步骤」走一遍并把截图放到本洞 `shots/`（或子控 `.jh/evidence/<id>/shots/`）后重跑「生成交付」；也可在对话里让主控用浏览器补前端触发点截图。')
  }
  L.push('')
  return L.join('\n')
}

// 定位 主控 目录与 findings.jsonl（传项目根 / 主控目录 / 任意含 .jh/findings.jsonl 的目录都行）。
function locate(input) {
  const arg = resolve(input)
  const tryMaster = (m) => (existsSync(join(m, '.jh', 'findings.jsonl')) ? m : null)
  if (basename(arg) === '主控' && tryMaster(arg)) return { master: arg, project: dirname(arg) }
  if (tryMaster(join(arg, '主控'))) return { master: join(arg, '主控'), project: arg }
  if (tryMaster(arg)) return { master: arg, project: dirname(arg) }
  return null
}

/**
 * 归档主控交付。
 * @param {object} opts
 * @param {string} opts.projectDir  项目根 / 主控目录 / 任意含 .jh/findings.jsonl 的目录
 * @param {string} [opts.outName='交付']
 * @param {boolean} [opts.noShots=false]  不拷截图
 * @param {number}  [opts.maxMb=3]        单文件超过此大小跳过（多为下载的音视频对象证据）
 * @param {boolean} [opts.force=false]    先清空旧交付再重建
 * @param {boolean} [opts.dry=false]      只统计不落盘
 * @param {(line:string)=>void} [opts.onLog]  逐条进度回调（命令行用 console.log，按钮可不传）
 * @returns {Promise<object>} 汇总
 */
export async function consolidate(opts = {}) {
  const input = opts.projectDir || opts.dir || opts.project
  if (!input) throw new Error('缺少 projectDir')
  const loc = locate(resolve(String(input)))
  if (!loc) throw new Error(`找不到 主控/.jh/findings.jsonl（在 ${resolve(String(input))} 下）`)
  const { master, project } = loc
  const masterJh = join(master, '.jh')
  const outRoot = join(master, opts.outName || '交付')
  const NO_SHOTS = !!opts.noShots
  const FORCE = !!opts.force
  const DRY = !!opts.dry
  const MAX_MB = Number(opts.maxMb) > 0 ? Number(opts.maxMb) : 3
  const MAX_FILE_BYTES = MAX_MB * 1024 * 1024
  const log = typeof opts.onLog === 'function' ? opts.onLog : () => {}
  // electron 交付时传入：缺复现截图的洞 → 用共享(已登录)浏览器自动补一张站点页截图。CLI 下为 null（只标注缺图）。
  const captureShot = typeof opts.captureShot === 'function' ? opts.captureShot : null

  // ── 依赖项目上下文的函数（闭包捕获 project/masterJh/flags） ──
  // 子控文件夹可能在项目根（老布局 <项目>/<资产>）或主控下（新布局 <项目>/主控/子控/<资产>）。
  const assetFolderExists = (name) => existsSync(join(project, name)) || existsSync(join(master, '子控', name))
  function realAssetFolder(f) {
    for (const e of evidenceList(f)) {
      const m = e.replace(/\\/g, '/').match(/(?:^|\/)([^/]+)\/\.jh\/evidence\//)
      if (m && !/^(主控|master|子控)$/i.test(m[1]) && m[1] !== '.' && m[1] !== '..' && assetFolderExists(m[1])) return m[1]
    }
    if (f.source_file) {
      const m = String(f.source_file).replace(/\\/g, '/').match(/([^/]+)\/\.jh\//)
      if (m && !/^(主控|master|子控)$/i.test(m[1]) && assetFolderExists(m[1])) return m[1]
    }
    return null
  }
  function deriveSystem(f) {
    const real = realAssetFolder(f)
    if (real) return real
    const sub = String(f.source_subcontroller || '').trim()
    if (sub) {
      const c = sub.split(/\s*[+/,]\s*/)[0].split(/\s+/)[0].trim()
      if (/^(主控|master)/i.test(c)) return firstHost(f) // 主控编排层发现 → 按站点归类
      if (c && assetFolderExists(c)) return c
      return c || firstHost(f)
    }
    return firstHost(f)
  }
  function evidenceDirs(f) {
    const dirs = []
    const push = (p) => {
      if (!p) return
      let d = p
      try { if (existsSync(d) && statSync(d).isFile()) d = dirname(d) } catch { /* ignore */ }
      if (existsSync(d) && !dirs.includes(d)) dirs.push(d)
    }
    for (const s of evidenceList(f)) {
      if (isAbsolute(s)) { push(s); continue }
      push(resolve(masterJh, s))   // 相对 .jh：evidence/<id>/
      push(resolve(master, s))     // 相对主控：子控/<资产>/.jh/evidence/<id>/（新布局）
      push(resolve(project, s))    // 相对项目根：主控/.jh/evidence/<id>/、老布局 <资产>/.jh/evidence/<id>/
    }
    if (f.id) push(join(masterJh, 'evidence', String(f.id)))
    const sys = deriveSystem(f)
    if (f.id && sys) {
      push(join(project, sys, '.jh', 'evidence', String(f.id)))        // 老布局：项目根同级子控
      push(join(master, '子控', sys, '.jh', 'evidence', String(f.id))) // 新布局：主控/子控/<资产>
    }
    if (f.source_file) push(join(dirname(String(f.source_file)), 'evidence', String(f.id)))
    return dirs
  }
  async function copyFileSafe(src, dest) {
    try {
      const st = statSync(src)
      if (st.size > MAX_FILE_BYTES) return { copied: 0, bytes: 0, skipped: 1, failed: 0 }
      await fsp.mkdir(dirname(dest), { recursive: true })
      await fsp.copyFile(src, dest)
      return { copied: 1, bytes: st.size, skipped: 0, failed: 0 }
    } catch { return { copied: 0, bytes: 0, skipped: 0, failed: 1 } }
  }
  async function copyTreeInto(srcDir, destDir, seen, prefix) {
    const st = { copied: 0, bytes: 0, skipped: 0, failed: 0 }
    let entries = []
    try { entries = await fsp.readdir(srcDir, { withFileTypes: true }) } catch { return st }
    for (const ent of entries) {
      const src = join(srcDir, ent.name)
      if (ent.isDirectory()) mergeStat(st, await copyTreeInto(src, join(destDir, ent.name), seen, prefix + ent.name + '/'))
      else if (ent.isFile()) {
        const key = prefix + ent.name
        if (seen.has(key)) continue
        seen.add(key)
        mergeStat(st, await copyFileSafe(src, join(destDir, ent.name)))
      }
    }
    return st
  }
  async function harvest(dirs, pocDir, shotsDir, seen, stat) {
    const shots = []
    for (const dir of dirs) {
      let entries = []
      try { entries = await fsp.readdir(dir, { withFileTypes: true }) } catch { continue }
      for (const ent of entries) {
        const src = join(dir, ent.name)
        if (ent.isDirectory()) {
          if (ent.name === 'shots') {
            if (NO_SHOTS) continue
            let simgs = []
            try { simgs = await fsp.readdir(src, { withFileTypes: true }) } catch { continue }
            for (const s of simgs) {
              if (!s.isFile()) continue
              const key = 'shots/' + s.name
              if (seen.has(key)) continue
              seen.add(key)
              shots.push(s.name)
              if (!DRY) mergeStat(stat, await copyFileSafe(join(src, s.name), join(shotsDir, s.name)))
            }
          } else if (!DRY) {
            mergeStat(stat, await copyTreeInto(src, join(pocDir, ent.name), seen, 'poc/' + ent.name + '/'))
          }
        } else if (ent.isFile()) {
          const key = 'poc/' + ent.name
          if (seen.has(key)) continue
          seen.add(key)
          if (!DRY) mergeStat(stat, await copyFileSafe(src, join(pocDir, ent.name)))
        }
      }
    }
    return shots
  }

  // ── 读取并排序 findings ──
  const raw = await fsp.readFile(join(masterJh, 'findings.jsonl'), 'utf8')
  const seenIds = new Set()
  const findings = []
  for (const line of raw.split(/\r?\n/)) {
    const t = line.trim()
    if (!t) continue
    let f
    try { f = JSON.parse(t) } catch { continue }
    const id = f.id || f.title
    if (id && seenIds.has(id)) continue
    if (id) seenIds.add(id)
    findings.push(f)
  }
  if (!findings.length) throw new Error('findings.jsonl 里没有可解析的洞。')
  findings.sort((a, b) => (sevKey(a) === sevKey(b))
    ? (Number(b.cvss_score || 0) - Number(a.cvss_score || 0))
    : (SEV_RANK[sevKey(a)] - SEV_RANK[sevKey(b)]))

  if (existsSync(outRoot) && FORCE && !DRY) await fsp.rm(outRoot, { recursive: true, force: true })

  const width = Math.max(2, String(findings.length).length)
  const rows = []
  const bySystem = new Map()
  const total = { copied: 0, bytes: 0, skipped: 0, failed: 0 }
  let idx = 0

  for (const f of findings) {
    idx++
    const nn = String(idx).padStart(width, '0')
    const sys = deriveSystem(f)
    const host = firstHost(f)
    const folder = `${nn}-${sevCn(f)}-${sanitize(host, 30)}-${sanitize(f.title || f.id, TITLE_MAX)}`
    const caseDir = join(outRoot, sanitize(sys, 40), folder)
    const pocDir = join(caseDir, 'poc')
    const shotsDir = join(caseDir, 'shots')

    const dirs = evidenceDirs(f)
    const seen = new Set()
    const stat = { copied: 0, bytes: 0, skipped: 0, failed: 0 }
    const shots = dirs.length ? await harvest(dirs, pocDir, shotsDir, seen, stat) : []
    mergeStat(total, stat)
    const hasSh = seen.has('poc/reproduce.sh')

    // 缺复现截图 → 用共享(已登录)浏览器自动补一张站点页截图（仅 electron 传入 captureShot 时可用）。
    let autoShot = false
    if (!DRY && !NO_SHOTS && shots.length === 0 && captureShot) {
      const shotUrl = siteUrl(f) || (firstHost(f) !== '未知站点' ? 'https://' + firstHost(f) : '')
      if (shotUrl) {
        try {
          const png = await captureShot(shotUrl)
          if (png && png.length) {
            await fsp.mkdir(shotsDir, { recursive: true })
            await fsp.writeFile(join(shotsDir, '00-站点页-自动.png'), Buffer.isBuffer(png) ? png : Buffer.from(png))
            shots.push('00-站点页-自动.png'); autoShot = true
          }
        } catch { /* 截图失败不阻断交付 */ }
      }
    }

    let hasPy = false
    if (!DRY) {
      await fsp.mkdir(caseDir, { recursive: true })
      // 每个已确认洞都生成 Python 复现 POC（.py 直接跑）：有 curl/raw 就转成 py，否则按 finding 结构合成。
      try {
        const py = await buildReproducePy(f, pocDir)
        if (py) { await fsp.mkdir(pocDir, { recursive: true }); await fsp.writeFile(join(pocDir, 'reproduce.py'), py, 'utf8'); hasPy = true }
      } catch { /* 生成失败不阻断交付 */ }
      await fsp.writeFile(join(caseDir, '报告.md'), reportMd(f, sys, shots, { hasPy, hasSh }), 'utf8')
    }

    const rel = `${sanitize(sys, 40)}/${folder}`
    rows.push({ nn, sys, host, url: siteUrl(f), sev: sevCn(f), cvss: f.cvss_score != null ? String(f.cvss_score) : '', id: f.id || '-', title: f.title || '', rel, evidence: dirs.length > 0, shot: shots.length > 0, autoShot })
    if (!bySystem.has(sys)) bySystem.set(sys, [])
    bySystem.get(sys).push({ nn, title: f.title || f.id, rel, sev: sevCn(f) })
    log(`  [${nn}] ${sevCn(f)} ${sys} · ${host} — ${(f.title || f.id || '').slice(0, 40)}  (${stat.copied} 文件, ${shots.length} 图${dirs.length ? '' : ', ⚠无证据目录'})`)
  }

  // ── README 汇总 ──
  const cnt = { 严重: 0, 高危: 0, 中危: 0, 低危: 0, 信息: 0 }
  for (const f of findings) cnt[sevCn(f)] = (cnt[sevCn(f)] || 0) + 1
  const md = []
  md.push(`# ${basename(project)} · 主控交付（可复现 POC + 单洞报告）`, '')
  md.push(`- 生成时间: ${new Date().toISOString().replace('T', ' ').slice(0, 19)}`)
  md.push(`- 合计: **${findings.length}**（严重 ${cnt.严重} / 高危 ${cnt.高危} / 中危 ${cnt.中危} / 低危 ${cnt.低危}${cnt.信息 ? ' / 信息 ' + cnt.信息 : ''}）`)
  md.push('- 说明: 每个洞一个自包含夹（`报告.md`（含复现步骤）+ `poc/`（含可跑的 `reproduce.py`）+ `shots/`），只看本 `交付/` 一个大文件夹即可。')
  md.push('- 复现: 每个 `poc/reproduce.py` 都可 `python3 reproduce.py [session.json]` 直接跑（零依赖）；需登录洞传入 `.jh/session.json` 或 `export JH_COOKIE`。')
  md.push('- 数据源: `主控/.jh/findings.jsonl`；证据取自主控与各子控 `.jh/evidence/`（原始层保留不动）。')
  const noShotCount = rows.filter((r) => !r.shot).length
  const autoShotCount = rows.filter((r) => r.autoShot).length
  if (autoShotCount) md.push(`- 复现截图: 其中 ${autoShotCount} 个洞由共享(已登录)浏览器自动补了站点页截图（一览「截图」列标 \`自动\`）；如需前端触发点全流程截图，让主控按「复现步骤」走一遍再补。`)
  if (noShotCount) md.push(`- ⚠ 复现截图: 仍有 ${noShotCount} 个洞无截图（「截图」列标 \`⚠缺\`）——多因共享浏览器未开/未登录该站；开着已登录浏览器再点「生成交付」会自动补，或在对话里让主控补前端触发点截图。`)
  md.push('')
  md.push('## 一览（按 系统/资产 + 站点URL 定位）', '')
  md.push('| # | 系统/资产 | 站点URL | 等级 | CVSS | 漏洞ID | 标题（功能点） | 截图 | 目录 |')
  md.push('|---|-----------|---------|------|------|--------|----------------|------|------|')
  for (const r of rows) {
    const url = String(r.url || r.host).replace(/\|/g, '\\|').slice(0, 120)
    const shotMark = r.shot ? (r.autoShot ? '自动' : '✓') : '⚠缺'
    md.push(`| ${Number(r.nn)} | ${r.sys} | ${url} | ${r.sev} | ${r.cvss} | \`${r.id}\` | ${r.title.replace(/\|/g, '\\|')} | ${shotMark} | [打开](${mdUrl(r.rel)}) |`)
  }
  md.push('', '## 按系统索引')
  for (const [sys, items] of bySystem) {
    md.push('', `### ${sys}（${items.length}）`)
    for (const it of items) md.push(`- [${it.nn} · ${it.sev}] [${(it.title || '').replace(/\]/g, '')}](${mdUrl(it.rel)})`)
  }
  md.push('')
  if (!DRY) {
    await fsp.mkdir(outRoot, { recursive: true })
    await fsp.writeFile(join(outRoot, 'README.md'), md.join('\n'), 'utf8')
  }

  const missing = rows.filter((r) => !r.evidence).length
  const missingShots = rows.filter((r) => !r.shot).length
  const autoShots = rows.filter((r) => r.autoShot).length
  return {
    outRoot, project, master, readme: join(outRoot, 'README.md'),
    findings: findings.length, counts: cnt,
    copied: total.copied, bytes: total.bytes, skipped: total.skipped, failed: total.failed,
    missing, missingShots, autoShots, maxMb: MAX_MB, noShots: NO_SHOTS, dry: DRY,
  }
}

// ── 命令行入口 ───────────────────────────────────────────────────
async function runCli() {
  const args = process.argv.slice(2)
  const flags = new Set(args.filter((a) => a.startsWith('--')))
  const positional = args.filter((a) => !a.startsWith('--'))
  const getOpt = (name) => { const i = args.indexOf(name); return i >= 0 && args[i + 1] && !args[i + 1].startsWith('--') ? args[i + 1] : null }
  if (!positional[0]) {
    console.error('✗ 缺少参数。用法：node client/scripts/consolidate.mjs <项目目录 或 主控目录> [--out 交付] [--no-shots] [--max 3] [--force] [--dry]')
    process.exit(1)
  }
  const s = await consolidate({
    projectDir: positional[0],
    outName: getOpt('--out') || '交付',
    noShots: flags.has('--no-shots'),
    force: flags.has('--force'),
    dry: flags.has('--dry'),
    maxMb: Number(getOpt('--max')) || 3,
    onLog: (line) => console.log(line),
  })
  if (existsSync(s.outRoot) && !flags.has('--force') && !flags.has('--dry')) {
    // 提示（非致命）：未加 --force 时同名文件会被覆盖、其它保留。
  }
  console.log('')
  console.log(`✓ ${s.dry ? '[dry-run] 预计生成' : '已生成'} 交付：${s.outRoot}`)
  console.log(`  洞 ${s.findings}（严重 ${s.counts.严重} / 高危 ${s.counts.高危} / 中危 ${s.counts.中危} / 低危 ${s.counts.低危}）`)
  console.log(`  拷贝 ${s.copied} 文件 / ${human(s.bytes)}${s.skipped ? `，跳过 ${s.skipped} 个大文件(>${s.maxMb}MB，多为下载的音视频对象证据，仍在原 evidence；如需带上加 --max <MB>)` : ''}${s.failed ? `，失败 ${s.failed}` : ''}`)
  if (s.missing) console.log(`  ⚠ ${s.missing} 个洞未找到证据目录（只生成了报告.md，POC 需人工补）`)
  if (s.autoShots) console.log(`  📸 ${s.autoShots} 个洞由共享浏览器自动补了站点页截图`)
  if (s.missingShots) console.log(`  ⚠ ${s.missingShots} 个洞仍无复现截图（一览「截图」列标 ⚠缺；开着已登录浏览器再跑可自动补，或让主控补前端触发点截图）`)
  console.log(`  入口：${s.readme}`)
}

const invokedDirectly = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)
if (invokedDirectly) runCli().catch((e) => { console.error('✗ ' + (e && e.stack ? e.stack : String(e))); process.exit(1) })
