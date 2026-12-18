#!/usr/bin/env bun
/**
 * FOFA 空间测绘 MCP —— Bun 原生实现，无需 uv / Python，随江湖工作台一起打包，启动即用。
 *
 * 三账号：主号 → 备用1 → 备用2；遇 429 / 限流 / 820041 自动切换。
 * Key 读取优先级：进程环境变量 → $CLAUDE_CONFIG_DIR/fofa.json
 *   （客户端「设置 → FOFA 空间测绘」写入该文件；每次调用实时读取，改完即时生效，无需重启）。
 *
 * 只向 stdout 输出 MCP 协议数据；调试信息一律走 stderr。
 */
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js'
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js'
import { z } from 'zod'
import { readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'

const FOFA_API_BASE = 'https://fofa.info/api/v1/search/all'

type Account = { label: string; email: string; key: string }

function configPath(): string {
  const dir = process.env.CLAUDE_CONFIG_DIR || join(homedir(), '.claude')
  return join(dir, 'fofa.json')
}

function readFileKeys(): Record<string, string> {
  try {
    return (JSON.parse(readFileSync(configPath(), 'utf8')) as Record<string, string>) || {}
  } catch {
    return {}
  }
}

function pick(name: string, file: Record<string, string>): string {
  return (process.env[name] || file[name] || '').trim()
}

// 每次调用实时读取，保证「设置」里改完 Key 立即生效。
function loadAccounts(): Account[] {
  const f = readFileKeys()
  const accs: Account[] = [
    { label: 'primary', email: pick('FOFA_EMAIL', f), key: pick('FOFA_KEY', f) },
    { label: 'backup', email: pick('FOFA_EMAIL_BACKUP', f), key: pick('FOFA_KEY_BACKUP', f) },
    { label: 'backup2', email: pick('FOFA_EMAIL_BACKUP2', f), key: pick('FOFA_KEY_BACKUP2', f) },
  ]
  return accs.filter((a) => a.key)
}

const exhausted = new Set<string>()

function isRateLimited(data: any, status?: number): boolean {
  if (status === 429 || status === 403) return true
  if (!data) return false
  const msg = String(data.errmsg || data.message || data.error || '')
  const low = msg.toLowerCase()
  if (low.includes('429') || low.includes('too many') || low.includes('rate')) return true
  if (msg.includes('820041') || msg.includes('今日') || msg.includes('上限') || msg.includes('F点') || low.includes('fpoint')) return true
  if (data.error && (msg.includes('[-4]') || msg.includes('请求频繁') || msg.includes('访问频率'))) return true
  return false
}

function buildUrl(email: string, key: string, query: string): string {
  const params = new URLSearchParams()
  params.set('key', key)
  params.set('qbase64', Buffer.from(query, 'utf8').toString('base64'))
  params.set('size', '100')
  params.set('fields', 'host,ip,port')
  if (email) params.set('email', email)
  return `${FOFA_API_BASE}?${params.toString()}`
}

function formatRows(rows: any[]): string {
  if (!rows || rows.length === 0) return ''
  return rows
    .map((r) =>
      Array.isArray(r) && r.length >= 3
        ? `主机名: ${r[0]}\nIP地址: ${r[1]}\n端口: ${r[2]}\n`
        : Array.isArray(r)
          ? r.join(' | ')
          : String(r),
    )
    .join('\n')
}

async function fofaRequest(url: string): Promise<{ data: any; status: number }> {
  try {
    const res = await fetch(url, {
      headers: { 'User-Agent': 'fofa-mcp-bun/1.0', Accept: 'application/json' },
    })
    let data: any
    try {
      data = await res.json()
    } catch {
      data = { error: true, message: (await res.text()).slice(0, 500) }
    }
    return { data, status: res.status }
  } catch (e: any) {
    return { data: { error: true, message: String(e?.message || e) }, status: 0 }
  }
}

const server = new McpServer({ name: 'fofa', version: '1.0.0' })

server.registerTool(
  'get_alerts',
  {
    title: 'FOFA 空间测绘搜索',
    description:
      'FOFA 网络资产搜索。按 域名/IP/端口/主机名/网页正文/图标哈希/ICP备案/状态码 组合查询，返回 host+ip+port。Key 在客户端「设置 → FOFA 空间测绘（内置 MCP）」填写；三账号限流自动切换。',
    inputSchema: {
      domain: z.string().optional().describe('域名，如 example.com'),
      ip: z.string().optional().describe('IP 地址'),
      port: z.string().optional().describe('端口'),
      host: z.string().optional().describe('主机名'),
      body: z.string().optional().describe('网页正文内容关键词'),
      icon_hash: z.string().optional().describe('图标哈希'),
      icp: z.string().optional().describe('ICP 备案号'),
      status_code: z.string().optional().describe('HTTP 状态码，默认 200；传空字符串取消该条件'),
    },
  },
  async (args: Record<string, string | undefined>) => {
    const accounts = loadAccounts()
    if (accounts.length === 0) {
      return {
        content: [
          {
            type: 'text' as const,
            text: '未配置 FOFA Key。请在客户端「设置 → FOFA 空间测绘（内置 MCP）」填写主号 Key（可选 Email）后重试；填完即时生效。',
          },
        ],
        isError: true,
      }
    }

    const parts: string[] = []
    if (args.domain) parts.push(`domain="${args.domain}"`)
    if (args.ip) parts.push(`ip="${args.ip}"`)
    if (args.port) parts.push(`port="${args.port}"`)
    if (args.host) parts.push(`host="${args.host}"`)
    if (args.body) parts.push(`body="${args.body}"`)
    if (args.icon_hash) parts.push(`icon_hash="${args.icon_hash}"`)
    if (args.icp) parts.push(`icp="${args.icp}"`)
    const sc = args.status_code === undefined ? '200' : args.status_code
    if (sc) parts.push(`status_code=${sc}`)

    if (parts.length === 0) {
      return {
        content: [{ type: 'text' as const, text: '至少提供一个查询条件（domain/ip/port/host/body/icon_hash/icp）。' }],
        isError: true,
      }
    }

    const query = parts.join(' && ')
    const live = accounts.filter((a) => !exhausted.has(a.label))
    const dead = accounts.filter((a) => exhausted.has(a.label))
    const ordered = [...live, ...dead]

    let lastErr = ''
    for (const acc of ordered) {
      const { data, status } = await fofaRequest(buildUrl(acc.email, acc.key, query))
      if (isRateLimited(data, status)) {
        exhausted.add(acc.label)
        lastErr = `限流/配额(${acc.label}): ${data?.errmsg || data?.message || status}`
        continue
      }
      if (data?.error && !data?.results) {
        lastErr = `请求异常(${acc.label}): ${data?.errmsg || data?.message}`
        continue
      }
      if (data?.results) {
        const rows: any[] = data.results || []
        const text = [
          `query: ${query}`,
          `size(总量): ${data.size}`,
          `本页条数: ${rows.length}`,
          `账号: ${acc.label}`,
          '',
          formatRows(rows) || '(无结果)',
        ].join('\n')
        return { content: [{ type: 'text' as const, text }] }
      }
      lastErr = `未找到匹配(${acc.label})`
    }

    return {
      content: [{ type: 'text' as const, text: `FOFA 查询失败：${lastErr || '全部账号不可用'}` }],
      isError: true,
    }
  },
)

const transport = new StdioServerTransport()
await server.connect(transport)
console.error('[fofa-mcp] ready (bun, 3-account)')
