/**
 * 江湖工作台 · 独立终端服务（Bun）
 *
 * 用 Python 的 pty 模块为子 shell 分配一个真正的伪终端（PTY），
 * Python 只做字节转发（tolerates 非 tty 的 stdio），子 shell 拿到真 PTY，
 * 于是回显、行编辑、颜色、PS1 提示符等真实终端体验都可用，
 * 且无需 node-pty 这类需要原生编译的依赖。
 * （Bun.spawn 的管道是 socket，BSD `script` 会因 tcgetattr 失败，故不用它。）
 *
 * 前端通过 WebSocket 连接： ws://127.0.0.1:<port>/?cwd=<工作目录>
 *   · 客户端 -> 服务端：用户键入的原始字节（含控制键）
 *   · 服务端 -> 客户端：shell 的原始输出字节（二进制帧）
 */

import type { Subprocess } from 'bun'
import { existsSync } from 'node:fs'
import { homedir } from 'node:os'

const portArg = process.argv.indexOf('--port')
const PORT = portArg >= 0 ? Number(process.argv[portArg + 1]) : 3458
const HOST = '127.0.0.1'

function pickPython(): string | null {
  for (const p of ['/usr/bin/python3', '/opt/homebrew/bin/python3', '/usr/local/bin/python3', '/usr/bin/python']) {
    if (existsSync(p)) return p
  }
  return null
}

function buildShellCommand(): string[] {
  const shell = process.env.SHELL && existsSync(process.env.SHELL) ? process.env.SHELL : '/bin/bash'
  const py = pickPython()
  if (py) {
    // Python 分配真 PTY 并转发；子 shell 视角是一个真正的终端。
    return [py, '-c', `import pty; pty.spawn([${JSON.stringify(shell)}, "-l"])`]
  }
  // 兜底：无 Python 时退化为无 PTY 的 shell（无回显/提示符）。
  return [shell, '-l']
}

const SHELL_COMMAND = buildShellCommand()

type TermData = { cwd: string; proc?: Subprocess<'pipe', 'pipe', 'pipe'> }

const shells = new WeakMap<object, Subprocess<'pipe', 'pipe', 'pipe'>>()

function resolveCwd(raw: string | null): string {
  const home = homedir()
  if (!raw) return home
  try {
    const decoded = decodeURIComponent(raw)
    if (decoded && existsSync(decoded)) return decoded
  } catch {
    /* ignore */
  }
  return home
}

function pumpStream(
  stream: ReadableStream<Uint8Array>,
  ws: { readyState: number; send: (data: Uint8Array) => void },
) {
  void (async () => {
    const reader = stream.getReader()
    try {
      while (true) {
        const { done, value } = await reader.read()
        if (done) break
        if (value && ws.readyState === 1) ws.send(value)
      }
    } catch {
      /* stream closed */
    }
  })()
}

const server = Bun.serve<TermData>({
  port: PORT,
  hostname: HOST,
  idleTimeout: 0,

  fetch(req, srv) {
    const url = new URL(req.url)
    if (url.pathname === '/health') {
      return new Response('ok', { headers: { 'Access-Control-Allow-Origin': '*' } })
    }
    const cwd = resolveCwd(url.searchParams.get('cwd'))
    if (srv.upgrade(req, { data: { cwd } })) return undefined
    return new Response('jianghu terminal server', { status: 200 })
  },

  websocket: {
    idleTimeout: 0,
    open(ws) {
      const cwd = ws.data.cwd
      const proc = Bun.spawn(SHELL_COMMAND, {
        cwd,
        env: {
          ...process.env,
          TERM: 'xterm-256color',
          CLICOLOR: '1',
          LANG: process.env.LANG || 'en_US.UTF-8',
        },
        stdin: 'pipe',
        stdout: 'pipe',
        stderr: 'pipe',
      })
      shells.set(ws, proc)
      pumpStream(proc.stdout, ws)
      pumpStream(proc.stderr, ws)
      proc.exited.then((code) => {
        if (ws.readyState === 1) {
          ws.send(new TextEncoder().encode(`\r\n\x1b[90m[进程已退出 · code ${code}]\x1b[0m\r\n`))
          try { ws.close() } catch { /* ignore */ }
        }
      })
    },

    message(ws, message) {
      const proc = shells.get(ws)
      if (!proc || !proc.stdin) return
      try {
        if (typeof message === 'string') {
          proc.stdin.write(message)
        } else {
          proc.stdin.write(message as Uint8Array)
        }
        proc.stdin.flush()
      } catch {
        /* shell gone */
      }
    },

    close(ws) {
      const proc = shells.get(ws)
      if (proc) {
        try { proc.kill() } catch { /* ignore */ }
        shells.delete(ws)
      }
    },
  },
})

console.log(`[terminal-server] listening on ws://${HOST}:${server.port}`)
