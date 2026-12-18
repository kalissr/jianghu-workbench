import * as fs from 'fs/promises'
import * as path from 'path'
import { randomBytes } from 'node:crypto'

function errnoCode(error: unknown): string | undefined {
  return error && typeof error === 'object' && 'code' in error && typeof error.code === 'string'
    ? error.code
    : undefined
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

function isTransientWinLock(error: unknown): boolean {
  const code = errnoCode(error)
  return code === 'EPERM' || code === 'EACCES' || code === 'EBUSY'
}

/**
 * Replace dest with src. On Windows, rename-over-existing often EPERM/hangs
 * (Defender, Search Indexer, leftover handles). Prefer copy+unlink there.
 */
async function replaceFile(src: string, dest: string): Promise<void> {
  if (process.platform !== 'win32') {
    await fs.rename(src, dest)
    return
  }

  const started = Date.now()
  let lastError: unknown
  while (Date.now() - started < 4000) {
    try {
      await fs.copyFile(src, dest)
      await fs.unlink(src).catch(() => {})
      return
    } catch (error) {
      lastError = error
      if (!isTransientWinLock(error)) throw error
      await sleep(40)
    }
  }
  throw lastError
}

export async function writeJsonFileAtomically(filePath: string, value: unknown): Promise<void> {
  await fs.mkdir(path.dirname(filePath), { recursive: true })
  const tmpFile = `${filePath}.tmp.${process.pid}.${Date.now()}.${randomBytes(4).toString('hex')}`
  const contents = `${JSON.stringify(value, null, 2)}\n`
  try {
    await fs.writeFile(tmpFile, contents, 'utf-8')
    await replaceFile(tmpFile, filePath)
  } catch (error) {
    await fs.unlink(tmpFile).catch(() => {})
    throw error
  }
}
