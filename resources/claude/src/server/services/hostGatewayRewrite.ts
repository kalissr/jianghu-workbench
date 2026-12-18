/**
 * Host gateway URL rewrite.
 *
 * When the engine runs inside a Docker container, `127.0.0.1` / `localhost`
 * point at the container itself, not the host machine where a local model
 * gateway (e.g. http://127.0.0.1:8317) is listening. Docker Desktop exposes the
 * host as `host.docker.internal`, so outbound provider requests must rewrite
 * loopback hosts to reach the user's local gateway.
 *
 * Gated by JIANGHU_REWRITE_LOCALHOST=1 (set only in the container image) so the
 * same code is a no-op when the engine runs natively on the host.
 */

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '0.0.0.0'])

function rewriteEnabled(): boolean {
  return process.env.JIANGHU_REWRITE_LOCALHOST === '1'
}

function hostGateway(): string {
  return process.env.JIANGHU_HOST_GATEWAY?.trim() || 'host.docker.internal'
}

/**
 * Rewrite a loopback host in a full URL to the Docker host gateway. Returns the
 * input unchanged when rewriting is disabled, the input is not a full URL, or
 * the host is not a loopback address.
 */
export function rewriteLoopbackForContainer(rawUrl: string): string {
  if (!rewriteEnabled() || !rawUrl) return rawUrl
  try {
    const parsed = new URL(rawUrl)
    if (LOOPBACK_HOSTS.has(parsed.hostname)) {
      parsed.hostname = hostGateway()
      return parsed.toString()
    }
  } catch {
    // Not a parseable absolute URL — leave it untouched.
  }
  return rawUrl
}
