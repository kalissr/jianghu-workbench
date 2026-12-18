/**
 * Stub: WeChat adapter protocol.
 */
export const WECHAT_DEFAULT_BASE_URL = 'http://127.0.0.1:9000'

export async function startWechatLoginWithQr() {
  return { qr: null, status: 'disabled', message: 'WeChat adapter not configured' }
}

export async function pollWechatLoginWithQr() {
  return { status: 'disabled', message: 'WeChat adapter not configured' }
}
