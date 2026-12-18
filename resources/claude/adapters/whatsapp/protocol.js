/**
 * Stub: WhatsApp adapter protocol.
 */
export async function startWhatsAppLoginWithQr() {
  return { qr: null, status: 'disabled', message: 'WhatsApp adapter not configured' }
}

export async function pollWhatsAppLoginWithQr() {
  return { status: 'disabled', message: 'WhatsApp adapter not configured' }
}

export async function logoutWhatsAppAuth() {
  return { ok: true }
}
