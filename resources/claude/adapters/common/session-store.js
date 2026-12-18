/**
 * Stub: SessionStore for IM adapter session mappings.
 * Full implementation lives in cc-haha adapters/common/.
 */
export class SessionStore {
  constructor() { this._map = new Map() }
  get(chatId) { return this._map.get(chatId) || null }
  set(chatId, sessionId) { this._map.set(chatId, sessionId) }
  deleteBySessionId(sessionId) {
    const removed = []
    for (const [k, v] of this._map) {
      if (v === sessionId) { this._map.delete(k); removed.push(k) }
    }
    return removed
  }
  listAll() { return [...this._map.entries()].map(([chatId, sessionId]) => ({ chatId, sessionId })) }
}
