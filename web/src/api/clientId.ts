// Persistent web client id. Shared by REST (X-CSD-Client-Id) and the
// WebSocket (client_id=), because the broker matches the exclusive TX owner
// and the config-lock holder by client id, and WS pings keep the lock lease
// alive for that id. Pop-out windows share localStorage, so they share it too.

export const CLIENT_ID_KEY = 'csd.clientId';

export interface KV {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

function randomId(): string {
  const c = globalThis.crypto;
  if (c && typeof c.randomUUID === 'function') return c.randomUUID();
  const bytes = new Uint8Array(16);
  if (c && typeof c.getRandomValues === 'function') c.getRandomValues(bytes);
  else for (let i = 0; i < 16; i++) bytes[i] = Math.floor(Math.random() * 256);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

let memoryId: string | null = null;

export function getClientId(storage: KV | null = safeLocalStorage()): string {
  if (storage) {
    try {
      const existing = storage.getItem(CLIENT_ID_KEY);
      if (existing) return existing;
      const id = 'web-' + randomId();
      storage.setItem(CLIENT_ID_KEY, id);
      return id;
    } catch {
      // fall through to memory id (private mode, blocked storage)
    }
  }
  memoryId ??= 'web-' + randomId();
  return memoryId;
}

export function safeLocalStorage(): KV | null {
  try {
    return typeof localStorage !== 'undefined' ? localStorage : null;
  } catch {
    return null;
  }
}
