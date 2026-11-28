// Process-wide service singletons. Tests swap them with setServices().

import { ApiClient } from '../api/client';
import { getClientId, safeLocalStorage } from '../api/clientId';
import { ApiWorkspaceStore, LocalWorkspaceStore, MemoryKV, type WorkspaceStore } from '../layout/store';
import { TerminalStream, type StreamHandlers, type WebSocketCtor } from '../stream/stream';
import type { ControllerDeps } from '../terminal/controller';

export interface Services {
  api: ApiClient;
  store: WorkspaceStore;
  /** Creates a session stream (overridable for tests). */
  openStream(sessionId: string, handlers: StreamHandlers): TerminalStream;
  /** xterm factory (tests inject a fake; undefined = real xterm.js). */
  createTerminal?: ControllerDeps['createTerminal'];
}

function defaultServices(): Services {
  const clientId = getClientId();
  const api = new ApiClient({ clientId });
  const kv = safeLocalStorage() ?? new MemoryKV();
  return {
    api,
    store: new ApiWorkspaceStore(api, new LocalWorkspaceStore(kv), kv),
    openStream(sessionId, handlers) {
      return new TerminalStream({
        url: (from) => api.streamUrl(sessionId, { from_seq: from }),
        WebSocket: globalThis.WebSocket as unknown as WebSocketCtor,
        handlers,
      });
    },
  };
}

let current: Services | null = null;

export function services(): Services {
  current ??= defaultServices();
  return current;
}

export function setServices(s: Partial<Services>): void {
  current = { ...services(), ...s };
}

export function api(): ApiClient {
  return services().api;
}
