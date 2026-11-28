// Test-only: wires the real ApiClient, fetch and the XHR uploader to the
// in-memory mock backend (mock/files.ts). Never imported by app code.
//
// The mock is loaded through a non-literal dynamic import so the app's
// TypeScript program (types: vite/client only) never pulls in mock/files.ts
// and with it @types/node. MockLike is the surface the tests use.

import { ApiClient } from '../../api/client';
import { setServices } from '../../state/services';
import { setXhrFactory, type XhrLike } from './api';
import { resetFilesState } from './store';
import { resetAll } from '../../test/fakes';

type Rec = Record<string, unknown>;
interface Bytes {
  length: number;
  toString(enc?: string): string;
}
export interface MockRoute {
  status: number;
  body?: unknown;
  text?: string;
  headers?: Record<string, string>;
}
export interface MockLike {
  route(method: string, path: string, q: URLSearchParams, body: Rec, raw: unknown, headers: Record<string, string | undefined>): MockRoute | null;
  files: Map<string, { data: Bytes; mtime: number }>;
  put(path: string, data: string): void;
  exists(path: string): boolean;
  trash: { id: string; path: string; deleted_at: string }[];
  jobs: Rec[];
  services: Map<string, Rec>;
  configs: Rec[];
  changes: Map<string, Rec>;
  cfgJobs: Map<string, Rec>;
  tickConfigs(): void;
}

interface BufferCtor {
  from(v: ArrayBuffer | string): unknown;
}
const NodeBuffer = (globalThis as unknown as { Buffer: BufferCtor }).Buffer;
const MOCK_MODULE: string = '../../../mock/files.ts';

export interface Kit {
  mock: MockLike;
  calls: { method: string; path: string; body?: unknown; headers: Record<string, string> }[];
  fetch: (input: string, init?: RequestInit) => Promise<Response>;
  /** Pending XHR uploads; call .flush() to complete them. */
  xhrs: FakeXhr[];
}

export class FakeXhr implements XhrLike {
  method = '';
  url = '';
  headers: Record<string, string> = {};
  body: Blob | null = null;
  status = 0;
  responseText = '';
  aborted = false;
  upload: XhrLike['upload'] = { onprogress: null };
  onload: (() => void) | null = null;
  onerror: (() => void) | null = null;
  onabort: (() => void) | null = null;
  constructor(private kit: () => Kit) {}
  open(m: string, u: string) {
    this.method = m;
    this.url = u;
  }
  setRequestHeader(k: string, v: string) {
    this.headers[k.toLowerCase()] = v;
  }
  send(b: Blob) {
    this.body = b;
    this.kit().xhrs.push(this);
  }
  abort() {
    this.aborted = true;
    this.onabort?.();
  }
  fail() {
    this.onerror?.();
  }
  async flush() {
    const size = this.body?.size ?? 0;
    this.upload.onprogress?.({ loaded: Math.floor(size / 2), total: size, lengthComputable: true });
    const raw = NodeBuffer.from(await (this.body as Blob).arrayBuffer());
    const u = new URL(this.url, 'http://test');
    const r = this.kit().mock.route(this.method, u.pathname.replace(/^\/api\/v1/, ''), u.searchParams, {}, raw, this.headers);
    this.status = r?.status ?? 404;
    this.responseText = r?.text ?? JSON.stringify(r?.body ?? {});
    this.onload?.();
  }
}

export async function setupKit(): Promise<Kit> {
  resetAll();
  resetFilesState();
  const mod = (await import(/* @vite-ignore */ MOCK_MODULE)) as { FilesMock: new () => MockLike };
  const mock = new mod.FilesMock();
  const kit: Kit = {
    mock,
    calls: [],
    xhrs: [],
    fetch: async (input, init) => {
      const u = new URL(input, 'http://test');
      const method = init?.method ?? 'GET';
      const path = u.pathname.replace(/^\/api\/v1/, '');
      const headers: Record<string, string> = {};
      for (const [k, v] of Object.entries((init?.headers as Record<string, string>) ?? {})) headers[k.toLowerCase()] = v;
      const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
      kit.calls.push({ method, path: path + u.search, body: init?.body ? body : undefined, headers });
      const r = mock.route(method, path, u.searchParams, body, NodeBuffer.from(''), headers) ?? { status: 404, body: { error: { code: 'not_found', message: `no route ${method} ${path}` } } };
      const payload = r.text ?? (r.body === undefined ? null : JSON.stringify(r.body));
      return new Response(r.status === 204 ? null : payload, { status: r.status, headers: r.headers });
    },
  };
  setServices({ api: new ApiClient({ clientId: 'web-me', fetch: kit.fetch }) });
  globalThis.fetch = kit.fetch as typeof globalThis.fetch;
  setXhrFactory(() => new FakeXhr(() => kit));
  return kit;
}

/** Fake CodeMirror module: a textarea with the EditorHandle surface. */
export function fakeEditorModule() {
  const created: { el: HTMLTextAreaElement; searches: number; lang: string; destroyed: boolean }[] = [];
  return {
    created,
    module: {
      createEditor(o: { parent: HTMLElement; value: string; language: string; readOnly?: boolean; onChange?: (v: string) => void; onSave?: () => void }) {
        const el = document.createElement('textarea');
        el.value = o.value;
        el.readOnly = !!o.readOnly;
        el.setAttribute('aria-label', 'code');
        const rec = { el, searches: 0, lang: o.language, destroyed: false };
        created.push(rec);
        el.addEventListener('input', () => o.onChange?.(el.value));
        el.addEventListener('keydown', (e) => {
          if (e.key === 's' && (e.ctrlKey || e.metaKey)) o.onSave?.();
        });
        o.parent.appendChild(el);
        return {
          getValue: () => el.value,
          setValue: (v: string) => {
            el.value = v;
            o.onChange?.(v);
          },
          setLanguage: (l: string) => {
            rec.lang = l;
          },
          openSearch: () => {
            rec.searches++;
          },
          focus: () => el.focus(),
          destroy: () => {
            rec.destroyed = true;
            el.remove();
          },
        };
      },
    },
  };
}
