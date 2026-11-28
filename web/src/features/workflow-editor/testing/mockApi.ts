// Test helper: a real ApiClient whose fetch is served by the in-memory mock
// backend (mock/workflowsState.ts). Test-only; never imported by app code.

import { ApiClient } from '../../../api/client';
import { WorkflowMockState } from '../../../../mock/workflowsState';
import { createWorkflowApi, type WorkflowApi } from '../api';

export interface MockApi {
  api: WorkflowApi;
  client: ApiClient;
  state: WorkflowMockState;
  calls: { method: string; path: string; body: unknown }[];
  /** Paths that should fail with 500 (e.g. to test fallbacks). */
  failing: Set<string>;
}

export function mockApi(now: () => number = () => Date.now()): MockApi {
  const state = new WorkflowMockState(now);
  const calls: MockApi['calls'] = [];
  const failing = new Set<string>();
  const client = new ApiClient({
    clientId: 'test',
    fetch: async (input, init) => {
      const url = new URL(input, 'http://test');
      const method = init?.method ?? 'GET';
      const path = url.pathname.replace(/^\/api\/v1/, '');
      const body = init?.body ? JSON.parse(String(init.body)) : undefined;
      calls.push({ method, path, body });
      if (failing.has(path)) return new Response(JSON.stringify({ error: { code: 'internal', message: 'injected failure' } }), { status: 500 });
      if (path === '/devices') return new Response(JSON.stringify({ items: [{ id: 'd-1', name: 'FGT-LAB-A' }] }));
      if (path === '/groups') return new Response(JSON.stringify({ items: [{ id: 'g-1', name: 'Rack 1' }] }));
      const r = state.handle(method, path, url.searchParams, body);
      if (!r) return new Response(JSON.stringify({ error: { code: 'not_found', message: `no route ${method} ${path}` } }), { status: 404 });
      return new Response(r.body === undefined ? null : JSON.stringify(r.body), { status: r.status });
    },
  });
  return { api: createWorkflowApi(client), client, state, calls, failing };
}
