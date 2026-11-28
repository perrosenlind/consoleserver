// Dev-only fake backend for the workflow editor (Vite plugin): workflows,
// catalog, schema, validate, dry-run, runs (simulated progress), macros and
// schedules. State and routing live in workflowsState.ts.
//
// Hook-up (vite.config.ts, mock mode):  plugins.push(workflowsMock())
// The plugin uses enforce: 'pre' so its middleware runs before mockBackend()'s
// catch-all 404. Paths it does not own fall through with next().

import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Plugin } from 'vite';
import { WorkflowMockState } from './workflowsState.ts';

export { WorkflowMockState };

async function readJson(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > 1 << 20) break;
    chunks.push(c as Buffer);
  }
  const s = Buffer.concat(chunks).toString('utf8');
  if (!s) return {};
  try {
    return JSON.parse(s);
  } catch {
    return {};
  }
}

export function workflowsMock(state = new WorkflowMockState()): Plugin {
  return {
    name: 'csd-mock-workflows',
    apply: 'serve',
    enforce: 'pre',
    configureServer(server) {
      server.middlewares.use((req: IncomingMessage, res: ServerResponse, next: () => void) => {
        const url = new URL(req.url ?? '/', 'http://mock');
        if (!/^\/api\/v1\/(workflows|runs|macros|schedules|secrets|network\/interfaces)(\/|$)/.test(url.pathname)) return next();
        const method = req.method ?? 'GET';
        void (method === 'GET' ? Promise.resolve({}) : readJson(req)).then((body) => {
          const r = state.handle(method, url.pathname.replace(/^\/api\/v1/, ''), url.searchParams, body);
          if (!r) return next();
          res.statusCode = r.status;
          if (r.body === undefined) return res.end();
          res.setHeader('Content-Type', 'application/json');
          res.end(JSON.stringify(r.body));
        });
      });
    },
  };
}
