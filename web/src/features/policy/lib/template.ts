// Notification template validation/preview (internal/app/notify/API.md).

import type { CsdEvent } from '../../../api/types';

export const EVENT_FIELDS = ['id', 'ts', 'severity', 'category', 'type', 'message', 'session_id', 'adapter_id', 'device_id', 'source'] as const;
export const RAW_FIELDS = ['data', 'json'] as const;

export const SAMPLE_EVENT: CsdEvent = {
  id: 'ev_0000000000000042',
  ts: '2026-01-02T03:04:05Z',
  severity: 'warning',
  category: 'trigger',
  type: 'trigger.fired',
  message: 'HA member "FGT-A" became primary',
  session_id: 's-1',
  adapter_id: 'a-1',
  device_id: 'd-1',
  source: 'TRIGGER',
  data: { trigger_id: 'trg_1', match: 'became primary', count: 3 },
};

export interface TemplateCheck {
  errors: string[];
  placeholders: string[];
  preview: string;
}

const PH = /\$\{([^}]*)\}/g;

function escapeJson(s: string): string {
  return JSON.stringify(s).slice(1, -1);
}

/** Validate placeholders; for JSON (webhook) templates also check the rendered body parses. */
export function checkTemplate(tpl: string, opts: { json: boolean; event?: CsdEvent }): TemplateCheck {
  const ev = opts.event ?? SAMPLE_EVENT;
  const errors: string[] = [];
  const placeholders: string[] = [];
  const open = (tpl.match(/\$\{/g) ?? []).length;
  const closed = (tpl.match(PH) ?? []).length;
  if (open > closed) errors.push('Unterminated ${…} placeholder');
  const preview = tpl.replace(PH, (_m, raw: string) => {
    const name = raw.trim();
    placeholders.push(name);
    if (!name.startsWith('event.')) {
      errors.push(`Unknown placeholder \${${name}} — use \${event.…}`);
      return '';
    }
    const key = name.slice('event.'.length);
    if (key === 'json') return JSON.stringify(ev);
    if (key === 'data') return JSON.stringify(ev.data ?? {});
    if (key.startsWith('data.')) {
      const k = key.slice(5);
      if (!k) {
        errors.push('Empty ${event.data.} key');
        return '';
      }
      const v = ev.data?.[k];
      if (v === undefined) return 'null';
      return typeof v === 'string' ? escapeJson(v) : JSON.stringify(v);
    }
    if ((EVENT_FIELDS as readonly string[]).includes(key)) {
      const v = (ev as unknown as Record<string, unknown>)[key];
      return v === undefined ? '' : opts.json ? escapeJson(String(v)) : String(v);
    }
    errors.push(`Unknown field \${${name}}`);
    return '';
  });
  if (opts.json && tpl.trim() && errors.length === 0) {
    try {
      JSON.parse(preview);
    } catch (e) {
      errors.push(`Rendered body is not valid JSON: ${(e as Error).message}`);
    }
  }
  return { errors, placeholders, preview: tpl.trim() ? preview : JSON.stringify(ev) };
}
