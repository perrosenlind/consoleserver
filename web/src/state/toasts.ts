import { signal } from '@preact/signals';
import { errorText } from '../api/client';

export type ToastKind = 'info' | 'success' | 'warning' | 'error';

export interface Toast {
  id: number;
  kind: ToastKind;
  text: string;
}

export const MAX_TOASTS = 5;
export const toasts = signal<Toast[]>([]);
let nextId = 1;

export function toast(text: string, kind: ToastKind = 'info', ttlMs = kind === 'error' ? 8000 : 4000): number {
  const t: Toast = { id: nextId++, kind, text };
  toasts.value = [...toasts.value, t].slice(-MAX_TOASTS);
  if (ttlMs > 0) setTimeout(() => dismissToast(t.id), ttlMs);
  return t.id;
}

export function dismissToast(id: number): void {
  toasts.value = toasts.value.filter((t) => t.id !== id);
}

/** Toast an API/unknown error; approval_required is a warning, not an error. */
export function toastError(err: unknown, prefix?: string): void {
  const msg = (prefix ? prefix + ': ' : '') + errorText(err);
  const approval = typeof err === 'object' && err !== null && (err as { code?: string }).code === 'approval_required';
  toast(msg, approval ? 'warning' : 'error');
}

/** Run an async action, toasting failures. Returns undefined on error. */
export async function attempt<T>(fn: () => Promise<T>, prefix?: string): Promise<T | undefined> {
  try {
    return await fn();
  } catch (e) {
    toastError(e, prefix);
    return undefined;
  }
}
