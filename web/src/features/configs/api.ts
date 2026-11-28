// /api/v1/configs endpoints (internal/app/configmgmt/API.md).

import type { Page } from '../../api/types';
import { api } from '../../state/services';
import { fetchText, getJson, type FetchFn } from '../files/api';
import type { CaptureRequest, Change, ChangeState, ConfigJob, ConfigMeta, DeployRequest, PreviewRequest } from './types';

const enc = encodeURIComponent;

export const configsApi = {
  captured: (deviceId: string) => api().listAll<ConfigMeta>('/configs/captured', { device_id: deviceId, limit: 200 }, 5),
  meta: (id: string) => api().get<ConfigMeta>(`/configs/captured/${enc(id)}`),
  content: (id: string, f?: FetchFn) => fetchText(`/configs/captured/${enc(id)}/content`, undefined, f).then((r) => ({ text: r.text, sha256: r.headers.get('X-Config-SHA256') ?? undefined })),
  capture: (r: CaptureRequest) => api().post<ConfigJob>('/configs/capture', r),
  preview: (r: PreviewRequest) => api().post<Change>('/configs/preview', r),
  deploy: (r: DeployRequest) => api().post<ConfigJob>('/configs/deploy', r),
  changes: (deviceId: string) => api().get<Page<Change>>('/configs/changes', { query: { device_id: deviceId, limit: 50 } }).then((p) => p?.items ?? []),
  change: (id: string) => api().get<Change>(`/configs/changes/${enc(id)}`),
  job: (id: string) => getJson<ConfigJob>(`/configs/jobs/${enc(id)}`),
  jobs: () => getJson<Page<ConfigJob>>('/configs/jobs').then((p) => p?.items ?? []),
};

/** Poll interval for capture/deploy jobs (tests shorten it). */
export const timing = { pollMs: 1000 };

export const TERMINAL_CHANGE: ChangeState[] = ['succeeded', 'rolled_back', 'rollback_failed'];

/** A change is settled when it can no longer move (failed is final once its job is done). */
export function changeSettled(c: Change, job?: ConfigJob | null): boolean {
  if (TERMINAL_CHANGE.includes(c.state)) return true;
  if (c.state === 'failed') return !job || job.state === 'succeeded' || job.state === 'failed';
  return false;
}
