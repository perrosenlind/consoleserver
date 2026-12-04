// Auth endpoints (ADR-028 §9) on top of the shared ApiClient.

import { api } from '../state/services';
import type {
  AuthProviders,
  AuthSessionItem,
  AuthSettings,
  AuthUser,
  AuthUserInput,
  CeremonyStart,
  LoginResult,
  Me,
  PasskeyItem,
  Role,
  TokenCreated,
  TokenItem,
} from './types';

const enc = encodeURIComponent;
type Json = Record<string, unknown>;

export const authApi = {
  providers: () => api().get<AuthProviders>('/auth/providers'),
  me: () => api().get<Me>('/auth/me'),
  login: (username: string, password: string, provider?: string) => api().post<LoginResult>('/auth/login', { username, password, ...(provider ? { provider } : {}) }),
  passkeyLoginBegin: () => api().post<CeremonyStart>('/auth/login/passkey/begin', {}),
  passkeyLoginFinish: (ceremony_id: string, credential: Json) => api().post<{ status: 'ok'; user: Me }>('/auth/login/passkey/finish', { ceremony_id, credential }),
  logout: () => api().post<void>('/auth/logout', {}),
  changePassword: (current_password: string, new_password: string) => api().post<void>('/auth/me/password', { current_password, new_password }),
  reverify: (password: string) => api().post<void>('/auth/me/reverify', { password }),

  passkeys: () => api().get<{ items: PasskeyItem[] }>('/auth/me/passkeys').then((r) => r?.items ?? []),
  passkeyBegin: (name: string) => api().post<CeremonyStart>('/auth/me/passkeys/begin', { name }),
  passkeyFinish: (ceremony_id: string, credential: Json) => api().post<PasskeyItem>('/auth/me/passkeys/finish', { ceremony_id, credential }),
  renamePasskey: (id: string, name: string) => api().patch<PasskeyItem>(`/auth/me/passkeys/${enc(id)}`, { name }),
  deletePasskey: (id: string) => api().del(`/auth/me/passkeys/${enc(id)}`),

  tokens: () => api().get<{ items: TokenItem[] }>('/auth/me/tokens').then((r) => r?.items ?? []),
  createToken: (b: { name: string; role?: Role; expires_in_days?: number }) => api().post<TokenCreated>('/auth/me/tokens', b),
  revokeToken: (id: string) => api().del(`/auth/me/tokens/${enc(id)}`),

  sessions: () => api().get<{ items: AuthSessionItem[] }>('/auth/me/sessions').then((r) => r?.items ?? []),
  revokeSession: (id: string) => api().del(`/auth/me/sessions/${enc(id)}`),

  users: () => api().get<{ items: AuthUser[] }>('/auth/users').then((r) => r?.items ?? []),
  createUser: (u: AuthUserInput) => api().post<{ user: AuthUser; initial_password?: string }>('/auth/users', u),
  patchUser: (id: string, p: { display_name?: string; role?: Role; disabled?: boolean }) => api().patch<AuthUser>(`/auth/users/${enc(id)}`, p),
  deleteUser: (id: string) => api().del(`/auth/users/${enc(id)}`),
  resetPassword: (id: string, password?: string) => api().post<{ initial_password?: string }>(`/auth/users/${enc(id)}/password`, password ? { password } : {}),
  userPasskeys: (id: string) => api().get<{ items: PasskeyItem[] }>(`/auth/users/${enc(id)}/passkeys`).then((r) => r?.items ?? []),
  deleteUserPasskey: (id: string, pid: string) => api().del(`/auth/users/${enc(id)}/passkeys/${enc(pid)}`),

  settings: () => api().get<AuthSettings>('/auth/settings'),
  putSettings: (s: AuthSettings) => api().put<AuthSettings>('/auth/settings', s),
};
