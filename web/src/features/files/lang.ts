// Editor language mapping. Kept out of cm.ts so callers can use it without
// pulling CodeMirror into the main bundle.

export type Lang = 'config' | 'shell' | 'python' | 'json' | 'yaml' | 'toml' | 'ini' | 'plaintext';

/** Map the backend's detected language (files API `language`) to an editor mode. */
export function langFor(language: string | undefined, path = ''): Lang {
  const l = (language ?? '').toLowerCase();
  if (['config', 'routeros', 'tcl'].includes(l)) return 'config';
  if (['shell', 'bash', 'sh'].includes(l)) return 'shell';
  if (l === 'python') return 'python';
  if (l === 'json') return 'json';
  if (l === 'yaml') return 'yaml';
  if (l === 'toml') return 'toml';
  if (l === 'ini') return 'ini';
  const ext = path.toLowerCase().split('.').pop() ?? '';
  if (['conf', 'cfg', 'rsc', 'txt'].includes(ext) && path.startsWith('configs/')) return 'config';
  if (['conf', 'cfg', 'rsc'].includes(ext)) return 'config';
  if (['sh', 'bash'].includes(ext)) return 'shell';
  if (ext === 'py') return 'python';
  if (ext === 'json') return 'json';
  if (['yml', 'yaml'].includes(ext)) return 'yaml';
  return 'plaintext';
}
