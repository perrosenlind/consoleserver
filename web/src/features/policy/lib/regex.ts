// Client-side approximation of Go RE2 patterns for live testers.
//
// The backend is authoritative (RE2 semantics); this only powers instant
// feedback while typing. Leading inline flag groups like "(?i)" / "(?is)" are
// mapped to JS flags; RE2-only constructs JS cannot parse produce an error the
// tester shows next to a "test on server" button.

export interface CompiledPattern {
  re: RegExp | null;
  error: string | null;
}

const RE2_ONLY = [/\\[AzQE]/, /\(\?P</, /\[\[:[a-z]+:\]\]/, /\\p\{[A-Z][a-z]*\}/];

/** Convert a Go/RE2 pattern to a JS RegExp (global). */
export function compileGoRegex(pattern: string, extraFlags = ''): CompiledPattern {
  if (!pattern) return { re: null, error: 'Pattern is empty' };
  if (pattern.length > 1024) return { re: null, error: 'Pattern longer than 1024 bytes' };
  let src = pattern;
  let flags = 'g' + extraFlags;
  for (;;) {
    const m = /^\(\?([imsU]+)\)/.exec(src);
    if (!m) break;
    for (const f of m[1]!) {
      if (f === 'U') return { re: null, error: 'Flag U (ungreedy) is RE2-only — use the server tester' };
      if (!flags.includes(f)) flags += f;
    }
    src = src.slice(m[0].length);
  }
  // RE2 named groups (?P<name>…) → JS (?<name>…)
  src = src.replace(/\(\?P</g, '(?<');
  for (const r of RE2_ONLY) {
    if (r.test(src)) return { re: null, error: 'Uses RE2-only syntax — use the server tester' };
  }
  if (/\(\?(?:[=!]|<[=!])/.test(src)) {
    return { re: null, error: 'Lookaround is not supported by RE2' };
  }
  if (/\\[1-9]/.test(src)) return { re: null, error: 'Backreferences are not supported by RE2' };
  try {
    return { re: new RegExp(src, flags), error: null };
  } catch (e) {
    return { re: null, error: (e as Error).message.replace(/^Invalid regular expression: /, '') };
  }
}

export interface LineMatch {
  line: string;
  index: number;
  matched: boolean;
  /** [start,end) spans of every match in the line. */
  spans: [number, number][];
  groups: string[];
}

/** Match each sample line against the pattern (or literal when literal=true). */
export function testLines(pattern: string, sample: string, opts: { literal?: boolean; caseInsensitive?: boolean } = {}): { error: string | null; results: LineMatch[] } {
  const lines = sample.split(/\r?\n/);
  if (opts.literal) {
    const needle = opts.caseInsensitive ? pattern.toLowerCase() : pattern;
    return {
      error: pattern ? null : 'Pattern is empty',
      results: lines.map((line, index) => {
        const hay = opts.caseInsensitive ? line.toLowerCase() : line;
        const spans: [number, number][] = [];
        if (needle) {
          let i = hay.indexOf(needle);
          while (i >= 0) {
            spans.push([i, i + needle.length]);
            i = hay.indexOf(needle, i + needle.length);
          }
        }
        return { line, index, matched: spans.length > 0, spans, groups: [] };
      }),
    };
  }
  const c = compileGoRegex(pattern, opts.caseInsensitive ? 'i' : '');
  if (!c.re) return { error: c.error, results: lines.map((line, index) => ({ line, index, matched: false, spans: [], groups: [] })) };
  const re = c.re;
  return {
    error: null,
    results: lines.map((line, index) => {
      const spans: [number, number][] = [];
      let groups: string[] = [];
      re.lastIndex = 0;
      let m: RegExpExecArray | null;
      let guard = 0;
      while ((m = re.exec(line)) !== null && guard++ < 1000) {
        if (spans.length === 0) groups = m.slice(1).map((g) => g ?? '');
        spans.push([m.index, m.index + m[0].length]);
        if (m[0].length === 0) re.lastIndex++;
      }
      return { line, index, matched: spans.length > 0, spans, groups };
    }),
  };
}

export const DEFAULT_REPLACEMENT = '«redacted»';

export interface RedactRule {
  pattern: string;
  enabled?: boolean;
  replacement?: string;
}

/**
 * Apply redaction rules the way internal/app/redact does: each match
 * contributes group 1 when present and participating, else the whole match;
 * intervals from all rules are merged before replacing.
 */
export function redactPreview(rules: RedactRule[], text: string): { text: string; count: number; errors: string[] } {
  const iv: [number, number, string][] = [];
  const errors: string[] = [];
  for (const r of rules) {
    if (r.enabled === false) continue;
    const c = compileGoRegex(r.pattern, 'd');
    if (!c.re) {
      errors.push(`${r.pattern}: ${c.error}`);
      continue;
    }
    let m: RegExpExecArray | null;
    let guard = 0;
    c.re.lastIndex = 0;
    while ((m = c.re.exec(text)) !== null && guard++ < 10000) {
      const ind = (m as RegExpExecArray & { indices?: ([number, number] | undefined)[] }).indices;
      const g1 = ind?.[1];
      const span = g1 ?? ind?.[0] ?? [m.index, m.index + m[0].length];
      if (span[1] > span[0]) iv.push([span[0], span[1], r.replacement || DEFAULT_REPLACEMENT]);
      if (m[0].length === 0) c.re.lastIndex++;
    }
  }
  iv.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
  const merged: [number, number, string][] = [];
  for (const x of iv) {
    const last = merged[merged.length - 1];
    if (last && x[0] <= last[1]) last[1] = Math.max(last[1], x[1]);
    else merged.push([x[0], x[1], x[2]]);
  }
  let out = '';
  let pos = 0;
  for (const [s, e, rep] of merged) {
    out += text.slice(pos, s) + rep;
    pos = e;
  }
  out += text.slice(pos);
  return { text: out, count: merged.length, errors };
}
