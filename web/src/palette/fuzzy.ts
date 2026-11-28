// Small fuzzy matcher for the command palette: subsequence match with bonuses
// for word starts and consecutive runs. Deterministic, no dependencies.

export interface FuzzyResult {
  score: number;
  /** Indices of matched characters in the haystack (for highlighting). */
  positions: number[];
}

const WORD_BREAK = /[\s\-_/.:()[\]]/;

export function fuzzyMatch(query: string, text: string): FuzzyResult | null {
  const q = query.trim().toLowerCase();
  if (!q) return { score: 0, positions: [] };
  const t = text.toLowerCase();
  const positions: number[] = [];
  let score = 0;
  let ti = 0;
  let prev = -2;
  for (const ch of q) {
    if (ch === ' ') continue;
    const idx = t.indexOf(ch, ti);
    if (idx < 0) return null;
    let s = 1;
    if (idx === 0 || WORD_BREAK.test(t[idx - 1]!)) s += 8;
    if (idx === prev + 1) s += 5;
    s -= Math.min(3, (idx - ti) * 0.1);
    score += s;
    positions.push(idx);
    prev = idx;
    ti = idx + 1;
  }
  if (t.startsWith(q)) score += 10;
  else if (t.includes(q)) score += 5;
  score -= t.length * 0.01;
  return { score, positions };
}

export function fuzzyFilter<T>(query: string, items: T[], text: (t: T) => string, limit = 50): Array<{ item: T; match: FuzzyResult }> {
  const out: Array<{ item: T; match: FuzzyResult; i: number }> = [];
  items.forEach((item, i) => {
    const m = fuzzyMatch(query, text(item));
    if (m) out.push({ item, match: m, i });
  });
  out.sort((a, b) => b.match.score - a.match.score || a.i - b.i);
  return out.slice(0, limit).map(({ item, match }) => ({ item, match }));
}
