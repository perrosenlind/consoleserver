// Vendor lookups shared by the highlighter and CLI assist: session vendor and
// highlight rules, cached per vendor so N panes of the same vendor fetch once.

import type { HighlightRule, SessionVendor, TerminalPlusApi } from './api';
import { GENERIC_RULES } from './highlight/highlighter';

const ruleCache = new Map<string, Promise<HighlightRule[]>>();

/** Highlight rules for a vendor; generic rules when vendor is empty or the lookup fails. */
export function loadHighlightRules(api: Pick<TerminalPlusApi, 'highlight'>, vendor: string | null | undefined): Promise<HighlightRule[]> {
  if (!vendor) return Promise.resolve(GENERIC_RULES);
  let p = ruleCache.get(vendor);
  if (!p) {
    p = api
      .highlight(vendor)
      .then((r) => (r.rules.length ? r.rules : GENERIC_RULES))
      .catch(() => {
        ruleCache.delete(vendor); // retry next time
        return GENERIC_RULES;
      });
    ruleCache.set(vendor, p);
  }
  return p;
}

export function clearRuleCache(): void {
  ruleCache.clear();
}

/** Session vendor or null (404 / not fingerprinted yet). */
export async function loadSessionVendor(api: Pick<TerminalPlusApi, 'sessionVendor'>, sessionId: string): Promise<SessionVendor | null> {
  try {
    const v = await api.sessionVendor(sessionId);
    return v?.vendor ? v : null;
  } catch {
    return null;
  }
}
