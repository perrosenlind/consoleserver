// Clipboard helpers. The async Clipboard API needs a secure context (HTTPS or
// localhost); csd may be reached over plain HTTP on a lab network, so fall
// back to execCommand for copy and to an in-app paste dialog for paste.

export async function copyText(text: string, nav: Navigator | undefined = globalThis.navigator, doc: Document | undefined = globalThis.document): Promise<boolean> {
  try {
    if (nav?.clipboard?.writeText) {
      await nav.clipboard.writeText(text);
      return true;
    }
  } catch {
    /* fall through */
  }
  if (!doc) return false;
  const ta = doc.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  doc.body.appendChild(ta);
  ta.select();
  let ok = false;
  try {
    ok = typeof doc.execCommand === 'function' && doc.execCommand('copy');
  } catch {
    ok = false;
  }
  ta.remove();
  return ok;
}

/** Returns null when clipboard reading is unavailable or denied. */
export async function readClipboard(nav: Navigator | undefined = globalThis.navigator): Promise<string | null> {
  try {
    if (nav?.clipboard?.readText) return await nav.clipboard.readText();
  } catch {
    /* denied */
  }
  return null;
}

/** Trigger a browser download of a text blob. */
export function downloadText(name: string, text: string, mime = 'text/plain;charset=utf-8', doc: Document = document): void {
  const url = URL.createObjectURL(new Blob([text], { type: mime }));
  downloadUrl(name, url, doc);
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

export function downloadUrl(name: string, url: string, doc: Document = document): void {
  const a = doc.createElement('a');
  a.href = url;
  a.download = name;
  a.rel = 'noopener';
  doc.body.appendChild(a);
  a.click();
  a.remove();
}
