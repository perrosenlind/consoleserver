// Byte-safe base64 helpers. Never btoa() a JS string directly: it throws on
// anything outside Latin-1. Encode text with TextEncoder first.

const enc = new TextEncoder();

export function bytesToB64(bytes: Uint8Array): string {
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

export function b64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function textToB64(text: string): string {
  return bytesToB64(enc.encode(text));
}

export function textToBytes(text: string): Uint8Array {
  return enc.encode(text);
}
