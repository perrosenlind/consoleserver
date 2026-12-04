// WebAuthn glue: base64url <-> ArrayBuffer conversion, option decoding and credential
// serialisation (the PublicKeyCredential.toJSON() shape, ADR-028 §9). Written by hand
// so it works in browsers without parseCreationOptionsFromJSON/toJSON.

export function bufToB64u(buf: ArrayBuffer | ArrayBufferView | null | undefined): string {
  if (!buf) return '';
  const bytes = ArrayBuffer.isView(buf) ? new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength) : new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Tolerant decode: accepts base64url or base64, with or without padding. */
export function b64uToBuf(s: string): ArrayBuffer {
  let b = s.replace(/-/g, '+').replace(/_/g, '/').replace(/[\s=]+/g, '');
  while (b.length % 4) b += '=';
  const bin = atob(b);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

type Json = Record<string, unknown>;

function decodeDescriptors(list: unknown): Json[] | undefined {
  if (!Array.isArray(list)) return undefined;
  return list.map((d) => ({ ...(d as Json), id: b64uToBuf(String((d as Json).id ?? '')) }));
}

/** Server JSON creation options -> PublicKeyCredentialCreationOptions. */
export function decodeCreationOptions(pk: Json): PublicKeyCredentialCreationOptions {
  const user = pk.user as Json;
  const out: Json = { ...pk, challenge: b64uToBuf(String(pk.challenge)), user: { ...user, id: b64uToBuf(String(user.id)) } };
  const ex = decodeDescriptors(pk.excludeCredentials);
  if (ex) out.excludeCredentials = ex;
  return out as unknown as PublicKeyCredentialCreationOptions;
}

/** Server JSON request options -> PublicKeyCredentialRequestOptions. */
export function decodeRequestOptions(pk: Json): PublicKeyCredentialRequestOptions {
  const out: Json = { ...pk, challenge: b64uToBuf(String(pk.challenge)) };
  const al = decodeDescriptors(pk.allowCredentials);
  if (al) out.allowCredentials = al;
  return out as unknown as PublicKeyCredentialRequestOptions;
}

/** Serialises a created/asserted credential to the JSON shape the server expects. */
export function credentialToJSON(cred: PublicKeyCredential): Json {
  const base: Json = {
    id: cred.id,
    rawId: bufToB64u(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
    clientExtensionResults: typeof cred.getClientExtensionResults === 'function' ? cred.getClientExtensionResults() : {},
  };
  const r = cred.response as AuthenticatorAttestationResponse & AuthenticatorAssertionResponse;
  if ('attestationObject' in r && r.attestationObject) {
    base.response = {
      clientDataJSON: bufToB64u(r.clientDataJSON),
      attestationObject: bufToB64u(r.attestationObject),
      transports: typeof r.getTransports === 'function' ? r.getTransports() : [],
    };
  } else {
    base.response = {
      clientDataJSON: bufToB64u(r.clientDataJSON),
      authenticatorData: bufToB64u(r.authenticatorData),
      signature: bufToB64u(r.signature),
      userHandle: r.userHandle ? bufToB64u(r.userHandle) : undefined,
    };
  }
  return base;
}

export function passkeysSupported(): boolean {
  return typeof globalThis.PublicKeyCredential !== 'undefined' && !!globalThis.navigator?.credentials;
}

export async function conditionalMediationAvailable(): Promise<boolean> {
  const PKC = globalThis.PublicKeyCredential as unknown as { isConditionalMediationAvailable?: () => Promise<boolean> } | undefined;
  try {
    return !!PKC?.isConditionalMediationAvailable && (await PKC.isConditionalMediationAvailable());
  } catch {
    return false;
  }
}

export function isAbort(e: unknown): boolean {
  return (e as { name?: string })?.name === 'AbortError';
}

/** Human text for a failed navigator.credentials call (user cancel, timeout, unsupported...). */
export function webauthnErrorText(e: unknown): string {
  const n = (e as { name?: string })?.name;
  if (n === 'NotAllowedError') return 'Passkey request was cancelled or timed out.';
  if (n === 'InvalidStateError') return 'This authenticator is already registered.';
  if (n === 'SecurityError') return 'The browser refused the passkey request for this address (it needs the configured hostname and a trusted HTTPS certificate).';
  if (n === 'NotSupportedError') return 'This browser or device does not support the requested passkey type.';
  return e instanceof Error ? e.message : String(e);
}

export async function getAssertion(options: { publicKey: Json }, opts: { signal?: AbortSignal; conditional?: boolean } = {}): Promise<Json> {
  if (!passkeysSupported()) throw new Error('Passkeys are not supported by this browser or page.');
  const cred = (await navigator.credentials.get({
    publicKey: decodeRequestOptions(options.publicKey),
    signal: opts.signal,
    ...(opts.conditional ? { mediation: 'conditional' as CredentialMediationRequirement } : {}),
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error('No passkey was selected.');
  return credentialToJSON(cred);
}

export async function createCredential(options: { publicKey: Json }, signal?: AbortSignal): Promise<Json> {
  if (!passkeysSupported()) throw new Error('Passkeys are not supported by this browser or page.');
  const cred = (await navigator.credentials.create({ publicKey: decodeCreationOptions(options.publicKey), signal })) as PublicKeyCredential | null;
  if (!cred) throw new Error('No passkey was created.');
  return credentialToJSON(cred);
}
