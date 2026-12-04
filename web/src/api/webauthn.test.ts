import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  b64uToBuf,
  bufToB64u,
  conditionalMediationAvailable,
  createCredential,
  credentialToJSON,
  decodeCreationOptions,
  decodeRequestOptions,
  getAssertion,
  isAbort,
  passkeysSupported,
  webauthnErrorText,
} from './webauthn';

const bytes = (...n: number[]) => new Uint8Array(n).buffer;
const arr = (b: ArrayBuffer | BufferSource) => [...new Uint8Array(b as ArrayBuffer)];

function setCredentials(c: unknown) {
  Object.defineProperty(navigator, 'credentials', { value: c, configurable: true });
}

afterEach(() => {
  vi.unstubAllGlobals();
  // jsdom has no navigator.credentials of its own: remove the stub.
  delete (navigator as unknown as Record<string, unknown>)['credentials'];
});

describe('base64url', () => {
  it('round-trips arbitrary bytes without padding or +/', () => {
    const raw = new Uint8Array(256).map((_, i) => i);
    const s = bufToB64u(raw);
    expect(s).not.toMatch(/[+/=]/);
    expect(arr(b64uToBuf(s))).toEqual([...raw]);
  });
  it('decodes tolerant input (padding, standard alphabet, whitespace)', () => {
    expect(arr(b64uToBuf('-_8'))).toEqual([251, 255]);
    expect(arr(b64uToBuf('+/8='))).toEqual([251, 255]);
    expect(arr(b64uToBuf('AQID\n'))).toEqual([1, 2, 3]);
  });
  it('encodes views honouring offset and null input', () => {
    const view = new Uint8Array([9, 1, 2, 3, 9]).subarray(1, 4);
    expect(bufToB64u(view)).toBe('AQID');
    expect(bufToB64u(null)).toBe('');
    expect(bufToB64u(undefined)).toBe('');
  });
  it('handles buffers larger than the chunk size', () => {
    const big = new Uint8Array(0x8000 * 2 + 5).fill(65);
    expect(arr(b64uToBuf(bufToB64u(big)))).toHaveLength(big.length);
  });
});

describe('option decoding', () => {
  it('decodes creation options: challenge, user.id and excludeCredentials', () => {
    const o = decodeCreationOptions({
      challenge: 'AQID',
      rp: { id: 'csd.example.net', name: 'csd' },
      user: { id: 'BAUG', name: 'admin', displayName: 'Admin' },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      excludeCredentials: [{ type: 'public-key', id: 'BwgJ', transports: ['usb'] }],
    });
    expect(arr(o.challenge)).toEqual([1, 2, 3]);
    expect(arr(o.user.id)).toEqual([4, 5, 6]);
    expect(o.user.name).toBe('admin');
    expect(arr(o.excludeCredentials![0]!.id)).toEqual([7, 8, 9]);
    expect(o.excludeCredentials![0]!.transports).toEqual(['usb']);
    expect(o.rp.id).toBe('csd.example.net');
  });
  it('leaves absent excludeCredentials absent', () => {
    const o = decodeCreationOptions({ challenge: 'AQ', user: { id: 'AQ', name: 'a', displayName: 'a' } });
    expect(o.excludeCredentials).toBeUndefined();
  });
  it('decodes request options with empty and populated allowCredentials', () => {
    const a = decodeRequestOptions({ challenge: 'AQID', rpId: 'x', allowCredentials: [] });
    expect(arr(a.challenge)).toEqual([1, 2, 3]);
    expect(a.allowCredentials).toEqual([]);
    const b = decodeRequestOptions({ challenge: 'AQID', allowCredentials: [{ type: 'public-key', id: 'BAUG' }] });
    expect(arr(b.allowCredentials![0]!.id)).toEqual([4, 5, 6]);
    expect(decodeRequestOptions({ challenge: 'AQ' }).allowCredentials).toBeUndefined();
  });
});

const attestation = () =>
  ({
    id: 'cred-id',
    rawId: bytes(1, 2, 3),
    type: 'public-key',
    authenticatorAttachment: 'platform',
    getClientExtensionResults: () => ({ credProps: { rk: true } }),
    response: { clientDataJSON: bytes(4), attestationObject: bytes(5, 6), getTransports: () => ['internal'] },
  }) as unknown as PublicKeyCredential;

const assertion = (userHandle: ArrayBuffer | null) =>
  ({
    id: 'cred-id',
    rawId: bytes(1, 2, 3),
    type: 'public-key',
    authenticatorAttachment: null,
    getClientExtensionResults: () => ({}),
    response: { clientDataJSON: bytes(4), authenticatorData: bytes(7), signature: bytes(8, 9), userHandle },
  }) as unknown as PublicKeyCredential;

describe('credentialToJSON', () => {
  it('serialises an attestation (registration) credential', () => {
    expect(credentialToJSON(attestation())).toEqual({
      id: 'cred-id',
      rawId: 'AQID',
      type: 'public-key',
      authenticatorAttachment: 'platform',
      clientExtensionResults: { credProps: { rk: true } },
      response: { clientDataJSON: 'BA', attestationObject: 'BQY', transports: ['internal'] },
    });
  });
  it('serialises an assertion with and without a user handle', () => {
    const a = credentialToJSON(assertion(bytes(1)));
    expect(a.response).toEqual({ clientDataJSON: 'BA', authenticatorData: 'Bw', signature: 'CAk', userHandle: 'AQ' });
    expect(a.authenticatorAttachment).toBeUndefined();
    expect((credentialToJSON(assertion(null)).response as Record<string, unknown>).userHandle).toBeUndefined();
  });
  it('tolerates browsers without getTransports / getClientExtensionResults', () => {
    const c = attestation() as unknown as Record<string, unknown>;
    delete c.getClientExtensionResults;
    delete (c.response as Record<string, unknown>).getTransports;
    const j = credentialToJSON(c as unknown as PublicKeyCredential);
    expect(j.clientExtensionResults).toEqual({});
    expect((j.response as Record<string, unknown>).transports).toEqual([]);
  });
});

describe('navigator.credentials wrappers', () => {
  it('reports unsupported when PublicKeyCredential or credentials is missing', async () => {
    expect(passkeysSupported()).toBe(false);
    await expect(getAssertion({ publicKey: { challenge: 'AQ' } })).rejects.toThrow(/not supported/);
    await expect(createCredential({ publicKey: {} })).rejects.toThrow(/not supported/);
  });

  it('getAssertion decodes options, passes the abort signal and conditional mediation', async () => {
    const get = vi.fn().mockResolvedValue(assertion(null));
    setCredentials({ get });
    vi.stubGlobal('PublicKeyCredential', class {});
    const ac = new AbortController();
    const j = await getAssertion({ publicKey: { challenge: 'AQID', allowCredentials: [] } }, { signal: ac.signal, conditional: true });
    const arg = get.mock.calls[0]![0] as { publicKey: PublicKeyCredentialRequestOptions; signal: AbortSignal; mediation: string };
    expect(arr(arg.publicKey.challenge)).toEqual([1, 2, 3]);
    expect(arg.signal).toBe(ac.signal);
    expect(arg.mediation).toBe('conditional');
    expect(j.rawId).toBe('AQID');
  });

  it('getAssertion omits mediation for the explicit flow and rejects a null result', async () => {
    const get = vi.fn().mockResolvedValueOnce(null).mockResolvedValueOnce(assertion(null));
    setCredentials({ get });
    vi.stubGlobal('PublicKeyCredential', class {});
    await expect(getAssertion({ publicKey: { challenge: 'AQ' } })).rejects.toThrow(/No passkey/);
    await getAssertion({ publicKey: { challenge: 'AQ' } });
    expect('mediation' in (get.mock.calls[1]![0] as object)).toBe(false);
  });

  it('createCredential decodes options and serialises the result', async () => {
    const create = vi.fn().mockResolvedValue(attestation());
    setCredentials({ create });
    vi.stubGlobal('PublicKeyCredential', class {});
    const j = await createCredential({ publicKey: { challenge: 'AQID', user: { id: 'BAUG', name: 'a', displayName: 'a' } } });
    expect(arr((create.mock.calls[0]![0] as { publicKey: PublicKeyCredentialCreationOptions }).publicKey.user.id)).toEqual([4, 5, 6]);
    expect((j.response as Record<string, unknown>).attestationObject).toBe('BQY');
    create.mockResolvedValueOnce(null);
    await expect(createCredential({ publicKey: { challenge: 'AQ', user: { id: 'AQ', name: 'a', displayName: 'a' } } })).rejects.toThrow(/No passkey was created/);
  });

  it('conditionalMediationAvailable handles missing, true and throwing implementations', async () => {
    expect(await conditionalMediationAvailable()).toBe(false);
    vi.stubGlobal('PublicKeyCredential', { isConditionalMediationAvailable: async () => true });
    expect(await conditionalMediationAvailable()).toBe(true);
    vi.stubGlobal('PublicKeyCredential', {
      isConditionalMediationAvailable: async () => {
        throw new Error('x');
      },
    });
    expect(await conditionalMediationAvailable()).toBe(false);
  });
});

describe('errors', () => {
  it('maps DOMException names to guidance', () => {
    expect(webauthnErrorText({ name: 'NotAllowedError' })).toMatch(/cancelled/);
    expect(webauthnErrorText({ name: 'InvalidStateError' })).toMatch(/already registered/);
    expect(webauthnErrorText({ name: 'SecurityError' })).toMatch(/trusted HTTPS/);
    expect(webauthnErrorText({ name: 'NotSupportedError' })).toMatch(/does not support/);
    expect(webauthnErrorText(new Error('boom'))).toBe('boom');
    expect(webauthnErrorText('str')).toBe('str');
  });
  it('detects aborts', () => {
    expect(isAbort({ name: 'AbortError' })).toBe(true);
    expect(isAbort(new Error('x'))).toBe(false);
    expect(isAbort(null)).toBe(false);
  });
});
