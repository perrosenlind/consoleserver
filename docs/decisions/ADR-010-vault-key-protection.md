# ADR-010: Secrets vault key protection without TPM (agent-held KEK, envelope encryption)

| Field | Value |
|---|---|
| Status | proposed |
| Date | 2026-11-28 |
| Requirements | §70, §71, §79, §90 |
| Related | ADR-005 (PKI) in [`01-architecture.md`](../01-architecture.md); [ADR-011](ADR-011-credential-delivery-to-broker.md) |
| Affects | secrets service, host agent `vault/` endpoints, [`04`](../04-threat-model.md), [`05`](../05-data-model.md), [`09`](../09-host-agent-api.md), [`12`](../12-storage.md) |

## Context

§71 requires a centralized encrypted vault with write-only semantics and "No TPM/USB key requirement;
software protection on the host". §79 requires unattended restart: SSH profiles and Wi-Fi AP passphrases
must work after power loss, so a boot-time passphrase cannot be mandatory.

The vault lives at `/var/lib/csd/vault/` (owner `csd`, 0700, see [`02-interfaces.md`](../02-interfaces.md) §1).
If the key sits next to the ciphertext under the same user, any file-read bug in the `csd` user context
discloses everything. Examples: path traversal in the file manager, a backup of the state dir, a
mis-scoped plugin filesystem grant.

## Options

| # | Option | Pros | Cons |
|---|---|---|---|
| A | Key file in `/var/lib/csd/vault/` (csd 0600) | Simple | Same trust domain as the ciphertext; copied by naive state-dir backups |
| B | KEK held by the **host agent** in a root-only file; the app holds only a wrapped DEK and asks the agent to unwrap it at startup | A `csd`-user file read never yields the key; copies of the state dir are useless without the root file; no TPM | The agent must be up before the secrets service can start; one more agent endpoint |
| C | Mandatory operator passphrase at boot | Strongest protection at rest | Breaks unattended restart (§79) |

## Decision (proposed)

Option B, with an optional C mode.

**Keys**
- **KEK:** 256-bit random, stored in `/var/lib/csd/pki/vault.kek` (root:root 0600), created by
  `csd-agent pki init`.
- **DEK:** 256-bit random, stored only in wrapped form as `vault/dek.wrapped`. It is wrapped with
  XChaCha20-Poly1305 under the KEK, with AAD = `"csd-vault-dek-v1"||vault_id`.

**Unwrapping**
- Agent endpoint `POST /agent/v1/vault/unwrap` returns the DEK over mTLS. Only the `app` identity may call
  it; calls are rate-limited and audited.
- The app keeps the DEK in memory only. It uses `mlock` on a best-effort basis and never logs it. Core dumps
  are prevented with `RLIMIT_CORE=0` and `PR_SET_DUMPABLE=0`.

**Secrets**
- Each secret is encrypted with XChaCha20-Poly1305 under the DEK, with a random 24-byte nonce and
  AAD = `secret_id||version`.

**Rotation**
- `POST /agent/v1/vault/rewrap` rewraps the DEK under a new KEK.
- DEK rotation is done by the secrets service, which re-encrypts every secret.

**Optional sealed mode** (default off)
- The operator sets a passphrase. The KEK is then additionally wrapped with argon2id(passphrase) and is not
  stored in clear.
- After boot the vault stays `sealed` until it is unlocked from the Web UI or the recovery UI.
- Features that need secrets report `unavailable: vault sealed` while the vault is sealed.

**Backups**
- Backups never contain the KEK or the DEK. Secrets are re-encrypted with the export passphrase (doc 12).

## Consequences

- A root compromise or a disclosure of app memory still yields every secret. Doc 04 records this as a
  residual risk.
- Only the app can decrypt secrets. Services the agent runs that need a secret (for example a persistent
  hostapd AP passphrase) therefore start only after the app has reconciled and handed the agent the
  material, which the agent keeps in `/run` (tmpfs) only. §79 restoration of such services is delayed by
  app start time, roughly 10–20 s on a Pi 3. Doc 09 and doc 13 note this.
- Restoring a backup on a new host re-imports secrets from the passphrase-protected export. Vault files are
  not copied.

## Verification

Tests check that:
- vault files copied to another state dir cannot be decrypted;
- `unwrap` is denied to the `broker` identity (403 `forbidden`);
- no secret plaintext appears in slog output (log-capture test with canary secrets).
