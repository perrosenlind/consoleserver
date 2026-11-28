# Update signing keys

Signed update bundles (`docs/13-update-recovery.md` §3) are verified against the minisign public keys in
`/etc/csd/trusted-keys/` (root:root 0755, keys 0644). Both the app (when a bundle is uploaded) and the host
agent (again, on a root-only copy, before anything is installed) check the signature. A device without a
trusted key rejects every bundle.

This directory holds the **public** release key(s) of the project, one minisign `.pub` file per key. The
installer copies `deploy/keys/*.pub` into `/etc/csd/trusted-keys/` **only when no key is trusted yet** (first
install). After that, keys change only through a signed rotation (`successor_keys` / `revoked_keys` in a
bundle manifest, applied by the agent's `system/update/trust` after the bundle was committed), so a bundle
cannot introduce keys just by shipping them here.

No key is committed yet. Until one is, pass your own key at install time:

```sh
sudo ./installer/install.sh --from dist/linux-arm64 --trust-key /path/to/release.pub   # repeatable
```

## Key management

- Generate a key pair offline: `csdctl bundle keygen --out release` (writes `release.key`, mode 0600, and
  `release.pub`). minisign keys made with `minisign -G -W` (unencrypted) also work.
- **Never commit or copy the secret key (`*.key`) to a device or this repository.** Keep it offline (an
  encrypted USB stick or a hardware-backed vault) and sign on a trusted machine:
  `csdctl bundle sign --key release.key --manifest manifest.json --dir payload --out csd-bundle.csdb`.
- Commit only the `.pub` file here, named after its purpose (e.g. `csd-release-2026.pub`).
- Rotate by publishing a bundle whose manifest lists the new key in `successor_keys` (and, once every device
  has it, the old key id in `revoked_keys`). Devices apply it after the bundle is committed.
- A compromised key is revoked by the same mechanism, signed with a key that is still trusted, or by
  removing it from `/etc/csd/trusted-keys/` and adding its id to `/etc/csd/trusted-keys/revoked` by hand.
