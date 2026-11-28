// Package secrets implements the centralized secrets vault (§71).
//
// # Write-only semantics
//
// The vault never hands plaintext to the Web UI, REST API or MCP. The
// management surface (the Manager interface, implemented by *Vault) supports
// only Put, Replace, Delete, Get and List, and Get/List return Metadata:
// id, name, kind, timestamps and a fingerprint. Metadata has no field that
// can carry a secret value. Plaintext is reachable only in-process, through
// Consumer.Use and its variants, which pass the value to a callback and zero
// the buffers when the callback returns.
//
// # Capability gate
//
// A Consumer wraps an unexported capability value. Only NewConsumer can
// create one, and Use rejects a zero-value Consumer{} or a Consumer issued by
// another vault. If Options.Consumers is set, NewConsumer also refuses
// component names that are not on that allowlist. Every Use emits an audit
// event that names the component.
//
// What the gate does not enforce: Go cannot stop another package in this
// module from calling NewConsumer. The rule is therefore a convention that
// code review enforces. NewConsumer is called only in process wiring
// (cmd/csd-app, cmd/csd-broker). Trusted subsystems (the SSH client,
// notifications, Wi-Fi AP config renderer, TLS loader, config backup) get the
// resulting *Consumer. API and MCP handlers get only a Manager. The gate keeps
// a handler from reaching plaintext by accident; it does not stop a malicious
// in-process caller.
//
// # Storage and threat model
//
// Layout below the vault directory (default /var/lib/csd/vault, mode 0700):
//
//	master.key          master key (0600), raw or wrapped by a passphrase (argon2id)
//	keyring.json        data keys and the fingerprint key, wrapped by the master key
//	records/<id>.json   one record per secret: cleartext metadata + XChaCha20-Poly1305 ciphertext
//
// Each record's ciphertext is bound (AEAD additional data) to the record id,
// the data key id and the exact metadata bytes. Flipping a byte, editing the
// metadata, or swapping files between ids makes decryption fail, and the
// failure is reported as ErrIntegrity.
//
// This is software protection only. There is no TPM or USB key, by
// requirement. It protects secrets from these exposures:
//   - reading the database, config files or backups
//   - leaks through the API, UI or logs
//   - a casual copy of records/ without master.key
//
// It does NOT protect against root, or against the csd user on a running
// host: whoever can read master.key can decrypt every secret. With the
// optional master passphrase, master.key is stored wrapped by an argon2id key,
// so a copy of the disk at rest needs the passphrase. The passphrase must then
// be supplied at every start, and the unlocked key lives in process memory
// until Close.
//
// Sealed export is equivalent to plaintext egress. ExportSealed (used by
// config backup, §70) encrypts every secret under a passphrase the caller
// chooses, so whoever can trigger it can decrypt all secrets offline. v1 has
// no authentication (§90), so exposing a secret-including backup on REST or
// MCP effectively exposes every secret. Wiring must restrict it, for example
// to csdctl or local access only, or by requiring the master passphrase when
// one is set. Every export is audited ("secrets.exported").
//
// Zeroization is best effort. Go's garbage collector may copy memory, and
// strings cannot be zeroed, so callbacks must not convert values to string
// or retain the slice.
//
// # Writes and rotation
//
// Every file is written atomically: a temp file in the same directory, then
// fsync, rename and a directory fsync. Leftover temp files are removed by
// Open. RotateDataKey and RotateMasterKey are ordered so that a crash at any
// point leaves every record decryptable. Running the rotation again after a
// crash completes it.
package secrets
