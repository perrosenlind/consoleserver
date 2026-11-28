package secrets

import (
	"context"
	"encoding/json"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// SealedFormat identifies the passphrase-encrypted secrets export blob.
const SealedFormat = "csd-secrets-sealed-v1"

// MaxSealedSize bounds an imported sealed blob.
const MaxSealedSize = 64 << 20

// MinExportPassphrase is the minimum export passphrase length.
const MinExportPassphrase = 12

// sealedEnvelope is the on-disk export blob. It holds no plaintext: box is
// XChaCha20-Poly1305 under an argon2id key derived from the export
// passphrase. The AEAD additional data is the format string and the exact
// kdf bytes, so the parameters cannot be swapped.
type sealedEnvelope struct {
	Format string          `json:"format"`
	KDF    json.RawMessage `json:"kdf"`
	Cipher string          `json:"cipher"`
	Count  int             `json:"count"`
	Box    []byte          `json:"box"`
}

type exportRecord struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Kind       Kind      `json:"kind"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
	Value      []byte    `json:"value"`
	Passphrase []byte    `json:"passphrase,omitempty"`
}

type exportPayload struct {
	Secrets []exportRecord `json:"secrets"`
}

func sealedAAD(kdf []byte) []byte { return append([]byte(SealedFormat+"\x00"), kdf...) }

func (p *exportPayload) wipe() {
	for i := range p.Secrets {
		zero(p.Secrets[i].Value)
		zero(p.Secrets[i].Passphrase)
	}
}

// ExportSealed returns every secret encrypted under passphrase
// (argon2id, Options.ExportKDF + XChaCha20-Poly1305). Plaintext never leaves
// this package; the blob is safe to put into a backup archive. Records that
// fail their integrity check make the export fail rather than being silently
// skipped.
func (v *Vault) ExportSealed(ctx context.Context, passphrase []byte, p contracts.Principal) ([]byte, error) {
	if len(passphrase) < MinExportPassphrase {
		return nil, invalidf("export passphrase must be at least %d bytes", MinExportPassphrase)
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if err := v.checkOpen(ctx); err != nil {
		return nil, err
	}
	var payload exportPayload
	defer payload.wipe()
	for id := range v.index {
		sm, _, plain, err := v.readRecord(id)
		if err != nil {
			return nil, err
		}
		value, pass, _ := decodePlain(plain)
		r := exportRecord{ID: id, Name: sm.Name, Kind: sm.Kind, CreatedAt: sm.CreatedAt, UpdatedAt: sm.UpdatedAt,
			Value: append([]byte(nil), value...)}
		if pass != nil {
			r.Passphrase = append([]byte(nil), pass...)
		}
		zero(plain)
		payload.Secrets = append(payload.Secrets, r)
	}
	pt, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	defer zero(pt)
	kdf, err := withFreshSalt(v.opts.ExportKDF)
	if err != nil {
		return nil, err
	}
	kdfb, err := json.Marshal(kdf)
	if err != nil {
		return nil, err
	}
	key, err := deriveKey(passphrase, kdf)
	if err != nil {
		return nil, err
	}
	defer zero(key)
	box, err := seal(key, pt, sealedAAD(kdfb))
	if err != nil {
		return nil, err
	}
	out, err := json.Marshal(sealedEnvelope{Format: SealedFormat, KDF: kdfb, Cipher: "xchacha20-poly1305", Count: len(payload.Secrets), Box: box})
	if err != nil {
		return nil, err
	}
	v.emit("secrets.exported", "warning", "secrets exported (passphrase-encrypted)",
		map[string]any{"count": len(payload.Secrets)}, p)
	return out, nil
}

// openSealed authenticates and decrypts a sealed blob. The caller must wipe the payload.
func openSealed(blob, passphrase []byte) (*exportPayload, error) {
	if len(blob) > MaxSealedSize {
		return nil, contracts.Errf(contracts.ErrResourceLimit, "sealed secrets blob too large")
	}
	var env sealedEnvelope
	if err := json.Unmarshal(blob, &env); err != nil || env.Format != SealedFormat {
		return nil, invalidf("not a sealed secrets blob")
	}
	var kdf KDFParams
	if err := json.Unmarshal(env.KDF, &kdf); err != nil {
		return nil, invalidf("sealed secrets blob: bad kdf")
	}
	// Untrusted parameters: CheckKDFParams (inside deriveKey) caps memory/time/threads.
	key, err := deriveKey(passphrase, kdf)
	if err != nil {
		return nil, err
	}
	defer zero(key)
	pt, err := open(key, env.Box, sealedAAD(env.KDF))
	if err != nil {
		return nil, ErrBadPass
	}
	defer zero(pt)
	var payload exportPayload
	if err := json.Unmarshal(pt, &payload); err != nil {
		payload.wipe()
		return nil, invalidf("sealed secrets blob: bad payload")
	}
	return &payload, nil
}

// VerifySealed checks that passphrase opens blob and that every contained
// secret is valid. It writes nothing and returns the secret count.
func VerifySealed(blob, passphrase []byte) (int, error) {
	payload, err := openSealed(blob, passphrase)
	if err != nil {
		return 0, err
	}
	defer payload.wipe()
	if err := checkPayload(payload); err != nil {
		return 0, err
	}
	return len(payload.Secrets), nil
}

func checkPayload(payload *exportPayload) error {
	seenID := map[string]bool{}
	seenName := map[string]bool{}
	for _, r := range payload.Secrets {
		if !ValidID(r.ID) || seenID[r.ID] {
			return invalidf("sealed secrets blob: bad or duplicate id")
		}
		if seenName[r.Name] {
			return invalidf("sealed secrets blob: duplicate name")
		}
		seenID[r.ID], seenName[r.Name] = true, true
		if _, err := validateRequest(PutRequest{Name: r.Name, Kind: r.Kind, Value: r.Value, Passphrase: r.Passphrase}); err != nil {
			return err
		}
	}
	return nil
}

// ImportSealed restores secrets from an ExportSealed blob.
//
// In merge mode (replace=false), secrets from the blob are added, or
// overwrite the vault secret with the same id. Other vault secrets are kept.
// In replace mode, vault secrets absent from the blob are also deleted. That
// is intentional: replace restores the exact backed-up vault. dryRun
// authenticates and validates everything and reports the counts without
// writing.
//
// The whole blob is validated before the first write. The writes are
// per-record atomic, but the batch is not: a crash mid-import leaves a mix
// of old and imported records, every one of them readable.
func (v *Vault) ImportSealed(ctx context.Context, blob, passphrase []byte, replace, dryRun bool, p contracts.Principal) (added, updated, removed int, err error) {
	payload, err := openSealed(blob, passphrase)
	if err != nil {
		return 0, 0, 0, err
	}
	defer payload.wipe()
	if err := checkPayload(payload); err != nil {
		return 0, 0, 0, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkOpen(ctx); err != nil {
		return 0, 0, 0, err
	}
	incoming := map[string]bool{}
	names := map[string]string{} // name -> id in the final set
	for _, r := range payload.Secrets {
		incoming[r.ID] = true
		names[r.Name] = r.ID
		if _, ok := v.index[r.ID]; ok {
			updated++
		} else {
			added++
		}
	}
	for id, e := range v.index {
		if incoming[id] {
			continue
		}
		if replace {
			removed++
			continue
		}
		if other, ok := names[e.meta.Name]; ok && other != id {
			return 0, 0, 0, contracts.Errf(contracts.ErrConflict, "imported secret name collides with an existing secret: "+e.meta.Name)
		}
	}
	if len(v.index)-removed+added > v.opts.MaxSecrets {
		return 0, 0, 0, contracts.Errf(contracts.ErrResourceLimit, "import would exceed vault capacity")
	}
	if dryRun {
		return added, updated, removed, nil
	}
	for _, r := range payload.Secrets {
		pub, _ := validateRequest(PutRequest{Name: r.Name, Kind: r.Kind, Value: r.Value, Passphrase: r.Passphrase})
		sm := storedMeta{Name: r.Name, Kind: r.Kind, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
			Fingerprint: fingerprint(v.kr.fpKey, r.Kind, r.Value, pub), HasPassphrase: len(r.Passphrase) > 0}
		keyID, err := v.writeRecord(r.ID, sm, r.Value, r.Passphrase)
		if err != nil {
			return 0, 0, 0, err
		}
		v.index[r.ID] = &entry{meta: toMeta(r.ID, sm), keyID: keyID}
	}
	if replace {
		for id := range v.index {
			if !incoming[id] {
				if err := removeDurable(v.recordPath(id)); err != nil {
					return 0, 0, 0, err
				}
				delete(v.index, id)
			}
		}
	}
	v.emit("secrets.imported", "warning", "secrets imported from backup",
		map[string]any{"added": added, "updated": updated, "removed": removed, "replace": replace}, p)
	return added, updated, removed, nil
}
