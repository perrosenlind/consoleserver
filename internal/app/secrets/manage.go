package secrets

import (
	"context"
	"encoding/json"
	"os"
	"sort"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func (v *Vault) emit(typ, sev, msg string, data map[string]any, p contracts.Principal) {
	if v.opts.Events == nil {
		return
	}
	id, _ := newID("ev_")
	if p.Name != "" {
		data["principal"] = p.Name
	}
	v.opts.Events.Emit(contracts.Event{
		ID: id, TS: v.now(), Severity: sev, Category: "audit", Type: typ, Message: msg,
		Source: p.Source, Data: data,
	})
}

func metaData(m Metadata) map[string]any {
	return map[string]any{"id": m.ID, "name": m.Name, "kind": string(m.Kind), "fingerprint": m.Fingerprint}
}

func (v *Vault) checkOpen(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if v.closed {
		return ErrClosed
	}
	return nil
}

func (v *Vault) nameTaken(name, exceptID string) bool {
	for id, e := range v.index {
		if id != exceptID && e.meta.Name == name {
			return true
		}
	}
	return false
}

// Put stores a new secret and returns its metadata.
func (v *Vault) Put(ctx context.Context, req PutRequest, p contracts.Principal) (Metadata, error) {
	pub, err := validateRequest(req)
	if err != nil {
		return Metadata{}, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkOpen(ctx); err != nil {
		return Metadata{}, err
	}
	if len(v.index) >= v.opts.MaxSecrets {
		return Metadata{}, contracts.Errf(contracts.ErrResourceLimit, "vault is full")
	}
	if v.nameTaken(req.Name, "") {
		return Metadata{}, contracts.Errf(contracts.ErrConflict, "a secret with this name exists")
	}
	id, err := newID("sec_")
	if err != nil {
		return Metadata{}, err
	}
	now := v.now()
	sm := storedMeta{
		Name: req.Name, Kind: req.Kind, CreatedAt: now, UpdatedAt: now,
		Fingerprint:   fingerprint(v.kr.fpKey, req.Kind, req.Value, pub),
		HasPassphrase: len(req.Passphrase) > 0,
	}
	keyID, err := v.writeRecord(id, sm, req.Value, req.Passphrase)
	if err != nil {
		return Metadata{}, err
	}
	m := toMeta(id, sm)
	v.index[id] = &entry{meta: m, keyID: keyID}
	v.emit("secret.created", "notice", "secret created", metaData(m), p)
	return m, nil
}

func toMeta(id string, sm storedMeta) Metadata {
	return Metadata{ID: id, Name: sm.Name, Kind: sm.Kind, CreatedAt: sm.CreatedAt, UpdatedAt: sm.UpdatedAt,
		Fingerprint: sm.Fingerprint, HasPassphrase: sm.HasPassphrase, Integrity: IntegrityOK}
}

// Replace overwrites the value (and optionally name/kind) of an existing
// secret, keeping its id and creation time. Replacing also repairs a record
// that failed its integrity check.
func (v *Vault) Replace(ctx context.Context, id string, req PutRequest, p contracts.Principal) (Metadata, error) {
	pub, err := validateRequest(req)
	if err != nil {
		return Metadata{}, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkOpen(ctx); err != nil {
		return Metadata{}, err
	}
	e, ok := v.index[id]
	if !ok {
		return Metadata{}, ErrNotFound
	}
	if v.nameTaken(req.Name, id) {
		return Metadata{}, contracts.Errf(contracts.ErrConflict, "a secret with this name exists")
	}
	created := e.meta.CreatedAt
	if created.IsZero() {
		created = v.now()
	}
	sm := storedMeta{
		Name: req.Name, Kind: req.Kind, CreatedAt: created, UpdatedAt: v.now(),
		Fingerprint:   fingerprint(v.kr.fpKey, req.Kind, req.Value, pub),
		HasPassphrase: len(req.Passphrase) > 0,
	}
	keyID, err := v.writeRecord(id, sm, req.Value, req.Passphrase)
	if err != nil {
		return Metadata{}, err
	}
	m := toMeta(id, sm)
	v.index[id] = &entry{meta: m, keyID: keyID}
	v.emit("secret.replaced", "notice", "secret replaced", metaData(m), p)
	return m, nil
}

// Delete removes a secret.
func (v *Vault) Delete(ctx context.Context, id string, p contracts.Principal) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkOpen(ctx); err != nil {
		return err
	}
	e, ok := v.index[id]
	if !ok {
		return ErrNotFound
	}
	if err := removeDurable(v.recordPath(id)); err != nil {
		return err
	}
	delete(v.index, id)
	v.emit("secret.deleted", "notice", "secret deleted", metaData(e.meta), p)
	return nil
}

// Get returns the metadata of one secret.
func (v *Vault) Get(ctx context.Context, id string) (Metadata, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if err := v.checkOpen(ctx); err != nil {
		return Metadata{}, err
	}
	e, ok := v.index[id]
	if !ok {
		return Metadata{}, ErrNotFound
	}
	return e.meta, nil
}

// List returns all secrets' metadata sorted by name, then id.
func (v *Vault) List(ctx context.Context) ([]Metadata, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if err := v.checkOpen(ctx); err != nil {
		return nil, err
	}
	out := make([]Metadata, 0, len(v.index))
	for _, e := range v.index {
		out = append(out, e.meta)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// RotateDataKey creates a new data key, re-encrypts every record under it
// and drops keys no record uses any more.
//
// Crash safety: the new key is added to the keyring (old keys kept) before any
// record is rewritten, and old keys are pruned only after every record has
// been rewritten. A crash at any point leaves each record readable. Calling
// RotateDataKey again finishes the job.
func (v *Vault) RotateDataKey(ctx context.Context, p contracts.Principal) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkOpen(ctx); err != nil {
		return err
	}
	newKey, err := v.kr.addKey(v.now())
	if err != nil {
		return err
	}
	if err := v.saveKeyring(); err != nil {
		return err
	}
	used := map[string]bool{}
	rewritten := 0
	for id, e := range v.index {
		if err := ctx.Err(); err != nil {
			return err
		}
		if e.meta.Integrity != IntegrityOK {
			if e.keyID != "" {
				used[e.keyID] = true // keep its key; the record may be repaired by hand
			}
			continue
		}
		sm, _, plain, err := v.readRecord(id)
		if err != nil {
			e.meta.Integrity = IntegrityFailed
			used[e.keyID] = true
			continue
		}
		value, pass, _ := decodePlain(plain)
		keyID, err := v.writeRecord(id, sm, value, pass)
		zero(plain)
		if err != nil {
			return err
		}
		e.keyID = keyID
		rewritten++
	}
	if v.kr.prune(used) {
		if err := v.saveKeyring(); err != nil {
			return err
		}
	}
	v.emit("vault.data_key_rotated", "notice", "vault data key rotated",
		map[string]any{"key_id": newKey, "records": rewritten}, p)
	return nil
}

func (v *Vault) saveKeyring() error {
	b, err := v.kr.encode(v.mk)
	if err != nil {
		return err
	}
	return writeFileAtomic(v.path(keyringFile), b, 0o600)
}

// verifyPass checks that pass unlocks the current master.key. An
// unprotected master.key accepts only an empty pass.
func (v *Vault) verifyPass(pass []byte) error {
	b, err := os.ReadFile(v.path(masterFile))
	if err != nil {
		return err
	}
	mk, err := decodeMaster(b, pass)
	if err != nil {
		if err == ErrLocked {
			return ErrBadPass
		}
		return err
	}
	defer zero(mk.key)
	if mk.id != v.mk.id {
		return ErrBadPass
	}
	if len(pass) > 0 && !v.Protected() {
		return ErrBadPass
	}
	return nil
}

// Protected reports whether master.key is passphrase-protected on disk.
func (v *Vault) Protected() bool {
	b, err := os.ReadFile(v.path(masterFile))
	if err != nil {
		return false
	}
	var f masterFileV1
	return json.Unmarshal(b, &f) == nil && f.Protection == protectionPassphrase
}

// RotateMasterKey replaces the master key and rewraps the keyring. The
// record files are untouched. pass is the current master passphrase (empty if
// unprotected) and also protects the new master key.
//
// Crash safety: (1) master.key.next is written, (2) the keyring is rewrapped
// atomically, (3) master.key.next is renamed over master.key. Open finishes
// step 3, or discards a stale master.key.next if step 2 never happened.
func (v *Vault) RotateMasterKey(ctx context.Context, pass []byte, p contracts.Principal) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkOpen(ctx); err != nil {
		return err
	}
	if err := v.verifyPass(pass); err != nil {
		return err
	}
	id, err := newID("mk_")
	if err != nil {
		return err
	}
	key, err := randomKey()
	if err != nil {
		return err
	}
	nmk := masterKey{id: id, key: key}
	mb, err := encodeMaster(nmk, pass, v.opts.KDF, v.now())
	if err != nil {
		zero(key)
		return err
	}
	if err := writeFileAtomic(v.path(masterNextFile), mb, 0o600); err != nil {
		zero(key)
		return err
	}
	krb, err := v.kr.encode(nmk)
	if err != nil {
		zero(key)
		return err
	}
	if err := writeFileAtomic(v.path(keyringFile), krb, 0o600); err != nil {
		zero(key)
		return err
	}
	old := v.mk
	v.mk = nmk // the keyring on disk now needs the new key
	zero(old.key)
	if err := renameDurable(v.path(masterNextFile), v.path(masterFile)); err != nil {
		return err
	}
	v.emit("vault.master_key_rotated", "notice", "vault master key rotated", map[string]any{"master_id": id}, p)
	return nil
}

// SetMasterPassphrase changes the passphrase protecting master.key. An empty
// newPass removes the passphrase, and the key is then stored raw (0600).
// oldPass must match the current protection (empty if none).
func (v *Vault) SetMasterPassphrase(ctx context.Context, oldPass, newPass []byte, p contracts.Principal) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.checkOpen(ctx); err != nil {
		return err
	}
	if err := v.verifyPass(oldPass); err != nil {
		return err
	}
	mb, err := encodeMaster(v.mk, newPass, v.opts.KDF, v.now())
	if err != nil {
		return err
	}
	if err := writeFileAtomic(v.path(masterFile), mb, 0o600); err != nil {
		return err
	}
	v.emit("vault.master_passphrase_changed", "notice", "vault master passphrase changed",
		map[string]any{"protected": len(newPass) > 0}, p)
	return nil
}

// Close wipes key material from memory. All further calls fail with ErrClosed.
func (v *Vault) Close() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return nil
	}
	v.closed = true
	v.wipe()
	v.issued = map[*capability]struct{}{}
	return nil
}
