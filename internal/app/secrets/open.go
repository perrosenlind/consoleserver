package secrets

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Open opens the vault in dir, creating it if needed.
// Open refuses a directory accessible by group/other, or a master.key that is
// not 0600 or stricter. It never fixes permissions silently.
// opts.Passphrase is used only during Open and is not retained.
func Open(dir string, opts Options) (*Vault, error) {
	pass := opts.Passphrase
	opts.Passphrase = nil
	if opts.Now == nil {
		opts.Now = contracts.Now
	}
	if isZeroKDF(opts.KDF) {
		opts.KDF = DefaultKDFParams()
	}
	if isZeroKDF(opts.ExportKDF) {
		opts.ExportKDF = DefaultKDFParams()
	}
	if opts.MaxSecrets <= 0 {
		opts.MaxSecrets = DefaultMaxSecrets
	}
	v := &Vault{dir: dir, opts: opts, index: map[string]*entry{}, issued: map[*capability]struct{}{}}

	for _, d := range []string{dir, filepath.Join(dir, recordsDir)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
		if err := checkPerm(d, 0o700); err != nil {
			return nil, err
		}
		if err := cleanTemp(d); err != nil {
			return nil, err
		}
	}

	if _, err := os.Stat(v.path(masterFile)); errors.Is(err, os.ErrNotExist) {
		if err := v.initialize(pass); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	} else if err := v.unlock(pass); err != nil {
		return nil, err
	}
	if err := v.loadRecords(); err != nil {
		v.wipe()
		return nil, err
	}
	return v, nil
}

func (v *Vault) now() time.Time { return v.opts.Now().UTC() }

func (v *Vault) path(name string) string { return filepath.Join(v.dir, name) }

func (v *Vault) recordPath(id string) string { return filepath.Join(v.dir, recordsDir, id+".json") }

// initialize creates a new master key and keyring.
func (v *Vault) initialize(pass []byte) error {
	if _, err := os.Stat(v.path(keyringFile)); err == nil {
		return fmt.Errorf("vault: %s exists but %s is missing; refusing to create a new master key", keyringFile, masterFile)
	}
	id, err := newID("mk_")
	if err != nil {
		return err
	}
	key, err := randomKey()
	if err != nil {
		return err
	}
	fp, err := randomKey()
	if err != nil {
		return err
	}
	mk := masterKey{id: id, key: key}
	kr := &keyring{fpKey: fp, keys: map[string][]byte{}, created: map[string]time.Time{}}
	if _, err := kr.addKey(v.now()); err != nil {
		return err
	}
	// Keyring first: master.key's presence marks an initialized vault.
	krb, err := kr.encode(mk)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(v.path(keyringFile), krb, 0o600); err != nil {
		return err
	}
	mb, err := encodeMaster(mk, pass, v.opts.KDF, v.now())
	if err != nil {
		return err
	}
	if err := writeFileAtomic(v.path(masterFile), mb, 0o600); err != nil {
		return err
	}
	v.mk, v.kr = mk, kr
	return nil
}

func (v *Vault) readMaster(name string, pass []byte) (masterKey, error) {
	p := v.path(name)
	if err := checkPerm(p, 0o600); err != nil {
		return masterKey{}, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return masterKey{}, err
	}
	return decodeMaster(b, pass)
}

// unlock loads the master key and keyring and completes an interrupted
// master-key rotation if one is found.
func (v *Vault) unlock(pass []byte) error {
	mk, err := v.readMaster(masterFile, pass)
	if err != nil {
		return err
	}
	krb, err := os.ReadFile(v.path(keyringFile))
	if err != nil {
		zero(mk.key)
		return err
	}
	krMID, err := keyringMasterID(krb)
	if err != nil {
		zero(mk.key)
		return err
	}
	_, nextErr := os.Stat(v.path(masterNextFile))
	hasNext := nextErr == nil
	if krMID != mk.id {
		// Crash between rewrapping the keyring and promoting master.key.next.
		if !hasNext {
			zero(mk.key)
			return fmt.Errorf("vault: keyring was wrapped by master %s but master.key is %s", krMID, mk.id)
		}
		nmk, err := v.readMaster(masterNextFile, pass)
		if err != nil {
			zero(mk.key)
			return err
		}
		if nmk.id != krMID {
			zero(mk.key)
			zero(nmk.key)
			return fmt.Errorf("vault: no master key matches keyring")
		}
		if err := renameDurable(v.path(masterNextFile), v.path(masterFile)); err != nil {
			zero(mk.key)
			zero(nmk.key)
			return err
		}
		zero(mk.key)
		mk = nmk
	} else if hasNext {
		// Crash before the keyring was rewrapped: the rotation never took effect.
		if err := removeDurable(v.path(masterNextFile)); err != nil {
			zero(mk.key)
			return err
		}
	}
	kr, err := decodeKeyring(krb, mk)
	if err != nil {
		zero(mk.key)
		return err
	}
	v.mk, v.kr = mk, kr
	return nil
}

// loadRecords builds the in-memory metadata index, verifying every record.
func (v *Vault) loadRecords() error {
	ents, err := os.ReadDir(filepath.Join(v.dir, recordsDir))
	if err != nil {
		return err
	}
	for _, e := range ents {
		name := e.Name()
		if !strings.HasSuffix(name, ".json") || !e.Type().IsRegular() {
			continue
		}
		id := strings.TrimSuffix(name, ".json")
		if !ValidID(id) {
			continue
		}
		if len(v.index) >= v.opts.MaxSecrets {
			return contracts.Errf(contracts.ErrResourceLimit, "vault holds more records than MaxSecrets")
		}
		meta, keyID, plain, err := v.readRecord(id)
		zero(plain)
		ent := &entry{keyID: keyID}
		ent.meta = Metadata{
			ID: id, Name: meta.Name, Kind: meta.Kind, CreatedAt: meta.CreatedAt, UpdatedAt: meta.UpdatedAt,
			Fingerprint: meta.Fingerprint, HasPassphrase: meta.HasPassphrase, Integrity: IntegrityOK,
		}
		if err != nil {
			ent.meta.Integrity = IntegrityFailed
			v.emit("secret.integrity_failure", "error", "secret record failed integrity check",
				map[string]any{"id": id}, contracts.Principal{Name: "system", Source: contracts.SourceSystem})
		}
		v.index[id] = ent
	}
	return nil
}

// readRecord loads and decrypts a record. The caller must zero plain.
// On integrity failure it still returns whatever metadata parsed.
func (v *Vault) readRecord(id string) (storedMeta, string, []byte, error) {
	var meta storedMeta
	b, err := os.ReadFile(v.recordPath(id))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return meta, "", nil, ErrNotFound
		}
		return meta, "", nil, err
	}
	var rec recordV1
	if err := json.Unmarshal(b, &rec); err != nil {
		return meta, "", nil, ErrIntegrity
	}
	_ = json.Unmarshal(rec.Meta, &meta)
	if rec.Format != 1 || rec.ID != id {
		return meta, rec.KeyID, nil, ErrIntegrity
	}
	key, ok := v.kr.keys[rec.KeyID]
	if !ok {
		return meta, rec.KeyID, nil, ErrIntegrity
	}
	plain, err := open(key, rec.Box, recordAAD(id, rec.KeyID, rec.Meta))
	if err != nil {
		return meta, rec.KeyID, nil, ErrIntegrity
	}
	if _, _, err := decodePlain(plain); err != nil {
		zero(plain)
		return meta, rec.KeyID, nil, ErrIntegrity
	}
	return meta, rec.KeyID, plain, nil
}

// writeRecord encrypts value/pass under the active data key and stores it atomically.
func (v *Vault) writeRecord(id string, meta storedMeta, value, pass []byte) (string, error) {
	mb, err := json.Marshal(meta)
	if err != nil {
		return "", err
	}
	keyID := v.kr.active
	plain := encodePlain(value, pass)
	defer zero(plain)
	box, err := seal(v.kr.keys[keyID], plain, recordAAD(id, keyID, mb))
	if err != nil {
		return "", err
	}
	rb, err := json.Marshal(recordV1{Format: 1, ID: id, KeyID: keyID, Meta: mb, Box: box})
	if err != nil {
		return "", err
	}
	return keyID, writeFileAtomic(v.recordPath(id), rb, 0o600)
}

func (v *Vault) wipe() {
	if v.kr != nil {
		v.kr.wipe()
	}
	zero(v.mk.key)
}
