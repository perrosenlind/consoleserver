package auth

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/perrosenlind/consoleserver/internal/app/backup"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// BackupSectionName is the backup section holding users, passkeys and API
// tokens (hashes only). Web sessions are never backed up.
const BackupSectionName = "users"

// BackupSection implements backup.Section for the auth tables. An archive
// without this section leaves users untouched (the backup service skips
// absent sections), so does one with no users; an import that would leave
// no enabled admin (where there was one) is rejected.
type BackupSection struct{ Store *Store }

type backupUser struct {
	ID                 string         `json:"id"`
	Username           string         `json:"username"`
	DisplayName        string         `json:"display_name"`
	Role               contracts.Role `json:"role"`
	Provider           string         `json:"provider"`
	ExternalID         string         `json:"external_id"`
	PasswordHash       string         `json:"password_hash,omitempty"`
	WebAuthnHandle     []byte         `json:"webauthn_handle"`
	MustChangePassword bool           `json:"must_change_password"`
	Disabled           bool           `json:"disabled"`
	CreatedAt          string         `json:"created_at"`
}

type backupPasskey struct {
	ID                string   `json:"id"`
	UserID            string   `json:"user_id"`
	CredentialID      []byte   `json:"credential_id"`
	PublicKey         []byte   `json:"public_key"`
	SignCount         uint32   `json:"sign_count"`
	AAGUID            []byte   `json:"aaguid,omitempty"`
	Transports        []string `json:"transports"`
	UserVerified      bool     `json:"user_verified"`
	BackupEligible    bool     `json:"backup_eligible"`
	BackupState       bool     `json:"backup_state"`
	AttestationType   string   `json:"attestation_type,omitempty"`
	AttestationFormat string   `json:"attestation_format,omitempty"`
	Name              string   `json:"name"`
	CreatedAt         string   `json:"created_at"`
}

type backupToken struct {
	ID         string         `json:"id"`
	UserID     string         `json:"user_id"`
	Name       string         `json:"name"`
	Role       contracts.Role `json:"role"`
	SecretHash string         `json:"secret_hash"`
	CreatedAt  string         `json:"created_at"`
	ExpiresAt  string         `json:"expires_at,omitempty"`
}

type backupDoc struct {
	Users    []backupUser    `json:"users"`
	Passkeys []backupPasskey `json:"passkeys"`
	Tokens   []backupToken   `json:"tokens"`
}

// Name implements backup.Section.
func (BackupSection) Name() string { return BackupSectionName }

// Export implements backup.Section.
func (b BackupSection) Export(ctx context.Context) (json.RawMessage, error) {
	us, err := b.Store.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	doc := backupDoc{Users: []backupUser{}, Passkeys: []backupPasskey{}, Tokens: []backupToken{}}
	for _, u := range us {
		doc.Users = append(doc.Users, backupUser{ID: u.ID, Username: u.Username, DisplayName: u.DisplayName, Role: u.Role,
			Provider: u.Provider, ExternalID: u.ExternalID, PasswordHash: u.PasswordHash, WebAuthnHandle: u.WebAuthnHandle,
			MustChangePassword: u.MustChangePassword, Disabled: u.Disabled, CreatedAt: enc(u.CreatedAt)})
		pks, err := b.Store.ListPasskeys(ctx, u.ID)
		if err != nil {
			return nil, err
		}
		for _, p := range pks {
			doc.Passkeys = append(doc.Passkeys, backupPasskey{ID: p.ID, UserID: u.ID, CredentialID: p.CredentialID, PublicKey: p.PublicKey,
				SignCount: p.SignCount, AAGUID: p.AAGUID, Transports: nonNil(p.Transports), UserVerified: p.UserVerified,
				BackupEligible: p.BackupEligible, BackupState: p.BackupState, AttestationType: p.AttestationType,
				AttestationFormat: p.AttestationFormat, Name: p.Name, CreatedAt: enc(p.CreatedAt)})
		}
		ts, err := b.Store.ListTokens(ctx, u.ID)
		if err != nil {
			return nil, err
		}
		for _, t := range ts {
			doc.Tokens = append(doc.Tokens, backupToken{ID: t.ID, UserID: u.ID, Name: t.Name, Role: t.Role, SecretHash: t.SecretHash,
				CreatedAt: enc(t.CreatedAt), ExpiresAt: enc(t.ExpiresAt)})
		}
	}
	return json.Marshal(doc)
}

func parseBackup(data json.RawMessage) (backupDoc, error) {
	var d backupDoc
	if err := json.Unmarshal(data, &d); err != nil {
		return d, fmt.Errorf("users: %w", err)
	}
	if len(d.Users) > MaxUsers || len(d.Passkeys) > MaxUsers*MaxPasskeysPerUser || len(d.Tokens) > MaxUsers*MaxTokensPerUser {
		return d, fmt.Errorf("users: too many entries")
	}
	ids, names := map[string]bool{}, map[string]bool{}
	for i, u := range d.Users {
		if u.ID == "" || len(u.ID) > 64 || ids[u.ID] {
			return d, fmt.Errorf("users[%d]: missing or duplicate id", i)
		}
		if err := CheckUsername(u.Username); err != nil || names[u.Username] {
			return d, fmt.Errorf("users[%d]: invalid or duplicate username", i)
		}
		if u.Role.Rank() == 0 {
			return d, fmt.Errorf("users[%d]: invalid role", i)
		}
		if len(u.WebAuthnHandle) == 0 || len(u.WebAuthnHandle) > 64 {
			return d, fmt.Errorf("users[%d]: invalid webauthn handle", i)
		}
		if u.PasswordHash != "" {
			if _, _, _, err := parsePHC(u.PasswordHash); err != nil {
				return d, fmt.Errorf("users[%d]: invalid password hash", i)
			}
		}
		ids[u.ID], names[u.Username] = true, true
	}
	for i, p := range d.Passkeys {
		if p.ID == "" || !ids[p.UserID] || len(p.CredentialID) == 0 || len(p.PublicKey) == 0 {
			return d, fmt.Errorf("passkeys[%d]: invalid", i)
		}
	}
	for i, t := range d.Tokens {
		if _, _, ok := parseAPIToken("csd_" + t.ID + "_" + "x0000000000000000000000000000000000000000000"); !ok || !ids[t.UserID] || len(t.SecretHash) != 64 || t.Role.Rank() == 0 {
			return d, fmt.Errorf("tokens[%d]: invalid", i)
		}
	}
	return d, nil
}

// Validate implements backup.Section.
func (BackupSection) Validate(data json.RawMessage) error {
	_, err := parseBackup(data)
	return err
}

// Import implements backup.Section. Merge upserts users (matched by id,
// then by username), passkeys and tokens; replace also removes users
// missing from the archive. Either way the result must keep an enabled
// admin.
func (b BackupSection) Import(ctx context.Context, data json.RawMessage, mode backup.Mode) error {
	d, err := parseBackup(data)
	if err != nil {
		return err
	}
	if len(d.Users) == 0 {
		// An archive taken before any user existed (pre-bootstrap) never
		// removes the users of this system.
		return nil
	}
	return b.Store.inTx(ctx, func(c q) error {
		before, err := countEnabledAdmins(ctx, c)
		if err != nil {
			return err
		}
		idMap := map[string]string{}
		keep := map[string]bool{}
		for _, bu := range d.Users {
			u := User{ID: bu.ID, Username: bu.Username, DisplayName: bu.DisplayName, Role: bu.Role, Provider: bu.Provider,
				ExternalID: bu.ExternalID, PasswordHash: bu.PasswordHash, WebAuthnHandle: bu.WebAuthnHandle,
				MustChangePassword: bu.MustChangePassword, Disabled: bu.Disabled, CreatedAt: dec(bu.CreatedAt)}
			cur, err := getUser(ctx, c, "id", bu.ID)
			if isNotFound(err) {
				cur, err = getUser(ctx, c, "username", bu.Username)
			}
			switch {
			case err == nil:
				idMap[bu.ID] = cur.ID
				if _, err := c.exec(ctx, `UPDATE users SET username = ?, display_name = ?, role = ?, password_hash = ?,
					must_change_password = ?, disabled = ?, updated_at = ? WHERE id = ?`,
					u.Username, u.DisplayName, string(u.Role), nullable(u.PasswordHash), b2i(u.MustChangePassword), b2i(u.Disabled),
					enc(contracts.Now()), cur.ID); err != nil {
					return err
				}
			case isNotFound(err):
				if err := createUser(ctx, c, &u); err != nil {
					return err
				}
				idMap[bu.ID] = u.ID
			default:
				return err
			}
			keep[idMap[bu.ID]] = true
		}
		if mode == backup.ModeReplace {
			rows, err := c.query(ctx, "SELECT id FROM users")
			if err != nil {
				return err
			}
			var drop []string
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					rows.Close()
					return err
				}
				if !keep[id] {
					drop = append(drop, id)
				}
			}
			rows.Close()
			for _, id := range drop {
				for _, t := range []string{"auth_sessions", "auth_tokens", "auth_passkeys", "users"} {
					col := "user_id"
					if t == "users" {
						col = "id"
					}
					if _, err := c.exec(ctx, "DELETE FROM "+t+" WHERE "+col+" = ?", id); err != nil {
						return err
					}
				}
			}
		}
		for _, bp := range d.Passkeys {
			uid := idMap[bp.UserID]
			tr, _ := json.Marshal(nonNil(bp.Transports))
			if _, err := c.exec(ctx, "DELETE FROM auth_passkeys WHERE id = ? OR credential_id = ?", bp.ID, b64.EncodeToString(bp.CredentialID)); err != nil {
				return err
			}
			if _, err := c.exec(ctx, `INSERT INTO auth_passkeys (`+passkeyCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				bp.ID, uid, b64.EncodeToString(bp.CredentialID), b64.EncodeToString(bp.PublicKey), int64(bp.SignCount),
				b64.EncodeToString(bp.AAGUID), string(tr), b2i(bp.UserVerified), b2i(bp.BackupEligible), b2i(bp.BackupState),
				bp.AttestationType, bp.AttestationFormat, bp.Name, bp.CreatedAt, ""); err != nil {
				return err
			}
		}
		for _, bt := range d.Tokens {
			if _, err := c.exec(ctx, "DELETE FROM auth_tokens WHERE id = ?", bt.ID); err != nil {
				return err
			}
			if _, err := c.exec(ctx, `INSERT INTO auth_tokens (`+tokenCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
				bt.ID, idMap[bt.UserID], bt.Name, string(bt.Role), bt.SecretHash, bt.CreatedAt, bt.ExpiresAt, ""); err != nil {
				return err
			}
		}
		n, err := countEnabledAdmins(ctx, c)
		if err != nil {
			return err
		}
		if n == 0 && before > 0 {
			return ErrLastAdmin
		}
		return nil
	})
}
