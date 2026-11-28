package system

import (
	"path"
	"slices"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/bundle"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Trust rotation bounds.
const maxTrustEntries = 64

// releaseHeader is the verified header of a staged bundle, kept in
// <state>/system/releases/<version>.json (root-only) so that a key rotation
// it announces can be re-derived and re-verified after the commit.
type releaseHeader struct {
	Version    string `json:"version"`
	BundleID   string `json:"bundle_id,omitempty"`
	ReleaseSeq uint64 `json:"release_seq"`
	KeyID      string `json:"key_id"`
	Manifest   []byte `json:"manifest"`  // exact signed bytes (base64 in JSON)
	Signature  string `json:"signature"` // manifest.json.minisig
}

func (s *Service) headerPath(version string) string {
	return path.Join(s.headersDir(), version+".json")
}

func (s *Service) saveHeader(version string, v *bundle.Verified) error {
	h := releaseHeader{Version: version, BundleID: v.Manifest.BundleID, ReleaseSeq: v.Manifest.ReleaseSeq,
		KeyID: v.KeyID.String(), Manifest: v.ManifestBytes, Signature: string(v.Signature.MarshalText())}
	return sys.SaveJSON(s.deps.FS, s.headerPath(version), h, 0o600)
}

func (s *Service) loadHeader(version string) (releaseHeader, bool, error) {
	var h releaseHeader
	found, err := sys.LoadJSON(s.deps.FS, s.headerPath(version), &h)
	return h, found, err
}

// pruneHeaders keeps the headers of the given versions only.
func (s *Service) pruneHeaders(keep ...string) {
	names, err := s.deps.FS.ReadDir(s.headersDir())
	if err != nil {
		return
	}
	for _, n := range names {
		if v, ok := strings.CutSuffix(n, ".json"); ok && !slices.Contains(keep, v) {
			_ = s.deps.FS.Remove(path.Join(s.headersDir(), n))
		}
	}
}

// releaseFloor returns the anti-rollback floor.
func (s *Service) releaseFloor() uint64 {
	u := s.update
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.ReleaseSeq
}

// raiseFloor records an activated release; the floor never goes down.
func (s *Service) raiseFloor(seq uint64, version string) {
	u := s.update
	u.mu.Lock()
	if seq >= u.ReleaseSeq {
		u.ReleaseSeq, u.ReleaseVersion = seq, version
		s.saveUpdateStateLocked()
	}
	u.mu.Unlock()
	v, _ := s.GetVersions()
	s.pruneHeaders(append([]string{version, v.Current, v.Previous}, v.Staged...)...)
}

// TrustRequest applies the key rotation announced by a committed bundle.
type TrustRequest struct {
	// Version whose bundle announced the rotation (default: last_known_good).
	// It must be the committed version.
	Version string `json:"version,omitempty"`
	// AddKeys (minisign public key lines) and RevokeKeys (key ids) select
	// part of the rotation; both empty applies all of it. Every entry must
	// be announced by the verified manifest.
	AddKeys    []string `json:"add_keys,omitempty"`
	RevokeKeys []string `json:"revoke_keys,omitempty"`
}

// TrustResult reports what changed in the trust store.
type TrustResult struct {
	Version string   `json:"version"`
	Added   []string `json:"added"`   // key ids now trusted
	Revoked []string `json:"revoked"` // key ids now revoked
	Trusted []string `json:"trusted"` // all trusted key ids afterwards
}

// UpdateTrust re-verifies the stored header of the committed bundle against
// the current trust store, re-derives the rotation it announces
// (bundle.TrustStore.Rotation) and persists the requested part of it in
// Config.TrustDir. Nothing the caller sends is trusted beyond selecting
// entries of that rotation. Idempotent: applied entries are skipped.
func (s *Service) UpdateTrust(req TrustRequest) (TrustResult, error) {
	if len(req.AddKeys) > maxTrustEntries || len(req.RevokeKeys) > maxTrustEntries {
		return TrustResult{}, invalid("too many keys")
	}
	u := s.update
	u.mu.Lock()
	lkg, pending := u.LastKnownGood, u.Pending
	u.mu.Unlock()
	ver := req.Version
	if ver == "" {
		ver = lkg
	}
	if !ValidVersion(ver) {
		return TrustResult{}, conflict("no committed version: commit the update before applying its key rotation")
	}
	if ver != lkg || ver == pending {
		return TrustResult{}, conflict("only the committed version (" + lkg + ") can rotate trusted keys")
	}
	h, found, err := s.loadHeader(ver)
	if err != nil {
		return TrustResult{}, err
	}
	if !found {
		return TrustResult{}, notFound("no verified bundle header for " + ver + " (it was not staged through this agent)")
	}
	s.trustMu.Lock()
	defer s.trustMu.Unlock()
	ts, err := bundle.LoadTrustDir(s.cfg.TrustDir)
	if err != nil {
		return TrustResult{}, unavailable("trust store " + s.cfg.TrustDir + ": " + err.Error())
	}
	v, err := bundle.VerifyHeader(h.Manifest, []byte(h.Signature), ts)
	if err != nil {
		return TrustResult{}, &contracts.Error{Code: contracts.ErrConflict, Message: "the bundle of " + ver + " no longer verifies: " + err.Error()}
	}
	rot, err := ts.Rotation(v)
	if err != nil {
		return TrustResult{}, invalid(err.Error())
	}
	sel, err := selectRotation(v.Manifest, rot, req)
	if err != nil {
		return TrustResult{}, err
	}
	if err := ts.Apply(s.cfg.TrustDir, sel); err != nil {
		return TrustResult{}, contracts.Errf(contracts.ErrInternal, "write trust store: "+err.Error())
	}
	res := TrustResult{Version: ver, Added: []string{}, Revoked: []string{}, Trusted: []string{}}
	for _, k := range sel.Add {
		res.Added = append(res.Added, k.ID.String())
	}
	for _, id := range sel.Revoke {
		res.Revoked = append(res.Revoked, id.String())
	}
	for _, k := range ts.Keys() {
		res.Trusted = append(res.Trusted, k.ID.String())
	}
	if len(sel.Add)+len(sel.Revoke) > 0 {
		s.log.Warn("update trust store rotated", "version", ver, "added", res.Added, "revoked", res.Revoked)
	}
	return res, nil
}

// selectRotation narrows rot to the entries of req. Every requested entry
// must be announced by the manifest; entries already applied are skipped.
func selectRotation(m *bundle.Manifest, rot bundle.Rotation, req TrustRequest) (bundle.Rotation, error) {
	if len(req.AddKeys) == 0 && len(req.RevokeKeys) == 0 {
		return rot, nil
	}
	announced := map[bundle.KeyID]bool{}
	for _, b := range m.SuccessorKeys {
		if pk, err := bundle.ParsePublicKeyBlob(b); err == nil {
			announced[pk.ID] = true
		}
	}
	revAnnounced := map[bundle.KeyID]bool{}
	for _, r := range m.RevokedKeys {
		if id, err := bundle.ParseKeyID(r); err == nil {
			revAnnounced[id] = true
		}
	}
	var out bundle.Rotation
	for _, b := range req.AddKeys {
		pk, err := bundle.ParsePublicKeyBlob(strings.TrimSpace(b))
		if err != nil {
			return out, invalid("add_keys: " + err.Error())
		}
		if !announced[pk.ID] {
			return out, invalid("add_keys: key " + pk.ID.String() + " is not announced by the bundle")
		}
		for _, k := range rot.Add {
			if k.ID == pk.ID {
				out.Add = append(out.Add, k)
			}
		}
	}
	for _, r := range req.RevokeKeys {
		id, err := bundle.ParseKeyID(strings.TrimSpace(r))
		if err != nil {
			return out, invalid("revoke_keys: " + err.Error())
		}
		if !revAnnounced[id] {
			return out, invalid("revoke_keys: key " + id.String() + " is not revoked by the bundle")
		}
		if slices.Contains(rot.Revoke, id) {
			out.Revoke = append(out.Revoke, id)
		}
	}
	return out, nil
}
