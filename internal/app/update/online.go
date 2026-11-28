package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/bundle"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// ChannelConfig enables the optional online update channel (§77). It is only contacted when an
// operator explicitly asks (check / download); there is no background polling.
//
// The channel serves, relative to URL:
//
//	latest.json          {"product","version","bundle_url","sha256","size","release_notes","created_at"}
//	latest.json.minisig  minisign signature of latest.json by a trusted bundle key
//
// bundle_url may be relative to URL. The downloaded bundle is verified like an upload.
type ChannelConfig struct {
	URL    string       // e.g. https://updates.example.org/csd/stable/
	Client *http.Client // default: 30 s timeout for the pointer; downloads use the request context
}

const maxPointerBytes = 64 << 10

// ChannelInfo is the verified channel pointer.
type ChannelInfo struct {
	Product      string    `json:"product"`
	Version      string    `json:"version"`
	BundleURL    string    `json:"bundle_url"`
	SHA256       string    `json:"sha256"`
	Size         int64     `json:"size"`
	ReleaseNotes string    `json:"release_notes,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	KeyID        string    `json:"key_id"`
	Available    bool      `json:"available"` // newer than the running version
}

func (s *Service) client() *http.Client {
	if s.cfg.Channel.Client != nil {
		return s.cfg.Channel.Client
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (s *Service) fetch(ctx context.Context, u string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", u, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("GET %s: response larger than %d bytes", u, limit)
	}
	return b, nil
}

func (s *Service) channelBase() (*url.URL, error) {
	if s.cfg.Channel == nil || s.cfg.Channel.URL == "" {
		return nil, errf(contracts.ErrUnavailable, "no online update channel configured (offline-first); upload a bundle instead")
	}
	base, err := url.Parse(s.cfg.Channel.URL)
	if err != nil || (base.Scheme != "https" && base.Scheme != "http") || base.Host == "" {
		return nil, errf(contracts.ErrInvalid, "invalid update channel URL %q", s.cfg.Channel.URL)
	}
	if !strings.HasSuffix(base.Path, "/") {
		base.Path += "/"
	}
	return base, nil
}

// CheckChannel fetches and verifies the channel pointer. Only called on operator request.
func (s *Service) CheckChannel(ctx context.Context) (*ChannelInfo, error) {
	base, err := s.channelBase()
	if err != nil {
		return nil, err
	}
	pb, err := s.fetch(ctx, base.ResolveReference(&url.URL{Path: "latest.json"}).String(), maxPointerBytes)
	if err != nil {
		return nil, errf(contracts.ErrUnavailable, "update channel: %v", err)
	}
	sb, err := s.fetch(ctx, base.ResolveReference(&url.URL{Path: "latest.json.minisig"}).String(), 4<<10)
	if err != nil {
		return nil, errf(contracts.ErrUnavailable, "update channel: %v", err)
	}
	sig, err := bundle.ParseSignature(sb)
	if err != nil {
		return nil, errf(contracts.ErrInvalid, "update channel signature: %v", err)
	}
	ts, err := s.trust()
	if err != nil {
		return nil, err
	}
	pk, err := ts.Lookup(sig.KeyID)
	if err == nil {
		err = sig.Verify(pk, pb)
	}
	if err != nil {
		s.emit("update.verify_failed", "warning", "update channel pointer verification failed: "+err.Error(), nil)
		return nil, errf(contracts.ErrInvalid, "update channel pointer: %v", err)
	}
	var info ChannelInfo
	dec := json.NewDecoder(bytes.NewReader(pb))
	if err := dec.Decode(&info); err != nil {
		return nil, errf(contracts.ErrInvalid, "update channel pointer: %v", err)
	}
	if info.Product != bundle.Product || info.BundleURL == "" || info.Size <= 0 || len(info.SHA256) != 64 {
		return nil, errf(contracts.ErrInvalid, "update channel pointer is incomplete")
	}
	if _, err := bundle.ParseVersion(info.Version); err != nil {
		return nil, errf(contracts.ErrInvalid, "update channel pointer version: %v", err)
	}
	ref, err := url.Parse(info.BundleURL)
	if err != nil {
		return nil, errf(contracts.ErrInvalid, "update channel bundle_url: %v", err)
	}
	info.BundleURL = base.ResolveReference(ref).String()
	info.KeyID = sig.KeyID.String()
	info.Available = bundle.CompareVersions(info.Version, s.cfg.Version()) > 0
	if info.Available {
		s.emit("update.available", "info", "csd "+info.Version+" is available", map[string]any{"version": info.Version})
	}
	return &info, nil
}

// Download fetches the channel's latest bundle as a background job; the result is a normal
// verified upload (job message names its id).
func (s *Service) Download(ctx context.Context) (*Job, error) {
	info, err := s.CheckChannel(ctx)
	if err != nil {
		return nil, err
	}
	if info.Size > s.cfg.MaxUploadBytes {
		return nil, errf(contracts.ErrResourceLimit, "bundle larger than %d bytes", s.cfg.MaxUploadBytes)
	}
	if err := s.checkSpace(info.Size); err != nil {
		return nil, err
	}
	j := &Job{Kind: KindDownload, Step: "download", FromVersion: s.cfg.Version(), ToVersion: info.Version}
	if err := s.begin(j); err != nil {
		return nil, err
	}
	c := *j
	rctx := s.ctx()
	timeout := s.cfg.DownloadTimeout
	if timeout <= 0 {
		timeout = 30*time.Minute + time.Duration(info.Size/(100<<10))*time.Second
	}
	s.wg.Go(func() {
		dctx, cancel := context.WithTimeout(rctx, timeout)
		defer cancel()
		u, err := s.download(dctx, info)
		if err != nil {
			s.fail(j.ID, "download", err)
			return
		}
		s.update(j.ID, func(j *Job) { j.UploadID, j.BundleID = u.ID, u.Manifest.BundleID })
		s.finish(j.ID, StateSucceeded, "downloaded and verified as upload "+u.ID, "")
	})
	return &c, nil
}

func (s *Service) download(ctx context.Context, info *ChannelInfo) (*Upload, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, info.BundleURL, nil)
	if err != nil {
		return nil, err
	}
	hc := *s.client()
	hc.Timeout = 0 // large body: bounded by ctx, size and the stall-free reader below
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", info.BundleURL, resp.Status)
	}
	hr := &digestReader{r: resp.Body, h: sha256.New(), want: info.SHA256}
	return s.Upload(ctx, hr, info.Size, "online", true)
}

// digestReader fails at EOF when the content does not match want.
type digestReader struct {
	r    io.Reader
	h    hash.Hash
	want string
}

func (d *digestReader) Read(p []byte) (int, error) {
	n, err := d.r.Read(p)
	d.h.Write(p[:n])
	if errors.Is(err, io.EOF) && hex.EncodeToString(d.h.Sum(nil)) != d.want {
		return n, errors.New("downloaded bundle does not match the channel sha256")
	}
	return n, err
}
