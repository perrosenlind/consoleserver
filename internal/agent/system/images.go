package system

import (
	"context"
	"errors"
	"path"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/bundle"
)

// KindImages is the job kind of system/images/load.
const KindImages = "images.load"

// imageLoadTimeout bounds one `docker load` / `podman load`.
const imageLoadTimeout = 30 * time.Minute

// errNoRuntime is answered with 501: no docker or podman on this host.
var errNoRuntime = errors.New("no container runtime (docker or podman) on this host")

// ImageLoadRequest loads the image target of a signed bundle into the local
// container runtime (container profile). Like stage, the agent copies and
// verifies the bundle itself; it never loads an archive the csd user could
// have replaced.
type ImageLoadRequest struct {
	BundlePath string `json:"bundle_path"`
	// TargetID is the manifest member path of the images target.
	TargetID string `json:"target_id"`
}

// ImageLoadResult is the result of an images.load job.
type ImageLoadResult struct {
	Component string `json:"component"`
	Version   string `json:"version"`
	Runtime   string `json:"runtime"`
	Digest    string `json:"digest,omitempty"`
	Output    string `json:"output,omitempty"`
}

// runtime returns the first container runtime found (docker, then podman).
func (s *Service) runtime() (string, error) {
	for _, n := range []string{"docker", "podman"} {
		if p, err := s.deps.LookPath(n); err == nil && p != "" {
			return p, nil
		}
	}
	return "", errNoRuntime
}

// LoadImage validates the request and starts an images.load job. It
// returns errNoRuntime when no container runtime is installed.
func (s *Service) LoadImage(req ImageLoadRequest) (*Job, error) {
	if err := s.validateBundlePath(req.BundlePath); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(req.TargetID, "payload/") || len(req.TargetID) > 512 {
		return nil, invalid("target_id must be a manifest member path (payload/...)")
	}
	rt, err := s.runtime()
	if err != nil {
		return nil, err
	}
	return s.jobs.startFunc(KindImages, map[string]string{"bundle_path": req.BundlePath, "target_id": req.TargetID}, func(ctx context.Context, progress func(string)) (any, error) {
		return s.loadImage(ctx, req, rt, progress)
	})
}

func (s *Service) loadImage(ctx context.Context, req ImageLoadRequest, rt string, progress func(string)) (any, error) {
	imp, err := s.importBundle(ctx, req.BundlePath, progress)
	if err != nil {
		return nil, err
	}
	defer imp.remove()
	t, ok := imp.v.Target(req.TargetID)
	if !ok || t.Kind != bundle.KindImages {
		return nil, invalid("target " + req.TargetID + " is not an images target of the bundle")
	}
	if !t.AppliesTo(s.cfg.Arch) {
		return nil, invalid("image " + t.ID + " is for " + t.Arch + ", this host is " + s.cfg.Arch)
	}
	if err := s.checkReleaseSeq(imp.v.Manifest.ReleaseSeq); err != nil {
		return nil, err
	}
	if err := s.checkFree(s.bundlesDir(), 2*t.Size+freeMargin); err != nil {
		return nil, err
	}
	archive := path.Join(s.bundlesDir(), ".image-"+s.newID(8)+".tar")
	defer func() { _ = s.deps.Tree.RemoveAll(archive) }()
	progress("extracting " + t.Path)
	if err := s.extractTarget(ctx, imp, t, archive); err != nil {
		return nil, err
	}
	progress("loading " + t.ID + " with " + path.Base(rt))
	lctx, cancel := context.WithTimeout(ctx, imageLoadTimeout)
	defer cancel()
	res, err := s.deps.Runner.Run(lctx, sys.Cmd{Name: rt, Args: []string{"load", "-i", archive}})
	out := tail(strings.TrimSpace(string(res.Stdout)+"\n"+string(res.Stderr)), 4096)
	if err != nil {
		return nil, unavailable(path.Base(rt) + " load failed: " + out)
	}
	s.log.Info("container image loaded", "component", t.ID, "runtime", rt, "bundle_id", imp.v.Manifest.BundleID)
	return ImageLoadResult{Component: t.ID, Version: t.EffectiveVersion(imp.v.Manifest), Runtime: path.Base(rt), Digest: t.Digest, Output: out}, nil
}
