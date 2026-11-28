package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Resource URIs.
const (
	URIAdapters      = "csd://adapters"
	uriSessionPrefix = "csd://sessions/"
	uriBufferSuffix  = "/buffer"
	maxBufferBytes   = 256 << 10
	maxListedBuffers = 100
)

// CoreResources returns the M1 resource provider: csd://adapters and
// csd://sessions/{id}/buffer.
func CoreResources(d CoreDeps) ResourceProvider {
	return &coreRes{d: d, idle: 100 * time.Millisecond, total: 2 * time.Second}
}

type coreRes struct {
	d     CoreDeps
	idle  time.Duration // stop reading after this much silence
	total time.Duration // hard bound on a buffer read
}

func (c *coreRes) Resources(ctx context.Context) ([]Resource, error) {
	out := []Resource{{URI: URIAdapters, Name: "adapters", Title: "Serial adapters", Description: "All serial adapters (JSON)", MimeType: "application/json"}}
	ss, err := c.d.Broker.ListSessions(ctx)
	if err != nil {
		return nil, err
	}
	for i, s := range ss {
		if i >= maxListedBuffers {
			break
		}
		title := s.Title
		if title == "" {
			title = string(s.Kind) + " " + s.Target
		}
		out = append(out, Resource{URI: uriSessionPrefix + s.ID + uriBufferSuffix, Name: "session-" + s.ID + "-buffer",
			Title: title + " buffer", Description: "Recent terminal output of session " + s.ID + " (ANSI stripped)", MimeType: "text/plain"})
	}
	return out, nil
}

func (c *coreRes) Templates() []ResourceTemplate {
	return []ResourceTemplate{{URITemplate: "csd://sessions/{id}/buffer", Name: "session-buffer",
		Description: "Recent terminal output of a session (ANSI stripped, at most 256 KiB)", MimeType: "text/plain"}}
}

func (c *coreRes) Read(ctx context.Context, uri string) ([]ResourceContents, error) {
	if uri == URIAdapters {
		items, err := c.d.Adapters.ListAdapters(ctx, api.AdapterFilter{}, api.ListQuery{Limit: maxListItems})
		if err != nil {
			return nil, err
		}
		if items == nil {
			items = []contracts.Adapter{}
		}
		b, _ := json.Marshal(map[string]any{"adapters": items})
		return []ResourceContents{{URI: uri, MimeType: "application/json", Text: string(b)}}, nil
	}
	if strings.HasPrefix(uri, uriSessionPrefix) && strings.HasSuffix(uri, uriBufferSuffix) {
		id := strings.TrimSuffix(strings.TrimPrefix(uri, uriSessionPrefix), uriBufferSuffix)
		if id == "" || strings.Contains(id, "/") {
			return nil, contracts.Errf(contracts.ErrNotFound, "bad session uri")
		}
		text, err := c.buffer(ctx, id)
		if err != nil {
			return nil, err
		}
		return []ResourceContents{{URI: uri, MimeType: "text/plain", Text: text}}, nil
	}
	return nil, nil
}

// buffer replays what the broker ring still holds. Attach(fromSeq=1)
// replays everything after seq 1 (a gap marker precedes it when the ring
// has already wrapped); reading stops after a short silence.
func (c *coreRes) buffer(ctx context.Context, id string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, c.total)
	defer cancel()
	sub, err := c.d.Broker.Attach(ctx, id, contracts.Principal{Name: "anonymous", Source: contracts.SourceMCP, ClientID: "mcp-resource"}, 1, false)
	if err != nil {
		return "", err
	}
	defer sub.Close()
	buf := newTailBuffer(maxBufferBytes)
	idle := time.NewTimer(c.idle)
	defer idle.Stop()
	for {
		select {
		case f, ok := <-sub.Frames():
			if !ok {
				return StripANSI(buf.String()), nil
			}
			if f.Dir == contracts.DirRX {
				buf.Write(f.Data)
			}
			idle.Reset(c.idle)
		case <-idle.C:
			return StripANSI(buf.String()), nil
		case <-ctx.Done():
			return StripANSI(buf.String()), nil
		}
	}
}
