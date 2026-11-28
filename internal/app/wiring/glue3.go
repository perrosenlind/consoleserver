package wiring

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/app/api"
	"github.com/perrosenlind/consoleserver/internal/app/files"
	"github.com/perrosenlind/consoleserver/internal/app/opsapi"
	"github.com/perrosenlind/consoleserver/internal/app/mcp"
	"github.com/perrosenlind/consoleserver/internal/app/plugin"
	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// approvalWaiter implements macro.ApprovalWaiter on the approval store.
type approvalWaiter struct{ st risk.Store }

func (a approvalWaiter) WaitApproval(ctx context.Context, id string) (contracts.ApprovalState, error) {
	ap, err := a.st.Wait(ctx, id)
	return ap.State, err
}

// approvalQueue adapts risk.Store to mcptools.ApprovalQueue.
type approvalQueue struct{ st risk.Store }

func (a approvalQueue) Create(ctx context.Context, ap contracts.Approval) (contracts.Approval, error) {
	return a.st.Create(ctx, ap)
}
func (a approvalQueue) Get(ctx context.Context, id string) (contracts.Approval, error) {
	return a.st.Get(ctx, id)
}

// recentOutput implements vendorapi.OutputReader from the broker ring.
type recentOutput struct{ b contracts.Broker }

// recentFrames is how far back fingerprinting looks in the session ring.
const recentFrames = 512

func (r recentOutput) RecentOutput(ctx context.Context, sessionID string, maxBytes int) ([]byte, error) {
	s, err := r.b.GetSession(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	if s.HeadSeq == 0 {
		return nil, nil
	}
	from := uint64(1)
	if s.HeadSeq > recentFrames {
		from = s.HeadSeq - recentFrames
	}
	out, err := api.CollectOutput(ctx, r.b, sessionID, contracts.Principal{Name: "vendor", Source: contracts.SourceSystem}, from, 0, maxBytes*4)
	if err != nil {
		return nil, err
	}
	var buf []byte
	for _, f := range out.Frames {
		if f.Dir == contracts.DirRX {
			buf = append(buf, f.Data...)
		}
	}
	if len(buf) > maxBytes {
		buf = buf[len(buf)-maxBytes:]
	}
	return buf, nil
}

// deviceStore implements vendorapi.DeviceStore over the device repo.
// The vendor profile id is recorded as the device label "vendor_profile"
// (the device record has no dedicated field yet).
type deviceStore struct{ repo api.DeviceRepo }

func (d deviceStore) GetDevice(ctx context.Context, id string) (contracts.Device, error) {
	return d.repo.GetDevice(ctx, id)
}

func (d deviceStore) SaveInventory(ctx context.Context, id string, inv contracts.DeviceInventory, profileID string) error {
	p := api.DevicePatch{Inventory: &inv}
	if profileID != "" {
		dv, err := d.repo.GetDevice(ctx, id)
		if err != nil {
			return err
		}
		labels := map[string]string{}
		for k, v := range dv.Labels {
			labels[k] = v
		}
		labels["vendor_profile"] = profileID
		p.Labels = &labels
	}
	_, err := d.repo.UpdateDevice(ctx, id, p)
	return err
}

// pluginTools bridges plugin-provided MCP tools (mcp.expose) behind two
// namespaced core tools, so plugins can never shadow core tool names and
// enabling/disabling a plugin needs no MCP re-registration.
type pluginTools struct{ m *plugin.Manager }

func (p pluginTools) provider(id string) *plugin.MCPToolsProvider {
	for _, pr := range p.m.MCPToolProviders() {
		if pr.PluginID == id {
			return pr
		}
	}
	return nil
}

func (p pluginTools) Tools() []mcp.Tool {
	ro := true
	return []mcp.Tool{
		{
			Name: "list_plugin_tools", Title: "List plugin tools",
			Description: "List MCP tools offered by enabled plugins (granted mcp.expose). Call them with call_plugin_tool.",
			InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`),
			Annotations: &mcp.ToolAnnotations{ReadOnlyHint: &ro},
			Handler: func(ctx context.Context, _ mcp.Call) (*mcp.Result, error) {
				type item struct {
					PluginID string           `json:"plugin_id"`
					Tools    []plugin.MCPTool `json:"tools"`
					Error    string           `json:"error,omitempty"`
				}
				var out []item
				for _, pr := range p.m.MCPToolProviders() {
					ts, err := pr.Tools(ctx)
					it := item{PluginID: pr.PluginID, Tools: ts}
					if err != nil {
						it.Error = "unavailable"
					}
					out = append(out, it)
				}
				b, _ := json.Marshal(map[string]any{"plugins": out})
				return mcp.TextResult(string(b), map[string]any{"plugins": out}), nil
			},
		},
		{
			Name: "call_plugin_tool", Title: "Call a plugin tool",
			Description: "Call a tool of an enabled plugin (see list_plugin_tools). Runs sandboxed with the plugin's granted capabilities.",
			InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["plugin_id","tool"],"properties":{"plugin_id":{"type":"string","minLength":1},"tool":{"type":"string","minLength":1,"maxLength":128},"args":{"type":"object"},"session_id":{"type":"string"}}}`),
			Handler: func(ctx context.Context, c mcp.Call) (*mcp.Result, error) {
				var a struct {
					PluginID  string          `json:"plugin_id"`
					Tool      string          `json:"tool"`
					Args      json.RawMessage `json:"args"`
					SessionID string          `json:"session_id"`
				}
				if err := mcp.DecodeArgs(c.Args, &a); err != nil {
					return nil, err
				}
				pr := p.provider(a.PluginID)
				if pr == nil {
					return mcp.ErrorResult(contracts.Errf(contracts.ErrNotFound, fmt.Sprintf("plugin %q has no MCP tools enabled", a.PluginID)), nil), nil
				}
				if len(a.Args) == 0 {
					a.Args = json.RawMessage(`{}`)
				}
				res, err := pr.CallTool(ctx, a.Tool, a.Args, a.SessionID)
				if err != nil {
					return mcp.ErrorResult(err, nil), nil
				}
				r := mcp.TextResult(res.Text, nil)
				r.IsError = res.IsError
				return r, nil
			},
		},
	}
}

// filesPcaps lists and opens captures stored under files pcap/ (for
// diagnostics bundles). Ids are file names relative to pcap/.
type filesPcaps struct{ m *files.Manager }

func (f filesPcaps) ListPcaps(ctx context.Context) ([]opsapi.PcapInfo, error) {
	var out []opsapi.PcapInfo
	cursor := ""
	for range 10 { // ≤ 10 pages
		p, err := f.m.List(ctx, "pcap", cursor, 500)
		if err != nil {
			return nil, err
		}
		for _, e := range p.Items {
			if !e.Dir {
				out = append(out, opsapi.PcapInfo{ID: e.Name, Name: e.Name, Size: e.Size})
			}
		}
		if p.NextCursor == "" || len(out) >= opsapi.MaxPcaps {
			break
		}
		cursor = p.NextCursor
	}
	if len(out) > opsapi.MaxPcaps {
		out = out[:opsapi.MaxPcaps]
	}
	return out, nil
}

func (f filesPcaps) OpenPCAP(ctx context.Context, id string) (io.ReadCloser, error) {
	if id == "" || strings.ContainsAny(id, "/\\") || path.Clean(id) != id {
		return nil, contracts.Errf(contracts.ErrInvalid, "bad capture id")
	}
	fh, _, err := f.m.Open(ctx, "pcap/"+id)
	if err != nil {
		return nil, err
	}
	return fh, nil
}
