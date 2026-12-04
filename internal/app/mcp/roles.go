package mcp

import "github.com/perrosenlind/consoleserver/internal/contracts"

// Role rules for authenticated MCP callers (ADR-028 §8). Principals without
// a user (authentication disabled, in-process callers, tests) are not
// restricted here.

// viewerMethods are the JSON-RPC methods a viewer may call (tools/call is
// further limited to read-only tools by toolAllowed).
var viewerMethods = map[string]bool{
	"initialize": true, "ping": true, "tools/list": true, "tools/call": true,
	"resources/list": true, "resources/templates/list": true, "resources/read": true,
}

func roleErr(min contracts.Role, msg string) error {
	return &contracts.Error{Code: contracts.ErrForbidden, Message: msg, Details: map[string]any{"required_role": string(min)}}
}

func methodAllowed(p contracts.Principal, method string) error {
	if p.UserID == "" || p.Role.AtLeast(contracts.RoleOperator) {
		return nil
	}
	if p.Role.AtLeast(contracts.RoleViewer) && viewerMethods[method] {
		return nil
	}
	return roleErr(contracts.RoleOperator, "method "+method+" requires role operator")
}

func (s *Server) toolAllowed(p contracts.Principal, t Tool) error {
	if p.UserID == "" || p.Role.AtLeast(contracts.RoleAdmin) {
		return nil
	}
	if s.opts.AdminTool != nil && s.opts.AdminTool(t.Name) {
		return roleErr(contracts.RoleAdmin, "tool "+t.Name+" requires role admin")
	}
	if p.Role.AtLeast(contracts.RoleOperator) {
		return nil
	}
	if p.Role == contracts.RoleViewer && t.Annotations != nil && t.Annotations.ReadOnlyHint != nil && *t.Annotations.ReadOnlyHint {
		return nil
	}
	return roleErr(contracts.RoleOperator, "tool "+t.Name+" is not read-only and requires role operator")
}

// shellAllowed reports whether p may open a local shell session (admin).
func shellAllowed(p contracts.Principal) bool {
	return p.UserID == "" || p.Role.AtLeast(contracts.RoleAdmin)
}
