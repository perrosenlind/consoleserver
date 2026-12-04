package auth

import (
	"strings"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// inProcess are the sources of principals created inside csd (workflows,
// macros, triggers, plugins, serial-over-IP, SYSTEM). They are authorized
// when the automation is created (which needed operator) and carry no user.
var inProcess = map[contracts.Source]bool{
	contracts.SourceMacro: true, contracts.SourceWorkflow: true, contracts.SourceTrigger: true,
	contracts.SourceSystem: true, contracts.SourcePlugin: true, contracts.SourceRFC2217: true, contracts.SourceTCP: true,
}

// Authorizer implements authz.Authorizer with the ADR-028 role rules by
// action name. It backs up the central route policy for handlers that call
// Allow; HTTP requests were already authenticated and route-checked by
// Middleware.
type Authorizer struct {
	// Disabled permits everything (app.auth.disabled).
	Disabled bool
}

// publicActions may be performed by the anonymous principal of a public
// route.
var publicActions = map[string]bool{"system.health": true}

// sensitiveReadPrefixes are reads that still need admin (ADR-028 §8
// sensitive reads).
var sensitiveReadPrefixes = []string{"secrets.", "backups.", "backup.", "diagnostics", "auth.users", "auth.settings"}

// operatorActions are exceptions to the admin prefixes below.
var operatorActions = map[string]bool{"network.tools": true}

// adminActionPrefixes need admin for mutations (and sessions.open_shell).
var adminActionPrefixes = []string{"secrets.", "backups.", "backup.", "diagnostics", "auth.users", "auth.settings",
	"certificates.", "acme.", "listeners.", "settings.", "sessions.open_shell", "storage_", "risk_rules.",
	"redaction_rules.", "plugins.", "system", "network.", "services.", "updates.", "ssh_profiles.", "telnet_profiles."}

// readOnlySuffixes mark read actions.
var readOnlySuffixes = []string{".list", ".get", ".read", ".count", ".stream", ".search", ".sources", ".preview",
	".evaluate", ".test", ".validate", ".dry_run", ".complete", ".schema", ".nodes", ".highlight", ".info", ".health",
	".topology", ".output", ".download", ".list_runs", ".get_run", ".sections", ".export", ".next"}

func hasPrefix(s string, ps []string) bool {
	for _, p := range ps {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// RequiredRole returns the minimum role for an action: reads need viewer
// (admin for sensitive reads), mutations operator (admin for the
// configuration areas of ADR-028 §8).
func RequiredRole(action string) contracts.Role {
	if strings.HasPrefix(action, "mcp.") {
		return contracts.RoleViewer // per-method/tool rules live in internal/app/mcp
	}
	for _, s := range readOnlySuffixes {
		if strings.HasSuffix(action, s) {
			if hasPrefix(action, sensitiveReadPrefixes) {
				return contracts.RoleAdmin
			}
			return contracts.RoleViewer
		}
	}
	if operatorActions[action] {
		return contracts.RoleOperator
	}
	if hasPrefix(action, adminActionPrefixes) {
		return contracts.RoleAdmin
	}
	return contracts.RoleOperator
}

// Allow implements authz.Authorizer.
func (a Authorizer) Allow(p contracts.Principal, action, resource string) error {
	if a.Disabled {
		return nil
	}
	if p.UserID == "" {
		if inProcess[p.Source] {
			return nil
		}
		if publicActions[action] {
			return nil
		}
		return contracts.Errf(contracts.ErrUnauthenticated, "authentication required")
	}
	need := RequiredRole(action)
	if !p.Role.AtLeast(need) {
		return &contracts.Error{Code: contracts.ErrForbidden, Message: "requires role " + string(need),
			Details: map[string]any{"required_role": string(need), "action": action}}
	}
	return nil
}
