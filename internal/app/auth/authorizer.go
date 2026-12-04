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

// adminActionPrefixes need admin for any action (reads included).
var adminActionPrefixes = []string{"secrets.", "backups.", "backup.", "diagnostics", "auth.users", "auth.settings",
	"certificates.", "acme.update", "listeners.update", "listeners.confirm", "settings.update", "sessions.open_shell",
	"storage_retention.update", "storage_retention.run", "storage_routes.update", "storage_targets.create",
	"storage_targets.update", "storage_targets.delete", "risk_rules.create", "risk_rules.update", "risk_rules.delete",
	"redaction_rules.create", "redaction_rules.update", "redaction_rules.delete", "plugins.", "system.reboot",
	"system.shutdown", "system_services.restart", "network.", "services.", "updates.", "ssh_profiles.create",
	"ssh_profiles.update", "ssh_profiles.delete", "telnet_profiles.create", "telnet_profiles.update", "telnet_profiles.delete"}

// readOnlySuffixes mark viewer actions.
var readOnlySuffixes = []string{".list", ".get", ".read", ".count", ".stream", ".search", ".sources", ".preview",
	".evaluate", ".test", ".validate", ".dry_run", ".complete", ".schema", ".nodes", ".highlight", ".info", ".health",
	".topology", ".output", ".download", ".list_runs", ".get_run", ".sections", ".export"}

// RequiredRole returns the minimum role for an action.
func RequiredRole(action string) contracts.Role {
	for _, p := range adminActionPrefixes {
		if strings.HasPrefix(action, p) {
			return contracts.RoleAdmin
		}
	}
	if strings.HasPrefix(action, "mcp.") {
		return contracts.RoleViewer // per-method/tool rules live in internal/app/mcp
	}
	for _, s := range readOnlySuffixes {
		if strings.HasSuffix(action, s) {
			return contracts.RoleViewer
		}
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
