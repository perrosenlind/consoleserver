package vendorapi

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/app/configmgmt"
	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/app/vendor"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// RiskRuleSource returns a risk rule source (assignable to
// riskapi.RuleSource) with every vendor profile's default rules
// (ids "vendor.<vendor>.<rule>", scope vendor:<id>).
func RiskRuleSource(vs *vendor.Store) func(context.Context) ([]risk.Rule, error) {
	return func(context.Context) ([]risk.Rule, error) {
		return risk.RulesFromContract(vs.Registry().RiskRules("")), nil
	}
}

// RedactionSource returns the vendor default redaction rules (assignable to
// riskapi.RedactionSource).
func RedactionSource(vs *vendor.Store) func(context.Context) ([]contracts.RedactionRule, error) {
	return func(context.Context) ([]contracts.RedactionRule, error) {
		return vs.Registry().RedactionRules(""), nil
	}
}

// NewProcedureProvider returns a configmgmt.ProcedureProvider backed by the
// vendor profiles' capture/deploy procedures. Unknown vendors (or vendors
// without a procedure) yield not_found so configmgmt.ChainProviders falls
// back to configmgmt.Builtins. Pager handling, confirmations and deploy
// details missing from the vendor data are taken from the built-in recipe of
// the same vendor when there is one.
func NewProcedureProvider(vs *vendor.Store) configmgmt.ProcedureProvider { return procProvider{vs} }

type procProvider struct{ vs *vendor.Store }

// defaultPager matches the common pager prompts ("--More--", "---(more 42%)---", "---- More ----").
const defaultPager = `(?i)-{2,} ?\(?more( \d+%)?\)? ?-{2,}`

func (p procProvider) Procedure(ctx context.Context, vendorName, platform string) (configmgmt.Procedure, error) {
	reg := p.vs.Registry()
	vid, ok := ResolveVendor(reg, vendorName)
	if !ok {
		return configmgmt.Procedure{}, contracts.Errf(contracts.ErrNotFound, fmt.Sprintf("no vendor profile for %q", vendorName))
	}
	cp, ok := reg.CaptureProcedure(vid, platform)
	if !ok {
		return configmgmt.Procedure{}, contracts.Errf(contracts.ErrNotFound, fmt.Sprintf("vendor %q has no config procedure", vid))
	}
	base, err := configmgmt.Builtins().Procedure(ctx, vid, platform)
	hasBase := err == nil
	return toProcedure(vid, platform, cp, base, hasBase), nil
}

func toProcedure(vid, platform string, cp vendor.CaptureProcedure, base configmgmt.Procedure, hasBase bool) configmgmt.Procedure {
	if platform == "" && len(cp.Platforms) > 0 {
		platform = cp.Platforms[0]
	}
	pr := configmgmt.Procedure{
		Vendor: vid, Platform: platform, Prompt: cp.Prompt,
		PagerPattern: defaultPager, PagerResponse: " ", AbortSequence: "\x03",
		ErrorPatterns: cp.Deploy.ErrorPatterns,
		Capture: configmgmt.CaptureSpec{
			PagingDisable: cp.PagingDisable, PagingRestore: cp.PagingRestore, Command: cp.CaptureCommand,
			StartMarker: cp.StartMarker, IncludeStart: cp.IncludeMarkers,
			EndMarker: cp.EndMarker, IncludeEnd: cp.IncludeMarkers,
			NoisePatterns: cp.Strip, MinLines: 1,
		},
	}
	if hasBase {
		pr.PagerPattern, pr.PagerResponse, pr.AbortSequence = base.PagerPattern, base.PagerResponse, base.AbortSequence
		if len(pr.ErrorPatterns) == 0 {
			pr.ErrorPatterns = base.ErrorPatterns
		}
		pr.Deploy.CommentPrefixes, pr.Deploy.SkipPatterns = base.Deploy.CommentPrefixes, base.Deploy.SkipPatterns
	}
	pr.Confirms = confirms(cp.Deploy.Confirm)
	if len(pr.Confirms) == 0 && hasBase {
		pr.Confirms = base.Confirms
	}
	d := cp.Deploy
	pr.Deploy.SaveCommands = d.Save
	switch d.Strategy {
	case vendor.DeployPasteConfig:
		pr.Deploy.DefaultStrategy = configmgmt.StrategyMerge
		pr.Deploy.ConfigEnter, pr.Deploy.ConfigExit = d.Enter, d.Exit
	case vendor.DeployCommit:
		if hasBase && base.Deploy.DefaultStrategy == configmgmt.StrategyCommit {
			// The built-in recipe models commit-confirmed precisely.
			save := pr.Deploy.SaveCommands
			pr.Deploy = base.Deploy
			if len(save) > 0 {
				pr.Deploy.SaveCommands = save
			}
			pr.Rollback = base.Rollback
			return pr
		}
		pr.Deploy.DefaultStrategy = configmgmt.StrategyCommit
		pr.Deploy.CommitEnter = d.Enter
		if len(d.Load) > 0 {
			if d.Mode == "replace" {
				pr.Deploy.LoadReplace = d.Load[0]
			} else {
				pr.Deploy.LoadMerge = d.Load[0]
			}
		}
		pr.Deploy.LoadEnd = strings.Join(d.LoadEnd, "")
		pr.Deploy.CommitConfirm = append(append([]string(nil), d.Commit...), d.Exit...)
		pr.Deploy.CommitDiscard = append([]string(nil), d.Exit...)
	default: // paste
		pr.Deploy.DefaultStrategy = configmgmt.StrategyPaste
	}
	pr.Deploy.Strategies = []configmgmt.Strategy{pr.Deploy.DefaultStrategy}
	pr.Rollback.GenericStrategy = pr.Deploy.DefaultStrategy
	if len(d.Rollback) > 0 && !hasPlaceholder(d.Rollback) {
		pr.Rollback.Commands = d.Rollback
	} else if hasBase {
		pr.Rollback = base.Rollback
		if pr.Rollback.GenericStrategy == "" || !contains(pr.Deploy.Strategies, pr.Rollback.GenericStrategy) {
			pr.Rollback.GenericStrategy = pr.Deploy.DefaultStrategy
		}
		if pr.Rollback.RequiresCheckpoint {
			pr.Deploy.Checkpoint = base.Deploy.Checkpoint
		}
	}
	return pr
}

func contains(ss []configmgmt.Strategy, s configmgmt.Strategy) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

func hasPlaceholder(cmds []string) bool {
	for _, c := range cmds {
		if strings.Contains(c, "{") {
			return true
		}
	}
	return false
}

// confirms maps the vendor regex → reply map (sorted for determinism). An
// empty reply means "press Enter"; other replies are followed by Enter.
func confirms(m map[string]string) []configmgmt.Confirm {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]configmgmt.Confirm, 0, len(keys))
	for _, k := range keys {
		v := m[k]
		if !strings.HasSuffix(v, "\r") && !strings.HasSuffix(v, "\n") {
			v += "\r"
		}
		out = append(out, configmgmt.Confirm{Pattern: k, Response: v})
	}
	return out
}
