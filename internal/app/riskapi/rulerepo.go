package riskapi

import (
	"context"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// ruleRepo stores risk rules in a form every reader understands: action
// rules are written with the "action:" pattern prefix as well as kind=1.
// The broker decodes rows as contracts.RiskRule (no kind field) and derives
// the kind from that prefix via risk.RuleFromContract; without it an action
// rule would be enforced on TX lines.
type ruleRepo struct{ *db.DocRepo }

func storedRuleBody(body any) any {
	r, ok := body.(RiskRule)
	if !ok {
		return body
	}
	if r.Kind == risk.MatchAction && !strings.HasPrefix(r.Pattern, risk.ActionPrefix) {
		r.Pattern = risk.ActionPrefix + r.Pattern
	}
	return r
}

// Create implements the DocRepo method with the stored rule form.
func (r ruleRepo) Create(ctx context.Context, name string, body any, enabled bool) (db.Doc, error) {
	return r.DocRepo.Create(ctx, name, storedRuleBody(body), enabled)
}

// Update implements the DocRepo method with the stored rule form.
func (r ruleRepo) Update(ctx context.Context, id, name string, body any, enabled bool) (db.Doc, error) {
	return r.DocRepo.Update(ctx, id, name, storedRuleBody(body), enabled)
}

// normalizeStored turns a decoded row back into the in-memory form (bare
// pattern, kind=action) whether it was written with or without the prefix.
func normalizeStored(r *RiskRule) {
	if rest, ok := strings.CutPrefix(r.Pattern, risk.ActionPrefix); ok {
		r.Pattern = rest
		r.Kind = risk.MatchAction
	}
}
