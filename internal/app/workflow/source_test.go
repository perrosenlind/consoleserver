package workflow

import (
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestStepSource(t *testing.T) {
	if stepSource(Trigger{Principal: contracts.Principal{Source: contracts.SourceMCP}}) != contracts.SourceMCP {
		t.Fatal("MCP-started runs must send as MCP")
	}
	for _, s := range []contracts.Source{contracts.SourceREST, contracts.SourceWeb, contracts.SourceSystem, ""} {
		if stepSource(Trigger{Principal: contracts.Principal{Source: s}}) != contracts.SourceWorkflow {
			t.Fatalf("%s", s)
		}
	}
}
