package tools

import (
	"strings"
	"testing"
)

func TestHuntNext7InteractshOASTServer(t *testing.T) {
	reg := SeedFlowRegistry()
	_, _, flow, ok := LookupSeededFlow(reg, "interactsh-client.f1-token-watch")
	if !ok {
		// Find any interactsh flow id from the registry.
		for _, set := range reg.Sets {
			if set.Tool == "interactsh-client" && len(set.Flows) > 0 {
				flow, ok = set.Flows[0], true
			}
		}
	}
	if !ok {
		t.Skip("no interactsh-client seeded flow")
	}
	// Target host alone must never build `-s <target>`.
	_, err := BuildFlowArgv("interactsh-client", flow, FlowArgvInput{
		Target: "127.0.0.1", Host: "127.0.0.1", BaseURL: "http://127.0.0.1:12797",
		ScopeHosts: []string{"127.0.0.1"}, HostCapRate: 5,
	})
	if err == nil || !strings.Contains(err.Error(), "oast_server") {
		t.Fatalf("interactsh without OAST err = %v, want oast_server missing-input", err)
	}
	res, err := BuildFlowArgv("interactsh-client", flow, FlowArgvInput{
		Target: "127.0.0.1", Host: "127.0.0.1", BaseURL: "http://127.0.0.1:12797",
		OASTServer: "oast.example.net", ScopeHosts: []string{"127.0.0.1"}, HostCapRate: 5,
	})
	if err != nil {
		t.Fatalf("interactsh with OAST err = %v", err)
	}
	joined := strings.Join(res.Argv, " ")
	if !strings.Contains(joined, "-s oast.example.net") {
		t.Fatalf("interactsh argv %q missing own OAST server", joined)
	}
}
