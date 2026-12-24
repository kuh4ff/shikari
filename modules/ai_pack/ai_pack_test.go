package ai_pack

import (
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestRunDetectors(t *testing.T) {
	inv := discovery.Inventory{
		Target: "kuashal.tech",
		Endpoints: []discovery.Endpoint{
			{Method: "POST", Path: "/api/ai/chat", URL: "https://kuashal.tech/api/ai/chat"},
			{Method: "GET", Path: "/mcp/apps/list", URL: "https://kuashal.tech/mcp/apps/list"},
			{Method: "GET", Path: "/api/memory", URL: "https://kuashal.tech/api/memory"},
			{Method: "GET", Path: "/agents/registry", URL: "https://kuashal.tech/agents/registry"},
			{Method: "GET", Path: "/.well-known/oauth-authorization-server", URL: "https://kuashal.tech/.well-known/oauth-authorization-server"},
		},
	}
	s := &core.Scope{Target: "kuashal.tech", Accounts: []string{"test-user-a", "test-user-b"}}
	cands, _ := Run(inv, s)
	mods := map[string]bool{}
	for _, cd := range cands {
		mods[cd.Module] = true
		if cd.Severity != "Info" || cd.Confidence != "Low" {
			t.Fatalf("AI-pack candidates must be Info/Low, got %s/%s for %s", cd.Severity, cd.Confidence, cd.Module)
		}
	}
	for _, want := range []string{"h17_llm", "h37_mcp_apps", "h38_memory", "h39_trust", "h44_mcp_auth", "h51_nhi"} {
		if !mods[want] {
			t.Fatalf("want candidate from %s, got %v", want, mods)
		}
	}
}
