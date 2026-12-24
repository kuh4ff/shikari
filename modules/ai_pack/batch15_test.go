package ai_pack

import (
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestBatch15H44Shapes(t *testing.T) {
	if mcpAuthClass("/mcp/auth-guide") != "" {
		t.Fatal("guide slug must not classify")
	}
	if mcpAuthClass("/.well-known/oauth-protected-resource") != "prm" {
		t.Fatal("PRM document missed")
	}
	if mcpAuthClass("/mcp/auth") != "mcp-auth" {
		t.Fatal("/mcp/auth missed")
	}
	scope := &core.Scope{Target: "x.example", InScope: []string{"x.example"}}
	inv := discovery.Inventory{Target: "x.example", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/.well-known/oauth-authorization-server", URL: "https://x.example/.well-known/oauth-authorization-server?x=SECRET"},
		{Method: "GET", Path: "/.well-known/oauth-authorization-server", URL: "https://x.example/.well-known/oauth-authorization-server"},
	}}
	cands, _ := Run(inv, scope)
	var h44 []core.Candidate
	for _, cd := range cands {
		if cd.Module == "h44_mcp_auth" {
			h44 = append(h44, cd)
		}
	}
	if len(h44) != 1 {
		t.Fatalf("want 1 deduped h44, got %+v", h44)
	}
	if h44[0].CWE != "CWE-287" || strings.Contains(h44[0].URL, "SECRET") {
		t.Fatalf("bad h44 candidate: %+v", h44[0])
	}
	if !strings.Contains(h44[0].Title, "linkage unproven") {
		t.Fatalf("non-MCP OAuth discovery must not claim MCP: %+v", h44[0])
	}
}
