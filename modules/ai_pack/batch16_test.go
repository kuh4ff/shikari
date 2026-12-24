package ai_pack

import (
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestBatch16H37Linkage(t *testing.T) {
	scope := &core.Scope{Target: "x.example", InScope: []string{"x.example"}}
	// Bare /tasks todo app: no H37.
	inv := discovery.Inventory{Target: "x.example", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/tasks", URL: "https://x.example/api/tasks"},
	}}
	got, skips := Run(inv, scope)
	for _, cd := range got {
		if cd.Module == "h37_mcp_apps" {
			t.Fatalf("bare tasks flagged H37: %+v", cd)
		}
	}
	joined := strings.Join(skips, " ")
	if !strings.Contains(joined, "unlinked") {
		t.Fatalf("unlinked tasks not named: %v", skips)
	}
	// MCP present: /mcp/apps + linked tasks, deduped, query stripped.
	inv.Endpoints = append(inv.Endpoints,
		discovery.Endpoint{Method: "GET", Path: "/mcp/apps", URL: "https://x.example/mcp/apps?token=SECRET"},
		discovery.Endpoint{Method: "GET", Path: "/mcp/apps", URL: "https://x.example/mcp/apps"},
	)
	got, _ = Run(inv, scope)
	n := 0
	for _, cd := range got {
		if cd.Module == "h37_mcp_apps" {
			n++
			if strings.Contains(cd.URL, "SECRET") {
				t.Fatalf("query leaked: %+v", cd)
			}
		}
	}
	if n != 2 {
		t.Fatalf("want 2 h37 (mcp-apps + linked tasks), got %d %+v", n, got)
	}
}
