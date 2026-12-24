package pack

import (
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestBatch16PackShapes(t *testing.T) {
	if wasmSurface(discovery.Endpoint{Path: "/blog/wasm-guide"}) || wasmSurface(discovery.Endpoint{Path: "/f/x.wasm.bak"}) {
		t.Fatal("wasm substring FP")
	}
	if !wasmSurface(discovery.Endpoint{Path: "/f/engine.wasm"}) {
		t.Fatal("wasm missed")
	}
	if a2aClass(discovery.Endpoint{Path: "/a2a-guide"}) != "" || a2aClass(discovery.Endpoint{Path: "/mcpx"}) != "" {
		t.Fatal("a2a substring FP")
	}
	if a2aClass(discovery.Endpoint{Path: "/.well-known/agent-card.json"}) != "a2a-discovery" {
		t.Fatal("agent card missed")
	}
	if wsClass(discovery.Endpoint{URL: "wss://x.example/socket"}) != "websocket" {
		t.Fatal("wss scheme missed")
	}
	if parseSpecLine("- /api/users/") != "/api/users" || parseSpecLine("path: /api/items/{id}") != "/api/items/{param}" || parseSpecLine("# comment") != "" {
		t.Fatal("spec parse wrong")
	}
	rows, _ := nextInventorySurface(discovery.Inventory{Endpoints: []discovery.Endpoint{{Path: "/_next/static/chunks/app.js"}}})
	if rows != 1 {
		t.Fatal("next inventory missed")
	}
}

func TestBatch16InventoryH27H28H11(t *testing.T) {
	scope := &core.Scope{Target: "x.example", InScope: []string{"x.example"}}
	inv := discovery.Inventory{Target: "x.example", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/f/engine.wasm", URL: "https://x.example/f/engine.wasm?token=SECRET", Subdomain: "x.example"},
		{Method: "GET", Path: "/f/engine.wasm", URL: "https://x.example/f/engine.wasm", Subdomain: "x.example"},
		{Method: "GET", Path: "/mcp-guide", URL: "https://x.example/mcp-guide", Subdomain: "x.example"},
		{Method: "GET", Path: "/socket", URL: "wss://x.example/socket?token=SECRET", Subdomain: "x.example", Params: []string{"apiKey"}},
		{Method: "GET", Path: "/socket", URL: "wss://evil.example/socket", Subdomain: "evil.example"},
	}}
	got, skips := RunInventory(nil, inv, scope)
	counts := map[string]int{}
	for _, cd := range got {
		counts[cd.Module]++
		if strings.Contains(cd.URL, "SECRET") {
			t.Fatalf("query leaked: %+v", cd)
		}
	}
	if counts["h27_wasm"] != 1 || counts["h28_a2a"] != 0 || counts["h11_websocket"] != 1 {
		t.Fatalf("counts wrong: %v skips=%v", counts, skips)
	}
}
