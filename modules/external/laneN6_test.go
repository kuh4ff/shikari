package external

import (
	"strings"
	"testing"

	"shikari/discovery"
)

// Lane N6: arjun targets must exclude the Next image optimizer
// (upstream AttributeError crash) and static assets.
func TestLaneNArjunTargetsExcludeImageOptimizer(t *testing.T) {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/_next/image", URL: "https://x.example/_next/image?url=%2Fa.png&w=2048", Params: []string{"url", "w"}},
		{Method: "GET", Path: "/_next/static/chunk.js", URL: "https://x.example/_next/static/chunk.js"},
		{Method: "GET", Path: "/api/search", URL: "https://x.example/api/search?q=1", Params: []string{"q"}},
	}}
	targets, _ := collectArjunTargets(inv, paramsTestScope())
	joined := strings.Join(targets, " ")
	if strings.Contains(joined, "_next/image") || strings.Contains(joined, "_next/static") {
		t.Fatalf("crash/static targets leaked: %v", targets)
	}
	if !strings.Contains(joined, "/api/search") {
		t.Fatalf("real API target missing: %v", targets)
	}
}
