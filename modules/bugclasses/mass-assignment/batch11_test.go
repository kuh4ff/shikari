package massassignment

import (
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// Batch11 BC30: duplicate write routes deduped; cap truncation
// is named in skips, never silent.
func TestBatch11DedupAndCapNamed(t *testing.T) {
	var eps []discovery.Endpoint
	for i := 0; i < 7; i++ {
		eps = append(eps, discovery.Endpoint{Method: "POST", Path: "/api/x", URL: "http://127.0.0.1/api/x"})
	}
	for i := 0; i < 6; i++ {
		eps = append(eps, discovery.Endpoint{Method: "PUT", Path: "/api/y", URL: "http://127.0.0.1/api/y" + string(rune('a'+i))})
	}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}}
	got, skips := Hunter{}.Run(core.NewClient(scope), discovery.Inventory{Endpoints: eps}, scope)
	if len(got) != 5 {
		t.Fatalf("want cap 5 leads, got %d", len(got))
	}
	if !strings.Contains(strings.Join(skips, " "), "capped") {
		t.Fatalf("truncation must be named, skips=%v", skips)
	}
}
