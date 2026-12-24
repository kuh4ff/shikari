package pack

import (
	"strings"
	"testing"

	"shikari/discovery"
)

func TestBatch13Continuity(t *testing.T) {
	prev := discovery.Inventory{Target: "x.test", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/items", URL: "https://x.test/api/items", Params: []string{"id"}},
		{Method: "GET", Path: "/old", URL: "https://x.test/old"},
		{Method: "GET", Path: "/app.js", URL: "https://x.test/app.js", Kind: "static"},
	}}
	cur := discovery.Inventory{Target: "x.test", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/items", URL: "https://x.test/api/items", Params: []string{"id", "debug"}},
		{Method: "GET", Path: "/api/items", URL: "https://api.x.test/api/items", Params: []string{"id"}},
		{Method: "GET", Path: "/vendor.js", URL: "https://x.test/vendor.js", Kind: "static"},
	}}
	d := DiffContinuity(prev, cur)
	// New: param change on x.test + same path on new subdomain.
	// Static churn excluded. Gone: /old + old param shape.
	if len(d.New) != 2 || len(d.Gone) != 2 {
		t.Fatalf("want 2 new / 2 gone, got %+v", d)
	}
	if d2 := DiffContinuity(discovery.Inventory{Target: "other.test", Endpoints: prev.Endpoints}, cur); !strings.Contains(d2.Skipped, "target-mismatch") {
		t.Fatalf("want target-mismatch skip, got %+v", d2)
	}
	if d3 := DiffContinuity(prev, discovery.Inventory{Target: "x.test"}); !strings.Contains(d3.Skipped, "current-empty") {
		t.Fatalf("want current-empty skip, got %+v", d3)
	}
	if d4 := DiffContinuity(discovery.Inventory{}, cur); !strings.Contains(d4.Skipped, "config-missing") {
		t.Fatalf("want config-missing skip, got %+v", d4)
	}
}
