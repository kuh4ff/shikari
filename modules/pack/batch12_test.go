package pack

import (
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestBatch12H31DedupParamAndBlog(t *testing.T) {
	inv := discovery.Inventory{Target: "x.test", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/tenant/a", URL: "https://x.test/tenant/a", Subdomain: "x.test"},
		{Method: "GET", Path: "/tenant/b", URL: "https://x.test/tenant/b", Subdomain: "x.test"},
		{Method: "GET", Path: "/tenants-guide", URL: "https://x.test/tenants-guide", Subdomain: "x.test"},
		{Method: "GET", Path: "/api/items", URL: "https://x.test/api/items", Subdomain: "x.test", Params: []string{"tenant_id"}},
	}}
	scope := &core.Scope{Target: "x.test", InScope: []string{"x.test"}}
	cands, _ := RunInventory(nil, inv, scope)
	n := 0
	for _, cd := range cands {
		if cd.Module == "h31_tenant" {
			n++
			if cd.Severity != "Info" {
				t.Fatalf("H31 must stay Info, got %+v", cd)
			}
		}
	}
	if n != 2 {
		t.Fatalf("want 2 deduped H31 notes (path + param), got %d: %+v", n, cands)
	}
}
