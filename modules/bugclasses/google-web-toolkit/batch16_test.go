package gwt

import (
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestBatch16InventoryPathArm(t *testing.T) {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "POST", Path: "/app/gwt.rpc", URL: "https://x.example/app/gwt.rpc?token=SECRET"},
		{Method: "GET", Path: "/blog/gwt-guide", URL: "https://x.example/blog/gwt-guide"},
		{Method: "POST", Path: "/app/gwt.rpc", URL: "https://evil.example/app/gwt.rpc"},
	}}
	got, skips := Hunter{}.Run(nil, inv, &core.Scope{Target: "x.example", InScope: []string{"x.example"}})
	if len(got) != 1 {
		t.Fatalf("want 1 inventory-path candidate, got %+v %v", got, skips)
	}
	if strings.Contains(got[0].URL, "SECRET") {
		t.Fatalf("query leaked: %s", got[0].URL)
	}
}
