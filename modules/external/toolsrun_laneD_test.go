package external

import (
	"strings"
	"testing"

	"shikari/discovery"
)

// Tools-run lane D: dalfox input excludes static assets and
// nuclei roots prefer https for a host.
func TestParamURLsStaticFilterLaneD(t *testing.T) {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: "https://example.com/_next/image?url=%2Fa.png&w=2048", Path: "/_next/image", Params: []string{"url", "w"}},
		{URL: "https://example.com/search?q=x", Path: "/search", Params: []string{"q"}},
		{URL: "http://example.com/search?q=y", Path: "/search", Params: []string{"q"}},
	}}
	got := paramURLs(inv, 5)
	if len(got) != 2 || strings.Contains(strings.Join(got, " "), "_next/image") {
		t.Fatalf("paramURLs = %v", got)
	}
	roots := inventoryRoots(inv)
	if len(roots) != 1 || roots[0] != "https://example.com" {
		t.Fatalf("roots = %v, want https only", roots)
	}
}

func TestDalfoxBudgetLaneD(t *testing.T) {
	if dalfoxTotalBudget <= dalfoxTimeout || dalfoxTotalBudget > 5*dalfoxTimeout {
		t.Fatalf("total budget %s vs per-URL %s", dalfoxTotalBudget, dalfoxTimeout)
	}
}
