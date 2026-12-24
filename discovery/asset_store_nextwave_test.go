package discovery

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Next-wave A: canonical resolver finds discovery/assets.json
// (the file discover writes), load canonicalises duplicates,
// funnels accumulate, gaps are named, cross-target merge refused.
func TestAssetStoreSingleTruth(t *testing.T) {
	dir := t.TempDir()
	st := NewAssetStore("example.com")
	st.AddHost(HostAsset{Name: "api.example.com", Live: true, Sources: []string{"subfinder"}})
	st.AddEndpoint(Endpoint{Subdomain: "api.example.com", Method: "get", Path: "/search",
		URL: "https://api.example.com/search?q=1", Params: []string{"q"}, Source: "katana"})
	st.AddEndpoint(Endpoint{Subdomain: "API.example.com", Method: "GET", Path: "/search",
		URL: "https://api.example.com/search?id=2", Params: []string{"id"}, Source: "gau"})
	st.AddEndpoint(Endpoint{Subdomain: "evil.other.com", Method: "GET", Path: "/x",
		URL: "https://evil.other.com/x", Source: "katana"})
	st.AddFunnel("katana", Funnel{In: 10, Parsed: 10, Deduped: 8, InScope: 7, Routed: 7, Orphaned: 1})
	st.AddFunnel("katana", Funnel{In: 5, Parsed: 5, Deduped: 5, InScope: 5, Routed: 0, Orphaned: 5})
	st.RouteAll(wave9Scope())
	if err := st.Write(filepath.Join(dir, "discovery")); err != nil {
		t.Fatal(err)
	}
	loaded, path, err := LoadAssetStore(dir)
	if err != nil {
		t.Fatalf("canonical load failed: %v", err)
	}
	if !strings.HasSuffix(path, filepath.Join("discovery", "assets.json")) {
		t.Fatalf("resolver picked wrong path: %s", path)
	}
	h, _, ep, prm := loaded.DistinctCounts()
	if h != 1 || ep != 2 || prm != 2 {
		t.Fatalf("canonical distinct counts hosts=%d endpoints=%d params=%d want 1/2/2", h, ep, prm)
	}
	if f := loaded.Funnels["katana"]; f.Parsed != 15 || f.Routed != 7 || f.Orphaned != 6 {
		t.Fatalf("funnel must accumulate, not overwrite: %+v", f)
	}
	// Endpoint scope verdict + routes stamped by RouteAll.
	var search, evil *Endpoint
	for i := range loaded.Endpoints {
		switch loaded.Endpoints[i].Subdomain {
		case "api.example.com":
			search = &loaded.Endpoints[i]
		case "evil.other.com":
			evil = &loaded.Endpoints[i]
		}
	}
	if search == nil || !search.InScope || len(search.Routes) == 0 || len(search.Sources) != 2 {
		t.Fatalf("in-scope endpoint not stamped/routed/provenance-merged: %+v", search)
	}
	if evil == nil || evil.InScope || len(evil.Routes) != 0 {
		t.Fatalf("OOS endpoint must carry no routes: %+v", evil)
	}
	gaps := strings.Join(loaded.AssetGaps(), "\n")
	for _, want := range []string{"out of scope", "absent from the host store", "orphaned 6 of 15"} {
		if !strings.Contains(gaps, want) {
			t.Fatalf("gap %q not named:\n%s", want, gaps)
		}
	}
	if line := loaded.AssetSummaryLine(); !strings.Contains(line, "1 distinct host(s)") {
		t.Fatalf("summary line wrong: %s", line)
	}
	// Missing store is a named error, never a silent empty store.
	if _, _, err := LoadAssetStore(t.TempDir()); err == nil || !strings.Contains(err.Error(), "asset store missing") {
		t.Fatalf("missing store must error by name: %v", err)
	}
	// Legacy <run>/assets.json still resolves.
	legacy := t.TempDir()
	if err := st.Write(legacy); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadAssetStore(legacy); err != nil {
		t.Fatalf("legacy path must resolve: %v", err)
	}
	// Cross-target merge refused; same-target merge accumulates.
	other := NewAssetStore("other.com")
	other.AddHost(HostAsset{Name: "x.other.com", Sources: []string{"amass"}})
	if err := loaded.MergeStore(other); err == nil {
		t.Fatal("cross-target merge must be refused")
	}
	same := NewAssetStore("example.com")
	same.AddHost(HostAsset{Name: "www.example.com", Live: true, Sources: []string{"amass"}})
	same.AddFunnel("katana", Funnel{Parsed: 1, Routed: 1})
	if err := loaded.MergeStore(same); err != nil {
		t.Fatal(err)
	}
	if h, _, _, _ := loaded.DistinctCounts(); h != 2 {
		t.Fatalf("merge lost host: %d", h)
	}
	if f := loaded.Funnels["katana"]; f.Parsed != 16 {
		t.Fatalf("merge funnel must accumulate: %+v", f)
	}
	// Corrupt store errors by name.
	bad := t.TempDir()
	_ = os.MkdirAll(filepath.Join(bad, "discovery"), 0o755)
	_ = os.WriteFile(filepath.Join(bad, "discovery", "assets.json"), []byte("{nope"), 0o644)
	if _, _, err := LoadAssetStore(bad); err == nil || !strings.Contains(err.Error(), "unparseable") {
		t.Fatalf("corrupt store must error by name: %v", err)
	}
}

// ComputeCoverage counts distinct params/forms, not row sums,
// and an empty inventory measures zero roles.
func TestComputeCoverageDistinct(t *testing.T) {
	inv := Inventory{Target: "example.com", Endpoints: []Endpoint{
		{Subdomain: "api.example.com", Method: "GET", Path: "/s", Params: []string{"q", "id"}},
		{Subdomain: "api.example.com", Method: "GET", Path: "/s", Params: []string{"q"}},
		{Subdomain: "api.example.com", Method: "POST", Path: "/s", Params: []string{"q"}},
	}}
	cov := ComputeCoverage(inv, nil)
	if cov.ParamsFound != 3 {
		t.Fatalf("distinct params=%d want 3 (GET q,id + POST q)", cov.ParamsFound)
	}
	if cov.RolesMeasured != 1 {
		t.Fatalf("roles=%d want guest baseline 1 with surface", cov.RolesMeasured)
	}
	empty := ComputeCoverage(Inventory{Target: "example.com"}, nil)
	if empty.RolesMeasured != 0 || empty.EndpointsFound != 0 {
		t.Fatalf("empty inventory must measure 0 roles: %+v", empty)
	}
	if !strings.Contains(cov.Summary(), "endpoints tested: 0") {
		t.Fatalf("summary must state tested count honestly: %s", cov.Summary())
	}
}
