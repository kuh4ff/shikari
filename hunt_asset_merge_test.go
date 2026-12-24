package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// Wiring gap 3: hunt-time surface (final inventory params,
// candidate URLs, kiterunner routes, ZAP alert URLs) merges
// back into the canonical asset store via MergeStore, scope
// verdicts re-stamp, query values never land, per-host hunt
// coverage cells attribute surface + candidates.
func TestHuntAssetMerge(t *testing.T) {
	dir := t.TempDir()
	scope := &core.Scope{Target: "example.com",
		InScope: []string{"api.example.com", "www.example.com"}}

	// Discover-time store: one host, one endpoint.
	st := discovery.NewAssetStore("example.com")
	st.AddHost(discovery.HostAsset{Name: "api.example.com", Live: true,
		Sources: []string{"subfinder"}})
	st.AddEndpoint(discovery.Endpoint{Subdomain: "api.example.com",
		Method: "GET", Path: "/search", URL: "https://api.example.com/search",
		Params: []string{"q"}, Source: "katana"})
	st.RouteAll(scope)
	if err := st.Write(filepath.Join(dir, "discovery")); err != nil {
		t.Fatal(err)
	}
	// Record-only tool route files from the hunt.
	if err := os.WriteFile(filepath.Join(dir, "kiterunner.json"),
		[]byte(`{"routes":["https://api.example.com/api/v2/users"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "zap.json"),
		[]byte(`{"alert_list":[{"url":"https://www.example.com/old?debug=1"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}

	inv := discovery.Inventory{Target: "example.com", Endpoints: []discovery.Endpoint{
		// arjun found hidden param id on the known endpoint.
		{Subdomain: "api.example.com", Method: "GET", Path: "/search",
			URL: "https://api.example.com/search", Params: []string{"q", "id"},
			Source: "katana", Sources: []string{"katana", "arjun"}},
		{Subdomain: "www.example.com", Method: "GET", Path: "/login",
			URL: "https://www.example.com/login", Source: "browse-js"},
	}}
	cands := []core.Candidate{
		{ID: "EV-1", Module: "tools_nuclei",
			URL: "https://api.example.com/admin?token=SECRETVALUE&x=%3Cscript%3E"},
		{ID: "EV-2", Module: "h15_open_redirect",
			URL: "https://evil.other.com/x?next=https://example.com"},
		{ID: "EV-3", Module: "a05_config", URL: "not a url"},
	}

	res, recs, err := mergeHuntSurfaceIntoAssetStore(dir, scope, inv, cands)
	if err != nil {
		t.Fatal(err)
	}
	// New distinct endpoints: /login, /admin, evil /x,
	// kiterunner /api/v2/users, zap /old = 5. /search existed.
	if res.NewEndpoints != 5 || res.TotalEndpoints != 6 {
		t.Fatalf("distinct merge counts wrong: %+v", res)
	}
	if res.NewParams != 5 { // id, token, x, next, debug
		t.Fatalf("new distinct params wrong: %+v", res)
	}
	if res.CandidateURLs != 2 || res.ToolRouteURLs != 2 || res.Unparseable != 1 {
		t.Fatalf("source counts wrong: %+v", res)
	}
	if res.Created {
		t.Fatal("store existed, Created must be false")
	}

	loaded, path, err := discovery.LoadAssetStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(path, filepath.Join("discovery", "assets.json")) {
		t.Fatalf("merged into non-canonical path %s", path)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "SECRETVALUE") || strings.Contains(string(raw), "script") {
		t.Fatal("query values leaked into asset store")
	}
	byKey := map[string]discovery.Endpoint{}
	for _, ep := range loaded.Endpoints {
		byKey[ep.Subdomain+" "+ep.Method+" "+ep.Path] = ep
	}
	search := byKey["api.example.com GET /search"]
	if len(search.Params) != 2 {
		t.Fatalf("arjun param not merged: %+v", search.Params)
	}
	admin := byKey["api.example.com GET /admin"]
	if !admin.InScope || len(admin.Routes) == 0 {
		t.Fatalf("candidate endpoint not routed in-scope: %+v", admin)
	}
	if !strings.Contains(strings.Join(admin.Sources, ","), "hunt:tools_nuclei") {
		t.Fatalf("candidate provenance missing: %+v", admin.Sources)
	}
	evil := byKey["evil.other.com GET /x"]
	if evil.InScope || len(evil.Routes) != 0 {
		t.Fatalf("OOS endpoint carries scope/routes after merge: %+v", evil)
	}
	if _, ok := byKey["api.example.com GET /api/v2/users"]; !ok {
		t.Fatal("kiterunner route not merged")
	}
	if _, ok := byKey["www.example.com GET /old"]; !ok {
		t.Fatal("zap alert URL not merged")
	}
	// Existing host keeps live verdict; new hosts observed-only.
	for _, h := range loaded.Hosts {
		if h.Name == "api.example.com" && !h.Live {
			t.Fatal("merge clobbered live verdict")
		}
		if h.Name == "www.example.com" && h.Live {
			t.Fatal("URL-observed host claimed live")
		}
	}
	if f := loaded.Funnels["hunt-end-merge"]; f.Parsed == 0 || f.Routed == 0 || f.Orphaned != 1 {
		t.Fatalf("hunt-end-merge funnel wrong: %+v", f)
	}

	// Coverage: records valid, per-host cells fold honestly.
	for _, r := range recs {
		if ok, why := core.ValidCoverageRecord(r); !ok {
			t.Fatalf("invalid record %+v: %s", r, why)
		}
	}
	cells := map[string]core.CoverageCell{}
	for _, c := range core.FoldCoverage(recs) {
		cells[c.Host+"/"+c.Family] = c
	}
	if c := cells["api.example.com/hunt-host-surface"]; c.State != "tested" || c.CandidateCount != 1 {
		t.Fatalf("api per-host cell wrong: %+v", c)
	}
	if c := cells["evil.other.com/hunt-host-surface"]; c.State != "oos" {
		t.Fatalf("evil per-host cell must be oos: %+v", c)
	}
	if c := cells["example.com/asset-store-merge"]; c.State != "tested" || c.CandidateCount != 5 {
		t.Fatalf("merge cell wrong: %+v", c)
	}

	// Idempotent surface: second merge adds 0 distinct endpoints.
	res2, _, err := mergeHuntSurfaceIntoAssetStore(dir, scope, inv, cands)
	if err != nil {
		t.Fatal(err)
	}
	if res2.NewEndpoints != 0 || res2.TotalEndpoints != 6 {
		t.Fatalf("second merge not idempotent: %+v", res2)
	}
}

// Missing store is created from hunt surface; unparseable or
// cross-target store is refused and left byte-identical.
func TestHuntAssetMergeRefusals(t *testing.T) {
	scope := &core.Scope{Target: "example.com", InScope: []string{"api.example.com"}}
	inv := discovery.Inventory{Target: "example.com", Endpoints: []discovery.Endpoint{
		{Subdomain: "api.example.com", Method: "GET", Path: "/",
			URL: "https://api.example.com/", Source: "katana"},
	}}

	dir := t.TempDir()
	res, _, err := mergeHuntSurfaceIntoAssetStore(dir, scope, inv, nil)
	if err != nil || !res.Created || res.TotalEndpoints != 1 {
		t.Fatalf("missing-store create wrong: %+v err=%v", res, err)
	}
	if _, _, err := discovery.LoadAssetStore(dir); err != nil {
		t.Fatalf("created store not loadable: %v", err)
	}

	bad := t.TempDir()
	if err := os.MkdirAll(filepath.Join(bad, "discovery"), 0o755); err != nil {
		t.Fatal(err)
	}
	badPath := filepath.Join(bad, "discovery", "assets.json")
	if err := os.WriteFile(badPath, []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := mergeHuntSurfaceIntoAssetStore(bad, scope, inv, nil); err == nil {
		t.Fatal("unparseable store must refuse merge")
	}
	if raw, _ := os.ReadFile(badPath); string(raw) != "{not json" {
		t.Fatal("unparseable store was overwritten")
	}

	cross := t.TempDir()
	other := discovery.NewAssetStore("other.com")
	other.AddEndpoint(discovery.Endpoint{Subdomain: "other.com", Method: "GET",
		Path: "/", URL: "https://other.com/", Source: "katana"})
	if err := other.Write(filepath.Join(cross, "discovery")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := mergeHuntSurfaceIntoAssetStore(cross, scope, inv, nil); err == nil {
		t.Fatal("cross-target merge must be refused")
	}
	loaded, _, err := discovery.LoadAssetStore(cross)
	if err != nil || len(loaded.Endpoints) != 1 {
		t.Fatalf("cross-target store mutated: %+v err=%v", loaded, err)
	}
}
