package altflow

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// Lane H3 census: 43 distinct hunters, every one with an
// alternate, a benign control and exactly one blocked action.
func TestCatalog43DistinctComplete(t *testing.T) {
	if len(Catalog) != 43 {
		t.Fatalf("catalog = %d, want 43 distinct", len(Catalog))
	}
	seen := map[string]bool{}
	for _, e := range Catalog {
		if seen[e.ID] {
			t.Fatalf("duplicate hunter %s", e.ID)
		}
		seen[e.ID] = true
		if e.Alternate == "" || e.Control == "" || e.Blocked == "" || e.Module == "" {
			t.Fatalf("%s incomplete entry: %+v", e.ID, e)
		}
		if len(e.Patterns) == 0 && len(e.WellKnown) == 0 && e.Local == "" {
			t.Fatalf("%s has no alternate arm", e.ID)
		}
	}
	for _, id := range []string{"BC03", "BC45", "PSW15", "H06", "H08", "H09", "H57", "H58", "H45", "H03", "H60"} {
		if !seen[id] {
			t.Fatalf("missing %s", id)
		}
	}
}

func fixtureInv() discovery.Inventory {
	return discovery.Inventory{Target: "example.com", Generation: 3, Stage: "final", Endpoints: []discovery.Endpoint{
		{Subdomain: "example.com", Method: "GET", Path: "/login", URL: "https://example.com/login", Kind: "route"},
		{Subdomain: "example.com", Method: "POST", Path: "/api/checkout", URL: "https://example.com/api/checkout", JSONFields: []string{"price", "coupon"}, Kind: "api"},
		{Subdomain: "example.com", Method: "GET", Path: "/graphql", URL: "https://example.com/graphql", Protocol: "graphql", Kind: "api"},
		{Subdomain: "example.com", Method: "GET", Path: "/static/app.wasm", URL: "https://example.com/static/app.wasm", Kind: "static"},
	}}
}

// Offline (nil client): inventory + local arms still run,
// detail is degraded:partial alternate-only, never clean.
func TestRunOfflineAlternateOnly(t *testing.T) {
	mods := map[string]bool{"bugclasses": true, "psw": true, "pack-live": true, "pack-inventory": true, "ai-pack": true, "h06": true, "h08": true}
	res := Run(nil, fixtureInv(), &core.Scope{Target: "example.com", Accounts: []string{"test-a"}}, "", mods)
	if len(res) != 43 {
		t.Fatalf("results = %d, want 43", len(res))
	}
	byID := map[string]Result{}
	for _, r := range res {
		byID[r.ID] = r
		if !r.Ran {
			t.Fatalf("%s did not run alternate offline: %+v", r.ID, r)
		}
		// Lane J3: candidates never minted, primary never
		// claimed tested, probes are HTTP records not the
		// inventory row count.
		if r.Candidates != 0 || r.PrimaryTested {
			t.Fatalf("%s minted candidate or claimed primary: %+v", r.ID, r)
		}
		if r.Probes != len(r.HTTPProbes) {
			t.Fatalf("%s probes=%d != http probe records %d", r.ID, r.Probes, len(r.HTTPProbes))
		}
		if !strings.Contains(r.Detail, "degraded:partial alternate-only") ||
			!strings.Contains(r.Detail, "primary flow not tested") ||
			!strings.Contains(r.Detail, "benign control:") {
			t.Fatalf("%s detail not honest alternate-only: %s", r.ID, r.Detail)
		}
	}
	if len(byID["BC03"].Surfaces) == 0 {
		t.Fatalf("BC03 should mine /login surface: %+v", byID["BC03"])
	}
	if len(byID["H27"].Surfaces) == 0 {
		t.Fatalf("H27 should mine wasm surface: %+v", byID["H27"])
	}
	if !strings.Contains(byID["H57"].Detail, "runtime memory measured") {
		t.Fatalf("H57 local memory arm missing: %s", byID["H57"].Detail)
	}
}

// Narrow hunt must not claim other-command or unselected hunters.
func TestRunModuleGating(t *testing.T) {
	res := Run(nil, fixtureInv(), nil, "", map[string]bool{"pack-inventory": true})
	for _, r := range res {
		if r.Module != "pack-inventory" {
			t.Fatalf("narrow hunt claimed %s module %s", r.ID, r.Module)
		}
	}
	if len(res) == 0 || len(res) >= 43 {
		t.Fatalf("narrow results = %d", len(res))
	}
}

// Empty inventory + offline: pattern-only hunters are honestly
// no-surface, not fake-ran. Local-arm hunters still run.
func TestRunEmptyInventoryHonest(t *testing.T) {
	mods := map[string]bool{"bugclasses": true, "pack-inventory": true}
	res := Run(nil, discovery.Inventory{}, nil, "", mods)
	byID := map[string]Result{}
	for _, r := range res {
		byID[r.ID] = r
	}
	if byID["BC03"].Ran {
		t.Fatalf("BC03 fake-ran on empty inventory: %+v", byID["BC03"])
	}
	if !strings.Contains(byID["BC03"].Detail, "no-surface") {
		t.Fatalf("BC03 detail should name no-surface: %s", byID["BC03"].Detail)
	}
	if !byID["H57"].Ran {
		t.Fatalf("H57 local arm should run on empty inventory")
	}
}

// Benign GET arm: well-known discovery is fetched once even
// when two hunters share it, through the scope-guarded client.
func TestRunWellKnownBenignGETDedup(t *testing.T) {
	hits := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits[r.URL.Path]++
		if r.URL.Path == "/.well-known/openid-configuration" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"issuer":"lab"}`))
			return
		}
		if r.URL.Path == "/" {
			w.Header().Set("Set-Cookie", "guest=1; Path=/")
			_, _ = w.Write([]byte("lab"))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", RateLimitPerSec: 5}
	c := core.NewClient(scope)
	mods := map[string]bool{"psw": true, "pack-inventory": true, "bugclasses": true}
	res := Run(c, fixtureInv(), scope, srv.URL, mods)
	if hits["/.well-known/openid-configuration"] != 1 {
		t.Fatalf("openid discovery hits = %d, want deduped 1 (%v)", hits["/.well-known/openid-configuration"], hits)
	}
	byID := map[string]Result{}
	for _, r := range res {
		byID[r.ID] = r
	}
	if !strings.Contains(byID["PSW15"].Detail, "benign GET /.well-known/openid-configuration -> 200") {
		t.Fatalf("PSW15 well-known arm missing: %s", byID["PSW15"].Detail)
	}
	if !strings.Contains(byID["H15"].Detail, "benign GET /.well-known/openid-configuration -> 200") {
		t.Fatalf("H15 well-known arm missing: %s", byID["H15"].Detail)
	}
}

// Lane J3: consumption ledger is real (params/fields/forms/JS
// counted, matched distinct total beyond the 5 shown), slug
// false surfaces are gone, unsafe GET targets are skipped.
func TestRunConsumptionLedgerAndMatching(t *testing.T) {
	inv := discovery.Inventory{Target: "example.com", Generation: 3, Stage: "final", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/dyi/export", Params: []string{"format"}, Kind: "api"},
		{Method: "GET", Path: "/api/debug/report", Params: []string{"id", "q"}, Kind: "api"},
		{Method: "POST", Path: "/api/export/run", JSONFields: []string{"csv_name"}, Kind: "api"},
		{Method: "GET", Path: "/s/helm-team-v2-slug/abc", Kind: "route"},
		{Method: "GET", Path: "/static/app.js", Kind: "static"},
		{Method: "GET", Path: "/login", Kind: "route", Forms: []discovery.Form{{Action: "/login", Method: "POST", Inputs: []string{"user", "password"}}}},
	}}
	res := Run(nil, inv, nil, "", map[string]bool{"bugclasses": true, "pack-inventory": true})
	byID := map[string]Result{}
	for _, r := range res {
		byID[r.ID] = r
	}
	bc06 := byID["BC06"]
	if bc06.Consumption.EndpointsScanned != 6 || bc06.Consumption.ParamsExamined != 3 ||
		bc06.Consumption.JSONFieldsExamined != 1 || bc06.Consumption.FormsExamined != 1 ||
		bc06.Consumption.StaticJSScanned != 1 {
		t.Fatalf("BC06 consumption ledger wrong: %+v", bc06.Consumption)
	}
	if bc06.Consumption.MatchedDistinct != 3 || bc06.Consumption.MatchedParams != 3 ||
		bc06.Consumption.MatchedJSONFields != 1 {
		t.Fatalf("BC06 matched ledger wrong: %+v surfaces=%v", bc06.Consumption, bc06.Surfaces)
	}
	if bc06.Probes == bc06.Consumption.EndpointsScanned {
		t.Fatalf("probes still counts inventory rows: %+v", bc06)
	}
	// Slug false positives: helm/team/v2 inside /s/<slug>/ must
	// not mint H20/H31/H47 surfaces.
	for _, id := range []string{"H20", "H31", "H47"} {
		for _, s := range byID[id].Surfaces {
			if strings.Contains(s, "/s/helm") {
				t.Fatalf("%s slug false surface %q", id, s)
			}
		}
	}
	// Offline probe records must say not-sent, never fake a status.
	for _, p := range bc06.HTTPProbes {
		if p.Status != 0 || !strings.Contains(p.Error, "not sent") {
			t.Fatalf("offline probe faked: %+v", p)
		}
	}
}

// Lane J3: the benign probe the Alternate text claims is
// actually sent (BC06 Accept text/csv on the export surface
// plus a same-variant control), and state-changing GET paths
// are never probed.
func TestRunBenignSurfaceProbeAndControl(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.Path+" accept="+r.Header.Get("Accept"))
		if r.URL.Path == "/api/dyi/export" {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Set-Cookie", "guest=1; Path=/; HttpOnly; SameSite=Lax")
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		_, _ = w.Write([]byte("lab"))
	}))
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/dyi/export", Kind: "api"},
		{Method: "GET", Path: "/api/session/delete", Kind: "api"},
		{Method: "GET", Path: "/login", Kind: "route"},
	}}
	scope := &core.Scope{Target: "127.0.0.1", RateLimitPerSec: 5}
	c := core.NewClient(scope)
	res := Run(c, inv, scope, srv.URL, map[string]bool{"bugclasses": true})
	byID := map[string]Result{}
	for _, r := range res {
		byID[r.ID] = r
	}
	bc06 := byID["BC06"]
	foundProbe, foundControl := false, false
	for _, p := range bc06.HTTPProbes {
		if p.Path == "/api/dyi/export" && p.Variant == "Accept: text/csv" && p.Status == 200 {
			foundProbe = true
			if len(p.CookieFlags) == 0 || !strings.Contains(p.CookieFlags[0], "HttpOnly") {
				t.Fatalf("cookie flags not journaled: %+v", p)
			}
			if strings.Contains(strings.Join(p.CookieFlags, " "), "guest=1") {
				t.Fatalf("cookie value leaked: %+v", p)
			}
		}
		if p.Control && p.Path == "/" && p.Variant == "Accept: text/csv" {
			foundControl = true
		}
	}
	if !foundProbe || !foundControl {
		t.Fatalf("BC06 probe/control missing: %+v got=%v", bc06.HTTPProbes, got)
	}
	if bc06.ControlResult == "" || len(bc06.Checks) == 0 {
		t.Fatalf("BC06 checks/control result missing: %+v", bc06)
	}
	for _, g := range got {
		if strings.Contains(g, "/api/session/delete") {
			t.Fatalf("unsafe state-changing GET probed: %v", got)
		}
	}
	if byID["BC10"].Consumption.UnsafeProbeTargetsSkipped == 0 {
		t.Fatalf("BC10 unsafe skip not counted: %+v", byID["BC10"].Consumption)
	}
}
