package main

// Root-cause lane C surface-ledger tests: distinct cells,
// param-class endpoints, and root-cause grouping (17 homepage
// params of one module = 1 group, not 17 bugs).

import (
	"fmt"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestBuildSurfaceLedgerDistinctCounts(t *testing.T) {
	inv := discovery.Inventory{Target: "example.test", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/", URL: "https://example.test/?a=1", Params: []string{"a", "b"}, Kind: "route"},
		{Method: "GET", Path: "/", URL: "https://example.test/?a=1", Params: []string{"a"}, Kind: "route"},
		{Method: "GET", Path: "/api/orders", URL: "https://example.test/api/orders?id=1", Params: []string{"id"}, Kind: "api", Auth: true, AuthRoles: []string{"test-a"}},
		{Method: "GET", Path: "/static/app.js", URL: "https://example.test/static/app.js", Kind: "static"},
	}}
	var cands []core.Candidate
	for i := 0; i < 17; i++ {
		cands = append(cands, core.Candidate{
			ID: fmt.Sprintf("EV-SSTI-%03d", i), Module: "inj_ssti",
			URL: fmt.Sprintf("https://example.test/?p%d=[PAYLOAD]", i), Severity: "Medium",
			Proof: fmt.Sprintf("param=p%d", i),
		})
	}
	cands = append(cands, core.Candidate{ID: "EV-IDOR-1", Module: "a01_access",
		URL: "https://example.test/api/orders?id=2", Severity: "High", Proof: "param=id"})
	led := buildSurfaceLedger("example.test", inv, cands)
	if led.Candidates != 18 {
		t.Errorf("Candidates = %d, want 18 rows", led.Candidates)
	}
	if led.RootCauseGroups != 2 {
		t.Errorf("RootCauseGroups = %d, want 2 (17 homepage SSTI params collapse to 1)", led.RootCauseGroups)
	}
	foundAPI := false
	for _, c := range led.Cells {
		if c.Kind == "api" && c.AuthState == "auth-roles-seen" {
			foundAPI = true
			if c.Endpoints != 1 {
				t.Errorf("api/auth-roles endpoints = %d, want 1", c.Endpoints)
			}
		}
		if c.Kind == "route" && c.Endpoints != 1 {
			t.Errorf("route endpoints = %d, want 1 distinct (duplicate row collapsed)", c.Endpoints)
		}
	}
	if !foundAPI {
		t.Errorf("api+auth-roles cell missing: %+v", led.Cells)
	}
	if led.ParamClassEndpoints["object-id"] != 1 {
		t.Errorf("object-id endpoints = %d, want 1", led.ParamClassEndpoints["object-id"])
	}
}
