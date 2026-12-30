package discovery

// NEXT132 profile charan B proof: live enrichment sirf maujooda
// probe observation se, chaar-state auth boundary, response
// fingerprint (value kabhi nahi), error oracle baseline-absent
// shart ke saath, param value-shape/schema-type.

import (
	"encoding/json"
	"strings"
	"testing"

	"shikari/core"
)

func TestNext132ParamValueShapeOffline(t *testing.T) {
	inv := Inventory{Endpoints: []Endpoint{{
		Method: "GET", URL: "http://127.0.0.1:18132/api/order/77?id=550e8400-e29b-41d4-a716-446655440000&amount=499.50&email=own@example.test",
		Path: "/api/order/77", Params: []string{"id", "amount", "email"},
		ParamTypes: map[string]string{"amount": "number"},
	}}}
	profiles, _ := BuildProfiles(inv)
	if len(profiles) != 1 {
		t.Fatalf("profiles=%d want 1", len(profiles))
	}
	shapes := map[string]string{}
	schema := map[string]string{}
	for _, pp := range profiles[0].Params {
		if pp.Location == "query" {
			shapes[pp.Name] = pp.ValueShape
		}
		if pp.Location == "path" && pp.ValueShape != "integer" {
			t.Fatalf("path id shape=%q want integer", pp.ValueShape)
		}
		schema[pp.Name] = pp.SchemaType
	}
	if shapes["id"] != "uuid" || shapes["amount"] != "decimal" || shapes["email"] != "email" {
		t.Fatalf("value shapes=%v want id=uuid amount=decimal email=email", shapes)
	}
	if schema["amount"] != "number" {
		t.Fatalf("schema type amount=%q want number", schema["amount"])
	}
	raw, _ := json.Marshal(profiles)
	for _, secret := range []string{"550e8400", "499.50", "own@example.test"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("profile me observed value leak: %s", secret)
		}
	}
}

func TestNext132AuthBoundaryFourStates(t *testing.T) {
	cases := []struct {
		name string
		obs  []core.ProfileObservation
		want string
	}{
		{"anon-ok", []core.ProfileObservation{
			{Target: "http://h/api/x", Role: "anon", Kind: "baseline", Status: 200, ContentType: "application/json", Body: `{"ok":true}`},
		}, "anon-ok"},
		{"auth-required", []core.ProfileObservation{
			{Target: "http://h/api/x", Role: "anon", Kind: "baseline", Status: 401, Body: `{"error":"login"}`},
			{Target: "http://h/api/x", Role: "owner", Kind: "baseline", Status: 200, ContentType: "application/json", Body: `{"ok":true,"id":1}`},
		}, "auth-required"},
		{"mixed", []core.ProfileObservation{
			{Target: "http://h/api/x", Role: "anon", Kind: "baseline", Status: 200, ContentType: "application/json", Body: `{"ok":true}`},
			{Target: "http://h/api/x", Role: "owner", Kind: "baseline", Status: 200, ContentType: "application/json", Body: `{"ok":true,"id":1,"amount":5}`},
		}, "mixed"},
		{"unknown-no-obs", nil, "auth-unknown"},
	}
	for _, tc := range cases {
		inv := Inventory{Endpoints: []Endpoint{{Method: "GET", URL: "http://h/api/x", Path: "/api/x"}}}
		profiles, _ := BuildProfiles(inv)
		enriched := EnrichProfiles(profiles, tc.obs)
		if tc.obs == nil {
			if len(enriched) != 0 {
				t.Fatalf("%s: bina observation enriched row %d, want 0", tc.name, len(enriched))
			}
			continue
		}
		if len(enriched) != 1 || enriched[0].AuthState != tc.want {
			t.Fatalf("%s: enriched=%+v want auth %s", tc.name, enriched, tc.want)
		}
		if !enriched[0].LiveEnriched || enriched[0].Stage != "live" {
			t.Fatalf("%s: stage/live galat: %+v", tc.name, enriched[0])
		}
		if enriched[0].ShapeFingerprint == "" || len(enriched[0].AuthBoundary) == 0 {
			t.Fatalf("%s: fingerprint/boundary evidence khaali: %+v", tc.name, enriched[0])
		}
	}
}

func TestNext132OracleBaselineAbsentRule(t *testing.T) {
	// DBMS signature probe me, baseline me nahi -> verbose-db.
	oracle, dbms, _ := ClassifyOracle(`{"ok":true}`, `You have an error in your SQL syntax; check MySQL server version`, 500, "not-blocked")
	if oracle != "verbose-db" || dbms != "mysql" {
		t.Fatalf("oracle=%s dbms=%s want verbose-db/mysql", oracle, dbms)
	}
	// Wahi signature baseline me bhi -> verbose-db daava nahi.
	oracle2, _, _ := ClassifyOracle(`mysql syntax error docs page`, `mysql syntax error again`, 500, "not-blocked")
	if oracle2 == "verbose-db" {
		t.Fatalf("baseline-present signature par verbose-db daava galat")
	}
	// Akele generic shabd se DBMS nahi.
	oracle3, dbms3, _ := ClassifyOracle(`{"ok":true}`, `postgresql`, 500, "not-blocked")
	if oracle3 == "verbose-db" || dbms3 != "" {
		t.Fatalf("akele shabd par oracle=%s dbms=%s galat", oracle3, dbms3)
	}
	// Validation-specific + waf-fronted + silent.
	if o, _, _ := ClassifyOracle(`{}`, `{"error":"amount must be positive"}`, 422, "not-blocked"); o != "validation-specific" {
		t.Fatalf("validation oracle=%s", o)
	}
	if o, _, _ := ClassifyOracle(`{}`, `blocked`, 403, "waf-block"); o != "waf-fronted" {
		t.Fatalf("waf oracle=%s", o)
	}
	if o, _, _ := ClassifyOracle(`{}`, ``, 200, "not-blocked"); o != "silent" {
		t.Fatalf("silent oracle=%s", o)
	}
}

func TestNext132EnrichNoValueCookieLeakAndSummary(t *testing.T) {
	inv := Inventory{Endpoints: []Endpoint{
		{Method: "GET", URL: "http://h/api/me", Path: "/api/me", Auth: true},
		{Method: "GET", URL: "http://h/search", Path: "/search", Params: []string{"q"}},
	}}
	profiles, _ := BuildProfiles(inv)
	obs := []core.ProfileObservation{
		{Target: "http://h/api/me", Role: "anon", Kind: "baseline", Status: 401, Body: `{"error":"login required"}`},
		{Target: "http://h/api/me", Role: "owner", Kind: "baseline", Status: 200, ContentType: "application/json",
			Body: `{"id":7,"email":"own-secret@example.test","balance":12345}`, Server: "nginx", HeaderNames: []string{"Content-Type", "X-Content-Type-Options", "Cache-Control"}},
		{Target: "http://h/search", Param: "q", Role: "anon", Kind: "baseline", Status: 200, ContentType: "text/html",
			Body: `<html><title>Search</title>SHIKARI_BASELINE_7x9</html>`, ReflectionContext: "html-text"},
		{Target: "http://h/search", Param: "q", Role: "anon", Kind: "probe", Status: 200, ContentType: "text/html",
			Body: `<html>ne</html>`, StrippedChars: "${}", WAFSignal: "not-blocked"},
	}
	enriched := EnrichProfiles(profiles, obs)
	if len(enriched) != 2 {
		t.Fatalf("enriched=%d want 2", len(enriched))
	}
	raw, _ := json.Marshal(enriched)
	for _, leak := range []string{"own-secret@example.test", "12345", "login required"} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("enriched profile me value leak: %s", leak)
		}
	}
	all := append(append([]EndpointProfile{}, profiles...), enriched...)
	if err := AssertProfileAccounting(all); err != nil {
		t.Fatalf("accounting: %v", err)
	}
	sum := SummarizeProfiles(all)
	if sum.Profiles != 2 || sum.LiveEnriched != 2 || sum.AuthRequired != 1 || sum.AnonOK != 1 || sum.AuthUnknown != 0 {
		t.Fatalf("summary=%+v want 2 profiles, 2 live, 1 auth-required, 1 anon-ok", sum)
	}
	for _, p := range enriched {
		if p.PathTemplate == "/search" && p.FilterBehaviour == "" {
			t.Fatalf("search filter behaviour khaali: %+v", p)
		}
		if p.PathTemplate == "/api/me" && (len(p.ShapeKeys) == 0 || p.FrameworkHint == "") {
			t.Fatalf("me shape/framework khaali: %+v", p)
		}
	}
}
