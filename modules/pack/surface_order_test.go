package pack

// Root-cause lane C surface-ordering tests: the homepage must
// not monopolise a runner's budget, secret params are never
// sprayed, duplicates/static rows collapse, and every selection
// is recorded with distinct counts.

import (
	"strings"
	"testing"

	"shikari/discovery"
)

func surfaceFixture() discovery.Inventory {
	homeParams := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q"}
	return discovery.Inventory{Target: "example.test", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/", URL: "https://example.test/?a=1", Params: homeParams, Kind: "route"},
		{Method: "GET", Path: "/static/app.js", URL: "https://example.test/static/app.js", Params: []string{"v"}, Kind: "static"},
		{Method: "GET", Path: "/api/orders", URL: "https://example.test/api/orders?id=1", Params: []string{"id", "token"}, Kind: "api", Auth: true, AuthRoles: []string{"test-a"}},
		{Method: "GET", Path: "/api/orders", URL: "https://example.test/api/orders?id=1", Params: []string{"id"}, Kind: "api", Auth: true},
		{Method: "GET", Path: "/search", URL: "https://example.test/search?q=x", Params: []string{"q"}, Kind: "route"},
		{Method: "POST", Path: "/api/profile", URL: "https://example.test/api/profile", JSONFields: []string{"name", "api_key"}, Kind: "api", Auth: true},
	}}
}

func TestHuntSurfaceEndpointsOrdering(t *testing.T) {
	ResetSurfaceSelections()
	eps := huntSurfaceEndpoints(surfaceFixture(), "test-runner")
	if len(eps) == 0 {
		t.Fatal("no endpoints selected")
	}
	// Authenticated API surface first, homepage primary band
	// after guest routes, deferred homepage tail last.
	if eps[0].Path != "/api/orders" {
		t.Errorf("first endpoint = %s, want /api/orders (api+auth+roles)", eps[0].Path)
	}
	paths := []string{}
	for _, ep := range eps {
		paths = append(paths, ep.Path)
		if ep.Kind == "static" {
			t.Errorf("static endpoint selected: %s", ep.URL)
		}
		for _, p := range ep.Params {
			if p == "token" {
				t.Errorf("secret param token selected on %s", ep.Path)
			}
		}
		for _, p := range ep.JSONFields {
			if p == "api_key" {
				t.Errorf("secret JSON field api_key selected on %s", ep.Path)
			}
		}
	}
	joined := strings.Join(paths, ",")
	if strings.Count(joined, "/api/orders") != 1 {
		t.Errorf("duplicate /api/orders rows not collapsed: %s", joined)
	}
	// Homepage appears twice: primary band (6 params) + deferred
	// tail (11 params) at the very end.
	if paths[len(paths)-1] != "/" {
		t.Errorf("last endpoint = %s, want deferred homepage tail", paths[len(paths)-1])
	}
	tail := eps[len(eps)-1]
	if len(tail.Params) != 11 {
		t.Errorf("deferred tail params = %d, want 11", len(tail.Params))
	}
	searchIdx, homeIdx := -1, -1
	for i, p := range paths {
		if p == "/search" {
			searchIdx = i
		}
		if p == "/" && homeIdx < 0 {
			homeIdx = i
		}
	}
	if searchIdx < 0 || homeIdx < 0 || searchIdx > homeIdx {
		t.Errorf("guest /search (%d) must precede homepage primary band (%d): %s", searchIdx, homeIdx, joined)
	}
	sels := SurfaceSelections()
	if len(sels) != 1 {
		t.Fatalf("selections = %d, want 1", len(sels))
	}
	s := sels[0]
	if s.StaticSkipped != 1 || s.DuplicateRows != 1 {
		t.Errorf("static=%d dup=%d, want 1/1", s.StaticSkipped, s.DuplicateRows)
	}
	if s.SecretParamsSkipped != 2 {
		t.Errorf("secret skipped = %d, want 2 (token + api_key)", s.SecretParamsSkipped)
	}
	if s.ParamsDeferred != 11 {
		t.Errorf("deferred = %d, want 11", s.ParamsDeferred)
	}
	if s.EndpointsOffered != 6 || s.EndpointsSelected != 4 {
		t.Errorf("offered=%d selected=%d, want 6/4", s.EndpointsOffered, s.EndpointsSelected)
	}
}

func TestCollectSSTIPointsSurfaceOrdered(t *testing.T) {
	ResetSurfaceSelections()
	points := CollectSSTIDeepPoints(surfaceFixture())
	if len(points) == 0 {
		t.Fatal("no SSTI points")
	}
	if !strings.Contains(points[0].target, "/api/orders") {
		t.Errorf("first SSTI point target = %s, want /api/orders", points[0].target)
	}
	for _, pt := range points {
		if pt.param == "token" || pt.param == "api_key" {
			t.Errorf("secret param in SSTI points: %+v", pt)
		}
		if strings.Contains(pt.target, "/static/") {
			t.Errorf("static point in SSTI points: %+v", pt)
		}
	}
}
