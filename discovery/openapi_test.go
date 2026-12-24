package discovery

import (
	"sort"
	"testing"
)

func TestExtractOpenAPIPathsJSON(t *testing.T) {
	body := `{"openapi":"3.0.0","paths":{"/api/users":{"get":{"parameters":[{"name":"page","in":"query"},{"name":"limit","in":"query"},{"name":"X-Auth","in":"header"}]}},"/api/users/{id}":{"get":{"parameters":[{"name":"id","in":"path"}]}}}}`
	got := ExtractOpenAPIPaths(body)
	if len(got) != 2 {
		t.Fatalf("got %d paths, want 2: %v", len(got), got)
	}
	byPath := map[string][]string{}
	for _, p := range got {
		byPath[p.Path] = p.Params
	}
	params, ok := byPath["/api/users"]
	if !ok {
		t.Fatalf("missing /api/users in %v", byPath)
	}
	sort.Strings(params)
	if len(params) != 2 || params[0] != "limit" || params[1] != "page" {
		t.Errorf("/api/users params = %v, want [limit page]", params)
	}
	if _, ok := byPath["/api/users/{id}"]; !ok {
		t.Errorf("missing /api/users/{id} in %v", byPath)
	}
	// Header params must not become injectable query params.
	for _, p := range got {
		for _, n := range p.Params {
			if n == "X-Auth" {
				t.Errorf("header param X-Auth leaked into query params")
			}
		}
	}
}

func TestExtractOpenAPIPathsFallback(t *testing.T) {
	body := "paths:\n  /api/deals:\n    get:\n      summary: list\n  /api/deals/{id}:\n    get:\n      summary: one\n"
	got := ExtractOpenAPIPaths(body)
	if len(got) < 1 {
		t.Fatalf("fallback found 0 paths in YAML-ish body")
	}
	found := map[string]bool{}
	for _, p := range got {
		found[p.Path] = true
		if len(p.Params) != 0 {
			t.Errorf("fallback path %q should have no params, got %v", p.Path, p.Params)
		}
	}
	if !found["/api/deals"] {
		t.Errorf("fallback missed /api/deals in %v", found)
	}
}

func TestExtractOpenAPIPathsEmpty(t *testing.T) {
	if got := ExtractOpenAPIPaths(""); len(got) != 0 {
		t.Errorf("empty body = %v, want none", got)
	}
	if got := ExtractOpenAPIPaths("<html><body>not found</body></html>"); len(got) != 0 {
		t.Errorf("html body = %v, want none", got)
	}
}
