package pack

import (
	"strings"
	"testing"

	"shikari/discovery"
)

// Plan/88 SSRF deep runner tests (pure functions, no network).

func TestCollectSSRFDeepSinks(t *testing.T) {
	inv := discovery.Inventory{
		Endpoints: []discovery.Endpoint{
			{
				URL:    "http://127.0.0.1:18080/api/fetch?url=x",
				Params: []string{"url", "q"},
			},
			{
				URL: "http://127.0.0.1:18080/login",
				Forms: []discovery.Form{
					{Action: "/login", Method: "POST", Inputs: []string{"redirect", "username"}},
				},
			},
			{
				URL:        "http://127.0.0.1:18080/api/share",
				JSONFields: []string{"callback", "title"},
			},
		},
	}
	sinks := CollectSSRFDeepSinks(inv)
	if len(sinks) != 3 {
		t.Fatalf("expected 3 sinks, got %d: %+v", len(sinks), sinks)
	}
	kinds := map[string]string{}
	for _, s := range sinks {
		kinds[s.param] = s.kind
	}
	if kinds["url"] != "query" {
		t.Errorf("url sink kind = %q, want query", kinds["url"])
	}
	if kinds["redirect"] != "post-form" {
		t.Errorf("redirect sink kind = %q, want post-form", kinds["redirect"])
	}
	if kinds["callback"] != "post-json" {
		t.Errorf("callback sink kind = %q, want post-json", kinds["callback"])
	}
	// "q", "username", "title" are not sink params — they must not appear.
	for _, s := range sinks {
		if s.param == "q" || s.param == "username" || s.param == "title" {
			t.Errorf("non-sink param %q collected", s.param)
		}
	}
}

func TestSSRFDeepMarkersNoOAST(t *testing.T) {
	markers := ssrfDeepMarkers("", false, "url")
	if len(markers) != 8 {
		t.Fatalf("expected 8 markers without OAST, got %d", len(markers))
	}
	// 2 schemes (http + https), each in 4 variants. No token.
	http, https := 0, 0
	for _, m := range markers {
		if m.token != "" {
			t.Errorf("example.com marker carries token %q", m.token)
		}
		if strings.HasPrefix(m.value, "http://example.com") {
			http++
		} else if strings.HasPrefix(m.value, "https://example.com") {
			https++
		} else if strings.Contains(m.value, "example.com") {
			// URL-encoded variant — still an example.com marker.
			http++
		}
		if m.proof == "" || !strings.Contains(m.proof, "magic:ssrf-safe") {
			t.Errorf("example.com marker proof = %q, want a magic:ssrf-safe ref", m.proof)
		}
	}
	if http == 0 || https == 0 {
		t.Errorf("expected both http and https markers, got http=%d https=%d", http, https)
	}
}

func TestSSRFDeepMarkersOAST(t *testing.T) {
	markers := ssrfDeepMarkers("https://oast.example.com", true, "url")
	if len(markers) != 8 {
		t.Fatalf("expected 8 markers with OAST, got %d", len(markers))
	}
	tokens := map[string]bool{}
	for _, m := range markers {
		if m.token == "" {
			t.Errorf("OAST marker has no token")
		}
		tokens[m.token] = true
		if !strings.Contains(m.proof, "oast:"+m.token) {
			t.Errorf("OAST marker proof = %q, want oast:%s ref", m.proof, m.token)
		}
	}
	// Wave4: one token per marker variant, so a callback names
	// the exact encoding that fired (was 2 tokens shared by 4).
	if len(tokens) != 8 {
		t.Errorf("expected 8 distinct tokens (one per variant), got %d", len(tokens))
	}
}
