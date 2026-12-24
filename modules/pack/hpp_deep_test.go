package pack

import (
	"net/url"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
	a05inj "shikari/modules/a05_injection"
)

// TestDetectHPPMasked: the masked detector must not fire on a pure
// echo (the query reflected verbatim) or on per-request noise, and
// must fire when the app genuinely joins both values.
func TestDetectHPPMasked(t *testing.T) {
	// Pure echo: the full duplicated query is reflected, each
	// single is reflected too — after masking all three are the
	// same page, so no candidate.
	if a05inj.DetectHPPMasked(
		`<html>results for ?q=a&q=b</html>`,
		`<html>results for ?q=a</html>`,
		`<html>results for ?q=b</html>`,
		"q", "a", "b") {
		t.Fatal("masked detector fired on a pure echo")
	}
	// Noise: the only difference is a per-request nonce.
	if a05inj.DetectHPPMasked(
		`<html nonce="n1">page</html>`,
		`<html nonce="n2">page</html>`,
		`<html nonce="n3">page</html>`,
		"q", "a", "b") {
		t.Fatal("masked detector fired on per-request noise")
	}
	// Join: the app returns both values, neither baseline does.
	if !a05inj.DetectHPPMasked(
		`{"results":["q=a","q=b"],"seeded":true}`,
		`{"results":[]}`,
		`{"results":[]}`,
		"q", "a", "b") {
		t.Fatal("masked detector missed a genuine join")
	}
	// First-wins: the duplicated response equals the first
	// single-value baseline.
	if a05inj.DetectHPPMasked(
		`{"results":["q=a"]}`,
		`{"results":["q=a"]}`,
		`{"results":["q=b"]}`,
		"q", "a", "b") {
		t.Fatal("masked detector fired on first-wins")
	}
}

// TestHPPValueUse classifies how the values appear in the response.
func TestHPPValueUse(t *testing.T) {
	cases := []struct {
		body string
		want string
	}{
		{`{"results":["q=a","q=b"]}`, "join"},
		{`{"results":["q=a"]}`, "first"},
		{`{"results":["q=b"]}`, "last"},
		{`{"count":2}`, "unclear"},
	}
	for _, tc := range cases {
		if got := a05inj.HPPValueUse(tc.body, "a", "b"); got != tc.want {
			t.Fatalf("HPPValueUse(%q) = %q, want %q", tc.body, got, tc.want)
		}
	}
}

// TestRunHPPDeep runs the deep HPP runner over GET + POST form +
// POST JSON fixtures: /hpp joins duplicated q values, /hpp-first
// always uses the first value, /reflect echoes q verbatim (a pure
// echo must never be a candidate), /api/hpp joins duplicated form
// fields, /api/hpp-json joins duplicated JSON keys.
func TestRunHPPDeep(t *testing.T) {
	srv := vulnServer()
	defer srv.Close()
	scope := &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		RateLimitPerSec: 100, AllowedMethods: []string{"GET", "HEAD", "POST", "PUT", "PATCH"},
	}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1"}
	for _, path := range []string{"/hpp", "/hpp-first", "/reflect"} {
		inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{
			Subdomain: "127.0.0.1", Method: "GET", Path: path,
			URL: srv.URL + path, Params: []string{"q"},
		})
	}
	inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{
		Subdomain: "127.0.0.1", Method: "GET", Path: "/api/hpp",
		URL:   srv.URL + "/api/hpp",
		Forms: []discovery.Form{{Method: "POST", Action: srv.URL + "/api/hpp", Inputs: []string{"q"}}},
	})
	inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{
		Subdomain: "127.0.0.1", Method: "POST", Path: "/api/hpp-json",
		URL: srv.URL + "/api/hpp-json", JSONFields: []string{"q"}, Source: "js-api",
	})

	cands, stats, skips := RunHPPDeep(c, inv, scope, true)
	if len(skips) != 0 {
		t.Fatalf("want no skips, got %v", skips)
	}
	if stats.Points != 5 {
		t.Fatalf("want 5 injectable points, got %d", stats.Points)
	}
	if stats.POSTPoints != 2 {
		t.Fatalf("want 2 POST points, got %d", stats.POSTPoints)
	}
	if stats.Probes == 0 || stats.Capped {
		t.Fatalf("want probes sent without hitting the cap, got %d (capped=%v)", stats.Probes, stats.Capped)
	}
	// One candidate per point: /hpp (GET join), /api/hpp (POST
	// form join), /api/hpp-json (POST JSON join). /hpp-first
	// (first-wins) and /reflect (pure echo) must yield none.
	hit := map[string]bool{}
	for _, cd := range cands {
		if cd.Module != "inj_hpp" {
			t.Fatalf("want only inj_hpp candidates, got %+v", cd)
		}
		u, err := url.Parse(cd.URL)
		if err != nil {
			t.Fatalf("candidate URL unparseable: %s", cd.URL)
		}
		switch u.Path {
		case "/hpp", "/api/hpp", "/api/hpp-json":
			hit[u.Path] = true
		case "/hpp-first", "/reflect":
			t.Fatalf("want no candidate for %s, got %+v", u.Path, cd)
		default:
			t.Fatalf("unexpected candidate path %s: %+v", u.Path, cd)
		}
		if !strings.Contains(cd.Proof, "hpp:") || !strings.Contains(cd.Proof, "sha256:") ||
			!strings.Contains(cd.Proof, "param=q") {
			t.Fatalf("proof missing hpp ref: %s", cd.Proof)
		}
		if (u.Path == "/api/hpp" || u.Path == "/api/hpp-json") && !strings.Contains(cd.Proof, "method=POST") {
			t.Fatalf("POST candidate proof lacks method=: %s", cd.Proof)
		}
		// The GET join candidate must say so in the proof.
		if u.Path == "/hpp" && !strings.Contains(cd.Proof, "class join") {
			t.Fatalf("GET join candidate proof lacks the join class: %s", cd.Proof)
		}
	}
	if len(cands) != 3 {
		t.Fatalf("want exactly 3 candidates (one per joining point), got %d: %+v", len(cands), cands)
	}
	for _, path := range []string{"/hpp", "/api/hpp", "/api/hpp-json"} {
		if !hit[path] {
			t.Fatalf("want an inj_hpp candidate for %s, got %+v", path, cands)
		}
	}
	// Every candidate must re-confirm by replay (GET from the
	// candidate URL, POST from the proof tokens).
	for _, cd := range cands {
		if ok, reason := ReconfirmHPP(c, cd); !ok {
			t.Fatalf("want inj_hpp candidate to re-confirm, got %v (%s): %+v", ok, reason, cd)
		}
	}
}
