package discovery

// NEXT32-human (HUMAN16228-C section 6): seed_origin
// http://127.0.0.1:9 was probed as https://127.0.0.1:9 — the
// reachability scheme flip rewrote the user-typed scheme.
// Explicit scheme is preserved end-to-end; bare host keeps
// the default order, named in the verdict line. NOT PROBED
// wording unchanged.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
)

func schemeClient() *core.Client {
	return core.NewClient(&core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}})
}

func TestSchemePreserveExplicitHTTPNext32Human(t *testing.T) {
	c := schemeClient()
	v := ProbeReachabilityPinned(c, []string{"http://127.0.0.1:9"}, []string{"http://127.0.0.1:9"})
	if v.Reachable {
		t.Fatalf("closed port judged reachable: %+v", v)
	}
	if v.Attempts != 1 || len(v.Tried) != 1 || v.Tried[0] != "http://127.0.0.1:9" {
		t.Fatalf("explicit http must be probed once, http only: %+v", v)
	}
	line := v.Line()
	if !strings.Contains(line, "NOT PROBED") || !strings.Contains(line, "attempted http://127.0.0.1:9") ||
		!strings.Contains(line, "explicit scheme preserved") || strings.Contains(line, "https://127.0.0.1:9") {
		t.Fatalf("line must name http attempt, no https flip: %q", line)
	}
}

func TestSchemePreserveExplicitHTTPSNext32Human(t *testing.T) {
	c := schemeClient()
	v := ProbeReachabilityPinned(c, []string{"https://127.0.0.1:9"}, []string{"https://127.0.0.1:9"})
	if v.Reachable || v.Attempts != 1 || len(v.Tried) != 1 || v.Tried[0] != "https://127.0.0.1:9" {
		t.Fatalf("explicit https must be probed once, https only: %+v", v)
	}
	if !strings.Contains(v.Line(), "NOT PROBED") {
		t.Fatalf("dead line must say NOT PROBED: %q", v.Line())
	}
	// Live plain-http server, pinned https base on same port:
	// resolution must NOT flip to the answering http scheme.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	httpsBase := "https://" + strings.TrimPrefix(srv.URL, "http://")
	got := ResolveCrawlBasesPinned(c, []string{httpsBase}, []string{httpsBase})
	if len(got) != 1 || got[0] != httpsBase {
		t.Fatalf("pinned https base flipped/rewritten: %v want [%s]", got, httpsBase)
	}
	// Same base unpinned flips to http (existing behaviour).
	got = ResolveCrawlBases(c, []string{httpsBase})
	if len(got) != 1 || got[0] != srv.URL {
		t.Fatalf("unpinned base must keep flip behaviour: %v want [%s]", got, srv.URL)
	}
}

func TestSchemePreserveBareHostDefaultOrderNamedNext32Human(t *testing.T) {
	c := schemeClient()
	// Bare host: CrawlBases fabricates https://host; no pin.
	// Default order https then http, both named, 2 attempts.
	v := ProbeReachabilityPinned(c, []string{"https://127.0.0.1:9"}, nil)
	if v.Reachable || v.Attempts != 2 || len(v.Tried) != 2 ||
		v.Tried[0] != "https://127.0.0.1:9" || v.Tried[1] != "http://127.0.0.1:9" {
		t.Fatalf("bare host must keep https-then-http order: %+v", v)
	}
	line := v.Line()
	if !strings.Contains(line, "NOT PROBED") ||
		!strings.Contains(line, "attempted https://127.0.0.1:9 then http://127.0.0.1:9") ||
		!strings.Contains(line, "bare-host default scheme order") {
		t.Fatalf("line must name bare-host scheme order: %q", line)
	}
	// Live pinned http base answers on its own scheme.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	live := ProbeReachabilityPinned(c, []string{srv.URL}, []string{srv.URL})
	if !live.Reachable || live.Base != srv.URL || live.Attempts != 1 {
		t.Fatalf("live pinned http base must answer as typed: %+v", live)
	}
}
