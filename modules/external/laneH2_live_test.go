package external

// Lane H2 live runner proof: real binaries against a local
// test server only (own/staged). Missing binary = named skip
// log, never fake PASS. Grep LANEH2-LIVE.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestLaneH2LiveRunnersLocal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx")
		if r.URL.Path == "/admin" || r.URL.Path == "/login" {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("benign"))
			return
		}
		if r.URL.Path == "/search" {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("results for " + r.URL.Query().Get("q")))
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 5}
	dir := t.TempDir()

	st := RunWebanalyzeLaneH2(scope, []string{srv.URL}, dir, nil)
	t.Logf("LANEH2-LIVE webanalyze ran=%v status=%s note=%s", st.Ran, st.Status, st.Note)
	if st.Found && !st.Ran {
		t.Fatalf("webanalyze present but did not run: %s", st.Note)
	}

	inv := &discovery.Inventory{Target: "127.0.0.1"}
	st = RunGobusterLaneH2(scope, inv, []string{srv.URL}, true, false, dir, nil)
	t.Logf("LANEH2-LIVE gobuster ran=%v status=%s note=%s endpoints=%d", st.Ran, st.Status, st.Note, len(inv.Endpoints))
	if st.Found && !st.Ran {
		t.Fatalf("gobuster present but did not run: %s", st.Note)
	}
	if st.Ran && len(inv.Endpoints) == 0 {
		t.Fatalf("gobuster ran but merged 0 endpoints (admin/login exist): %s", st.Note)
	}

	// x8: route-only inventory (no param URL) must still run
	// via bundled wordlist + route fallback.
	inv2 := &discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{URL: srv.URL + "/search", Path: "/search", Method: "GET", Kind: "route"},
	}}
	stats, skips := RunX8(nil, inv2, scope, true, dir, nil)
	t.Logf("LANEH2-LIVE x8 skipped=%v reason=%s targets=%d params=%v skips=%v wordlist=%s",
		stats.Skipped, stats.Reason, stats.Targets, stats.Params, skips, stats.Wordlist)
	if strings.Contains(stats.Reason, "wordlist") {
		t.Fatalf("x8 still wordlist-gated with bundled list: %s", stats.Reason)
	}
	if bin, _ := resolveNative("x8"); bin != "" && stats.Targets == 0 {
		t.Fatalf("x8 present but 0 targets: reason=%s skips=%v", stats.Reason, skips)
	}
}
