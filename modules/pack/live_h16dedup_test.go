package pack

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// H16 duplicate-ID regression (2026-12-03, defect (e)): r8 emitted
// 110 rows for 90 distinct IDs — the 15 h16_clientside rows twice
// (RunH16 ran in both the h16_clientside module and inside RunLive)
// plus 5 h16_payload rows colliding on EV-H16-001..005 (xss-deep's
// own counter shared the EV-H16-* prefix). This test pins the
// RunLive half: one RunH16 per hunt via RunLiveOpts skipH16.
func TestRunLiveOptsSkipH16(t *testing.T) {
	// RunLive writes h16-trace.json, crypto-inventory.json and
	// sbom.json to "." — run it in a temp dir, never the package
	// dir (plan/47, same as TestRunLiveProbes).
	dir := t.TempDir()
	oldWd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldWd) })
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "Next.js")
		w.Header().Set("Set-Cookie", "session=abc; Path=/") // missing Secure/HttpOnly/SameSite
		w.Header().Set("Cache-Control", "public")
		_, _ = w.Write([]byte(`<html data-nextjs>__NEXT_DATA__</html>`))
	})
	mux.HandleFunc("/api/v1/deals", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"v":1}`))
	})
	mux.HandleFunc("/api/v2/deals", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"v":2,"extra":true}`))
	})
	mux.HandleFunc("/sw.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`self.addEventListener('fetch',()=>{})`))
	})
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`x.innerHTML = userInput; postMessage(data, "*");`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	inv := discovery.Inventory{
		Target: "127.0.0.1",
		Endpoints: []discovery.Endpoint{
			{Method: "GET", Path: "/", URL: srv.URL + "/"},
			{Method: "GET", Path: "/api/v1/deals", URL: srv.URL + "/api/v1/deals"},
			{Method: "GET", Path: "/app.js", URL: srv.URL + "/app.js"},
		},
	}
	c := testClient(t, srv)

	// skipH16=true: no h16_clientside candidate, rest of pack intact.
	skipped, _ := RunLiveOpts(c, inv, srv.URL, true)
	for _, cd := range skipped {
		if cd.Module == "h16_clientside" {
			t.Fatalf("skipH16: want no h16_clientside candidates, got %+v", skipped)
		}
	}
	mods := map[string]bool{}
	for _, cd := range skipped {
		mods[cd.Module] = true
	}
	for _, want := range []string{"h04_nexthunt", "h09_session", "h10_versiondiff", "h13_cache", "h25_pwa"} {
		if !mods[want] {
			t.Fatalf("skipH16: want candidate from %s, got modules %v", want, mods)
		}
	}
	assertDistinctCandidateIDs(t, skipped)

	// skipH16=false (the RunLive default): H16 still emitted, so a
	// pack-live-only hunt loses no coverage.
	full, _ := RunLiveOpts(c, inv, srv.URL, false)
	h16 := false
	for _, cd := range full {
		if cd.Module == "h16_clientside" {
			h16 = true
		}
	}
	if !h16 {
		t.Fatalf("skipH16=false: want h16_clientside candidates, got %+v", full)
	}
	assertDistinctCandidateIDs(t, full)
}

func assertDistinctCandidateIDs(t *testing.T, cands []core.Candidate) {
	t.Helper()
	seen := map[string]bool{}
	for _, cd := range cands {
		if cd.ID == "" {
			t.Fatalf("candidate with empty ID: %+v", cd)
		}
		if seen[cd.ID] {
			t.Fatalf("duplicate candidate ID %q in %+v", cd.ID, cands)
		}
		seen[cd.ID] = true
	}
}

// TestRunLiveOptsSkipH16NoTraceFile pins the side effect: with
// skipH16 the pass writes no h16-trace.json (the dedicated
// h16_clientside module owns that file in the hunt). A stale trace
// from an earlier pass must not be mistaken for this pass's work.
func TestRunLiveOptsSkipH16NoTraceFile(t *testing.T) {
	dir := t.TempDir()
	oldWd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldWd) })
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html></html>`))
	})
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`x.innerHTML = userInput;`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{
		Target: "127.0.0.1",
		Endpoints: []discovery.Endpoint{
			{Method: "GET", Path: "/", URL: srv.URL + "/"},
			{Method: "GET", Path: "/app.js", URL: srv.URL + "/app.js"},
		},
	}
	c := testClient(t, srv)
	if _, err := os.Stat("h16-trace.json"); err == nil {
		t.Fatal("want no h16-trace.json before the pass")
	}
	_, _ = RunLiveOpts(c, inv, srv.URL, true)
	if _, err := os.Stat("h16-trace.json"); err == nil {
		t.Fatal("skipH16: want no h16-trace.json written by this pass")
	}
}
