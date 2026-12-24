// Hunters lane tests (2026-11-27): RunLive base behaviour + H57 on Windows.
//
// TestRunLiveHuntersLaneBase reproduces the silent no-op: with a dead
// base (https://127.0.0.1, the old cmdHunt base on localhost targets)
// H04 records a skip, but H09/H25/H26 used to report done-0 without
// probing anything. After fix B they record "hNN: base GET failed"
// skip notes. With a good base they must emit their candidates.
// TestRunInventoryH57Windows reproduces the H57 silent done: on
// Windows /proc/meminfo does not exist, so totalMemMB is 0 and H57
// reported done-0 although it checked nothing. After fix C it is a
// skip with a reason.
package pack

import (
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func laneClient() *core.Client {
	return core.NewClient(&core.Scope{Target: "127.0.0.1", RateLimitPerSec: 50})
}

func laneServer() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "session=abc123")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body><script src=\"/_next/static/chunks/app.js\"></script></body></html>"))
	})
	mux.HandleFunc("/sw.js", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("self.addEventListener('fetch',()=>{})"))
	})
	mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"name":"test","permissions":["tabs","cookies"]}`))
	})
	return httptest.NewServer(mux)
}

func laneInv(srvURL string) discovery.Inventory {
	return discovery.Inventory{
		Target: "127.0.0.1",
		Endpoints: []discovery.Endpoint{
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/", URL: srvURL + "/", Source: "test"},
		},
	}
}

func hasSkip(skips []string, prefix string) bool {
	for _, s := range skips {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

func hasModule(cands []core.Candidate, module string) bool {
	for _, c := range cands {
		if c.Module == module {
			return true
		}
	}
	return false
}

func TestRunLiveHuntersLaneBase(t *testing.T) {
	srv := laneServer()
	defer srv.Close()
	c := laneClient()
	inv := laneInv(srv.URL)

	// Good base: H04 (Next.js markers), H09 (flag-less cookie),
	// H25 (/sw.js 200) and H26 (manifest permissions) must fire.
	got, skips := RunLive(c, inv, srv.URL)
	for _, mod := range []string{"h04_nexthunt", "h09_session", "h25_pwa", "h26_extension"} {
		if !hasModule(got, mod) {
			t.Errorf("good base: expected candidate module %s, got %d candidates, skips %v", mod, len(got), skips)
		}
	}

	// Dead base (the old cmdHunt base on localhost targets): every
	// base-dependent hunter must record a skip, not a silent done-0.
	_, deadSkips := RunLive(c, inv, "https://127.0.0.1")
	for _, prefix := range []string{"h04:", "h09:", "h25:", "h26:"} {
		if !hasSkip(deadSkips, prefix) {
			t.Errorf("dead base: expected skip note %q, got skips %v", prefix, deadSkips)
		}
	}
}

func TestRunInventoryH57Windows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("H57 unknown-memory path is Windows-only (/proc/meminfo absent)")
	}
	c := laneClient()
	scope := &core.Scope{Target: "example.com", InScope: []string{"example.com"}, RateLimitPerSec: 50}
	_, skips := RunInventory(c, discovery.Inventory{Target: "example.com"}, scope)
	if !hasSkip(skips, "h57:") {
		t.Errorf("expected h57 unknown-memory skip note on Windows, got skips %v", skips)
	}
}
