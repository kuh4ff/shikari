package external

// Wiring gap 1 (2026-12-18): ffuf -ac calibration shape feed.
// The nonexistent-path response shape is recorded per base in
// ffuf.json so the registry content-discovery baseline has a
// production source; a soft-404/SPA-shell hit matches it.

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/core/detect"
)

func TestFFUFBaselineShapeFeed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// SPA shell: every path answers the same 200 shell.
		_, _ = w.Write([]byte("<html><body>app shell loading</body></html>"))
	}))
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", RateLimitPerSec: 100, AllowedMethods: []string{"GET"}}
	shape, ok := ffufBaselineShape(core.NewClient(scope), srv.URL)
	if !ok {
		t.Fatal("calibration shape fetch failed against live fixture")
	}
	if shape.Status != 200 || shape.Hash == "" || shape.Size == 0 {
		t.Fatalf("baseline shape incomplete: %+v", shape)
	}
	// A hit with the shell shape matches the baseline (soft-404
	// refusal input); a genuinely different page does not.
	shellHit := detect.ShapeOf(200, "<html><body>app shell loading</body></html>")
	if !detect.MatchesBaseline(shellHit, shape) {
		t.Fatal("SPA-shell hit must match calibration baseline")
	}
	realHit := detect.ShapeOf(200, "<html><body>admin users alice bob carol dave erin frank grace heidi</body></html>")
	if detect.MatchesBaseline(realHit, shape) {
		t.Fatal("real page must not match calibration baseline")
	}
	if _, ok := ffufBaselineShape(nil, srv.URL); ok {
		t.Fatal("nil client must not invent a baseline shape")
	}
}
