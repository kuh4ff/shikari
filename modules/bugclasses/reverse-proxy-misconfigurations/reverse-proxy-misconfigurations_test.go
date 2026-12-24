package reverseproxy

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func testClient(t *testing.T) *core.Client {
	t.Helper()
	s := &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100,
	}
	return core.NewClient(s)
}

func TestForwardedHostReflected(t *testing.T) {
	mk := func(loc, body string) *core.Result {
		h := http.Header{}
		if loc != "" {
			h.Set("Location", loc)
		}
		return &core.Result{Status: 200, Headers: h, Body: body}
	}
	cases := []struct {
		name     string
		baseline string
		res      *core.Result
		want     bool
	}{
		{"body reflects forwarded host", "welcome", mk("", "redirecting to https://evil.example/x"), true},
		{"Location reflects forwarded host", "welcome", mk("https://evil.example/x", "moved"), true},
		{"no reflection", "welcome", mk("", "welcome"), false},
		{"nil response", "welcome", nil, false},
		// Baseline-contains-signal: the baseline already contains the
		// value, so reflection proves nothing — inconclusive, not a hit.
		{"baseline already contains evil host", "see evil.example here", mk("", "redirecting to https://evil.example/x"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := forwardedHostReflected(tc.baseline, tc.res, evilHost); got != tc.want {
				t.Fatalf("forwardedHostReflected = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRun(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/proxy", func(w http.ResponseWriter, r *http.Request) {
		if xfh := r.Header.Get("X-Forwarded-Host"); xfh != "" {
			w.Header().Set("Location", "https://"+xfh+"/x")
			w.WriteHeader(http.StatusFound)
			_, _ = w.Write([]byte("redirecting to https://" + xfh + "/x"))
			return
		}
		_, _ = w.Write([]byte("welcome"))
	})
	mux.HandleFunc("/clean", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("welcome"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	inv := discovery.Inventory{
		Target: "127.0.0.1",
		Endpoints: []discovery.Endpoint{
			{Method: "GET", Path: "/proxy", URL: srv.URL + "/proxy"},
			{Method: "GET", Path: "/clean", URL: srv.URL + "/clean"},
		},
	}
	c := testClient(t)
	got, _ := Hunter{}.Run(c, inv, c.Scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	if got[0].ID != "EV-BC35-001" || got[0].Module != "bc_reverse-proxy-misconfigurations" {
		t.Fatalf("bad candidate identity: %+v", got[0])
	}
	if got[0].Severity != "Low" || got[0].URL != srv.URL+"/proxy" {
		t.Fatalf("clean route flagged or wrong severity: %+v", got[0])
	}
	ok, why := (Hunter{}).Reconfirm(c, got[0])
	if !ok {
		t.Fatalf("want reconfirm true, got false (%s)", why)
	}
}
