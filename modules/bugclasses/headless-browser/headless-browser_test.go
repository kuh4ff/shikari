package headless

import (
	"net/http"
	"net/http/httptest"
	"strings"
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

func TestResponsesDiffer(t *testing.T) {
	mk := func(status int, body string) *core.Result {
		return &core.Result{Status: status, Body: body, BodyLength: len(body)}
	}
	cases := []struct {
		name     string
		normal   *core.Result
		headless *core.Result
		want     bool
	}{
		{"identical bodies", mk(200, "welcome human"), mk(200, "welcome human"), false},
		{"different content", mk(200, "welcome human"), mk(200, "bot detected"), true},
		{"different status", mk(200, "ok"), mk(403, "forbidden"), true},
		// Baseline-contains-signal: bodies differ only in digits
		// (timestamp/counter) — dynamic content, not a UA-driven diff.
		{"digits-only diff", mk(200, "visits: 42"), mk(200, "visits: 43"), false},
		// Volatile telemetry IDs only (plan/50): the kuashal.tech
		// homepage differs between any two fetches in its
		// sentry-trace meta tag alone — that is not a UA diff.
		{"sentry-trace only diff", mk(200, `<meta name="sentry-trace" content="18342fc63013bb3e990e6f62138fb175-4c6cf015b724edab-1"/>welcome`),
			mk(200, `<meta name="sentry-trace" content="8c6db2e8d02864b51c222280afbeb2c7-feb19955068492b4-1"/>welcome`), false},
		{"uuid only diff", mk(200, "session 550e8400-e29b-41d4-a716-446655440000 ok"), mk(200, "session 6ba7b810-9dad-11d1-80b4-00c04fd430c8 ok"), false},
		{"real content diff survives normalisation", mk(200, "welcome human"), mk(200, "welcome human plus extra"), true},
		{"nil response", nil, mk(200, "ok"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := responsesDiffer(tc.normal, tc.headless); got != tc.want {
				t.Fatalf("responsesDiffer = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRun(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("User-Agent"), "HeadlessChrome") {
			_, _ = w.Write([]byte("bot detected"))
			return
		}
		_, _ = w.Write([]byte("welcome human"))
	})
	mux.HandleFunc("/clean", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("same for everyone"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	inv := discovery.Inventory{
		Target: "127.0.0.1",
		Endpoints: []discovery.Endpoint{
			{Method: "GET", Path: "/", URL: srv.URL + "/"},
			{Method: "GET", Path: "/clean", URL: srv.URL + "/clean"},
		},
	}
	c := testClient(t)
	got, _ := Hunter{}.Run(c, inv, c.Scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	if got[0].ID != "EV-BC21-001" || got[0].Module != "bc_headless-browser" {
		t.Fatalf("bad candidate identity: %+v", got[0])
	}
	if got[0].Severity != "Info" || got[0].URL != srv.URL+"/" {
		t.Fatalf("clean route flagged or wrong severity: %+v", got[0])
	}
	ok, why := (Hunter{}).Reconfirm(c, got[0])
	if !ok {
		t.Fatalf("want reconfirm true, got false (%s)", why)
	}
}
