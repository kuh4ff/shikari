package cors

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

func TestDetectCORS(t *testing.T) {
	cases := []struct {
		name string
		acao string
		acac string
		want bool
	}{
		{"reflected origin with credentials", "https://evil.example", "true", true},
		{"wildcard with credentials", "*", "true", true},
		{"reflected origin without credentials", "https://evil.example", "", false},
		{"wildcard without credentials", "*", "", false},
		{"other origin with credentials", "https://good.example", "true", false},
		{"no ACAO header", "", "true", false},
		// Baseline-contains-signal: ACAO * is present but credentials are
		// NOT allowed — that alone must never be a candidate.
		{"baseline wildcard, no credentials", "*", "false", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			if tc.acao != "" {
				h.Set("Access-Control-Allow-Origin", tc.acao)
			}
			if tc.acac != "" {
				h.Set("Access-Control-Allow-Credentials", tc.acac)
			}
			if got, _ := detectCORS(h, evilOrigin); got != tc.want {
				t.Fatalf("detectCORS(ACAO=%q ACAC=%q) = %v, want %v", tc.acao, tc.acac, got, tc.want)
			}
		})
	}
}

func TestRun(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/vuln", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/clean", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	inv := discovery.Inventory{
		Target: "127.0.0.1",
		Endpoints: []discovery.Endpoint{
			{Method: "GET", Path: "/vuln", URL: srv.URL + "/vuln"},
			{Method: "GET", Path: "/clean", URL: srv.URL + "/clean"},
		},
	}
	c := testClient(t)
	got, _ := Hunter{}.Run(c, inv, c.Scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	if got[0].ID != "EV-BC04-001" || got[0].Module != "bc_cors-misconfiguration" {
		t.Fatalf("bad candidate identity: %+v", got[0])
	}
	if got[0].Severity != "Medium" {
		t.Fatalf("want severity Medium, got %q", got[0].Severity)
	}
	if got[0].URL != srv.URL+"/vuln" {
		t.Fatalf("clean route flagged or wrong URL: %q", got[0].URL)
	}
	// Reconfirm must reproduce on the seeded hit route.
	ok, why := (Hunter{}).Reconfirm(c, got[0])
	if !ok {
		t.Fatalf("want reconfirm true, got false (%s)", why)
	}
}
