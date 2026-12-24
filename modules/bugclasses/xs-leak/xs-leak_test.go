package xsleak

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

func TestLeakSurface(t *testing.T) {
	cases := []struct {
		name       string
		corp       string
		coop       string
		body       string
		targetHost string
		want       bool
	}{
		{"cross-origin img, no headers", "", "", `<img src="https://cdn.other.test/x.png">`, "127.0.0.1", true},
		{"cross-origin iframe, no headers", "", "", `<iframe src="https://embed.other.test/"></iframe>`, "127.0.0.1", true},
		{"same-origin only", "", "", `<img src="https://127.0.0.1/x.png">`, "127.0.0.1", false},
		{"relative refs only", "", "", `<img src="/x.png">`, "127.0.0.1", false},
		// Baseline-contains-signal: cross-origin resources exist but
		// CORP is present — the inclusion is protected, not a surface.
		{"cross-origin img with CORP", "same-origin", "", `<img src="https://cdn.other.test/x.png">`, "127.0.0.1", false},
		{"cross-origin img with COOP", "", "same-origin", `<img src="https://cdn.other.test/x.png">`, "127.0.0.1", false},
		{"subdomain of target is not cross-origin", "", "", `<img src="https://cdn.127.0.0.1/x.png">`, "127.0.0.1", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			if tc.corp != "" {
				h.Set("Cross-Origin-Resource-Policy", tc.corp)
			}
			if tc.coop != "" {
				h.Set("Cross-Origin-Opener-Policy", tc.coop)
			}
			if got, _ := leakSurface(h, tc.body, tc.targetHost); got != tc.want {
				t.Fatalf("leakSurface = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRun(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<img src="https://cdn.other.test/x.png">`))
	})
	mux.HandleFunc("/clean", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<img src="/x.png">`))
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
	if got[0].ID != "EV-BC43-001" || got[0].Module != "bc_xs-leak" {
		t.Fatalf("bad candidate identity: %+v", got[0])
	}
	if got[0].Severity != "Info" || got[0].URL != srv.URL+"/" {
		t.Fatalf("clean route flagged or wrong severity: %+v", got[0])
	}
	ok, why := (Hunter{}).Reconfirm(c, got[0])
	if ok || why != "identification only — no re-probe" {
		t.Fatalf("want identify-only reconfirm (false, ...), got (%v, %q)", ok, why)
	}
}
