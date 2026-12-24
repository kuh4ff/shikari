package referer

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestDetectRefererGate(t *testing.T) {
	cases := []struct {
		name        string
		base, probe int
		want        bool
	}{
		{"hit 403->200", 403, 200, true},
		{"hit 401->200", 401, 200, true},
		{"miss 200->200", 200, 200, false},
		{"miss 403->403", 403, 403, false},
		{"miss 403->404", 403, 404, false},
	}
	for _, tc := range cases {
		if got := detectRefererGate(tc.base, tc.probe); got != tc.want {
			t.Errorf("%s: want %v, got %v", tc.name, tc.want, got)
		}
	}
}

func TestHunterRun(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/admin-referer", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Referer") == "" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
			return
		}
		_, _ = w.Write([]byte(`{"admin":true}`))
	})
	mux.HandleFunc("/api/public", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/admin-referer", URL: srv.URL + "/api/admin-referer"},
		{Method: "GET", Path: "/api/public", URL: srv.URL + "/api/public"},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	got, _ := Hunter{}.Run(c, inv, scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	cd := got[0]
	if cd.Module != "psw_access-control-referer" || cd.Severity != "Low" || cd.ID != "EV-PSW05-001" {
		t.Fatalf("bad candidate: %+v", cd)
	}
	if ok, _ := (Hunter{}).Reconfirm(c, cd); !ok {
		t.Fatal("want reconfirm to reproduce the Referer gate")
	}
}
