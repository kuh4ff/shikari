package sstivariants

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestDetectSSTI(t *testing.T) {
	cases := []struct {
		name, probed, base, probe string
		want                      bool
	}{
		{"hit evaluated", `{"rendered":"49"}`, `{"results":[]}`, "${7*7}", true},
		{"miss literal reflected", `{"echo":"${7*7}"}`, `{"results":[]}`, "${7*7}", false},
		{"miss no 49", `{"results":[]}`, `{"results":[]}`, "${7*7}", false},
		{"miss baseline has 49", `{"rendered":"49"}`, `{"price":49}`, "${7*7}", false},
	}
	for _, tc := range cases {
		if got := detectSSTI(tc.probed, tc.base, tc.probe); got != tc.want {
			t.Errorf("%s: want %v, got %v", tc.name, tc.want, got)
		}
	}
}

func TestHunterRun(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/search", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("q") {
		case "${7*7}", "#{7*7}", "<%= 7*7 %>":
			_, _ = w.Write([]byte(`{"rendered":"49"}`))
		default:
			_, _ = w.Write([]byte(`{"results":[]}`))
		}
	})
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/search", URL: srv.URL + "/api/search", Params: []string{"q"}},
		{Method: "GET", Path: "/api/status", URL: srv.URL + "/api/status", Params: []string{"q"}},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	got, _ := Hunter{}.Run(c, inv, scope)
	if len(got) != 3 {
		t.Fatalf("want 3 candidates (one per variant), got %d: %+v", len(got), got)
	}
	for _, cd := range got {
		if cd.Module != "psw_ssti-variants" || cd.Severity != "Medium" {
			t.Fatalf("bad candidate: %+v", cd)
		}
		if ok, _ := (Hunter{}).Reconfirm(c, cd); !ok {
			t.Fatalf("want reconfirm to reproduce for %s", cd.URL)
		}
	}
}
