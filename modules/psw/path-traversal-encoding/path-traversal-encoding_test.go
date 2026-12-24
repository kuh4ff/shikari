package traversalenc

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

func TestDetectTraversal(t *testing.T) {
	cases := []struct {
		name, probed, base string
		want               bool
	}{
		{"hit robots marker", "User-agent: *\nDisallow: /admin", "results", true},
		{"miss no marker", "results", "results", false},
		{"miss baseline has marker", "User-agent: *", "User-agent: *", false},
	}
	for _, tc := range cases {
		if got := detectTraversal(tc.probed, tc.base); got != tc.want {
			t.Errorf("%s: want %v, got %v", tc.name, tc.want, got)
		}
	}
}

func TestHunterRun(t *testing.T) {
	spec.SetPayloadsApproved(true)
	defer spec.SetPayloadsApproved(false)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/file", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		// Double-decode like a normalising server, then check.
		for i := 0; i < 2; i++ {
			if d, err := url.QueryUnescape(q); err == nil {
				q = d
			}
		}
		if q == "../robots.txt" {
			_, _ = w.Write([]byte("User-agent: *\nDisallow: /admin\n"))
			return
		}
		_, _ = w.Write([]byte(`{"results":[]}`))
	})
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/file", URL: srv.URL + "/api/file", Params: []string{"q"}},
		{Method: "GET", Path: "/api/status", URL: srv.URL + "/api/status", Params: []string{"q"}},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	got, _ := Hunter{}.Run(c, inv, scope)
	if len(got) == 0 {
		t.Fatalf("want >=1 candidate, got none")
	}
	for _, cd := range got {
		if cd.Module != "psw_path-traversal-encoding" || cd.Severity != "Low" {
			t.Fatalf("bad candidate: %+v", cd)
		}
		if ok, _ := (Hunter{}).Reconfirm(c, cd); !ok {
			t.Fatalf("want reconfirm to reproduce for %s", cd.URL)
		}
	}
	m := Hunter{}.Meta()
	if m.ID != "PSW02" || m.Slug != "path-traversal-encoding" {
		t.Fatalf("bad meta: %+v", m)
	}
}
