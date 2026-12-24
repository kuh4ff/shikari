package referer

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestBatch12LoginShellAndSegment(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/panel", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Referer") == "" {
			w.WriteHeader(403)
			_, _ = w.Write([]byte("forbidden"))
			return
		}
		_, _ = w.Write([]byte(`<form><input type="password"></form>`))
	})
	mux.HandleFunc("/managerial-blog", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Referer") == "" {
			w.WriteHeader(403)
			return
		}
		_, _ = w.Write([]byte("blog"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/admin/panel", URL: srv.URL + "/admin/panel"},
		{Method: "GET", Path: "/managerial-blog", URL: srv.URL + "/managerial-blog"},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET"}, RateLimitPerSec: 100}
	got, _ := Hunter{}.Run(core.NewClient(scope), inv, scope)
	if len(got) != 0 {
		t.Fatalf("login shell / substring path must not mint, got %+v", got)
	}
}
