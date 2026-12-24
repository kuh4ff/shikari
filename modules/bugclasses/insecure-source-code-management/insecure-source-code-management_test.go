package insecsrcmgmt

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestMarkerFor(t *testing.T) {
	cases := []struct {
		path string
		body string
		want bool
	}{
		{"/.git/HEAD", "ref: refs/heads/main\n", true},
		{"/.git/HEAD", "<html>not found</html>", false},
		{"/.git/config", "[core]\n\trepositoryformatversion = 0\n", true},
		{"/.svn/entries", "12\ndir\n", true},
		{"/.env", "DB_HOST=localhost\nAPI_KEY=x\n", true},
		{"/.env", "<html>hello</html>", false},
		{"/app.js.bak", "function old(){}", true},
		{"/app.js.bak", "", false},
	}
	for _, tc := range cases {
		if got := markerFor(tc.path, tc.body); got != tc.want {
			t.Errorf("markerFor(%q, %q) = %v, want %v", tc.path, tc.body, got, tc.want)
		}
	}
}

func testClient(t *testing.T) *core.Client {
	t.Helper()
	s := &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100,
	}
	return core.NewClient(s)
}

func TestRun(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/.git/HEAD", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ref: refs/heads/main\n"))
	})
	mux.HandleFunc("/.env", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("function add(a,b){return a+b;}"))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>home</html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/app.js", URL: srv.URL + "/app.js"},
		{Method: "GET", Path: "/", URL: srv.URL + "/"},
	}}
	c := testClient(t)
	cands, _ := Hunter{}.Run(c, inv, &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}})
	if len(cands) != 1 {
		t.Fatalf("want 1 candidate (/.git/HEAD), got %+v", cands)
	}
	// Remaining-B tiered severity: .git/HEAD is High (repo
	// reconstruction surface), not flat Medium.
	if cands[0].Severity != "High" {
		t.Fatalf("want High severity, got %+v", cands[0])
	}
	ok, _ := (Hunter{}).Reconfirm(c, cands[0])
	if !ok {
		t.Fatal("want reconfirm to reproduce")
	}
}
