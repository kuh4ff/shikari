package gwt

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

func TestContainsGWT(t *testing.T) {
	cases := []struct {
		name  string
		chunk string
		want  bool
	}{
		{"nocache.js reference", `loadScript("app.nocache.js");`, true},
		{"gwt.rpc endpoint", `fetch("/app/gwt.rpc", {method:"POST"});`, true},
		{"gwt bootstrap marker", `var __gwt = {};`, true},
		{"plain JS is a miss", `fetch("/api/data"); console.log("hi");`, false},
		// Baseline-contains-signal: the letters "gwt" inside an
		// unrelated word are not a GWT reference.
		{"gwt substring in unrelated word", `// weightlifting tracker`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := containsGWT(tc.chunk); got != tc.want {
				t.Fatalf("containsGWT(%q) = %v, want %v", tc.chunk, got, tc.want)
			}
		})
	}
}

func TestRun(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`loadScript("myapp.nocache.js"); fetch("/myapp/gwt.rpc");`))
	})
	mux.HandleFunc("/clean.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`fetch("/api/data");`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	inv := discovery.Inventory{
		Target: "127.0.0.1",
		Endpoints: []discovery.Endpoint{
			{Method: "GET", Path: "/app.js", URL: srv.URL + "/app.js"},
			{Method: "GET", Path: "/clean.js", URL: srv.URL + "/clean.js"},
		},
	}
	c := testClient(t)
	got, _ := Hunter{}.Run(c, inv, c.Scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	if got[0].ID != "EV-BC19-001" || got[0].Module != "bc_google-web-toolkit" {
		t.Fatalf("bad candidate identity: %+v", got[0])
	}
	if got[0].Severity != "Info" || got[0].URL != srv.URL+"/app.js" {
		t.Fatalf("clean chunk flagged or wrong severity: %+v", got[0])
	}
	ok, why := (Hunter{}).Reconfirm(c, got[0])
	if ok || why != "identification only — no re-probe" {
		t.Fatalf("want identify-only reconfirm (false, ...), got (%v, %q)", ok, why)
	}
}
