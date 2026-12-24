package javarmi

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestFindRMI(t *testing.T) {
	cases := []struct {
		body string
		want int
	}{
		{`// connect to rmi://internal:1099/Service`, 1},
		{`import java.rmi.Remote; class X {}`, 1},
		{`UnicastRemoteObject.exportObject(obj, 0);`, 1},
		{`function add(a,b){ return a+b; }`, 0},
		{`fetch("/api/data")`, 0},
	}
	for _, tc := range cases {
		if got := findRMI(tc.body); len(got) != tc.want {
			t.Errorf("findRMI(%q) = %v, want %d", tc.body, got, tc.want)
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
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`// legacy: connect to rmi://internal:1099/Service`))
	})
	mux.HandleFunc("/clean.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`function add(a,b){ return a+b; }`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/app.js", URL: srv.URL + "/app.js"},
		{Method: "GET", Path: "/clean.js", URL: srv.URL + "/clean.js"},
	}}
	c := testClient(t)
	cands, _ := Hunter{}.Run(c, inv, &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}})
	if len(cands) != 1 {
		t.Fatalf("want 1 Info candidate, got %+v", cands)
	}
	if cands[0].Severity != "Info" {
		t.Fatalf("identify-mode hunter must emit Info, got %+v", cands[0])
	}
	if ok, _ := (Hunter{}).Reconfirm(c, cands[0]); ok {
		t.Fatal("identify-mode reconfirm must return false")
	}
}
