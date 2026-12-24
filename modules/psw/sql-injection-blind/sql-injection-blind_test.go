package blind

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

func TestDetectBlind(t *testing.T) {
	cases := []struct {
		name, t1, f, t2 string
		want            bool
	}{
		{"hit stable diff", `{"results":[1]}`, `{"results":[]}`, `{"results":[1]}`, true},
		{"miss same response", `{"results":[]}`, `{"results":[]}`, `{"results":[]}`, false},
		{"miss unstable true", `{"results":[1]}`, `{"results":[]}`, `{"results":[2]}`, false},
		{"miss empty false", `{"results":[1]}`, ``, `{"results":[1]}`, false},
		{"miss empty true", ``, `{"results":[]}`, ``, false},
	}
	for _, tc := range cases {
		if got := detectBlind(tc.t1, tc.f, tc.t2); got != tc.want {
			t.Errorf("%s: want %v, got %v", tc.name, tc.want, got)
		}
	}
}

func TestHunterRun(t *testing.T) {
	spec.SetPayloadsApproved(true)
	defer spec.SetPayloadsApproved(false)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/search", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("q") {
		case "1=1":
			_, _ = w.Write([]byte(`{"results":[1]}`))
		case "1=2":
			_, _ = w.Write([]byte(`{"results":[]}`))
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
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	cd := got[0]
	if cd.Module != "psw_sql-injection-blind" || cd.Severity != "Medium" || cd.CWE != "CWE-89" || cd.ID != "EV-PSW01-001" {
		t.Fatalf("bad candidate: %+v", cd)
	}
	if ok, _ := (Hunter{}).Reconfirm(c, cd); !ok {
		t.Fatal("want reconfirm to reproduce the blind diff")
	}
	m := Hunter{}.Meta()
	if m.ID != "PSW01" || m.Slug != "sql-injection-blind" || m.Mode != "probe" {
		t.Fatalf("bad meta: %+v", m)
	}
}
