package apidocs

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestDetectDoc(t *testing.T) {
	cases := []struct {
		name, body string
		want       bool
	}{
		{"hit openapi", `{"openapi":"3.0.0","paths":{"/api/search":{}}}`, true},
		{"hit swagger", `{"swagger":"2.0","paths":{}}`, true},
		{"miss no paths", `{"openapi":"3.0.0","info":{}}`, false},
		{"miss plain json", `{"status":"ok"}`, false},
	}
	for _, tc := range cases {
		if got := detectDoc(tc.body); got != tc.want {
			t.Errorf("%s: want %v, got %v", tc.name, tc.want, got)
		}
	}
}

func TestHiddenPaths(t *testing.T) {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{{Path: "/api/search"}}}
	hidden := hiddenPaths(`{"openapi":"3.0.0","paths":{"/api/search": {}, "/api/hidden-widget": {}}}`, inv)
	if len(hidden) != 1 || hidden[0] != "/api/hidden-widget" {
		t.Fatalf("want [/api/hidden-widget], got %v", hidden)
	}
	if len(hiddenPaths(`{"openapi":"3.0.0","paths":{"/api/search": {}}}`, inv)) != 0 {
		t.Fatal("want no hidden paths when all are inventoried")
	}
}

func TestHunterRun(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"openapi":"3.0.0","paths":{"/api/search": {}, "/api/hidden-widget": {}}}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/search", URL: srv.URL + "/api/search"},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	got, _ := Hunter{}.Run(c, inv, scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	cd := got[0]
	if cd.Module != "psw_api-testing-docs" || cd.Severity != "Info" || cd.ID != "EV-PSW06-001" {
		t.Fatalf("bad candidate: %+v", cd)
	}
	if !strings.Contains(cd.Proof, "/api/hidden-widget") {
		t.Fatalf("want hidden path in proof, got %q", cd.Proof)
	}
}
