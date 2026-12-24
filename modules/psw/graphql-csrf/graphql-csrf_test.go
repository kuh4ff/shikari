package graphqlcsrf

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestDetectGraphQLGET(t *testing.T) {
	if !detectGraphQLGET(200, `{"data":{"__typename":"Query"}}`) {
		t.Error("want hit for 200 + data")
	}
	if detectGraphQLGET(200, `{"errors":[{"message":"no"}]}`) {
		t.Error("want miss for 200 without data")
	}
	if detectGraphQLGET(400, `{"data":{}}`) {
		t.Error("want miss for non-200")
	}
}

func TestHunterRun(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/graphql", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("query") == "{__typename}" {
			_, _ = w.Write([]byte(`{"data":{"__typename":"Query"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"errors":[{"message":"bad query"}]}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/graphql", URL: srv.URL + "/graphql", Protocol: "graphql"},
		{Method: "GET", Path: "/api/status", URL: srv.URL + "/api/status"},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	got, _ := Hunter{}.Run(c, inv, scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	cd := got[0]
	if cd.Module != "psw_graphql-csrf" || cd.Severity != "Info" || cd.ID != "EV-PSW13-001" {
		t.Fatalf("bad candidate: %+v", cd)
	}
}
