package ldap

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Batch12: signature on benign control too = generic error, no mint.
func TestBatch12BenignControlKills(t *testing.T) {
	spec.SetPayloadsApproved(true)
	defer spec.SetPayloadsApproved(false)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("q") == "" {
			_, _ = w.Write([]byte("users"))
			return
		}
		_, _ = w.Write([]byte("javax.naming.NamingException: LDAP error"))
	}))
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/search", URL: srv.URL + "/search", Params: []string{"q"}},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET"}, RateLimitPerSec: 100}
	got, _ := Hunter{}.Run(core.NewClient(scope), inv, scope)
	if len(got) != 0 {
		t.Fatalf("benign-control signature must not mint, got %+v", got)
	}
}
