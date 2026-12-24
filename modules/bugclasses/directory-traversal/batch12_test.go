package traversal

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Batch12: payload gate denied must send nothing.
func TestBatch12GateDeniedSendsNothing(t *testing.T) {
	spec.SetPayloadsApproved(false)
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/search", URL: srv.URL + "/search", Params: []string{"q", "file", "xsl", "name"}},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET"}, RateLimitPerSec: 100}
	got, skips := Hunter{}.Run(core.NewClient(scope), inv, scope)
	if len(got) != 0 || hits != 0 || len(skips) == 0 {
		t.Fatalf("gate denied must send nothing: got=%v hits=%d skips=%v", got, hits, skips)
	}
}
