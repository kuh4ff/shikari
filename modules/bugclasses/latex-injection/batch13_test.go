package latex

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

func TestBatch13GateAndDynamicPage(t *testing.T) {
	hits := 0
	mux := http.NewServeMux()
	// Dynamic page: always shows 17/29 (a ratio widget), renders nothing.
	mux.HandleFunc("/latex", func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte("ratio 17/29 today"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/context", URL: srv.URL + "/latex", Params: []string{"q"}},
		{Method: "GET", Path: "/latex", URL: srv.URL + "/latex", Params: []string{"tex"}},
	}}
	spec.SetPayloadsApproved(false)
	if got, _ := (Hunter{}).Run(c, inv, scope); len(got) != 0 || hits != 0 {
		t.Fatalf("gate-denied must send nothing, got %v hits=%d", got, hits)
	}
	spec.SetPayloadsApproved(true)
	defer spec.SetPayloadsApproved(false)
	got, skips := Hunter{}.Run(c, inv, scope)
	if len(got) != 0 {
		t.Fatalf("dynamic page with token in baseline must not mint, got %+v", got)
	}
	if !strings.Contains(strings.Join(skips, " "), "no LaTeX rendering") {
		t.Fatalf("want honest no-signal skip, got %v", skips)
	}
	if isLaTeXEndpoint(discovery.Endpoint{Path: "/render", Params: []string{"q"}}) {
		t.Fatal("bare /render?q must not count as LaTeX endpoint")
	}
}
