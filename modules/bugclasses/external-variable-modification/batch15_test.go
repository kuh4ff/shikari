package externalvarmod

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

func TestBatch15StaticComparisonNotWrite(t *testing.T) {
	if got := staticVarWrites(`if (window.debug == location.search) {}`); len(got) != 0 {
		t.Fatalf("comparison must not fire: %v", got)
	}
}

func TestBatch15LiveArmGated(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte(`<script>window.debug="` + spec.Marker + `";</script>`))
	}))
	defer srv.Close()
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/page", URL: srv.URL + "/page"},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET"}, RateLimitPerSec: 100}
	spec.SetPayloadsApproved(false)
	cands, skips := Hunter{}.Run(core.NewClient(scope), inv, scope)
	if len(cands) != 0 || hits != 0 {
		t.Fatalf("ungated live probe sent: cands=%v hits=%d", cands, hits)
	}
	if !strings.Contains(strings.Join(skips, " "), "payload-gated") {
		t.Fatalf("gate skip must be named: %v", skips)
	}
}
