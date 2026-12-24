package discovery_test

import (
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/twin"
)

// TestDiscoverTwinCustomPort is the plan/90 acceptance test: the
// real twin on a random port is discovered without a seeded
// inventory when the base names the port.
//
// It lives in the EXTERNAL test package (discovery_test) because
// the twin package imports discovery (twin/setup.go) - an
// internal discovery test importing twin would be an import
// cycle.
func TestDiscoverTwinCustomPort(t *testing.T) {
	srv := httptest.NewServer(twin.New(twin.DefaultPort).Handler())
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100, Bases: []string{srv.URL}}
	c := core.NewClient(scope)
	inv, err := discovery.RunEndpoints(c, scope, core.NewBus(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Endpoints) == 0 {
		t.Fatal("want >=1 endpoint from the twin on its own port, got 0")
	}
	for _, ep := range inv.Endpoints {
		if !strings.HasPrefix(ep.URL, srv.URL) {
			t.Fatalf("endpoint %q does not carry the custom-port base %q (443 leakage?)", ep.URL, srv.URL)
		}
	}
}
