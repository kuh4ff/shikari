package pack

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"shikari/core"
	"shikari/discovery"
)

// Deepwave: lane C bound only the client ctx for the 10
// non-sqli deep runners; their loops kept iterating after
// watchdog cancel. Pre-cancelled => 0 hits, named degraded
// skip, prompt return, for every runner shape.
func TestDeepwaveDeepRunnersPreCancelled(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 5}
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/search", URL: srv.URL + "/search",
			Params: []string{"q", "url", "id", "name"}},
	}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	opts := core.RunOptions{Ctx: ctx}
	c := core.NewClient(scope)
	runners := map[string]func() []string{
		"crlf-deep":          func() []string { _, _, s := RunCRLFDeepOpts(c, inv, scope, true, opts); return s },
		"hpp-deep":           func() []string { _, _, s := RunHPPDeepOpts(c, inv, scope, true, opts); return s },
		"ldap-deep":          func() []string { _, _, s := RunLDAPDeepOpts(c, inv, scope, true, opts); return s },
		"nosql-deep":         func() []string { _, _, s := RunNoSQLDeepOpts(c, inv, scope, true, opts); return s },
		"open-redirect-deep": func() []string { _, _, s := RunOpenRedirectDeepOpts(c, inv, scope, true, opts); return s },
		"ssi-deep":           func() []string { _, _, s := RunSSIDeepOpts(c, inv, scope, true, opts); return s },
		"ssrf-deep":          func() []string { _, _, s := RunSSRFDeepOpts(c, inv, scope, true, opts); return s },
		"ssti-deep":          func() []string { _, _, s := RunSSTIDeepOpts(c, inv, scope, true, opts); return s },
		"xpath-deep":         func() []string { _, _, s := RunXPathDeepOpts(c, inv, scope, true, opts); return s },
		"xss-deep":           func() []string { _, _, s := RunXSSDeepOpts(c, inv, scope, true, "", opts); return s },
	}
	for name, run := range runners {
		start := time.Now()
		skips := run()
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("%s pre-cancelled took %v", name, elapsed)
		}
		joined := strings.Join(skips, " | ")
		if !strings.Contains(joined, "cancelled by watchdog") {
			t.Fatalf("%s: want named degraded cancel skip, got %v", name, skips)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("pre-cancelled runners sent %d requests, want 0", hits.Load())
	}
}
