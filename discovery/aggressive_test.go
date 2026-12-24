// Aggressive-mode discovery tests (cred-lane Batch 6, DESIGN.md
// §4.1): aggressive mode removes the 20-page deep-crawl cap —
// crawl depth is unbounded within scope — while a normal run
// keeps it. The Scope Guard still applies to every fetch.
package discovery

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"shikari/core"
)

func TestRunDeepPagesOptsUnbounded(t *testing.T) {
	var fetched int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&fetched, 1)
		// Every page links to the next one and carries a form,
		// so a fetch adds inventory rows.
		fmt.Fprintf(w, `<html><body><a href="/p%02d">next</a><form method="get" action="/search"><input name="q"></form></body></html>`, 1)
	}))
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	bus := core.NewBus()
	build := func() Inventory {
		inv := Inventory{Target: "127.0.0.1"}
		for i := 0; i < 25; i++ {
			inv.Endpoints = append(inv.Endpoints, Endpoint{
				Subdomain: "127.0.0.1", Method: "GET",
				Path: fmt.Sprintf("/p%02d", i), URL: fmt.Sprintf("%s/p%02d", srv.URL, i),
			})
		}
		return inv
	}
	inv := build()
	RunDeepPages(c, scope, bus, &inv)
	if got := atomic.LoadInt64(&fetched); got != 20 {
		t.Fatalf("normal RunDeepPages fetched %d pages, want 20 (cap)", got)
	}
	atomic.StoreInt64(&fetched, 0)
	inv2 := build()
	RunDeepPagesOpts(c, scope, bus, &inv2, core.RunOptions{Aggressive: true})
	if got := atomic.LoadInt64(&fetched); got != 25 {
		t.Fatalf("aggressive RunDeepPagesOpts fetched %d pages, want 25 (unbounded)", got)
	}
}
