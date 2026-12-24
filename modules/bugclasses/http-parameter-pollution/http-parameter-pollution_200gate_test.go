package hpp

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// bc20GateServer is the gap-3 fixture for the BC20 hunter
// (fix-all 2026-12-03 gap 3 follow-up): /blocked answers every
// request 403 with a body that differs per request (a
// Cloudflare-style block page — exactly what r8 confirmed 2
// BC20 Low on), while /live is a genuine 200 join. The old
// hunter fires on the 403 diff; the 200-gate must not let it
// become a candidate.
func bc20GateServer() *httptest.Server {
	var n int64
	mux := http.NewServeMux()
	mux.HandleFunc("/blocked", func(w http.ResponseWriter, r *http.Request) {
		i := atomic.AddInt64(&n, 1)
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprintf(w, "<html><h1>blocked %d</h1><p>request %s</p></html>", i, r.URL.RawQuery)
	})
	mux.HandleFunc("/live", func(w http.ResponseWriter, r *http.Request) {
		qs := r.URL.Query()["q"]
		if len(qs) == 2 {
			fmt.Fprintf(w, `{"results":["q=%s","q=%s"]}`, qs[0], qs[1])
			return
		}
		fmt.Fprint(w, `{"results":[]}`)
	})
	return httptest.NewServer(mux)
}

func bc20GateScope() *core.Scope {
	return &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		RateLimitPerSec: 100, AllowedMethods: []string{"GET", "HEAD", "POST", "PUT", "PATCH"},
	}
}

func bc20GateInventory(srv *httptest.Server) discovery.Inventory {
	inv := discovery.Inventory{Target: "127.0.0.1"}
	for _, path := range []string{"/blocked", "/live"} {
		inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{
			Subdomain: "127.0.0.1", Method: "GET", Path: path,
			URL: srv.URL + path, Params: []string{"q"},
		})
	}
	return inv
}

// TestBC20RunNon200NoCandidate: the 403 endpoint must yield zero
// candidates (and a "not live 200" skip) while the genuine 200
// join still yields one.
func TestBC20RunNon200NoCandidate(t *testing.T) {
	srv := bc20GateServer()
	defer srv.Close()
	scope := bc20GateScope()
	c := core.NewClient(scope)
	cands, skips := Hunter{}.Run(c, bc20GateInventory(srv), scope)
	if len(cands) != 1 {
		t.Fatalf("want exactly 1 candidate (the 200 join), got %d: %+v", len(cands), cands)
	}
	if !strings.Contains(cands[0].URL, "/live") {
		t.Fatalf("the one candidate must be /live, got %s", cands[0].URL)
	}
	joined := strings.Join(skips, " ")
	if !strings.Contains(joined, "not live 200") {
		t.Fatalf("want a 'not live 200' skip for the 403 endpoint, got %v", skips)
	}
}

// TestBC20ReconfirmNon200Rejects: a candidate built on 403 pages
// must NOT re-confirm.
func TestBC20ReconfirmNon200Rejects(t *testing.T) {
	srv := bc20GateServer()
	defer srv.Close()
	c := core.NewClient(bc20GateScope())
	cd := core.Candidate{
		ID: "EV-BC20-001", Module: "bc_http-parameter-pollution",
		URL: srv.URL + "/blocked?q=1&q=2",
	}
	if ok, reason := (Hunter{}).Reconfirm(c, cd); ok {
		t.Fatalf("want Reconfirm to reject a 403 candidate, got ok (%s)", reason)
	} else if !strings.Contains(reason, "non-200") {
		t.Fatalf("want a non-200 reason, got %q", reason)
	}
}

// TestBC20ReconfirmLiveReproduces: a candidate built on 200 pages
// with a real join must still re-confirm.
func TestBC20ReconfirmLiveReproduces(t *testing.T) {
	srv := bc20GateServer()
	defer srv.Close()
	c := core.NewClient(bc20GateScope())
	cd := core.Candidate{
		ID: "EV-BC20-001", Module: "bc_http-parameter-pollution",
		URL: srv.URL + "/live?q=1&q=2",
	}
	if ok, reason := (Hunter{}).Reconfirm(c, cd); !ok {
		t.Fatalf("want Reconfirm to accept a 200 join candidate, got reject (%s)", reason)
	}
}
