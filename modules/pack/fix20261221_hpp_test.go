package pack

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// fix20261221: framework searchParams echo - ANY duplicated param
// (including nonsense) joins. Candidate must be Info with
// control=nonsense-echo and a per-row hash, never Low/confirmed.
func TestFixHPPEchoControl(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		var parts []string
		for k, vs := range r.URL.Query() {
			for _, v := range vs {
				parts = append(parts, fmt.Sprintf("%q:%q", k, v))
			}
		}
		fmt.Fprintf(w, "<html>props {%s} seeded</html>", strings.Join(parts, ","))
	}))
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100, AllowedMethods: []string{"GET", "HEAD", "POST"}}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/", URL: srv.URL + "/", Params: []string{"state"}},
	}}
	cands, _, _ := RunHPPDeep(c, inv, scope, true)
	if len(cands) != 1 {
		t.Fatalf("want 1 echo candidate, got %d %+v", len(cands), cands)
	}
	cd := cands[0]
	if cd.Severity != "Info" {
		t.Fatalf("echo candidate severity=%s want Info", cd.Severity)
	}
	if !strings.Contains(cd.Proof, "control=nonsense-echo") || !strings.Contains(cd.Proof, "row-sha256:") {
		t.Fatalf("proof missing control/row hash: %s", cd.Proof)
	}
	ok, reason := ReconfirmHPP(c, cd)
	if !ok || !strings.Contains(reason, "nonsense-param also diffs") {
		t.Fatalf("reconfirm echo: ok=%v reason=%s", ok, reason)
	}
}
