package pack

import (
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// H16 duplicate-ID regression (2026-12-03, defect (e)): the xss-deep
// runner shared the EV-H16-* prefix with the H16 taint hunter
// (RunH16, module h16_clientside), which mints the same IDs from its
// own counter — r8 had EV-H16-001..005 under both modules. The deep
// runner now mints EV-H16D-* (same split the WS runner already does
// with WS-H16). Routing is by Module, never by ID prefix, so this
// test also pins that a renamed DOM candidate still re-confirms.
func TestRunXSSDeepH16DIDs(t *testing.T) {
	srv := vulnServer()
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/reflect", URL: srv.URL + "/reflect", Params: []string{"q"}},
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/xss-dom", URL: srv.URL + "/xss-dom"},
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/xss-dom.js", URL: srv.URL + "/xss-dom.js"},
	}}
	cands, _, _ := RunXSSDeep(c, inv, scope, true, "")
	seen := map[string]bool{}
	var domCd core.Candidate
	domN := 0
	for _, cd := range cands {
		if cd.Module != "h16_payload" {
			continue
		}
		if !strings.HasPrefix(cd.ID, "EV-H16D-") {
			t.Errorf("want h16_payload ID with EV-H16D- prefix, got %q (%+v)", cd.ID, cd)
		}
		if seen[cd.ID] {
			t.Errorf("duplicate h16_payload ID %q", cd.ID)
		}
		seen[cd.ID] = true
		if strings.Contains(cd.Proof, "scenario=dom") {
			domCd = cd
			domN++
		}
	}
	if len(seen) == 0 {
		t.Fatalf("want at least one h16_payload candidate, got %+v", cands)
	}
	if domN != 1 {
		t.Fatalf("want exactly 1 h16_payload DOM candidate, got %d: %+v", domN, cands)
	}
	// The rename must not break validate's DOM replay: routing is
	// by Module ("h16_payload"), never by ID prefix.
	// Xss lane: DOM reconfirm is needs-review (static trace is
	// one signal), routing by Module still reaches it.
	if ok, reason := ReconfirmXSSDeep(c, domCd); ok || !strings.Contains(reason, "needs-review:") {
		t.Fatalf("want renamed DOM candidate needs-review, got ok=%v %s: %+v", ok, reason, domCd)
	}
}
