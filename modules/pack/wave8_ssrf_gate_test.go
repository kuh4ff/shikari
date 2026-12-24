package pack

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/gate"
	"shikari/discovery"
)

// Wave8 P0: --payloads --approve payloads (approved=true + gate
// Approve=payloads) reaches deep SSRF probes non-interactively
// and finds the planted fetch; without the approval the gate
// denies and zero probes are sent.
func TestWave8SSRFDeepApprovePayloadsNonInteractive(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/fetch", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("url"), "example.com") {
			_, _ = w.Write([]byte("Example Domain"))
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: srv.URL + "/fetch?url=x", Params: []string{"url"}},
	}}
	c := core.NewClient(gateTestScope())

	// Approved: non-interactive gate with Approve=payloads.
	gOK := gate.New(gate.Options{RunID: "w8", NonInteractive: true, Approve: "payloads"})
	cands, stats, skips := RunSSRFDeepOpts(c, inv, gateTestScope(), true, core.RunOptions{Gate: gOK})
	if stats.Probes == 0 {
		t.Fatalf("approved run sent 0 probes, skips=%v", skips)
	}
	if len(cands) != 1 || cands[0].Module != "h07_ssrf" {
		t.Fatalf("approved run candidates = %+v, want 1 h07_ssrf", cands)
	}

	// Not approved: same non-interactive gate, no approve value.
	gNo := gate.New(gate.Options{RunID: "w8", NonInteractive: true})
	cands2, stats2, skips2 := RunSSRFDeepOpts(c, inv, gateTestScope(), false, core.RunOptions{Gate: gNo})
	if stats2.Probes != 0 || len(cands2) != 0 {
		t.Fatalf("unapproved run probes=%d cands=%d, want 0/0", stats2.Probes, len(cands2))
	}
	found := false
	for _, sk := range skips2 {
		if strings.Contains(sk, GateDeniedReason) {
			found = true
		}
	}
	if !found {
		t.Fatalf("unapproved run skips = %v, want gate-denied reason", skips2)
	}
}
