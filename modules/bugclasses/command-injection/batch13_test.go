package cmdinj

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

func TestBatch13StrongFirstAndGate(t *testing.T) {
	hits := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Query().Get("cmd") == spec.Marker {
			_, _ = w.Write([]byte("sh: line 1: SHIKARI-MARKER: command not found"))
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	var eps []discovery.Endpoint
	for i := 0; i < 8; i++ {
		eps = append(eps, discovery.Endpoint{Method: "GET", Path: "/item", URL: srv.URL + "/item", Params: []string{"action"}})
	}
	eps = append(eps, discovery.Endpoint{Method: "GET", Path: "/api/run", URL: srv.URL + "/api/run", Params: []string{"cmd"}})
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: eps}
	spec.SetPayloadsApproved(false)
	got, _ := Hunter{}.Run(c, inv, scope)
	if hits != 0 {
		t.Fatalf("ungated identify must send no probe, hits=%d", hits)
	}
	if len(got) == 0 || !strings.Contains(got[0].Proof, "tier=strong-name") {
		t.Fatalf("strong point buried at position 9 must mint first, got %+v", got)
	}
	spec.SetPayloadsApproved(true)
	defer spec.SetPayloadsApproved(false)
	got, _ = Hunter{}.Run(c, inv, scope)
	if len(got) == 0 || !strings.Contains(got[0].Proof, "tier=error-diff") {
		t.Fatalf("approved strong point must error-diff, got %+v", got)
	}
}
