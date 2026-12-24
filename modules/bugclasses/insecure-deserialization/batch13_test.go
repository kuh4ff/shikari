package insecuredeser

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestBatch13MarkersAndStarvation(t *testing.T) {
	if got := findMarkers(`{"__proto__":{},"note":"rO0AB is the java magic","x":"java.io.Serializable"}`, http.Header{}); len(got) != 0 {
		t.Fatalf("weak mentions must not mint, got %v", got)
	}
	if got := findMarkers(`O:4:"User":2:{s:2:"id";i:1;}`, http.Header{}); len(got) != 1 {
		t.Fatalf("generalised PHP shape must hit, got %v", got)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/data", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":"rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA=="}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	var eps []discovery.Endpoint
	for i := 0; i < 6; i++ {
		eps = append(eps, discovery.Endpoint{Method: "GET", Path: "/chunk.js", URL: srv.URL + "/chunk.js", Kind: "static"})
	}
	eps = append(eps, discovery.Endpoint{Method: "GET", Path: "/api/data", URL: srv.URL + "/api/data", Kind: "api"})
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	got, skips := Hunter{}.Run(core.NewClient(scope), discovery.Inventory{Target: "127.0.0.1", Endpoints: eps}, scope)
	if len(got) != 1 || !strings.Contains(got[0].Proof, "tier=body") {
		t.Fatalf("static rows must not starve the api row, got %+v skips=%v", got, skips)
	}
}
