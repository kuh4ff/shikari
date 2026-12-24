package a01_access

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// Wave2-R: a public endpoint that returns the identical body to
// guest, session A and session B is not a cross-account leak.
// Before the fix /item?id=1 and /safe-item?id=1 (public) minted
// High a01 candidates; validate rejected them, but candidate
// noise + inflated counts remained. A genuinely private object
// (guest 401, B reads A's body) must still leak.
func TestWave2RPublicEndpointNotIDORCandidate(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/item", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("id") == "1" {
			_, _ = w.Write([]byte(`{"items":[1],"name":"widget-1"}`))
			return
		}
		_, _ = w.Write([]byte(`{"items":[]}`))
	})
	mux.HandleFunc("/api/orders/", func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Cookie"), "lab_session=") {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/1001") {
			_, _ = w.Write([]byte(`{"id":1001,"owner":"alice","marker":"PRIVATE-ALICE"}`))
			return
		}
		w.WriteHeader(404)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := core.NewClient(&core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100, AllowedMethods: []string{"GET", "HEAD", "POST"}})
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/item", URL: srv.URL + "/item?id=1", Params: []string{"id"}},
		{Method: "GET", Path: "/api/orders/1001", URL: srv.URL + "/api/orders/1001"},
	}}
	sessions := []core.Session{
		{Role: "test-a", Cookie: "lab_session=synthetic-a"},
		{Role: "test-b", Cookie: "lab_session=synthetic-b"},
	}
	cands, rep := DeepReplay(c, inv, sessions, "rule-engine: test")
	if len(cands) != 1 || !strings.Contains(cands[0].URL, "/api/orders/1001") {
		t.Fatalf("want exactly 1 candidate (private order), got %d: %+v", len(cands), cands)
	}
	if rep.Leaked != 1 {
		t.Fatalf("rep.Leaked = %d, want 1 (public /item must not leak)", rep.Leaked)
	}
	for _, er := range rep.Endpoints {
		if strings.Contains(er.URL, "/item") {
			if er.Leaked {
				t.Fatalf("public /item marked leaked: %+v", er)
			}
			found := false
			for _, pr := range er.Pairs {
				if pr.Control == "public-endpoint" {
					found = true
				}
			}
			if !found {
				t.Fatalf("public /item pairs carry no public-endpoint control: %+v", er.Pairs)
			}
		}
	}
}
