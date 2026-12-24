package dos

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestHasRateLimitHeaders(t *testing.T) {
	cases := []struct {
		name    string
		headers map[string]string
		want    bool
	}{
		{"x-ratelimit-limit", map[string]string{"X-RateLimit-Limit": "100"}, true},
		{"ratelimit", map[string]string{"RateLimit": "limit=100"}, true},
		{"retry-after", map[string]string{"Retry-After": "60"}, true},
		{"none", map[string]string{"Content-Type": "text/html"}, false},
		{"empty", map[string]string{}, false},
	}
	for _, tc := range cases {
		h := http.Header{}
		for k, v := range tc.headers {
			h.Set(k, v)
		}
		if got := hasRateLimitHeaders(h); got != tc.want {
			t.Errorf("%s: want %v, got %v", tc.name, tc.want, got)
		}
	}
}

func testClient(t *testing.T) *core.Client {
	t.Helper()
	s := &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100,
	}
	return core.NewClient(s)
}

func TestRun(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/noreply", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello"))
	})
	mux.HandleFunc("/limited", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-RateLimit-Limit", "100")
		_, _ = w.Write([]byte("hello"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Hit: endpoint without rate-limit headers -> Info note.
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/noreply", URL: srv.URL + "/noreply"},
	}}
	cands, _ := Hunter{}.Run(testClient(t), inv, &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}})
	if len(cands) != 1 {
		t.Fatalf("want 1 Info candidate, got %+v", cands)
	}
	if cands[0].Severity != "Info" {
		t.Fatalf("identify-mode hunter must emit Info, got %+v", cands[0])
	}
	if ok, _ := (Hunter{}).Reconfirm(testClient(t), cands[0]); ok {
		t.Fatal("identify-mode reconfirm must return false")
	}

	// Clean: rate-limit headers present -> no candidate.
	inv2 := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/limited", URL: srv.URL + "/limited"},
	}}
	cands2, _ := Hunter{}.Run(testClient(t), inv2, &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}})
	if len(cands2) != 0 {
		t.Fatalf("want 0 candidates when headers present, got %+v", cands2)
	}
}
