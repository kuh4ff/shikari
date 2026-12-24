package insecuredeser

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestFindMarkers(t *testing.T) {
	cases := []struct {
		name string
		body string
		want int
	}{
		{"java base64", `{"data":"rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA=="}`, 1},
		{"proto key is not deserialization", `{"__proto__": {"polluted": true}}`, 0},
		{"pickle reduce", `{"fn": "__reduce__"}`, 1},
		{"clean json", `{"user":"alice","id":42}`, 0},
		{"doc mention of magic", `{"note":"rO0AB is the java magic"}`, 0}, // Batch13: word mention without blob does not mint // marker present even in a note: still flagged, baseline check is the caller's job
	}
	for _, tc := range cases {
		if got := findMarkers(tc.body, http.Header{}); len(got) != tc.want {
			t.Errorf("%s: want %d, got %v", tc.name, tc.want, got)
		}
	}
	// Cookie carrying a serialized blob.
	h := http.Header{}
	h.Add("Set-Cookie", "session=rO0ABXNyABFqYXZh; Path=/")
	if got := findMarkers("{}", h); len(got) != 1 {
		t.Fatalf("want 1 marker from cookie, got %v", got)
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
	mux.HandleFunc("/api/data", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":"rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA=="}`))
	})
	mux.HandleFunc("/api/clean", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"user":"alice"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/data", URL: srv.URL + "/api/data"},
		{Method: "GET", Path: "/api/clean", URL: srv.URL + "/api/clean"},
	}}
	c := testClient(t)
	cands, _ := Hunter{}.Run(c, inv, &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}})
	if len(cands) != 1 {
		t.Fatalf("want 1 Info candidate, got %+v", cands)
	}
	if cands[0].Severity != "Info" {
		t.Fatalf("identify-mode hunter must emit Info, got %+v", cands[0])
	}
	if ok, _ := (Hunter{}).Reconfirm(c, cands[0]); ok {
		t.Fatal("identify-mode reconfirm must return false")
	}
}
