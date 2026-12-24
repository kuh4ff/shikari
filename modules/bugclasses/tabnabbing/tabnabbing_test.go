package tabnabbing

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func testClient(t *testing.T) *core.Client {
	t.Helper()
	s := &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100,
	}
	return core.NewClient(s)
}

func TestFindUnprotectedLinks(t *testing.T) {
	cases := []struct {
		name string
		html string
		want int
	}{
		{"unprotected external blank", `<a href="https://evil.example/x" target="_blank">x</a>`, 1},
		{"noopener protected", `<a href="https://evil.example/x" target="_blank" rel="noopener">x</a>`, 0},
		{"noreferrer protected", `<a href="https://evil.example/x" target="_blank" rel="noreferrer">x</a>`, 0},
		{"same-tab link is a miss", `<a href="https://evil.example/x">x</a>`, 0},
		{"relative link is a miss", `<a href="/local" target="_blank">x</a>`, 0},
		{"window.open blank without noopener", `window.open("https://evil.example/x", "_blank");`, 1},
		{"window.open with noopener", `window.open("https://evil.example/x", "_blank", "noopener");`, 0},
		// Baseline-contains-signal: target=_blank is present but the
		// link is protected — presence of the attribute alone is not
		// a finding.
		{"blank + noopener noreferrer both", `<a href="https://evil.example/x" target="_blank" rel="noopener noreferrer">x</a>`, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := findUnprotectedLinks(tc.html); len(got) != tc.want {
				t.Fatalf("got %d links (%v), want %d", len(got), got, tc.want)
			}
		})
	}
}

func TestRun(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<a href="https://evil.example/x" target="_blank">x</a>`))
	})
	mux.HandleFunc("/clean", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<a href="https://evil.example/x" target="_blank" rel="noopener">x</a>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	inv := discovery.Inventory{
		Target: "127.0.0.1",
		Endpoints: []discovery.Endpoint{
			{Method: "GET", Path: "/", URL: srv.URL + "/"},
			{Method: "GET", Path: "/clean", URL: srv.URL + "/clean"},
		},
	}
	c := testClient(t)
	got, _ := Hunter{}.Run(c, inv, c.Scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	if got[0].ID != "EV-BC38-001" || got[0].Module != "bc_tabnabbing" {
		t.Fatalf("bad candidate identity: %+v", got[0])
	}
	if got[0].Severity != "Low" || got[0].URL != srv.URL+"/" {
		t.Fatalf("clean page flagged or wrong URL: %+v", got[0])
	}
	ok, why := (Hunter{}).Reconfirm(c, got[0])
	if !ok {
		t.Fatalf("want reconfirm true, got false (%s)", why)
	}
}
