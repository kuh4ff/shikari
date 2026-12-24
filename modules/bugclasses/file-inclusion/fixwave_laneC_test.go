package fileincl

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
)

func lcClient() *core.Client {
	return core.NewClient(&core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100})
}

func TestLaneCFileInclusionControls(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/vuln", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("q"), "robots.txt") {
			_, _ = w.Write([]byte("User-agent: *\nDisallow: /admin\n"))
			return
		}
		_, _ = w.Write([]byte("search results"))
	})
	mux.HandleFunc("/embed", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("footer: User-agent: * (our robots policy)"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := lcClient()
	ok, why := (Hunter{}).Reconfirm(c, core.Candidate{URL: srv.URL + "/vuln?q=./robots.txt"})
	if !ok || !strings.Contains(why, "control:") {
		t.Fatalf("genuine inclusion must confirm with controls: %v %q", ok, why)
	}
	ok, why = (Hunter{}).Reconfirm(c, core.Candidate{URL: srv.URL + "/embed?q=./robots.txt"})
	if ok || !strings.Contains(why, "needs-review: control failed") {
		t.Fatalf("page embedding robots text must needs-review: %v %q", ok, why)
	}
}
