package infodisclosure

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

func TestLaneCInfoDisclosureBaselines(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/debug", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("Traceback (most recent call last): File app.py line 1"))
	})
	mux.HandleFunc("/weak", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("see the stack trace docs page"))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		_, _ = w.Write([]byte("home"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := lcClient()
	ok, why := (Hunter{}).Reconfirm(c, core.Candidate{URL: srv.URL + "/api/debug"})
	if !ok || !strings.Contains(why, "control:") {
		t.Fatalf("strong sig with clean baselines must confirm: %v %q", ok, why)
	}
	ok, why = (Hunter{}).Reconfirm(c, core.Candidate{URL: srv.URL + "/weak"})
	if ok || !strings.Contains(why, "needs-review: weak") {
		t.Fatalf("weak phrase alone must needs-review: %v %q", ok, why)
	}
	// Site-wide error shell: calibration also carries the sig.
	catch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("Traceback (most recent call last): File app.py"))
	}))
	defer catch.Close()
	ok, why = (Hunter{}).Reconfirm(c, core.Candidate{URL: catch.URL + "/api/debug"})
	if ok || !strings.Contains(why, "needs-review: control failed") {
		t.Fatalf("catch-all error shell must needs-review: %v %q", ok, why)
	}
}
