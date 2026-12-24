package insecsrcmgmt

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
)

func TestLaneCSCMCalibrationControl(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/.git/HEAD", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ref: refs/heads/main\n"))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		_, _ = w.Write([]byte("not found"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := testClient(t)
	ok, why := (Hunter{}).Reconfirm(c, core.Candidate{URL: srv.URL + "/.git/HEAD"})
	if !ok || !strings.Contains(why, "control:") {
		t.Fatalf("genuine .git/HEAD must confirm with calibration control: %v %q", ok, why)
	}
	// Catch-all host: every path marker-shaped -> control fails.
	catch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ref: refs/heads/main\n"))
	}))
	defer catch.Close()
	ok, why = (Hunter{}).Reconfirm(c, core.Candidate{URL: catch.URL + "/.git/HEAD"})
	if ok || !strings.Contains(why, "needs-review: control failed") {
		t.Fatalf("catch-all must needs-review, not confirm: %v %q", ok, why)
	}
}
