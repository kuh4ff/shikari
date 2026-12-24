package samesite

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

// Genuine missing-SameSite session cookie confirms with the
// benign control measured; a SameSite=Lax cookie must not.
func TestLaneCSameSiteControl(t *testing.T) {
	if !sameSiteControlOK() {
		t.Fatal("control cookies must not fire the detector")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/vuln", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "session=abc; Path=/; HttpOnly")
		w.Header().Add("Set-Cookie", "_ga=xyz; Path=/")
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/clean", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "session=abc; Path=/; SameSite=Lax; HttpOnly")
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := lcClient()
	ok, why := (Hunter{}).Reconfirm(c, core.Candidate{Title: "Session cookie without SameSite: session", URL: srv.URL + "/vuln"})
	if !ok || !strings.Contains(why, "control:") {
		t.Fatalf("genuine must confirm with control named: %v %q", ok, why)
	}
	ok, _ = (Hunter{}).Reconfirm(c, core.Candidate{Title: "Session cookie without SameSite: session", URL: srv.URL + "/clean"})
	if ok {
		t.Fatal("SameSite=Lax cookie must not confirm (FP)")
	}
}
