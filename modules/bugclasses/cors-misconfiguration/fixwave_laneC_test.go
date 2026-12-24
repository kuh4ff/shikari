package cors

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
)

// Arbitrary-origin reflection confirms; single-origin allowlist
// and static ACAO header must not.
func TestLaneCCORSControls(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/vuln", func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); o != "" {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/allowlist", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") == evilOrigin {
			w.Header().Set("Access-Control-Allow-Origin", evilOrigin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/static", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", evilOrigin)
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := testClient(t)
	ok, why := (Hunter{}).Reconfirm(c, core.Candidate{URL: srv.URL + "/vuln"})
	if !ok || !strings.Contains(why, "control:") {
		t.Fatalf("arbitrary reflection must confirm with control: %v %q", ok, why)
	}
	if ok, why := (Hunter{}).Reconfirm(c, core.Candidate{URL: srv.URL + "/allowlist"}); ok || !strings.Contains(why, "needs-review: control failed") {
		t.Fatalf("single-origin allowlist must needs-review: %v %q", ok, why)
	}
	// /static reflects nothing: second origin gets ACAO=evil,
	// which detectCORS rejects for controlOrigin -> control fail.
	if ok, _ := (Hunter{}).Reconfirm(c, core.Candidate{URL: srv.URL + "/static"}); ok {
		t.Fatal("static ACAO header must not confirm (FP)")
	}
}
