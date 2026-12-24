package tabnabbing

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
)

func TestLaneCTabnabbingControl(t *testing.T) {
	if !tabnabbingControlOK("127.0.0.1") {
		t.Fatal("protected/same-host control links must not fire")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/vuln", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<a href="https://example.com" target="_blank">x</a><a href="https://example.org" target="_blank" rel="noopener">y</a>`))
	})
	mux.HandleFunc("/clean", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<a href="https://example.com" target="_blank" rel="noopener noreferrer">x</a>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := testClient(t)
	cd := core.Candidate{URL: srv.URL + "/vuln", Proof: "link: https://example.com; target=_blank without rel=noopener/noreferrer"}
	ok, why := (Hunter{}).Reconfirm(c, cd)
	if !ok || !strings.Contains(why, "control:") {
		t.Fatalf("genuine must confirm with control named: %v %q", ok, why)
	}
	cd.URL = srv.URL + "/clean"
	if ok, _ := (Hunter{}).Reconfirm(c, cd); ok {
		t.Fatal("rel=noopener link must not confirm (FP)")
	}
}
