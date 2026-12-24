package ssi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

func TestDetectSSI(t *testing.T) {
	cases := []struct {
		name, probe, base string
		want              bool
	}{
		{"hit evaluated weekday", "Saturday, 22 November 2026", "welcome page", true},
		{"hit evaluated iso date", "today is 2026-11-22", "welcome page", true},
		{"miss verbatim reflection", `you said: <!--#echo var="DATE_LOCAL" -->`, "welcome page", false},
		{"miss no date", "hello world", "welcome page", false},
		{"baseline already shows date", "Saturday, 22 November 2026", "today is Saturday", false},
		{"empty bodies", "", "", false},
	}
	for _, tc := range cases {
		if got := detectSSI(tc.probe, tc.base); got != tc.want {
			t.Errorf("%s: want %v, got %v", tc.name, tc.want, got)
		}
	}
}

func TestHunterRun(t *testing.T) {
	spec.SetPayloadsApproved(true)
	defer spec.SetPayloadsApproved(false)
	mux := http.NewServeMux()
	mux.HandleFunc("/page", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("name"), "#echo") {
			_, _ = w.Write([]byte("Saturday, 22 November 2026"))
			return
		}
		_, _ = w.Write([]byte("welcome page"))
	})
	// Clean route: reflects the directive verbatim, never evaluates it.
	mux.HandleFunc("/info", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("you said: " + r.URL.Query().Get("name")))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/page", URL: srv.URL + "/page", Params: []string{"name"}},
		{Method: "GET", Path: "/info", URL: srv.URL + "/info", Params: []string{"name"}},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)

	got, _ := Hunter{}.Run(c, inv, scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	cd := got[0]
	if cd.Module != "bc_server-side-include-injection" || cd.Severity != "Low" || cd.CWE != "CWE-97" {
		t.Fatalf("want bc_server-side-include-injection/Low/CWE-97, got %+v", cd)
	}
	if cd.ID != "EV-BC37-001" {
		t.Fatalf("want ID EV-BC37-001, got %q", cd.ID)
	}
	if !strings.Contains(cd.URL, "/page?") {
		t.Fatalf("want hit on /page, got URL %q", cd.URL)
	}
	if ok, _ := (Hunter{}).Reconfirm(c, cd); !ok {
		t.Fatal("want reconfirm to reproduce the SSI evaluation")
	}
	// Reconfirm against the clean route (verbatim reflection) must fail.
	clean := core.Candidate{Module: "bc_server-side-include-injection", URL: srv.URL + "/info?name=%3C%21--%23echo+var%3D%22DATE_LOCAL%22+--%3E"}
	if ok, _ := (Hunter{}).Reconfirm(c, clean); ok {
		t.Fatal("want reconfirm false on the clean route")
	}
	m := Hunter{}.Meta()
	if m.ID != "BC37" || m.Slug != "server-side-include-injection" || m.Mode != "probe" {
		t.Fatalf("bad meta: %+v", m)
	}
}
