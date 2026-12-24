package cssinj

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestDetectCSS(t *testing.T) {
	cases := []struct {
		name, probe, base string
		want              bool
	}{
		{"hit style block", `<style>.a{content:"SHIKARI-MARKER"}</style>`, "plain page", true},
		{"hit style attr", `<div style="color: SHIKARI-MARKER">x</div>`, "plain page", true},
		{"hit style attr single quotes", `<div style='color: SHIKARI-MARKER'>x</div>`, "plain page", true},
		{"miss plain reflection", `<p>SHIKARI-MARKER</p>`, "plain page", false},
		{"miss after closed style", `<style>.a{}</style><p>SHIKARI-MARKER</p>`, "plain page", false},
		{"miss no marker", `<style>.a{}</style>`, "plain page", false},
		{"baseline contains css reflection", `<style>.a{content:"SHIKARI-MARKER"}</style>`, `<style>.a{content:"SHIKARI-MARKER"}</style>`, false},
		{"empty bodies", "", "", false},
	}
	for _, tc := range cases {
		if got := detectCSS(tc.probe, tc.base, "SHIKARI-MARKER"); got != tc.want {
			t.Errorf("%s: want %v, got %v", tc.name, tc.want, got)
		}
	}
}

func TestHunterRun(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/page", func(w http.ResponseWriter, r *http.Request) {
		if q := r.URL.Query().Get("q"); q != "" {
			_, _ = w.Write([]byte(`<style>.a{content:"` + q + `"}</style>`))
			return
		}
		_, _ = w.Write([]byte("plain page"))
	})
	// Clean route: reflects the marker, but only in plain HTML —
	// never inside a style context.
	mux.HandleFunc("/clean", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<p>" + r.URL.Query().Get("q") + "</p>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/page", URL: srv.URL + "/page", Params: []string{"q"}},
		{Method: "GET", Path: "/clean", URL: srv.URL + "/clean", Params: []string{"q"}},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)

	got, _ := Hunter{}.Run(c, inv, scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	cd := got[0]
	if cd.Module != "bc_css-injection" || cd.Severity != "Low" || cd.CWE != "CWE-79" {
		t.Fatalf("want bc_css-injection/Low/CWE-79, got %+v", cd)
	}
	if cd.ID != "EV-BC05-001" {
		t.Fatalf("want ID EV-BC05-001, got %q", cd.ID)
	}
	if !strings.Contains(cd.URL, "/page?") {
		t.Fatalf("want hit on /page, got URL %q", cd.URL)
	}
	if ok, _ := (Hunter{}).Reconfirm(c, cd); !ok {
		t.Fatal("want reconfirm to reproduce the CSS-context reflection")
	}
	clean := core.Candidate{Module: "bc_css-injection", URL: srv.URL + "/clean?q=SHIKARI-MARKER"}
	if ok, _ := (Hunter{}).Reconfirm(c, clean); ok {
		t.Fatal("want reconfirm false on the clean route")
	}
	m := Hunter{}.Meta()
	if m.ID != "BC05" || m.Slug != "css-injection" || m.Mode != "probe" {
		t.Fatalf("bad meta: %+v", m)
	}
}
