package latex

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

func TestDetectLaTeX(t *testing.T) {
	cases := []struct {
		name, probe, base string
		want              bool
	}{
		{"hit rendered 17/29", "17/29", "enter tex", true},
		{"miss common 0.5 price", "0.5", "enter tex", false},
		{"miss token in baseline", "17/29", "ratio 17/29", false},
		{"miss verbatim echo", `\frac{17}{29}`, "enter tex", false},
		{"miss no render", "rendered: ok", "enter tex", false},
		{"miss unchanged body", "enter tex", "enter tex", false},
		{"empty bodies", "", "", false},
	}
	for _, tc := range cases {
		if got := detectLaTeX(tc.probe, tc.base); got != tc.want {
			t.Errorf("%s: want %v, got %v", tc.name, tc.want, got)
		}
	}
}

func TestIsLaTeXEndpoint(t *testing.T) {
	// Batch13: bare /render?q is a page/video renderer, not LaTeX.
	if isLaTeXEndpoint(discovery.Endpoint{Path: "/render", Params: []string{"q"}}) {
		t.Error("want bare /render?q not to count as LaTeX endpoint")
	}
	if !isLaTeXEndpoint(discovery.Endpoint{Path: "/latex/render", Params: []string{"q"}}) {
		t.Error("want /latex segment to count as LaTeX endpoint")
	}
	if !isLaTeXEndpoint(discovery.Endpoint{Path: "/api/eq", Params: []string{"tex"}}) {
		t.Error("want tex param to count as LaTeX endpoint")
	}
	if isLaTeXEndpoint(discovery.Endpoint{Path: "/search", Params: []string{"q"}}) {
		t.Error("want plain search not to count as LaTeX endpoint")
	}
}

func TestHunterRun(t *testing.T) {
	// Batch13: payload-gated hunter, distinctive fraction.
	spec.SetPayloadsApproved(true)
	defer spec.SetPayloadsApproved(false)
	mux := http.NewServeMux()
	mux.HandleFunc("/render", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("tex"), `\frac{17}{29}`) {
			_, _ = w.Write([]byte("17/29"))
			return
		}
		_, _ = w.Write([]byte("enter tex"))
	})
	// Clean route: echoes the math literally, never renders it.
	mux.HandleFunc("/render-clean", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("you said: " + r.URL.Query().Get("tex")))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/render", URL: srv.URL + "/render", Params: []string{"tex"}},
		{Method: "GET", Path: "/render-clean", URL: srv.URL + "/render-clean", Params: []string{"tex"}},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)

	got, _ := Hunter{}.Run(c, inv, scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	cd := got[0]
	if cd.Module != "bc_latex-injection" || cd.Severity != "Low" || cd.CWE != "CWE-94" {
		t.Fatalf("want bc_latex-injection/Low/CWE-94, got %+v", cd)
	}
	if cd.ID != "EV-BC29-001" {
		t.Fatalf("want ID EV-BC29-001, got %q", cd.ID)
	}
	if !strings.Contains(cd.URL, "/render?") || strings.Contains(cd.URL, "render-clean") {
		t.Fatalf("want hit on /render, got URL %q", cd.URL)
	}
	if ok, _ := (Hunter{}).Reconfirm(c, cd); !ok {
		t.Fatal("want reconfirm to reproduce the LaTeX rendering")
	}
	clean := core.Candidate{Module: "bc_latex-injection", URL: srv.URL + "/render-clean?tex=%5Cfrac%7B1%7D%7B2%7D"}
	if ok, _ := (Hunter{}).Reconfirm(c, clean); ok {
		t.Fatal("want reconfirm false on the clean route")
	}
	m := Hunter{}.Meta()
	if m.ID != "BC29" || m.Slug != "latex-injection" || m.Mode != "probe" {
		t.Fatalf("bad meta: %+v", m)
	}
}
