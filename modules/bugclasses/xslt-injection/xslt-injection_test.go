package xslt

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

func TestDetectXSLT(t *testing.T) {
	cases := []struct {
		name, probe, base string
		want              bool
	}{
		{"hit evaluated", "result: 66666", `<?xml-stylesheet href="s.xsl"?>`, true},
		{"miss verbatim echo", `<xsl:value-of select="1+1"/>`, `<?xml-stylesheet href="s.xsl"?>`, false},
		{"miss no result", "result: ok", `<?xml-stylesheet href="s.xsl"?>`, false},
		{"miss unchanged body", `<?xml-stylesheet href="s.xsl"?>`, `<?xml-stylesheet href="s.xsl"?>`, false},
		{"empty bodies", "", "", false},
	}
	for _, tc := range cases {
		if got := detectXSLT(tc.probe, tc.base); got != tc.want {
			t.Errorf("%s: want %v, got %v", tc.name, tc.want, got)
		}
	}
}

func TestIsXSLTSurface(t *testing.T) {
	if !isXSLTSurface(`<?xml-stylesheet type="text/xsl" href="s.xsl"?>`) {
		t.Error("want xml-stylesheet to count as XSLT surface")
	}
	if !isXSLTSurface(`<link href="style.xsl">`) {
		t.Error("want .xsl ref to count as XSLT surface")
	}
	if isXSLTSurface(`<html><body>plain</body></html>`) {
		t.Error("want plain page not to count as XSLT surface")
	}
}

func TestHunterRun(t *testing.T) {
	spec.SetPayloadsApproved(true)
	defer spec.SetPayloadsApproved(false)
	mux := http.NewServeMux()
	mux.HandleFunc("/xslt", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("xsl"), "xsl:value-of") {
			_, _ = w.Write([]byte("result: 66666"))
			return
		}
		_, _ = w.Write([]byte(`<?xml-stylesheet type="text/xsl" href="s.xsl"?>`))
	})
	// Clean XSLT surface: echoes the probe literally, never evaluates.
	mux.HandleFunc("/xslt-clean", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<?xml-stylesheet href="s.xsl"?> you said: ` + r.URL.Query().Get("xsl")))
	})
	// Non-XSLT route: must not be probed at all.
	mux.HandleFunc("/plain", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("plain page"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/xslt", URL: srv.URL + "/xslt", Params: []string{"xsl"}},
		{Method: "GET", Path: "/xslt-clean", URL: srv.URL + "/xslt-clean", Params: []string{"xsl"}},
		{Method: "GET", Path: "/plain", URL: srv.URL + "/plain", Params: []string{"xsl"}},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)

	got, _ := Hunter{}.Run(c, inv, scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	cd := got[0]
	if cd.Module != "bc_xslt-injection" || cd.Severity != "Low" || cd.CWE != "CWE-94" {
		t.Fatalf("want bc_xslt-injection/Low/CWE-94, got %+v", cd)
	}
	if cd.ID != "EV-BC44-001" {
		t.Fatalf("want ID EV-BC44-001, got %q", cd.ID)
	}
	if !strings.Contains(cd.URL, "/xslt?") || strings.Contains(cd.URL, "xslt-clean") {
		t.Fatalf("want hit on /xslt, got URL %q", cd.URL)
	}
	if ok, _ := (Hunter{}).Reconfirm(c, cd); !ok {
		t.Fatal("want reconfirm to reproduce the XSLT evaluation")
	}
	clean := core.Candidate{Module: "bc_xslt-injection", URL: srv.URL + "/xslt-clean?xsl=%3Cxsl%3Avalue-of+select%3D%221%2B1%22%2F%3E"}
	if ok, _ := (Hunter{}).Reconfirm(c, clean); ok {
		t.Fatal("want reconfirm false on the clean route")
	}
	m := Hunter{}.Meta()
	if m.ID != "BC44" || m.Slug != "xslt-injection" || m.Mode != "probe" {
		t.Fatalf("bad meta: %+v", m)
	}
}
