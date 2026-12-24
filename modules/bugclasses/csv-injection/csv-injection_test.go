package csvinj

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

func TestDetectCSV(t *testing.T) {
	cases := []struct {
		name, probe, base, prefix string
		want                      bool
	}{
		{"hit equals survives", "name\n=SHIKARI-MARKER", "name\n", "=", true},
		{"hit at survives", "name\n@SHIKARI-MARKER", "name\n", "@", true},
		{"miss prefix stripped", "name\nSHIKARI-MARKER", "name\n", "=", false},
		{"miss no marker", "name\n", "name\n", "=", false},
		{"baseline contains marker", "name\n=SHIKARI-MARKER", "name\n=SHIKARI-MARKER", "=", false},
		{"empty bodies", "", "", "=", false},
	}
	for _, tc := range cases {
		if got := detectCSV(tc.probe, tc.base, tc.prefix); got != tc.want {
			t.Errorf("%s: want %v, got %v", tc.name, tc.want, got)
		}
	}
}

func TestIsExportEndpoint(t *testing.T) {
	if !isExportEndpoint(discovery.Endpoint{Path: "/export"}) {
		t.Error("want /export to count as export endpoint")
	}
	if !isExportEndpoint(discovery.Endpoint{Path: "/reports.csv"}) {
		t.Error("want .csv path to count as export endpoint")
	}
	if isExportEndpoint(discovery.Endpoint{Path: "/search"}) {
		t.Error("want /search not to count as export endpoint")
	}
}

func TestHunterRun(t *testing.T) {
	// Batch13: payload-gated hunter.
	spec.SetPayloadsApproved(true)
	defer spec.SetPayloadsApproved(false)
	mux := http.NewServeMux()
	mux.HandleFunc("/export", func(w http.ResponseWriter, r *http.Request) {
		// Unsanitised export: the formula-prefixed value goes out verbatim.
		_, _ = w.Write([]byte("name\n" + r.URL.Query().Get("name")))
	})
	// Clean export: strips a leading formula character before writing.
	mux.HandleFunc("/export-clean", func(w http.ResponseWriter, r *http.Request) {
		v := strings.TrimLeft(r.URL.Query().Get("name"), "=+-@")
		_, _ = w.Write([]byte("name\n" + v))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/export", URL: srv.URL + "/export", Params: []string{"name"}},
		{Method: "GET", Path: "/export-clean", URL: srv.URL + "/export-clean", Params: []string{"name"}},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)

	got, _ := Hunter{}.Run(c, inv, scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	cd := got[0]
	if cd.Module != "bc_csv-injection" || cd.Severity != "Low" || cd.CWE != "CWE-1236" {
		t.Fatalf("want bc_csv-injection/Low/CWE-1236, got %+v", cd)
	}
	if cd.ID != "EV-BC06-001" {
		t.Fatalf("want ID EV-BC06-001, got %q", cd.ID)
	}
	if !strings.Contains(cd.URL, "/export?") || strings.Contains(cd.URL, "export-clean") {
		t.Fatalf("want hit on /export, got URL %q", cd.URL)
	}
	if ok, _ := (Hunter{}).Reconfirm(c, cd); !ok {
		t.Fatal("want reconfirm to reproduce the prefix survival")
	}
	clean := core.Candidate{Module: "bc_csv-injection", URL: srv.URL + "/export-clean?name=%3DSHIKARI-MARKER"}
	if ok, _ := (Hunter{}).Reconfirm(c, clean); ok {
		t.Fatal("want reconfirm false on the clean route")
	}
	m := Hunter{}.Meta()
	if m.ID != "BC06" || m.Slug != "csv-injection" || m.Mode != "probe" {
		t.Fatalf("bad meta: %+v", m)
	}
}
