package fileincl

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestDetectInclusion(t *testing.T) {
	cases := []struct {
		name, probe, base string
		want              bool
	}{
		{"hit robots content", "User-agent: *\nDisallow: /admin", "include a file", true},
		{"miss echo only", "included: robots.txt", "include a file", false},
		{"miss file not found", "file not found", "include a file", false},
		{"baseline already robots", "User-agent: *", "User-agent: *\nDisallow: /", false},
		{"empty bodies", "", "", false},
	}
	for _, tc := range cases {
		if got := detectInclusion(tc.probe, tc.base); got != tc.want {
			t.Errorf("%s: want %v, got %v", tc.name, tc.want, got)
		}
	}
}

func TestHunterRun(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/include", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("file") == "robots.txt" {
			_, _ = w.Write([]byte("User-agent: *\nDisallow: /admin"))
			return
		}
		_, _ = w.Write([]byte("file not found"))
	})
	// Clean route: echoes the value but never serves robots.txt content.
	mux.HandleFunc("/view", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("included: " + r.URL.Query().Get("file")))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/include", URL: srv.URL + "/include", Params: []string{"file"}},
		{Method: "GET", Path: "/view", URL: srv.URL + "/view", Params: []string{"file"}},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)

	got, _ := Hunter{}.Run(c, inv, scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	cd := got[0]
	if cd.Module != "bc_file-inclusion" || cd.Severity != "Low" || cd.CWE != "CWE-98" {
		t.Fatalf("want bc_file-inclusion/Low/CWE-98, got %+v", cd)
	}
	if cd.ID != "EV-BC18-001" {
		t.Fatalf("want ID EV-BC18-001, got %q", cd.ID)
	}
	if !strings.Contains(cd.URL, "/include?") || !strings.Contains(cd.URL, "robots.txt") {
		t.Fatalf("want inclusion hit on /include for robots.txt, got URL %q", cd.URL)
	}
	if strings.Contains(cd.URL, "passwd") || strings.Contains(cd.Proof, "passwd") {
		t.Fatal("probe must never target a sensitive file")
	}
	if ok, _ := (Hunter{}).Reconfirm(c, cd); !ok {
		t.Fatal("want reconfirm to reproduce the inclusion")
	}
	clean := core.Candidate{Module: "bc_file-inclusion", URL: srv.URL + "/view?file=robots.txt"}
	if ok, _ := (Hunter{}).Reconfirm(c, clean); ok {
		t.Fatal("want reconfirm false on the clean route")
	}
	m := Hunter{}.Meta()
	if m.ID != "BC18" || m.Slug != "file-inclusion" || m.Mode != "probe" {
		t.Fatalf("bad meta: %+v", m)
	}
}
