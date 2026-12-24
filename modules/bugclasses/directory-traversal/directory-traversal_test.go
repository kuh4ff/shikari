package traversal

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

func TestDetectTraversal(t *testing.T) {
	cases := []struct {
		name, probe, base string
		want              bool
	}{
		{"hit robots content", "User-agent: *\nDisallow: /admin", "choose a file", true},
		{"miss file not found", "file not found", "choose a file", false},
		{"baseline already robots", "User-agent: *", "User-agent: *\nDisallow: /", false},
		{"empty bodies", "", "", false},
	}
	for _, tc := range cases {
		if got := detectTraversal(tc.probe, tc.base); got != tc.want {
			t.Errorf("%s: want %v, got %v", tc.name, tc.want, got)
		}
	}
}

func TestHunterRun(t *testing.T) {
	spec.SetPayloadsApproved(true)
	defer spec.SetPayloadsApproved(false)
	mux := http.NewServeMux()
	mux.HandleFunc("/download", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("file"), "../robots.txt") {
			_, _ = w.Write([]byte("User-agent: *\nDisallow: /admin"))
			return
		}
		_, _ = w.Write([]byte("file not found"))
	})
	// Clean route: never serves robots.txt content.
	mux.HandleFunc("/files", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("file not found"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/download", URL: srv.URL + "/download", Params: []string{"file"}},
		{Method: "GET", Path: "/files", URL: srv.URL + "/files", Params: []string{"file"}},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)

	got, _ := Hunter{}.Run(c, inv, scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	cd := got[0]
	if cd.Module != "bc_directory-traversal" || cd.Severity != "Low" || cd.CWE != "CWE-22" {
		t.Fatalf("want bc_directory-traversal/Low/CWE-22, got %+v", cd)
	}
	if cd.ID != "EV-BC15-001" {
		t.Fatalf("want ID EV-BC15-001, got %q", cd.ID)
	}
	if !strings.Contains(cd.URL, "/download?") || !strings.Contains(cd.URL, "robots.txt") {
		t.Fatalf("want traversal hit on /download toward robots.txt, got URL %q", cd.URL)
	}
	if strings.Contains(cd.URL, "passwd") || strings.Contains(cd.Proof, "passwd") {
		t.Fatal("probe must never target a sensitive file")
	}
	if ok, _ := (Hunter{}).Reconfirm(c, cd); !ok {
		t.Fatal("want reconfirm to reproduce the traversal")
	}
	clean := core.Candidate{Module: "bc_directory-traversal", URL: srv.URL + "/files?file=..%2Frobots.txt"}
	if ok, _ := (Hunter{}).Reconfirm(c, clean); ok {
		t.Fatal("want reconfirm false on the clean route")
	}
	m := Hunter{}.Meta()
	if m.ID != "BC15" || m.Slug != "directory-traversal" || m.Mode != "probe" {
		t.Fatalf("bad meta: %+v", m)
	}
}
