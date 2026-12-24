package ldap

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

func TestDetectLDAP(t *testing.T) {
	cases := []struct {
		name, probe, base string
		want              bool
	}{
		{"hit naming exception", "javax.naming.NamingException: LDAP error", "users: none", true},
		{"hit invalid dn", "error: invalid DN syntax", "users: none", true},
		{"miss no signature", "users: none", "users: none", false},
		{"baseline contains signature", "javax.naming.NamingException: LDAP error", "javax.naming docs page", false},
		{"empty bodies", "", "", false},
	}
	for _, tc := range cases {
		if got := detectLDAP(tc.probe, tc.base); got != tc.want {
			t.Errorf("%s: want %v, got %v", tc.name, tc.want, got)
		}
	}
}

func TestHunterRun(t *testing.T) {
	spec.SetPayloadsApproved(true)
	defer spec.SetPayloadsApproved(false)
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("q"), ")(") {
			_, _ = w.Write([]byte("javax.naming.NamingException: LDAP error"))
			return
		}
		_, _ = w.Write([]byte("users: none"))
	})
	// Clean route: never emits an LDAP signature.
	mux.HandleFunc("/about", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("about page"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/search", URL: srv.URL + "/search", Params: []string{"q"}},
		{Method: "GET", Path: "/about", URL: srv.URL + "/about", Params: []string{"q"}},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)

	got, _ := Hunter{}.Run(c, inv, scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	cd := got[0]
	if cd.Module != "bc_ldap-injection" || cd.Severity != "Low" || cd.CWE != "CWE-90" {
		t.Fatalf("want bc_ldap-injection/Low/CWE-90, got %+v", cd)
	}
	if cd.ID != "EV-BC28-001" {
		t.Fatalf("want ID EV-BC28-001, got %q", cd.ID)
	}
	if !strings.Contains(cd.URL, "/search?") {
		t.Fatalf("want hit on /search, got URL %q", cd.URL)
	}
	if ok, _ := (Hunter{}).Reconfirm(c, cd); !ok {
		t.Fatal("want reconfirm to reproduce the LDAP signature")
	}
	clean := core.Candidate{Module: "bc_ldap-injection", URL: srv.URL + "/about?q=%29%28"}
	if ok, _ := (Hunter{}).Reconfirm(c, clean); ok {
		t.Fatal("want reconfirm false on the clean route")
	}
	m := Hunter{}.Meta()
	if m.ID != "BC28" || m.Slug != "ldap-injection" || m.Mode != "probe" {
		t.Fatalf("bad meta: %+v", m)
	}
}
