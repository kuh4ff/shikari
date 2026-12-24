package samlinjection

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestFindSAML(t *testing.T) {
	cases := []struct {
		text string
		want int
	}{
		{`<form><input name="SAMLResponse"></form>`, 1},
		{`urn:oasis:names:tc:SAML:2.0:metadata`, 1},
		{`<html>hello</html>`, 0},
	}
	for _, tc := range cases {
		if got := findSAML(tc.text); len(got) != tc.want {
			t.Errorf("findSAML(%q) = %v, want %d", tc.text, got, tc.want)
		}
	}
}

func TestIsSAMLEndpoint(t *testing.T) {
	hit := discovery.Endpoint{Path: "/saml/sso", Params: []string{}}
	if !isSAMLEndpoint(hit) {
		t.Error("want /saml/sso to be a SAML endpoint")
	}
	hit2 := discovery.Endpoint{Path: "/login/callback", Params: []string{"SAMLResponse"}}
	if !isSAMLEndpoint(hit2) {
		t.Error("want SAMLResponse param to mark a SAML endpoint")
	}
	miss := discovery.Endpoint{Path: "/api/users", Params: []string{"q"}}
	if isSAMLEndpoint(miss) {
		t.Error("want /api/users not to be a SAML endpoint")
	}
}

func testClient(t *testing.T) *core.Client {
	t.Helper()
	s := &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100,
	}
	return core.NewClient(s)
}

func TestRun(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/saml/metadata", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"><SingleSignOnService/></EntityDescriptor>`))
	})
	mux.HandleFunc("/api/clean", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/saml/metadata", URL: srv.URL + "/saml/metadata"},
		{Method: "GET", Path: "/api/clean", URL: srv.URL + "/api/clean"},
	}}
	c := testClient(t)
	cands, _ := Hunter{}.Run(c, inv, &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}})
	if len(cands) == 0 {
		t.Fatal("want at least 1 Info candidate for the SAML endpoint")
	}
	for _, cd := range cands {
		if cd.Severity != "Info" {
			t.Fatalf("identify-mode hunter must emit Info, got %+v", cd)
		}
	}
	if ok, _ := (Hunter{}).Reconfirm(c, cands[0]); ok {
		t.Fatal("identify-mode reconfirm must return false")
	}
}
