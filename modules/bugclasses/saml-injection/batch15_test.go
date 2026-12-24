package samlinjection

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestBatch15SAMLShapes(t *testing.T) {
	if isSAMLEndpoint(discovery.Endpoint{Path: "/samland"}) {
		t.Fatal("/samland is not SAML")
	}
	if isSAMLEndpoint(discovery.Endpoint{Path: "/blog/saml-guide"}) {
		t.Fatal("/blog/saml-guide is not SAML")
	}
	if !isSAMLEndpoint(discovery.Endpoint{Path: "/login/callback", Forms: []discovery.Form{{Method: "POST", Inputs: []string{"SAMLResponse", "RelayState"}}}}) {
		t.Fatal("ACS form inputs must mark SAML surface")
	}
	if !isSAMLEndpoint(discovery.Endpoint{Path: "/sso/acs"}) {
		t.Fatal("/sso/acs must mark SAML surface")
	}
}

func TestBatch15SAMLQueryStrippedAndDeduped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>ok</html>"))
	}))
	defer srv.Close()
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "POST", Path: "/saml/acs", URL: srv.URL + "/saml/acs?SAMLResponse=SECRETASSERTION"},
		{Method: "POST", Path: "/saml/acs", URL: srv.URL + "/saml/acs?SAMLResponse=OTHER"},
		{Method: "GET", Path: "/saml/metadata", URL: "https://evil.example/saml/metadata"},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET"}, RateLimitPerSec: 100}
	cands, skips := Hunter{}.Run(core.NewClient(scope), inv, scope)
	if len(cands) != 1 {
		t.Fatalf("want 1 deduped in-scope candidate, got %+v skips=%v", cands, skips)
	}
	if strings.Contains(cands[0].URL+cands[0].Proof, "SECRETASSERTION") {
		t.Fatalf("assertion leaked: %+v", cands[0])
	}
	if !strings.Contains(strings.Join(skips, " "), "out-of-scope") {
		t.Fatalf("OOS must be named: %v", skips)
	}
}
