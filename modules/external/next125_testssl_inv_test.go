package external

import (
	"strings"
	"testing"

	"shikari/discovery"
)

// NEXT125: http seed base + https inventory endpoint must feed
// testssl (twin shape). Binary absent in test env, so the proof
// is the reason flips from "no in-scope HTTPS base" (starved) to
// not-installed (input accepted). Negative control: http-only
// inventory stays starved.
func TestNext125TestSSLInventoryFeed(t *testing.T) {
	neutraliseToolsEnv(t)
	skipIfWSLResolves(t, testsslBinaries...)
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: "https://example.com:9443/"},
	}}
	st := RunTestSSL(inv, testScope(), []string{"http://example.com"}, t.TempDir(), nil)
	if st.Ran || strings.Contains(st.Note, "no in-scope HTTPS base") {
		t.Fatalf("https inventory must feed testssl, got %+v", st)
	}
	if !strings.Contains(st.Note, "not installed") {
		t.Fatalf("want not-installed after input accepted, got %+v", st)
	}
	invHTTP := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: "http://example.com:8080/"},
	}}
	st = RunTestSSL(invHTTP, testScope(), []string{"http://example.com"}, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "no in-scope HTTPS base") {
		t.Fatalf("http-only inventory must stay starved, got %+v", st)
	}
}
