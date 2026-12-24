package oauthredirect

import (
	"strings"
	"testing"

	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

func TestBatch14DetectRedirectExactHost(t *testing.T) {
	if detectRedirect(302, "https://app.example/cb?redirect_uri=https://evil.example/cb&error=invalid") {
		t.Fatal("evil host echoed in query of own-host redirect must not fire")
	}
	if !detectRedirect(302, "https://evil.example/cb?code=abc") {
		t.Fatal("exact evil host must fire")
	}
	ids := findClientIDs(map[string]string{
		"b": `client_id = "your-client-id"`,
		"a": `client_id = "real-client-123"`,
	})
	if len(ids) != 1 || ids[0] != "real-client-123" {
		t.Fatalf("placeholder client_id must be rejected: %v", ids)
	}
	pts := authorizePoints(discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/oauth/token", URL: "https://x.test/oauth/token"},
		{Method: "GET", Path: "/oauth/authorize", URL: "https://x.test/oauth/authorize?x=1"},
	}})
	if len(pts) != 1 || !strings.Contains(pts[0].Path, "authorize") {
		t.Fatalf("authorize selection wrong: %+v", pts)
	}
	u := probeURLFor("https://x.test/oauth/authorize?x=1", "real-client-123")
	if strings.Count(u, "?") != 1 || !strings.Contains(u, "redirect_uri=https%3A%2F%2Fevil.example%2Fcb") {
		t.Fatalf("probe URL encoding wrong: %s", u)
	}
	// Gate: unapproved sends nothing and names the gate.
	spec.SetPayloadsApproved(false)
	_, skips := Hunter{}.Run(nil, discovery.Inventory{}, nil)
	if len(skips) != 1 || !strings.Contains(skips[0], "payload-gated") {
		t.Fatalf("want gate skip, got %v", skips)
	}
}
