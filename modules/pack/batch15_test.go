package pack

import (
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestBatch15OAuthPasskeyShapes(t *testing.T) {
	if oauthClass(discovery.Endpoint{Path: "/blog/oauth/authorize-guide"}) != "" {
		t.Fatal("guide slug must not classify")
	}
	if oauthClass(discovery.Endpoint{Path: "/oauth2/authorize"}) != "authorize" {
		t.Fatal("/oauth2/authorize missed")
	}
	if oauthClass(discovery.Endpoint{Path: "/.well-known/openid-configuration"}) != "discovery" {
		t.Fatal("OIDC discovery missed")
	}
	if oauthClass(discovery.Endpoint{Path: "/realms/x/protocol/openid-connect/auth"}) != "authorize" {
		t.Fatal("Keycloak authorize missed")
	}
	if passkeySurface(discovery.Endpoint{Path: "/passkeys-guide"}) {
		t.Fatal("guide slug must not fire")
	}
	if !passkeySurface(discovery.Endpoint{Path: "/auth/passkey/options"}) {
		t.Fatal("passkey options missed")
	}
}

func TestBatch15InventoryOAuthDedupStrip(t *testing.T) {
	scope := &core.Scope{Target: "x.example", InScope: []string{"x.example"}, RateLimitPerSec: 100}
	inv := discovery.Inventory{Target: "x.example", Endpoints: []discovery.Endpoint{
		{Subdomain: "x.example", Method: "GET", Path: "/oauth/authorize", URL: "https://x.example/oauth/authorize?code=SECRET&client_id=abc", Params: []string{"client_id", "code"}},
		{Subdomain: "x.example", Method: "GET", Path: "/oauth/authorize", URL: "https://x.example/oauth/authorize?code=OTHER"},
		{Subdomain: "x.example", Method: "POST", Path: "/auth/passkey/options", URL: "https://x.example/auth/passkey/options"},
		{Subdomain: "evil.example", Method: "GET", Path: "/oauth/token", URL: "https://evil.example/oauth/token"},
	}}
	cands, skips := RunInventory(core.NewClient(scope), inv, scope)
	var h15, h33 int
	for _, cd := range cands {
		if strings.Contains(cd.URL+cd.Proof, "SECRET") {
			t.Fatalf("code leaked: %+v", cd)
		}
		switch cd.Module {
		case "h15_oauth":
			h15++
		case "h33_passkey":
			h33++
		}
	}
	if h15 != 1 || h33 != 1 {
		t.Fatalf("h15=%d h33=%d cands=%+v", h15, h33, cands)
	}
	if !strings.Contains(strings.Join(skips, " "), "h15:") {
		t.Fatalf("h15 skip/OOS must be named: %v", skips)
	}
}
