package csrf

import (
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func testClient(t *testing.T) *core.Client {
	t.Helper()
	s := &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100,
	}
	return core.NewClient(s)
}

func TestHasAntiCSRFToken(t *testing.T) {
	cases := []struct {
		inputs []string
		want   bool
	}{
		{[]string{"username", "password", "csrf_token"}, true},
		{[]string{"_token", "email"}, true},
		{[]string{"authenticity_token"}, true},
		{[]string{"__RequestVerificationToken"}, true},
		{[]string{"username", "password"}, false},
		{[]string{}, false},
		// Baseline-contains-signal: a field merely named like a token
		// prefix but not an exact token name must not count.
		{[]string{"csrf_token_old", "token_hint"}, false},
	}
	for i, tc := range cases {
		if got := hasAntiCSRFToken(tc.inputs); got != tc.want {
			t.Fatalf("case %d inputs=%v: got %v want %v", i, tc.inputs, got, tc.want)
		}
	}
}

func TestIsStateChanging(t *testing.T) {
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE", "post"} {
		if !isStateChanging(m) {
			t.Fatalf("want %q state-changing", m)
		}
	}
	for _, m := range []string{"GET", "HEAD", "OPTIONS", ""} {
		if isStateChanging(m) {
			t.Fatalf("want %q not state-changing", m)
		}
	}
}

func TestRun(t *testing.T) {
	// CSRF is inventory-only: the httptest server just provides the
	// client; the seeded hit/clean distinction lives in the inventory.
	srv := httptest.NewServer(nil)
	defer srv.Close()

	inv := discovery.Inventory{
		Target: "127.0.0.1",
		Endpoints: []discovery.Endpoint{
			{Method: "GET", Path: "/login", URL: srv.URL + "/login", Forms: []discovery.Form{
				{Action: "/login", Method: "POST", Inputs: []string{"username", "password"}},
			}},
			{Method: "GET", Path: "/settings", URL: srv.URL + "/settings", Forms: []discovery.Form{
				{Action: "/settings", Method: "POST", Inputs: []string{"email", "csrf_token"}},
			}},
			{Method: "POST", Path: "/api/delete", URL: srv.URL + "/api/delete"},
			{Method: "GET", Path: "/search", URL: srv.URL + "/search", Forms: []discovery.Form{
				{Action: "/search", Method: "GET", Inputs: []string{"q"}},
			}},
		},
	}
	c := testClient(t)
	got, _ := Hunter{}.Run(c, inv, c.Scope)
	// Exactly 1 candidate: the tokenless POST form. The bare POST
	// /api/delete endpoint is NOT flagged — a JSON API has no
	// browser form, so a CSRF token field does not apply (plan/39:
	// every POST auth endpoint on the live site flagged, all noise).
	if len(got) != 1 {
		t.Fatalf("want 1 candidate (tokenless POST form only), got %d: %+v", len(got), got)
	}
	for _, cd := range got {
		if cd.Severity != "Info" {
			t.Fatalf("identify-mode hunter must emit Info, got %q", cd.Severity)
		}
		if cd.Module != "bc_csrf" {
			t.Fatalf("bad module %q", cd.Module)
		}
		if cd.URL == srv.URL+"/settings" || cd.URL == srv.URL+"/search" {
			t.Fatalf("clean route flagged: %q", cd.URL)
		}
	}
	ok, why := (Hunter{}).Reconfirm(c, got[0])
	if ok || why != "identification only — no re-probe" {
		t.Fatalf("want identify-only reconfirm (false, ...), got (%v, %q)", ok, why)
	}
}
