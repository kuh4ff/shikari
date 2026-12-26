package a01_access

// NEXT25: vertical BAC probe - guest refused + low-priv 200 =
// candidate; clean 403-for-all and guest-200 produce nothing;
// test-admin excluded.

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/twin"
)

func TestNext25AuthenticatedAdminProbe(t *testing.T) {
	srv := httptest.NewServer(twin.New(0).Handler())
	defer srv.Close()
	c := core.NewClient(&core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100, AllowedMethods: []string{"GET"}})
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/admin/users", URL: srv.URL + "/api/admin/users"},
		{Method: "GET", Path: "/admin", URL: srv.URL + "/admin"},
	}}
	low := []core.Session{{Role: "test-a", Target: "127.0.0.1", Cookie: "twin-session=twin-a"}}
	got := AuthenticatedAdminProbe(c, inv, low)
	if len(got) != 1 || got[0].URL != srv.URL+"/api/admin/users" || got[0].CWE != "CWE-863" {
		t.Fatalf("want exactly 1 vertical-BAC candidate on /api/admin/users, got %+v", got)
	}
	adminOnly := []core.Session{{Role: "test-admin", Target: "127.0.0.1", Cookie: "twin-session=twin-a"}}
	if got := AuthenticatedAdminProbe(c, inv, adminOnly); len(got) != 0 {
		t.Fatalf("test-admin must be excluded, got %+v", got)
	}
	if got := AuthenticatedAdminProbe(c, inv, nil); len(got) != 0 {
		t.Fatalf("no session = no claim, got %+v", got)
	}
	// Guest sanity: twin route really is auth-only.
	resp, err := http.Get(srv.URL + "/api/admin/users")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("guest /api/admin/users=%d want 401", resp.StatusCode)
	}
}
