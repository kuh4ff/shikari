package zipslip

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

func TestIsZipUploadEndpoint(t *testing.T) {
	cases := []struct {
		name string
		ep   discovery.Endpoint
		want bool
	}{
		{"zip upload path", discovery.Endpoint{Method: "POST", Path: "/upload/zip"}, true},
		{"archive upload with file input", discovery.Endpoint{Method: "GET", Path: "/import", Forms: []discovery.Form{
			{Action: "/import/archive", Method: "POST", Inputs: []string{"file"}},
		}}, true},
		{"zipfile input on upload form", discovery.Endpoint{Method: "GET", Path: "/upload", Forms: []discovery.Form{
			{Action: "/upload", Method: "POST", Inputs: []string{"zipfile"}},
		}}, true},
		{"plain avatar upload is a miss", discovery.Endpoint{Method: "POST", Path: "/upload/avatar"}, false},
		// Baseline-contains-signal: a "zip" field for a zip/postal code
		// with no upload context is not a zip-upload surface.
		{"zip code field, no upload context", discovery.Endpoint{Method: "GET", Path: "/profile", Forms: []discovery.Form{
			{Action: "/profile", Method: "POST", Inputs: []string{"name", "zip"}},
		}}, false},
		{"archive word only in path, no upload", discovery.Endpoint{Method: "GET", Path: "/blog/archive"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := isZipUploadEndpoint(tc.ep); got != tc.want {
				t.Fatalf("isZipUploadEndpoint(%+v) = %v, want %v", tc.ep, got, tc.want)
			}
		})
	}
}

func TestRun(t *testing.T) {
	// Zip-slip is inventory-only: the httptest server just provides the
	// client; the seeded hit/clean distinction lives in the inventory.
	srv := httptest.NewServer(nil)
	defer srv.Close()

	inv := discovery.Inventory{
		Target: "127.0.0.1",
		Endpoints: []discovery.Endpoint{
			{Method: "POST", Path: "/upload/zip", URL: srv.URL + "/upload/zip"},
			{Method: "POST", Path: "/upload/avatar", URL: srv.URL + "/upload/avatar"},
			{Method: "GET", Path: "/about", URL: srv.URL + "/about"},
		},
	}
	c := testClient(t)
	got, _ := Hunter{}.Run(c, inv, c.Scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	if got[0].ID != "EV-BC46-001" || got[0].Module != "bc_zip-slip" {
		t.Fatalf("bad candidate identity: %+v", got[0])
	}
	if got[0].Severity != "Info" || got[0].URL != srv.URL+"/upload/zip" {
		t.Fatalf("clean route flagged or wrong severity: %+v", got[0])
	}
	ok, why := (Hunter{}).Reconfirm(c, got[0])
	if ok || why != "identification only — no re-probe" {
		t.Fatalf("want identify-only reconfirm (false, ...), got (%v, %q)", ok, why)
	}
}
