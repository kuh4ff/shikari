package uploadfiles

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

func TestIsUploadEndpoint(t *testing.T) {
	cases := []struct {
		name string
		ep   discovery.Endpoint
		want bool
	}{
		{"upload path", discovery.Endpoint{Method: "POST", Path: "/upload"}, true},
		{"file input in form", discovery.Endpoint{Method: "GET", Path: "/profile", Forms: []discovery.Form{
			{Action: "/profile", Method: "POST", Inputs: []string{"name", "avatar"}},
		}}, true},
		{"upload action", discovery.Endpoint{Method: "GET", Path: "/docs", Forms: []discovery.Form{
			{Action: "/upload/doc", Method: "POST", Inputs: []string{"title"}},
		}}, true},
		{"plain form, no file input", discovery.Endpoint{Method: "GET", Path: "/login", Forms: []discovery.Form{
			{Action: "/login", Method: "POST", Inputs: []string{"username", "password"}},
		}}, false},
		// Baseline-contains-signal: the word "upload" in a query param
		// name is not an upload surface.
		{"upload word only in param", discovery.Endpoint{Method: "GET", Path: "/search", Params: []string{"upload_id"}}, false},
		{"no forms, plain path", discovery.Endpoint{Method: "GET", Path: "/about"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := isUploadEndpoint(tc.ep); got != tc.want {
				t.Fatalf("isUploadEndpoint(%+v) = %v, want %v", tc.ep, got, tc.want)
			}
		})
	}
}

func TestRun(t *testing.T) {
	// Upload is inventory-only: the httptest server just provides the
	// client; the seeded hit/clean distinction lives in the inventory.
	srv := httptest.NewServer(nil)
	defer srv.Close()

	inv := discovery.Inventory{
		Target: "127.0.0.1",
		Endpoints: []discovery.Endpoint{
			{Method: "POST", Path: "/upload", URL: srv.URL + "/upload"},
			{Method: "GET", Path: "/profile", URL: srv.URL + "/profile", Forms: []discovery.Form{
				{Action: "/profile", Method: "POST", Inputs: []string{"name", "avatar"}},
			}},
			{Method: "GET", Path: "/about", URL: srv.URL + "/about"},
		},
	}
	c := testClient(t)
	got, _ := Hunter{}.Run(c, inv, c.Scope)
	if len(got) != 2 {
		t.Fatalf("want 2 candidates, got %d: %+v", len(got), got)
	}
	for _, cd := range got {
		if cd.Severity != "Info" || cd.Module != "bc_upload-insecure-files" {
			t.Fatalf("identify-mode hunter must emit Info: %+v", cd)
		}
		if cd.URL == srv.URL+"/about" {
			t.Fatalf("clean route flagged: %q", cd.URL)
		}
	}
	ok, why := (Hunter{}).Reconfirm(c, got[0])
	if ok || why != "identification only — no re-probe" {
		t.Fatalf("want identify-only reconfirm (false, ...), got (%v, %q)", ok, why)
	}
}
