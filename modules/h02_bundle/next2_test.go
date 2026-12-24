package h02_bundle

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// next2 triage: public-content guest 200 = Info advisory,
// sensitive-segment guest 200 stays Low candidate.
func TestNext2H02PublicDemotion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/shikari-nonexistent-7x9q" {
			w.WriteHeader(404)
			return
		}
		_, _ = w.Write([]byte("public page body with enough bytes"))
	}))
	defer srv.Close()
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/blog/post", URL: srv.URL + "/blog/post", Source: "js-chunk"},
		{Method: "GET", Path: "/api/hidden", URL: srv.URL + "/api/hidden", Source: "js-chunk"},
	}}
	s := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 50}
	c := core.NewClient(s)
	out := HiddenEndpointProbe(c, inv)
	sev := map[string]string{}
	for _, cd := range out {
		sev[cd.URL] = cd.Severity
	}
	if sev[srv.URL+"/blog/post"] != "Info" {
		t.Errorf("blog severity %q want Info (out=%+v)", sev[srv.URL+"/blog/post"], out)
	}
	if sev[srv.URL+"/api/hidden"] != "Low" {
		t.Errorf("api severity %q want Low", sev[srv.URL+"/api/hidden"])
	}
}
