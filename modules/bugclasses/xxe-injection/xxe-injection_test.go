package xxe

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

func TestDetectXXEDifferential(t *testing.T) {
	m := "SHIKARI-MARKER-abc123"
	cases := []struct {
		name                          string
		probe, plain, unref, baseline string
		want                          bool
	}{
		{"expansion only", "parsed: " + m, "ok", "ok", "xml endpoint", true},
		{"plain reflection", "echo " + m, "echo " + m, "ok", "xml endpoint", false},
		{"unreferenced reflection", "echo " + m, "ok", "echo " + m, "xml endpoint", false},
		{"baseline contains marker", "parsed: " + m, "ok", "ok", "already " + m, false},
		{"no marker anywhere", "ok", "ok", "ok", "xml endpoint", false},
	}
	for _, tc := range cases {
		if got := detectXXE(tc.probe, tc.plain, tc.unref, tc.baseline, m); got != tc.want {
			t.Errorf("%s: want %v, got %v", tc.name, tc.want, got)
		}
	}
}

func TestIsXMLEndpoint(t *testing.T) {
	if !isXMLEndpoint(discovery.Endpoint{Path: "/api/xml", Params: []string{"q"}}) {
		t.Error("want xml path to count as XML endpoint")
	}
	if !isXMLEndpoint(discovery.Endpoint{Path: "/api/submit", Params: []string{"xml"}}) {
		t.Error("want xml param to count as XML endpoint")
	}
	if isXMLEndpoint(discovery.Endpoint{Path: "/api/json", Params: []string{"q"}}) {
		t.Error("want plain JSON endpoint not to count as XML endpoint")
	}
}

// fakeXMLParser expands a referenced internal entity; anything
// else returns a fixed body (no reflection).
func fakeXMLParser(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query().Get("xml")
	if strings.Contains(v, "<!ENTITY") && strings.Contains(v, "&xxe;") {
		if i := strings.Index(v, `<!ENTITY xxe "`); i >= 0 {
			rest := v[i+len(`<!ENTITY xxe "`):]
			if j := strings.Index(rest, `"`); j > 0 {
				_, _ = w.Write([]byte("parsed entity: " + rest[:j]))
				return
			}
		}
	}
	_, _ = w.Write([]byte("xml endpoint"))
}

func TestHunterRunDifferential(t *testing.T) {
	spec.SetPayloadsApproved(true)
	defer spec.SetPayloadsApproved(false)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/xml", fakeXMLParser)
	// Reflection endpoint: echoes the param verbatim. The old
	// reflection-only hunter minted High here; differential must not.
	mux.HandleFunc("/api/xmlreflect", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("echo: " + r.URL.Query().Get("xml")))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/xml", URL: srv.URL + "/api/xml", Params: []string{"xml"}},
		{Method: "GET", Path: "/api/xmlreflect", URL: srv.URL + "/api/xmlreflect", Params: []string{"xml"}},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)

	got, _ := Hunter{}.Run(c, inv, scope)
	if len(got) != 1 {
		t.Fatalf("want exactly 1 candidate (parser only, reflection rejected), got %d: %+v", len(got), got)
	}
	cd := got[0]
	if cd.Module != "bc_xxe-injection" || cd.Severity != "Medium" || cd.CWE != "CWE-611" {
		t.Fatalf("want bc_xxe-injection/Medium/CWE-611, got %+v", cd)
	}
	if cd.ID != "EV-BC45-001" {
		t.Fatalf("want ID EV-BC45-001, got %q", cd.ID)
	}
	if ok, why := (Hunter{}).Reconfirm(c, cd); !ok {
		t.Fatalf("want reconfirm to reproduce differential: %s", why)
	}
	// Legacy reflection-only candidate never reconfirms.
	legacy := core.Candidate{Module: "bc_xxe-injection", URL: srv.URL + "/api/xmlreflect?xml=%3C%21ENTITY+xxe+%22SHIKARI-MARKER%22%3E"}
	if ok, _ := (Hunter{}).Reconfirm(c, legacy); ok {
		t.Fatal("want legacy reflection candidate to not reconfirm")
	}
	m := Hunter{}.Meta()
	if m.ID != "BC45" || m.Slug != "xxe-injection" || m.Mode != "probe" || m.Ceiling != "Medium" {
		t.Fatalf("bad meta: %+v", m)
	}
}

func TestHunterRunGateDeniedSendsNothing(t *testing.T) {
	spec.SetPayloadsApproved(false)
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte("xml endpoint"))
	}))
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/xml", URL: srv.URL + "/api/xml", Params: []string{"xml"}},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	got, skips := Hunter{}.Run(core.NewClient(scope), inv, scope)
	if len(got) != 0 || hits != 0 || len(skips) == 0 {
		t.Fatalf("gate denied must send nothing: got=%v hits=%d skips=%v", got, hits, skips)
	}
}
