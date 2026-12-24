package encodingx

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestDetectDoubleEncoded(t *testing.T) {
	cases := []struct {
		name, probe, base string
		want              bool
	}{
		{"hit decoded slash", "echo: SHIKARI-MARKER/test", "echo page", true},
		{"miss still encoded", "echo: SHIKARI-MARKER%2Ftest", "echo page", false},
		{"miss double encoded", "echo: SHIKARI-MARKER%252Ftest", "echo page", false},
		{"miss no marker", "echo: hello", "echo page", false},
		{"baseline contains marker", "echo: SHIKARI-MARKER/test", "echo: SHIKARI-MARKER/test", false},
		{"empty bodies", "", "", false},
	}
	for _, tc := range cases {
		if got := detectDoubleEncoded(tc.probe, tc.base); got != tc.want {
			t.Errorf("%s: want %v, got %v", tc.name, tc.want, got)
		}
	}
}

func TestDetectUnicodeNormalised(t *testing.T) {
	cases := []struct {
		name, probe, base string
		want              bool
	}{
		{"hit normalised", "echo: SHIKARI-MARKER", "echo page", true},
		{"miss echoed raw fullwidth", "echo: ＳHIKARI-MARKER", "echo page", false},
		{"miss no marker", "echo: hello", "echo page", false},
		{"baseline contains marker", "echo: SHIKARI-MARKER", "echo: SHIKARI-MARKER", false},
		{"empty bodies", "", "", false},
	}
	for _, tc := range cases {
		if got := detectUnicodeNormalised(tc.probe, tc.base); got != tc.want {
			t.Errorf("%s: want %v, got %v", tc.name, tc.want, got)
		}
	}
}

func TestHunterRun(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		// Go decodes the query once; this handler decodes a second
		// time, simulating a server that double-decodes.
		v := r.URL.Query().Get("q")
		if decoded, err := url.QueryUnescape(v); err == nil {
			v = decoded
		}
		_, _ = w.Write([]byte("echo: " + v))
	})
	// Clean route: decodes once only, like a normal server.
	mux.HandleFunc("/plain", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("echo: " + r.URL.Query().Get("q")))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/echo", URL: srv.URL + "/echo", Params: []string{"q"}},
		{Method: "GET", Path: "/plain", URL: srv.URL + "/plain", Params: []string{"q"}},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)

	got, _ := Hunter{}.Run(c, inv, scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	cd := got[0]
	// Remaining-B: reflection alone (plain form also reflected by
	// this echo server) is Info; Low needs the blocked-plain
	// differential.
	if cd.Module != "bc_encoding-transformations" || cd.Severity != "Info" || cd.CWE != "CWE-176" {
		t.Fatalf("want bc_encoding-transformations/Info/CWE-176, got %+v", cd)
	}
	if cd.ID != "EV-BC16-001" {
		t.Fatalf("want ID EV-BC16-001, got %q", cd.ID)
	}
	if !strings.Contains(cd.URL, "/echo?") {
		t.Fatalf("want hit on /echo, got URL %q", cd.URL)
	}
	if ok, _ := (Hunter{}).Reconfirm(c, cd); !ok {
		t.Fatal("want reconfirm to reproduce the decoded reflection")
	}
	clean := core.Candidate{Module: "bc_encoding-transformations", URL: srv.URL + "/plain?q=SHIKARI-MARKER%252Ftest"}
	if ok, _ := (Hunter{}).Reconfirm(c, clean); ok {
		t.Fatal("want reconfirm false on the clean route")
	}
	m := Hunter{}.Meta()
	if m.ID != "BC16" || m.Slug != "encoding-transformations" || m.Mode != "probe" {
		t.Fatalf("bad meta: %+v", m)
	}
}
