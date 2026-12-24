package hpp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestDetectHPP(t *testing.T) {
	cases := []struct {
		name, dup, s1, s2 string
		want              bool
	}{
		{"hit differs from both", "id=1,2", "id=1", "id=2", true},
		{"miss matches first", "id=1", "id=1", "id=2", false},
		{"miss matches second", "id=2", "id=1", "id=2", false},
		{"miss all equal", "same", "same", "same", false},
		{"empty bodies", "", "", "", false},
		// Per-request noise only (plan/43 §4): the live site embeds
		// Sentry telemetry in every page, so two fetches of the same
		// URL differ in sentry-trace / trace_id / sample_rand. A
		// diff of ONLY those tokens is not HPP — BC20-001 was a
		// false positive of exactly this.
		{"noise only: sentry-trace differs", `<meta name="sentry-trace" content="aaaa1111-aaaa-1"/>id=1`, `<meta name="sentry-trace" content="bbbb2222-bbbb-1"/>id=1`, `<meta name="sentry-trace" content="cccc3333-cccc-1"/>id=2`, false},
		{"noise only: baggage trace_id + sample_rand differ", `sentry-trace_id=aaaa,sentry-sample_rand=0.80,id=1`, `sentry-trace_id=bbbb,sentry-sample_rand=0.72,id=1`, `sentry-trace_id=cccc,sentry-sample_rand=0.91,id=2`, false},
		{"noise only: nonce differs", `<script nonce="aaaa">id=1</script>`, `<script nonce="bbbb">id=1</script>`, `<script nonce="cccc">id=2</script>`, false},
		{"real diff survives normalisation", `<meta name="sentry-trace" content="aaaa-1"/>id=1,2`, `<meta name="sentry-trace" content="bbbb-1"/>id=1`, `<meta name="sentry-trace" content="cccc-1"/>id=2`, true},
		// Query echo only (plan/43 §4 follow-up): a Next.js page
		// echoes the raw query ("?id=1&id=2") and the parsed
		// searchParams ("id":["1","2"]) in its RSC payload. That
		// echo is not HPP — the server parsed both values
		// consistently. Only a diff OUTSIDE the echo counts.
		{"echo only: raw query + searchParams JSON", `page "q":"?id=1&id=2" "id":["1","2"] end`, `page "q":"?id=1" "id":"1" end`, `page "q":"?id=2" "id":"2" end`, false},
		{"echo only: escaped __PAGE__ form", `__PAGE__?{\"id\":[\"1\",\"2\"]}`, `__PAGE__?{\"id\":\"1\"}`, `__PAGE__?{\"id\":\"2\"}`, false},
		{"echo only: u0026 query form", `?id=1\u0026id=2`, `?id=1`, `?id=2`, false},
		{"real diff beyond the echo", `page "q":"?id=1&id=2" ADMIN-PANEL`, `page "q":"?id=1" normal`, `page "q":"?id=2" normal`, true},
	}
	for _, tc := range cases {
		if got := detectHPP(tc.dup, tc.s1, tc.s2, "id", "1", "2"); got != tc.want {
			t.Errorf("%s: want %v, got %v", tc.name, tc.want, got)
		}
	}
}

func TestDupURL(t *testing.T) {
	u := dupURL("http://127.0.0.1/item", "id", "1", "2")
	if !strings.Contains(u, "id=1&id=2") {
		t.Fatalf("want duplicated param in URL, got %q", u)
	}
}

func TestHunterRun(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/item", func(w http.ResponseWriter, r *http.Request) {
		ids := r.URL.Query()["id"]
		if len(ids) > 1 {
			_, _ = w.Write([]byte("id=" + strings.Join(ids, ",")))
			return
		}
		_, _ = w.Write([]byte("id=" + r.URL.Query().Get("id")))
	})
	// Clean route: always uses the first value, so dup == single.
	mux.HandleFunc("/info", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("id=" + r.URL.Query().Get("id")))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/item", URL: srv.URL + "/item", Params: []string{"id"}},
		{Method: "GET", Path: "/info", URL: srv.URL + "/info", Params: []string{"id"}},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)

	got, _ := Hunter{}.Run(c, inv, scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	cd := got[0]
	if cd.Module != "bc_http-parameter-pollution" || cd.Severity != "Low" || cd.CWE != "CWE-235" {
		t.Fatalf("want bc_http-parameter-pollution/Low/CWE-235, got %+v", cd)
	}
	if cd.ID != "EV-BC20-001" {
		t.Fatalf("want ID EV-BC20-001, got %q", cd.ID)
	}
	if !strings.Contains(cd.URL, "/item?") || !strings.Contains(cd.URL, "id=1&id=2") {
		t.Fatalf("want duplicated-param hit on /item, got URL %q", cd.URL)
	}
	if ok, _ := (Hunter{}).Reconfirm(c, cd); !ok {
		t.Fatal("want reconfirm to reproduce the HPP diff")
	}
	clean := core.Candidate{Module: "bc_http-parameter-pollution", URL: srv.URL + "/info?id=1&id=2"}
	if ok, _ := (Hunter{}).Reconfirm(c, clean); ok {
		t.Fatal("want reconfirm false on the clean route")
	}
	m := Hunter{}.Meta()
	if m.ID != "BC20" || m.Slug != "http-parameter-pollution" || m.Mode != "probe" {
		t.Fatalf("bad meta: %+v", m)
	}
}
