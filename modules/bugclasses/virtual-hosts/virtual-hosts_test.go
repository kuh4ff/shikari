package vhosts

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func testClient(t *testing.T) *core.Client {
	t.Helper()
	s := &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1", "admin.127.0.0.1", "internal.127.0.0.1"}, // deepwave: Host override must itself be in scope
		AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100,
	}
	return core.NewClient(s)
}

func TestVhostDiffers(t *testing.T) {
	mk := func(status int, body string) *core.Result {
		return &core.Result{Status: status, Body: body, BodyLength: len(body)}
	}
	cases := []struct {
		name     string
		baseline *core.Result
		probed   *core.Result
		want     bool
	}{
		{"identical", mk(200, "default site"), mk(200, "default site"), false},
		{"different content", mk(200, "default site"), mk(200, "admin panel"), true},
		{"different status", mk(200, "ok"), mk(301, "moved"), true},
		// A probed 4xx/5xx means the alternate host serves
		// nothing (plan/39: Cloudflare 530 for an unconfigured
		// host) — not a vhost candidate.
		{"probed error status", mk(200, "ok"), mk(530, "error"), false},
		{"probed 404", mk(200, "ok"), mk(404, "not found"), false},
		// Baseline-contains-signal: bodies differ only in digits
		// (timestamp/counter) — dynamic content, not a vhost diff.
		{"digits-only diff", mk(200, "visits: 42"), mk(200, "visits: 43"), false},
		// Volatile telemetry IDs only (plan/50): a Sentry trace
		// ID that changes every fetch is not a vhost diff.
		{"sentry-trace only diff", mk(200, `<meta name="sentry-trace" content="18342fc63013bb3e990e6f62138fb175-4c6cf015b724edab-1"/>default site`),
			mk(200, `<meta name="sentry-trace" content="8c6db2e8d02864b51c222280afbeb2c7-feb19955068492b4-1"/>default site`), false},
		{"real content diff survives normalisation", mk(200, "default site"), mk(200, "admin panel"), true},
		{"nil probed", mk(200, "ok"), nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := vhostDiffers(tc.baseline, tc.probed); got != tc.want {
				t.Fatalf("vhostDiffers = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestVhostNames(t *testing.T) {
	got := vhostNames("kuashal.tech")
	want := []string{"admin.kuashal.tech", "internal.kuashal.tech", "localhost"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	// A target with a port must not leak the port into the vhost names.
	got = vhostNames("127.0.0.1:8080")
	if got[0] != "admin.127.0.0.1" {
		t.Fatalf("port leaked into vhost name: %v", got)
	}
	// No third-party host may ever appear.
	for _, h := range vhostNames("kuashal.tech") {
		if !strings.HasSuffix(h, "kuashal.tech") && h != "localhost" {
			t.Fatalf("third-party host in vhost list: %q", h)
		}
	}
}

func TestRun(t *testing.T) {
	// The server differentiates on r.Host: admin.<host> gets an
	// admin page, everything else the default site. The client now
	// really sends the alternate Host (GetWithHost), so Run must
	// emit exactly one candidate for the differentiating route and
	// none for the uniform route.
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Host, "admin.") {
			_, _ = w.Write([]byte("admin panel"))
			return
		}
		_, _ = w.Write([]byte("default site"))
	})
	mux.HandleFunc("/clean", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("default site"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	inv := discovery.Inventory{
		Target: "127.0.0.1",
		Endpoints: []discovery.Endpoint{
			{Method: "GET", Path: "/", URL: srv.URL + "/"},
			{Method: "GET", Path: "/clean", URL: srv.URL + "/clean"},
		},
	}
	c := testClient(t)
	got, _ := Hunter{}.Run(c, inv, c.Scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate (admin vhost differs), got %+v", got)
	}
	if got[0].ID != "EV-BC41-001" || got[0].Module != "bc_virtual-hosts" || got[0].Severity != "Low" {
		t.Fatalf("bad candidate: %+v", got[0])
	}
	// Reconfirm must reproduce the diff.
	if ok, why := (Hunter{}).Reconfirm(c, got[0]); !ok {
		t.Fatalf("Reconfirm = false, want true (%s)", why)
	}
}

func TestRunClean(t *testing.T) {
	// Uniform server: no Host-driven diff anywhere — zero
	// candidates, and the skip note must say inconclusive, not clean.
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("default site"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	inv := discovery.Inventory{
		Target: "127.0.0.1",
		Endpoints: []discovery.Endpoint{
			{Method: "GET", Path: "/", URL: srv.URL + "/"},
		},
	}
	c := testClient(t)
	got, skips := Hunter{}.Run(c, inv, c.Scope)
	if len(got) != 0 {
		t.Fatalf("want 0 candidates on uniform server, got %+v", got)
	}
	found := false
	for _, s := range skips {
		if strings.Contains(s, "inconclusive") {
			found = true
		}
	}
	if !found {
		t.Fatalf("want inconclusive skip note, got %v", skips)
	}
}

func TestIsLoopbackTarget(t *testing.T) {
	for _, tc := range []struct {
		target string
		want   bool
	}{
		{"127.0.0.1", true},
		{"127.0.0.1:8080", true},
		{"localhost", true},
		{"localhost:3000", true},
		{"::1", true},
		{"kuashal.tech", false},
		{"192.168.1.1", false},
		{"example.com", false},
	} {
		if got := isLoopbackTarget(tc.target); got != tc.want {
			t.Errorf("isLoopbackTarget(%q) = %v, want %v", tc.target, got, tc.want)
		}
	}
}

// A non-loopback target must never emit "probe failed for Host
// localhost" lines (plan/50): the client guard refuses that
// override, so Run skips it once with a reason instead.
func TestRunSkipsLocalhostForNonLoopback(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("default site"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	inv := discovery.Inventory{
		Target: "kuashal.tech",
		Endpoints: []discovery.Endpoint{
			{Method: "GET", Path: "/", URL: srv.URL + "/"},
		},
	}
	// Scope target is non-loopback, but the client points at the
	// test server: build the client against the server's host and
	// pass a non-loopback scope for the Run call.
	c := testClient(t)
	scope := &core.Scope{
		Target: "kuashal.tech", InScope: []string{"kuashal.tech", "127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100,
	}
	_, skips := Hunter{}.Run(c, inv, scope)
	skipped := false
	for _, s := range skips {
		if strings.Contains(s, "probe failed for Host localhost") {
			t.Fatalf("want no per-endpoint localhost failure, got %v", skips)
		}
		if strings.Contains(s, "Host localhost not probed") {
			skipped = true
		}
	}
	if !skipped {
		t.Fatalf("want one localhost-skip note, got %v", skips)
	}
}
