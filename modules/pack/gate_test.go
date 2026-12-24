package pack

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"shikari/core"
	"shikari/core/gate"
	"shikari/discovery"
)

// Batch 7 confirmation-gate tests: the gate is consulted at each
// Read/write operation site in the pack runners, and each of the
// four decisions behaves as specified. All fixtures run against
// local httptest servers (no twin, no network).

func gateTestScope() *core.Scope {
	return &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD", "POST"}, RateLimitPerSec: 100,
	}
}

func gateWith(t *testing.T, d gate.Decision) (*gate.Gate, core.RunOptions) {
	t.Helper()
	g := gate.New(gate.Options{
		RunID: "pack-gate-test", By: "cli",
		Prompter: gate.FixedPrompter(d),
	})
	return g, core.RunOptions{Gate: g}
}

func TestConsultGateNilAllows(t *testing.T) {
	// Zero RunOptions (no gate attached): the operation runs
	// ungated, exactly as before Batch 7.
	card := gate.NewCard("xss", "stored-probe", "POST", "https://example.com/comment", "text",
		"magic:xss", "<svg/onload=x>", "this will store a payload on the target", true)
	if d := consultGate(core.RunOptions{}, card); !d.Allowed() {
		t.Fatalf("nil gate consult = %v, want allow", d)
	}
}

func TestSSRFDeepGateDenySkipsSink(t *testing.T) {
	var markerHits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/api/fetch", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("url"), "example.com") {
			markerHits.Add(1)
			_, _ = w.Write([]byte("Example Domain"))
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: srv.URL + "/api/fetch?url=x", Params: []string{"url"}},
	}}
	_, opts := gateWith(t, gate.DecisionDeny)
	c := core.NewClient(gateTestScope())
	_, stats, skips := RunSSRFDeepOpts(c, inv, gateTestScope(), true, opts)
	if stats.Probes != 0 {
		t.Fatalf("denied run sent %d probes, want 0", stats.Probes)
	}
	if markerHits.Load() != 0 {
		t.Fatalf("denied run reached the sink with a marker %d time(s), want 0", markerHits.Load())
	}
	found := false
	for _, sk := range skips {
		if strings.Contains(sk, GateDeniedReason) {
			found = true
		}
	}
	if !found {
		t.Fatalf("want a %q skip, got %v", GateDeniedReason, skips)
	}
}

func TestSSRFDeepGateAllowOnceRuns(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/fetch", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("url"), "example.com") {
			_, _ = w.Write([]byte("Example Domain"))
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: srv.URL + "/api/fetch?url=x", Params: []string{"url"}},
	}}
	_, opts := gateWith(t, gate.DecisionAllowOnce)
	c := core.NewClient(gateTestScope())
	cands, stats, _ := RunSSRFDeepOpts(c, inv, gateTestScope(), true, opts)
	if stats.Probes == 0 {
		t.Fatalf("allowed run sent 0 probes, want > 0")
	}
	if len(cands) == 0 {
		t.Fatalf("allowed run produced 0 candidates, want >= 1 (server fetches the marker)")
	}
}

func TestXSSDeepGateDenySkipsStored(t *testing.T) {
	var storedSubmits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/comment", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			// The stored payload is the only probe value equal
			// to "<svg/onload=SHIKARI_XSS_7x9>": the reflect
			// step sends the bare marker (this server never
			// echoes, so no context payload is ever built).
			// PostForm URL-encodes the value, so decode the
			// form body before comparing.
			body, _ := io.ReadAll(r.Body)
			vals, _ := url.ParseQuery(string(body))
			if strings.HasPrefix(vals.Get("text"), "<svg/onload=SHIKARI_XSS_7x9") {
				storedSubmits.Add(1)
			}
		}
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: srv.URL + "/comment", Forms: []discovery.Form{
			{Action: "/comment", Method: "POST", Inputs: []string{"text"}},
		}},
	}}
	_, opts := gateWith(t, gate.DecisionDeny)
	c := core.NewClient(gateTestScope())
	_, stats, skips := RunXSSDeepOpts(c, inv, gateTestScope(), true, "", opts)
	if stats.StoredHits != 0 {
		t.Fatalf("denied run stored %d hit(s), want 0", stats.StoredHits)
	}
	if storedSubmits.Load() != 0 {
		t.Fatalf("denied run submitted the stored payload %d time(s), want 0", storedSubmits.Load())
	}
	found := false
	for _, sk := range skips {
		if strings.Contains(sk, GateDeniedReason) {
			found = true
		}
	}
	if !found {
		t.Fatalf("want a %q skip, got %v", GateDeniedReason, skips)
	}
}

func TestXSSDeepGateAllowOnceSubmitsStored(t *testing.T) {
	var storedSubmits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/comment", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			body, _ := io.ReadAll(r.Body)
			vals, _ := url.ParseQuery(string(body))
			if strings.HasPrefix(vals.Get("text"), "<svg/onload=SHIKARI_XSS_7x9") {
				storedSubmits.Add(1)
			}
		}
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: srv.URL + "/comment", Forms: []discovery.Form{
			{Action: "/comment", Method: "POST", Inputs: []string{"text"}},
		}},
	}}
	_, opts := gateWith(t, gate.DecisionAllowOnce)
	c := core.NewClient(gateTestScope())
	_, _, _ = RunXSSDeepOpts(c, inv, gateTestScope(), true, "", opts)
	if storedSubmits.Load() == 0 {
		t.Fatalf("allowed run never submitted the stored payload, want >= 1")
	}
}

func TestXSSDeepGateDenyStopStopsRunner(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/comment", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: srv.URL + "/comment", Forms: []discovery.Form{
			{Action: "/comment", Method: "POST", Inputs: []string{"text"}},
		}},
	}}
	g, opts := gateWith(t, gate.DecisionDenyStop)
	c := core.NewClient(gateTestScope())
	_, _, skips := RunXSSDeepOpts(c, inv, gateTestScope(), true, "", opts)
	if !g.Stopped() {
		t.Fatalf("deny-stop did not mark the gate stopped")
	}
	found := false
	for _, sk := range skips {
		if strings.Contains(sk, GateStoppedReason) {
			found = true
		}
	}
	if !found {
		t.Fatalf("want a %q skip, got %v", GateStoppedReason, skips)
	}
}

// mysqlFixture answers like a MySQL-backed endpoint: a single
// quote yields a MySQL syntax error, an extractvalue payload
// yields the fixed marker in the error text, anything else is a
// normal page.
func mysqlFixture() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("id")
		switch {
		case strings.Contains(v, "extractvalue"):
			_, _ = w.Write([]byte("error: X SHIKARI_EXTRACT_7x9 Y"))
		case strings.Contains(v, "'"):
			_, _ = w.Write([]byte("You have an error in your SQL syntax near ''"))
		default:
			_, _ = w.Write([]byte("ok results"))
		}
	})
	return httptest.NewServer(mux)
}

func TestSQLIDeepGateDenySkipsExtract(t *testing.T) {
	srv := mysqlFixture()
	defer srv.Close()
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: srv.URL + "/search?id=x", Params: []string{"id"}},
	}}
	_, opts := gateWith(t, gate.DecisionDeny)
	c := core.NewClient(gateTestScope())
	_, stats, skips := RunSQLIDeepOpts(c, inv, gateTestScope(), true, "", opts)
	if stats.ErrorHits == 0 {
		t.Fatalf("error detection (Read) should still confirm, got 0 error hits")
	}
	if stats.ExtractHits != 0 {
		t.Fatalf("denied run extracted %d time(s), want 0", stats.ExtractHits)
	}
	found := false
	for _, sk := range skips {
		if strings.Contains(sk, GateDeniedReason) {
			found = true
		}
	}
	if !found {
		t.Fatalf("want a %q skip, got %v", GateDeniedReason, skips)
	}
}

func TestSQLIDeepGateAllowOnceRunsExtract(t *testing.T) {
	srv := mysqlFixture()
	defer srv.Close()
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: srv.URL + "/search?id=x", Params: []string{"id"}},
	}}
	_, opts := gateWith(t, gate.DecisionAllowOnce)
	c := core.NewClient(gateTestScope())
	_, stats, _ := RunSQLIDeepOpts(c, inv, gateTestScope(), true, "", opts)
	if stats.ExtractHits == 0 {
		t.Fatalf("allowed run extracted 0 time(s), want >= 1")
	}
}

func TestPostProbeGateDenySkipsRoute(t *testing.T) {
	var posts atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/api/note", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			posts.Add(1)
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "POST", Path: "/api/note", URL: srv.URL + "/api/note", JSONFields: []string{"body"}},
	}}
	_, opts := gateWith(t, gate.DecisionDeny)
	c := core.NewClient(gateTestScope())
	_, stats, skips := RunPostProbeOpts(c, inv, gateTestScope(), t.TempDir(), true, opts)
	if stats.Points == 0 {
		t.Fatalf("fixture produced 0 POST points — test is vacuous")
	}
	if posts.Load() != 0 {
		t.Fatalf("denied run sent %d POST(s), want 0", posts.Load())
	}
	found := false
	for _, sk := range skips {
		if strings.Contains(sk, GateDeniedReason) {
			found = true
		}
	}
	if !found {
		t.Fatalf("want a %q skip, got %v", GateDeniedReason, skips)
	}
}
