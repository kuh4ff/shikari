package external

// Lane J1 fail-first tests: interactsh server derivation +
// poll-window classification, arjun crash detection with stderr,
// dalfox input carrying x8-merged params.

import (
	"errors"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestLaneJ1InteractshServerHost(t *testing.T) {
	cases := map[string]string{
		// Managed payload host: correlation label + server.
		"dcgmjnmmq8frtamfbhfggbaxp1sb8ashk.oast.fun": "oast.fun",
		"abc123.interact.example.com":                "interact.example.com",
		// Already a server host: unchanged.
		"oast.fun":    "oast.fun",
		"oast.pro":    "oast.pro",
		"example.com": "example.com",
	}
	for in, want := range cases {
		if got := interactshServerHost(in); got != want {
			t.Errorf("interactshServerHost(%q)=%q want %q", in, got, want)
		}
	}
}

// A daemon poll that registers and then hits the window timeout
// is a completed poll with partial harvest, not a failure. A
// poll that never registers is a failure.
func TestLaneJ1InteractshPollClassification(t *testing.T) {
	registered := "[INF] Listing 1 payload for OOB Testing\n[INF] abc.oast.fun\n"
	if !interactshPollCompleted(true, registered, 0) {
		t.Error("timeout after registration must classify poll-window-complete")
	}
	if interactshPollCompleted(true, "connection refused", 0) {
		t.Error("timeout without registration must not classify complete")
	}
	if !interactshPollCompleted(false, registered, 2) {
		t.Error("clean exit with callbacks must classify complete")
	}
}

// Arjun 0.144 crash: traceback on stderr, stdout tail is chunk
// progress. The scan error must carry stderr so the isolation
// detector fires; stdout-only error was the root cause.
func TestLaneJ1ArjunCrashErrorCarriesStderr(t *testing.T) {
	stdout := []byte("Scanning 2/10: https://example.test/_next/image\n Probing the target for stability\n")
	stderr := []byte("Traceback (most recent call last):\nAttributeError: 'dict' object has no attribute 'status_code'\n")
	err := arjunScanError(stdout, stderr, errors.New("exit status 1"))
	if !isArjunUpstreamCrash(err) {
		t.Fatalf("isArjunUpstreamCrash(%v)=false; isolation would never fire", err)
	}
	if !strings.Contains(err.Error(), "status_code") {
		t.Fatalf("error lost stderr: %v", err)
	}
	// Legacy stdout-only shape (0.144): isolation must still
	// fire on a batch scan failure, never depend on stderr
	// classification alone.
	legacy := errors.New("arjun failed: exit status 1 (Scanning 2/10: https://example.test/_next/image Probing the target for stability)")
	if !isArjunUpstreamCrash(legacy) {
		t.Fatalf("legacy batch-failure error must isolate per-endpoint: %v", legacy)
	}
	// Missing binary is not a crash: no pointless retries.
	if isArjunUpstreamCrash(errors.New("arjun not installed")) {
		t.Fatal("missing binary must not classify as upstream crash")
	}
}

// x8 merges a discovered param into ep.Params; the endpoint URL
// still carries only the old query. Dalfox input must include
// the merged param or the x8 feed never reaches the scan.
func TestLaneJ1ParamURLsCarryMergedParams(t *testing.T) {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/search", URL: "https://example.test/search?q=x",
			Params: []string{"q", "debug"}},
	}}
	urls := paramURLs(inv, 5)
	if len(urls) != 1 {
		t.Fatalf("urls=%v want 1", urls)
	}
	if !strings.Contains(urls[0], "debug=shikari") {
		t.Fatalf("paramURL %q missing x8-merged param debug", urls[0])
	}
	if !strings.Contains(urls[0], "q=x") {
		t.Fatalf("paramURL %q lost original q=x", urls[0])
	}
}
