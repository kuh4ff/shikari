package orchestrate

import (
	"context"
	"strings"
	"testing"
	"time"
)

// plan/82: public-archive fallbacks (gau, waybackurls) must skip
// loopback/private targets fast — the archives hold no URLs for
// them, and on a slow network each burned its whole step budget
// (5m) before js-chunk-parse got a turn, stalling the DAG past
// the test timeout (seen live: TestRunOrchestratedDiscoverTwinAdapters
// and TestDemoTwinKatanaZeroFallback both hung on gau).
func TestArchiveFallbacksSkippedForLoopback(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "127.0.0.1:8080", "localhost", "::1", "10.0.0.5", "192.168.1.1", "172.16.0.1"} {
		if !isLoopbackOrPrivateHost(host) {
			t.Fatalf("isLoopbackOrPrivateHost(%q) = false, want true", host)
		}
	}
	for _, host := range []string{"kuashal.tech", "example.com", "8.8.8.8", "93.184.216.34", ""} {
		if isLoopbackOrPrivateHost(host) {
			t.Fatalf("isLoopbackOrPrivateHost(%q) = true, want false", host)
		}
	}
	r := &runnerEnv{cfg: Config{Target: "127.0.0.1", BaseURL: "http://127.0.0.1:1"}, base: "http://127.0.0.1:1"}
	st := NewState("127.0.0.1", "http://127.0.0.1:1")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	if _, err := r.gau(ctx, st); err == nil || !strings.Contains(err.Error(), "skipped") {
		t.Fatalf("gau(loopback) err = %v, want a 'skipped' error", err)
	}
	if _, err := r.waybackurls(ctx, st); err == nil || !strings.Contains(err.Error(), "skipped") {
		t.Fatalf("waybackurls(loopback) err = %v, want a 'skipped' error", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("archive skips took %v, want < 2s (must not run the tools)", d)
	}
}
