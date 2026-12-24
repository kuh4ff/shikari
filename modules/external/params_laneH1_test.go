package external

import (
	"errors"
	"strings"
	"testing"
)

// P7 (Lane H1): arjun upstream crash isolation. One endpoint
// crashing arjun (AttributeError status_code, v2.2.7 non-200
// target) must not kill the batch: the rest scan, the crashed
// endpoint is named. Non-crash errors and all-crash still error.
func TestArjunCrashIsolationLaneH1(t *testing.T) {
	crash := errors.New("arjun failed: exit status 1 (AttributeError: 'dict' object has no attribute 'status_code')")
	scan := func(batch []string) ([]ArjunFinding, error) {
		for _, u := range batch {
			if strings.Contains(u, "bad") {
				return nil, crash
			}
		}
		var out []ArjunFinding
		for _, u := range batch {
			out = append(out, ArjunFinding{URL: u, Params: []string{"id"}})
		}
		return out, nil
	}
	targets := []string{"https://lab.example/a", "https://lab.example/bad", "https://lab.example/c"}
	findings, crashed, err := arjunScanWithIsolation(targets, scan)
	if err != nil {
		t.Fatalf("isolation err=%v want nil", err)
	}
	if len(findings) != 2 {
		t.Fatalf("findings=%d want 2 (good endpoints scanned)", len(findings))
	}
	if len(crashed) != 1 || !strings.Contains(crashed[0], "bad") {
		t.Fatalf("crashed=%v want [bad endpoint]", crashed)
	}
	// All crash: original error, never fake clean.
	_, crashed, err = arjunScanWithIsolation([]string{"https://lab.example/bad1", "https://lab.example/bad2"}, scan)
	if err == nil || len(crashed) != 2 {
		t.Fatalf("all-crash err=%v crashed=%v want error + 2", err, crashed)
	}
	// Non-crash error: no retry storm, error as-is.
	calls := 0
	_, _, err = arjunScanWithIsolation(targets, func(batch []string) ([]ArjunFinding, error) {
		calls++
		return nil, errors.New("arjun timed out after 5m")
	})
	if err == nil || calls != 1 {
		t.Fatalf("non-crash err=%v calls=%d want error + 1 call", err, calls)
	}
	// Clean batch: one call, no crashed.
	calls = 0
	findings, crashed, err = arjunScanWithIsolation(targets[:1], func(batch []string) ([]ArjunFinding, error) {
		calls++
		return scan(batch)
	})
	if err != nil || calls != 1 || len(findings) != 1 || len(crashed) != 0 {
		t.Fatalf("clean err=%v calls=%d findings=%d crashed=%v", err, calls, len(findings), crashed)
	}
	if !isArjunUpstreamCrash(crash) || isArjunUpstreamCrash(errors.New("timeout")) {
		t.Fatal("crash classifier wrong")
	}
}
