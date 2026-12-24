package external

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// Lane L (0.145 girawat): arjun isolation under a total
// deadline defers unstarted endpoints by name instead of
// scanning past the watchdog into the payload phase.
func TestArjunIsolationDeadlineLaneL(t *testing.T) {
	crash := errors.New("arjun failed: exit status 1 (AttributeError: 'dict' object has no attribute 'status_code')")
	scan := func(batch []string) ([]ArjunFinding, error) {
		if len(batch) > 1 {
			return nil, crash
		}
		if strings.Contains(batch[0], "bad") {
			return nil, crash
		}
		return []ArjunFinding{{URL: batch[0], Params: []string{"id"}}}, nil
	}
	targets := []string{"https://lab.example/a", "https://lab.example/bad", "https://lab.example/c", "https://lab.example/d"}
	// Deadline already passed: every single deferred, named.
	findings, crashed, deferred, err := arjunScanWithIsolationDeadline(targets, scan, time.Now().Add(-time.Second))
	if err != nil {
		t.Fatalf("deadline isolation err=%v want nil (deferred named)", err)
	}
	if len(findings) != 0 || len(crashed) != 0 || len(deferred) != len(targets) {
		t.Fatalf("findings=%d crashed=%v deferred=%v want 0/[]/all", len(findings), crashed, deferred)
	}
	// Generous deadline: full isolation, nothing deferred.
	findings, crashed, deferred, err = arjunScanWithIsolationDeadline(targets, scan, time.Now().Add(time.Hour))
	if err != nil || len(findings) != 3 || len(crashed) != 1 || len(deferred) != 0 {
		t.Fatalf("findings=%d crashed=%v deferred=%v err=%v want 3/1/0/nil", len(findings), crashed, deferred, err)
	}
	// Budget env override.
	t.Setenv("SHIKARI_ARJUN_BUDGET_MINUTES", "3")
	if arjunTotalBudget() != 3*time.Minute {
		t.Fatalf("arjunTotalBudget=%s want 3m", arjunTotalBudget())
	}
}
