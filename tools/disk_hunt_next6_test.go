package tools

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Fixture: simulated free-space values, no real disk touched.
// Pins the next6 invariants: below threshold only the
// optional tail defers (named), core never aborts, candidate
// evidence never capped; at/above threshold nothing defers.
func TestHuntDiskPreflightFixture(t *testing.T) {
	below := HuntDiskPreflight(776 * 1024 * 1024) // 0.157 audit-time D: free
	if !below.DeferOptionalTail {
		t.Fatalf("776MB free: DeferOptionalTail=false, want true (%+v)", below)
	}
	if below.CoreAbort || below.CandidateEvidenceCapped {
		t.Fatalf("776MB free: core-abort/candidate-cap must stay false (%+v)", below)
	}
	for _, want := range []string{"named-deferred", "core hunt continues", "candidate evidence uncapped", "gowitness"} {
		if !strings.Contains(below.Reason, want) {
			t.Errorf("below-threshold reason missing %q: %q", want, below.Reason)
		}
	}
	if d := HuntDiskPreflight(HuntDiskOptionalTailThreshold - 1); !d.DeferOptionalTail {
		t.Errorf("threshold-1: want defer (%+v)", d)
	}
	for _, free := range []uint64{HuntDiskOptionalTailThreshold, 43 << 30} {
		d := HuntDiskPreflight(free)
		if d.DeferOptionalTail || d.CoreAbort || d.CandidateEvidenceCapped {
			t.Errorf("free=%d: nothing may defer/abort/cap (%+v)", free, d)
		}
	}
	if !IsHuntOptionalTailTool("gowitness") {
		t.Error("gowitness must be the optional-tail tool")
	}
	for _, core := range []string{"nuclei", "httpx", "katana", "sqlmap"} {
		if IsHuntOptionalTailTool(core) {
			t.Errorf("core tool %q must never be disk-deferrable", core)
		}
	}
}

// Unknown free space (bad dir) proceeds named, never aborts.
func TestHuntDiskPreflightAtUnknownProceeds(t *testing.T) {
	d := HuntDiskPreflightAt(filepath.Join(os.TempDir(), "shikari-next6-no-such-dir-xyz"))
	if d.DeferOptionalTail || d.CoreAbort || d.CandidateEvidenceCapped {
		t.Fatalf("unknown free space must proceed without abort/cap (%+v)", d)
	}
	if !strings.Contains(d.Reason, "unknown") {
		t.Errorf("reason must name the unknown: %q", d.Reason)
	}
	// Real dir: decision must agree with the pure function.
	dir := t.TempDir()
	free, err := diskFreeBytes(dir)
	if err != nil {
		t.Fatalf("diskFreeBytes(%s): %v", dir, err)
	}
	if got, want := HuntDiskPreflightAt(dir), HuntDiskPreflight(free); got != want {
		t.Errorf("PreflightAt=%+v want %+v", got, want)
	}
}
