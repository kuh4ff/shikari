package procguard

import (
	"os"
	"strings"
	"testing"
)

// TestProcguardRefusesSelfKillLaneB is the silent-exit P0
// regression (24 Dec 2026): the pipeline process died
// mid-xpath-deep with exit code 1 and no error line -- the
// exact shape of TerminateJobObject(job, 1) / taskkill /F
// landing on shikari itself. No procguard path may arm or
// fire a tree kill rooted at this process; a pid mix-up must
// be a named refusal, and this test process must stay alive.
func TestProcguardRefusesSelfKillLaneB(t *testing.T) {
	self := os.Getpid()
	if err := KillTreePID(self); err == nil || !strings.Contains(err.Error(), "itself") {
		t.Fatalf("KillTreePID(self) must refuse named, got %v", err)
	}
	g := &Guard{pid: self}
	if err := g.KillTree(); err == nil || !strings.Contains(err.Error(), "itself") {
		t.Fatalf("KillTree(self) must refuse named, got %v", err)
	}
	if err := g.Close(); err == nil || !strings.Contains(err.Error(), "itself") {
		t.Fatalf("Close(self) must refuse named, got %v", err)
	}
	if err := refuseSelfPID(self, "Attach"); err == nil {
		t.Fatal("refuseSelfPID(self) must refuse")
	}
	if err := refuseSelfPID(self+100000, "Attach"); err != nil {
		t.Fatalf("refuseSelfPID(other) must pass, got %v", err)
	}
	if err := refuseSelfPID(0, "Attach"); err != nil {
		t.Fatalf("refuseSelfPID(0) must pass (no pid yet), got %v", err)
	}
}
