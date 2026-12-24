package external

import "testing"

// next2 scheduler coverage: all tail tools checkpoint,
// resume reads done shards.
func TestNext2SchedulerCoverage(t *testing.T) {
	dir := t.TempDir()
	s := OpenScheduler(dir)
	for _, tool := range []string{"nuclei", "dalfox", "gxss", "airixss", "trufflehog", "jsluice", "jsleak", "jsubfinder", "gitleaks", "afrog", "xsser", "xsstrike"} {
		s.Mark(tool, "running", "")
		s.Mark(tool, "done", "")
	}
	s.Mark("crlfuzz", "running", "")
	s.Mark("crlfuzz", "partial", "")
	sum := s.Summary()
	if sum["done"] != 12 || sum["partial"] != 1 {
		t.Errorf("summary %v want done=12 partial=1", sum)
	}
	s2 := OpenScheduler(dir)
	if !s2.Done("xsstrike") || s2.Done("crlfuzz") {
		t.Error("resume: done shard must skip, partial must resume")
	}
}
