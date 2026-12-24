package external

import "testing"

// next20261222 scheduler: priority order, checkpoint resume.
func TestNextSchedulerResume(t *testing.T) {
	dir := t.TempDir()
	s := OpenScheduler(dir)
	s.Mark("nuclei", "done", "")
	s.Mark("dalfox", "partial", "deadline")
	s2 := OpenScheduler(dir)
	if !s2.Done("nuclei") {
		t.Fatal("done shard must resume-skip")
	}
	if s2.Done("dalfox") {
		t.Fatal("partial shard must resume, not skip")
	}
	got := OrderShards([]string{"xsser", "dalfox", "nuclei", "gxss"})
	if got[0] != "nuclei" || got[1] != "dalfox" {
		t.Fatalf("priority order %v", got)
	}
	if s2.Summary()["done"] != 1 {
		t.Fatalf("summary %v", s2.Summary())
	}
	// Arjun priced cap + scoring.
	if n := arjunPricedEndpoints(5, 9*60*1e9); n != 3 {
		t.Fatalf("priced endpoints=%d want 3", n)
	}
}
