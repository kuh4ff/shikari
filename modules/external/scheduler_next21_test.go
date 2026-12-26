package external

import "testing"

// NEXT21: latest shard verdict wins -- a partial after a done
// (old nuclei not-installed marked done) must allow retry.
func TestSchedulerLatestVerdictNext21(t *testing.T) {
	dir := t.TempDir()
	s := OpenScheduler(dir)
	s.Mark("nuclei", "done", "")
	if !OpenScheduler(dir).Done("nuclei") {
		t.Fatal("done shard must resume-skip")
	}
	s2 := OpenScheduler(dir)
	s2.Mark("nuclei", "partial", "nuclei not installed")
	if OpenScheduler(dir).Done("nuclei") {
		t.Fatal("partial after done must clear done (retry next hunt)")
	}
	if s2.Done("nuclei") {
		t.Fatal("in-memory done must clear on partial")
	}
	s2.Mark("nuclei", "done", "")
	if !OpenScheduler(dir).Done("nuclei") {
		t.Fatal("done after partial must resume-skip again")
	}
}
