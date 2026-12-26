package tools

import "testing"

// NEXT22: fs_free below want is proven short even when the
// capped probe reservation succeeded (423 MB-free tmpfs,
// 500 MB floor live gap: preflight said ok-capped, then
// CheckDisk refused both installs).
func TestProbeWritableFSFreeBelowWantNext22(t *testing.T) {
	dir := t.TempDir()
	// Want far above any real fs_free: capped probe may
	// reserve, but verdict must be Short/disk-full, never
	// ok-capped-not-short.
	p := ProbeWritable(dir, 1<<42)
	if !p.Short() || p.Kind != "disk-full" {
		t.Fatalf("absurd want probe = %+v, want Short disk-full", p)
	}
	if p.Writable > probeCap {
		t.Fatalf("probe reserved above cap: %+v", p)
	}
	// Roomy small want stays ok/not-short.
	p2 := ProbeWritable(dir, 4<<20)
	if p2.Kind != "ok" || p2.Short() {
		t.Fatalf("roomy probe = %+v", p2)
	}
}

// NEXT22: floor refusal classifies disk-full so the
// 3-consecutive named abort fires instead of grind.
func TestFloorRefusalIsDiskFullNext22(t *testing.T) {
	err := checkFreeBytes(423 * 1024 * 1024)
	if err == nil || !IsDiskFullError(err) || !IsSpaceErr(err) {
		t.Fatalf("floor refusal not disk-full class: %v", err)
	}
}
