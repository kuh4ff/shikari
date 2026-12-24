package phasebudget

import (
	"strings"
	"testing"
	"time"
)

// next20261222: discover ran 1755s vs 720s cap. Essential
// crawl/JS items must not start past Cap+EssentialCap.
func TestNextDiscoverHardDeadline(t *testing.T) {
	b := New("discover", 12*time.Minute, 3*time.Minute)
	if b.HardCap() != 17*time.Minute {
		t.Fatalf("HardCap=%s want 17m", b.HardCap())
	}
	b.started = time.Now().Add(-18 * time.Minute)
	if b.Allow("katana") {
		t.Fatal("crawl essential started past hard deadline")
	}
	if r := b.SkipReasonFor("katana"); !strings.Contains(r, "/hard") {
		t.Fatalf("reason=%q want hard deadline", r)
	}
	if b.Allow("subjs") {
		t.Fatal("JS essential started past hard deadline")
	}
	// Inside hard deadline essential still runs past phase cap.
	b2 := New("discover", 12*time.Minute, 3*time.Minute)
	b2.started = time.Now().Add(-13 * time.Minute)
	if !b2.Allow("katana") {
		t.Fatal("essential inside hard deadline must run")
	}
}
