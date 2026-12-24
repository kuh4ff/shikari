package phasebudget

import (
	"testing"
	"time"
)

// Lane J2: webanalyze must survive the discover phase cap like
// the rest of fingerprint core, but stay bounded by the 3m
// fingerprint window. gobuster/cdnstrip fallback gates must be
// reached even past the cap so their named superseded/signal
// record exists. A plain optional-tail tool still defers.
func TestLaneJ2WebanalyzeEssentialAndFallbackExempt(t *testing.T) {
	if !IsEssential("webanalyze") || !FingerprintTools["webanalyze"] {
		t.Fatal("webanalyze must be essential fingerprint core")
	}
	b := New("discover", 12*time.Minute, 3*time.Minute)
	b.started = time.Now().Add(-30 * time.Minute) // 0.144 run shape
	if !b.Allow("webanalyze") {
		t.Fatal("webanalyze deferred by phase cap; fingerprint core must run")
	}
	if !b.Allow("gobuster") || !b.Allow("cdnstrip") {
		t.Fatal("fallback tools must reach their runner gate past the cap")
	}
	if b.Allow("cewl") {
		t.Fatal("plain optional-tail tool must still defer past the cap")
	}
	for _, d := range b.Deferred() {
		if d == "webanalyze" || d == "gobuster" || d == "cdnstrip" {
			t.Fatalf("%s in deferred list %v", d, b.Deferred())
		}
	}
	// Fingerprint window still bounds webanalyze: first
	// fingerprint item 10m ago => deferred with fingerprint
	// reason, never unbounded.
	b2 := New("discover", 12*time.Minute, 3*time.Minute)
	b2.started = time.Now().Add(-30 * time.Minute)
	b2.fpStarted = time.Now().Add(-10 * time.Minute)
	if b2.Allow("webanalyze") {
		t.Fatal("webanalyze ran past the fingerprint window")
	}
	if r := b2.SkipReasonFor("webanalyze"); r == "" {
		t.Fatal("webanalyze fingerprint deferral must carry a named reason")
	}
}
