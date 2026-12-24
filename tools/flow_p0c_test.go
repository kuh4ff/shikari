package tools

import (
	"strings"
	"testing"
)

// Flow P0.1/P0.2: fragments absent from base cannot widen
// scope (cariddi -intensive, katana -aff/-fs rdn) or set
// vendor rate (katana -rl 150, threads 50).
func TestFlowP0ApplyFragmentsScopeRateGuard(t *testing.T) {
	out := ApplyFragments([]string{"cariddi", "-c", "1", "-d", "1"},
		[]string{"-intensive", "-aff", "-fs", "rdn", "-rl", "150", "-t", "50"})
	joined := strings.Join(out, " ")
	for _, bad := range []string{"-intensive", "-aff", "rdn", "150", "-t 50"} {
		if strings.Contains(joined, bad) {
			t.Fatalf("fragment guard failed, %q in %v", bad, out)
		}
	}
	if !strings.Contains(joined, "-rl 5") {
		t.Fatalf("rate fragment not clamped to ceiling: %v", out)
	}
	// Base rate wins over fragment (existing rule preserved).
	out = ApplyFragments([]string{"katana", "-rl", "1", "-fs", "fqdn"}, []string{"-rl", "150", "-fs", "rdn"})
	joined = strings.Join(out, " ")
	if !strings.Contains(joined, "-rl 1") || strings.Contains(joined, "150") || strings.Contains(joined, "rdn") {
		t.Fatalf("base scope/rate not preserved: %v", out)
	}
}

// Final integration: the same flag name has different meaning
// per tool. gobuster "-x php" (extensions) must survive the
// rate guard untouched, while a numeric concurrency value is
// clamped; and ApplyFragments must not mutate caller frags.
func TestFlowP0FragmentGuardNonNumericFlagPreserved(t *testing.T) {
	frags := []string{"-x", "php"}
	out := ApplyFragments([]string{"gobuster", "dir", "-u", "https://example.test"}, frags)
	if joined := strings.Join(out, " "); !strings.Contains(joined, "-x php") {
		t.Fatalf("gobuster extensions clobbered by rate guard: %v", out)
	}
	clampFrags := []string{"-t", "50"}
	out = ApplyFragments([]string{"subfinder", "-d", "example.test"}, clampFrags)
	if joined := strings.Join(out, " "); !strings.Contains(joined, "-t 2") {
		t.Fatalf("numeric concurrency not clamped: %v", out)
	}
	if clampFrags[1] != "50" {
		t.Fatalf("ApplyFragments mutated caller frags: %v", clampFrags)
	}
}
