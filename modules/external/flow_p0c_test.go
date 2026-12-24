package external

import (
	"strings"
	"testing"
)

// Flow P0.2: arjun/x8/kiterunner argv at scope rate 1.
func TestFlowP0ExternalRateKnobsScopeOne(t *testing.T) {
	if got := strings.Join(arjunArgs("arjun", "in.txt", "out.json", 1), " "); !strings.Contains(got, "--rate-limit 1") || !strings.Contains(got, "-t 1") {
		t.Fatalf("arjun argv %s", got)
	}
	if got := strings.Join(x8Args("x8", "https://example.com/?a=1", "wl.txt", 1), " "); !strings.Contains(got, "-d 1000") || !strings.Contains(got, "-c 1") {
		t.Fatalf("x8 argv %s", got)
	}
	kr := strings.Join(kiterunnerArgs("kr", "https://example.com", "wl.txt", 1), " ")
	if !strings.Contains(kr, "-x 1") || !strings.Contains(kr, "-j 1") || !strings.Contains(kr, "--delay 1000ms") {
		t.Fatalf("kiterunner argv %s", kr)
	}
}
