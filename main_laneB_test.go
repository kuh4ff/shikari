package main

import (
	"os"
	"strings"
	"testing"
)

// Lane B run-2 wiring pins (source-shape, same precedent as
// cloud_profile_split_test.go): the payloads step must build
// its gate cards through gate.PayloadCard, wire GatePending
// into every watched hunt step, isolate arjun under its own
// sub-watchdog, and name sub-steps with Beat. The behaviour
// behind each pin is proven in core/gate and core/watchdog
// tests; this pin stops the wiring silently regressing.
func TestPayloadsGateWiringLaneB(t *testing.T) {
	data, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, want := range []string{
		`gate.PayloadCard("arjun", "param-mine"`,
		`gate.PayloadCard("sqlmap", "detect"`,
		`gate.PayloadCard("kxss", "reflect-check"`,
		`watchdog.Options{Timeout: watchdog.PayloadsTimeout(), HardCap: watchdog.PayloadsTimeout() + watchdog.PayloadsTimeout()/2, GatePending: g.Pending}`,
		`watchdog.Options{Timeout: external.ArjunWatchdogTimeout(), GatePending: g.Pending}`,
		`GatePending: huntGatePending`,
		`wstep.Beat("arjun", 0)`,
		`wstep.Beat("payload-probe", 0)`,
		`discoverBudget.SkipReasonFor(tool)`,
	} {
		if !strings.Contains(src, want) {
			t.Fatalf("main.go missing Lane B wiring: %s", want)
		}
	}
	if strings.Contains(src, `gate.NewCard("arjun"`) {
		t.Fatal("arjun card built with plain NewCard again (run-2 payload stall root cause)")
	}
}
