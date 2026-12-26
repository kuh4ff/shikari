package multiflow

import (
	"strings"
	"testing"
)

// NEXT22: multiflow hunt ffuf argv (5 flow) sab bounded --
// -noninteractive (stdin console wait band) + -maxtime
// (silent run khud ruk kar findings de, watchdog 0-byte
// kill nahi). flowargv/wave9/orchestrate parity.
func TestFfufArgvBoundedNext22(t *testing.T) {
	for _, flow := range []string{
		"ffuf.content-precision", "ffuf.f2-extension-pass",
		"ffuf.f3-recursive", "ffuf.vhost", "ffuf.param-fuzz",
	} {
		argv, err := BuildScanArgv(flow, "example.com", scanFixtureAttrs(), 5)
		if err != nil {
			t.Fatalf("%s: %v", flow, err)
		}
		joined := strings.Join(argv, " ")
		if !strings.Contains(joined, "-noninteractive") ||
			!strings.Contains(joined, "-maxtime 300") {
			t.Fatalf("%s argv unbounded: %v", flow, argv)
		}
	}
}
