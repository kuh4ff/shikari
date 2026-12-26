package external

import (
	"strings"
	"testing"
)

// NEXT8: legacy interactsh poll must never derive a server
// from an IP-literal OAST host (127.0.0.1 -> "-s 0.0.1" burned
// the whole poll window in hunt-next7 lab4).
func TestNext8InteractshIPLiteralNeverPolled(t *testing.T) {
	if got := interactshServerHost("127.0.0.1"); got != "127.0.0.1" {
		t.Fatalf("interactshServerHost(127.0.0.1)=%q, want unchanged IP", got)
	}
	for _, host := range []string{"127.0.0.1", "10.0.0.5", "::1", "localhost", "x.localhost", ""} {
		if interactshOASTHostUsable(host) {
			t.Errorf("interactshOASTHostUsable(%q)=true, want false", host)
		}
	}
	for _, host := range []string{"oast.fun", "abc123.oast.fun", "interact.example.com"} {
		if !interactshOASTHostUsable(host) {
			t.Errorf("interactshOASTHostUsable(%q)=false, want true", host)
		}
	}
	stats, skips := RunInteractshClientLaneH2("127.0.0.1", t.TempDir(), nil)
	if stats.Ran || !stats.Skipped || len(skips) != 1 ||
		!strings.Contains(stats.Reason, "not an interactsh server") {
		t.Fatalf("IP-literal OAST must named-skip without polling: %+v skips=%v", stats, skips)
	}
}
