package discovery

import (
	"strings"
	"testing"

	"shikari/core"
)

// Flow P0.2: rate knobs at scope=1 for katana/ffuf-class,
// arjun/x8/kr/puredns RateArgs, puredns trusted scaling.
func TestFlowP0RateArgsScopeOne(t *testing.T) {
	s := &core.Scope{Target: "example.com", RateLimitPerSec: 1}
	if SubprocessRate(s) != 1 {
		t.Fatal("subprocess rate not 1")
	}
	if got := strings.Join(KatanaArgs("https://example.com", SubprocessRate(s)), " "); !strings.Contains(got, "-rl 1") || !strings.Contains(got, "-fs fqdn") {
		t.Fatalf("katana argv %s", got)
	}
	cases := map[string]string{
		"ffuf": "-rate 1", "katana": "-rl 1", "arjun": "--rate-limit 1",
		"x8": "-d 1000", "kiterunner": "--delay 1000ms",
		"puredns": "--rate-limit-trusted 4",
	}
	for tool, want := range cases {
		got := strings.Join(RateArgs(tool, 1), " ")
		if !strings.Contains(got, want) {
			t.Fatalf("RateArgs(%s,1)=%q want %q", tool, got, want)
		}
	}
	pure := strings.Join(PurednsResolveArgs("hosts.txt", "resolvers.txt", "massdns", 1), " ")
	if !strings.Contains(pure, "--rate-limit 40") || !strings.Contains(pure, "--rate-limit-trusted 4") {
		t.Fatalf("puredns argv %s", pure)
	}
	// Nil scope host check fail-closed.
	var nilScope *core.Scope
	if nilScope.HostAllowed("example.com") {
		t.Fatal("nil scope allowed host")
	}
}
