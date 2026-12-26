package orchestrate

// NEXT23 Lane A pin: the no-engine / engine-error ffuf
// fallback argv is bounded like every other ffuf argv
// (-noninteractive + -maxtime). It was the last unbounded
// ffuf raasta (stdin-console wait class, NEXT21/22 stall).

import (
	"strings"
	"testing"
)

func TestFfufFallbackArgvBoundedNext23(t *testing.T) {
	r := &runnerEnv{cfg: Config{Target: "example.test", BaseURL: "https://example.test", Safe: true}, base: "https://example.test"}
	st := NewState("example.test", "https://example.test")
	args, _, sel := r.ffufStrategyArgs(st)
	if sel != nil {
		t.Fatal("nil engine returned a selection")
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{"-noninteractive", "-maxtime 300", "-rate 5", "-t 2", "-timeout 5"} {
		if !strings.Contains(joined, want) {
			t.Errorf("fallback argv %q missing %q", joined, want)
		}
	}
}
